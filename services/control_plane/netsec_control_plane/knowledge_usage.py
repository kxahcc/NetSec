"""What knowledge a run asked for, what came back, and what found nothing.

Runner already records ``knowledge_hit_count`` / ``knowledge_source_ids`` per
knowledge tool call.  This read model aggregates those facts per run so the
deliverables can answer three separate questions that used to collapse into one
counter:

* did the run consult the knowledge base at all (``no_knowledge_tool_calls``);
* which queries returned documents, and which ids;
* **which queries returned nothing** -- the ``knowledge_miss`` case that must be
  stated rather than silently counted as zero.

Pure function over recorded events.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

KNOWLEDGE_USAGE_SCHEMA_VERSION = "netsec.knowledge_usage/1"

MAX_QUERIES_LISTED = 40


def _query_of(arguments: Any) -> str:
    if isinstance(arguments, Mapping):
        for key in ("query", "q", "text", "question", "keywords"):
            value = str(arguments.get(key) or "").strip()
            if value:
                return value[:200]
    if isinstance(arguments, str) and arguments.strip().startswith("{"):
        import json

        try:
            return _query_of(json.loads(arguments))
        except (TypeError, ValueError):
            return ""
    return ""


def _arguments_of(body: Mapping[str, Any]) -> Mapping[str, Any]:
    """Where the request arguments live on a recorded knowledge tool call.

    ``tool_call_started`` records them as ``metadata.arguments_preview`` (the
    completed event may only carry the result), which is why a read model that
    looks for ``arguments`` alone reports calls with no query at all.
    """

    for candidate in (
        body.get("arguments"),
        body.get("request_arguments"),
        (body.get("metadata") or {}).get("arguments_preview")
        if isinstance(body.get("metadata"), Mapping)
        else None,
    ):
        if isinstance(candidate, Mapping):
            return candidate
    return {}


def _hits_of(payload: Mapping[str, Any]) -> tuple[int | None, tuple[str, ...]]:
    metadata = payload.get("metadata")
    metadata = metadata if isinstance(metadata, Mapping) else {}
    body = payload.get("payload") if isinstance(payload.get("payload"), Mapping) else payload
    for source in (metadata, body):
        count = source.get("knowledge_hit_count")
        ids = source.get("knowledge_source_ids")
        if count is not None or ids:
            try:
                parsed_count = int(count) if count is not None else None
            except (TypeError, ValueError):
                parsed_count = None
            parsed_ids = tuple(
                str(item) for item in (ids or ()) if str(item).strip()
            )
            return parsed_count, parsed_ids
    return None, ()


def build_knowledge_usage(events: Sequence[Any]) -> dict[str, Any]:
    """Queries, hits, source ids and misses for one run."""

    # Aggregate per tool call: a query is recorded on the *started* event and the
    # hit count on the *completed* one, so counting events would double the call
    # count and put the same query in both "miss" and "unknown".
    calls: dict[str, dict[str, Any]] = {}
    anonymous = 0
    for event in events:
        event_type = str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        if event_type == "host.tool_batch.completed":
            payload = (
                getattr(event, "payload", None)
                if not isinstance(event, Mapping)
                else event.get("payload")
            )
            payload = payload if isinstance(payload, Mapping) else {}
            for item in payload.get("recent_results") or ():
                if not isinstance(item, Mapping):
                    continue
                tool_id = str(item.get("tool_id") or "").strip()
                if not tool_id.startswith("knowledge_"):
                    continue
                call_id = str(item.get("call_id") or "").strip()
                if not call_id:
                    anonymous += 1
                    call_id = f"anonymous-{anonymous}"
                record = calls.setdefault(
                    call_id,
                    {"query": "", "count": None, "ids": []},
                )
                query = _query_of(item.get("request_arguments"))
                if query and not record["query"]:
                    record["query"] = query
            continue
        if event_type not in {
            "agent_runtime.tool_call_started",
            "agent_runtime.tool_call_completed",
            "agent_runtime.tool_loop_turn_recorded",
        }:
            continue
        payload = (
            getattr(event, "payload", None)
            if not isinstance(event, Mapping)
            else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        body = payload.get("payload") if isinstance(payload.get("payload"), Mapping) else payload
        tool_id = str(body.get("tool_id") or "").strip()
        if not tool_id.startswith("knowledge_"):
            continue
        call_id = str(body.get("tool_call_id") or "").strip()
        if not call_id:
            anonymous += 1
            call_id = f"anonymous-{anonymous}"
        record = calls.setdefault(call_id, {"query": "", "count": None, "ids": []})
        query = _query_of(_arguments_of(body))
        if query and not record["query"]:
            record["query"] = query
        count, ids = _hits_of(payload)
        if count is not None or ids:
            record["count"] = count if count is not None else len(ids)
            record["ids"] = list(dict.fromkeys([*record["ids"], *ids]))

    queries: list[str] = []
    matched: list[dict[str, Any]] = []
    misses: list[str] = []
    unknown: list[str] = []
    source_ids: list[str] = []
    for record in calls.values():
        query = str(record["query"] or "")
        if query:
            queries.append(query)
        ids = list(record["ids"])
        source_ids.extend(ids)
        if record["count"] is None and not ids:
            # The call happened but no result shape was recorded: say so instead
            # of calling it a miss (a wrong miss is worse than an unknown).
            if query:
                unknown.append(query)
            continue
        if int(record["count"] or 0) > 0 or ids:
            matched.append({"query": query, "hits": record["count"] or len(ids), "ids": ids[:5]})
        elif query:
            misses.append(query)
    return {
        "schema_version": KNOWLEDGE_USAGE_SCHEMA_VERSION,
        "knowledge_tool_call_count": len(calls),
        "query_count": len(set(queries)),
        "queries": list(dict.fromkeys(queries))[:MAX_QUERIES_LISTED],
        "matched": matched[:MAX_QUERIES_LISTED],
        "matched_count": len(matched),
        "misses": list(dict.fromkeys(misses))[:MAX_QUERIES_LISTED],
        "miss_count": len(set(misses)),
        "unknown_result_shape": list(dict.fromkeys(unknown))[:MAX_QUERIES_LISTED],
        "source_ids": list(dict.fromkeys(source_ids))[:MAX_QUERIES_LISTED],
        "reason": "" if calls else "no_knowledge_tool_calls",
    }
