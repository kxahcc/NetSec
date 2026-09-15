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

from typing import Any, Iterable, Mapping, Sequence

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

    queries: list[str] = []
    matched: list[dict[str, Any]] = []
    misses: list[str] = []
    unknown: list[str] = []
    source_ids: list[str] = []
    calls = 0
    for event in events:
        event_type = str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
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
        calls += 1
        query = _query_of(_arguments_of(body))
        if query:
            queries.append(query)
        count, ids = _hits_of(payload)
        source_ids.extend(ids)
        if count is None and not ids:
            # The call happened but the result shape is unknown: say so instead
            # of calling it a miss (a wrong miss is worse than an unknown).
            if query:
                unknown.append(query)
            continue
        if (count or 0) > 0 or ids:
            matched.append({"query": query, "hits": count or len(ids), "ids": list(ids[:5])})
        elif query:
            misses.append(query)
    return {
        "schema_version": KNOWLEDGE_USAGE_SCHEMA_VERSION,
        "knowledge_tool_call_count": calls,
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
