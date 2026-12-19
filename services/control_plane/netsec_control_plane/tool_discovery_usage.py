"""Did a run actually use the tools it had to *find*? (C11)

The payload is a starting kit (C8): everything else is reached with ``tool_search``
(index rows) and ``tool_detail`` (exact schema).  A run that never searches is not
using the surface it was given, and a run that searches and then calls something
unrelated is paying for a lookup it did not need.  Neither is visible from the tool
counts alone.

This pairs the two halves the same way ``tool_failure_repair`` pairs a failure with its
retry: walk the run's events in order, remember which capability ids the discovery
calls put in front of the model, and count the later calls that use one of them.  The
ids come from the recorded evidence (the search result's own rows, the detail call's
requested id) -- the producer's field, never a guess from the tool's name.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

DISCOVERY_TOOL_IDS = frozenset({"tool_search", "tool_detail"})
_EVENT_PREFIX = "agent_runtime.tool_call_"
_NON_TERMINAL_STATUSES = frozenset({"started", "running", ""})


def _always_resident_ids() -> frozenset[str]:
    """Ids the payload always carries, so calling them is not "found by search".

    The discovery/read layer (tool_search, resource_read, the knowledge readers) is part
    of every payload; counting its use as "reached through search" made r19 read 31
    search-sourced calls that were all ``resource_read``.
    """

    try:
        from agent.integrations.mcp import BOOTSTRAP_TOOL_IDS, NATIVE_KNOWLEDGE_TOOL_IDS
    except Exception:  # noqa: BLE001 - the reading must not depend on the import path
        return DISCOVERY_TOOL_IDS
    return frozenset({*BOOTSTRAP_TOOL_IDS, *NATIVE_KNOWLEDGE_TOOL_IDS, *DISCOVERY_TOOL_IDS})


def _body(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return {}
    inner = payload.get("payload")
    return inner if isinstance(inner, Mapping) else payload


def _status(event: Any, body: Mapping[str, Any]) -> str:
    event_type = str(getattr(event, "event_type", "") or "")
    return (
        str(body.get("status") or "").strip().lower()
        or event_type[len(_EVENT_PREFIX) :].strip().lower()
    )


def _metadata(body: Mapping[str, Any]) -> Mapping[str, Any]:
    value = body.get("metadata")
    return value if isinstance(value, Mapping) else {}


def _surfaced_ids_from_search(envelope: Mapping[str, Any]) -> tuple[set[str], bool]:
    """The ids one search/detail answer put in front of the model.

    Returns ``(ids, readable)``.  A result the platform cannot read is reported as such
    rather than counted as "nothing was surfaced": the two mean different things.
    """

    tool_id = str(envelope.get("tool_id") or "")
    request = envelope.get("request_arguments")
    request = request if isinstance(request, Mapping) else {}
    if tool_id == "tool_detail":
        requested = str(request.get("tool_id") or "").strip()
        return ({requested} if requested else set()), bool(requested)
    preview = envelope.get("result_preview")
    if not isinstance(preview, str) or not preview.strip():
        return set(), False
    try:
        parsed = json.loads(preview)
    except (TypeError, ValueError):
        return set(), False
    rows = parsed.get("results") if isinstance(parsed, Mapping) else None
    if not isinstance(rows, list):
        return set(), False
    ids = {
        str(row.get("tool_id") or "").strip()
        for row in rows
        if isinstance(row, Mapping) and str(row.get("tool_id") or "").strip()
    }
    return ids, True


def summarize_tool_discovery_usage(events: Iterable[Any]) -> dict[str, Any]:
    """Which tools a run reached through discovery, and which it already had."""

    surfaced: set[str] = set()
    given = _always_resident_ids()
    used_from_discovery: dict[str, int] = {}
    host_used_from_discovery: dict[str, int] = {}
    calls = 0
    searches = 0
    unreadable_search_results = 0
    for event in events:
        body = _body(event)
        event_type = str(getattr(event, "event_type", "") or "")
        if event_type == "host.tool_batch.completed":
            payload = getattr(event, "payload", None)
            payload = payload if isinstance(payload, Mapping) else {}
            # Host results are compacted for the transcript, but the target-loop
            # state keeps the durable search shortlist with a use counter.  Read
            # that producer instead of treating every Host search as unreadable.
            for row in payload.get("tool_shortlist") or ():
                if not isinstance(row, Mapping):
                    continue
                discovered_id = str(row.get("tool_id") or "").strip()
                if not discovered_id or discovered_id in given:
                    continue
                surfaced.add(discovered_id)
                used_count = max(0, int(row.get("used_count") or 0))
                host_used_from_discovery[discovered_id] = max(
                    used_count,
                    host_used_from_discovery.get(discovered_id, 0),
                )
            for result in payload.get("recent_results") or ():
                if not isinstance(result, Mapping):
                    continue
                tool_id = str(result.get("tool_id") or "").strip()
                if not tool_id:
                    continue
                if tool_id in DISCOVERY_TOOL_IDS:
                    searches += 1
                else:
                    calls += 1
            continue
        if event_type == "agent_runtime.tool_loop_turn_recorded":
            # The search answer travels in the turn's tool-result envelopes, which is
            # where the recorded evidence lives -- not in the tool-call event, whose
            # only job is the request.
            for envelope in body.get("tool_result_envelopes") or ():
                if not isinstance(envelope, Mapping):
                    continue
                if str(envelope.get("tool_id") or "") not in DISCOVERY_TOOL_IDS:
                    continue
                ids, readable = _surfaced_ids_from_search(envelope)
                if not readable:
                    unreadable_search_results += 1
                    continue
                surfaced |= {tool_id for tool_id in ids if tool_id not in given}
            continue
        if not event_type.startswith(_EVENT_PREFIX):
            continue
        status = _status(event, body)
        if status in _NON_TERMINAL_STATUSES:
            continue
        tool_id = str(body.get("tool_id") or "").strip()
        if not tool_id:
            continue
        if tool_id in DISCOVERY_TOOL_IDS:
            searches += 1
            continue
        calls += 1
        if tool_id in surfaced:
            used_from_discovery[tool_id] = used_from_discovery.get(tool_id, 0) + 1
    for tool_id, count in host_used_from_discovery.items():
        if count:
            used_from_discovery[tool_id] = max(
                used_from_discovery.get(tool_id, 0),
                count,
            )
    used = sum(used_from_discovery.values())
    surfaced_distinct = len(surfaced)
    used_distinct = len(used_from_discovery)
    return {
        "tool_discovery_search_count": searches,
        "tool_call_count": calls,
        "tool_discovery_surfaced_distinct_count": surfaced_distinct,
        "tools_used_from_search_count": used,
        "tools_used_from_search_distinct_count": used_distinct,
        "tools_used_from_search": tuple(sorted(used_from_discovery)),
        "tools_used_from_search_ratio": round(used / calls, 4) if calls else 0.0,
        # Can the model turn a discovered capability into an execution?  The
        # denominator is the capabilities actually surfaced, not every unrelated
        # direct tool call in the whole target session.
        "tool_discovery_conversion_ratio": (
            round(used_distinct / surfaced_distinct, 4)
            if surfaced_distinct
            else 0.0
        ),
        # A search is a decision point, not a promise to execute every row it
        # returns.  This reading asks whether at least one surfaced capability
        # became an execution for each search performed.  The distinct/surfaced
        # ratio remains visible separately as search precision, but using it as
        # the blocking conversion gate punished the model for returning eight
        # plausible rows and correctly choosing one.
        "tool_discovery_search_yield_ratio": (
            round(min(searches, used_distinct) / searches, 4) if searches else 0.0
        ),
        # A search whose answer could not be read is a reading, not a zero.
        "tool_discovery_unreadable_result_count": unreadable_search_results,
        "tool_discovery_readable": (
            f"searches={searches} calls={calls} from_search={used} "
            f"surfaced_distinct={surfaced_distinct} "
            f"distinct={used_distinct} unreadable={unreadable_search_results}"
            if calls or searches
            else "no tool calls recorded"
        ),
    }
