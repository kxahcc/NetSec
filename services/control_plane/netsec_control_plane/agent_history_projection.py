from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

_AGENT_HISTORY_EVENT_TYPES: tuple[str, ...] = (
    "agent_runtime.tool_loop_turn_recorded",
)


def _agent_history_rows(
    events: Iterable[Any],
    *,
    query: str = "",
    node: str = "",
    limit: int = 20,
) -> list[dict[str, Any]]:
    """This run's own turns, compacted, newest first.

    Why: the prompt a worker sends is bounded by cost -- once it approaches the model's
    window the oldest turns are dropped (``_bound_persisted_turns``), so a long run quietly
    loses what it already tried, what it proved and the ids it cited.  The platform still
    records every turn as an event, so "look back at my own run" is a read of what already
    exists rather than a second transcript that drifts from the first.
    """

    wanted_query = str(query or "").strip().lower()
    wanted_node = str(node or "").strip().lower()
    limit = max(1, min(200, int(limit or 20)))
    rows: list[dict[str, Any]] = []
    for event in events or ():
        if isinstance(event, Mapping):
            event_type = str(event.get("event_type") or "")
            payload = event.get("payload")
            created_at = str(event.get("created_at") or "")
        else:
            event_type = str(getattr(event, "event_type", "") or "")
            payload = getattr(event, "payload", None)
            created_at = str(getattr(event, "created_at", "") or "")
        if event_type not in _AGENT_HISTORY_EVENT_TYPES or not isinstance(payload, Mapping):
            continue
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), Mapping) else {}
        node_id = str(
            payload.get("target_phase")
            or metadata.get("target_phase")
            or payload.get("node_id")
            or metadata.get("node_id")
            or ""
        )
        tool_ids = [
            str((call or {}).get("tool_id") or (call or {}).get("name") or "")
            for call in (payload.get("tool_calls") or ())
            if isinstance(call, Mapping)
        ]
        evidence_ids = [str(item) for item in (payload.get("evidence_ref_ids") or ())] + [
            str(item) for item in (metadata.get("evidence_ref_ids") or ())
        ]
        artifacts: list[str] = []
        for envelope in payload.get("tool_result_envelopes") or ():
            if not isinstance(envelope, Mapping):
                continue
            for ref in envelope.get("artifact_refs") or ():
                uri = str(ref.get("artifact_uri") or "") if isinstance(ref, Mapping) else str(ref or "")
                if uri:
                    artifacts.append(uri)
        row = {
            "turn_id": str(payload.get("turn_id") or ""),
            "node": node_id,
            "status": str(payload.get("status") or ""),
            "chosen_action": str(payload.get("chosen_action") or "")[:200],
            "summary": str(payload.get("summary") or "")[:600],
            "tool_ids": [item for item in dict.fromkeys(tool_ids) if item][:8],
            "evidence_ref_ids": [item for item in dict.fromkeys(evidence_ids) if item][:12],
            "artifact_uris": list(dict.fromkeys(artifacts))[:6],
            "created_at": created_at,
        }
        if wanted_node and wanted_node not in row["node"].lower():
            continue
        if wanted_query:
            # The model's own reasoning is part of "what did I already do": a query for
            # "auth-walled" has to find the turn whose *thought* said so, not only the one
            # whose summary happens to repeat it.  It is indexed, not returned: the row stays
            # compact and the model can open the turn's artifacts for the rest.
            haystack = " ".join(
                [
                    row["node"],
                    row["status"],
                    row["chosen_action"],
                    row["summary"],
                    str(payload.get("thought_summary") or "")[:1200],
                    " ".join(row["tool_ids"]),
                    " ".join(row["evidence_ref_ids"]),
                ]
            ).lower()
            if wanted_query not in haystack:
                continue
        rows.append(row)
    # The event stream is append-only, so the newest turn is the last one seen.
    rows.reverse()
    return rows[:limit]


__all__ = ['_AGENT_HISTORY_EVENT_TYPES', '_agent_history_rows']
