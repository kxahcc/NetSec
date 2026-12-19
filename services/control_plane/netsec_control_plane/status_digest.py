"""The six things the model needs to see before it decides anything.

The facts a turn needs were scattered: coverage in one guidance block, open claims
only in the ledger, the last rejection in task metadata, the cost in the budget
line, the failure alternatives in an observation packet.  A model that has to
assemble its own situation from five places will work from a partial one.

This module builds **one digest from one source** -- the recorded event stream --
with the same six keys everywhere:

1. ``coverage``   -- what is still untried / unreviewed, and how big the work order is;
2. ``open_claims``-- claims that are not closed, with the reasons they are stuck;
3. ``previous_missing`` -- what the platform asked for last time (contract or routing);
4. ``consumed``   -- turns, tool calls and model calls already spent;
5. ``failures``   -- the latest tool failures with their repair guidance;
6. ``limits``     -- how often the platform itself refused or substituted.

It is deliberately short: counts and the few names that matter, never a dump.  The
same function feeds the Stage-1 task metadata and the Host run-agent guidance, so a
turn cannot see two different versions of its own situation.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: Bound the digest so it stays a summary (bytes are volatile prompt).
MAX_NAMED_ITEMS = 4

DIGEST_KEYS: tuple[str, ...] = (
    "coverage",
    "open_claims",
    "previous_missing",
    "consumed",
    "failures",
    "limits",
)


def _body(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return {}
    inner = payload.get("payload")
    return inner if isinstance(inner, Mapping) else payload


def _metadata(event: Any) -> Mapping[str, Any]:
    body = _body(event)
    metadata = body.get("metadata")
    return metadata if isinstance(metadata, Mapping) else {}


def _coverage(events: tuple[Any, ...]) -> dict[str, Any]:
    try:
        from .coverage_guidance import coverage_gap_guidance

        gaps = coverage_gap_guidance(list(events))
    except Exception:  # noqa: BLE001 - a digest must never break a turn
        gaps = {}
    untried = [str(row.get("class") or "") for row in gaps.get("untried_classes") or ()]
    canonical_counts: Mapping[str, Any] = {}
    for event in reversed(events):
        if str(getattr(event, "event_type", "") or "") != "host.agent_turn.completed":
            continue
        body = _body(event)
        settlement = body.get("settlement")
        if isinstance(settlement, Mapping) and isinstance(settlement.get("counts"), Mapping):
            canonical_counts = settlement["counts"]
            break
    return {
        "untried_class_count": int(gaps.get("untried_class_count") or 0),
        "untried_classes": [name for name in untried[:MAX_NAMED_ITEMS] if name],
        "unreviewed_unit_count": int(gaps.get("unreviewed_unit_count") or 0),
        "work_order_count": int(gaps.get("work_order_count") or 0),
        "canonical_debt_count": int(canonical_counts.get("total") or 0),
        "canonical_debt_by_kind": {
            str(key): int(value or 0)
            for key, value in canonical_counts.items()
            if str(key) != "total" and int(value or 0) > 0
        },
        "work_order_count_is_complete_frontier": False,
        "input_point_count": int(gaps.get("input_point_count") or 0),
        "discovered_endpoint_count": int(gaps.get("discovered_endpoint_count") or 0),
        "unvisited_endpoint_count": int(gaps.get("unvisited_endpoint_count") or 0),
    }


def _open_claims(events: tuple[Any, ...]) -> dict[str, Any]:
    try:
        from .judgement_ledger import ledger_from_events, summarize

        summary = summarize(ledger_from_events(events))
    except Exception:  # noqa: BLE001
        return {}
    reasons = list((summary.get("missing_reasons") or {}).items())[:MAX_NAMED_ITEMS]
    return {
        "needs_evidence": int(summary.get("needs_evidence_claim_count") or 0),
        "inconclusive": int(summary.get("inconclusive_claim_count") or 0),
        "not_attempted": int(summary.get("not_attempted_claim_count") or 0),
        "accepted_findings": int(summary.get("accepted_finding_claim_count") or 0),
        "top_missing": [f"{name} x{count}" for name, count in reasons],
    }


def _previous_missing(events: tuple[Any, ...]) -> dict[str, Any]:
    latest: dict[str, Any] = {}
    for event in events:
        metadata = _metadata(event)
        if metadata.get("contract_missing") or metadata.get("contract_retry_correction"):
            latest = {
                "kind": "contract",
                "missing": str(metadata.get("contract_missing") or "")[:200],
                "instruction": str(metadata.get("contract_retry_correction") or "")[:300],
            }
        rejection = metadata.get("model_route_last_rejection")
        if isinstance(rejection, Mapping) and rejection:
            latest = {
                "kind": "routing",
                "missing": str(rejection.get("outcome") or ""),
                "instruction": str(rejection.get("reason") or "")[:300],
                "proposed": str(rejection.get("proposed") or "")[:120],
            }
    return latest


def _consumed(events: tuple[Any, ...]) -> dict[str, Any]:
    turns = tool_calls = model_calls = 0
    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        if event_type == "agent_runtime.tool_loop_turn_recorded":
            turns += 1
        elif event_type == "agent_runtime.tool_call_completed":
            tool_calls += 1
        elif event_type == "agent_runtime.model_call_completed":
            model_calls += 1
    return {"turns": turns, "tool_calls": tool_calls, "model_calls": model_calls}


def _failures(events: tuple[Any, ...]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for event in events:
        body = _body(event)
        if str(body.get("status") or "") not in {"failed", "repeated_failure_suppressed"}:
            continue
        guidance = body.get("repair_guidance") or body.get("stderr") or ""
        rows.append(
            {
                "tool": str(body.get("tool_id") or "")[:60],
                "failure": str(body.get("failure_class") or body.get("failure_category") or "")[:60],
                "alternative": str(guidance)[:200],
            }
        )
    return rows[-MAX_NAMED_ITEMS:]


def _limits(events: tuple[Any, ...]) -> dict[str, Any]:
    try:
        from .platform_limitations import summarize_platform_limitations

        summary = summarize_platform_limitations(events)
    except Exception:  # noqa: BLE001
        return {}
    return {
        "total": int(summary.get("platform_limitation_total") or 0),
        "counts": dict(summary.get("platform_limitation_counts") or {}),
    }


def build_status_digest(events: Iterable[Any]) -> dict[str, Any]:
    """The six-item situation summary, all of it from the recorded events."""

    sequence = tuple(events or ())
    return {
        "coverage": _coverage(sequence),
        "open_claims": _open_claims(sequence),
        "previous_missing": _previous_missing(sequence),
        "consumed": _consumed(sequence),
        "failures": _failures(sequence),
        "limits": _limits(sequence),
        "source": "recorded_events",
    }
