"""How much the platform limited the model, and why (F27).

The model's freedom is bounded on purpose -- safety guards, claim contracts, the
budget, the evidence rules -- but nothing counted how often those bounds actually
bit, so "the agent was held back" was an opinion instead of a reading.  Every one
of those bounds already writes a trace when it fires; this module collects them into
one table:

* **contract retries** -- the platform rejected a response shape and re-asked;
* **tool suppressions** -- a repeated failure or a spent read budget refused a call;
* **judgement downgrades** -- the acceptance gates (record replay, read gate,
  self-review) turned an accepted row into ``needs_evidence``;
* **auto-filled rows** -- the platform wrote a judgement the model did not;
* **routing limits** -- the model was not asked, or its proposal could not be used;
* **pauses** -- the run stopped cooperatively (budget or operator).

Counts are facts about what happened, not verdicts about whether a limit was
justified: the reason travels with every count so the two can be read together.
Nothing here is a gate.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: Kinds, in the order they tend to happen.
LIMITATION_KINDS: tuple[str, ...] = (
    "contract_retry",
    "tool_suppressed",
    "judgement_downgraded",
    "judgement_auto_filled",
    "routing_limited",
    "pause",
)

#: Statuses the executor uses when it refuses to run a call (repeat limit, read
#: limit, read budget).  They are written to ``metadata.executor_status`` because
#: the event's own ``status`` is the lifecycle state.
SUPPRESSED_TOOL_STATUSES: frozenset[str] = frozenset(
    {"repeated_failure_suppressed", "repeated_read_suppressed", "read_budget_suppressed"}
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


def summarize_platform_limitations(events: Iterable[Any]) -> dict[str, Any]:
    """One table of what the platform refused, re-asked, or did itself."""

    counts: dict[str, int] = {kind: 0 for kind in LIMITATION_KINDS}
    reasons: dict[str, dict[str, int]] = {kind: {} for kind in LIMITATION_KINDS}

    def _note(kind: str, reason: str, *, weight: int = 1) -> None:
        # ``weight`` is the number of judgement rows the bound actually bit (a gate
        # can turn several rows down in one turn); everything else counts visits.
        counts[kind] = counts.get(kind, 0) + max(1, int(weight))
        bucket = reasons.setdefault(kind, {})
        key = str(reason or "unspecified")[:120]
        bucket[key] = bucket.get(key, 0) + max(1, int(weight))

    for event in events or ():
        body = _body(event)
        metadata = _metadata(event)
        # 1. contract retries (F14's lane)
        if metadata.get("contract_retry_correction") or int(metadata.get("contract_failure_count") or 0) > 0:
            _note("contract_retry", str(metadata.get("contract_missing") or "shape rejected"))
        # 2. tool suppressions.  The producer names the *event* after the lifecycle
        # status and maps a refusal onto "completed", so the executor's own status
        # is what has to be read here -- reading ``status`` alone made this row
        # unable to fire on a real run (F42).
        tool_status = str(body.get("status") or "")
        executor_status = str(metadata.get("executor_status") or "")
        if executor_status in SUPPRESSED_TOOL_STATUSES:
            _note("tool_suppressed", executor_status)
        elif metadata.get("repeat_failure_suppressed") is True:
            _note("tool_suppressed", "repeated_failure_suppressed")
        elif tool_status in SUPPRESSED_TOOL_STATUSES:
            _note("tool_suppressed", tool_status)
        elif tool_status == "rejected" and str(body.get("error_message") or "").startswith(
            ("resource read budget", "artifact read limit")
        ):
            _note("tool_suppressed", str(body.get("error_message"))[:60])
        # 3. judgement downgrades by the acceptance gates
        replay = metadata.get("evidence_replay")
        if isinstance(replay, Mapping):
            for outcome in ("record_missing", "record_hash_missing", "record_integrity_failed", "artifact_not_read"):
                value = int(replay.get(outcome) or 0)
                if value:
                    _note("judgement_downgraded", f"evidence_replay:{outcome}", weight=value)
        self_review = metadata.get("judgement_self_review")
        if isinstance(self_review, Mapping):
            for outcome in ("self_review_missing", "counter_hypothesis_unresolved"):
                value = int(self_review.get(outcome) or 0)
                if value:
                    _note("judgement_downgraded", f"self_review:{outcome}", weight=value)
        # 4. judgements the platform wrote itself
        for row in body.get("evidence_judgements") or ():
            if isinstance(row, Mapping) and str(row.get("reason") or "").startswith("auto:"):
                _note("judgement_auto_filled", str(row.get("evidence_id") or "<row>"))
        # 5. routing limits (F15/F16)
        audit = body.get("audit_payload")
        if isinstance(audit, Mapping):
            decision = audit.get("model_route_decision")
            if isinstance(decision, Mapping) and str(decision.get("outcome") or "") in {
                "absent",
                "illegal",
                "error",
                "routing_disabled",
            }:
                _note("routing_limited", f"{decision.get('node_id')}:{decision.get('outcome')}")
        # 6. pauses
        if metadata.get("cooperative_pause") or str(body.get("failure_category") or "") == "budget_pause":
            _note("pause", str(metadata.get("pause_boundary") or body.get("failure_category") or "pause"))

    total = sum(counts.values())
    return {
        "platform_limitation_total": total,
        "platform_limitation_counts": {kind: value for kind, value in counts.items() if value},
        "platform_limitation_reasons": {kind: bucket for kind, bucket in reasons.items() if bucket},
        "platform_limitation_readable": (
            "; ".join(f"{kind}={value}" for kind, value in counts.items() if value) or "none recorded"
        ),
    }
