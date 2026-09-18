"""Did the model decide, or did the platform fill in?  Measured per role (I1).

This reading used to be about *node-level routing*: at the methodology graph's conditional
branches the model was asked to propose the next node, and every outcome (off / not asked /
said nothing / illegal / raised) was counted per node.  That machinery is gone (C63,
2026-09-18) -- the obligation graph's branches belong to the ledger -- so the reading was
derived from a branch *shape* that no longer decides anything.

The question the invariant asks (I1: the decisions are the model's) is answerable from what
the roles actually record.  Each role carries one model hook, and each hook's answer says
who made the decision:

* ``enumerate`` -- the model raises hypotheses (``obligation_hypotheses``);
* ``decide``    -- the model picks the batch (``obligation_batch.decided_by``);
* ``prove``     -- the model plans the experiment (``plan.planned_by``);
* ``verify``    -- the model returns the verdict (``decided_by`` on the judgement row).

``platform`` is not automatically a defect: a fallback with a recorded reason is the
platform doing its job (no model configured, the model answered nothing usable).  What is
a defect is a role that *never* gets to decide while the reading looks healthy -- so the
alarms name the roles where the model contributed nothing, with the reason the platform
recorded.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: The roles in the order a reader thinks about them, and the ones that carry a model hook.
ROLE_ORDER: tuple[str, ...] = ("enumerate", "decide", "prove", "verify")

_EXPERIMENT_EVENT = "agent_runtime.obligation_experiment"
_JUDGEMENT_EVENT = "agent_runtime.evidence_judgement_recorded"


def _payload(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    return payload if isinstance(payload, Mapping) else {}


def _final_state_metadata(events: Iterable[Any]) -> Mapping[str, Any]:
    """The last graph run's final state metadata: where the roles record their readings.

    The roles answer with a state patch, and the durable event that carries a graph
    generation carries the resulting state.  Reading the *last* one is deliberate: the
    reading is about where the run ended up, and earlier generations' patches are the same
    facts one step earlier.
    """

    latest: Mapping[str, Any] = {}
    for event in events or ():
        final_state = _payload(event).get("final_state")
        metadata = final_state.get("metadata") if isinstance(final_state, Mapping) else None
        if isinstance(metadata, Mapping):
            latest = metadata
    return latest


def _actor(value: Any, *, model_tokens: tuple[str, ...] = ("model",)) -> str:
    """``model`` or ``platform`` from whatever a hook recorded as its author."""

    text = str(value or "").strip().lower()
    return "model" if text and any(token in text for token in model_tokens) else "platform"


def collect_role_decisions(events: Iterable[Any]) -> dict[str, dict[str, int]]:
    """Per role: how many decisions the model made and how many the platform took."""

    recorded = tuple(events or ())
    counts: dict[str, dict[str, int]] = {
        role: {"model": 0, "platform": 0} for role in ROLE_ORDER
    }

    metadata = _final_state_metadata(recorded)
    batch = metadata.get("obligation_batch")
    if isinstance(batch, Mapping) and batch:
        counts["decide"][_actor(batch.get("decided_by"))] += 1
    hypotheses = metadata.get("obligation_hypotheses")
    if isinstance(hypotheses, Mapping) and hypotheses:
        # A proposer that was never configured and a proposer that answered are different
        # facts; only the second one is the model participating.
        authored = int(hypotheses.get("recorded") or 0) > 0
        counts["enumerate"]["model" if authored else "platform"] += 1

    for event in recorded:
        payload = _payload(event)
        event_type = str(getattr(event, "event_type", "") or "")
        if event_type == _EXPERIMENT_EVENT:
            plan = payload.get("plan")
            counts["prove"][_actor((plan or {}).get("planned_by") if isinstance(plan, Mapping) else "")] += 1
        elif event_type == _JUDGEMENT_EVENT:
            rows = payload.get("evidence_judgements")
            if isinstance(rows, (list, tuple)):
                for row in rows:
                    if isinstance(row, Mapping) and str(row.get("claim_id") or "").startswith("obligation:"):
                        counts["verify"][_actor(row.get("decided_by"))] += 1
    return counts


def _recovered_after_platform(counts_by_obligation: Mapping[str, tuple[str, ...]]) -> int:
    """Obligations the model came back to and settled after the platform recorded a gap.

    This is the payoff of the bounded retry (C62): the first attempt said "nobody decided"
    and a later one was the model's.  Counted per obligation, so a retry at another
    obligation does not look like recovery.
    """

    recovered = 0
    for authors in counts_by_obligation.values():
        saw_platform = False
        for author in authors:
            if author == "platform":
                saw_platform = True
            elif saw_platform:
                recovered += 1
                break
    return recovered


def summarize_model_participation(events: Iterable[Any]) -> dict[str, Any]:
    """The readings the report publishes: who decided, per role, and what was left over."""

    recorded = tuple(events or ())
    by_role = collect_role_decisions(recorded)
    outcomes = {
        "model": sum(counts["model"] for counts in by_role.values()),
        "platform": sum(counts["platform"] for counts in by_role.values()),
    }

    authors_by_obligation: dict[str, list[str]] = {}
    for event in recorded:
        if str(getattr(event, "event_type", "") or "") != _JUDGEMENT_EVENT:
            continue
        rows = _payload(event).get("evidence_judgements")
        if not isinstance(rows, (list, tuple)):
            continue
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            claim_id = str(row.get("claim_id") or "")
            if not claim_id.startswith("obligation:"):
                continue
            authors_by_obligation.setdefault(claim_id, []).append(_actor(row.get("decided_by")))

    alarms = [
        f"{role}: the model decided nothing ({counts['platform']} platform decision(s))"
        for role, counts in by_role.items()
        if counts["model"] == 0 and counts["platform"] > 0
    ]
    quiet = [role for role, counts in by_role.items() if not counts["model"] and not counts["platform"]]
    return {
        "model_route_decision_count": sum(outcomes.values()),
        "model_route_outcomes": outcomes,
        "model_route_decision_points": by_role,
        "model_participation_by_role": by_role,
        "model_proposal_present_count": outcomes["model"],
        "model_proposal_absent_count": outcomes["platform"],
        "model_proposal_illegal_count": 0,
        "model_proposal_error_count": 0,
        "model_proposal_recovered_count": _recovered_after_platform(
            {key: tuple(value) for key, value in authors_by_obligation.items()}
        ),
        "model_route_alarms": alarms,
        "model_participation_roles_without_a_decision": quiet,
        "readable": (
            f"decisions={sum(outcomes.values())} model={outcomes['model']} "
            f"platform={outcomes['platform']}"
        ),
    }
