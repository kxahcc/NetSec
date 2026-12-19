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

Two rules keep this reading honest, both learned from a live run:

* **One shape for every reader.**  The store hands over events whose ``payload`` is the
  body; the offline tools read the same events back from the database, where the body sits
  under the envelope's own ``payload`` key.  A reader that only knows one of the two shapes
  reports the opposite of the truth with the same events -- measured on the first full
  acceptance run, where the tool said "35 decisions, the model made none" while those same
  events carried 360 model decisions.
* **A decision per decision, not per snapshot.**  Graph generations carry the state they
  ended on, and the state keeps carrying a decision long after it was made.  Counting the
  last snapshot alone hides every decision but one; counting every snapshot multiplies one
  decision by the number of generations.  So a decision is counted when the recorded answer
  *changes*.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: The roles in the order a reader thinks about them, and the ones that carry a model hook.
ROLE_ORDER: tuple[str, ...] = ("enumerate", "decide", "prove", "verify")

_EXPERIMENT_EVENT = "agent_runtime.obligation_experiment"
_JUDGEMENT_EVENT = "agent_runtime.evidence_judgement_recorded"
_HYPOTHESES_EVENT = "agent_runtime.hypotheses_proposed"
_HOST_TURN_EVENT = "host.agent_turn.completed"
_HOST_JUDGEMENT_EVENT = "host.evidence.judged"

#: Why a hypotheses round recorded that the model produced nothing.  These are the rounds
#: where the model was the one being asked and the platform had to go on without it.  A
#: round with nothing to ask about ("no observed units yet") is not a decision by anybody,
#: and neither is a repeat of a round that already happened, so neither is counted.
_HYPOTHESIS_FAILURE_REASONS = ("no_model_hook", "no_usable_hypothesis")


def _payload(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return {}
    inner = payload.get("payload")
    # The same unwrap every other reader does (``artifact_reads``, ``hypothesis_ledger``):
    # the store hands over bodies, the offline tools hand over the stored envelope.
    return inner if isinstance(inner, Mapping) else payload


def _final_state_metadata(event: Any) -> Mapping[str, Any]:
    """One event's final state metadata, when it carries one.

    The roles answer with a state patch, and the durable event that carries a graph
    generation carries the resulting state.  Callers walk the events in order and count a
    decision when the reading changes, so a state that is merely still being carried is not
    a second decision.
    """

    final_state = _payload(event).get("final_state")
    metadata = final_state.get("metadata") if isinstance(final_state, Mapping) else None
    return metadata if isinstance(metadata, Mapping) else {}


def _actor(value: Any, *, model_tokens: tuple[str, ...] = ("model",)) -> str:
    """``model`` or ``platform`` from whatever a hook recorded as its author."""

    text = str(value or "").strip().lower()
    if not text:
        # "nobody wrote down who decided" is a third fact.  Reading it as "the platform
        # decided" is how a run whose author was never recorded came back as a run in which
        # the model never participated.
        return "unattributed"
    return "model" if any(token in text for token in model_tokens) else "platform"


def _hypothesis_failure(reason: Any) -> bool:
    """Whether a hypotheses reading says the *model* was asked and answered nothing."""

    text = str(reason or "").strip().lower()
    if not text:
        return False
    if text in _HYPOTHESIS_FAILURE_REASONS:
        return True
    return text.startswith("model_hook_failed")


def _is_lifecycle_supersession(row: Mapping[str, Any]) -> bool:
    """A retired pre-Host obligation is not a platform verdict.

    Stage-1 can leave input/class rows open until the Host loop owns the target.
    Marking those rows ``not_attempted`` with ``superseded_by_host_target_loop``
    is lifecycle bookkeeping, not an evidence decision by either the model or
    the platform. Counting it as a platform decision made D01 fail after a
    correct two-stage handoff.
    """

    status = str(row.get("status") or row.get("verdict") or "").strip().lower()
    reason = str(row.get("reason") or "").strip().lower()
    return status == "not_attempted" and reason.startswith("superseded_by_")


def collect_role_decisions(events: Iterable[Any]) -> dict[str, dict[str, int]]:
    """Per role: how many decisions the model made and how many the platform took."""

    recorded = tuple(events or ())
    counts: dict[str, dict[str, int]] = {
        role: {"model": 0, "platform": 0, "unattributed": 0} for role in ROLE_ORDER
    }

    # ``enumerate`` records its own act, so the recorded round is the decision and the
    # state patch that repeats it is not a second one.  Runs that predate the event have
    # only the patch, and are read from it so older history keeps one meaning.
    proposal_rounds = sum(
        1 for event in recorded if str(getattr(event, "event_type", "") or "") == _HYPOTHESES_EVENT
    )
    counts["enumerate"]["model"] += proposal_rounds

    seen_batch: tuple[str, tuple[str, ...]] | None = None
    seen_hypotheses: tuple[int, str] | None = None

    for event in recorded:
        payload = _payload(event)
        event_type = str(getattr(event, "event_type", "") or "")
        metadata = _final_state_metadata(event)
        if metadata:
            batch = metadata.get("obligation_batch")
            if isinstance(batch, Mapping) and batch:
                signature = (
                    str(batch.get("decided_by") or ""),
                    tuple(str(item) for item in (batch.get("selected") or ())),
                )
                if signature != seen_batch:
                    seen_batch = signature
                    # A batch that selected nothing is not an order anybody gave: it is
                    # the ledger having nothing open, and it would read as a platform
                    # decision that was never made.
                    if signature[1]:
                        counts["decide"][_actor(batch.get("decided_by"))] += 1
            hypotheses = metadata.get("obligation_hypotheses")
            if isinstance(hypotheses, Mapping) and hypotheses:
                reading = (int(hypotheses.get("recorded") or 0), str(hypotheses.get("reason") or ""))
                if reading != seen_hypotheses:
                    seen_hypotheses = reading
                    if not proposal_rounds:
                        if reading[0] > 0:
                            counts["enumerate"]["model"] += 1
                        elif _hypothesis_failure(reading[1]):
                            counts["enumerate"]["platform"] += 1
        if event_type == _EXPERIMENT_EVENT:
            plan = payload.get("plan")
            counts["prove"][
                _actor(plan.get("planned_by") if isinstance(plan, Mapping) else "")
            ] += 1
        elif event_type == _HOST_TURN_EVENT:
            decision = payload.get("last_decision")
            if not isinstance(decision, Mapping) or not decision:
                decision = metadata.get("host_model_decision")
            if isinstance(decision, Mapping) and decision:
                author = _actor(decision.get("decided_by"))
                counts["decide"][author] += 1
                if int(decision.get("hypothesis_update_count") or 0) > 0:
                    counts["enumerate"][author] += 1
                if decision.get("tool_ids"):
                    counts["prove"][author] += 1
        elif event_type in {_JUDGEMENT_EVENT, _HOST_JUDGEMENT_EVENT}:
            rows = payload.get("evidence_judgements")
            if isinstance(rows, (list, tuple)):
                for row in rows:
                    if isinstance(row, Mapping) and str(row.get("claim_id") or "").startswith(
                        "obligation:"
                    ) and not _is_lifecycle_supersession(row):
                        counts["verify"][
                            _actor(
                                row.get("decided_by"),
                                model_tokens=("model", "host_evidence_judge"),
                            )
                        ] += 1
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
        "unattributed": sum(counts["unattributed"] for counts in by_role.values()),
    }

    authors_by_obligation: dict[str, list[str]] = {}
    for event in recorded:
        if str(getattr(event, "event_type", "") or "") not in {
            _JUDGEMENT_EVENT,
            _HOST_JUDGEMENT_EVENT,
        }:
            continue
        rows = _payload(event).get("evidence_judgements")
        if not isinstance(rows, (list, tuple)):
            continue
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            claim_id = str(row.get("claim_id") or "")
            if not claim_id.startswith("obligation:") or _is_lifecycle_supersession(row):
                continue
            authors_by_obligation.setdefault(claim_id, []).append(
                _actor(
                    row.get("decided_by"),
                    model_tokens=("model", "host_evidence_judge"),
                )
            )

    alarms = [
        f"{role}: the model decided nothing ({counts['platform']} platform decision(s))"
        for role, counts in by_role.items()
        if counts["model"] == 0 and counts["platform"] > 0
    ]
    unattributed = [
        f"{role}: {counts['unattributed']} decision(s) whose record does not name their author "
        "(the producer has to say who decided)"
        for role, counts in by_role.items()
        if counts["unattributed"]
    ]
    quiet = [
        role
        for role, counts in by_role.items()
        if not counts["model"] and not counts["platform"] and not counts["unattributed"]
    ]
    return {
        "model_route_decision_count": sum(outcomes.values()),
        "model_route_outcomes": outcomes,
        "model_route_decision_points": by_role,
        "model_participation_by_role": by_role,
        "model_proposal_present_count": outcomes["model"],
        "model_proposal_absent_count": outcomes["platform"],
        "model_proposal_unattributed_count": outcomes["unattributed"],
        "model_proposal_illegal_count": 0,
        "model_proposal_error_count": 0,
        "model_proposal_recovered_count": _recovered_after_platform(
            {key: tuple(value) for key, value in authors_by_obligation.items()}
        ),
        "model_route_alarms": alarms,
        "model_participation_unattributed": unattributed,
        "model_participation_roles_without_a_decision": quiet,
        "readable": (
            f"decisions={sum(outcomes.values())} model={outcomes['model']} "
            f"platform={outcomes['platform']} unattributed={outcomes['unattributed']}"
        ),
    }
