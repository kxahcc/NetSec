"""The participation reading asks who decided, per role (I1, C63).

It used to count *node-level route proposals*: at the methodology graph's conditional
branches the model was asked to name the next node.  That machinery is gone -- the
obligation graph's branches belong to the ledger -- so the reading was derived from a
branch *shape* that no longer decides anything, and on the live graph it reported
"decision points" nobody asked.

What the invariant asks is answerable from what the roles record: ``enumerate`` raises
hypotheses, ``decide`` picks the batch, ``prove`` plans the experiment, ``verify`` returns
the verdict.  Each of those answers says whether the model made the call or the platform
had to.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.model_participation import (  # noqa: E402
    ROLE_ORDER,
    collect_role_decisions,
    summarize_model_participation,
)


def _event(event_type: str, payload: dict) -> SimpleNamespace:
    return SimpleNamespace(event_type=event_type, event_id=f"evt-{event_type}", payload=payload)


def _stored(event: SimpleNamespace) -> SimpleNamespace:
    """The same event as the offline tools read it back: the body under an envelope."""

    return SimpleNamespace(
        event_type=event.event_type,
        event_id=event.event_id,
        payload={
            "schema_version": "v2.contracts/1",
            "event_id": event.event_id,
            "event_type": event.event_type,
            "payload": event.payload,
        },
    )


def _generation(metadata: dict) -> SimpleNamespace:
    return _event("agent_framework.graph_run", {"final_state": {"metadata": metadata}})


def _experiment(planned_by: str) -> SimpleNamespace:
    return _event(
        "agent_runtime.obligation_experiment",
        {
            "obligation_id": "obligation:web:endpoint:http://h/x::::sqli",
            "plan": {"planned_by": planned_by, "method": "GET", "url": "http://h/x"},
            "observation": {"ok": True, "status": 200},
        },
    )


def _verdict(obligation_id: str, decided_by: str) -> SimpleNamespace:
    return _event(
        "agent_runtime.evidence_judgement_recorded",
        {
            "evidence_judgements": [
                {"claim_id": obligation_id, "decided_by": decided_by, "status": "inconclusive"}
            ]
        },
    )


def test_every_role_reports_who_decided() -> None:
    events = (
        _generation(
            {
                "obligation_batch": {"decided_by": "model", "selected": ["obligation:a"]},
                "obligation_hypotheses": {"recorded": 3},
            }
        ),
        _experiment("model"),
        _experiment("model"),
        _verdict("obligation:a", "model"),
    )

    by_role = collect_role_decisions(events)

    assert set(by_role) == set(ROLE_ORDER)
    assert by_role["enumerate"]["model"] == 1  # one proposal round (which raised 3 hypotheses)
    assert by_role["decide"] == {"model": 1, "platform": 0, "unattributed": 0}
    assert by_role["prove"] == {"model": 2, "platform": 0, "unattributed": 0}
    assert by_role["verify"] == {"model": 1, "platform": 0, "unattributed": 0}
    summary = summarize_model_participation(events)
    assert summary["model_proposal_present_count"] == 5
    assert summary["model_proposal_absent_count"] == 0
    assert summary["model_route_alarms"] == []


def test_a_platform_fallback_is_a_named_gap_not_a_healthy_reading() -> None:
    """A role that never gets to decide has to say so, with the count that shows it."""

    events = (
        _generation(
            {
                "obligation_batch": {"decided_by": "fallback", "selected": ["obligation:a"]},
                "obligation_hypotheses": {"recorded": 0, "reason": "no_model_hook"},
            }
        ),
        _verdict("obligation:a", "platform"),
    )

    summary = summarize_model_participation(events)

    assert summary["model_proposal_present_count"] == 0
    assert summary["model_proposal_absent_count"] == 3  # hypotheses, batch, verdict
    assert summary["model_route_alarms"] == [
        "enumerate: the model decided nothing (1 platform decision(s))",
        "decide: the model decided nothing (1 platform decision(s))",
        "verify: the model decided nothing (1 platform decision(s))",
    ]
    # A role that never ran is not "the platform decided": it is a role with no decision
    # recorded, and it is named separately so the two cannot be confused.
    assert summary["model_participation_roles_without_a_decision"] == ["prove"]


def test_the_reading_does_not_depend_on_how_the_event_was_stored() -> None:
    """The live event and the same event read back from the database are one fact.

    Measured on the first full acceptance run: the tool read the stored events and
    reported ``decisions=35 present=0`` -- "the model decided nothing" -- while those same
    events carried the model's batch choices, plans and verdicts.  Only the envelope
    differed, so the reading has to unwrap it the way every other reader does.
    """

    events = (
        _generation(
            {
                "obligation_batch": {"decided_by": "model", "selected": ["obligation:a"]},
                "obligation_hypotheses": {"recorded": 2},
            }
        ),
        _event("agent_runtime.hypotheses_proposed", {"agent_hypotheses": [{"class": "sqli"}]}),
        _experiment("model"),
        _verdict("obligation:a", "model"),
    )
    stored = tuple(_stored(event) for event in events)

    live = summarize_model_participation(events)
    replayed = summarize_model_participation(stored)

    assert replayed == live
    assert live["model_proposal_present_count"] > 0
    assert live["model_proposal_absent_count"] == 0
    # The symptom the broken shape produced, pinned: a run whose decisions were all the
    # model's read as though the platform had made every one of them.
    assert live["model_route_alarms"] == []


def test_a_decision_is_counted_when_it_changes_not_once_per_generation() -> None:
    """Generations carry the state they ended on; carrying it again is not deciding again."""

    chosen = {"obligation_batch": {"decided_by": "model", "selected": ["obligation:a"]}}
    other = {"obligation_batch": {"decided_by": "fallback", "selected": ["obligation:b"]}}

    by_role = collect_role_decisions(
        (_generation(chosen), _generation(chosen), _generation(other), _generation(other))
    )

    assert by_role["decide"] == {"model": 1, "platform": 1, "unattributed": 0}


def test_a_batch_that_selected_nothing_is_not_a_platform_decision() -> None:
    """Nothing open is not an order the platform gave, and it must not read as one."""

    by_role = collect_role_decisions(
        (_generation({"obligation_batch": {"decided_by": "fallback", "selected": []}}),)
    )

    assert by_role["decide"] == {"model": 0, "platform": 0, "unattributed": 0}


def test_a_plan_whose_author_was_never_recorded_is_unattributed_not_platform() -> None:
    """The record that never said who planned it is a gap in the record, not a decision."""

    events = (_experiment(""), _experiment(""))

    summary = summarize_model_participation(events)

    assert summary["model_participation_by_role"]["prove"] == {
        "model": 0,
        "platform": 0,
        "unattributed": 2,
    }
    # And it is not reported as "the model decided nothing": nobody said who decided.
    assert summary["model_route_alarms"] == []
    assert summary["model_participation_unattributed"] == [
        "prove: 2 decision(s) whose record does not name their author "
        "(the producer has to say who decided)"
    ]


def test_a_retry_that_the_model_took_over_is_counted_as_recovery() -> None:
    """C62's payoff, per obligation: the platform recorded a gap, the model came back."""

    events = (
        _verdict("obligation:a", "platform"),
        _verdict("obligation:a", "model"),
        _verdict("obligation:b", "platform"),
    )

    summary = summarize_model_participation(events)

    assert summary["model_proposal_recovered_count"] == 1


def test_the_reading_does_not_double_count_a_report_snapshot() -> None:
    """A report embeds a copy of the run's state; those decisions are the run's, once."""

    generation = _generation({"obligation_batch": {"decided_by": "model", "selected": ["a"]}})
    snapshot = _event("report.draft_created", generation.payload)

    by_role = collect_role_decisions((generation, snapshot))

    # The batch is read from the *last* generation-shaped payload, so a snapshot copy is
    # the same one decision -- not two.
    assert by_role["decide"] == {"model": 1, "platform": 0, "unattributed": 0}


def test_host_decisions_are_attributed_to_their_model_author() -> None:
    events = (
        _event(
            "host.agent_turn.completed",
            {
                "last_decision": {
                    "decision": "execute_tools",
                    "decided_by": "model",
                    "hypothesis_update_count": 1,
                    "tool_ids": ["curl_http_probe"],
                }
            },
        ),
        _event(
            "host.evidence.judged",
            {
                "evidence_judgements": [
                    {
                        "claim_id": "obligation:host:1",
                        "decided_by": "host_evidence_judge",
                        "status": "accepted",
                    }
                ]
            },
        ),
    )

    by_role = collect_role_decisions(events)

    assert by_role["enumerate"]["model"] == 1
    assert by_role["decide"]["model"] == 1
    assert by_role["prove"]["model"] == 1
    assert by_role["verify"]["model"] == 1


def test_host_handoff_supersession_is_not_a_platform_verdict() -> None:
    events = (
        _event(
            "agent_runtime.evidence_judgement_recorded",
            {
                "evidence_judgements": [
                    {
                        "claim_id": "obligation:web:input:sqli_blind",
                        "decided_by": "platform",
                        "status": "not_attempted",
                        "reason": "superseded_by_host_target_loop",
                    }
                ]
            },
        ),
        _verdict("obligation:host:1", "host_evidence_judge"),
    )

    summary = summarize_model_participation(events)

    assert summary["model_participation_by_role"]["verify"] == {
        "model": 1,
        "platform": 0,
        "unattributed": 0,
    }
    assert summary["model_route_alarms"] == []
