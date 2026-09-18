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
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.model_participation import (  # noqa: E402
    ROLE_ORDER,
    collect_role_decisions,
    summarize_model_participation,
)


def _event(event_type: str, payload: dict) -> SimpleNamespace:
    return SimpleNamespace(event_type=event_type, event_id=f"evt-{event_type}", payload=payload)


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
    assert by_role["decide"] == {"model": 1, "platform": 0}
    assert by_role["prove"] == {"model": 2, "platform": 0}
    assert by_role["verify"] == {"model": 1, "platform": 0}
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
                "obligation_hypotheses": {"recorded": 0, "reason": "no proposer configured"},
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
    assert by_role["decide"] == {"model": 1, "platform": 0}
