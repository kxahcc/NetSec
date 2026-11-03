"""Hypotheses have a lifecycle, and it is readable (F84).

The design says to keep competing hypotheses alive and prune them by evidence.
Nothing kept track: a hypothesis lived in one turn's metadata (and, at most, was
copied into the Stage-2 handoff), so "what did we propose and what became of it"
had no answer.  This projects a ledger from the recorded facts only.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.hypothesis_ledger import (  # noqa: E402
    ledger_from_events,
    summarize,
)


def _turn(hypotheses: list[dict]) -> SimpleNamespace:
    return SimpleNamespace(
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={"task_id": "t1", "metadata": {"agent_hypotheses": hypotheses}},
    )


def _judgement(
    *,
    claim_id: str,
    status: str,
    claim_class: str = "sqli",
    target: str = "http://h/item?id=1",
    reason: str = "",
) -> SimpleNamespace:
    record = SimpleNamespace(
        claim_id=claim_id,
        claim_class=claim_class,
        target=target,
        status=status,
        reason=reason,
    )
    return SimpleNamespace(records={claim_id: record})


HYPOTHESIS = {
    "hypothesis_id": "hyp-1",
    "claim": "the id parameter is injectable",
    "target_binding": "http://h/item?id=1",
    "class": "sqli",
    "evidence_criteria": ["boolean differential on the same request"],
    "evidence_level": "l4_hypothesis",
}


def test_a_proposed_hypothesis_is_open_and_counted() -> None:
    ledger = ledger_from_events((_turn([HYPOTHESIS]),))
    summary = summarize(ledger)

    assert summary["hypothesis_count"] == 1
    assert summary["hypotheses_proposed_count"] == 1
    assert summary["hypotheses_open_count"] == 1
    assert summary["hypotheses_closed_ratio"] == 0.0


def test_host_target_hypotheses_use_the_same_lifecycle_reader() -> None:
    event = SimpleNamespace(
        event_type="host.evidence.judged",
        payload={
            "hypotheses": [
                {
                    "id": "host-hyp-1",
                    "claim": "the id parameter is injectable",
                    "target": "http://h/item?id=1",
                    "claim_class": "sqli",
                    "evidence_criteria": ["backend row readback"],
                }
            ]
        },
    )

    summary = summarize(ledger_from_events((event,)))
    assert summary["hypothesis_count"] == 1
    assert summary["hypotheses_proposed_count"] == 1


def test_agent_owned_testing_status_is_not_downgraded_to_proposed() -> None:
    event = SimpleNamespace(
        event_type="host.agent_turn.completed",
        payload={
            "hypotheses": [
                {
                    **HYPOTHESIS,
                    "status": "testing",
                    "evidence_refs": ["ev-1"],
                }
            ]
        },
    )

    summary = summarize(ledger_from_events((event,)))

    assert summary["hypotheses_testing_count"] == 1
    assert summary["hypotheses_proposed_count"] == 0
    assert summary["hypotheses_never_tested_count"] == 0


def test_an_accepted_judgement_confirms_the_matching_hypothesis() -> None:
    ledger = ledger_from_events(
        (_turn([HYPOTHESIS]),),
        judgement_ledger=_judgement(claim_id="c1", status="accepted"),
    )
    summary = summarize(ledger)

    assert summary["hypotheses_confirmed_count"] == 1
    assert summary["hypotheses_open_count"] == 0
    assert summary["hypotheses_closed_ratio"] == 1.0


def test_a_refuted_judgement_refutes_it_with_the_reason() -> None:
    ledger = ledger_from_events(
        (_turn([HYPOTHESIS]),),
        judgement_ledger=_judgement(claim_id="c2", status="refuted", reason="parameter is numeric"),
    )

    record = ledger.records["hyp-1"]
    assert record.status == "refuted"
    assert record.reason == "parameter is numeric"


def test_a_different_class_or_target_does_not_close_it() -> None:
    other_class = ledger_from_events(
        (_turn([HYPOTHESIS]),),
        judgement_ledger=_judgement(claim_id="c3", status="accepted", claim_class="xss"),
    )
    other_target = ledger_from_events(
        (_turn([HYPOTHESIS]),),
        judgement_ledger=_judgement(claim_id="c4", status="accepted", target="http://elsewhere/"),
    )

    assert summarize(other_class)["hypotheses_open_count"] == 1
    assert summarize(other_target)["hypotheses_open_count"] == 1


def test_the_same_hypothesis_restated_stays_one_row() -> None:
    ledger = ledger_from_events((_turn([HYPOTHESIS]), _turn([HYPOTHESIS])))

    assert len(ledger.records) == 1


def test_a_hypothesis_without_criteria_is_counted() -> None:
    bare = {k: v for k, v in HYPOTHESIS.items() if k != "evidence_criteria"}
    summary = summarize(ledger_from_events((_turn([bare]),)))

    assert summary["hypotheses_without_evidence_criteria_count"] == 1
