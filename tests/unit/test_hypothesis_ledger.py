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
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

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


def test_later_host_hypothesis_owns_a_reused_stage_local_id() -> None:
    stage_event = SimpleNamespace(
        event_type="agent_runtime.tool_loop_turn_recorded",
        created_at="2026-01-01T00:00:00Z",
        event_id="ev-stage",
        payload={
            "hypotheses": [
                {
                    "id": "H-03",
                    "claim": "stage context",
                    "target": "http://h/help.php",
                    "claim_class": "path_traversal",
                }
            ]
        },
    )
    host_event = SimpleNamespace(
        event_type="host.agent_turn.completed",
        created_at="2026-01-01T00:01:00Z",
        event_id="ev-host",
        payload={
            "hypotheses": [
                {
                    "id": "H-03",
                    "claim": "host file read",
                    "target": "http://h/fi/",
                    "claim_class": "path_traversal",
                    "status": "testing",
                }
            ]
        },
    )

    ledger = ledger_from_events((stage_event, host_event))

    assert ledger.records["H-03"].target_binding == "http://h/fi/"
    assert ledger.records["H-03"].status == "testing"


def test_accepted_host_judgement_outranks_unrelated_not_attempted_web_rows() -> None:
    hypothesis = {
        "id": "H-02",
        "claim": "default credentials establish a session",
        "target": "http://h/login.php",
        "claim_class": "auth_surface",
    }
    host_judgement = SimpleNamespace(
        records={
            "obligation:hypothesis:H-02": SimpleNamespace(
                claim_id="obligation:hypothesis:H-02",
                claim_class="auth_surface",
                target="http://h/login.php",
                status="accepted",
                reason="authenticated response read back",
            ),
            "obligation:web:input:login:H-02": SimpleNamespace(
                claim_id="obligation:web:input:login:H-02",
                claim_class="auth_surface",
                target="http://h/login.php",
                status="not_attempted",
                reason="handed to Host",
            ),
        }
    )

    ledger = ledger_from_events((_turn([hypothesis]),), judgement_ledger=host_judgement)

    assert ledger.records["H-02"].status == "confirmed"
    assert ledger.records["H-02"].matched_claim_id == "obligation:hypothesis:H-02"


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


def test_host_claim_class_confirms_the_matching_hypothesis() -> None:
    host_hypothesis = {
        **HYPOTHESIS,
        "class": "",
        "claim_class": "sqli",
    }

    ledger = ledger_from_events(
        (_turn([host_hypothesis]),),
        judgement_ledger=_judgement(claim_id="c-host", status="accepted"),
    )
    summary = summarize(ledger)

    assert ledger.records["hyp-1"].claim_class == "sqli"
    assert summary["hypotheses_confirmed_count"] == 1
    assert summary["hypotheses_open_count"] == 0


def test_obligation_hypothesis_id_prevents_same_class_cross_matching() -> None:
    quoted = {
        **HYPOTHESIS,
        "hypothesis_id": "hyp-quoted",
        "class": "",
        "claim_class": "sqli",
    }
    union = {
        **HYPOTHESIS,
        "hypothesis_id": "hyp-union",
        "class": "",
        "claim_class": "sqli",
    }
    accepted = SimpleNamespace(
        claim_id="obligation:hypothesis:hyp-quoted",
        claim_class="sqli",
        target="http://h/item?id=1",
        status="accepted",
        reason="quoted literal escaped",
    )
    refuted = SimpleNamespace(
        claim_id="obligation:hypothesis:hyp-union",
        claim_class="sqli",
        target="http://h/item?id=1",
        status="refuted",
        reason="the parameter is quoted",
    )
    judgement = SimpleNamespace(
        records={accepted.claim_id: accepted, refuted.claim_id: refuted}
    )

    ledger = ledger_from_events(
        (_turn([quoted, union]),),
        judgement_ledger=judgement,
    )

    assert ledger.records["hyp-quoted"].status == "confirmed"
    assert ledger.records["hyp-union"].status == "refuted"
    assert ledger.records["hyp-union"].reason == "the parameter is quoted"


def test_a_refuted_judgement_refutes_it_with_the_reason() -> None:
    ledger = ledger_from_events(
        (_turn([HYPOTHESIS]),),
        judgement_ledger=_judgement(claim_id="c2", status="refuted", reason="parameter is numeric"),
    )

    record = ledger.records["hyp-1"]
    assert record.status == "refuted"
    assert record.reason == "parameter is numeric"


def test_not_attempted_is_terminal_not_still_testing() -> None:
    ledger = ledger_from_events(
        (_turn([HYPOTHESIS]),),
        judgement_ledger=_judgement(
            claim_id="c-not-attempted",
            status="not_attempted",
            reason="scope omitted this unit",
        ),
    )
    summary = summarize(ledger)

    assert ledger.records["hyp-1"].status == "not_attempted"
    assert summary["hypotheses_open_count"] == 0
    assert summary["hypotheses_not_attempted_count"] == 1
    assert summary["hypotheses_unresolved_count"] == 1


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


def test_judgement_class_aliases_close_the_canonical_hypothesis() -> None:
    command = {
        **HYPOTHESIS,
        "hypothesis_id": "hyp-command",
        "class": "command_injection",
    }
    xss = {
        **HYPOTHESIS,
        "hypothesis_id": "hyp-xss",
        "class": "xss",
    }
    judgement = SimpleNamespace(
        records={
            "obligation:hypothesis:hyp-command": SimpleNamespace(
                claim_id="obligation:hypothesis:hyp-command",
                claim_class="os_command_injection",
                target="http://h/item?id=1",
                status="accepted",
                reason="command result read back",
            ),
            "obligation:hypothesis:hyp-xss": SimpleNamespace(
                claim_id="obligation:hypothesis:hyp-xss",
                claim_class="reflected_xss",
                target="http://h/item?id=1",
                status="accepted",
                reason="literal script reflection",
            ),
        }
    )

    ledger = ledger_from_events(
        (_turn([command, xss]),),
        judgement_ledger=judgement,
    )

    assert ledger.records["hyp-command"].status == "confirmed"
    assert ledger.records["hyp-xss"].status == "confirmed"


def test_the_same_hypothesis_restated_stays_one_row() -> None:
    ledger = ledger_from_events((_turn([HYPOTHESIS]), _turn([HYPOTHESIS])))

    assert len(ledger.records) == 1


def test_a_hypothesis_without_criteria_is_counted() -> None:
    bare = {k: v for k, v in HYPOTHESIS.items() if k != "evidence_criteria"}
    summary = summarize(ledger_from_events((_turn([bare]),)))

    assert summary["hypotheses_without_evidence_criteria_count"] == 1
