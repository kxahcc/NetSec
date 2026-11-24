"""Report/ledger consistency readings (ledger R10).

The two sets are not forced equal yet; the point of the readings is that the
remaining differences are named instead of invisible.
"""

from __future__ import annotations

from netsec_control_plane.reporting import report_ledger_consistency
from netsec_control_plane.reporting import (
    _verification_consistency_section,
    _writer_coverage_readings,
)


def test_matching_row_and_claim_is_consistent() -> None:
    metrics = report_ledger_consistency(
        confirmed_rows=[{"ledger_claim_id": "claim-1", "finding_id": "f1"}],
        accepted_finding_claim_ids={"claim-1"},
    )
    assert metrics["report_ledger_consistent"] is True
    assert metrics["report_ledger_unmatched_row_count"] == 0
    assert metrics["report_ledger_ledger_only_claim_count"] == 0


def test_row_without_a_ledger_record_is_named() -> None:
    metrics = report_ledger_consistency(
        confirmed_rows=[{"ledger_claim_id": "", "finding_id": "legacy-row"}],
        accepted_finding_claim_ids=set(),
    )
    assert metrics["report_ledger_consistent"] is False
    assert metrics["report_ledger_unmatched_row_count"] == 1
    assert metrics["report_ledger_unmatched_claim_ids"] == "legacy-row"


def test_ledger_only_claims_are_named() -> None:
    metrics = report_ledger_consistency(
        confirmed_rows=[],
        accepted_finding_claim_ids={"claim-a", "claim-b"},
    )
    assert metrics["report_ledger_consistent"] is False
    assert metrics["report_ledger_ledger_only_claim_count"] == 2
    assert metrics["report_ledger_ledger_only_claim_ids"] == "claim-a, claim-b"


def test_consistency_section_states_the_difference() -> None:
    """Review 07: the report itself must carry the consistency statement, in
    both languages, and must not silently present one total."""

    inconsistent = report_ledger_consistency(
        confirmed_rows=[{"ledger_claim_id": "", "finding_id": "legacy"}],
        accepted_finding_claim_ids={"claim-a"},
    )
    section = _verification_consistency_section(inconsistent, response_language="zh-CN")
    assert section.section_id == "verification_consistency"
    assert "尚不一致" in section.summary
    assert "观测" in section.summary

    consistent = report_ledger_consistency(
        confirmed_rows=[{"ledger_claim_id": "claim-a"}],
        accepted_finding_claim_ids={"claim-a"},
    )
    ok_section = _verification_consistency_section(consistent, response_language="en-US")
    assert "they agree" in ok_section.summary


def test_host_report_snapshot_is_the_single_report_finding_authority() -> None:
    finding = {
        "finding_id": "finding-canonical",
        "title": "Canonical finding",
        "target": "http://target.test/item",
        "claim_class": "sqli",
    }
    event = {
        "event_type": "host.session.finished",
        "payload": {
            "obligations": [{"id": "obligation-1", "status": "accepted"}],
            "terminal_status": "completed",
            "domain_ledger": {
                "finding_count": 9,
                "coverage_debt_count": 99,
            },
            # This legacy collection intentionally disagrees.  A canonical
            # snapshot must win without merging either list.
            "domain_findings": [finding, {**finding, "finding_id": "legacy"}],
            "report_snapshot": {
                "host_run_id": "host-1",
                "counts": {
                    "finding_count": 1,
                    "confirmed_finding_count": 1,
                    "coverage_debt_count": 4,
                    "coverage_complete": False,
                    "accepted_verdict_without_finding_count": 0,
                    "finding_without_accepted_verdict_count": 0,
                    "finding_contract_debt_count": 0,
                },
                "findings": [finding],
                "verdicts": [],
                "coverage_debt": [],
            },
        },
    }

    readings = _writer_coverage_readings(ledger=None, events=(event,))

    assert readings["domain_finding_count"] == 1
    assert readings["domain_coverage_debt_count"] == 4
    assert readings["domain_findings"] == (finding,)
    assert readings["host_report_snapshot"]["host_run_id"] == "host-1"


def test_nonterminal_verify_projection_keeps_the_canonical_finding_rows() -> None:
    finding = {
        "finding_id": "finding-live",
        "title": "Live canonical finding",
        "target": "http://target.test/item",
        "claim_class": "sqli",
    }
    verdict = {
        "verdict_id": "verdict-live",
        "status": "accepted",
        "claim_class": "sqli",
        "target": "http://target.test/item",
    }
    debt = {"debt_id": "debt-live", "kind": "proof", "reason": "still open"}
    event = {
        "event_type": "host.evidence.judged",
        "payload": {
            "obligations": [{"id": "obligation-live", "status": "accepted"}],
            "domain_ledger": {
                "finding_count": 1,
                "verdict_count": 1,
                "coverage_debt_count": 1,
            },
            # High-frequency events intentionally omit these arrays. The
            # compact report projection is the non-terminal canonical source.
            "domain_findings": [],
            "domain_verdicts": [],
            "coverage_debt": [],
            "report_projection": {
                "host_run_id": "host-live",
                "counts": {
                    "finding_count": 1,
                    "confirmed_finding_count": 1,
                    "verdict_count": 1,
                    "coverage_debt_count": 1,
                    "coverage_complete": False,
                },
                "findings": [finding],
                "verdicts": [verdict],
                "coverage_debt": [debt],
            },
        },
    }

    readings = _writer_coverage_readings(ledger=None, events=(event,))

    assert readings["domain_finding_count"] == 1
    assert readings["domain_verdict_count"] == 1
    assert readings["domain_coverage_debt_count"] == 1
    assert readings["domain_findings"] == (finding,)
    assert readings["domain_verdicts"] == (verdict,)
    assert readings["domain_coverage_debt"] == (debt,)


def test_latest_workboard_event_does_not_erase_the_last_report_projection() -> None:
    """A later event with obligations is not always the last security projection.

    Host completion/failure events carry the latest scalar ledger counts but do
    not repeat the finding rows. Report generation must join the newest
    workboard event to the newest compatible projection rather than treating a
    missing projection on the final event as an empty ledger.
    """

    finding = {
        "finding_id": "finding-r161",
        "title": "Canonical finding retained across terminal bookkeeping",
        "target": "http://target.test/item",
        "claim_class": "sqli",
        "evidence_refs": ["ev-r161"],
    }
    projected = {
        "event_type": "host.evidence.judged",
        "payload": {
            "host_run_id": "host-r161",
            "obligations": [{"id": "obligation-r161", "status": "accepted"}],
            "domain_ledger": {"finding_count": 1, "verdict_count": 1},
            "report_projection": {
                "host_run_id": "host-r161",
                "counts": {
                    "finding_count": 1,
                    "confirmed_finding_count": 1,
                    "verdict_count": 1,
                    "coverage_debt_count": 0,
                },
                "findings": [finding],
                "verdicts": [],
                "coverage_debt": [],
            },
        },
    }
    terminal_bookkeeping = {
        "event_type": "host.agent_turn.completed",
        "payload": {
            "host_run_id": "host-r161",
            "obligations": [{"id": "obligation-r161", "status": "not_attempted"}],
            "domain_ledger": {
                "finding_count": 1,
                "verdict_count": 1,
                "coverage_debt_count": 3,
            },
            "domain_findings": [],
            "domain_verdicts": [],
            "coverage_debt": [],
        },
    }

    readings = _writer_coverage_readings(
        ledger=None,
        events=(projected, terminal_bookkeeping),
    )

    assert readings["domain_finding_count"] == 1
    assert readings["domain_coverage_debt_count"] == 0
    assert readings["host_settlement_debt_count"] == 0
    assert readings["domain_findings"] == (finding,)
    assert readings["host_report_snapshot"]["host_run_id"] == "host-r161"
