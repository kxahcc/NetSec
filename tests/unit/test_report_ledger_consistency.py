"""Report/ledger consistency readings (ledger R10).

The two sets are not forced equal yet; the point of the readings is that the
remaining differences are named instead of invisible.
"""

from __future__ import annotations

from netsec_control_plane.reporting import report_ledger_consistency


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
