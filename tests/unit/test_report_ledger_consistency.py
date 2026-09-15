"""Report/ledger consistency readings (ledger R10).

The two sets are not forced equal yet; the point of the readings is that the
remaining differences are named instead of invisible.
"""

from __future__ import annotations

from netsec_control_plane.reporting import report_ledger_consistency
from netsec_control_plane.reporting import _verification_consistency_section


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
