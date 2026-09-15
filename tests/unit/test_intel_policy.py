"""Intel provenance/approval policy (design review 06 §4.5).

Only an approved entry that this system or the operator produced may guide how
a test is performed; external data can at most produce a candidate.
"""

from __future__ import annotations

from netsec_control_plane.intel_policy import (
    SOURCE_EXTERNAL_API,
    SOURCE_RUN_GENERATED,
    SOURCE_USER_IMPORTED,
    can_be_methodology,
    can_produce_candidate,
    source_type_of,
    summarize_intel,
)


def test_source_type_is_derived_from_the_recorded_provenance() -> None:
    assert source_type_of({"source": "evidence_distill"}) == SOURCE_RUN_GENERATED
    assert source_type_of({"source": "operator_import"}) == SOURCE_USER_IMPORTED
    assert source_type_of({"source": "external_mcp:cve_intel"}) == SOURCE_EXTERNAL_API
    assert source_type_of({"source_type": "user_imported"}) == SOURCE_USER_IMPORTED


def test_only_approved_local_intel_may_be_methodology() -> None:
    assert can_be_methodology({"source": "evidence_distill", "status": "approved"}) is True
    assert can_be_methodology({"source": "operator_import", "status": "approved"}) is True
    assert can_be_methodology({"source": "evidence_distill", "status": "candidate"}) is False
    assert can_be_methodology({"source": "external_mcp", "status": "approved"}) is False
    # Legacy entries approved before provenance was recorded stay usable, but
    # the summary counts them so the gap is visible.
    assert can_be_methodology({"status": "approved"}) is True
    # External intel may still contribute a candidate.
    assert can_produce_candidate({"source": "external_mcp", "status": "approved"}) is True
    assert can_produce_candidate({"source": "external_mcp", "status": "rejected"}) is False


def test_summary_flags_methodology_violations() -> None:
    summary = summarize_intel(
        [
            {"entry_id": "a", "source": "evidence_distill", "status": "approved"},
            {"entry_id": "b", "source": "external_mcp", "status": "candidate"},
            {
                "entry_id": "c",
                "source": "external_mcp",
                "status": "candidate",
                "used_as_methodology": True,
            },
        ]
    )
    assert summary["entry_count"] == 3
    assert summary["methodology_eligible_count"] == 1
    assert summary["unapproved_methodology_violations"] == ["c"]
    assert summary["by_source_type"][SOURCE_EXTERNAL_API] == 2


def test_unknown_provenance_approvals_are_counted() -> None:
    summary = summarize_intel(
        [
            {"entry_id": "legacy", "status": "approved"},
            {"entry_id": "local", "source": "evidence_distill", "status": "approved"},
        ]
    )
    assert summary["unknown_provenance_approved_count"] == 1
    assert summary["methodology_eligible_count"] == 2
