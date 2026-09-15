"""Export consistency (review 07 P6): the four deliverables describe the same rows."""

from __future__ import annotations

from types import SimpleNamespace

from netsec_control_plane.report_export import export_consistency


def _report(*rows: dict) -> SimpleNamespace:
    return SimpleNamespace(
        sections=(
            SimpleNamespace(section_id="vulnerability_findings", items=tuple(rows)),
        )
    )


def test_exports_agree_with_the_findings_section() -> None:
    report = _report(
        {"finding_id": "f1", "status": "confirmed", "title": "a", "evidence_ids": ["ev1"]},
        {"finding_id": "f2", "status": "candidate", "title": "b"},
        {"finding_id": "obs1", "title": "technology fact"},
    )
    result = export_consistency(report)
    assert result["section_row_count"] == 3
    assert result["confirmed_row_count"] == 1
    assert result["all_csv_data_row_count"] == 3
    assert result["confirmed_csv_data_row_count"] == 1
    assert result["observation_row_count"] == 1
    assert result["consistent"] is True


def test_zero_finding_report_still_exports_consistently() -> None:
    """A report with no findings must not export a phantom header-only mismatch."""

    result = export_consistency(_report())
    assert result["section_row_count"] == 0
    assert result["confirmed_csv_data_row_count"] == 0
    assert result["consistent"] is True
