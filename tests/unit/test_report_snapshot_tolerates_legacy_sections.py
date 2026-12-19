"""A stored report is readable after the model dropped a field older snapshots wrote.

`ReportSection.group` was removed as dead -- no producer assigned it -- while snapshots written
before that still carry it.  Because the model forbids extras, validating such a payload raised,
and that took down both the report page's fetch and the draft flow (measured 2026-09-22 on
r22/r25: `GET /report` and `POST /reports:draft` answered 500 with thirteen
`sections.N.group` errors).  The boundary drops the field now; this pins both halves: the old
shape fails the model on its own, and the reader makes it readable.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from pydantic import ValidationError  # noqa: E402

from netsec_control_plane.reporting import (  # noqa: E402
    EngagementReportResponse,
    readable_report_payload,
)


def _stored_payload() -> dict:
    """The shape a snapshot written before 2026-09-21 has."""

    return {
        "schema_version": "netsec.report/1",
        "engagement_id": "eng-legacy-1",
        "report_id": "reportdoc_legacy_1",
        "document_id": "reportdoc_legacy_1",
        "generated_at": "2026-09-17T04:27:48.720692Z",
        "title": "Results",
        "executive_summary": "text",
        "safety_boundary": ["text"],
        "source_sha256": "0" * 64,
        "markdown_sha256": "0" * 64,
        "markdown": "# Results",
        "metrics": {},
        "sections": [
            {"section_id": "summary", "title": "Summary", "summary": "text", "group": "report"},
            {"section_id": "scope", "title": "Scope", "summary": "text", "group": "report"},
        ],
    }


def test_the_old_shape_fails_the_model_on_its_own() -> None:
    """The counter-example: without the cast, the stored payload does not validate."""

    with pytest.raises(ValidationError):
        EngagementReportResponse.model_validate(_stored_payload())


def test_the_reader_makes_a_stored_snapshot_readable() -> None:
    payload = readable_report_payload(_stored_payload())
    report = EngagementReportResponse.model_validate(payload)
    assert report.report_id == "reportdoc_legacy_1"
    assert [section.section_id for section in report.sections] == ["summary", "scope"]


def test_the_cast_touches_nothing_else() -> None:
    """It drops one legacy key; every other field survives the cast."""

    payload = _stored_payload()
    payload["executive_summary"] = "kept"
    casted = readable_report_payload(payload)
    assert casted["executive_summary"] == "kept"
    assert all("group" not in section for section in casted["sections"])
    assert casted["report_id"] == "reportdoc_legacy_1"
