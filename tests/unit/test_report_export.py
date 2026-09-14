"""Report exports: raw Markdown and the confirmed-findings CSV.

The operator's requirement is that deliverables exist as files, and that the
CSV carries *only* what was confirmed.  Two properties matter, and both are
pinned here:

* the export is derived from the report rows, so a file can never contradict
  the report the console shows (candidates and pure observations must not leak
  into the default CSV);
* the CSV is machine-readable: RFC4180 quoting, CRLF endings, a UTF-8 BOM and
  no comment preamble.
"""

from __future__ import annotations

import csv
import io
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.report_export import (  # noqa: E402
    FINDINGS_CSV_COLUMNS,
    export_filename,
    findings_csv,
    markdown_export,
    row_status,
)


def _row(**overrides) -> dict:
    row = {
        "finding_id": "finding-1",
        "title": "SQL injection on /search",
        "category": "sqli",
        "category_label": "SQL 注入",
        "cwe": "CWE-89",
        "risk_level": "high",
        "cvss_reference_score": 7.5,
        "cvss_reference_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "target": "http://app.test/search?id=1",
        "param": "id",
        "method": "GET",
        "verified": True,
        "provenance_label": "主机验证",
        "evidence_ids": ["evidence-1", "evidence-2"],
        "poc": "curl -sS 'http://app.test/search?id=1%27'",
        "test_command": "curl -sS ...",
        "remediation": "使用参数化查询",
        "description": "line one\nline two",
        "status": "confirmed",
    }
    row.update(overrides)
    return row


def _report(rows, *, markdown: str = "# Report\n\nbody\n") -> SimpleNamespace:
    findings = SimpleNamespace(section_id="vulnerability_findings", items=tuple(rows))
    return SimpleNamespace(
        engagement_id="eng-export",
        report_level="project",
        revision=3,
        lifecycle_status="draft",
        generated_at=datetime(2026, 9, 14, tzinfo=timezone.utc),
        markdown=markdown,
        sections=(findings,),
    )


def _parse(csv_text: str) -> list[dict[str, str]]:
    assert csv_text.startswith("\ufeff"), "CSV must carry a UTF-8 BOM for Excel"
    assert "\r\n" in csv_text, "CSV must use CRLF line endings"
    return list(csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff"))))


def test_csv_contains_only_confirmed_findings_by_default() -> None:
    report = _report(
        [
            _row(),
            _row(finding_id="finding-2", status="candidate", title="candidate"),
            _row(finding_id="finding-3", status="", evidence_ids=[], title="observation"),
            _row(finding_id="finding-4", status="", evidence_ids=["e9"], title="unrated"),
        ]
    )
    rows = _parse(findings_csv(report))
    assert [row["finding_id"] for row in rows] == ["finding-1"]
    assert list(rows[0].keys()) == list(FINDINGS_CSV_COLUMNS)


def test_candidate_and_all_levels_are_explicit() -> None:
    report = _report(
        [
            _row(),
            _row(finding_id="finding-2", status="candidate"),
            _row(finding_id="finding-3", status="", evidence_ids=[], title="observation"),
        ]
    )
    assert [row["finding_id"] for row in _parse(findings_csv(report, level="candidate"))] == [
        "finding-2"
    ]
    assert len(_parse(findings_csv(report, level="all"))) == 3


def test_row_status_matches_the_report_counting_rule() -> None:
    assert row_status({"status": "confirmed"}) == "confirmed"
    assert row_status({"status": "candidate"}) == "candidate"
    assert row_status({"evidence_ids": ["e1"]}) == "unrated"
    assert row_status({}) == "observation"


def test_csv_quotes_value_separators_and_keeps_poc_multiline() -> None:
    report = _report(
        [
            _row(
                title='XSS, "stored"',
                remediation="1) encode\n2) retest",
                poc="curl \\\n  -d 'a=1,b=2'\n",
            )
        ]
    )
    text = findings_csv(report)
    rows = _parse(text)
    row = rows[0]
    assert row["title"] == 'XSS, "stored"'
    # short fields are collapsed into one cell; the PoC keeps its line breaks
    assert row["remediation"] == "1) encode 2) retest"
    assert "\n" in row["poc"]
    assert row["evidence_count"] == "2"
    assert row["evidence_ids"] == "evidence-1;evidence-2"
    assert row["verified"] == "true"
    assert row["status"] == "confirmed"


def test_csv_without_findings_is_still_a_valid_file() -> None:
    text = findings_csv(_report([]))
    rows = _parse(text)
    assert rows == []
    assert text.strip().lstrip("\ufeff") == ",".join(FINDINGS_CSV_COLUMNS)


def test_markdown_export_prefers_the_report_and_falls_back_when_empty() -> None:
    assert markdown_export(_report([], markdown="# Real\n")) == "# Real\n"
    assert markdown_export(_report([], markdown="   "), fallback="# Fallback\n") == "# Fallback\n"
    assert markdown_export(_report([], markdown=""), fallback="") == ""


def test_export_filename_is_stable_and_descriptive() -> None:
    report = _report([])
    assert export_filename(report, extension="csv", level="confirmed") == (
        "eng-export-project-r3-draft-confirmed-20260914.csv"
    )
    assert export_filename(report, extension="md") == "eng-export-project-r3-draft-20260914.md"
