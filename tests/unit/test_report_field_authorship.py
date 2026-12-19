"""Every content field of a finding row is the model's text, or says it is missing.

The report used to fill five columns from platform tables -- the CWE for a class, a
CVSS vector per class, a per-class impact paragraph and a per-class remediation
paragraph -- and to hide the miss behind the word "unknown".  The reading the user
rejected was a delivery document written in internal vocabulary: "unknown CWE", the
class token standing in for a category, and a rating nobody had stated.

I6.1 puts the content back with the model: the row publishes what the judge wrote, and
a field the judge left out is published *as missing* rather than invented.  These tests
pin the row and the rendered block, and ``summarize_report_field_authorship`` makes the
authorship of every content field a readable number.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import reporting  # noqa: E402
from netsec_control_plane.reporting import (  # noqa: E402
    ReportSection,
    _canonical_domain_finding_rows,
    _recorded_input_points,
    _host_finding_row,
    _markdown_findings_blocks,
    summarize_report_field_authorship,
)


def test_recorded_input_points_filter_polluted_names() -> None:
    event = SimpleNamespace(
        event_type="web_surface.assessed",
        payload={
            "input_points": [
                {
                    "endpoint": "http://target.test/item",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                },
                {
                    "endpoint": "http://target.test/item",
                    "method": "GET",
                    "location": "query",
                    "name": "...[truncated]\nHTTP/1.1 200 OK",
                },
            ]
        },
    )

    rows = _recorded_input_points((event,))

    assert [row["name"] for row in rows] == ["id"]


def _host_row(**overrides: object) -> dict:
    row = {
        "finding_id": "finding-1",
        "title": "SQL injection in the id parameter",
        "category": "sqli",
        "target": "http://target/item",
        "param": "id",
        "method": "GET",
        "proof_refs": ["l4_control/proof-1"],
        "evidence_refs": ["ev_tool_1"],
        "summary": "Union-based readback of the users table.",
    }
    row.update(overrides)
    return row


def test_the_row_publishes_the_cwe_the_model_stated() -> None:
    stated = _host_finding_row(_host_row(cwe="CWE-89"), "zh-CN")
    assert stated["cwe"] == "CWE-89"

    # No class table stands behind the column any more: a row the model did not map
    # stays empty, so the renderer (and the reader) can say so out loud.
    unstated = _host_finding_row(_host_row(), "zh-CN")
    assert unstated["cwe"] == ""


def test_the_row_publishes_the_models_rating_not_a_class_baseline() -> None:
    stated = _host_finding_row(
        _host_row(
            risk_level="high",
            cvss={
                "score": 9.8,
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
        ),
        "zh-CN",
    )
    assert stated["cvss_score"] == 9.8
    assert stated["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    # The class alone used to be enough to print 7.5; now it prints nothing.
    unstated = _host_finding_row(_host_row(), "zh-CN")
    assert unstated["cvss_score"] is None
    assert unstated["cvss_vector"] == ""


def test_combined_cvss_text_keeps_both_score_and_vector() -> None:
    row = _host_finding_row(
        _host_row(
            risk_level="high",
            cvss="7.1 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N)",
        ),
        "zh-CN",
    )

    assert row["cvss_score"] == 7.1
    assert row["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"


def test_the_row_publishes_the_models_impact_and_remediation() -> None:
    stated = _host_finding_row(
        _host_row(
            impact="An attacker reads any row.", remediation="Use bound parameters."
        ),
        "zh-CN",
    )
    assert stated["impact"] == "An attacker reads any row."
    assert stated["remediation"] == "Use bound parameters."

    unstated = _host_finding_row(_host_row(), "zh-CN")
    assert unstated["impact"] == ""
    assert unstated["remediation"] == ""


def test_host_obligation_report_fields_survive_into_the_finding_row() -> None:
    event = SimpleNamespace(
        event_type="host.session.finished",
        payload={
            "obligations": [
                {
                    "id": "obligation:hyp-1",
                    "source_hypothesis_id": "hyp-1",
                    "status": "accepted",
                    "target": "http://target/item",
                    "method": "POST",
                    "parameter": "item",
                    "report_fields": {
                        "title": "SQL injection in id",
                        "description": "A boolean differential proves the input reaches SQL.",
                        "cwe": "CWE-89",
                        "risk_level": "high",
                        "cvss": {
                            "score": 8.1,
                            "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                        },
                        "impact": "Authenticated users can read database rows.",
                        "poc": "GET /item?id=1%27 HTTP/1.1",
                        "repro": "Replay the baseline and candidate requests with the same session.",
                        "remediation": "Use parameterized queries.",
                    },
                }
            ]
        },
    )
    finding = {
        **_host_row(
            finding_id="obligation:hyp-1",
            category="sqli",
            risk_level="",
        ),
        **event.payload["obligations"][0]["report_fields"],
        "claim_class": "sqli",
        "target": "http://target/item",
        "method": "POST",
        "parameter": "item",
    }
    rows = _canonical_domain_finding_rows((finding,))

    published = _host_finding_row(rows[0], "zh-CN")

    assert published["title"] == "SQL injection in id"
    assert published["risk_level"] == "high"
    assert published["cwe"] == "CWE-89"
    assert published["cvss_score"] == 8.1
    assert published["impact"].startswith("Authenticated users")
    assert published["poc"] == "GET /item?id=1%27 HTTP/1.1"
    assert published["remediation"] == "Use parameterized queries."
    assert published["method"] == "POST"
    assert published["param"] == "item"


def test_protocol_detail_does_not_erase_the_models_description() -> None:
    description = (
        "The /config/ directory serves config.inc.php.bak as static text "
        "(HTTP 200, Content-Type: application/x-trash, Last-Modified today). "
        "Because .bak is not mapped to the PHP handler, Apache returns the source verbatim."
    )

    published = _host_finding_row(
        _host_row(description=description),
        "zh-CN",
    )

    assert published["description"]
    assert "config.inc.php.bak" in published["description"]
    assert "Apache returns the source verbatim" in published["description"]
    assert "Content-Type:" not in published["description"]
    assert "HTTP 200" not in published["description"]


def test_empty_description_gets_a_safe_reader_facing_fallback() -> None:
    published = _host_finding_row(
        _host_row(description="HTTP/1.1 200 OK\nContent-Type: text/html"),
        "zh-CN",
    )

    assert published["description"]
    assert "http/1.1" not in published["description"].lower()
    assert "content-type:" not in published["description"].lower()


def test_the_rendered_block_says_a_field_is_unstated_instead_of_inventing_it() -> None:
    section = ReportSection(
        section_id="vulnerability_findings",
        title="Vulnerability findings",
        summary="",
        items=(_host_finding_row(_host_row(cwe="CWE-89", risk_level="high"), "zh-CN"),),
    )
    rendered = "\n".join(_markdown_findings_blocks(section, response_language="zh-CN"))
    assert "CWE-89" in rendered
    assert "未由模型声明" in rendered


def test_authorship_of_every_content_field_is_counted() -> None:
    stated = _host_finding_row(
        _host_row(
            cwe="CWE-89",
            risk_level="high",
            impact="An attacker reads any row.",
            remediation="Use bound parameters.",
            cvss={
                "score": 9.8,
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
        ),
        "zh-CN",
    )
    silent = _host_finding_row(
        _host_row(finding_id="finding-2", cwe="", risk_level=""), "zh-CN"
    )
    readout = summarize_report_field_authorship((stated, silent))

    assert readout["report_fields_from_platform_count"] == 0
    assert readout["cwe"]["model"] == 1 and readout["cwe"]["unstated"] == 1
    assert readout["cvss"]["model"] == 1 and readout["cvss"]["unstated"] == 1
    assert readout["impact"]["model"] == 1 and readout["impact"]["unstated"] == 1
    assert (
        readout["remediation"]["model"] == 1 and readout["remediation"]["unstated"] == 1
    )
    assert readout["severity"]["model"] == 1 and readout["severity"]["unstated"] == 1


def test_the_shipped_metric_reports_the_same_authorship() -> None:
    """The readout must reach the report metrics, not only the helper."""

    import inspect

    source = inspect.getsource(reporting.build_engagement_report)
    assert "summarize_report_field_authorship" in source
    assert "report_field_authored_by" in source
    assert "report_fields_from_platform_count" in source
