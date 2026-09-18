"""The export routes must work for the report the operator is actually reading.

The old Markdown route refused anything that was not finalized ("Markdown export
requires a finalized report"), which is exactly the live report the console
displays -- so there was no raw export at all.  These tests pin the contract:
both exports answer for a live report, the CSV is a valid file even when nothing
was confirmed yet, and the filename/level is stated in the response headers.
"""

from __future__ import annotations

import sys
import re
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.report_export import FINDINGS_CSV_COLUMNS  # noqa: E402


def _client() -> TestClient:
    return TestClient(create_app())


def _seed(client: TestClient, eng_id: str) -> None:
    response = client.post(
        "/engagements",
        json={"engagement_id": eng_id, "root_domains": ["example.test"], "risk_mode": "manual_review"},
    )
    assert response.status_code == 200, response.text


def test_markdown_export_works_before_finalization() -> None:
    client = _client()
    eng_id = "eng-report-export-md"
    _seed(client, eng_id)
    response = client.get(f"/engagements/{eng_id}/report.md")
    assert response.status_code == 200, response.text
    assert response.text.strip(), "the export must never be an empty file"
    assert response.headers["content-type"].startswith("text/markdown")
    assert "attachment; filename=" in response.headers["content-disposition"]
    assert response.headers["x-netsec-report-lifecycle"]


def test_no_report_table_header_is_a_field_name() -> None:
    """A header is read by the operator: `snapshot_id` is the platform's schema, not a word.

    Measured on r22's report.md: 28 distinct snake_case headers (`snapshot_id`,
    `exposure_signals`, `credential_ref_count`, ...).  The label map in `reporting` turns a
    field into words.  The rule is "every header is a word the label map produces", not "no
    underscore": measuring the rendered report again on 2026-09-19 found **14 headers that are
    field names without an underscore** (`title`, `type`, `cdn`, `waf`, `claims`, `metric`,
    `observation`, `priority`, `recommendation`, `sample`, `units`, `detail`, `driver`,
    `endpoint`) which the underscore rule could not see.
    """

    from netsec_control_plane.reporting import REPORT_HEADER_WORDS, _FIELD_LABELS, _FIELD_LABELS_ZH

    client = _client()
    eng_id = "eng-report-export-headers"
    _seed(client, eng_id)
    divider = re.compile(r"^\|[\s\-:|]+\|$")

    def _headers(markdown: str) -> list[str]:
        lines = markdown.splitlines()
        found: list[str] = []
        for previous, line in zip(lines, lines[1:]):
            if previous.startswith("|") and divider.match(line):
                found.extend(cell.strip() for cell in previous.strip("|").split("|"))
        return found

    # Both documents, not just the results report: the audit report kept 31 field-name headers
    # (`llm_total_tokens`, `cached_prompt_tokens`, `snapshot_ok`, …) because this guard only ever
    # rendered the results one (measured 2026-09-19).
    for kind in ("results", "audit"):
        for language in ("en-US", "zh-CN"):
            headers = _headers(
                client.get(
                    f"/engagements/{eng_id}/report.md?language={language}&kind={kind}"
                ).text
            )
            assert headers, f"the report must render at least one table ({kind}/{language})"
            unknown = sorted({header for header in headers if header not in REPORT_HEADER_WORDS})
            assert unknown == [], (kind, language, unknown)

    # A Chinese report must not carry the English label map (measured 2026-09-19: it did).
    english_only = sorted(set(_FIELD_LABELS.values()) - set(_FIELD_LABELS_ZH.values()))
    assert english_only, "the two maps must differ, or this check is vacuous"
    for kind in ("results", "audit"):
        zh_headers = _headers(
            client.get(f"/engagements/{eng_id}/report.md?language=zh-CN&kind={kind}").text
        )
        assert [header for header in zh_headers if header in english_only] == [], kind


def test_evidence_is_cited_by_number_and_the_index_keeps_the_platform_reference() -> None:
    """One number space: a 90-character platform id belongs in the appendix, not in a sentence."""

    client = _client()
    eng_id = "eng-report-export-evidence"
    _seed(client, eng_id)
    text = client.get(f"/engagements/{eng_id}/report.md").text
    body, _, index = text.partition("## Evidence index")

    assert [match.group(0) for match in re.finditer(r"evidence_[a-z0-9_]+", body)] == [], (
        "a raw evidence id is still cited in the body"
    )
    # Nothing to cite in an empty engagement: the index appears only when the report cites
    # something, and then it names the platform id it numbered.
    if index:
        assert "Platform reference" in index


def test_csv_export_is_a_valid_file_with_no_confirmed_findings() -> None:
    client = _client()
    eng_id = "eng-report-export-csv"
    _seed(client, eng_id)
    response = client.get(f"/engagements/{eng_id}/report.csv")
    assert response.status_code == 200, response.text
    body = response.text
    assert body.startswith("\ufeff")
    assert "text/csv" in response.headers["content-type"]
    assert response.headers["x-netsec-findings-level"] == "confirmed"
    assert response.headers["x-netsec-findings-rows"] == "0"
    assert "-confirmed-" in response.headers["content-disposition"]
    assert response.headers["content-disposition"].endswith('.csv"')
    first_line = body.lstrip("\ufeff").splitlines()[0]
    assert first_line == ",".join(FINDINGS_CSV_COLUMNS)
    assert len(body.lstrip("\ufeff").splitlines()) == 1


def test_csv_export_level_is_selectable() -> None:
    client = _client()
    eng_id = "eng-report-export-level"
    _seed(client, eng_id)
    response = client.get(f"/engagements/{eng_id}/report.csv?level=all")
    assert response.status_code == 200, response.text
    assert response.headers["x-netsec-findings-level"] == "all"


def test_mission_scope_exports_are_registered() -> None:
    app = create_app()
    paths = {route.path for route in app.routes if getattr(route, "path", "")}
    assert "/missions/{mission_id}/report.md" in paths
    assert "/missions/{mission_id}/report.csv" in paths


def test_persisted_revision_keeps_its_structured_rows() -> None:
    """A frozen revision must carry the rows the exports and modules read.

    Persisted reports used to store markdown only, so `view=latest` (what the
    console exports) resolved to a snapshot with zero rows -- which is how a
    "confirmed findings CSV" ended up containing just a header.
    """

    client = _client()
    eng_id = "eng-report-export-snapshot"
    _seed(client, eng_id)
    draft = client.post(
        f"/engagements/{eng_id}/reports:draft",
        json={"actor_id": "operator", "response_language": "zh-CN"},
    )
    assert draft.status_code == 200, draft.text
    latest = client.get(f"/engagements/{eng_id}/report?language=zh-CN&view=latest").json()
    live = client.get(f"/engagements/{eng_id}/report?language=zh-CN&view=live").json()
    assert len(latest["sections"]) == len(live["sections"]) > 0
    assert latest["report_id"].startswith("reportdoc_")
    response = client.get(f"/engagements/{eng_id}/report.csv?language=zh-CN&view=latest")
    assert response.status_code == 200, response.text
    assert response.headers["x-netsec-export-source"] == "snapshot"
