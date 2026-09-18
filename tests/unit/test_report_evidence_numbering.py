"""One evidence number space, published with the report (C.71b / C.70b follow-up).

Three readers used to number evidence independently: the dossier handed to the report
writer, the web evidence browser (both from ``collect_evidence_refs``), and the renderer
(``reporting._evidence_numbering``: the findings section's citation order).  Only the first
two agreed, so the same document could say "Evidence 3" in the prose the writer wrote and
mean a different entry in its own index -- measured 2026-09-19 on r22, where the report's
"Evidence 1..4" were web-explorer entries 24 / 17 / (absent) / 18.

The second half of this file pins the other defect that fix exposed: the token pattern
``evidence_[a-z0-9_]+`` also matches the platform's *vocabulary* -- ``evidence_ref_count``,
``evidence_judge``, ``evidence_synced`` -- so the audit report renamed its own column
headers to "Evidence 1" and published a three-row index of nothing.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane import reporting  # noqa: E402

REAL_ID = "ev_tool_3030b5b5d5aead57b4553999"
ASSESSMENT_ID = (
    "evidence_web_surface_bd2a3a17f3764badb8bfab0533a2ce45"
    "_asset_url_14a7685ad64a9cf7091f_httpx_a6b8b0d008b9"
)


def _report(*, number_map: dict[str, int], sections: tuple = ()) -> SimpleNamespace:
    return SimpleNamespace(
        evidence_number_map=number_map,
        response_language="en-US",
        sections=sections,
    )


def test_the_platforms_own_words_are_not_evidence_ids() -> None:
    text = "| sync_id | evidence_ref_count | host_run.evidence_synced | evidence_judge |"

    assert reporting._EVIDENCE_TOKEN_RE.findall(text) == []


def test_real_evidence_ids_are_still_recognised() -> None:
    assert reporting._EVIDENCE_TOKEN_RE.findall(f"see {REAL_ID}") == [REAL_ID]
    assert reporting._EVIDENCE_TOKEN_RE.findall(f"see {ASSESSMENT_ID}") == [ASSESSMENT_ID]


def test_an_audit_table_keeps_its_column_names() -> None:
    """The regression: these became ``Evidence 1..3`` and produced a fake index."""

    lines = [
        "| sync_id | evidence_ref_count | checkpoint_count |",
        "| --- | --- | --- |",
        "| evt_bf10 | host_run.evidence_synced | 2 |",
    ]
    report = _report(number_map={})

    rendered = "\n".join(reporting._with_evidence_index(list(lines), report))

    assert "evidence_ref_count" in rendered
    assert "host_run.evidence_synced" in rendered
    assert "Evidence 1" not in rendered
    assert "Evidence index" not in rendered


def test_the_document_uses_the_number_the_browser_and_the_writer_use() -> None:
    """A citation is numbered by the published map, not by where it appears in the text."""

    lines = ["A finding cites the request that proved it.", "", f"Raw id: {REAL_ID}"]
    report = _report(number_map={REAL_ID: 17})

    rendered = "\n".join(reporting._with_evidence_index(list(lines), report))

    assert "Evidence 17" in rendered
    assert f"`{REAL_ID}`" in rendered, "the platform identifier lives in the index"
    assert rendered.count("Evidence 17") == 2, rendered


def test_a_finding_is_numbered_from_the_published_map_too() -> None:
    """The findings block and the index must agree -- that was the original split."""

    section = reporting.ReportSection(
        section_id="vulnerability_findings",
        title="Confirmed findings",
        summary="",
        items=({"title": "SQL injection", "status": "confirmed", "evidence_ids": [REAL_ID]},),
    )
    lines = reporting._markdown_section(section, evidence_number_map={REAL_ID: 17})
    rendered = "\n".join(reporting._with_evidence_index(lines, _report(number_map={REAL_ID: 17})))

    assert "Evidence 17" in rendered
    # Not "Evidence 1" -- and not "Evidence 1" hiding inside "Evidence 17" either.
    assert re.search(r"Evidence 1(?!\d)", rendered) is None, rendered
