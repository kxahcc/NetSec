"""F5: the report's finding rows are written by the model, not assembled by rules.

The narrative got a self-check loop in F9, but the *rows* were still built from
platform tables: title from the raw claim, class from a label map, CWE from a
category table, severity from a baseline table.  r21's report therefore read
``ev tool 9674…`` / ``类别/CWE: upload`` -- internal ids and unmapped tokens
published as prose.  This is the row half: the writer model describes each finding
it was given, the platform only checks that the id it names is one it handed over,
and the platform's own labels stay as the fallback for rows the model did not
describe.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.report_self_check import (  # noqa: E402
    revise_report,
)


def _section(*items: dict) -> object:
    from netsec_control_plane.reporting import ReportSection  # noqa: PLC0415

    return ReportSection(
        section_id="findings",
        title="Findings",
        summary="",
        items=list(items),
    )


def test_the_cwe_column_is_the_models_own_mapping_not_a_platform_table() -> None:
    """I6.1 / F108: the report publishes the model's CWE, or says the model did not give
    one -- it never derives one from the class.

    The category table that used to fill this column was the reason a report could read
    "类别/CWE: upload" or "unknown": a platform guess presented as a finding's own
    mapping.  The judge now asks the model for the mapping inside the run (F109), so at
    render time the only honest options are the model's value or nothing.
    """

    from netsec_control_plane.reporting import _markdown_findings_blocks  # noqa: PLC0415

    stated = _markdown_findings_blocks(
        _section(
            {
                "title": "SQL injection in the id parameter",
                "category": "sqli",
                "cwe": "CWE-89",
                "risk_level": "high",
                "evidence_ids": ["ev_1"],
            }
        ),
        response_language="en-US",
    )
    assert any("CWE-89" in line for line in stated)

    unstated = _markdown_findings_blocks(
        _section(
            {
                "title": "SQL injection in the id parameter",
                "category": "sqli",
                "cwe": "",
                "risk_level": "high",
                "evidence_ids": ["ev_1"],
            }
        ),
        response_language="en-US",
    )
    joined = "\n".join(unstated)
    assert "CWE not stated by the model" in joined
    assert "CWE-89" not in joined, "the report derived a mapping the model never gave"
FINDINGS = (
    {
        "finding_id": "finding-1",
        "target": "http://h/vulnerabilities/sqli/?id=1",
        "method": "GET",
        "class_declared": "sqli",
        "cwe_declared": "CWE-89",
        "severity_declared": "high",
        "evidence_ids": ["ev_tool_1"],
    },
    {
        "finding_id": "finding-2",
        "target": "http://h/vulnerabilities/exec/",
        "method": "POST",
        "class_declared": "command_injection",
        "cwe_declared": "CWE-78",
        "severity_declared": "high",
        "evidence_ids": ["ev_tool_2"],
    },
)


def _facts() -> dict:
    return {
        "target_label": "eng-1",
        "confirmed_count": 2,
        "highest_risk": "high",
        "findings": FINDINGS,
    }


def _answer(paragraphs: list[dict], texts: list[dict]) -> str:
    return json.dumps({"paragraphs": paragraphs, "finding_texts": texts})


GOOD_PARAGRAPH = {"text": "两个确认发现均已绑定证据。", "fact_ids": ["F1"]}


def test_the_model_writes_each_finding_it_is_given() -> None:
    calls: list[str] = []

    def _model(prompt: str) -> str:
        calls.append(prompt)
        return _answer(
            [GOOD_PARAGRAPH],
            [
                {
                    "finding_id": "finding-1",
                    "title": "登录参数 SQL 注入",
                    "class": "SQL 注入",
                    "cwe": "CWE-89",
                    "severity": "high",
                    "description": "id 参数被拼接进查询，布尔对与时间盲注均可复现。",
                    "reproduction": "GET /vulnerabilities/sqli/?id=1' AND 1=1-- -",
                }
            ],
        )

    draft = revise_report(
        facts=_facts(),
        call_model=_model,
        response_language="zh-CN",
        report_kind="pentest",
    )
    assert len(calls) == 1, "a well-formed answer needs no revision"
    assert draft.finding_texts["finding-1"]["title"] == "登录参数 SQL 注入"
    assert draft.finding_texts["finding-1"]["class"] == "SQL 注入"
    assert draft.trace["finding_texts"] == 1
    # The ids the model must use have to be in the prompt it answered.
    assert "finding-1" in calls[0] and "finding-2" in calls[0]


def test_an_unknown_finding_id_is_rejected_then_dropped() -> None:
    calls: list[str] = []

    def _model(prompt: str) -> str:
        calls.append(prompt)
        return _answer(
            [GOOD_PARAGRAPH],
            [
                {
                    "finding_id": "finding-1",
                    "title": "real",
                    "class": "SQL 注入",
                    "severity": "high",
                },
                {
                    "finding_id": "finding-does-not-exist",
                    "title": "invented",
                    "class": "RCE",
                    "severity": "critical",
                },
            ],
        )

    draft = revise_report(
        facts=_facts(),
        call_model=_model,
        response_language="zh-CN",
        report_kind="pentest",
        max_revisions=1,
    )
    assert len(calls) == 2, "an unknown id must be fed back once"
    assert "finding-does-not-exist" in calls[1]
    # Still wrong after the bounded retry: the entry is dropped, not published.
    assert set(draft.finding_texts) == {"finding-1"}
    assert draft.trace["dropped_finding_texts"] == 1


def test_a_conflict_with_the_platform_baseline_is_re_asked_with_both_values() -> None:
    calls: list[str] = []

    def _model(prompt: str) -> str:
        calls.append(prompt)
        # The model claims finding-2 is "sqli" while the platform's baseline says
        # command_injection, and calls finding-1 "critical" where the baseline says
        # high.  Both are class/severity *tokens*, so both are contradictions.
        return _answer(
            [GOOD_PARAGRAPH],
            [
                {
                    "finding_id": "finding-1",
                    "title": "a",
                    "class": "SQL 注入",
                    "severity": "critical",
                },
                {"finding_id": "finding-2", "title": "b", "class": "sqli", "severity": "high"},
            ],
        )

    draft = revise_report(
        facts=_facts(),
        call_model=_model,
        response_language="zh-CN",
        report_kind="pentest",
        max_revisions=1,
    )
    assert len(calls) == 2, "a conflict is a question, not a verdict"
    retry = calls[1]
    assert "command_injection" in retry and "high" in retry, (
        "the re-ask must show the platform's own value next to the model's"
    )
    kinds = {row["kind"] for row in draft.trace["violations"]}
    assert {"class_conflict", "severity_conflict"} <= kinds, draft.trace["violations"]
    # The model saw both and still disagreed: its value is published, and the
    # disagreement is recorded rather than silently overridden.
    assert draft.finding_texts["finding-2"]["class"] == "sqli"
    assert draft.finding_texts["finding-1"]["severity"] == "critical"
    assert draft.trace["conflicts_accepted"] == 2


def test_a_display_language_class_is_not_a_conflict() -> None:
    """`SQL 注入` is how the row is *displayed*, not a competing class token."""

    def _model(_prompt: str) -> str:
        return _answer(
            [GOOD_PARAGRAPH],
            [{"finding_id": "finding-1", "title": "a", "class": "SQL 注入", "severity": "high"}],
        )

    draft = revise_report(
        facts=_facts(),
        call_model=_model,
        response_language="zh-CN",
        report_kind="pentest",
    )
    assert [row["kind"] for row in draft.trace["violations"]] == []
    assert draft.finding_texts["finding-1"]["class"] == "SQL 注入"


def test_rows_the_model_did_not_describe_are_left_alone() -> None:
    def _model(_prompt: str) -> str:
        return _answer(
            [GOOD_PARAGRAPH],
            [{"finding_id": "finding-1", "title": "only the first", "class": "SQL 注入"}],
        )

    draft = revise_report(
        facts=_facts(),
        call_model=_model,
        response_language="zh-CN",
        report_kind="pentest",
    )
    assert set(draft.finding_texts) == {"finding-1"}
    # finding-2 was never described -> it keeps the platform fallback, and the
    # gap is visible in the trace instead of being silently filled.
    assert draft.trace["findings_without_model_text"] == 1


def test_the_finding_ids_are_not_published_as_prose() -> None:
    """The id is the join key; the report text must not contain it."""

    from netsec_control_plane import reporting

    report = reporting.EngagementReportResponse.model_construct(
        sections=[
            reporting.ReportSection.model_construct(
                section_id="vulnerability_findings",
                title="Findings",
                summary="",
                items=[
                    {
                        "finding_id": "finding-1",
                        "title": "raw claim title",
                        "category": "sqli",
                        "category_label": "SQL 注入",
                        "cwe": "CWE-89",
                        "risk_level": "high",
                        "risk_label": "高",
                        "description": "baseline description",
                        "repro": "",
                        "evidence_ids": ["ev_tool_1"],
                        "status": "confirmed",
                    }
                ],
            )
        ]
    )
    updated, applied = reporting.apply_report_finding_texts(
        report,
        {
            "finding-1": {
                "title": "登录参数 SQL 注入",
                "class": "SQL 注入",
                "cwe": "CWE-89",
                "severity": "high",
                "description": "id 参数未参数化。",
                "reproduction": "GET /a?id=1'-- -",
            }
        },
    )
    row = updated.sections[0].items[0]
    assert isinstance(updated.sections, tuple)
    assert isinstance(updated.sections[0].items, tuple)
    assert row["title"] == "登录参数 SQL 注入"
    assert row["description"] == "id 参数未参数化。"
    assert row["repro"] == "GET /a?id=1'-- -"
    assert row["text_source"] == "model"
    # The join key is not display text, and the internals are untouched.
    assert "finding-1" not in json.dumps(
        {key: value for key, value in row.items() if key not in {"finding_id"}}, ensure_ascii=False
    )
    assert row["evidence_ids"] == ["ev_tool_1"] and row["status"] == "confirmed"
    assert applied == {"applied": 1, "unknown": 0, "conflicts": 0}


def test_the_model_text_is_actually_rendered_in_the_document() -> None:
    """Wiring is not delivery: the merged fields have to appear in the markdown."""

    from netsec_control_plane import reporting

    section = reporting.ReportSection.model_construct(
        section_id="vulnerability_findings",
        title="漏洞发现",
        summary="",
        items=[
            {
                "finding_id": "finding-1",
                "title": "登录参数 SQL 注入",
                "category": "sqli",
                "category_label": "SQL 注入",
                "cwe": "CWE-89",
                "risk_level": "high",
                "risk_label": "高",
                "description": "id 参数未参数化，布尔对可复现。",
                "impact": "可读取任意数据。",
                "repro": "GET /a?id=1'-- -",
                "evidence_ids": ["ev_tool_1"],
                "status": "confirmed",
                "verified": True,
            }
        ],
    )
    rendered = "\n".join(
        reporting._markdown_findings_blocks(section, response_language="zh-CN")
    )
    assert "登录参数 SQL 注入" in rendered
    assert "SQL 注入" in rendered and "CWE-89" in rendered
    assert "id 参数未参数化，布尔对可复现。" in rendered
    assert "GET /a?id=1'-- -" in rendered
