"""A report's title and summary are platform facts, not something read out of prose.

``_report_with_full_markdown`` replaces a report's body with the writer's markdown.  It
used to also *derive* the document's ``title`` and ``executive_summary`` by scanning that
markdown: the last ``# `` line anywhere in the text won, and the first line that was not an
H1 became the summary.

The writer's body contains fenced shell blocks whose comment lines start with ``# ``.
Measured on engagement ``eng_accept_20260917_dvwa_full_r22``: the persisted deliverable
was titled ``响应头可见：Server: Apache/2.4.25 (Debian)…`` (an HTTP header line inside a
bash fence) and its executive summary was the literal string ``## 执行摘要``.

The platform already knows both facts -- the title comes from the scope snapshot's
project/mission name.  This guard keeps the prose from overwriting them.
"""

from __future__ import annotations

import inspect
import re
from pathlib import Path

from netsec_control_plane.app import _report_with_full_markdown
from netsec_control_plane.reporting import EngagementReportResponse

REPO_ROOT = Path(__file__).resolve().parents[2]
OWNER = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane" / "app.py"

#: The measured body shape: a fenced block whose comments look like headings.
_WRITER_BODY = """# Acceptance r22 (no profile) 测试报告

## 执行摘要

本次测试针对授权范围内的单一站点服务开展。

## 漏洞发现

复现命令：

```bash
curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X GET http://192.168.78.1:9100/login.php
  # 判定标记：HTTP/1.1 200 OK、响应含登录表单
  # 响应头可见：Server: Apache/2.4.25 (Debian)、Set-Cookie（值已脱敏）
```
"""


def _report() -> EngagementReportResponse:
    return EngagementReportResponse(
        engagement_id="eng_probe",
        report_level="project",
        report_kind="results",
        mission_id="",
        conversation_id="",
        report_id="rpt_probe",
        document_id="reportdoc_probe",
        generated_at="2026-09-19T00:00:00+00:00",
        response_language="zh-CN",
        title="Acceptance r22 (no profile) 测试报告",
        executive_summary="本次测试针对授权范围内的单一站点服务。",
        safety_boundary=(),
        source_sha256="0" * 64,
        markdown_sha256="",
        metrics={},
        sections=(),
        markdown="",
    )


def test_the_title_and_summary_are_not_read_out_of_the_writers_prose() -> None:
    report = _report()
    updated = _report_with_full_markdown(report, _WRITER_BODY)
    assert updated.title == report.title, (
        "the writer's prose renamed the document; the scope snapshot owns the title"
    )
    assert updated.executive_summary == report.executive_summary, (
        "a heading line inside the body became the executive summary"
    )
    assert updated.markdown == _WRITER_BODY, "the body must still be attached"
    assert updated.narrative == ""


def test_neither_field_follows_a_heading_inside_a_fenced_block() -> None:
    report = _report()
    hostile = (
        "```bash\n"
        "  # 响应头可见：Server: Apache/2.4.25 (Debian)\n"
        "```\n"
        "## 执行摘要\n"
        "prose\n"
    )
    updated = _report_with_full_markdown(report, hostile)
    assert updated.title == report.title
    assert "响应头可见" not in updated.title
    assert updated.executive_summary == report.executive_summary
    assert updated.executive_summary != "## 执行摘要"


def test_the_function_does_not_scan_the_body_for_a_title() -> None:
    """Non-vacuous: the buggy scan must not come back under another name."""

    source = inspect.getsource(_report_with_full_markdown)
    assert not re.search(r"startswith\(\"#", source), source
    assert ".splitlines()" not in source, source
    assert "markdown_sha256" in source
