"""The model writes the narrative, so the platform has to verify it.

Mature agent reports do not trust the writer: a complete fact bundle goes in,
the output is checked against that bundle, and a deterministic rendering is the
safety net.  These tests pin the two checks added here:

* the completeness self-report (`<!-- coverage: confirmed=N candidate=M -->`)
  is required, so the writer cannot silently skip it;
* every row the report prints must actually appear in the prose -- matching on
  the normalised title, a shortened heading, or target+category together.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_control_plane.app import (  # noqa: E402
    _missing_report_rows,
    _report_writer_full_markdown,
)


def _row(title: str, *, target: str = "", category: str = "", verified: bool = True) -> dict:
    return {
        "title": title,
        "target": target,
        "category": category,
        "verified": verified,
    }


def test_missing_rows_matches_normalised_titles() -> None:
    rows = (
        _row("SQL injection on /search (id parameter)"),
        _row('XSS, "stored" on /guestbook'),
    )
    markdown = (
        "# Report\n\n"
        "### SQL injection on /search (id parameter)\n"
        "confirmed...\n\n"
        "### XSS stored on /guestbook\n"
    )
    assert _missing_report_rows(markdown, rows) == []


def test_missing_rows_reports_the_row_that_was_dropped() -> None:
    rows = (
        _row("Command injection on /exec (ip parameter)"),
        _row("Directory listing enabled on /files"),
    )
    markdown = "# Report\n\n### Command injection on /exec (ip parameter)\n"
    missing = _missing_report_rows(markdown, rows)
    assert missing == ["Directory listing enabled on /files"]


def test_missing_rows_accepts_target_plus_category_formulation() -> None:
    rows = (_row("Default credentials accepted", target="http://app.test/login.php", category="auth"),)
    markdown = "# Report\n\n登录接口 http://app.test/login.php 存在 auth 类问题。\n"
    assert _missing_report_rows(markdown, rows) == []


def test_missing_rows_ignores_rows_without_a_title() -> None:
    assert _missing_report_rows("# Report\n", ({"target": "http://app.test/"},)) == []


class _FakeProvider:
    """Returns the same markdown for every attempt, so the retry loop is visible."""

    def __init__(self, content: str) -> None:
        self.content = content
        self.calls = 0

    def chat(self, messages, temperature=0.1):  # noqa: ANN001 - mirrors the provider API
        self.calls += 1
        return SimpleNamespace(message={"content": self.content})


def _dossier() -> dict:
    return {
        "verified_findings": [
            {
                "title": "SQL injection on /search (id parameter)",
                "target": "http://app.test/search",
                "category": "sqli",
            }
        ],
        "candidate_findings": [],
        "observations": [
            {
                "observation": "Technology fingerprint: Apache HTTP Server 2.4.25",
                "target": "http://app.test/",
                "category": "technology",
            }
        ],
        "evidence_ids": [],
    }


_SECTIONS_ZH = (
    "# 演示项目 测试报告\n\n## 执行摘要\n完成。\n\n## 范围与授权\n范围。\n\n"
    "## 测试方法与限制\n方法。\n\n## 判定反馈\n无证明通道。\n\n"
    "## 攻击面观测\n| 观测 | 类别 | 目标 | 参数 | 说明 | 下一步 |\n| --- | --- | --- | --- | --- | --- |\n"
    "| Technology fingerprint: Apache HTTP Server 2.4.25 | technology | http://app.test/ |  | 指纹 | 需要时取实证 |\n\n"
    "## 漏洞发现\n### 已确认漏洞\n#### 1. SQL injection on /search (id parameter)\n- 目标：http://app.test/search\n\n"
    "## 修复建议汇总\n修复。\n\n"
)


def test_coverage_comment_is_required() -> None:
    provider = _FakeProvider(_SECTIONS_ZH)  # complete prose, no coverage comment
    with pytest.raises(ValueError) as excinfo:
        _report_writer_full_markdown(provider, _dossier(), "results", "zh-CN")
    assert "自报覆盖" in str(excinfo.value)
    assert provider.calls == 3, "the writer must be given the feedback retries"


def test_missing_row_is_fed_back_and_blocks_acceptance() -> None:
    prose_without_observation = _SECTIONS_ZH.replace(
        "| Technology fingerprint: Apache HTTP Server 2.4.25 | technology | http://app.test/ |  | 指纹 | 需要时取实证 |\n",
        "",
    )
    provider = _FakeProvider(
        prose_without_observation + "<!-- coverage: confirmed=1 candidate=0 -->\n"
    )
    with pytest.raises(ValueError) as excinfo:
        _report_writer_full_markdown(provider, _dossier(), "results", "zh-CN")
    assert "没有出现" in str(excinfo.value)


def test_complete_report_is_accepted() -> None:
    provider = _FakeProvider(
        _SECTIONS_ZH + "<!-- coverage: confirmed=1 candidate=0 -->\n"
    )
    markdown = _report_writer_full_markdown(provider, _dossier(), "results", "zh-CN")
    assert "SQL injection on /search" in markdown
    assert provider.calls == 1
