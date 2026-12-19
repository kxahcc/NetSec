"""A report row prints the class label, not the token the ledger keys on.

Measured on the r30 report page (2026-09-22, real browser, zh-CN): the finding rows read
``类别/CWE：command_injection / CWE 未由模型声明`` and ``类别/CWE：login-interface`` while the
platform's own label table has carried 命令注入/远程代码执行 and 登录入口 all along, and the
console already names them through ``classLabel``.  One vocabulary, so the report and the
console cannot name the same class differently.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_control_plane.reporting import (  # noqa: E402
    ReportSection,
    _markdown_findings_blocks,
)


def _section(category: str) -> ReportSection:
    return ReportSection(
        section_id="findings",
        title="Findings",
        summary="",
        items=(
            {
                "title": "Command execution readback",
                "category": category,
                "risk_label": "高",
                "target": "http://dvwa.local/login.php",
            },
        ),
    )


def _lines(category: str, language: str) -> str:
    lines = _markdown_findings_blocks(_section(category), response_language=language)
    return "\n".join(lines)


def test_a_class_token_is_printed_as_its_label_in_chinese() -> None:
    text = _lines("command_injection", "zh-CN")
    assert "命令注入" in text, text
    assert "command_injection" not in text, "the ledger token reached the Chinese screen"


def test_a_hyphenated_class_token_is_printed_as_its_label() -> None:
    text = _lines("login-interface", "zh-CN")
    assert "登录入口" in text, text
    assert "login-interface" not in text, text


def test_a_token_that_is_not_a_class_says_unclassified() -> None:
    text = _lines("readme-md-6ac8aae8", "zh-CN")
    assert "未分类" in text, text
    assert "readme-md-6ac8aae8" not in text, text


def test_an_english_reader_does_not_get_the_underscore_token() -> None:
    text = _lines("command_injection", "en-US")
    assert "command_injection" not in text, text
    assert "command injection" in text, text


def test_a_label_the_row_already_carries_is_used_as_is() -> None:
    section = ReportSection(
        section_id="findings",
        title="Findings",
        summary="",
        items=(
            {
                "title": "The model's own title",
                "category": "command_injection",
                "category_label": "模型给的类别",
                "risk_label": "高",
            },
        ),
    )
    text = "\n".join(_markdown_findings_blocks(section, response_language="zh-CN"))
    assert "模型给的类别" in text, text
