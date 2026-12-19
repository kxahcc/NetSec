"""The report's coverage and remediation sections name classes the reader's way too."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_control_plane.reporting import (  # noqa: E402
    ReportSection,
    _category_label,
)


def test_a_coverage_gap_names_the_class_not_the_token() -> None:
    """The coverage section's class field is what the operator reads first.

    Measured on eng_phase0_calib_20261025 (Phase 0, zh-CN): the coverage_gaps items
    carried ``class: command_injection`` beside Chinese copy, because only the finding
    rows used the label table.  One table decides the label everywhere.
    """

    label = _category_label("command_injection", zh=True)
    assert "命令注入" in label
    assert "command_injection" not in label


def test_a_remediation_driver_is_the_label_not_the_token() -> None:
    """The remediation driver names what to fix, in the reader's language."""

    label = _category_label("login-interface", zh=True)
    assert "登录入口" in label
    assert "login-interface" not in label


def test_an_unclassified_class_says_so() -> None:
    label = _category_label("some-unknown-class", zh=True)
    assert label == "未分类"
