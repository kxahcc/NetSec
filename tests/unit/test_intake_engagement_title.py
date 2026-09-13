"""Intake-created engagements must carry a human-readable project name.

The Web composer never asks for a name and the console falls back to the
internal ``eng_...`` id when the scope title is blank, so the operator could not
tell two runs apart.  The plan now derives a non-empty title from the entry
point and the interpreted intent.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.operator_intake import (  # noqa: E402
    OperatorIntakeRequest,
    build_operator_intake_plan,
)


def _plan(message: str, **overrides: object):
    request = OperatorIntakeRequest(
        message=message,
        explicit_targets=("http://192.168.78.1:9100/login.php",),
        response_language="zh-CN",
        **overrides,
    )
    return build_operator_intake_plan(request)


def test_intake_derives_a_non_empty_project_title() -> None:
    plan = _plan("对授权 Web 目标做攻击面识别与漏洞验证")
    title = plan.engagement_request.title
    assert title.strip()
    # Names the entry point so two runs on different targets are distinguishable.
    assert "192.168.78.1:9100" in title
    # Never falls back to the internal identifier.
    assert not title.startswith("eng_")


def test_explicit_title_wins() -> None:
    plan = _plan("对授权 Web 目标做攻击面识别与漏洞验证", title="  验收 run 2026-09-13  ")
    assert plan.engagement_request.title == "验收 run 2026-09-13"


def test_derived_title_is_lab_neutral() -> None:
    plan = _plan("对授权 Web 目标做攻击面识别与漏洞验证")
    lowered = plan.engagement_request.title.lower()
    for marker in ("dvwa", "vulnpy", "vulnerabilities/"):
        assert marker not in lowered
