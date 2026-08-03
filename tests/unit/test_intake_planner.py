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
    OperatorIntakeAmendRequest,
    _execution_steps_for_start_phase,
    plan_operator_intake_amendment,
)


def test_execution_steps_form_full_plan_chain_for_default_start() -> None:
    steps = _execution_steps_for_start_phase("asset_discovery")
    assert [step.step_id for step in steps] == [
        "scope_confirmation",
        "passive_discovery",
        "dns_ownership",
        "web_surface",
        "safe_validation",
        "stage1_summary",
        "target_selection",
        "host_pentest",
        "report_recovery",
    ]
    assert steps[0].gate == "operator_scope_confirmation"
    assert steps[6].gate == "stage2_target_selection"
    assert steps[3].depends_on == ("dns_ownership",)


def test_execution_steps_trim_to_direct_host_entry() -> None:
    steps = _execution_steps_for_start_phase("host_pentest_direct_review")
    assert [step.step_id for step in steps] == [
        "target_selection",
        "host_pentest",
        "report_recovery",
    ]


def test_amendment_detects_new_scope_and_requires_confirmation() -> None:
    response = plan_operator_intake_amendment(
        OperatorIntakeAmendRequest(
            engagement_id="eng-1",
            message="再加一个目标 api.example.net 一起测",
        ),
        existing_roots=("example.com",),
    )
    assert response.amendment_kind == "scope_add"
    assert response.requires_confirmation is True
    assert response.confirmation_card is not None
    assert response.confirmation_card.action_type == "confirm_scope"
    assert "api.example.net" in response.summary


def test_amendment_without_targets_is_clarification_only() -> None:
    response = plan_operator_intake_amendment(
        OperatorIntakeAmendRequest(
            engagement_id="eng-1",
            message="请继续",
        ),
        existing_roots=("example.com",),
    )
    assert response.amendment_kind in {"clarification_only", "focus_shift"}
    assert response.requires_confirmation is False
