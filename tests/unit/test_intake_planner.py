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
    OperatorIntakeRequest,
    _execution_steps_for_start_phase,
    _normalized_goal,
    build_operator_intake_plan,
    plan_operator_intake_amendment,
)
from netsec_legacy_v2_runtime.runner_helpers import l2_required_categories  # noqa: E402
from netsec_agent_framework.intake_router import _deterministic_route  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402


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


def test_explicit_target_clears_the_routers_extraction_blocker_and_keeps_language() -> None:
    plan = build_operator_intake_plan(
        OperatorIntakeRequest(
            message="Assess the explicitly supplied authorized lab target.",
            explicit_targets=("http://127.0.0.1:19100/",),
            preferred_start_phase="web_surface_assessment",
            response_language="zh-CN",
        )
    )

    assert plan.targets
    assert plan.blockers == ()
    assert plan.intake_route.blockers == ()
    assert plan.engagement_request.response_language == "zh-CN"


def test_explicit_direct_host_instruction_beats_negated_web_surface_words() -> None:
    route = _deterministic_route(
        "对 127.0.0.1:9100 直接进入 Host 会话，不运行 Stage1 Web surface lane。",
        preferred_start_phase="auto",
        backend="deterministic_fallback",
        prompt_fingerprint="",
        response_language="zh-CN",
    )

    assert route.recommended_start_phase == "host_pentest_direct_review"
    assert route.recommended_agent_role == "host_pentest"
    assert "explicit_direct_host_terms" in route.route_factors


def test_intake_message_becomes_scope_objective_for_direct_host() -> None:
    message = "对 127.0.0.1:9100 直接进入 Host 深测，只验证 CSRF，不测试其他漏洞类别。"

    plan = build_operator_intake_plan(
        OperatorIntakeRequest(
            message=message,
            response_language="zh-CN",
        )
    )

    assert plan.start_phase == "host_pentest_direct_review"
    assert plan.engagement_request.objectives == _normalized_goal(message)
    assert l2_required_categories(plan.engagement_request.objectives) == {"csrf"}


def test_explicit_objective_takes_precedence_over_message_goal() -> None:
    plan = build_operator_intake_plan(
        OperatorIntakeRequest(
            message="对 127.0.0.1:9100 直接进入 Host 深测。",
            objectives="Only validate CSRF. Do not test other vulnerability classes.",
            response_language="en-US",
        )
    )

    assert plan.engagement_request.objectives == (
        "Only validate CSRF. Do not test other vulnerability classes."
    )
    assert l2_required_categories(plan.engagement_request.objectives) == {"csrf"}


def test_generic_explicit_objective_does_not_erase_message_classes() -> None:
    message = (
        "覆盖 SQLi、命令注入、文件上传、文件包含、XSS、CSRF 等适用类别。"
    )
    plan = build_operator_intake_plan(
        OperatorIntakeRequest(
            message=message,
            objectives="完成授权目标的 Web 漏洞发现和证据验证。",
            response_language="zh-CN",
        )
    )

    assert plan.engagement_request.objectives == message
    assert l2_required_categories(plan.engagement_request.objectives) == {
        "sql_injection",
        "command_injection",
        "file_upload",
        "path_traversal",
        "xss",
        "csrf",
    }


def test_excluded_classes_do_not_become_required_categories() -> None:
    objectives = (
        "Prove SQL injection with traceable evidence. "
        "Authentication is only a prerequisite, not a vulnerability objective. "
        "Do not test XSS, CSRF, file upload, or other unrelated classes."
    )

    assert l2_required_categories(objectives) == {"sql_injection"}


def test_general_objective_does_not_create_a_fixed_vulnerability_checklist() -> None:
    assert (
        l2_required_categories(
            "Assess the approved target and exploit confirmed weaknesses."
        )
        == frozenset()
    )
    assert l2_required_categories("") == frozenset()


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
    assert "api.example.net" in response.new_roots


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


def test_amendment_with_explicit_stage_intent_is_phase_advance() -> None:
    response = plan_operator_intake_amendment(
        OperatorIntakeAmendRequest(
            engagement_id="eng-1",
            message="进入 host 深测",
        ),
        existing_roots=("example.com",),
        existing_goal="对 example.com 做授权外部入口测试",
    )
    assert response.amendment_kind == "phase_advance"
    assert response.requires_confirmation is True


def test_amendment_vague_continue_is_not_phase_advance() -> None:
    response = plan_operator_intake_amendment(
        OperatorIntakeAmendRequest(
            engagement_id="eng-1",
            message="继续",
        ),
        existing_roots=("example.com",),
        existing_goal="对 example.com 做授权外部入口测试",
    )
    assert response.amendment_kind in {"clarification_only", "focus_shift"}
    assert response.requires_confirmation is False


def test_append_scope_roots_extends_authorization_and_records_event() -> None:
    store = InMemoryControlPlaneStore()
    record = store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-1",
            root_domains=("example.com",),
            cidrs=(),
            asns=(),
            risk_mode="safe_mode",
        )
    )
    assert record.scope_snapshot.allowed_roots == ("example.com",)

    updated, event = store.append_scope_roots(
        "eng-1",
        ("api.example.net",),
        actor_id="operator",
        reason="operator_intake.amended approval",
    )
    assert updated.scope_snapshot.allowed_roots == ("example.com", "api.example.net")
    assert event.event_type == "scope.amended"
    assert event.payload["added_roots"] == ["api.example.net"]
