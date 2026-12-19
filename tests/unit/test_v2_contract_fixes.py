from __future__ import annotations

"""Dynamic regression tests for the V2-C-6g contract/gate fixes.

These exercise the actual code paths (not just AST/compile checks) so the
fixes are verified to behave correctly at runtime.
"""

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    _FinalResponseState,
    _final_contract_present,
    _normalize_model_deferred_status,
    _normalize_worker_kind_contract,
)
from netsec_control_plane.gate_policy import decide_host_high_risk_gate  # noqa: E402


def _state(status: str = "completed") -> _FinalResponseState:
    return _FinalResponseState(
        status=status,
        summary="",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )


def test_select_skills_for_host_node_filters_by_branch() -> None:
    from netsec_control_plane.app_helpers import select_skills_for_host_node

    available = (
        SimpleNamespace(name="web_validation", description="Web injection validation", allowed_tools=("curl",)),
        SimpleNamespace(name="command_impact", description="Command and impact validation", allowed_tools=("tool_runtime",)),
        SimpleNamespace(name="service_recon", description="Service fingerprint and recon", allowed_tools=("nmap",)),
    )
    forced = (
        SimpleNamespace(name="web_validation", description="Web injection validation", allowed_tools=("curl",)),
        SimpleNamespace(name="command_impact", description="Command and impact validation", allowed_tools=("tool_runtime",)),
    )
    available_out, forced_out = select_skills_for_host_node("web_existence_validation", available, forced)
    assert [item.name for item in available_out] == ["web_validation"]
    assert [item.name for item in forced_out] == ["web_validation"]


def test_skill_body_preview_extracts_workflow_core_steps() -> None:
    from netsec_control_plane.app_helpers import _skill_body_preview

    body = (
        "# CAPTCHA Handling\n\n"
        "## When to Use\n- some case\n\n"
        "## Workflow\n### 1. Classify the wall\nRecord the exact type.\n\n"
        "### 2. Try non-interactive routes\nCall the underlying API.\n\n"
        "## When NOT to Use\n- never brute force\n"
    )
    preview = _skill_body_preview(body)
    assert "Workflow" in preview
    assert "Classify the wall" in preview
    assert "When to Use" not in preview
    assert "When NOT to Use" not in preview


def test_skill_body_preview_strips_frontmatter_and_truncates() -> None:
    from netsec_control_plane.app_helpers import _skill_body_preview

    raw = (
        "---\nname: foo\ndescription: frontmatter noise\n---\n"
        "# Foo\n\n## Intro\nOnly this section, no workflow heading.\n"
    )
    preview = _skill_body_preview(raw)
    assert "frontmatter noise" not in preview
    assert "Only this section" in preview

    truncated = _skill_body_preview("## Workflow\n" + "step " * 200, limit=40)
    assert truncated.endswith("[Skill body truncated; read the full content via the resource URI.]")


def test_attack_correlator_missing_paths_retries_not_degrade() -> None:
    state = _state("completed")
    _normalize_worker_kind_contract(
        state,
        worker_kind="attack_correlator",
        parsed={"summary": "text only, no JSON"},
        envelope={},
        task={},
    )
    assert state.status == "deferred"
    assert state.failure_attribution.get("category") == "structured_output_invalid"
    assert "attack_paths_contract_missing" in state.failure_attribution.get("blockers", ())


def test_attack_correlator_empty_paths_is_valid() -> None:
    state = _state("completed")
    _normalize_worker_kind_contract(
        state,
        worker_kind="attack_correlator",
        parsed={"attack_paths": []},
        envelope={},
        task={},
    )
    assert state.status == "completed"
    assert state.metadata.get("attack_paths_candidate") == []


def test_safe_validation_uses_validation_results_not_web_assessment() -> None:
    state = _state("completed")
    _normalize_worker_kind_contract(
        state,
        worker_kind="safe_validation",
        parsed={"validation_results": [{"verdict": "confirmed", "evidence_ref_ids": ["ev_1"]}]},
        envelope={},
        task={},
    )
    assert state.status == "completed"
    assert state.metadata.get("validation_results_candidate") == [{"verdict": "confirmed", "evidence_ref_ids": ["ev_1"]}]


def test_safe_validation_missing_results_retries() -> None:
    state = _state("completed")
    _normalize_worker_kind_contract(
        state,
        worker_kind="safe_validation",
        parsed={"web_assessment": {"web_surface": {}}},
        envelope={},
        task={},
    )
    assert state.status == "deferred"
    assert state.failure_attribution.get("category") == "structured_output_invalid"


def test_final_contract_present_keys_are_consistent() -> None:
    assert _final_contract_present({"attack_paths": []}, "attack_correlator") is True
    assert _final_contract_present({"validation_results": []}, "safe_validation") is True
    assert _final_contract_present({"web_assessment": {}}, "technology_waf") is True
    assert _final_contract_present({"review_verdict": {}}, "skill_reviewer") is True
    assert _final_contract_present({"summary": "text"}, "attack_correlator") is False


def test_open_mode_does_not_block_deferred_operator_requests() -> None:
    normalized = {"status": "deferred", "repair_actions": ["operator approval needed"]}
    result = _normalize_model_deferred_status(normalized, envelope={"risk_mode": "open_mode"})
    assert result["status"] != "blocked"


def test_manual_review_blocks_deferred_operator_requests() -> None:
    normalized = {"status": "deferred", "repair_actions": ["operator approval needed"]}
    result = _normalize_model_deferred_status(normalized, envelope={"risk_mode": "manual_review"})
    assert result["status"] == "blocked"
    assert result["blocker"] == "waiting_operator_input"


def test_open_mode_auto_approves_high_risk_gate() -> None:
    decision = decide_host_high_risk_gate(
        risk_mode="open_mode",
        has_command_primitive_refs=False,
        gate_approved=False,
    )
    assert decision.status == "completed"
    assert "host_high_risk_action" in decision.resolved_gate_ids


def test_manual_review_waits_for_operator_on_high_risk_gate() -> None:
    decision = decide_host_high_risk_gate(
        risk_mode="manual_review",
        has_command_primitive_refs=False,
        gate_approved=False,
    )
    assert decision.status == "waiting_user"
    assert decision.requires_user_confirmation is True


def test_safe_validation_falls_back_deterministically_after_retry_budget() -> None:
    state = _state("completed")
    _normalize_worker_kind_contract(
        state,
        worker_kind="safe_validation",
        parsed={"summary": "text only, no JSON"},
        envelope={},
        task={"metadata": {"contract_failure_count": 3}},
    )
    assert state.status == "completed"
    assert state.metadata.get("validation_results_degraded") is True


def test_attack_correlator_falls_back_deterministically_after_retry_budget() -> None:
    state = _state("completed")
    _normalize_worker_kind_contract(
        state,
        worker_kind="attack_correlator",
        parsed={"summary": "text only, no JSON"},
        envelope={},
        task={"metadata": {"contract_failure_count": 3}},
    )
    assert state.status == "completed"
    assert state.metadata.get("attack_paths_degraded") is True

def test_app_helpers_exports_derivation_helpers_via_all() -> None:
    import netsec_control_plane.app_helpers as helpers

    # app.py consumes these via 'from .app_helpers import *'; if they are
    # missing from __all__, host-stage state projection raises NameError.
    assert '_derive_web_access_refs_from_tool_evidence' in helpers.__all__
    assert '_derive_candidate_findings_from_web_surface' in helpers.__all__
