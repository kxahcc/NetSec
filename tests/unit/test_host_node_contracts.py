from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.runner_helpers import (  # noqa: E402
    _FinalResponseState,
    _bind_l3_candidate_rows_to_sole_work_order,
    _node_output_contract,
    _node_output_contract_node_variant,
    _normalize_node_contract,
)


def test_node_contract_distinguishes_success_from_failure_attribution() -> None:
    contract = _node_output_contract(
        envelope={"node_id": "host_context_bootstrap"},
        task={"worker_kind": "host_pentest", "metadata": {}},
    )

    rule = contract["failure_attribution_rule"]
    assert "blocked, deferred, failed, or reports a measured stall" in rule
    assert "leave category empty" in rule


def test_l2_requires_authenticated_category_coverage() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "l2_hypothesis_generation",
        {"context_refs": {}},
        {},
    )

    assert "authenticated_surface_requirement" in contract
    assert "category_coverage_requirement" in contract
    assert "command injection" in str(contract["category_coverage_requirement"]).lower()
    assert "path traversal" in str(contract["category_coverage_requirement"]).lower()
    assert "file upload" in str(contract["category_coverage_requirement"]).lower()
    assert "CSRF" in str(contract["category_coverage_requirement"])


def test_l2_web_surface_requires_structured_class_work_orders() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    parsed = {
        "hypotheses": [
            {"id": "hypothesis:login", "title": "Authentication surface is exposed"}
        ],
        "work_orders": [
            {
                "id": "wo_next",
                "objective": "Enumerate SQLi, command injection, XSS, upload, and CSRF",
                "validation_strategy": "authenticate then probe",
            }
        ],
    }

    _normalize_node_contract(
        state,
        node_id="l2_hypothesis_generation",
        parsed=parsed,
        envelope={
            "context_refs": {
                "state_refs": {"web_existence_refs": ["web_existence:login"]},
            }
        },
        task={},
        structured_refs={
            "hypothesis_refs": ("hypothesis:login",),
            "work_order_refs": ("wo_next",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "deferred"
    assert state.blocker == "l2_category_work_order_missing:auth"
    blockers = state.failure_attribution["blockers"]
    assert "l2_category_coverage_missing:sql_injection" in blockers
    assert "l2_category_coverage_missing:command_injection" in blockers


def test_l2_objective_allowlist_keeps_focused_run_completed() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    parsed = {
        "hypotheses": [
            {"id": "hypothesis:csrf", "title": "CSRF password change without token"}
        ],
        "work_orders": [
            {
                "id": "wo_csrf",
                "category": "csrf",
                "objective": "Replay password change without token and read back the state",
                "validation_strategy": "http_replay_workflow with authenticated session",
            }
        ],
    }

    _normalize_node_contract(
        state,
        node_id="l2_hypothesis_generation",
        parsed=parsed,
        envelope={
            "context_refs": {
                "scope": {"objectives": "Only validate CSRF."},
                "state_refs": {"web_existence_refs": ["web_existence:login"]},
            }
        },
        task={},
        structured_refs={
            "hypothesis_refs": ("hypothesis:csrf",),
            "work_order_refs": ("wo_csrf",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "completed"
    assert state.blocker == ""

    contract = _node_output_contract_node_variant(
        {},
        "l2_hypothesis_generation",
        {
            "context_refs": {
                "scope": {"objectives": "Only validate CSRF."},
            }
        },
        {},
    )
    assert contract["objective_category_allowlist"] == ["csrf"]


def test_authorization_word_does_not_expand_csrf_objective() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "l2_hypothesis_generation",
        {
            "context_refs": {
                "scope": {
                    "objectives": (
                        "Authorized test of 127.0.0.1:9100. Directly enter Host. "
                        "Only validate CSRF; do not test other vulnerability classes."
                    ),
                }
            }
        },
        {},
    )

    assert contract["objective_category_allowlist"] == ["csrf"]


def test_l3_contract_exposes_work_orders_when_no_channels_exist() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "l3_safe_validation",
        {
            "context_refs": {
                "state_refs": {"work_order_refs": ["wo_auth", "wo_sqli"]},
            }
        },
        {},
    )

    assert contract["input_work_order_ids"] == ["wo_auth", "wo_sqli"]
    assert "work_order_coverage_requirement" in contract
    assert "l3_candidates" in contract["node_required_refs"]
    assert "channel_verdicts" in contract["accepted_shapes"]
    assert "bare" in contract["l3_candidate_object_requirement"]
    assert "l3_candidates" in contract["final_contract_template"]
    assert "channel_verdicts" in contract["final_contract_template"]
    assert "mode=grep" in contract["evidence_read_strategy"]
    candidate_shape = contract["accepted_shapes"]["l3_candidates"][0]
    assert candidate_shape["work_order_ref"].startswith("copy one exact id")
    assert "parameter" in candidate_shape


def test_sole_work_order_is_bound_to_l3_candidate_rows() -> None:
    parsed = {
        "l3_candidates": [
            {
                "id": "candidate:cookie",
                "class": "cookie_flags",
                "endpoint": "http://target.test/",
                "method": "GET",
                "parameter": "cookie: session",
                "evidence_ref": "ev_tool_1",
            }
        ]
    }

    _bind_l3_candidate_rows_to_sole_work_order(
        parsed,
        node_id="l3_safe_validation",
        envelope={
            "context_refs": {
                "state_refs": {"work_order_refs": ["wo_cookie"]},
            }
        },
    )

    assert parsed["l3_candidates"][0]["work_order_ref"] == "wo_cookie"


def test_command_primitive_contract_requires_bounded_execution() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "command_primitive_verification",
        {"context_refs": {}},
        {},
    )

    assert "node_scope" in contract
    scope = str(contract["node_scope"]).lower()
    assert "execute the bounded proof" in scope
    assert "authenticated" in scope
    assert "command readback" in scope


def test_l2_hypothesis_requires_matching_work_order() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    parsed = {
        "hypotheses": [
            {"id": "hypothesis:xss", "title": "Reflected XSS", "rationale": "input is echoed"},
            {"id": "hypothesis:sqli", "title": "SQL injection", "rationale": "query parameter"},
        ],
        "work_orders": [
            {
                "id": "wo:sqli",
                "category": "sql_injection",
                "objective": "Run a bounded SQLi differential",
            }
        ],
    }

    _normalize_node_contract(
        state,
        node_id="l2_hypothesis_generation",
        parsed=parsed,
        envelope={"context_refs": {}},
        task={},
        structured_refs={
            "hypothesis_refs": ("hypothesis:xss", "hypothesis:sqli"),
            "work_order_refs": ("wo:sqli",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "deferred"
    assert state.blocker == "l2_category_work_order_missing:xss"
    assert "emit_work_order_for_every_hypothesis_class" in state.repair_actions
