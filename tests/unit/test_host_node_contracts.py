from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    _FinalResponseState,
    _bind_l3_candidate_rows_to_sole_work_order,
    _judge_proof_lane_problems,
    _node_output_contract_base,
    _node_output_contract,
    _node_output_contract_node_variant,
    _normalize_node_contract,
    _poc_strategy_lane_problems,
    _proof_ref_lane_problems,
    _proof_depth_contract_problem,
    _uncovered_attack_channels,
)


def _l2_hypothesis(
    hypothesis_id: str,
    class_name: str,
    *,
    title: str = "Testable hypothesis",
    mechanism: str = "user-controlled input reaches a trust boundary",
) -> dict:
    return {
        "id": hypothesis_id,
        "title": title,
        "class": class_name,
        "claim": title,
        "mechanism": mechanism,
        "observation_refs": ["evidence:target-surface"],
        "preconditions": ["the exact input is reachable"],
        "expected_effect": "a bounded probe produces a distinguishable result",
        "evidence_shapes": ["differential"],
        "falsification_criteria": ["the bounded probe produces no distinguishable result"],
        "capability_requirements": ["target_bound", "response_comparison"],
        "required_proof_depth": [],
        "confidence": 0.7,
    }


def _l2_work_order(
    work_order_id: str,
    hypothesis_id: str,
    class_name: str,
    *,
    mechanism: str = "user-controlled input reaches a trust boundary",
) -> dict:
    return {
        "id": work_order_id,
        "hypothesis_id": hypothesis_id,
        "category": class_name,
        "mechanism": mechanism,
        "observation_refs": ["evidence:target-surface"],
        "preconditions": ["the exact input is reachable"],
        "expected_effect": "a bounded probe produces a distinguishable result",
        "evidence_shapes": ["differential"],
        "falsification_criteria": ["the bounded probe produces no distinguishable result"],
        "capability_requirements": ["target_bound", "response_comparison"],
        "required_proof_depth": [],
        "confidence": 0.7,
        "objective": "Run one bounded test of the stated mechanism",
        "validation_strategy": "select a catalog tool that can compare target-bound responses",
    }


def test_missing_proof_depth_defaults_to_bounded_validation() -> None:
    assert _proof_depth_contract_problem({}) == ""


def test_invalid_proof_depth_cannot_grant_a_deeper_stage() -> None:
    assert (
        _proof_depth_contract_problem(
            {"required_proof_depth": ["impact"]}
        )
        == "required_proof_depth_requires_prior_stage"
    )
    assert (
        _proof_depth_contract_problem(
            {"required_proof_depth": ["unknown_stage"]}
        )
        == "required_proof_depth_unknown:unknown_stage"
    )


def test_a_work_order_url_alone_does_not_cover_a_channel() -> None:
    channel = {
        "finding_id": "candidate:sqli",
        "channel_id": "obligation:sqli-id",
        "category": "sqli",
        "url": "http://target.test/item",
        "param": "id",
        "method": "GET",
    }
    order = {
        "id": "work_order:wrong-parameter",
        "category": "sqli",
        "channel_url": "http://target.test/item",
        "validation_strategy": "probe some parameter",
    }

    assert _uncovered_attack_channels((channel,), [order]) == (channel,)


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
    requirement = str(contract["category_coverage_requirement"])
    assert "target-specific classes" in requirement
    assert "rather than a fixed list" in requirement
    shape = contract["accepted_shapes"]["hypotheses"][0]
    assert {
        "mechanism",
        "observation_refs",
        "preconditions",
        "expected_effect",
        "evidence_shapes",
        "falsification_criteria",
        "capability_requirements",
        "required_proof_depth",
        "confidence",
    } <= set(shape)
    contract_text = json.dumps(contract, ensure_ascii=False)
    assert "class-neutral" in contract_text
    assert "sqlmap_safe_probe for sqli" not in contract_text


def test_l2_explains_unclassified_surfaces_without_executing_them() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "l2_hypothesis_generation",
        {
            "context_refs": {
                "extra_context": {
                    "classification_candidates": [
                        {
                            "url": "http://target.test/app/item",
                            "method": "POST",
                            "param": "item",
                        }
                    ]
                },
                "scope": {"objectives": "Prove SQL injection."},
            }
        },
        {},
    )

    requirement = contract["classification_candidate_requirement"]
    assert "not vulnerabilities" in requirement
    assert "never infer a class from the endpoint name" in requirement


def test_web_channel_review_carries_the_shared_hypothesis_contract() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "web_attack_channel_review",
        {
            "context_refs": {
                "attack_channels": (
                    {
                        "channel_id": "channel:sqli",
                        "category": "sqli",
                        "hypothesis_id": "asm-hyp-sqli",
                        "evidence_level": "l3_fingerprinted",
                        "evidence_level_cap": "l4_hypothesis",
                        "evidence_criteria": ("request-pair database delta",),
                    },
                ),
            }
        },
        {},
    )

    shape = contract["accepted_shapes"]["work_orders"][0]
    assert "hypothesis_id" in shape
    assert "evidence_level" in shape
    assert "evidence_level_cap" in shape
    assert "evidence_criteria" in shape
    assert "hypothesis_contract_requirement" in contract
    assert "copy those fields into its work order verbatim" in contract[
        "hypothesis_contract_requirement"
    ]


def test_web_channel_review_rejects_work_orders_that_drop_the_hypothesis_contract() -> None:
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
    channel = {
        "finding_id": "candidate:sqli",
        "channel_id": "channel:sqli",
        "category": "sqli",
        "url": "http://target.test/search?q=1",
        "method": "GET",
        "param": "q",
        "hypothesis_id": "asm-hyp-sqli",
        "evidence_level": "l3_fingerprinted",
        "evidence_level_cap": "l4_hypothesis",
        "evidence_criteria": ("database-specific response delta",),
        "falsification_criteria": ("identical request-pair responses",),
    }
    parsed = {
        "work_orders": [
            {
                "id": "channel:sqli",
                "channel_id": "channel:sqli",
                "channel_finding_id": "candidate:sqli",
                "category": "sqli",
                "channel_url": "http://target.test/search?q=1",
                "validation_strategy": "request pair",
                "evidence_level": "l3_fingerprinted",
                "evidence_level_cap": "l4_hypothesis",
                "evidence_criteria": ["database-specific response delta"],
            }
        ]
    }

    _normalize_node_contract(
        state,
        node_id="web_attack_channel_review",
        parsed=parsed,
        envelope={"context_refs": {"attack_channels": [channel]}},
        task={},
        structured_refs={"work_order_refs": ("channel:sqli",)},
        evidence_ref_ids=(),
    )

    assert state.status == "deferred"
    assert state.blocker == "web_review_hypothesis_contract_mismatch"
    problems = state.failure_attribution["hypothesis_contract_problems"]
    assert problems == [
        {
            "channel": "channel:sqli",
            "missing": ["hypothesis_id", "falsification_criteria"],
        }
    ]


def test_web_channel_review_accepts_a_verbatim_hypothesis_contract() -> None:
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
    channel = {
        "finding_id": "candidate:sqli",
        "channel_id": "channel:sqli",
        "category": "sqli",
        "url": "http://target.test/search?q=1",
        "method": "GET",
        "param": "q",
        "hypothesis_id": "asm-hyp-sqli",
        "evidence_level": "l3_fingerprinted",
        "evidence_level_cap": "l4_hypothesis",
        "evidence_criteria": ("database-specific response delta",),
        "falsification_criteria": ("identical request-pair responses",),
    }
    parsed = {
        "work_orders": [
            {
                "id": "channel:sqli",
                "channel_id": "channel:sqli",
                "channel_finding_id": "candidate:sqli",
                "category": "sqli",
                "channel_url": "http://target.test/search?q=1",
                "validation_strategy": "request pair",
                "hypothesis_id": "asm-hyp-sqli",
                "evidence_level": "l3_fingerprinted",
                "evidence_level_cap": "l4_hypothesis",
                "evidence_criteria": ["database-specific response delta"],
                "falsification_criteria": ["identical request-pair responses"],
            }
        ]
    }

    _normalize_node_contract(
        state,
        node_id="web_attack_channel_review",
        parsed=parsed,
        envelope={"context_refs": {"attack_channels": [channel]}},
        task={},
        structured_refs={"work_order_refs": ("channel:sqli",)},
        evidence_ref_ids=(),
    )

    assert state.status == "completed"
    assert state.blocker == ""


def test_web_channel_review_rejects_work_orders_outside_the_objective() -> None:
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
        "work_orders": [
            {
                "id": "wo_sqli",
                "channel_finding_id": "candidate:sqli",
                "category": "sqli",
                "channel_url": "http://target.test/item?id=1",
                "validation_strategy": "bounded response comparison",
            },
            {
                "id": "wo_xss",
                "channel_finding_id": "candidate:xss",
                "category": "xss",
                "channel_url": "http://target.test/comment",
                "validation_strategy": "browser execution check",
            },
        ]
    }

    _normalize_node_contract(
        state,
        node_id="web_attack_channel_review",
        parsed=parsed,
        envelope={
            "context_refs": {
                "scope": {
                    "objectives": (
                        "Prove SQL injection. Authentication is a prerequisite. "
                        "Do not test XSS or other unrelated classes."
                    )
                },
                "attack_channels": [
                    {
                        "finding_id": "candidate:sqli",
                        "channel_id": "channel:sqli",
                        "category": "sqli",
                        "url": "http://target.test/item?id=1",
                        "method": "GET",
                        "param": "id",
                    }
                ],
            }
        },
        task={},
        structured_refs={"work_order_refs": ("wo_sqli", "wo_xss")},
        evidence_ref_ids=(),
    )

    assert state.status == "deferred"
    assert state.blocker == "web_review_objective_out_of_scope:xss"
    assert "remove_out_of_scope_work_orders" in state.repair_actions


def test_general_l2_does_not_impose_an_unobserved_class_checklist() -> None:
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
            _l2_hypothesis(
                "hypothesis:auth",
                "auth",
                title="Default credentials may establish a session",
            )
        ],
        "work_orders": [
            _l2_work_order("wo_auth", "hypothesis:auth", "auth")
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
            "hypothesis_refs": ("hypothesis:auth",),
            "work_order_refs": ("wo_auth",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "completed"
    assert state.blocker == ""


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
            _l2_hypothesis(
                "hypothesis:csrf",
                "csrf",
                title="Password change accepts a request without a CSRF token",
            )
        ],
        "work_orders": [
            _l2_work_order("wo_csrf", "hypothesis:csrf", "csrf")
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


def test_l3_contract_groups_channels_into_explicit_proof_lanes() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "l3_safe_validation",
        {
            "context_refs": {
                "attack_channels": [
                    {
                        "channel_id": "obligation:sqli",
                        "category": "sqli",
                            "param": "id",
                            "method": "POST",
                            "channel_type": "form",
                            "auth_required": True,
                        "proof_lane_id": "web.sqli",
                        "required_evidence_shapes": ["differential", "readback"],
                        "proof_steps": ["establish_baseline", "send_bounded_probe"],
                    },
                    {
                        "channel_id": "obligation:xss",
                        "category": "xss",
                        "proof_lane_id": "web.xss",
                        "required_evidence_shapes": ["browser_execution"],
                        "proof_steps": ["submit_marker_payload"],
                    },
                ]
            }
        },
        {},
    )

    by_lane = {row["lane_id"]: row for row in contract["proof_lane_plan"]}
    assert set(by_lane) == {"web.sqli", "web.xss"}
    assert by_lane["web.sqli"]["channel_ids"] == ["obligation:sqli"]
    assert by_lane["web.sqli"]["evidence_shapes"] == ["differential", "readback"]
    assert by_lane["web.sqli"]["proof_steps"] == [
        "establish_baseline",
        "send_bounded_probe",
    ]
    assert by_lane["web.xss"]["evidence_shapes"] == ["browser_execution"]
    candidate_shape = contract["accepted_shapes"]["l3_candidates"][0]
    assert "proof_lane_id" in candidate_shape
    assert "proof_lane_requirement" in contract


def test_l3_proof_lane_plan_stays_within_the_volatile_contract_budget() -> None:
    channels = [
        {
            "channel_id": f"obligation:{index}",
            "category": "sqli" if index % 2 == 0 else "xss",
        }
        for index in range(16)
    ]

    contract = _node_output_contract_node_variant(
        {},
        "l3_safe_validation",
        {"context_refs": {"attack_channels": channels}},
        {},
    )

    assert len(json.dumps(contract, ensure_ascii=False)) <= 12_000


def test_l3_rejects_candidate_rows_without_their_input_proof_lane() -> None:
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
        "l3_candidates": [
            {
                "id": "candidate:sqli",
                "work_order_ref": "obligation:sqli",
                "class": "sqli",
                "endpoint": "http://target.test/search?q=1",
                "method": "GET",
                "parameter": "q",
                "evidence_ref": "ev-1",
                "status": "confirmed",
            }
        ]
    }

    _normalize_node_contract(
        state,
        node_id="l3_safe_validation",
        parsed=parsed,
        envelope={
            "context_refs": {
                "attack_channels": [
                    {
                        "channel_id": "obligation:sqli",
                        "finding_id": "candidate:sqli-input",
                        "category": "sqli",
                        "proof_lane_id": "web.sqli",
                    }
                ]
            }
        },
        task={},
        structured_refs={
            "l3_candidate_refs": ("candidate:sqli",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "deferred"
    assert state.blocker == "host_l3_proof_lane_mismatch"
    assert state.failure_attribution["proof_lane_problems"] == [
        {"channel": "obligation:sqli", "expected": "web.sqli", "observed": ""}
    ]


def test_judge_rejects_rows_without_the_queued_proof_lane() -> None:
    problems = _judge_proof_lane_problems(
        [
            {
                "channel_id": "obligation:sqli",
                "proof_lane_id": "web.sqli",
            }
        ],
        [
            {
                "channel_id": "obligation:sqli",
                "class": "sqli",
                "status": "needs_evidence",
            }
        ],
    )

    assert problems == (
        {
            "channel_id": "obligation:sqli",
            "expected": "web.sqli",
            "observed": "",
        },
    )


def test_poc_strategy_contract_splits_distinct_proof_lanes() -> None:
    contract = _node_output_contract_node_variant(
        {},
        "poc_strategy_selection",
        {
            "context_refs": {
                "attack_channels": [
                    {
                        "channel_id": "obligation:sqli",
                        "category": "sqli",
                        "param": "id",
                        "method": "POST",
                        "channel_type": "form",
                        "auth_required": True,
                        "required_proof_depth": ["poc_strategy"],
                        "capability_requirements": ["authenticated_session", "response_comparison"],
                        "required_evidence_shapes": ["differential"],
                    },
                    {
                        "channel_id": "obligation:cmdi",
                        "category": "command_injection",
                        "required_proof_depth": ["poc_strategy", "exploit_primitive"],
                        "capability_requirements": ["target_effect_readback"],
                        "required_evidence_shapes": ["readback"],
                    },
                ]
            }
        },
        {},
    )

    by_lane = {row["lane_id"]: row for row in contract["proof_lane_plan"]}
    assert set(by_lane) == {"web.sqli", "web.command_injection"}
    assert by_lane["web.sqli"]["candidate_tools"] == []
    assert by_lane["web.sqli"]["capability_requirements"] == [
        "authenticated_session",
        "response_comparison",
    ]
    assert by_lane["web.sqli"]["preconditions"] == [
        "target_binding",
        "reachability_baseline",
        "exact_input_identity",
        "authenticated_session_if_required",
        "current_csrf_token_if_stateful_form",
    ]
    assert by_lane["web.command_injection"]["candidate_tools"] == []
    shape = contract["accepted_shapes"]["poc_strategies"][0]
    assert "proof_lane_id" in shape
    assert "channel_refs" in shape
    assert "evidence_shape" in shape
    assert "proof_lane_strategy_requirement" in contract


def test_poc_strategy_cannot_mix_channels_from_two_proof_lanes() -> None:
    problems = _poc_strategy_lane_problems(
        [
            {
                "channel_id": "obligation:sqli",
                "proof_lane_id": "web.sqli",
            },
            {
                "channel_id": "obligation:cmdi",
                "proof_lane_id": "web.command_injection",
            },
        ],
        [
            {
                "id": "poc_strategy:mixed",
                "channel_refs": ["obligation:sqli", "obligation:cmdi"],
                "proof_lane_id": "web.sqli",
            }
        ],
    )

    assert problems == (
        {
            "strategy": "poc_strategy:mixed",
            "problem": "strategy_crosses_proof_lanes",
            "expected": ["web.command_injection", "web.sqli"],
            "observed": "web.sqli",
        },
    )


def test_command_l4_l5_contracts_only_expose_lanes_that_need_the_stage() -> None:
    channels = [
        {
            "channel_id": "obligation:cmdi",
            "category": "command_injection",
            "required_proof_depth": [
                "poc_strategy",
                "exploit_primitive",
                "control",
                "impact",
            ],
        },
        {
            "channel_id": "obligation:sqli",
            "category": "sqli",
            "required_proof_depth": ["poc_strategy"],
        },
    ]

    command_contract = _node_output_contract_node_variant(
        _node_output_contract_base(),
        "command_primitive_verification",
        {"context_refs": {"attack_channels": channels}},
        {},
    )
    l4_contract = _node_output_contract_node_variant(
        _node_output_contract_base(),
        "l4_control_validation",
        {"context_refs": {"attack_channels": channels}},
        {},
    )
    l5_contract = _node_output_contract_node_variant(
        _node_output_contract_base(),
        "l5_impact_validation",
        {"context_refs": {"attack_channels": channels}},
        {},
    )

    assert [row["lane_id"] for row in command_contract["proof_lane_plan"]] == [
        "web.command_injection"
    ]
    assert [row["lane_id"] for row in l4_contract["proof_lane_plan"]] == [
        "web.command_injection"
    ]
    assert [row["lane_id"] for row in l5_contract["proof_lane_plan"]] == [
        "web.command_injection"
    ]

    assert command_contract["format_guard"]
    assert l4_contract["format_guard"]
    assert l5_contract["format_guard"]
    assert "command_primitive_refs" in command_contract["response_template"]
    assert "l4_control_refs" in l4_contract["response_template"]
    assert "l5_impact_refs" in l5_contract["response_template"]
    for contract in (command_contract, l4_contract, l5_contract):
        template = contract["response_template"]
        assert template["status"] == "completed|deferred|failed"
        assert "evidence_ref_ids" in template
        assert "evidence_judgements" in template
        assert "channel_verdicts" in template


def test_proof_refs_cannot_mix_or_drop_the_input_proof_lane() -> None:
    problems = _proof_ref_lane_problems(
        [
            {"channel_id": "obligation:cmdi", "proof_lane_id": "web.command_injection"},
            {"channel_id": "obligation:sqli", "proof_lane_id": "web.sqli"},
        ],
        [
            {
                "id": "command_primitive:mixed",
                "channel_ref": ["obligation:cmdi", "obligation:sqli"],
                "proof_lane_id": "web.command_injection",
            },
            {
                "id": "command_primitive:missing-lane",
                "channel_ref": "obligation:cmdi",
            },
        ],
    )

    assert problems == (
        {
            "proof_ref": "command_primitive:mixed",
            "problem": "proof_ref_crosses_lanes",
            "expected": ["web.command_injection", "web.sqli"],
            "observed": "web.command_injection",
        },
        {
            "proof_ref": "command_primitive:missing-lane",
            "problem": "proof_lane_mismatch",
            "expected": ["web.command_injection"],
            "observed": "",
        },
    )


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
    assert "declared effect" in scope
    assert "not necessarily an os command" in scope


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
            _l2_hypothesis(
                "hypothesis:xss",
                "xss",
                title="Reflected XSS",
                mechanism="input is echoed into executable response context",
            ),
            _l2_hypothesis(
                "hypothesis:sqli",
                "sqli",
                title="SQL injection",
                mechanism="query input reaches a SQL parser without parameterization",
            ),
        ],
        "work_orders": [
            _l2_work_order(
                "wo:sqli",
                "hypothesis:sqli",
                "sql_injection",
                mechanism="query input reaches a SQL parser without parameterization",
            )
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


def test_l2_rejects_a_surface_observation_as_a_vulnerability_hypothesis() -> None:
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
    hypothesis = _l2_hypothesis(
        "hypothesis:tech",
        "technology",
        title="Apache is exposed",
        mechanism="",
    )
    order = _l2_work_order(
        "wo_tech",
        "hypothesis:tech",
        "technology",
        mechanism="",
    )

    _normalize_node_contract(
        state,
        node_id="l2_hypothesis_generation",
        parsed={"hypotheses": [hypothesis], "work_orders": [order]},
        envelope={"context_refs": {}},
        task={},
        structured_refs={
            "hypothesis_refs": ("hypothesis:tech",),
            "work_order_refs": ("wo_tech",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "deferred"
    assert state.blocker == "host_l2_hypothesis_contract_invalid"
    problems = {
        item["ref"]: item["missing"]
        for item in state.failure_attribution["hypothesis_contract_problems"]
    }
    assert problems["hypothesis:tech"] == ["class", "mechanism"]
    assert problems["wo_tech"] == ["class", "mechanism"]


def test_l2_accepts_a_named_novel_class_with_a_concrete_mechanism() -> None:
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
    hypothesis = _l2_hypothesis(
        "hypothesis:prototype",
        "prototype_pollution",
        title="Recursive merge reaches Object.prototype",
        mechanism="a user-controlled JSON key traverses a recursive merge and mutates Object.prototype",
    )
    order = _l2_work_order(
        "wo_prototype",
        "hypothesis:prototype",
        "prototype_pollution",
        mechanism="a user-controlled JSON key traverses a recursive merge and mutates Object.prototype",
    )

    _normalize_node_contract(
        state,
        node_id="l2_hypothesis_generation",
        parsed={"hypotheses": [hypothesis], "work_orders": [order]},
        envelope={
            "context_refs": {
                "scope": {"objectives": "Only validate prototype pollution."},
            }
        },
        task={},
        structured_refs={
            "hypothesis_refs": ("hypothesis:prototype",),
            "work_order_refs": ("wo_prototype",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "completed"
    assert state.blocker == ""


def test_l2_category_coverage_does_not_classify_from_prose() -> None:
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
    hypothesis = _l2_hypothesis(
        "hypothesis:xss",
        "xss",
        title="The SQL result page reflects a value without executing SQL",
        mechanism="user input is reflected into an HTML execution context",
    )
    order = _l2_work_order(
        "wo_xss",
        "hypothesis:xss",
        "xss",
        mechanism="user input is reflected into an HTML execution context",
    )

    _normalize_node_contract(
        state,
        node_id="l2_hypothesis_generation",
        parsed={"hypotheses": [hypothesis], "work_orders": [order]},
        envelope={"context_refs": {}},
        task={},
        structured_refs={
            "hypothesis_refs": ("hypothesis:xss",),
            "work_order_refs": ("wo_xss",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "completed"
    assert state.blocker == ""


def test_l2_rejects_a_work_order_that_changes_the_hypothesis_class() -> None:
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
    hypothesis = _l2_hypothesis(
        "hypothesis:xss",
        "xss",
        title="Response reflection reaches HTML",
        mechanism="user input is reflected into an HTML execution context",
    )
    order = _l2_work_order(
        "wo_xss",
        "hypothesis:xss",
        "sqli",
        mechanism="query input reaches a SQL parser without parameterization",
    )

    _normalize_node_contract(
        state,
        node_id="l2_hypothesis_generation",
        parsed={"hypotheses": [hypothesis], "work_orders": [order]},
        envelope={"context_refs": {}},
        task={},
        structured_refs={
            "hypothesis_refs": ("hypothesis:xss",),
            "work_order_refs": ("wo_xss",),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "deferred"
    assert state.blocker == "host_l2_hypothesis_contract_invalid"
    problems = {
        item["ref"]: item["missing"]
        for item in state.failure_attribution["hypothesis_contract_problems"]
    }
    assert problems["wo_xss"] == ["class_mismatch"]


def test_l2_rejects_hypotheses_and_work_orders_outside_an_explicit_objective() -> None:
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
    sqli_hypothesis = _l2_hypothesis(
        "hypothesis:sqli",
        "sqli",
        title="The id parameter reaches SQL",
        mechanism="the id value is concatenated into a SQL query",
    )
    sqli_order = _l2_work_order(
        "wo_sqli",
        "hypothesis:sqli",
        "sqli",
        mechanism="the id value is concatenated into a SQL query",
    )
    xss_hypothesis = _l2_hypothesis(
        "hypothesis:xss",
        "xss",
        title="The id parameter is reflected",
        mechanism="the id value is reflected into an HTML execution context",
    )
    xss_order = _l2_work_order(
        "wo_xss",
        "hypothesis:xss",
        "xss",
        mechanism="the id value is reflected into an HTML execution context",
    )

    _normalize_node_contract(
        state,
        node_id="l2_hypothesis_generation",
        parsed={
            "hypotheses": [sqli_hypothesis, xss_hypothesis],
            "work_orders": [sqli_order, xss_order],
        },
        envelope={
            "context_refs": {
                "scope": {
                    "objectives": (
                        "Prove SQL injection. Authentication is a prerequisite. "
                        "Do not test XSS or other unrelated classes."
                    ),
                },
            },
        },
        task={},
        structured_refs={
            "hypothesis_refs": ("hypothesis:sqli", "hypothesis:xss"),
            "work_order_refs": ("wo_sqli", "wo_xss"),
        },
        evidence_ref_ids=("ev-1",),
    )

    assert state.status == "deferred"
    assert state.blocker == "host_l2_hypothesis_contract_invalid"
    problems = {
        item["ref"]: item["missing"]
        for item in state.failure_attribution["hypothesis_contract_problems"]
    }
    assert problems["hypothesis:xss"] == ["objective_out_of_scope"]
    assert problems["wo_xss"] == ["objective_out_of_scope"]
    assert "hypothesis:sqli" not in problems
    assert "wo_sqli" not in problems
