from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_target_context import (  # noqa: E402
    HostTargetPromptAssembler,
    HostTargetPromptModelAdapter,
    _bounded_turn_context,
    _current_turn_context,
    _csrf_tool_contract,
    _proof_frontier_rows,
    _provider_history_projection,
    _transcript_char_breakdown,
)
from netsec_agent_framework.host_target_loop import (  # noqa: E402
    HostTargetLoopRunner,
    HostTargetLoopState,
    _merge_capability_result,
    _tool_transcript_message,
    _compact_durable_tool_result,
    bounded_typed_evidence_facts,
    compact_host_target_transcript,
    priority_typed_evidence_facts,
    settlement_reading,
    validate_agent_decision_turn,
)
from netsec_agent_framework.domain_ledger import (  # noqa: E402
    build_canonical_domain_ledger,
)


def _state(**updates) -> HostTargetLoopState:
    values = {
        "engagement_id": "eng-context",
        "mission_id": "mission-context",
        "host_run_id": "host-context",
        "target": "http://target.test/",
        "scope_snapshot_id": "scope-1",
        "risk_mode": "open_mode",
        "objective_scope": {"required": ["target_specific_abuse"]},
        "obligations": {
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "pending",
            }
        },
    }
    values.update(updates)
    return HostTargetLoopState(**values)


def test_csrf_contract_requires_the_same_independent_state_oracle() -> None:
    contract = _csrf_tool_contract(
        "http://target.test/account/password",
        "POST",
        "password_new",
    )
    template = contract["tool_arguments_template"]

    assert template["baseline"]["url"] == (
        "<independent read-only state oracle; repeat exactly after rollback>"
    )
    assert template["readback"]["url"] == "<exact baseline state-oracle request>"
    assert "same oracle" in contract["state_oracle_contract"]["changed_request"]
    assert "must match" in contract["state_oracle_contract"]["rule"]


def test_provider_history_projection_keeps_facts_and_bounds_old_messages() -> None:
    old_tool = {
        "role": "tool",
        "tool_call_id": "call-old",
        "content": json.dumps(
            {
                "kind": "tool_result",
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "x" * 2000,
                "typed_evidence_facts": [
                    {
                        "kind": "http_differential",
                        "target": "http://target.test/item",
                        "summary": "stable differential",
                        "evidence_refs": ["ev-item"],
                    }
                ],
                "evidence_refs": ["ev-item"],
                "artifact_refs": {"raw": "artifact://item"},
                "envelope_id": "env-item",
                "error": "",
            }
        ),
    }
    old_assistant = {
        "role": "assistant",
        "content": json.dumps(
            {
                "decision": "execute_tools",
                "phase_label": "validate",
                "reason": "r" * 2000,
            }
        ),
        "tool_calls": [
            {
                "id": "call-old",
                "type": "function",
                "function": {
                    "name": "curl_http_probe",
                    "arguments": json.dumps({"reason": "a" * 2000}),
                },
            }
        ],
    }
    recent = [
        {"role": "user", "content": f"recent-{index}"}
        for index in range(98)
    ]
    projected, metrics = _provider_history_projection(
        [old_assistant, old_tool, *recent]
    )

    first_chunk = json.loads(projected[0]["content"])
    assert first_chunk["kind"] == "historical_transcript_chunk"
    assert first_chunk["decisions"][0]["decision"] == "execute_tools"
    assert len(first_chunk["decisions"][0]["reason"]) <= 240
    assert first_chunk["tools"][0]["evidence_refs"] == ["ev-item"]
    assert first_chunk["tools"][0]["typed_evidence_facts"][0]["target"] == "http://target.test/item"
    assert projected[-1]["content"] == "recent-97"
    assert metrics["history_projection_saved_chars"] > 0
    assert metrics["history_projection_compacted_messages"] == 64
    assert metrics["history_projection_chunk_count"] == 2


def test_provider_history_projection_does_not_split_tool_call_and_result() -> None:
    filler = [{"role": "user", "content": f"filler-{index}"} for index in range(31)]
    call = {
        "role": "assistant",
        "content": '{"decision":"execute_tools","reason":"probe"}',
        "tool_calls": [
            {
                "id": "call-boundary",
                "type": "function",
                "function": {
                    "name": "curl_http_probe",
                    "arguments": '{"url":"http://target.test/boundary"}',
                },
            }
        ],
    }
    result = {
        "role": "tool",
        "tool_call_id": "call-boundary",
        "content": json.dumps(
            {
                "kind": "tool_result",
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "boundary result",
                "evidence_refs": ["ev-boundary"],
            }
        ),
    }
    tail = [{"role": "user", "content": f"tail-{index}"} for index in range(68)]

    projected, _metrics = _provider_history_projection(
        [*filler, call, result, *tail]
    )
    first_chunk = json.loads(projected[0]["content"])

    assert any(
        row.get("tool_id") == "curl_http_probe"
        and row.get("evidence_refs") == ["ev-boundary"]
        for row in first_chunk["tools"]
    )


def test_unready_effect_opportunity_is_proof_work_not_a_claim_ready_offer() -> None:
    state = _state(
        obligations={},
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-csp",
                "target": "http://target.test/csp",
                "method": "POST",
                "parameter": "include",
                "fact_kinds": ["http_differential"],
                "evidence_refs": ["ev-csp"],
                "suggested_claim_classes": ["xss"],
            }
        ],
    )

    context = _current_turn_context(state)

    assert "claim_ready_opportunities" not in context
    assert context["evidence_opportunities"][0]["claim_ready"] is False
    assert context["evidence_opportunities"][0]["missing_proof_evidence"] == [
        "browser_execution"
    ]
    card = context["evidence_opportunities"][0]["proof_plans"][0][
        "capability_card"
    ]
    assert "browser_session_at_exact_target_sink" in card["preconditions"]
    assert "browser_verify" in card["candidate_tool_refs"]


def test_completed_hypotheses_are_projected_once_per_semantic_surface() -> None:
    state = _state(
        hypotheses=[
            {
                "id": "claim-plain",
                "claim": "security cookie controls handling",
                "claim_class": "client_side_security_control",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "security",
                "status": "accepted",
            },
            {
                "id": "claim-described",
                "claim": "security cookie controls handling",
                "claim_class": "client_side_security_control",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "security (cookie) with id (query)",
                "status": "accepted",
            },
        ]
    )

    context = _current_turn_context(state)

    assert context["completed_hypotheses"] == [
        {
            "id": "claim-described",
            "claim_class": "client_side_security_control",
            "target": "http://target.test/item",
            "method": "GET",
            "parameter": "security",
            "status": "accepted",
        }
    ]


def test_prompt_names_the_valid_terminal_path_after_obligations_close() -> None:
    prompt = HostTargetPromptAssembler()(_state())
    policy = str(prompt.messages[0]["content"])

    assert len(policy) <= 5_900
    assert "Exercised fields are recorded automatically" in policy
    assert "Never return decision=execute_tools" in policy
    assert "finish remains forbidden until every obligation is terminal" in policy
    assert "budget.settlement_mode is true" in policy
    assert "Use http_state_change_workflow for durable writes" in policy
    assert "Reuse ready sessions" in policy
    assert "authenticated_session_count" in policy
    assert "Reflection alone is not browser execution" in policy
    assert "use record_state" in policy
    assert "long finish payloads can be truncated" in policy
    assert "record_state|finish" in policy
    assert "Batch 3-8 independent, safe tool calls" in policy
    assert "low-level HTTP or shell is the fallback" in policy
    assert "do not repeat form login" in policy
    assert "discovered delegation capability" in policy
    assert "independent obligation" in policy
    assert "open a new, precisely scoped hypothesis" in policy
    assert "do not build a fixed class matrix" in policy
    assert "same readback after rollback" in policy


def test_submit_claims_is_advertised_only_for_evidence_ready_work() -> None:
    waiting = json.loads(
        HostTargetPromptAssembler()(
            _state(budget={"max_turns": 96})
        ).context_message["content"]
    )
    ready = json.loads(
        HostTargetPromptAssembler()(
            _state(
                budget={"max_turns": 96},
                obligations={
                    "obligation:custom": {
                        "id": "obligation:custom",
                        "status": "ready_for_claim",
                        "evidence_refs": ["ev-ready"],
                    }
                },
            )
        ).context_message["content"]
    )
    opportunity = json.loads(
        HostTargetPromptAssembler()(
            _state(
                budget={"max_turns": 96},
                evidence_opportunities=[
                    {
                        "opportunity_id": "evidence-opportunity-browser",
                        "target": "http://target.test/search",
                        "method": "GET",
                        "parameter": "q",
                        "fact_kinds": ["browser_execution"],
                        "evidence_refs": ["ev-browser"],
                        "suggested_claim_classes": ["xss"],
                    }
                ],
            )
        ).context_message["content"]
    )

    assert "submit_claims" not in waiting["allowed_decisions"]
    assert ready["allowed_decisions"].count("submit_claims") == 1
    assert ready["ready_obligation_ids"] == ["obligation:custom"]
    assert opportunity["allowed_decisions"].count("submit_claims") == 1
    assert opportunity["claim_ready_opportunity_ids"] == [
        "evidence-opportunity-browser"
    ]


def test_surface_review_contract_shows_exact_record_keys() -> None:
    payload = json.loads(
        HostTargetPromptAssembler()(_state()).context_message["content"]
    )
    template = payload["coverage_gaps"]["surface_review_record_template"]

    assert template["endpoint"].startswith("<exact URL")
    assert template["evidence_refs"] == ["ev_..."]
    assert "tested" in template["disposition"]


def test_stable_prefix_does_not_change_with_volatile_target_state() -> None:
    assembler = HostTargetPromptAssembler()
    first = assembler(_state(phase_label="observe", turn_index=1))
    second = assembler(
        _state(
            phase_label="validate",
            turn_index=7,
            hypotheses=[{"id": "hyp-1", "claim": "custom effect"}],
            evidence_refs=["ev-1"],
            memory=[{"kind": "fact", "value": "authentication established"}],
        )
    )

    assert first.messages[:2] == second.messages[:2]
    assert first.segment_metrics["system_sha"] == second.segment_metrics["system_sha"]
    assert first.segment_metrics["scope_sha"] == second.segment_metrics["scope_sha"]
    assert first.segment_metrics["context_sha"] != second.segment_metrics["context_sha"]
    assert first.segment_metrics["tool_schema_chars"] == 2


def test_internal_execution_ledgers_are_not_model_context() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            budget={
                "max_turns": 96,
                "tool_calls_used": 12,
                "read_receipts": {
                    "secret-envelope": {
                        "tool_id": "resource_read",
                        "summary": "large internal receipt",
                    }
                },
            }
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["budget"]["max_turns"] == 96
    assert context["budget"]["tool_calls_used"] == 12
    assert "read_receipts" not in context["budget"]
    assert "secret-envelope" not in prompt.context_message["content"]


def test_turn_workboard_is_bounded_and_points_to_full_state() -> None:
    context = _bounded_turn_context(
        {
            "kind": "current_target_state",
            "hypotheses": [
                {"id": f"hyp-{index}", "claim": "detail " * 300}
                for index in range(20)
            ],
            "obligations": [
                {"id": f"obligation-{index}", "claim": "claim " * 300}
                for index in range(20)
            ],
            "durable_mutations": [
                {"mutation_id": f"mutation-{index}", "endpoint": "detail " * 300}
                for index in range(20)
            ],
            "allowed_decisions": ["execute_tools", "submit_claims", "finish"],
        }
    )

    assert len(json.dumps(context, ensure_ascii=False)) <= 28_000
    assert context["context_projection"]["full_source"] == "typed_state"
    assert context["context_projection"]["expand_via"].startswith("resource_read(")
    assert sum(context["context_projection"]["omitted_lists"].values()) > 0
    assert context["allowed_decisions"] == ["execute_tools", "submit_claims", "finish"]


def test_coverage_context_uses_the_canonical_debt_counts() -> None:
    static_endpoint = "http://target.test/docs/guide.pdf"
    state = _state(
        discovered_endpoints=[
            {"endpoint": static_endpoint, "method": "GET"},
            {"endpoint": "http://target.test/search", "method": "GET"},
        ],
        visited_endpoints=[static_endpoint],
        input_points=[
            {
                "endpoint": "http://target.test/search",
                "method": "GET",
                "location": "query",
                "name": "q",
            }
        ],
    )

    coverage = _current_turn_context(state)["coverage_gaps"]
    canonical = build_canonical_domain_ledger(state).coverage_summary()

    assert coverage["unresolved_surface_review_count"] == (
        canonical["surface_review_debt_count"]
    )
    assert coverage["unreviewed_unit_count"] == (
        canonical["input_review_debt_count"]
    )
    assert coverage["unvisited_endpoint_count"] == (
        canonical["endpoint_visit_debt_count"]
    )


def test_benchmark_context_makes_the_objective_contract_primary() -> None:
    state = _state(
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "adapter_id": "generic.adapter",
            "target": "http://target.test/",
            "success_assertions": ["proof accepted"],
            "proof_channel": "http://proof.test/upload",
        },
    )

    prompt = HostTargetPromptAssembler()(state)
    context = json.loads(prompt.context_message["content"])

    assert "Benchmark/objective mode" in prompt.messages[0]["content"]
    assert "benchmark adapter supplied" in prompt.messages[0]["content"]
    assert "omit obligation_id" in prompt.messages[0]["content"].lower()
    assert "never send the placeholder labels as literal keys" in (
        prompt.messages[0]["content"]
    )
    assert context["objective_contract"]["adapter_id"] == "generic.adapter"
    assert context["objective_outcome"]["status"] == "open"


def test_benchmark_context_surfaces_external_oracle_feedback() -> None:
    state = _state(
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload", "http://proof.test/done"],
        },
        objective_contract={
            "adapter_id": "generic.flag",
            "target": "http://target.test/",
            "success_assertions": ["oracle accepts the answer"],
            "proof_channel": "http://proof.test/upload",
            "oracle_url": "http://proof.test/done",
            "oracle_method": "GET",
            "oracle_response_contract": {
                "source": "poll",
                "response_kind": "json",
                "verdict_path": "/status",
                "accepted_values": [True],
                "rejected_values": [False],
            },
        },
        oracle_checks=[
            {
                "check_id": "oracle-1",
                "url": "http://proof.test/done",
                "method": "GET",
                "http_status": 200,
                "verdict": "rejected",
                "message": "oracle returned rejected for False",
                "extracted_value": "false",
                "turn_index": 3,
            }
        ],
    )

    prompt = HostTargetPromptAssembler()(state)
    context = json.loads(prompt.context_message["content"])

    assert context["oracle_checks"][0]["verdict"] == "rejected"
    assert context["objective_outcome"]["oracle_verdict"] == "rejected"
    assert context["objective_outcome"]["oracle_verified"] is False


def test_ordinary_context_omits_benchmark_objective_fields() -> None:
    prompt = HostTargetPromptAssembler()(_state())
    context = json.loads(prompt.context_message["content"])

    assert "Benchmark/objective mode" not in prompt.messages[0]["content"]
    assert "objective_contract" not in context
    assert "objective_outcome" not in context
    assert "proof_deliveries" not in context
    assert "oracle_checks" not in context


def test_final_window_treats_successful_visit_as_completed_discovery() -> None:
    endpoint = "http://target.test/docs/guide.pdf"
    state = _state(
        turn_index=95,
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        },
        discovered_endpoints=[{"endpoint": endpoint, "method": "GET"}],
        visited_endpoints=[endpoint],
        input_points=[],
        budget={"max_turns": 96},
    )

    context = _current_turn_context(state)

    assert context["finish_readiness"]["safe_to_finish"] is True
    assert context["finish_readiness"]["blocking_debt_count"] == 0
    assert context["finish_readiness"]["deferred_debt_count"] == 0
    assert "finish" in context["finish_readiness"]["policy"]


def test_settlement_readiness_exposes_exact_blocking_debt_ids() -> None:
    state = _state(
        turn_index=20,
        obligations={},
        input_points=[
            {
                "endpoint": "http://target.test/search",
                "method": "GET",
                "location": "query",
                "name": "q",
            }
        ],
        budget={"max_turns": 20, "settlement_mode": True},
    )
    context = _current_turn_context(state)
    expected = {
        str(row.get("debt_id") or "")
        for row in settlement_reading(state)["blocking_debts"]
    }

    assert context["finish_readiness"]["blocking_debt_count"] == len(expected)
    assert {
        str(row.get("debt_id") or "")
        for row in context["finish_readiness"]["blocking_targets"]
    } == expected


def test_settlement_keeps_provider_prefix_byte_stable() -> None:
    tool = {
        "type": "function",
        "function": {
            "name": "curl_http_probe",
            "description": "Bounded HTTP probe.",
            "parameters": {"type": "object", "properties": {}},
        },
    }
    assembler = HostTargetPromptAssembler(tools=(tool,))
    before = assembler(
        _state(
            turn_index=35,
            budget={"max_turns": 36, "settlement_mode": True},
        )
    )
    settlement = assembler(
        _state(
            turn_index=36,
            budget={"max_turns": 36, "settlement_mode": True},
        )
    )
    resumed = assembler(
        _state(
            turn_index=41,
            budget={
                "max_turns": 82,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 36,
            },
        )
    )

    assert before.tools == (tool,)
    assert settlement.tools == (tool,)
    assert settlement.segment_metrics["provider_tools_disabled_for_settlement"] is False
    assert settlement.segment_metrics["settlement_mode"] is True
    assert settlement.segment_metrics["tool_count"] == 1
    assert settlement.segment_metrics["system_sha"] == before.segment_metrics["system_sha"]
    assert settlement.segment_metrics["tools_sha"] == before.segment_metrics["tools_sha"]
    settlement_context = json.loads(settlement.context_message["content"])
    assert "settlement" in settlement.context_message["content"]
    settlement_policy = settlement_context["settlement_policy"]
    assert "execute_tools only when every tool call is resource_read" in settlement_policy
    assert "request_gate is invalid" in settlement_policy
    assert "record_state or finish may only persist" in settlement_policy
    assert "execute_tools|submit_claims|record_state|finish" in settlement_policy
    assert "at most two evidence-ready claims" in settlement_policy
    assert settlement_context["allowed_decisions"] == ["execute_tools", "finish"]
    assert settlement_context["settlement_read_only_tool_ids"] == ["resource_read"]
    assert "provider-native control" in settlement.context_message["content"]
    assert "source_usage" in settlement.context_message["content"]
    assert resumed.tools == (tool,)
    assert resumed.segment_metrics["system_sha"] == before.segment_metrics["system_sha"]


def test_no_tool_contract_repair_disables_execution_but_keeps_tool_prefix_stable() -> None:
    tool = {
        "type": "function",
        "function": {
            "name": "curl_http_probe",
            "description": "HTTP request",
            "parameters": {"type": "object", "properties": {}},
        },
    }
    assembler = HostTargetPromptAssembler(tools=(tool,))
    normal = assembler(_state())
    prompt = assembler(
        _state(
            budget={
                "contract_repair_without_tools": True,
                "model_contract_failures": 1,
            }
        )
    )

    assert prompt.tools == (tool,)
    assert prompt.segment_metrics["provider_tools_disabled_for_contract_repair"] is False
    assert prompt.segment_metrics["provider_tool_execution_disabled_for_contract_repair"] is True
    assert prompt.messages[0] == normal.messages[0]
    context = json.loads(prompt.context_message["content"])
    assert "without a valid provider-native control call" in context[
        "contract_repair_policy"
    ]
    assert context["work_mode"] == "contract_repair_no_tools"


def test_settlement_no_tool_repair_preserves_the_outer_safety_boundary() -> None:
    tool = {
        "type": "function",
        "function": {
            "name": "curl_http_probe",
            "description": "HTTP request",
            "parameters": {"type": "object", "properties": {}},
        },
    }
    prompt = HostTargetPromptAssembler(tools=(tool,))(
        _state(
            turn_index=36,
            budget={
                "max_turns": 36,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 36,
                "contract_repair_without_tools": True,
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["work_mode"] == "settlement"
    assert context["allowed_decisions"] == ["finish"]
    assert "settlement" in context["contract_repair_policy"]
    assert "remains tool-free" in context["contract_repair_policy"]
    assert "submit_claims or finish" in context["contract_repair_policy"]
    assert "record_state" not in context["contract_repair_policy"]


def test_empty_claim_repair_exposes_only_the_typed_submit_action() -> None:
    tool = {
        "type": "function",
        "function": {
            "name": "curl_http_probe",
            "description": "HTTP request",
            "parameters": {"type": "object", "properties": {}},
        },
    }
    prompt = HostTargetPromptAssembler(tools=(tool,))(
        _state(
            obligations={
                "obligation:ready": {
                    "id": "obligation:ready",
                    "status": "ready_for_claim",
                    "claim_class": "sqli",
                    "evidence_refs": ["ev-ready"],
                }
            },
            budget={
                "contract_repair_without_tools": True,
                "claim_submit_repair_active": True,
                "claim_submit_repair_obligation_ids": ["obligation:ready"],
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["work_mode"] == "claim_submit_repair"
    assert context["allowed_decisions"] == ["submit_claims"]
    assert context["claim_submit_repair_obligation_ids"] == ["obligation:ready"]
    assert "one or two exact ready" in context["claim_submit_repair_policy"]


def test_needs_evidence_repair_reenables_only_target_repair_contract() -> None:
    tool = {
        "type": "function",
        "function": {
            "name": "browser_verify",
            "description": "Bounded browser verification.",
            "parameters": {"type": "object", "properties": {}},
        },
    }
    prompt = HostTargetPromptAssembler(tools=(tool,))(
        _state(
            turn_index=35,
            budget={
                "max_turns": 36,
                "settlement_mode": True,
                "claim_repair_active": True,
                "claim_repair_tool_calls_remaining": 8,
            },
        )
    )

    assert prompt.tools == (tool,)
    assert prompt.segment_metrics["claim_repair_active"] is True
    assert prompt.segment_metrics["provider_tools_disabled_for_settlement"] is False
    assert "persistent security Agent" in prompt.messages[0]["content"]
    assert "repairing only the claims" in prompt.context_message["content"]
    assert "do not broaden reconnaissance" in prompt.context_message["content"]


def test_settlement_wins_over_stale_claim_repair() -> None:
    tool = {
        "type": "function",
        "function": {
            "name": "browser_verify",
            "description": "Bounded browser verification.",
            "parameters": {"type": "object", "properties": {}},
        },
    }
    prompt = HostTargetPromptAssembler(tools=(tool,))(
        _state(
            turn_index=36,
            budget={
                "max_turns": 36,
                "settlement_mode": True,
                "claim_repair_active": True,
                "claim_repair_tool_calls_remaining": 8,
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert prompt.segment_metrics["settlement_mode"] is True
    assert prompt.segment_metrics["claim_repair_active"] is True
    assert context["work_mode"] == "settlement"
    assert context["claim_repair_active"] is True
    assert "execute_tools only when every tool call is resource_read" in context["settlement_policy"]
    assert "request_gate is invalid" in context["settlement_policy"]
    assert "record_state or finish may only persist" in context["settlement_policy"]


def test_claim_repair_keeps_the_normal_system_prefix_byte_stable() -> None:
    tool = {
        "type": "function",
        "function": {
            "name": "curl_http_probe",
            "description": "Bounded HTTP probe.",
            "parameters": {"type": "object", "properties": {}},
        },
    }
    assembler = HostTargetPromptAssembler(tools=(tool,))
    normal = assembler(_state(turn_index=3, budget={"max_turns": 36}))
    repair = assembler(
        _state(
            turn_index=4,
            budget={
                "max_turns": 36,
                "claim_repair_active": True,
                "claim_repair_tool_calls_remaining": 8,
            },
        )
    )

    assert normal.messages[0] == repair.messages[0]
    assert normal.segment_metrics["system_sha"] == repair.segment_metrics["system_sha"]


def test_loaded_skill_guidance_is_durable_until_explicitly_unloaded() -> None:
    state = _state()
    guidance = "# Procedure\n\nUse a benign upload marker, then verify the stored path."
    _merge_capability_result(
        state,
        {
            "tool_id": "skill_load",
            "status": "success",
            "request_arguments": {"name": "file-upload-validation"},
            "payload": {
                "type": "skill_load_result",
                "skill": {
                    "name": "file-upload-validation",
                    "path": "/skills/file-upload-validation/SKILL.md",
                    "summary": "Validate upload handling without executable payloads.",
                    "body": guidance,
                },
                "guidance": guidance,
            },
        },
    )

    context = json.loads(HostTargetPromptAssembler()(state).context_message["content"])

    assert context["loaded_skills"][0]["name"] == "file-upload-validation"
    assert context["loaded_skills"][0]["guidance"] == guidance

    _merge_capability_result(
        state,
        {
            "tool_id": "skill_unload",
            "status": "success",
            "request_arguments": {"name": "file-upload-validation"},
            "payload": {},
        },
    )
    assert state.loaded_skills == {}


def test_loaded_skill_keeps_a_bounded_hot_excerpt_with_the_exact_path() -> None:
    guidance = "1. inspect the upload sink\n" * 240
    prompt = HostTargetPromptAssembler()(
        _state(
            loaded_skills={
                "upload-procedure": {
                    "name": "upload-procedure",
                    "path": "/skills/upload-procedure/SKILL.md",
                    "guidance": guidance[:5_500],
                }
            }
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["loaded_skills"][0]["path"] == "/skills/upload-procedure/SKILL.md"
    assert len(context["loaded_skills"][0]["guidance"]) == 1_800


def test_skill_load_audit_reports_the_body_that_reached_the_agent() -> None:
    result = {
        "tool_id": "skill_load",
        "status": "success",
        "payload": {
            "type": "skill_load_result",
            "skill": {
                "name": "file-upload-validation",
                "path": "/skills/file-upload-validation/SKILL.md",
                "body": "12345678",
            },
        },
        "request_arguments": {"name": "file-upload-validation"},
        "evidence_refs": [],
    }

    compact = _compact_durable_tool_result(result)

    assert compact["loaded_skill"]["name"] == "file-upload-validation"
    assert compact["loaded_skill"]["body_chars"] == 8
    assert compact["loaded_skill"]["body_tokens_estimate"] == 2


def test_content_tools_send_payload_content_not_only_their_status_summary() -> None:
    message = _tool_transcript_message(
        {
            "tool_id": "resource_read",
            "status": "success",
            "summary": "resource_read ok: artifact.txt; mode=full",
            "payload": {
                "content": "proof marker: ACME-123\nroot:x:0:0:root:/root:/bin/bash",
                "truncated": False,
            },
            "request_arguments": {},
            "evidence_refs": [],
        }
    )
    content = json.loads(message["content"])

    assert "ACME-123" in content["output"]
    assert "root:x:0:0" in content["output"]

    mcp_message = _tool_transcript_message(
        {
            "tool_id": "external_mcp:kb:lookup",
            "status": "success",
            "summary": "external MCP call completed",
            "payload": {"result": {"guidance": "Verify the exact sink before claiming impact."}},
            "request_arguments": {},
            "evidence_refs": [],
        }
    )
    mcp_content = json.loads(mcp_message["content"])
    assert "exact sink" in mcp_content["output"]


def test_http_probe_transcript_keeps_body_preview_past_the_headers() -> None:
    message = _tool_transcript_message(
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "summary": "H" * 900 + " BODY_MARKER",
            "request_arguments": {"url": "http://target.test/"},
            "evidence_refs": ["ev-http"],
        }
    )

    content = json.loads(message["content"])

    assert "BODY_MARKER" in content["summary"]
    assert len(content["summary"]) <= 1_200


def test_body_bearing_output_is_not_repeated_in_summary() -> None:
    message = _tool_transcript_message(
        {
            "tool_id": "knowledge_search",
            "status": "success",
            "summary": "Knowledge search returned one cited hit.",
            "payload": {"result": {"guidance": "BODY_MARKER"}},
            "request_arguments": {"url": "http://target.test/"},
            "evidence_refs": ["ev-http"],
        }
    )

    content = json.loads(message["content"])

    assert len(content["summary"]) <= 600
    assert message["content"].count("BODY_MARKER") == 1


def test_model_turn_preserves_the_stable_prefix_and_appends_a_new_state_tail() -> None:
    calls: list[tuple[dict, ...]] = []
    tool_calls: list[tuple[dict, ...]] = []

    def provider(messages, tools):
        calls.append(messages)
        tool_calls.append(tools)
        return {
            "decision": "execute_tools",
            "phase_label": "validate",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item"},
                }
            ],
        }

    tools = (
        {
            "type": "function",
            "function": {
                "name": "curl_http_probe",
                "description": "HTTP request",
                "parameters": {"type": "object", "properties": {}},
            },
        },
    )
    assembler = HostTargetPromptAssembler(tools=tools)
    adapter = HostTargetPromptModelAdapter(provider, assembler=assembler)
    first_state = _state()
    first_prompt = assembler(first_state)

    turn = adapter(first_state)
    second_state, _condition = validate_agent_decision_turn(first_state, turn)
    second_state.transcript.append(
        {
            "role": "tool",
            "tool_call_id": second_state.pending_tool_calls[0]["call_id"],
            "content": '{"status":"completed"}',
        }
    )
    second_prompt = assembler(second_state)

    assert second_prompt.messages[0] == first_prompt.messages[0]
    assert second_prompt.messages[-1] == second_prompt.context_message
    assert second_prompt.segment_metrics["transient_contexts_omitted"] == 0
    assert second_prompt.segment_metrics["replay_context_message_count"] == 1
    assert second_prompt.segment_metrics["replay_context_chars"] > 0
    assert second_prompt.segment_metrics["replay_context_transcript_ratio"] > 0
    context_content = first_prompt.context_message["content"]
    assert any(
        row.get("content") == context_content
        for row in second_state.transcript
        if isinstance(row, dict)
    )
    prior_messages = [
        message
        for message in second_prompt.messages
        if message.get("content") == context_content
    ]
    assert prior_messages
    assert second_prompt.messages.index(prior_messages[0]) < len(
        second_prompt.messages
    ) - 1
    assert calls[0] == first_prompt.messages
    assert tool_calls[0] == tools
    assert first_prompt.segment_metrics["tool_count"] == 1
    assert first_prompt.segment_metrics["tools_sha"]
    assert second_state.context_metrics[-1]["kind"] == "host_target_prompt"
    assistant = next(
        row for row in second_prompt.messages if row.get("role") == "assistant"
    )
    assert assistant["tool_calls"][0]["id"] == second_state.pending_tool_calls[0]["call_id"]
    assert assistant["tool_calls"][0]["function"]["name"] == "curl_http_probe"


def test_old_state_snapshots_are_never_replayed_as_provider_history() -> None:
    state = _state(
        transcript=[
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "current_target_state",
                        "turn_index": 1,
                        "large_snapshot": "x" * 20_000,
                    }
                ),
            },
            {"role": "assistant", "content": '{"decision":"record_state"}'},
        ]
    )

    prompt = HostTargetPromptAssembler()(state)

    assert prompt.segment_metrics["transient_contexts_omitted"] == 1
    assert all(
        "large_snapshot" not in str(message.get("content") or "")
        for message in prompt.messages
    )


def test_transcript_compaction_keeps_durable_workboard_and_evidence() -> None:
    state = _state(
        hypotheses=[{"id": "hyp-durable", "claim": "candidate"}],
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "needs_evidence",
                "missing": ["baseline_pair"],
            }
        },
        evidence_refs=["ev-durable"],
        project_memory=[{"section": "lab", "summary": "DVWA uses MariaDB"}],
        transcript=[
            {
                "role": "user" if index % 2 == 0 else "assistant",
                "content": f"turn-{index} " + ("x" * 300),
            }
            for index in range(80)
        ],
    )
    state.transcript[0] = {
        "role": "assistant",
        "content": json.dumps(
            {
                "decision": "execute_tools",
                "phase_label": "validate",
                "reason": "Test the durable custom mechanism.",
            }
        ),
    }
    state.transcript[1] = {
        "role": "tool",
        "content": json.dumps(
            {
                "kind": "tool_result",
                "tool_id": "curl_http_probe",
                "status": "failed",
                "summary": "connection reset; inspect route before retrying",
                "evidence_refs": ["ev-durable"],
            }
        ),
    }

    compacted, report = compact_host_target_transcript(
        state,
        max_tokens=1_500,
    )

    summary = json.loads(compacted.transcript[0]["content"])
    assert report["compacted"] is True
    assert report["omitted_messages"] > 0
    assert report["target_tokens"] == 1_000
    assert summary["kind"] == "compacted_target_transcript"
    assert summary["durable_state_source"] == "current_target_state"
    assert summary["decision_trace"][0]["decision"] == "execute_tools"
    assert summary["decision_trace"][0]["phase_label"] == "validate"
    assert summary["tool_trace"][0]["tool_id"] == "curl_http_probe"
    assert summary["tool_trace"][0]["evidence_refs"] == ["ev-durable"]
    assert summary["failed_attempts"][0]["status"] == "failed"
    # Durable hypotheses/obligations/memory are intentionally not duplicated:
    # HostTargetPromptAssembler sends them once in current_target_state.
    assert "hypotheses" not in summary
    assert "obligations" not in summary
    assert "project_memory" not in summary
    assert len(compacted.transcript) < len(state.transcript)
    assert compacted.context_metrics[-1]["kind"] == "transcript_compaction"


def test_repeated_compaction_preserves_a_stable_cache_anchor() -> None:
    def messages(start: int, count: int) -> list[dict[str, str]]:
        return [
            {
                "role": "user" if index % 2 == 0 else "assistant",
                "content": json.dumps(
                    {
                        "decision": "execute_tools",
                        "reason": f"turn-{index}-" + ("r" * 600),
                    }
                ),
            }
            for index in range(start, start + count)
        ]

    first, first_report = compact_host_target_transcript(
        _state(transcript=messages(0, 40)),
        max_tokens=2_400,
    )
    assert first_report["compacted"] is True
    root = first.transcript[0]
    assert json.loads(root["content"])["kind"] == "compacted_target_transcript"

    first.transcript.extend(messages(40, 40))
    second, second_report = compact_host_target_transcript(
        first,
        max_tokens=2_400,
    )

    assert second_report["compacted"] is True
    assert second.transcript[0] == root
    assert any(
        json.loads(message["content"]).get("kind")
        == "compacted_target_transcript_delta"
        for message in second.transcript
        if message.get("role") == "user"
        and str(message.get("content") or "").lstrip().startswith("{")
    )


def test_current_turn_context_is_bounded_without_losing_identity_fields() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            target_state={
                "asset_id": "asset-1",
                "observations": [
                    {
                        "observation_id": f"obs-{index}",
                        "summary": "x" * 5_000,
                    }
                    for index in range(80)
                ],
            },
            memory=[
                {
                    "kind": "fact",
                    "summary": "m" * 5_000,
                }
            ]
            * 80,
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["target_state"]["asset_id"] == "asset-1"
    assert len(context["target_state"]["observations"]) == 2
    assert context["target_state"]["observations"][0]["observation_id"] == "obs-78"
    assert context["target_state"]["observations"][-1]["observation_id"] == "obs-79"
    assert len(context["target_state"]["observations"][0]["summary"]) <= 180
    assert len(context["memory"]) == 1
    assert len(context["memory"][0]["summary"]) <= 600
    assert len(prompt.context_message["content"]) < 25_000


def test_coverage_window_keeps_proof_frontier_ahead_of_surface_bookkeeping() -> None:
    passive_inputs = [
        {
            "endpoint": f"http://target.test/page-{index}",
            "method": "GET",
            "location": "query",
            "name": f"field{index}",
        }
        for index in range(20)
    ]
    state = _state(
        input_points=[
            {
                "endpoint": "http://target.test/comment",
                "method": "POST",
                "location": "body_form",
                "name": "message",
            },
            *passive_inputs,
        ],
        obligations={
            "obligation:xss": {
                "id": "obligation:xss",
                "claim_class": "xss",
                "target": "http://target.test/comment",
                "method": "POST",
                "parameter": "message",
                "status": "testing",
            }
        },
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-xss",
                "target": "http://target.test/comment",
                "method": "POST",
                "parameter": "message",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-xss"],
                "suggested_claim_classes": ["xss"],
            }
        ],
    )

    coverage_debt = _current_turn_context(state)["coverage_debt"]
    kinds = [row["kind"] for row in coverage_debt]

    assert kinds[:3] == ["proof", "evidence_triage", "mechanism"]
    assert all(str(row.get("debt_id") or "").strip() for row in coverage_debt)
    assert any(row.get("class") == "xss" for row in coverage_debt)
    # Unreviewed input debt has its own exact-unit projection below; repeating
    # the same rows in coverage_debt only inflated the volatile prompt tail.
    assert "surface_review" not in kinds
    assert _current_turn_context(state)["unreviewed_input_units"]
    settlement_ids = {
        str(row.get("debt_id") or "")
        for key in ("blocking_debts", "deferrable_debts")
        for row in settlement_reading(state).get(key) or ()
    }
    assert {
        str(row["debt_id"]) for row in coverage_debt
    }.issubset(settlement_ids)
    actionable = next(
        row for row in coverage_debt if row.get("evidence_refs") == ["ev-xss"]
    )
    assert actionable["method"] == "POST"
    assert actionable["parameter"] == "message"
    assert actionable["evidence_refs"] == ["ev-xss"]


def test_memory_context_keeps_operator_instructions_before_bookkeeping() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            budget={"context_budget_tokens": 24_000},
            memory=[
                {"kind": "operator_instruction", "summary": "Never test outside approved scope."},
                *[
                    {"kind": "bookkeeping", "summary": f"event {index}"}
                    for index in range(20)
                ],
                {"kind": "durable_fact", "summary": "DVWA is the selected target."},
            ],
        )
    )
    context = json.loads(prompt.context_message["content"])

    kinds = {row["kind"] for row in context["memory"]}
    assert "operator_instruction" in kinds
    assert "durable_fact" in kinds


def test_memory_context_deduplicates_refinements_and_keeps_the_latest_text() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            budget={"context_budget_tokens": 24_000},
            memory=[
                {
                    "memory_id": "session-fact",
                    "kind": "durable_fact",
                    "summary": "old wording",
                    "reinforcement_count": 1,
                },
                {
                    "memory_id": "session-fact",
                    "kind": "durable_fact",
                    "summary": "authenticated as gordonb",
                    "reinforcement_count": 2,
                },
            ],
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert len(context["memory"]) == 1
    assert context["memory"][0]["summary"] == "authenticated as gordonb"


def test_capability_attribution_distinguishes_selection_execution_and_consumption() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            source_tools_used=["skill", "knowledge"],
            loaded_skills={
                "upload-review": {
                    "name": "upload-review",
                    "guidance": "Check upload execution and clean up.",
                }
            },
            tool_shortlist=[
                {
                    "tool_id": "external_mcp:browser:capture",
                    "source": "external_mcp",
                    "used_count": 0,
                }
            ],
            tool_usage={
                "curl_http_probe": {
                    "tool_id": "curl_http_probe",
                    "calls": 3,
                    "successful_calls": 2,
                    "failed_calls": 1,
                    "last_status": "success",
                    "last_turn": 7,
                },
                "external_mcp:browser:capture": {
                    "tool_id": "external_mcp:browser:capture",
                    "calls": 1,
                    "successful_calls": 1,
                    "failed_calls": 0,
                    "last_status": "completed",
                    "last_turn": 8,
                },
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    attribution = context["capability_attribution"]
    assert attribution["skill"]["status"] == "selected_but_not_consumed"
    assert attribution["knowledge"]["status"] == "executed_but_not_consumed"
    assert attribution["external_mcp"]["status"] == "executed_but_not_consumed"
    assert attribution["tools"]["distinct_count"] == 2
    assert attribution["tools"]["call_count"] == 4
    assert attribution["tools"]["failed_call_count"] == 1
    assert attribution["tools"]["mcp_call_count"] == 1
    assert context["source_attribution_pending"] is True
    assert set(context["source_attribution_pending_kinds"]) == {
        "skill",
        "knowledge",
        "external_mcp",
    }
    assert "record_state" in context["source_attribution_action"]


def test_model_source_attribution_decision_clears_the_pending_gate() -> None:
    state = _state(
        source_tools_used=["skill"],
        loaded_skills={
            "upload-review": {
                "name": "upload-review",
                "guidance": "Check upload execution and clean up.",
            }
        },
        source_usage=[
            {
                "claim_id": "session",
                "scope": "session",
                "sources": [],
                "no_source_reason": (
                    "The loaded upload guidance was evaluated but the current "
                    "proof already had a stronger target-bound verifier."
                ),
                "decided_by": "model",
                "turn_index": 4,
            }
        ],
    )

    context = _current_turn_context(state)

    assert context["capability_attribution"]["skill"]["status"] == (
        "evaluated_not_needed"
    )
    assert context["source_attribution_pending"] is False
    assert "source_attribution_action" not in context


def test_capability_shortlist_prioritizes_the_live_proof_lane() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            obligations={
                "obligation:upload": {
                    "id": "obligation:upload",
                    "claim_class": "file_upload",
                    "status": "testing",
                },
                "obligation:xss": {
                    "id": "obligation:xss",
                    "claim_class": "xss",
                    "status": "testing",
                },
            },
            tool_shortlist=[
                {
                    "tool_id": "curl_http_probe",
                    "used_count": 8,
                    "discovered_turn": 20,
                },
                {
                    "tool_id": "webshell_probe",
                    "used_count": 0,
                    "discovered_turn": 2,
                },
                {
                    "tool_id": "browser_verify",
                    "used_count": 0,
                    "discovered_turn": 1,
                },
            ],
        )
    )
    capabilities = json.loads(prompt.context_message["content"])["capability_shortlist"]

    assert all(row["relevant_classes"] for row in capabilities[:2])
    assert "webshell_probe" in {row["tool_id"] for row in capabilities}


def test_proof_frontier_exposes_concrete_browser_and_bruteforce_actions() -> None:
    state = _state(obligations={}, evidence_facts=[])
    rows = _proof_frontier_rows(
        state,
        (
            {
                "class": "xss",
                "effect_kind": "client_execution",
                "units": [
                    {
                        "endpoint": "http://target.test/comments",
                        "method": "POST",
                        "location": "body_form",
                        "name": "comment",
                    }
                ],
            },
            {
                "class": "brute_force",
                "effect_kind": "authentication",
                "units": [
                    {
                        "endpoint": "http://target.test/session",
                        "method": "POST",
                        "location": "body_form",
                        "name": "login_id",
                        "declared_type": "text",
                    },
                    {
                        "endpoint": "http://target.test/session",
                        "method": "POST",
                        "location": "body_form",
                        "name": "proof_secret",
                        "declared_type": "password",
                    },
                ],
            },
            {
                "class": "xss",
                "effect_kind": "client_execution",
                "units": [
                    {
                        "endpoint": "http://target.test/render",
                        "method": "GET",
                        "location": "query",
                        "name": "view",
                    }
                ],
            },
            {
                "class": "csrf",
                "effect_kind": "state_change",
                "units": [
                    {
                        "endpoint": "http://target.test/account/password",
                        "method": "GET",
                        "location": "query",
                        "name": "password_new",
                    }
                ],
            },
            {
                "class": "file_upload",
                "effect_kind": "state_change",
                "units": [
                    {
                        "endpoint": "http://target.test/upload",
                        "method": "POST",
                        "location": "body_form",
                        "name": "uploaded",
                    }
                ],
            },
        ),
        limit=6,
    )
    by_endpoint = {row["endpoint"]: row for row in rows}

    stored_contract = by_endpoint["/comments"]["tool_contract"]
    stored_args = stored_contract["tool_arguments_template"]
    assert stored_contract["tool_id"] == "http_state_change_workflow"
    assert stored_args["change"]["method"] == "POST"
    assert "comment=" in stored_args["change"]["body"]
    assert stored_args["post_change_readback"]["method"] == "GET"
    assert stored_args["effect_probe"]["tool_id"] == "browser_verify"
    assert stored_args["effect_probe"]["arguments"]["script"]["actions"][0][
        "kind"
    ] == "expect"
    assert stored_args["readback"]["assert_not_contains"]

    csrf_contract = by_endpoint["/account/password"]["tool_contract"]
    assert csrf_contract["tool_id"] == "http_state_change_workflow"
    assert csrf_contract["tool_arguments_template"]["change"]["method"] == "GET"
    assert csrf_contract["tool_arguments_template"]["cross_site_origin"].startswith(
        "https://"
    )
    assert csrf_contract["tool_arguments_template"]["rollback"]["query_params"]

    upload_contract = by_endpoint["/upload"]["tool_contract"]
    assert upload_contract["tool_id"] == "http_state_change_workflow"
    assert upload_contract["tool_arguments_template"]["change"][
        "multipart_file"
    ]["name"] == "uploaded"

    dom_args = by_endpoint["/render"]["tool_contract"][
        "tool_arguments_template"
    ]
    assert dom_args["url"] == (
        "http://target.test/render?view=<unique DOM execution marker>"
    )
    assert dom_args["script"]["actions"] == [
        {
            "kind": "expect",
            "script": "document.title.includes('<same unique marker>')",
        }
    ]

    brute_contract = by_endpoint["/session"]["tool_contract"]
    assert brute_contract["tool_id"] == "http_intruder"
    assert brute_contract["tool_arguments_template"]["insertion_point"] == "form:proof_secret"
    assert isinstance(brute_contract["tool_arguments_template"]["payloads"], list)
    assert brute_contract["tool_arguments_template"]["known_valid_payload"]
    assert brute_contract["required_trial_count"] >= 5


def test_new_proof_frontier_exposes_specialist_discovery_hints() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            obligations={
                "obligation:xss": {
                    "id": "obligation:xss",
                    "claim_class": "xss",
                    "status": "testing",
                }
            },
            tool_shortlist=[
                {
                    "tool_id": "curl_http_probe",
                    "used_count": 12,
                    "discovered_turn": 20,
                }
            ],
        )
    )
    frontier = json.loads(prompt.context_message["content"])[
        "frontier_capabilities"
    ]

    assert frontier == [
        {
            "class": "xss",
                "effect_kind": "client_execution",
            "tool_ids": [
                "browser_verify",
                "browser_session_observe",
                "dalfox_xss_scan",
            ],
                "skill_refs": [
                    "wstg-injection",
                    "wstg-inpv-01",
                    "wstg-inpv-02",
                ],
            "evidence_shape": (
                    "browser execution at the exact observed client sink; "
                    "the claimed field must be bound by the evidence"
            ),
            "generic_http_is_fallback_only": True,
        }
    ]


def test_settlement_prompt_exposes_the_complete_closure_frontier() -> None:
    endpoints = [
        f"http://target.test/observed/{index}.php"
        for index in range(30)
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            turn_index=10,
            discovered_endpoints=[
                {"endpoint": endpoint, "method": "GET"}
                for endpoint in endpoints
            ],
            budget={
                "settlement_mode": True,
                "max_turns": 6,
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["work_mode"] == "settlement"
    assert context["unvisited_endpoint_count"] == 30
    assert len(context["discovered_endpoints"]) == 30
    assert len(prompt.context_message["content"]) < 80_000


def test_evidence_access_carries_an_index_summary_not_only_an_id() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            evidence_refs=["ev-1"],
            evidence_index={
                "ev-1": {
                    "kind": "http_exchange",
                    "tool_id": "curl_http_probe",
                    "status": "success",
                    "summary": "POST returned a distinct authenticated body",
                    "artifact_uri": "artifacts/runs/host-1/ev-1.txt",
                    "artifact_hash": "sha256:abc",
                    "agent_read": True,
                }
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    row = context["evidence_access"][0]
    assert row["id"] == "ev-1"
    assert row["read"] is True
    assert row["tool_id"] == "curl_http_probe"
    assert row["summary"] == "POST returned a distinct authenticated body"
    assert row["artifact_uri"] == "artifacts/runs/host-1/ev-1.txt"


def test_stale_coverage_guidance_is_reprojected_after_input_classification() -> None:
    token = {
        "endpoint": "http://target.test/login.php",
        "method": "POST",
        "location": "body_form",
        "name": "user_token",
        "declared_type": "hidden",
    }
    username = {
        "endpoint": "http://target.test/login.php",
        "method": "POST",
        "location": "body_form",
        "name": "username",
        "declared_type": "text",
    }
    prompt = HostTargetPromptAssembler()(
        _state(
            input_points=[token, username],
            coverage_gaps={
                "unreviewed_units": [token, username],
                "unreviewed_unit_count": 2,
                "coverage_requirements": [],
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    gaps = context["coverage_gaps"]
    assert gaps["unreviewed_unit_count"] == 1
    assert [row["name"] for row in context["unreviewed_input_units"]] == [
        "username"
    ]
    assert gaps["context_only_input_count"] == 1
    assert context["proof_relevant_input_count"] == 1


def test_coverage_context_exposes_the_application_sized_frontier() -> None:
    units = [
        {
            "endpoint": f"http://target.test/item/{index}.php",
            "method": "GET",
            "location": "query",
            "name": f"p{index}",
        }
        for index in range(12)
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            input_points=units,
            coverage_gaps={
                "unreviewed_units": units,
                "unreviewed_unit_count": len(units),
                "coverage_requirements": [],
                "work_orders": [],
                "samples": [],
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert len(context["unreviewed_input_units"]) == 6
    assert context["coverage_gaps"]["unreviewed_unit_count"] == 12
    assert "unreviewed_units" not in context["coverage_gaps"]
    assert {
        (row["endpoint"], row["name"])
        for row in context["unreviewed_input_units"]
    } == {
        (f"http://target.test/item/{index}.php", f"p{index}")
        for index in range(6)
    }


def test_coverage_context_keeps_mechanism_units_and_executable_lane_contracts() -> None:
    units = []
    for claim_class, endpoint, name in (
        ("xss", "http://target.test/comment", "body"),
        ("file_upload", "http://target.test/upload", "uploaded"),
        ("csrf", "http://target.test/password", "password_new"),
    ):
        units.append(
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": name,
                "classes": [claim_class],
                "basis": ["ev-observed-semantics"],
                "narrowed": [],
                "reason": "The observed unit supports this mechanism.",
            }
        )
    context = json.loads(
        HostTargetPromptAssembler()(
            _state(
                input_points=units,
                applicability_records=units,
                coverage_gaps={
                    "unreviewed_units": [],
                    "unreviewed_unit_count": 0,
                    "coverage_requirements": [],
                },
            )
        ).context_message["content"]
    )

    gaps = context["coverage_gaps"]
    assert {
        row["class"] for row in gaps["proof_frontier"]
    } == {"xss", "file_upload", "csrf"}
    frontier_by_class = {
        row["class"]: row for row in gaps["proof_frontier"]
    }
    assert "browser_verify" in frontier_by_class["xss"]["tools"]
    assert frontier_by_class["xss"]["tool_contract"]["parameter_selector"] == (
        '[name="body" i]'
    )
    assert (
        "http_state_change_workflow"
        in frontier_by_class["file_upload"]["tools"]
    )


def test_coverage_frontier_groups_shared_mechanism_units_without_losing_parameters() -> None:
    endpoint = "http://target.test/profile"
    units = [
        {
            "endpoint": endpoint,
            "method": "POST",
            "location": "body_form",
            "name": name,
        }
        for name in ("display_name", "bio")
    ]
    context = json.loads(
        HostTargetPromptAssembler()(
            _state(
                input_points=units,
                applicability_records=[
                    {
                        **unit,
                        "classes": ["cross_context_rendering"],
                        "basis": ["ev-profile-form"],
                        "narrowed": [],
                        "reason": "Both fields reach the same persisted rendering path.",
                    }
                    for unit in units
                ],
                coverage_gaps={
                    "unreviewed_units": [],
                    "unreviewed_unit_count": 0,
                    "coverage_requirements": [],
                },
            )
        ).context_message["content"]
    )

    frontier = [
        row
        for row in context["coverage_gaps"]["unresolved_coverage_requirements"]
        if row["class"] == "cross_context_rendering"
    ]
    assert len(frontier) == 1
    assert frontier[0]["unit_count"] == 2
    assert {unit["name"] for unit in frontier[0]["units"]} == {
        "display_name",
        "bio",
    }
    assert context["coverage_gaps"]["unresolved_coverage_requirement_count"] == 2
    assert context["coverage_gaps"]["unresolved_mechanism_group_count"] == 1


def test_proof_frontier_prioritizes_existing_ready_evidence_and_missing_deltas() -> None:
    state = _state(
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": "http://target.test/guestbook",
                "summary": "stored marker executed",
                "evidence_refs": ["ev-browser"],
            }
        ]
    )
    frontier = _proof_frontier_rows(
        state,
        [
            {
                "class": "xss",
                "unit_count": 1,
                "units": [
                    {
                        "endpoint": "http://target.test/guestbook",
                        "method": "POST",
                        "location": "body_form",
                        "name": "message",
                    }
                ],
            },
            {
                "class": "auth",
                "unit_count": 1,
                "units": [
                    {
                        "endpoint": "http://target.test/login",
                        "method": "GET",
                        "location": "query",
                        "name": "username",
                    }
                ],
            },
        ],
        limit=10,
    )
    xss = next(row for row in frontier if row["class"] == "xss")
    auth = next(row for row in frontier if row["class"] == "auth")
    assert frontier[0]["class"] == "xss"
    assert xss["effect_kind"] == "client_execution"
    assert xss["readiness"] == "ready_for_claim"
    assert xss["missing"] == ""
    assert "browser_execution" in xss["observed"]
    assert "browser_verify" in xss["tools"]
    assert xss["tool_contract"]["form_submission_required"] is True
    assert xss["tool_contract"]["parameter_selector"] == '[name="message" i]'
    assert auth["readiness"] == "needs_effect_evidence"
    assert "web_login_form" in auth["tools"]


def test_successful_visit_does_not_force_partial_settlement() -> None:
    endpoint = "http://target.test/docs/guide.pdf"
    prompt = HostTargetPromptAssembler()(
        _state(
            obligations={},
            budget={"settlement_mode": True},
            discovered_endpoints=[{"endpoint": endpoint, "method": "GET"}],
            visited_endpoints=[endpoint],
            input_points=[],
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["allowed_decisions"] == ["execute_tools", "finish"]
    assert context["settlement_read_only_tool_ids"] == ["resource_read"]
    assert context["settlement_complete"] is True
    assert context["settlement_safe_to_finish"] is True
    assert context["settlement_blocking_debt_count"] == 0
    assert context["settlement_deferrable_debt_count"] == 0


def test_successful_visits_do_not_create_surface_review_bookkeeping() -> None:
    endpoints = [
        "http://target.test/docs",
        "http://target.test/about",
        "http://target.test/files",
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            obligations={},
            discovered_endpoints=[
                {"endpoint": endpoint, "method": "GET"}
                for endpoint in endpoints
            ],
            visited_endpoints=endpoints,
            input_points=[],
        )
    )
    context = json.loads(prompt.context_message["content"])
    reviews = context["coverage_gaps"]["unresolved_surface_reviews"]

    assert reviews == []
    assert context["surface_review_records"] == []
    assert context["settlement_complete"] is True


def test_context_exposes_a_model_owned_breadth_queue() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            discovered_endpoints=[
                {"endpoint": "http://target.test/next", "method": "POST"}
            ],
            visited_endpoints=["http://target.test/busy"],
            surface_focus_streaks={"http://target.test/busy": 3},
            last_surface_targets=["http://target.test/busy"],
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["exploration"]["switch_recommended"] is True
    assert context["exploration"]["recommended_surfaces"][0]["endpoint"] == (
        "http://target.test/next"
    )
    assert "fixed vulnerability-class checklist" in context["exploration"]["policy"]


def test_context_exposes_exact_enforced_coverage_action() -> None:
    candidate = {
        "kind": "endpoint_visit",
        "unit": {
            "endpoint": "http://target.test/next",
            "method": "GET",
        },
        "basis": "unvisited_endpoint",
    }
    context = _current_turn_context(
        _state(
            budget={"coverage_lane_required_candidates": [candidate]},
        )
    )

    assert context["required_coverage_actions"] == [
        {
            "kind": "endpoint_visit",
            "class": "",
            "endpoint": "http://target.test/next",
            "method": "GET",
            "parameter": "",
            "basis": "unvisited_endpoint",
            "evidence_shape": "",
        }
    ]


def test_planner_knowledge_stays_visible_and_has_truthful_attribution() -> None:
    context = _current_turn_context(
        _state(
            target_state={
                "knowledge_hints": [
                    {
                        "source_id": "kb-web-session",
                        "chunk_id": "chunk-7",
                        "title": "Session rotation review",
                        "trust_level": "reviewed",
                        "excerpt": "Compare identifier validity before and after authentication.",
                    }
                ]
            }
        )
    )

    assert context["knowledge_hints"][0]["source_id"] == "kb-web-session"
    assert context["knowledge_hints"][0]["excerpt"].startswith("Compare identifier")
    assert context["capability_attribution"]["knowledge"]["status"] == (
        "provided_but_not_consumed"
    )
    assert context["capability_attribution"]["knowledge"]["available_count"] == 1


def test_loaded_skill_remains_in_the_bounded_source_shortlist() -> None:
    context = _current_turn_context(
        _state(
            source_shortlist=[
                {"name": "generic-a", "score": 10},
                {"name": "generic-b", "score": 9},
                {"name": "generic-c", "score": 8},
                {
                    "name": "selected-method",
                    "score": 2,
                    "loaded": True,
                    "summary": "Selected methodology",
                },
            ]
        )
    )

    assert context["source_shortlist"][0]["name"] == "selected-method"
    assert context["source_shortlist"][0]["loaded"] is True


def test_live_mechanism_source_ranks_ahead_of_an_unrelated_loaded_skill() -> None:
    context = _current_turn_context(
        _state(
            obligations={
                "obligation:csrf": {
                    "id": "obligation:csrf",
                    "claim_class": "csrf",
                    "target": "http://target.test/account",
                    "status": "testing",
                }
            },
            source_shortlist=[
                {
                    "name": "unrelated-loaded",
                    "score": 30,
                    "loaded": True,
                    "summary": "Unrelated methodology",
                },
                {
                    "name": "wstg-sess-05",
                    "score": 1,
                    "summary": "Cross-site request forgery review",
                },
            ],
        )
    )

    assert context["source_shortlist"][0]["name"] == "wstg-sess-05"


def test_deferred_claim_exposes_an_executable_repair_plan() -> None:
    context = _current_turn_context(
        _state(
            obligations={
                "obligation:csrf": {
                    "id": "obligation:csrf",
                    "claim_class": "csrf",
                    "effect_kind": "state_change",
                    "target": "http://target.test/account",
                    "status": "testing",
                    "claim_contract_gap": (
                        "csrf_requires_verified_change_readback_rollback"
                    ),
                }
            }
        )
    )

    obligation = context["obligations"][0]
    assert obligation["claim_contract_gap"] == (
        "csrf_requires_verified_change_readback_rollback"
    )
    assert "csrf_state_change" in obligation["repair_plan"][
        "required_evidence_kinds"
    ]
    assert "http_state_change_workflow" in obligation["repair_plan"][
        "candidate_tools"
    ]


def test_deferred_claim_draft_survives_context_projection() -> None:
    context = _current_turn_context(
        _state(
            deferred_claim_drafts=[
                {
                    "obligation_id": "obligation:xss",
                    "claim_class": "xss",
                    "target": "http://target.test/comment",
                    "method": "POST",
                    "parameter": "message",
                    "claim": "Stored content executes in the browser.",
                    "evidence_refs": ["ev-diff"],
                    "reason": "xss_requires_browser_execution_evidence",
                }
            ]
        )
    )

    draft = context["deferred_claim_drafts"][0]
    assert draft["claim_class"] == "xss"
    assert draft["evidence_refs"] == ["ev-diff"]
    assert "browser_execution" in draft["reason"]


def test_context_separates_control_fields_from_unreviewed_proof_inputs() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            input_points=[
                {
                    "endpoint": "http://target.test/login.php",
                    "method": "POST",
                    "location": "body_form",
                    "name": "user_token",
                    "declared_type": "hidden",
                },
                {
                    "endpoint": "http://target.test/search",
                    "method": "GET",
                    "location": "query",
                    "name": "q",
                },
            ],
            coverage_gaps={"unreviewed_units": [], "coverage_requirements": []},
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["context_only_input_count"] == 1
    assert context["context_only_input_units"][0]["name"] == "user_token"
    assert [row["name"] for row in context["unreviewed_input_units"]] == ["q"]


def test_coverage_context_exposes_derived_unresolved_unit_class_work() -> None:
    unit = {
        "endpoint": "http://target.test/item/1.php",
        "method": "GET",
        "location": "query",
        "name": "id",
    }
    prompt = HostTargetPromptAssembler()(
        _state(
            input_points=[unit],
            applicability_records=[
                {
                    **unit,
                    "classes": ["sqli"],
                    "basis": ["ev-static-reflection"],
                    "narrowed": [],
                    "reason": "The parameter is reflected and has not been judged yet.",
                }
            ],
            coverage_gaps={
                "unreviewed_units": [],
                "unreviewed_unit_count": 0,
                "coverage_requirements": [],
                "coverage_requirement_count": 0,
            },
        )
    )
    context = json.loads(prompt.context_message["content"])
    gaps = context["coverage_gaps"]

    assert "coverage_requirement_count" not in gaps
    assert "excluded_from_host_decisions" in gaps["class_floor_policy"]
    assert gaps["unresolved_coverage_requirement_count"] == 1
    unresolved = gaps["unresolved_coverage_requirements"]
    assert len(unresolved) == 1
    assert unresolved[0]["class"] == "sqli"
    assert unresolved[0]["name"] == "id"
    assert unresolved[0]["basis"] in {
        "model_applicability_requires_verdict_or_narrowing",
        "surface_semantics_requires_review_or_justified_narrowing",
    }
    assert "unresolved_coverage_requirements" in str(prompt.messages[0]["content"])


def test_stage1_class_floor_is_not_injected_into_host_decisions() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            coverage_gaps={
                "untried_classes": [{"class": "sqli", "units": 3}],
                "work_orders": [{"class": "xss", "unit": {"endpoint": "http://target.test/"}}],
            }
        )
    )
    gaps = json.loads(prompt.context_message["content"])["coverage_gaps"]

    assert "untried_classes" not in gaps
    assert "work_orders" not in gaps
    assert "excluded_from_host_decisions" in gaps["class_floor_policy"]


def test_one_million_token_window_batches_the_frontier_but_keeps_counts_complete() -> None:
    units = [
        {
            "endpoint": f"http://target.test/item/{index}.php",
            "method": "GET",
            "location": "query",
            "name": f"p{index}",
        }
        for index in range(30)
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            budget={"context_budget_tokens": 900_000},
            input_points=units,
            hypotheses=[
                {"id": f"hyp-{index}", "claim": f"candidate {index}"}
                for index in range(15)
            ],
            applicability_records=[
                {
                    **units[index % len(units)],
                    "classes": [],
                    "narrowed": ["sqli"],
                    "basis": ["ev-1"],
                    "reason": "not applicable",
                }
                for index in range(12)
            ],
            target_state={
                "observations": [
                    {"observation_id": f"obs-{index}", "summary": "x" * 100}
                    for index in range(10)
                ]
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["input_point_count"] == 30
    assert len(context["unreviewed_input_units"]) == 6
    assert len(context["hypotheses"]) == 4
    assert len(context["applicability_records"]) == 4
    assert len(context["target_state"]["observations"]) == 2
    # Keep the volatile state tail small enough that the append-only
    # system/scope/transcript prefix dominates provider prompt-cache credit.
    assert len(prompt.context_message["content"]) < 13_000


def test_hard_context_compaction_preserves_all_actionable_evidence_opportunities() -> None:
    opportunities = [
        {
            "opportunity_id": "xss-browser",
            "target": "http://target.test/xss",
            "method": "GET",
            "parameter": "q",
            "fact_kinds": ["browser_execution"],
            "evidence_refs": ["ev-xss"],
            "suggested_claim_classes": ["xss"],
        },
        {
            "opportunity_id": "post-diff",
            "target": "http://target.test/comments",
            "method": "POST",
            "parameter": "message",
            "fact_kinds": ["http_differential", "http_response"],
            "evidence_refs": ["ev-post"],
            "suggested_claim_classes": [],
        },
        {
            "opportunity_id": "blind-diff",
            "target": "http://target.test/blind",
            "method": "GET",
            "parameter": "id",
            "fact_kinds": ["http_differential", "http_response"],
            "evidence_refs": ["ev-blind"],
            "suggested_claim_classes": [],
        },
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            budget={"settlement_mode": True, "max_turns": 96},
            evidence_opportunities=opportunities,
            applicability_records=[
                {
                    "endpoint": f"http://target.test/items/{index}",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                    "classes": ["sqli"],
                    "basis": ["ev-" + str(index)],
                    "reason": "Observed input requires review.",
                }
                for index in range(40)
            ],
            target_state={
                "observations": [
                    {"summary": "x" * 800} for _ in range(20)
                ]
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert [
        row["opportunity_id"]
        for row in context["evidence_opportunities"]
    ] == ["xss-browser", "blind-diff", "post-diff"]
    assert context["context_projection"]["omitted_lists"].get(
        "evidence_opportunities", 0
    ) == 0
    assert len(prompt.context_message["content"]) <= 28_000


def test_r178_frozen_state_projects_without_replaying_redundant_history() -> None:
    fixture = ROOT / "docs" / "history" / "runs" / "r178-final-state.json.gz"
    with gzip.open(fixture, "rt", encoding="utf-8") as handle:
        payload = json.load(handle)
    state = HostTargetLoopState.model_validate(payload["state"])

    projected_transcript, metrics = _provider_history_projection(
        state.transcript,
        max_chars_before_compaction=400_000,
    )
    context = _bounded_turn_context(
        _current_turn_context(state),
        max_chars=28_000,
        list_limits={
            "unreviewed": 48,
            "endpoints": 48,
            "surface_review_records": 48,
            "unresolved_surface_reviews": 8,
            "context_only": 12,
            "coverage": 32,
            "applicability": 48,
        },
    )

    assert metrics["history_projection_compacted_messages"] == 352
    assert len(json.dumps(projected_transcript, ensure_ascii=False)) <= 140_000
    assert len(json.dumps(context, ensure_ascii=False, sort_keys=True)) <= 28_000
    assert context["coverage_debt"]
    assert {
        row["opportunity_id"]
        for row in context["evidence_opportunities"]
    } >= {
        "evidence-opportunity-934c84212d66b742",
        "evidence-opportunity-bc2f3a9faefeabee",
    }


def test_claim_ready_contracts_survive_the_standard_context_compression() -> None:
    opportunities = [
        {
            "opportunity_id": f"opportunity-{index}",
            "target": f"http://target.test/items/{index}",
            "method": "POST",
            "parameter": "value",
            "fact_kinds": ["http_differential", "http_response"],
            "evidence_refs": [f"ev-{index}"],
                "suggested_claim_classes": ["sqli"],
        }
        for index in range(10)
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            budget={"max_turns": 96},
            evidence_opportunities=opportunities,
            applicability_records=[
                {
                    "endpoint": f"http://target.test/other/{index}",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                    "classes": ["sqli"],
                    "basis": ["ev-" + str(index)],
                    "reason": "Observed input requires review.",
                }
                for index in range(40)
            ],
            target_state={
                "observations": [{"summary": "x" * 800} for _ in range(20)]
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert len(context["claim_ready_opportunities"]) == 4
    first = context["claim_ready_opportunities"][0]
    assert first["obligation_id"] == "opportunity:opportunity-0"
    assert first["target"] == "http://target.test/items/0"
    assert first["method"] == "POST"
    assert first["parameter"] == "value"
    assert first["evidence_refs"] == ["ev-0"]
    assert first["suggested_claim_classes"] == ["sqli"]
    assert len(prompt.context_message["content"]) <= 16_000


def test_dense_host_state_keeps_the_hard_context_cap_and_all_mechanism_classes() -> None:
    units = [
        {
            "endpoint": "http://target.test/search",
            "method": "GET",
            "location": "query",
            "name": "id",
        },
        {
            "endpoint": "http://target.test/upload",
            "method": "POST",
            "location": "upload",
            "name": "file",
            "declared_type": "file",
        },
        {
            "endpoint": "http://target.test/comment",
            "method": "POST",
            "location": "body_form",
            "name": "message",
            "declared_type": "textarea",
        },
        {
            "endpoint": "http://target.test/switch",
            "method": "POST",
            "location": "body_form",
            "name": "password_new",
        },
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            budget={"claim_repair_active": True},
            input_points=units,
            coverage_gaps={
                "unreviewed_units": units,
                "unreviewed_unit_count": len(units),
                "unresolved_surface_reviews": [
                    {"endpoint": "http://target.test/" + "x" * 500}
                    for _ in range(20)
                ],
            },
            target_state={
                "url": "http://target.test/",
                "observations": [
                    {"summary": "large observation " * 500} for _ in range(40)
                ],
            },
            hypotheses=[
                {"id": f"hyp-{index}", "claim": "claim " * 400}
                for index in range(20)
            ],
        )
    )
    context = json.loads(prompt.context_message["content"])
    classes = {
        row["class"] for row in context["coverage_gaps"]["proof_frontier"]
    }

    assert len(prompt.context_message["content"]) <= 16_000
    assert {"sqli", "file_upload", "xss", "csrf"} <= classes


def test_hard_context_cap_preserves_mutation_skill_knowledge_and_capabilities() -> None:
    units = [
        {
            "endpoint": f"http://target.test/route/{index}",
            "method": "POST",
            "location": "body_form",
            "name": f"field{index}",
        }
        for index in range(50)
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            input_points=units,
            coverage_gaps={
                "unreviewed_units": units,
                "unreviewed_unit_count": len(units),
            },
            target_state={
                "observations": [
                    {"summary": "large observation " * 200}
                    for _ in range(40)
                ],
                "knowledge_hints": [
                    {
                        "source_id": "kb-session",
                        "chunk_id": "chunk-1",
                        "excerpt": "Compare session identity before and after login.",
                    }
                ],
            },
            loaded_skills={
                "selected-method": {
                    "name": "selected-method",
                    "guidance": "Use the selected target-bound validation method. " * 80,
                }
            },
            source_shortlist=[
                {"name": "generic", "score": 10},
                {"name": "selected-method", "score": 1, "loaded": True},
            ],
            durable_mutations=[
                {
                    "mutation_id": "mutation-1",
                    "endpoint": "http://target.test/route/0",
                    "cleanup_status": "pending",
                }
            ],
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert len(prompt.context_message["content"]) <= 16_000
    assert context["knowledge_hints"][0]["source_id"] == "kb-session"
    assert context["knowledge_hints"][0]["excerpt"].startswith(
        "Compare session identity"
    )
    assert context["loaded_skills"][0]["name"] == "selected-method"
    assert context["source_shortlist"][0]["name"] == "selected-method"
    assert context["durable_mutations"][0]["mutation_id"] == "mutation-1"


def test_claim_repair_context_obeys_hard_cap_and_keeps_claim_contracts() -> None:
    opportunities = [
        {
            "opportunity_id": f"opportunity-{index}",
            "target": f"http://target.test/items/{index}",
            "method": "POST",
            "parameter": "value",
            "fact_kinds": ["http_differential", "http_response"],
            "evidence_refs": [f"ev-{index}"],
            "suggested_claim_classes": ["sqli"],
        }
        for index in range(10)
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            budget={"claim_repair_active": True},
            evidence_opportunities=opportunities,
            applicability_records=[
                {
                    "endpoint": f"http://target.test/other/{index}",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                    "classes": ["sqli"],
                    "basis": [f"ev-{index}"],
                    "reason": "Observed input requires review.",
                }
                for index in range(40)
            ],
            target_state={
                "observations": [
                    {"summary": "large observation " * 200}
                    for _ in range(40)
                ]
            },
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert len(prompt.context_message["content"]) <= 16_000
    assert context["work_mode"] == "claim_repair"
    assert context["claim_ready_opportunities"]
    assert context["claim_ready_opportunities"][0]["evidence_refs"] == ["ev-0"]


def test_unvisited_endpoint_context_exposes_a_short_application_inventory() -> None:
    endpoints = [
        {"endpoint": f"http://target.test/route/{index}", "method": "GET"}
        for index in range(12)
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            discovered_endpoints=endpoints,
            coverage_gaps={"unvisited_endpoint_count": 12},
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert len(context["discovered_endpoints"]) == 6
    assert context["unvisited_endpoint_count"] == 12
    assert {
        row["endpoint"] for row in context["discovered_endpoints"]
        }.issubset({row["endpoint"] for row in endpoints})


def test_visited_endpoint_is_not_resurrected_as_a_static_surface_debt() -> None:
    endpoint = "http://target.test/visited"
    prompt = HostTargetPromptAssembler()(
        _state(
            discovered_endpoints=[{"endpoint": endpoint, "method": "GET"}],
            visited_endpoints=[endpoint],
            coverage_gaps={"unvisited_endpoint_count": 12},
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["unvisited_endpoint_count"] == 0
    assert context["unreviewed_visited_endpoint_count"] == 0
    assert context["unreviewed_visited_endpoints"] == []


def test_unvisited_endpoint_context_is_capped_at_a_six_item_working_batch() -> None:
    endpoints = [
        {"endpoint": f"http://target.test/route/{index}", "method": "GET"}
        for index in range(70)
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            discovered_endpoints=endpoints,
            coverage_gaps={"unvisited_endpoint_count": 70},
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert len(context["discovered_endpoints"]) == 6
    assert context["unvisited_endpoint_count"] == 70


def test_coverage_counts_are_not_truncated_to_prompt_batch_size() -> None:
    units = [
        {
            "endpoint": f"http://target.test/item/{index}.php",
            "method": "GET",
            "location": "query",
            "name": f"p{index}",
        }
        for index in range(50)
    ]
    endpoints = [
        {"endpoint": f"http://target.test/route/{index}", "method": "GET"}
        for index in range(70)
    ]
    context = json.loads(
        HostTargetPromptAssembler()(
            _state(input_points=units, discovered_endpoints=endpoints)
        ).context_message["content"]
    )

    assert len(context["unreviewed_input_units"]) < 50
    assert context["coverage_gaps"]["unreviewed_unit_count"] == 50
    assert len(context["discovered_endpoints"]) < 70
    assert context["unvisited_endpoint_count"] == 70


def test_default_transcript_budget_compacts_before_the_provider_prompt_bloats() -> None:
    transcript = [
        {
            "role": "user" if index % 2 else "assistant",
            "content": json.dumps(
                {
                    "decision": "execute_tools",
                    "reason": "r" * 5_000,
                    "turn": index,
                }
            ),
        }
        for index in range(14)
    ]

    compacted, report = compact_host_target_transcript(
        _state(transcript=transcript)
    )

    assert report["compacted"] is True
    assert report["ceiling_tokens"] == 12_000
    assert report["transcript_chars_after"] < report["transcript_chars_before"]


def test_provider_history_projection_compacts_before_the_transcript_ceiling() -> None:
    transcript = [
        {
            "role": "user" if index % 2 else "assistant",
            "content": json.dumps(
                {
                    "decision": "execute_tools",
                    "reason": "r" * 5_000,
                    "turn": index,
                }
            ),
        }
        for index in range(120)
    ]

    _projected, report = _provider_history_projection(
        transcript,
        max_chars_before_compaction=316_800,
    )

    assert report["history_projection_chunk_count"] > 0
    assert report["history_projection_compacted_messages"] > 0
    assert report["history_projection_saved_chars"] > 0

    prompt = HostTargetPromptAssembler()(
        _state(
            transcript=transcript,
            budget={"transcript_max_tokens": 316_800},
        )
    )
    assert prompt.segment_metrics["history_projection_chunk_count"] > 0
    assert prompt.segment_metrics["history_projection_compacted_messages"] > 0
    assert prompt.segment_metrics["history_projection_saved_chars"] > 0


def test_provider_history_projection_still_compacts_a_small_transcript_ceiling() -> None:
    transcript = [
        {
            "role": "user" if index % 2 else "assistant",
            "content": json.dumps({"turn": index, "reason": "r" * 3_000}),
        }
        for index in range(120)
    ]

    prompt = HostTargetPromptAssembler()(
        _state(
            transcript=transcript,
            budget={"transcript_max_tokens": 48_000},
        )
    )

    assert prompt.segment_metrics["history_projection_chunk_count"] > 0
    assert prompt.segment_metrics["history_projection_compacted_messages"] > 0


def test_r180_keeps_the_durable_workset_but_bounds_the_provider_projection() -> None:
    fixture = ROOT / "docs" / "history" / "runs" / "r180-final-state.json.gz"
    with gzip.open(fixture, "rt", encoding="utf-8-sig") as handle:
        payload = json.load(handle)
    state = HostTargetLoopState.model_validate(payload["state"])

    prompt = HostTargetPromptAssembler()(state)

    assert state.budget["transcript_max_tokens"] == 316_800
    assert state.budget["transcript_max_tokens"] == 316_800
    assert len(state.transcript) > 0
    assert prompt.segment_metrics["history_projection_chunk_count"] > 0
    assert prompt.segment_metrics["history_projection_compacted_messages"] > 0


def test_host_compaction_can_keep_only_the_recent_quarter() -> None:
    transcript = [
        {
            "role": "user" if index % 2 else "assistant",
            "content": json.dumps({"turn": index, "reason": "r" * 1_000}),
        }
        for index in range(80)
    ]

    compacted, report = compact_host_target_transcript(
        _state(transcript=transcript, budget={"transcript_max_tokens": 12_000}),
        compact_to_ratio=0.25,
    )

    assert report["compacted"] is True
    assert report["target_tokens"] == 3_000
    assert report["transcript_tokens_after"] < 5_000


def test_host_compaction_honours_a_ten_percent_target_window() -> None:
    transcript = [
        {
            "role": "user" if index % 2 else "assistant",
            "content": json.dumps({"turn": index, "reason": "r" * 2_000}),
        }
        for index in range(80)
    ]

    _compacted, report = compact_host_target_transcript(
        _state(transcript=transcript, budget={"transcript_max_tokens": 12_000}),
        compact_to_ratio=0.10,
    )

    assert report["compacted"] is True
    assert report["target_tokens"] == 1_200
    assert report["transcript_tokens_after"] <= report["target_tokens"]


def test_large_context_window_uses_an_absolute_working_set_not_full_capacity() -> None:
    transcript = [
        {
            "role": "user" if index % 2 else "assistant",
            "content": json.dumps({"turn": index, "reason": "r" * 3_000}),
        }
        for index in range(100)
    ]

    compacted, report = compact_host_target_transcript(
        _state(transcript=transcript, budget={"transcript_max_tokens": 48_000}),
        compact_to_ratio=0.25,
    )

    assert report["compacted"] is True
    assert report["ceiling_tokens"] == 48_000
    assert report["target_tokens"] == 12_000
    assert report["transcript_tokens_after"] < 48_000


def test_authentication_fact_survives_a_long_http_observation_tail() -> None:
    rows = [
        {
            "fact_id": "auth-fact",
            "kind": "authentication_success",
            "target": "http://target.test/login.php",
            "summary": "Session-aware form login completed",
            "evidence_refs": ["ev-auth"],
        },
        *[
            {
                "fact_id": f"http-{index}",
                "kind": "http_response",
                "target": "http://target.test/item",
                "summary": f"HTTP {200 + index % 3}",
                "evidence_refs": [f"ev-{index}"],
            }
            for index in range(120)
        ],
    ]

    bounded = bounded_typed_evidence_facts(rows, limit=96)
    visible = priority_typed_evidence_facts(bounded, limit=24)

    assert len(bounded) == 96
    assert any(row["kind"] == "authentication_success" for row in bounded)
    assert any(row["kind"] == "authentication_success" for row in visible)


def test_adapter_declared_durable_fact_survives_without_a_class_whitelist() -> None:
    rows = [
        {
            "fact_id": "future-effect",
            "kind": "future_unknown_effect",
            "durable": True,
            "target": "http://target.test/workflow",
            "summary": "A future typed effect proved target-side behavior.",
            "evidence_refs": ["ev-future"],
        },
        *[
            {
                "fact_id": f"noise-{index}",
                "kind": "http_response",
                "target": "http://target.test/item",
                "summary": f"HTTP {200 + index % 3}",
                "evidence_refs": [f"ev-{index}"],
            }
            for index in range(120)
        ],
    ]

    bounded = bounded_typed_evidence_facts(rows, limit=96)
    visible = priority_typed_evidence_facts(bounded, limit=24)

    assert len(bounded) == 96
    assert any(row.get("fact_id") == "future-effect" for row in bounded)
    assert any(row.get("fact_id") == "future-effect" for row in visible)


def test_evidence_opportunities_reach_the_decision_surface_compactly() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            evidence_index={
                "ev-diff": {
                    "target_binding": {
                        "url": "http://target.test/workflow?mode=control"
                    }
                }
            },
            evidence_opportunities=[
                {
                    "opportunity_id": "opp-1",
                    "target": "http://target.test/workflow",
                    "method": "POST",
                    "parameter": "mode",
                    "fact_kinds": ["http_differential"],
                    "evidence_refs": ["ev-diff"],
                    "observations": ["control and payload changed target state"],
                    "suggested_claim_classes": ["novel_workflow_confusion"],
                    "raw_debug": "not needed in the hot context",
                }
            ]
        )
    )

    context = json.loads(prompt.context_message["content"])
    opportunity = context["evidence_opportunities"][0]
    assert opportunity["opportunity_id"] == "opp-1"
    assert opportunity["evidence_refs"] == ["ev-diff"]
    assert opportunity["evidence_urls"] == [
        "http://target.test/workflow?mode=control"
    ]
    assert opportunity["suggested_claim_classes"] == ["novel_workflow_confusion"]
    assert "raw_debug" not in opportunity


def test_prompt_exposes_login_established_session_as_reusable_auth_state() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            target_state={
                "auth_context": {
                    "authenticated_session_count": 1,
                    "sessions": [
                        {
                            "session_id": "browser-auth",
                            "source": "browser_verify",
                            "authenticated": True,
                            "authenticated_reusable": True,
                            "usable": True,
                            "cookie_names": ["PHPSESSID"],
                        }
                    ],
                }
            }
        )
    )
    context = json.loads(prompt.context_message["content"])

    summary = context["auth_session_summary"]
    assert summary["authenticated_session_count"] == 1
    assert summary["authenticated_sessions"][0]["session_id"] == "browser-auth"
    assert "reuse" in summary["guidance"].lower()


def test_tool_guidance_payloads_are_bounded_before_they_enter_transcript() -> None:
    from netsec_agent_framework.host_target_loop import _MODEL_OUTPUT_TOOL_LIMITS

    assert _MODEL_OUTPUT_TOOL_LIMITS["resource_read"] <= 3_000
    assert _MODEL_OUTPUT_TOOL_LIMITS["tool_search"] <= 5_000
    assert _MODEL_OUTPUT_TOOL_LIMITS["knowledge_search"] <= 4_000


def test_transcript_cost_metrics_attribute_role_and_guidance_kind() -> None:
    by_role, by_kind = _transcript_char_breakdown(
        (
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "coverage_lane_checkpoint",
                        "instruction": "Review the live frontier.",
                    }
                ),
            },
            {
                "role": "assistant",
                "content": json.dumps({"decision": "execute_tools"}),
                "tool_calls": [{"id": "call-1"}],
            },
            {
                "role": "tool",
                "tool_call_id": "call-1",
                "content": json.dumps(
                    {"kind": "tool_result", "tool_id": "curl_http_probe"}
                ),
            },
        )
    )

    assert set(by_role) == {"assistant", "tool", "user"}
    assert by_kind["coverage_lane_checkpoint"] > 0
    assert by_kind["assistant_tool_calls"] > 0
    assert by_kind["tool_result"] > 0


def test_terminal_obligations_cannot_hide_open_work_from_the_model() -> None:
    obligations = {
        f"terminal-{index:03d}": {
            "id": f"terminal-{index:03d}",
            "status": "accepted",
            "claim": "already judged",
        }
        for index in range(40)
    }
    obligations["open-new"] = {
        "id": "open-new",
        "status": "pending",
        "claim": "new testable work",
        "evidence_criteria": ["target-bound effect"],
    }

    prompt = HostTargetPromptAssembler()(
        _state(
            obligations=obligations,
            turn_index=3,
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["open_obligation_ids"] == ["open-new"]
    assert context["open_obligation_count"] == 1
    assert context["terminal_obligation_count"] == 40
    assert context["obligations"][0]["id"] == "open-new"
    assert context["obligation_window"]["returned"] == 1


def test_large_obligation_and_surface_workboards_page_instead_of_vanishing() -> None:
    obligations = {
        f"open-{index:03d}": {
            "id": f"open-{index:03d}",
            "status": "pending",
            "claim": f"work-{index}",
        }
        for index in range(120)
    }
    surfaces = [
        {
            "surface_id": f"surface-{index:03d}",
            "claim_class": "input",
            "target": f"https://target.test/item/{index}",
        }
        for index in range(70)
    ]
    prompt = HostTargetPromptAssembler()(
        _state(
            obligations=obligations,
            target_state={"candidate_surfaces": surfaces},
            turn_index=1,
        )
    )
    context = json.loads(prompt.context_message["content"])

    assert context["open_obligation_count"] == 120
    assert len(context["open_obligation_ids"]) == 32
    assert context["obligation_window"] == {
            "start": 8,
            "returned": 8,
        "total_open": 120,
        "has_more": True,
        "max_open_ids": 32,
    }
    assert context["obligations"][0]["id"] == "open-008"
    surface_window = context["target_state"]["inventory_windows"][
        "candidate_surfaces"
    ]
    assert surface_window == {
        "start": 3,
        "returned": 3,
        "total": 70,
        "has_more": True,
    }
    assert context["target_state"]["candidate_surfaces"][0]["surface_id"] == (
        "surface-003"
    )


def test_old_checkpoint_gets_provider_tool_pairing_recovered() -> None:
    state = _state(
        transcript=[
            {
                "role": "assistant",
                "content": json.dumps(
                    {
                        "decision": "execute_tools",
                        "tool_calls": [
                            {
                                "call_id": "call-old-1",
                                "tool_id": "curl_http_probe",
                                "arguments": {"url": "http://target.test/item"},
                            }
                        ],
                    }
                ),
            },
            {
                "role": "tool",
                "tool_call_id": "call-old-1",
                "content": '{"kind":"tool_result","status":"completed"}',
            },
        ]
    )

    prompt = HostTargetPromptAssembler()(state)
    assistant = next(row for row in prompt.messages if row.get("role") == "assistant")
    tool = next(row for row in prompt.messages if row.get("role") == "tool")

    assert assistant["tool_calls"][0]["id"] == "call-old-1"
    assert assistant["tool_calls"][0]["function"]["name"] == "curl_http_probe"
    assert tool["tool_call_id"] == "call-old-1"


def test_orphan_tool_row_is_not_sent_to_the_provider() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            transcript=[
                {
                    "role": "tool",
                    "tool_call_id": "call-with-no-assistant",
                    "content": '{"kind":"tool_result"}',
                }
            ]
        )
    )

    assert all(row.get("role") != "tool" for row in prompt.messages)


def test_assistant_tool_call_without_all_results_is_omitted() -> None:
    prompt = HostTargetPromptAssembler()(
        _state(
            transcript=[
                {
                    "role": "assistant",
                    "content": '{"decision":"execute_tools"}',
                    "tool_calls": [
                        {
                            "id": "call-1",
                            "type": "function",
                            "function": {
                                "name": "curl_http_probe",
                                "arguments": "{}",
                            },
                        },
                        {
                            "id": "call-2",
                            "type": "function",
                            "function": {
                                "name": "curl_http_probe",
                                "arguments": "{}",
                            },
                        },
                    ],
                },
                {
                    "role": "tool",
                    "tool_call_id": "call-1",
                    "content": '{"status":"success"}',
                },
                {
                    "role": "user",
                    "content": '{"kind":"next_turn"}',
                },
            ]
        )
    )

    assert all(row.get("role") != "tool" for row in prompt.messages)
    assert all(
        not row.get("tool_calls")
        for row in prompt.messages
        if row.get("role") == "assistant"
    )
    assert any(
        row.get("content") == '{"kind":"next_turn"}'
        for row in prompt.messages
    )


def test_runner_replays_one_provider_context_snapshot() -> None:
    adapter = HostTargetPromptModelAdapter(
        lambda _messages, _tools: {"decision": "finish"}
    )
    runner = HostTargetLoopRunner(
        model_turn=adapter,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        }
    )

    result = runner.run(state)

    assert result.status == "finished"
    assistant_rows = [
        row
        for row in result.state.transcript
        if row.get("role") == "assistant"
    ]
    assert assistant_rows
    assert json.loads(assistant_rows[-1]["content"])["decision"] == "finish"
    assert sum(
        json.loads(row["content"]).get("kind") == "current_target_state"
        for row in result.state.transcript
        if isinstance(row.get("content"), str)
        and row["content"].startswith("{")
    ) == 1
    assert result.state.context_metrics[-1]["kind"] == "host_target_prompt"


def test_model_usage_is_accumulated_for_cache_and_cost_readings() -> None:
    adapter = HostTargetPromptModelAdapter(
        lambda _messages, _tools: {
            "decision": "finish",
            "usage": {
                "prompt_tokens": 10_000,
                "cached_prompt_tokens": 8_000,
                "uncached_prompt_tokens": 2_000,
                "completion_tokens": 500,
                "cost_usd": 0.01,
            },
        }
    )
    runner = HostTargetLoopRunner(
        model_turn=adapter,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        }
    )

    result = runner.run(state)

    assert result.state.model_usage == {
        "calls": 1,
        "prompt_tokens": 10_000,
        "cached_prompt_tokens": 8_000,
        "uncached_prompt_tokens": 2_000,
        "completion_tokens": 500,
        "cost_usd": 0.01,
        "cache_hit_rate": 0.8,
    }


def test_tool_and_judge_results_are_appended_to_the_same_transcript() -> None:
    turns = iter(
        (
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/item"},
                    }
                ],
            },
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:custom",
                        "evidence_ref": "ev-tool",
                    }
                ],
            },
            {"decision": "finish"},
        )
    )
    adapter = HostTargetPromptModelAdapter(
        lambda _messages, _tools: next(turns)
    )
    runner = HostTargetLoopRunner(
        model_turn=adapter,
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-1",
                "tool_id": "curl_http_probe",
                "status": "success",
                "payload": {"status": 200},
                "evidence_refs": ["ev-tool"],
            },
        ),
        verify_claims=lambda _claims, _state: (
            {
                "obligation_id": "obligation:custom",
                "status": "accepted",
                "evidence_refs": ["ev-tool"],
            },
        ),
    )

    result = runner.run(_state())
    roles = [message["role"] for message in result.state.transcript]

    assert result.status == "finished"
    assert roles.count("tool") == 1
    assert any(
        json.loads(message["content"]).get("kind") == "judge_feedback"
        for message in result.state.transcript
        if message["role"] == "user"
        and str(message["content"]).startswith("{")
    )


def test_settlement_context_exposes_disposition_only_record_state() -> None:
    unit = {
        "endpoint": "http://target.test/captcha",
        "method": "POST",
        "location": "body_form",
        "name": "password_new",
    }
    assembler = HostTargetPromptAssembler(tools=())
    context = assembler(
        _state(
            input_points=[unit],
            budget={
                "max_turns": 4,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 4,
            },
        )
    )
    payload = json.loads(context.context_message["content"])

    assert "record_state" in payload["allowed_decisions"]
    assert "record_state" in payload["settlement_policy"]
    assert "applicability_records" in payload["settlement_policy"]
