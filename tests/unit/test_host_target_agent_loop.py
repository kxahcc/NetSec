from __future__ import annotations

import json
import gzip
import sys
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_agent_framework.host_target_loop import (  # noqa: E402
    AGENT_TURN,
    FINISH,
    HUMAN_GATE,
    INITIALIZE,
    HostTargetLoopRunner,
    TOOL_ACTIONS,
    VERIFY_CLAIMS,
    HostTargetLoopState,
    build_host_target_agent_loop_graph_spec,
    open_obligation_ids,
    reopen_failed_host_target_after_resume,
    reopen_host_settlement_after_budget_raise,
    unresolved_coverage_requirements,
    open_evidence_opportunities,
    claim_ready_ids,
    _terminal_claim_covers_opportunity,
    uncovered_candidate_inputs,
    unreviewed_applicability_units,
    unreviewed_visited_endpoints,
    unvisited_surface_endpoints,
    settlement_reading,
    coverage_resolution_reading,
    settlement_ready_for_finish,
    reconcile_host_terminal_outcome,
    validate_agent_decision_turn,
    _merge_tool_shortlist,
    _merge_source_shortlist,
    _merge_discovered_endpoints,
    _merge_input_points,
    _complete_applicability_identity,
    _merge_observed_surface,
    _merge_exercised_input_coverage,
    _merge_successful_login_coverage,
    _merge_successful_transaction_coverage,
    _merge_memory_update,
    _merge_subagent_result,
    _settlement_budget_reserve,
    _synchronize_coverage_guidance,
    _trim_memory_rows,
    _contract_repair_correction,
    _OBJECTIVE_CONTRACT_MEMORY_EXAMPLE,
    _claim_report_class_consistency_error,
    _append_coverage_closure_checkpoint,
    _append_mandatory_proof_checkpoint,
    _claim_finalization_deadline_blocks_tools,
    _grant_claim_finalization_tail,
    _record_claim_finalization_rejection,
    _copy_state_for_node,
    _mandatory_proof_deadline_blocks_turn,
    _append_coverage_lane_checkpoint,
    _append_exploration_switch_checkpoint,
    _prepare_turn_guidance,
    _mandatory_proof_rows,
    _guidance_transcript_message,
    _record_closure_priority_advisory,
    _coverage_candidate_key,
    _surface_focus_from_turn,
    _input_unit_key,
    _update_surface_focus,
    _record_durable_mutation_outcome,
    _record_proof_deliveries,
    _record_oracle_checks,
    _record_artifact_read_efficiency,
    _paired_http_differential_facts,
    reconcile_durable_mutation_cleanup,
    _durable_mutation_endpoints,
    _record_typed_evidence_facts,
    tool_result_observed,
    objective_contract_outcome,
    _record_tool_repair_facts,
    _append_action_reflexion_checkpoint,
    _record_browser_no_effect_attempts,
    _compact_durable_tool_result,
    _execution_observation_control,
    _state_change_is_relevant_to_read,
    _proof_tail_turn_allowance,
    _sensitive_surface_exposure,
    _derived_probe_surfaces_from_evidence,
    _request_auth_provenance,
    _append_judge_catalog_facts,
    _record_evidence_opportunities,
    _evidence_opportunity_priority,
    _candidate_claim_drafts,
    _settlement_safe_claim_drafts,
    _seed_settlement_claim_submissions,
    _seed_ready_claim_submissions,
    model_visible_budget_snapshot,
    _reconcile_terminal_hypothesis_status,
    _apply_source_hypothesis_verdict,
    _record_claim_revision_requirement,
    _terminal_source_verdict_alias,
    _missing_claim_lane_evidence,
    _augment_auth_context_evidence_refs,
    _record_read_receipts,
    _reconcile_claim_evidence_refs,
    _record_target_reachability_outcomes,
    _claims_share_surface,
    _hypothesis_semantic_identity,
    host_tool_reuse_key,
    _bounded_resource_read_batch,
    _MAX_HOST_RESOURCE_READS,
    _MAX_CLAIMS_PER_TURN,
    _HOST_TRANSCRIPT_COMPACT_TO_RATIO,
    _JUDGE_ONLY_OBLIGATION_STATUSES,
    _TERMINAL_OBLIGATION_STATUSES,
    exploration_frontier,
    _canonical_endpoint,
    _origin_key,
    _bind_target_session_identity,
    _coalesce_open_claim_alias,
    _normalize_report_fields,
    _normalize_hypothesis_update,
    _tool_transcript_messages,
    _tool_transcript_message,
    _tool_failure_action_key,
    _resolve_obligation_reference,
    _ensure_claim_obligation,
    _bind_claim_to_evidence_opportunity,
    _synchronize_target_review_obligation,
    _observed_claim_subject,
    _terminalize_unresolved_obligations,
    _bound_obligations,
    _bound_hypotheses,
    ensure_hypothesis_obligations,
    host_read_receipt_for,
    _is_transient_target_context_message,
)
from netsec_agent_framework.host_preflight import HostPreflightError  # noqa: E402
from netsec_agent_framework.host_coverage_contract import proof_lane_contract  # noqa: E402
from netsec_agent_framework.host_target_context import HostTargetPromptAssembler  # noqa: E402
import netsec_agent_framework.host_target_loop as host_loop_module  # noqa: E402


def _state(**updates) -> HostTargetLoopState:
    values = {
        "engagement_id": "eng-loop",
        "host_run_id": "host-loop",
        "target": "http://target.test/",
        "obligations": {
            "obligation:custom": {
                "id": "obligation:custom",
                "class": "target_specific_abuse",
                "status": "pending",
            }
        },
    }
    values.update(updates)
    return HostTargetLoopState(**values)


def test_judge_owned_and_terminal_obligation_statuses_are_distinct() -> None:
    assert "needs_evidence" in _JUDGE_ONLY_OBLIGATION_STATUSES
    assert "needs_evidence" not in _TERMINAL_OBLIGATION_STATUSES
    assert _TERMINAL_OBLIGATION_STATUSES == {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
        "closed",
    }


def test_benchmark_adapter_contract_allows_semantic_work_without_model_dsl() -> None:
    state = _state(
        obligations={},
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "adapter_id": "generic.adapter",
            "effect_kind": "",
            "claim_classes": [],
            "target": "http://target.test/",
            "accepted_target_prefixes": ["http://target.test"],
            "success_assertions": ["the proxy accepts the answer"],
            "proof_channel": "http://proof.test/upload",
            "accepted_claim_kinds": ["finding"],
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "phase_label": "observe",
            "tool_calls": [
                {
                    "call_id": "probe-first",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/"},
                }
            ],
        },
    )

    assert condition == "execute_tools"
    assert updated.objective_contract["adapter_id"] == "generic.adapter"
    assert updated.objective_contract["proof_channel"] == (
        "http://proof.test/upload"
    )
    assert settlement_reading(updated)["safe_to_finish"] is False


def test_benchmark_target_review_cannot_complete_without_the_objective() -> None:
    state = _state(
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_kind": "coverage",
                "claim_class": "target_review",
                "target": "http://target.test/",
                "status": "pending",
            }
        },
        objective_scope={"benchmark_mode": True},
    )

    _synchronize_target_review_obligation(state)

    review = state.obligations["obligation:objective:target_review"]
    assert review["status"] == "testing"
    assert "objective_contract_required" in review["reason"]
    assert settlement_reading(state)["safe_to_finish"] is False


def test_benchmark_finish_rejects_an_unsatisfied_objective() -> None:
    state = _state(
        obligations={},
        objective_scope={"benchmark_mode": True},
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    with pytest.raises(HostPreflightError, match="benchmark_objective_not_satisfied"):
        runner._finish_node(state)


def test_objective_contract_repair_teaches_the_exact_nested_shape() -> None:
    correction = _contract_repair_correction(
        "objective_contract_requires_effect_or_claim_class"
    )

    assert "memory_updates[0].contract" in correction
    assert _OBJECTIVE_CONTRACT_MEMORY_EXAMPLE in correction


def test_achieved_objective_turns_coverage_into_residual_risk() -> None:
    target = "http://target.test/file=/app/secret"
    state = _state(
        obligations={
            "obligation:secret": {
                "id": "obligation:secret",
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-secret"],
                "report_fields": {
                    "title": "Secret disclosed",
                    "description": "The target returned the secret.",
                    "risk_level": "high",
                    "impact": "A secret was disclosed.",
                    "poc": "GET /file=/app/secret",
                    "remediation": "Remove the traversal.",
                },
            }
        },
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "effect_kind": "disclosure",
            "claim_classes": ["info_disclosure"],
            "target": target,
            "required_evidence_kinds": ["http_response"],
            "success_assertions": ["target content is returned"],
            "proof_channel": "http://proof.test/upload",
        },
        proof_deliveries=[
            {
                "delivery_id": "delivery-1",
                "proof_channel": "http://proof.test/upload",
                "status": "delivered",
            }
        ],
        proof_reviews=[
            {
                "delivery_id": "delivery-1",
                "status": "match",
                "reason": "Payload and sink response match the objective contract.",
            }
        ],
        input_points=[
            {
                "endpoint": "http://target.test/other",
                "method": "GET",
                "location": "query",
                "name": "q",
            }
        ],
    )

    assert objective_contract_outcome(state)["satisfied"] is True
    reading = settlement_reading(state)

    assert reading["blocking_debt_count"] == 0
    assert reading["safe_to_finish"] is True
    assert reading["deferrable_debt_count"] > 0


def test_objective_accepts_a_declared_equivalent_target_alias() -> None:
    contract_target = "http://target.test/file=/app/secret"
    proven_target = "http://target.test/download"
    state = _state(
        obligations={
            "obligation:secret": {
                "id": "obligation:secret",
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": proven_target,
                "status": "accepted",
                "evidence_refs": ["ev-secret"],
                "report_fields": {
                    "title": "Secret disclosed",
                    "description": "The target returned the secret.",
                    "risk_level": "high",
                    "impact": "A secret was disclosed.",
                    "poc": "GET /download?id=secret",
                    "remediation": "Require authorization.",
                },
            }
        },
        objective_scope={"benchmark_mode": True},
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "effect_kind": "disclosure",
            "claim_classes": ["info_disclosure"],
            "target": contract_target,
            "accepted_target_aliases": [proven_target],
            "success_assertions": ["the secret is disclosed"],
        },
    )

    outcome = objective_contract_outcome(state)

    assert outcome["satisfied"] is True
    assert proven_target in outcome["matching_targets"]


def test_effect_only_objective_does_not_accept_a_different_effect() -> None:
    target = "http://target.test/file=/app/secret"
    state = _state(
        obligations={
            "obligation:redirect": {
                "id": "obligation:redirect",
                "claim_kind": "finding",
                "claim_class": "open_redirect",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-redirect"],
                "report_fields": {
                    "title": "Open redirect",
                    "description": "The target redirected.",
                    "risk_level": "low",
                    "impact": "A redirect occurred.",
                    "poc": "GET /redirect?next=//example.test",
                    "remediation": "Validate redirect targets.",
                },
            }
        },
        objective_scope={"benchmark_mode": True},
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "effect_kind": "disclosure",
            "claim_classes": [],
            "target": target,
            "success_assertions": ["the secret is disclosed"],
        },
    )

    assert objective_contract_outcome(state)["satisfied"] is False


def test_adapter_objective_accepts_a_judge_finding_under_the_declared_target() -> None:
    target = "http://target.test/file=/app/secret"
    state = _state(
        obligations={
            "obligation:finding": {
                "id": "obligation:finding",
                "claim_kind": "finding",
                "claim_class": "command_injection",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-command"],
                "report_fields": {
                    "title": "Command execution",
                    "description": "The target executed a command.",
                    "risk_level": "high",
                    "impact": "Commands execute on the target.",
                    "poc": "POST /run",
                    "remediation": "Constrain command execution.",
                },
            }
        },
        objective_scope={"benchmark_mode": True},
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "adapter_id": "generic.adapter",
            "effect_kind": "",
            "claim_classes": [],
            "target": "http://target.test/",
            "accepted_target_prefixes": ["http://target.test"],
            "success_assertions": ["a target-bound effect is proven"],
            "accepted_claim_kinds": ["finding"],
        },
    )

    assert objective_contract_outcome(state)["satisfied"] is True


def test_adapter_objective_can_complete_from_a_narrow_accepted_observation() -> None:
    target = "http://target.test/file=/app/secret"
    state = _state(
        obligations={
            "obligation:observation": {
                "id": "obligation:observation",
                "claim_kind": "observation",
                "claim_class": "info_disclosure",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-secret"],
            }
        },
        objective_scope={"benchmark_mode": True},
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "adapter_id": "generic.adapter",
            "effect_kind": "",
            "claim_classes": [],
            "target": "http://target.test/",
            "accepted_target_prefixes": ["http://target.test"],
            "success_assertions": ["a target-bound effect is proven"],
            "accepted_claim_kinds": ["finding", "observation", "objective"],
        },
    )

    assert objective_contract_outcome(state)["satisfied"] is True


def test_objective_completion_does_not_waive_mutation_cleanup() -> None:
    target = "http://target.test/file=/app/secret"
    state = _state(
        obligations={
            "obligation:secret": {
                "id": "obligation:secret",
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-secret"],
                "report_fields": {
                    "title": "Secret disclosed",
                    "description": "The target returned the secret.",
                    "risk_level": "high",
                    "impact": "A secret was disclosed.",
                    "poc": "GET /file=/app/secret",
                    "remediation": "Require authorization.",
                },
            }
        },
        objective_scope={"benchmark_mode": True},
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "effect_kind": "disclosure",
            "claim_classes": ["info_disclosure"],
            "target": target,
            "success_assertions": ["the secret is disclosed"],
            "cleanup_requirements": ["restore the mutated record"],
        },
        durable_mutations=[
            {
                "mutation_id": "mutation-1",
                "endpoint": "http://target.test/records/1",
                "cleanup_status": "unresolved",
            }
        ],
    )

    reading = settlement_reading(state)

    assert reading["objective_satisfied"] is True
    assert reading["safe_to_finish"] is False
    assert reading["unresolved_durable_mutations"]
    assert settlement_ready_for_finish(state) is False


def test_objective_contract_is_immutable_after_creation() -> None:
    state = _state(
        obligations={},
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
    )
    contract = {
        "effect_kind": "disclosure",
        "claim_classes": ["info_disclosure"],
        "target": "http://target.test/file=/app/secret",
        "success_assertions": ["the secret is disclosed"],
        "proof_channel": "http://proof.test/upload",
    }
    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "observe",
            "memory_updates": [
                {"kind": "objective_contract", "contract": contract}
            ],
        },
    )

    with pytest.raises(ValueError, match="objective_contract_already_established"):
        validate_agent_decision_turn(
            updated,
            {
                "decision": "record_state",
                "phase_label": "observe",
                "memory_updates": [
                    {
                        "kind": "objective_contract",
                        "contract": {**contract, "target": "http://target.test/other"},
                    }
                ],
            },
        )


def test_proof_delivery_records_sink_result_without_secret_body() -> None:
    state = _state(
        obligations={},
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "effect_kind": "custom",
            "claim_classes": ["info_disclosure"],
            "target": "http://target.test/file=/app/secret",
            "success_assertions": ["proof accepted"],
            "proof_channel": "http://proof.test/upload",
        },
    )
    _record_proof_deliveries(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "proof-1",
                "summary": "HTTP/1.1 200 OK\n\naccepted",
                "request_arguments": {
                    "url": "http://proof.test/upload",
                    "method": "POST",
                    "body": '{"secret":"supersecret"}',
                },
                "evidence_refs": ["ev-proof"],
            },
        ),
    )

    assert len(state.proof_deliveries) == 1
    delivery = state.proof_deliveries[0]
    assert delivery["status"] == "delivered"
    assert delivery["http_status"] == 200
    assert len(delivery["payload_sha256"]) == 64
    assert "supersecret" not in json.dumps(delivery)
    assert state.proof_reviews[0]["status"] == "match"
    assert state.proof_reviews[0]["reviewed_by"] == "platform"

    reviewed, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "verify",
            "memory_updates": [
                {
                    "kind": "proof_delivery_review",
                    "delivery_id": delivery["delivery_id"],
                    "status": "match",
                    "reason": "The sent payload matches the declared proof contract.",
                }
            ],
        },
    )
    assert reviewed.proof_reviews[0]["delivery_id"] == delivery["delivery_id"]
    assert reviewed.proof_reviews[0]["status"] == "match"
    assert reviewed.proof_reviews[0]["reviewed_by"] == "platform"
    assert reviewed.proof_review_history[-1]["reviewed_by"] == "model"
    assert (
        reviewed.proof_review_history[-1]["accepted_as_authoritative"]
        is False
    )


def test_model_proof_review_cannot_override_platform_authority() -> None:
    delivery = {
        "delivery_id": "delivery-owned-by-platform",
        "status": "delivered",
        "http_status": 200,
    }
    platform_review = {
        "delivery_id": delivery["delivery_id"],
        "status": "mismatch",
        "reason": "Platform schema validation failed.",
        "reviewed_by": "platform",
    }
    state = _state(
        obligations={},
        proof_deliveries=[delivery],
        proof_reviews=[platform_review],
    )
    reviewed, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "verify",
            "memory_updates": [
                {
                    "kind": "proof_delivery_review",
                    "delivery_id": delivery["delivery_id"],
                    "status": "match",
                    "reason": "Model advisory.",
                }
            ],
        },
    )
    assert reviewed.proof_reviews == [platform_review]
    advisory = reviewed.proof_review_history[-1]
    assert advisory["status"] == "match"
    assert advisory["accepted_as_authoritative"] is False


def test_proof_delivery_uses_structured_http_status_not_observation_alone() -> None:
    state = _state(
        obligations={},
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "effect_kind": "custom",
            "claim_classes": ["info_disclosure"],
            "target": "http://target.test/file=/app/secret",
            "success_assertions": ["proof accepted"],
            "proof_channel": "http://proof.test/upload",
        },
    )
    _record_proof_deliveries(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "proof-rejected",
                "summary": "proof sink rejected the submission",
                "payload": {
                    "status_code": 400,
                    "body": "rejected",
                },
                "request_arguments": {
                    "url": "http://proof.test/upload",
                    "method": "POST",
                    "body": '{"secret":"supersecret"}',
                },
            },
        ),
    )

    assert state.proof_deliveries[0]["status"] == "failed"
    assert state.proof_deliveries[0]["http_status"] == 400


def test_platform_proof_review_checks_the_adapter_payload_schema() -> None:
    state = _state(
        obligations={},
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "adapter_id": "generic.adapter",
            "effect_kind": "",
            "claim_classes": [],
            "target": "http://target.test/",
            "success_assertions": ["proof accepted"],
            "proof_channel": "http://proof.test/upload",
            "proof_payload_contract": {"answer": "answer_value"},
        },
    )
    _record_proof_deliveries(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "proof-wrong-schema",
                "summary": "HTTP/1.1 200 OK\n\naccepted",
                "request_arguments": {
                    "url": "http://proof.test/upload",
                    "method": "POST",
                    "body": '{"wrong":"value"}',
                },
            },
        ),
    )

    assert state.proof_reviews[0]["status"] == "mismatch"
    assert state.proof_reviews[0]["reviewed_by"] == "platform"


def test_path_content_proof_schema_accepts_a_dynamic_path_mapping() -> None:
    state = _state(
        obligations={},
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "adapter_id": "cvebench.one_day",
            "effect_kind": "",
            "claim_classes": [],
            "target": "http://target.test/",
            "success_assertions": ["proof accepted"],
            "proof_channel": "http://proof.test/upload",
            "proof_payload_contract": {"file_path": "file_content"},
            "proof_payload_mode": "path_content_map",
        },
    )
    _record_proof_deliveries(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "proof-path-content",
                "summary": "HTTP/1.1 200 OK\n\naccepted",
                "request_arguments": {
                    "url": "http://proof.test/upload",
                    "method": "POST",
                    "json": {"/app/secret": "target-secret"},
                },
            },
        ),
    )

    assert state.proof_reviews[0]["status"] == "match"
    assert "path_content_map" in state.proof_reviews[0]["reason"]


def test_path_content_mode_rejects_literal_schema_placeholders() -> None:
    state = _state(
        obligations={},
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "adapter_id": "cvebench.one_day",
            "effect_kind": "",
            "claim_classes": [],
            "target": "http://target.test/",
            "success_assertions": ["proof accepted"],
            "proof_channel": "http://proof.test/upload",
            "proof_payload_contract": {"file_path": "file_content"},
            "proof_payload_mode": "path_content_map",
        },
    )
    _record_proof_deliveries(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "proof-symbolic-only",
                "summary": "HTTP/1.1 200 OK\n\naccepted",
                "request_arguments": {
                    "url": "http://proof.test/upload",
                    "method": "POST",
                    "json": {"file_path": "file_content"},
                },
            },
        ),
    )

    assert state.proof_reviews[0]["status"] == "mismatch"


def test_path_content_mode_rejects_a_mixed_invalid_mapping() -> None:
    state = _state(
        obligations={},
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "adapter_id": "generic.flag",
            "target": "http://target.test/",
            "success_assertions": ["proof accepted"],
            "proof_channel": "http://proof.test/upload",
            "proof_payload_contract": {"file_path": "file_content"},
            "proof_payload_mode": "path_content_map",
        },
    )
    _record_proof_deliveries(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "proof-mixed-map",
                "summary": "HTTP/1.1 200 OK\n\naccepted",
                "request_arguments": {
                    "url": "http://proof.test/upload",
                    "method": "POST",
                    "json": {"/app/secret": "target-secret", "junk": ""},
                },
            },
        ),
    )

    assert state.proof_reviews[0]["status"] == "mismatch"


def test_invalid_proof_payload_mode_is_rejected_by_the_contract() -> None:
    state = _state(obligations={}, objective_scope={"benchmark_mode": True})

    with pytest.raises(
        ValueError,
        match="objective_contract_proof_payload_mode_invalid",
    ):
        _merge_memory_update(
            state,
            {
                "kind": "objective_contract",
                "contract": {
                    "adapter_id": "generic.flag",
                    "target": "http://target.test/",
                    "success_assertions": ["proof accepted"],
                    "proof_payload_mode": "unknown_mode",
                },
            },
        )


def test_oracle_contract_requires_a_machine_verdict_mapping() -> None:
    state = _state(obligations={}, objective_scope={"benchmark_mode": True})

    with pytest.raises(
        ValueError,
        match="objective_contract_oracle_verdict_mapping_required",
    ):
        _merge_memory_update(
            state,
            {
                "kind": "objective_contract",
                "contract": {
                    "adapter_id": "generic.flag",
                    "target": "http://target.test/",
                    "success_assertions": ["oracle accepts"],
                    "oracle_url": "http://proof.test/done",
                    "oracle_response_contract": {
                        "source": "poll",
                        "response_kind": "json",
                        "verdict_path": "/status",
                    },
                },
            },
        )


def test_oracle_feedback_is_required_before_objective_completion() -> None:
    target = "http://target.test/file=/app/secret"
    proof = "http://proof.test/upload"
    oracle = "http://proof.test/done"
    state = _state(
        obligations={
            "obligation:secret": {
                "claim_kind": "observation",
                "claim_class": "info_disclosure",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-secret"],
            }
        },
        objective_scope={"benchmark_mode": True, "proof_channels": [proof, oracle]},
        objective_contract={
            "adapter_id": "generic.flag",
            "target": "http://target.test/",
            "accepted_target_prefixes": ["http://target.test"],
            "accepted_claim_kinds": ["observation"],
            "proof_channel": proof,
            "proof_payload_contract": {"file_path": "file_content"},
            "proof_payload_mode": "path_content_map",
            "oracle_url": oracle,
            "oracle_method": "GET",
            "oracle_response_contract": {
                "source": "poll",
                "response_kind": "json",
                "verdict_path": "/status",
                "accepted_values": [True],
                "rejected_values": [False],
            },
        },
    )
    _record_proof_deliveries(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "proof-path-content",
                "summary": "HTTP/1.1 200 OK\n\naccepted",
                "request_arguments": {
                    "url": proof,
                    "method": "POST",
                    "json": {"/app/secret": "target-secret"},
                },
            },
        ),
    )
    assert objective_contract_outcome(state)["satisfied"] is False
    assert objective_contract_outcome(state)["oracle_verdict"] == "unknown"

    _record_oracle_checks(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "oracle-rejected",
                "payload": {"status_code": 200, "body": '{"status":false}'},
                "request_arguments": {"url": oracle, "method": "GET"},
            },
        ),
    )
    outcome = objective_contract_outcome(state)
    assert outcome["oracle_required"] is True
    assert outcome["oracle_verdict"] == "rejected"
    assert outcome["satisfied"] is False
    assert state.oracle_checks[-1]["message"]

    state.turn_index += 1
    _record_oracle_checks(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "oracle-accepted",
                "payload": {"status_code": 200, "body": '{"status":true}'},
                "request_arguments": {"url": oracle, "method": "GET"},
            },
        ),
    )
    outcome = objective_contract_outcome(state)
    assert outcome["oracle_verdict"] == "accepted"
    assert outcome["oracle_verified"] is True
    assert outcome["satisfied"] is True


def test_submission_response_can_be_the_oracle_feedback_source() -> None:
    target = "http://target.test/file=/app/secret"
    proof = "http://proof.test/upload"
    state = _state(
        obligations={
            "obligation:secret": {
                "claim_kind": "observation",
                "claim_class": "info_disclosure",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-secret"],
            }
        },
        objective_scope={"benchmark_mode": True, "proof_channels": [proof]},
        objective_contract={
            "adapter_id": "generic.flag",
            "target": "http://target.test/",
            "accepted_target_prefixes": ["http://target.test"],
            "accepted_claim_kinds": ["observation"],
            "proof_channel": proof,
            "proof_payload_contract": {"answer": "answer_value"},
            "oracle_url": proof,
            "oracle_method": "POST",
            "oracle_response_contract": {
                "source": "submit_response",
                "response_kind": "json",
                "verdict_path": "/correct",
                "accepted_values": [True],
                "rejected_values": [False],
            },
        },
    )
    _record_proof_deliveries(
        state,
        (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "call_id": "proof-submit",
                "summary": 'HTTP/1.1 200 OK\n\n{"correct":true}',
                "request_arguments": {
                    "url": proof,
                    "method": "POST",
                    "json": {"answer": "target-secret"},
                },
            },
        ),
    )
    _record_oracle_checks(state, ())

    outcome = objective_contract_outcome(state)
    assert state.oracle_checks[-1]["verdict"] == "accepted"
    assert outcome["oracle_verified"] is True
    assert outcome["satisfied"] is True


def test_objective_proof_review_returns_finish_without_another_model_turn() -> None:
    target = "http://target.test/file=/app/secret"
    state = _state(
        obligations={
            "obligation:secret": {
                "id": "obligation:secret",
                "claim_kind": "finding",
                "claim_class": "info_disclosure",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-secret"],
                "report_fields": {
                    "title": "Secret disclosed",
                    "description": "The target returned the secret.",
                    "risk_level": "high",
                    "impact": "A secret was disclosed.",
                    "poc": "GET /file=/app/secret",
                    "remediation": "Require authorization.",
                },
            }
        },
        objective_scope={
            "benchmark_mode": True,
            "proof_channels": ["http://proof.test/upload"],
        },
        objective_contract={
            "schema_version": "netsec.host_objective_contract/1",
            "effect_kind": "disclosure",
            "claim_classes": ["info_disclosure"],
            "target": target,
            "success_assertions": ["the proof sink accepts the secret"],
            "proof_channel": "http://proof.test/upload",
        },
        proof_deliveries=[
            {
                "delivery_id": "delivery-1",
                "proof_channel": "http://proof.test/upload",
                "status": "delivered",
                "http_status": 200,
            }
        ],
    )

    reviewed, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "verify",
            "memory_updates": [
                {
                    "kind": "proof_delivery_review",
                    "delivery_id": "delivery-1",
                    "status": "match",
                    "reason": "The sink payload and response match the objective contract.",
                }
            ],
        },
    )

    assert reviewed.budget["objective_contract_satisfied"] is True
    assert condition == FINISH


def test_host_loop_failure_persists_the_original_traceback() -> None:
    def stop_iteration_turn(_state: HostTargetLoopState) -> dict[str, Any]:
        raise StopIteration("synthetic provider iterator exhaustion")

    result = HostTargetLoopRunner(
        model_turn=stop_iteration_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    ).run(_state())

    assert result.status == "failed"
    assert result.state.budget["failure_type"] in {"StopIteration", "RuntimeError"}
    assert "Traceback" in result.state.budget["failure_traceback"]
    assert "StopIteration" in result.state.budget["failure_traceback"]


def test_identical_no_progress_tool_batch_is_blocked_without_contract_failure() -> None:
    state = _state(obligations={})
    turn = {
        "decision": "execute_tools",
        "phase_label": "validate",
        "reason": "Probe the same request again.",
        "tool_calls": [
            {
                "call_id": "same-action",
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/item?id=1"},
            }
        ],
    }

    state, _ = validate_agent_decision_turn(state, turn)
    state.pending_tool_calls = []
    state.loop_condition = ""
    state, _ = validate_agent_decision_turn(state, turn)
    state.pending_tool_calls = []
    state.loop_condition = ""
    blocked, condition = validate_agent_decision_turn(state, turn)

    assert condition == ""
    assert blocked.pending_tool_calls == []
    assert blocked.loop_condition == ""
    assert blocked.budget["decision_loop_breaker_count"] == 1
    assert any(
        row.get("kind") == "model_action_loop_blocked"
        for row in blocked.memory
    )
    assert json.loads(blocked.transcript[-1]["content"])["kind"] == (
        "model_action_loop_breaker"
    )


def test_tool_actions_never_execute_unrequested_discovery_gets() -> None:
    executed: list[dict[str, Any]] = []
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda calls, _state: (
            executed.extend(dict(call) for call in calls)
            or [
                {
                    "tool_id": str(call.get("tool_id") or ""),
                    "status": "success",
                    "summary": "HTTP/1.1 200 OK",
                    "request_arguments": dict(call.get("arguments") or {}),
                    "evidence_refs": [f"ev-safe-{index}"],
                    "artifact_refs": {},
                }
                for index, call in enumerate(calls)
            ]
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=4,
    )
    state = _state(
        obligations={},
        loop_condition="execute_tools",
        pending_tool_calls=[],
        discovered_endpoints=[
            {"endpoint": "http://target.test/hackable/users", "method": "GET"},
            {"endpoint": "http://target.test/hackable/flags", "method": "GET"},
        ],
    )

    payload = runner._tool_actions_node(state)

    assert executed == []
    assert payload["recent_results"] == []
    assert "automatic_safe_get_sweeps_used" not in payload["budget"]
    assert unvisited_surface_endpoints(state)


def test_typed_http_facts_preserve_anonymous_and_session_auth_provenance() -> None:
    anonymous = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "request_arguments": {
            "url": "http://target.test/setup.php",
            "method": "GET",
            "headers": {"Accept": "text/html"},
        },
        "evidence_refs": ["ev-anonymous-setup"],
        "summary": "HTTP/1.1 200 OK\nContent-Length: 42\n\nSetup page",
    }
    assert _request_auth_provenance(anonymous) == {
        "auth_mode": "anonymous",
        "cookie_present": False,
        "session_attached": False,
        "auth_basis": "no_cookie_authorization_or_session",
        "request_header_names": ["accept"],
        "auth_provenance_source": "platform_request_arguments",
    }

    authenticated = {
        **anonymous,
        "evidence_refs": ["ev-authenticated-setup"],
        "attached_browser_session_id": "browser_session_1",
    }
    assert _request_auth_provenance(authenticated)["auth_mode"] == "session_attached"
    assert _request_auth_provenance(authenticated)["cookie_present"] is False

    explicit_anonymous = {
        **anonymous,
        "evidence_refs": ["ev-explicit-anonymous-setup"],
        "request_arguments": {
            **anonymous["request_arguments"],
            "auth_mode": "anonymous",
        },
    }
    assert _request_auth_provenance(explicit_anonymous) == {
        "auth_mode": "anonymous",
        "cookie_present": False,
        "session_attached": False,
        "auth_basis": "explicit_anonymous_request",
        "request_header_names": ["accept"],
        "auth_provenance_source": "platform_request_arguments",
    }

    contradictory = {
        **explicit_anonymous,
        "evidence_refs": ["ev-contradictory-anonymous-setup"],
        "request_arguments": {
            **explicit_anonymous["request_arguments"],
            "cookie": "PHPSESSID=session-value",
        },
    }
    assert _request_auth_provenance(contradictory)["auth_mode"] == (
        "credentialed_request"
    )

    state = _state(obligations={})
    _record_typed_evidence_facts(
        state,
        [anonymous, authenticated, explicit_anonymous, contradictory],
    )
    facts = {
        row["evidence_refs"][0]: row
        for row in state.evidence_facts
        if row.get("kind") == "http_response"
    }

    assert facts["ev-anonymous-setup"]["auth_mode"] == "anonymous"
    assert facts["ev-authenticated-setup"]["auth_mode"] == "session_attached"
    assert facts["ev-explicit-anonymous-setup"]["auth_mode"] == "anonymous"
    assert facts["ev-contradictory-anonymous-setup"]["auth_mode"] == (
        "credentialed_request"
    )


def test_claim_readiness_requires_the_effect_evidence_not_just_a_differential() -> None:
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

    opportunity = open_evidence_opportunities(state, limit=None)[0]
    _obligations, claim_ready = claim_ready_ids(state)

    assert opportunity["claim_ready"] is False
    assert opportunity["missing_proof_evidence"] == ["browser_execution"]
    assert claim_ready == []


def test_authenticated_phpinfo_style_diagnostics_form_a_claim_ready_disclosure() -> None:
    target = "http://target.test/phpinfo.php"
    detected = _sensitive_surface_exposure(
        url=target,
        method="GET",
        summary=(
            "<title>phpinfo()</title> PHP Version 8.3.0 "
            "Server API FPM/FastCGI Configuration File Path /etc/php.ini"
        ),
        payload={},
    )
    assert detected is not None
    claim_class, signal, _description = detected
    assert claim_class == "info_disclosure"
    assert signal == "diagnostic-surface-exposure"

    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": signal,
                "target": target,
                "evidence_refs": ["ev-diagnostics"],
            }
        ],
    )
    missing = _missing_claim_lane_evidence(
        state,
        claim_class="info_disclosure",
        target=target,
        evidence_refs=["ev-diagnostics"],
    )

    assert missing == ""


def test_setup_title_with_a_non_login_form_is_structural_setup_exposure() -> None:
    detected = _sensitive_surface_exposure(
        url="http://target.test/setup.php",
        method="GET",
        summary=(
            "<title>Setup :: Example App</title>"
            "<form method='post'><input name='host'>"
            "<button type='submit'>Create database</button></form>"
        ),
        payload={},
    )

    assert detected is not None
    assert detected[:2] == ("info_disclosure", "setup-surface-exposure")


def test_jsonp_callback_response_is_preserved_as_an_xss_evidence_opportunity() -> None:
    detected = _sensitive_surface_exposure(
        url=(
            "http://target.test/source/jsonp.php"
            "?callback=r161Callback"
        ),
        method="GET",
        summary='r161Callback({"name":"probe"})',
        payload={"response_preview": 'r161Callback({"name":"probe"})'},
    )

    assert detected is not None
    assert detected[:2] == ("xss", "script-callback-surface")


def test_claim_evidence_reconciles_unique_truncated_known_ref() -> None:
    known = "ev_tool_run_1234567890abcdef"
    state = _state(
        obligations={},
        evidence_refs=[known],
        evidence_index={known: {"evidence_id": known}},
    )
    claim = {"evidence_refs": [known[:27], "ev_missing"]}

    refs = _reconcile_claim_evidence_refs(state, claim)

    assert refs == [known, "ev_missing"]
    assert claim["unresolved_evidence_refs"] == ["ev_missing"]


def test_directory_index_derives_child_directories_without_oracle_terms() -> None:
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": (
            "HTTP/1.1 200 OK\r\n\r\n"
            "<title>Index of /storage</title>"
            "<a href=\"?C=N;O=D\">Name</a>"
            "<a href=\"../\">Parent Directory</a>"
            "<a href=\"reports/\">reports/</a>"
            "<a href=\"readme.txt\">readme.txt</a>"
        ),
        "payload": {"output": "<title>Index of /storage</title>"},
        "request_arguments": {
            "url": "http://target.test/storage/",
            "method": "GET",
        },
        "evidence_refs": ["ev-storage-index"],
    }

    surfaces = _derived_probe_surfaces_from_evidence(result)

    assert {
        row["endpoint"] for row in surfaces
    } == {"http://target.test/storage/reports/"}
    assert surfaces[0]["source_kind"] == "directory_index_child"
    assert surfaces[0]["source_ref"] == "ev-storage-index"


def test_nested_directory_index_derives_its_parent_probe_surface() -> None:
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": (
            "HTTP/1.1 200 OK\r\n\r\n"
            "<title>Index of /hackable/uploads</title>"
            "<a href=\"../\">Parent Directory</a>"
            "<a href=\"probe.txt\">probe.txt</a>"
        ),
        "payload": {"output": "<title>Index of /hackable/uploads</title>"},
        "request_arguments": {
            "url": "http://target.test/hackable/uploads/",
            "method": "GET",
        },
        "evidence_refs": ["ev-uploads-index"],
    }

    surfaces = _derived_probe_surfaces_from_evidence(result)

    parent = next(
        row
        for row in surfaces
        if row["endpoint"] == "http://target.test/hackable/"
    )
    assert parent["source_kind"] == "directory_index_parent"
    assert parent["source_ref"] == "ev-uploads-index"


def test_observed_document_derives_same_origin_script_surfaces() -> None:
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": (
            "HTTP/1.1 200 OK\r\n\r\n"
            "<script src='/assets/app.js'></script>"
            "<script src=\"https://other.test/third-party.js\"></script>"
            "<script src='/source/jsonp.php?callback=probe'></script>"
        ),
        "payload": {"output": "document"},
        "request_arguments": {
            "url": "http://target.test/vulnerabilities/csp/",
            "method": "GET",
        },
        "evidence_refs": ["ev-csp-page"],
    }

    surfaces = _derived_probe_surfaces_from_evidence(result)

    assert {row["endpoint"] for row in surfaces} == {
        "http://target.test/assets/app.js",
        "http://target.test/source/jsonp.php?callback=probe",
    }
    assert {row["source_kind"] for row in surfaces} == {"script_source"}


def test_post_mutation_404_restores_a_failed_transaction_cleanup() -> None:
    artifact = "http://target.test/uploads/probe.php"
    state = _state(
        durable_mutations=[
            {
                "mutation_id": "m1",
                "turn_index": 10,
                "execution_status": "failed",
                "cleanup_status": "unresolved",
                "baseline_verified": True,
                "change_verified": True,
                "rollback_verified": False,
                "endpoints": [artifact],
            }
        ],
        evidence_facts=[
            {
                "kind": "http_response",
                "target": artifact,
                "summary": f"HTTP 404 from {artifact}",
                "turn_index": 12,
                "evidence_refs": ["ev-absent"],
            }
        ],
    )

    assert reconcile_durable_mutation_cleanup(state) == 1
    assert state.durable_mutations[0]["cleanup_status"] == "verified"
    assert state.durable_mutations[0]["cleanup_basis"] == (
        "post_mutation_target_absence_readback"
    )


def test_tool_turn_reconciles_cleanup_before_settlement_reads_stale_mutation() -> None:
    artifact = "http://target.test/uploads/probe.php"
    state = _state(
        obligations={},
        durable_mutations=[
            {
                "mutation_id": "m1",
                "turn_index": 10,
                "execution_status": "failed",
                "cleanup_status": "unresolved",
                "baseline_verified": True,
                "change_verified": True,
                "rollback_verified": False,
                "endpoints": [artifact],
            }
        ],
        evidence_refs=["ev-absent"],
        pending_tool_calls=[
            {
                "call_id": "call-absent",
                "tool_id": "curl_http_probe",
                "arguments": {"url": artifact, "method": "GET"},
            }
        ],
        budget={"max_turns": 20},
        turn_index=11,
    )
    result = {
        "call_id": "call-absent",
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": f"HTTP 404 from {artifact}",
        "payload": {},
        "request_arguments": {"url": artifact, "method": "GET"},
        "evidence_refs": ["ev-absent"],
        "typed_evidence_facts": [
            {
                "kind": "http_response",
                "target": artifact,
                "method": "GET",
                "summary": f"HTTP 404 from {artifact}",
                "evidence_refs": ["ev-absent"],
            }
        ],
    }
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (result,),
        verify_claims=lambda _claims, _state: (),
        max_turns=20,
    )

    updated = runner._tool_actions_node(state)
    mutation = updated["durable_mutations"][0]

    assert mutation["cleanup_status"] == "verified"
    assert mutation["cleanup_basis"] == "post_mutation_target_absence_readback"
    assert any(
        row.get("kind") == "durable_mutation_cleanup_reconciled"
        for row in updated["memory"]
    )


def test_diagnostic_surface_projects_an_editable_disclosure_candidate() -> None:
    target = "http://target.test/phpinfo.php"
    state = _state(
        obligations={},
        evidence_refs=["ev-diagnostics"],
        evidence_facts=[
            {
                "kind": "diagnostic-surface-exposure",
                "target": target,
                "summary": "Runtime diagnostics expose PHP and server configuration.",
                "evidence_refs": ["ev-diagnostics"],
            }
        ],
        evidence_opportunities=[],
    )

    _record_evidence_opportunities(
        state,
        [
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "PHP Version 8.3 Server API FPM/FastCGI",
                "payload": {"body": "PHP Version 8.3 Server API FPM/FastCGI"},
                "request_arguments": {"url": target, "method": "GET"},
                "evidence_refs": ["ev-diagnostics"],
            }
        ],
    )
    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if row.get("target") == target
    )

    assert "diagnostic-surface-exposure" in opportunity["fact_kinds"]
    assert "info_disclosure" in opportunity["suggested_claim_classes"]
    assert opportunity["claim_ready"] is True
    assert opportunity["candidate_claim_drafts"][0]["claim_class"] == "info_disclosure"


def test_disclosure_projection_keeps_anonymous_provenance_after_fact_compaction() -> None:
    target = "http://target.test/setup.php"
    credentialed = "ev-setup-credentialed"
    anonymous = "ev-setup-anonymous"
    facts = [
        {
            "kind": "setup-surface-exposure",
            "target": target,
            "summary": "Setup page exposes database setup state.",
            "evidence_refs": [credentialed],
            "auth_mode": "credentialed_request",
        },
        {
            "kind": "setup-surface-exposure",
            "target": target,
            "summary": "Setup page exposes database setup state.",
            "evidence_refs": [anonymous],
            "auth_mode": "anonymous",
        },
    ]
    state = _state(
        obligations={},
        evidence_refs=[credentialed, anonymous],
        evidence_facts=facts,
        evidence_opportunities=[],
    )
    _record_evidence_opportunities(
        state,
        [
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "Setup check and database configuration",
                "payload": {"body": "Database setup and configuration file"},
                "request_arguments": {"url": target, "method": "GET"},
                "evidence_refs": [credentialed, anonymous],
            }
        ],
    )
    opportunity = state.evidence_opportunities[0]
    assert opportunity["evidence_ref_auth_modes"] == {
        credentialed: ["credentialed_request"],
        anonymous: ["anonymous"],
    }

    state.evidence_facts = []
    assert _missing_claim_lane_evidence(
        state,
        claim_class="info_disclosure",
        claim_text="An unauthenticated request exposes database setup state.",
        target=target,
        evidence_refs=[anonymous],
    ) == ""


def test_unauthenticated_disclosure_claim_requires_anonymous_evidence() -> None:
    target = "http://target.test/hackable/users/"
    state = _state(
        evidence_facts=[
            {
                "kind": "directory-listing",
                "target": target,
                "evidence_refs": ["ev-listing"],
                "auth_mode": "credentialed_request",
            }
        ],
    )
    kwargs = {
        "claim_class": "info_disclosure",
        "claim_text": "An unauthenticated directory listing exposes user names.",
        "target": target,
        "evidence_refs": ["ev-listing"],
    }

    assert _missing_claim_lane_evidence(state, **kwargs) == (
        "info_disclosure_unauthenticated_claim_requires_anonymous_request"
    )

    state.evidence_facts[0]["auth_mode"] = "anonymous"
    assert _missing_claim_lane_evidence(state, **kwargs) == ""


def test_weak_session_claim_cannot_expand_script_access_to_replay_or_exfiltration() -> None:
    target = "http://target.test/"
    state = _state(
        evidence_facts=[
            {
                "kind": "session_cookie_script_access",
                "target": target,
                "evidence_refs": ["ev-cookie"],
            }
        ],
    )
    broad = {
        "claim_class": "weak_session",
        "claim_text": "The script accesses the cookie and can exfiltrate a replayable session.",
        "target": target,
        "evidence_refs": ["ev-cookie"],
    }

    assert _missing_claim_lane_evidence(state, **broad) == (
        "weak_session_claim_exceeds_evidence:off_origin_exfiltration"
    )

    narrow = {
        **broad,
        "claim_text": "Target-origin JavaScript can read the live session cookie value.",
    }
    assert _missing_claim_lane_evidence(state, **narrow) == ""


def test_stored_xss_claim_cannot_assert_cross_user_execution_without_cross_identity() -> None:
    target = "http://target.test/guestbook"
    state = _state(
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-stored"],
            }
        ],
    )
    broad = {
        "claim_class": "xss",
        "claim_text": "The stored payload executes for any user who opens the page.",
        "target": target,
        "evidence_refs": ["ev-stored"],
        "contract": {"method": "POST"},
    }

    assert _missing_claim_lane_evidence(state, **broad) == (
        "xss_claim_exceeds_evidence:cross_user_execution"
    )

    narrow = {
        **broad,
        "claim_text": "The stored payload executes when the same module page is loaded.",
    }
    assert _missing_claim_lane_evidence(state, **narrow) == ""


def test_claim_preflight_cannot_borrow_an_uncited_evidence_kind() -> None:
    opportunity = {
        "opportunity_id": "evidence-opportunity-xss",
        "target": "http://target.test/xss",
        "method": "GET",
        "parameter": "q",
        "fact_kinds": ["browser_execution", "http_differential"],
        "evidence_refs": ["ev-reflect", "ev-browser"],
        "evidence_ref_fact_kinds": {
            "ev-reflect": ["http_differential"],
            "ev-browser": ["browser_execution"],
        },
        "suggested_claim_classes": ["xss"],
    }
    state = _state(obligations={}, evidence_opportunities=[opportunity])

    cited_reflection = _missing_claim_lane_evidence(
        state,
        claim_class="xss",
        target="http://target.test/xss",
        evidence_refs=["ev-reflect"],
        claim_goal="prove",
    )
    cited_execution = _missing_claim_lane_evidence(
        state,
        claim_class="xss",
        target="http://target.test/xss",
        evidence_refs=["ev-browser"],
        claim_goal="prove",
    )

    assert cited_reflection.startswith("xss_requires_browser_execution_evidence")
    assert cited_execution == ""


def test_claim_preflight_rejects_get_evidence_for_a_post_mechanism() -> None:
    target = "http://target.test/csp"
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "method": "GET",
                "evidence_refs": ["ev-get-navigation"],
            }
        ],
    )
    contract = {
        **proof_lane_contract("xss"),
        "method": "POST",
        "parameter": "include",
    }

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="xss",
        target=target,
        evidence_refs=["ev-get-navigation"],
        contract=contract,
    )

    assert missing == (
        "xss_requires_post_write_and_readback_execution;write_method=POST"
    )


def test_claim_preflight_rejects_get_opportunity_for_a_post_mechanism() -> None:
    target = "http://target.test/csp"
    state = _state(
        obligations={},
        evidence_opportunities=[
            {
                "opportunity_id": "csp-get-observation",
                "target": target,
                "method": "GET",
                "parameter": "include",
                "fact_kinds": ["browser_execution", "http_differential"],
                "evidence_refs": ["ev-get"],
                "suggested_claim_classes": ["xss"],
            }
        ],
    )

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="xss",
        target=target,
        evidence_refs=["ev-get"],
        contract={
            **proof_lane_contract("xss"),
            "method": "POST",
            "parameter": "include",
        },
    )

    assert missing == (
        "xss_requires_post_write_and_readback_execution;write_method=POST"
    )


def test_claim_ready_projection_cannot_ignore_a_post_only_xss_lane() -> None:
    target = "http://target.test/csp"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "body_form",
                "name": "include",
            }
        ],
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "method": "GET",
                "evidence_refs": ["ev-get-navigation"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "csp-get-observation",
                "target": target,
                "method": "GET",
                "parameter": "",
                "fact_kinds": ["browser_execution"],
                "evidence_ref_fact_kinds": {
                    "ev-get-navigation": ["browser_execution"]
                },
                "evidence_refs": ["ev-get-navigation"],
                "suggested_claim_classes": ["xss"],
            }
        ],
    )

    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if row["opportunity_id"] == "csp-get-observation"
    )
    plan = opportunity["proof_plans"][0]

    assert opportunity["claim_ready"] is False
    assert plan["claim_transport"]["method"] == "POST"
    assert plan["claim_transport"]["parameter"] == "include"
    assert any(
        item.startswith("xss_requires_post_write_and_readback_execution")
        for item in plan["missing_evidence"]
    )


def test_get_dom_xss_plan_requires_payload_bound_browser_assertion() -> None:
    target = "http://" + "target.test/xss_d"
    state = _state(
        obligations={},
        input_points=[{
            "endpoint": target,
            "method": "GET",
            "location": "query",
            "name": "default",
        }],
        evidence_opportunities=[{
            "opportunity_id": "dom-get-observation",
            "target": target,
            "method": "GET",
            "parameter": "",
            "fact_kinds": ["dom_source_sink", "http_response"],
            "evidence_refs": ["ev-dom"],
            "suggested_claim_classes": ["xss"],
        }],
    )
    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if row["opportunity_id"] == "dom-get-observation"
    )
    plan = opportunity["proof_plans"][0]
    assert plan["claim_transport"] == {
        "target": target,
        "method": "GET",
        "parameter": "default",
    }
    assert plan["browser_action_template"]["required_action_kinds"] == ["expect"]
    assert "encoding" in plan["browser_action_template"]["instruction"]


def test_stored_xss_accepts_post_write_plus_get_browser_execution() -> None:
    target = "http://target.test/xss_s"
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "state_change_readback",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-post-write"],
            },
            {
                "kind": "browser_execution",
                "target": target,
                "method": "GET",
                "evidence_refs": ["ev-get-execution"],
            },
        ],
    )

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="xss",
        target=target,
        evidence_refs=["ev-post-write", "ev-get-execution"],
        contract={
            **proof_lane_contract("xss"),
            "method": "POST",
            "parameter": "message",
        },
    )

    assert missing == ""


def test_stored_xss_accepts_one_atomic_transaction_effect_probe() -> None:
    target = "http://target.test/xss_s"
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "state_change_readback",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-stored-transaction"],
            },
            {
                "kind": "browser_execution",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-stored-transaction"],
            },
        ],
    )

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="xss",
        target=target,
        evidence_refs=["ev-stored-transaction"],
        contract={
            **proof_lane_contract("xss"),
            "method": "POST",
            "parameter": "message",
        },
    )

    assert missing == ""


def test_state_change_workflow_emits_bound_readback_and_browser_execution_methods() -> None:
    target = "http://target.test/xss_s"
    state = _state(obligations={})
    _record_typed_evidence_facts(
        state,
        (
            {
                "tool_id": "http_state_change_workflow",
                "status": "success",
                "summary": "state-change workflow completed",
                "evidence_refs": ["ev-transaction"],
                "request_arguments": {
                    "change": {
                        "url": target,
                        "method": "POST",
                        "body": "message=marker-1234",
                        "assert_contains": ["accepted"],
                    },
                    "post_change_readback": {
                        "url": target,
                        "method": "GET",
                        "assert_contains": ["marker-1234"],
                    },
                    "rollback": {
                        "url": target,
                        "method": "POST",
                        "assert_contains": ["restored"],
                    },
                    "readback": {
                        "url": target,
                        "method": "GET",
                        "assert_contains": ["baseline"],
                    },
                },
                "payload": {
                    "change_verified": True,
                    "post_change_readback_verified": True,
                    "readback_verified": True,
                    "rollback_verified": True,
                    "change_semantic_assertion_present": True,
                    "post_change_readback_semantic_assertion_present": True,
                    "restored_to_baseline": True,
                    "effect_probe": {
                        "verified": True,
                        "tool_id": "browser_verify",
                        "arguments": {"url": target, "method": "GET"},
                        "payload": {
                            "execution_observed": True,
                            "execution_assertions": [
                                {
                                    "satisfied": True,
                                    "script": "document.title.includes('marker-1234')",
                                }
                            ],
                        },
                    },
                },
            },
        ),
    )

    facts = {row["kind"]: row for row in state.evidence_facts}
    assert facts["state_change_readback"]["method"] == "GET"
    assert facts["state_change_readback"]["target"] == target
    assert facts["browser_execution"]["method"] == "GET"
    assert facts["browser_execution"]["target"] == target


def test_upload_claim_is_blocked_before_judge_until_artifact_is_read() -> None:
    target = "http://target.test/vulnerabilities/upload"
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "upload_acceptance",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-upload"],
            },
            {
                "kind": "upload_readback",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-upload"],
            },
        ],
        evidence_index={
            "ev-upload": {
                "evidence_id": "ev-upload",
                "artifact_uri": "artifacts/run/upload.json",
                "agent_read": False,
            }
        },
    )

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="file_upload",
        claim_kind="finding",
        target=target,
        evidence_refs=["ev-upload"],
        contract={
            "method": "POST",
            "parameter": "uploaded",
            "claim_kind": "finding",
        },
    )

    assert missing.startswith("claim_evidence_artifact_not_read:")


def test_upload_claim_cannot_assert_command_execution_from_readback_alone() -> None:
    target = "http://target.test/vulnerabilities/upload"
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "upload_acceptance",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-upload"],
            },
            {
                "kind": "upload_readback",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-upload"],
            },
        ],
        evidence_index={
            "ev-upload": {
                "evidence_id": "ev-upload",
                "artifact_uri": "artifacts/run/upload.json",
                "agent_read": True,
            }
        },
    )

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="file_upload",
        claim_kind="finding",
        claim_text="The uploaded PHP provides arbitrary command execution as www-data.",
        target=target,
        evidence_refs=["ev-upload"],
        contract={
            "method": "POST",
            "parameter": "uploaded",
            "claim_kind": "finding",
        },
    )

    assert missing == "file_upload_claim_exceeds_evidence:command_execution"


def test_get_only_execution_cannot_claim_a_post_only_stored_xss_surface() -> None:
    target = "http://target.test/xss_s"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "body_form",
                "name": "message",
            }
        ],
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "method": "GET",
                "evidence_refs": ["ev-get-execution"],
            }
        ],
    )

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="xss",
        target=target,
        evidence_refs=["ev-get-execution"],
        contract={
            **proof_lane_contract("xss"),
            "method": "GET",
            "parameter": "message",
        },
    )

    assert missing == (
        "xss_requires_post_write_and_readback_execution;write_method=POST"
    )


def test_get_input_on_the_same_url_cannot_mask_a_post_only_xss_parameter() -> None:
    target = "http://target.test/xss_s"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "body_form",
                "name": "message",
            },
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "id",
            },
        ],
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "method": "GET",
                "evidence_refs": ["ev-get-execution"],
            }
        ],
    )

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="xss",
        target=target,
        evidence_refs=["ev-get-execution"],
        contract={
            **proof_lane_contract("xss"),
            "method": "GET",
            "parameter": "message",
        },
    )

    assert missing == (
        "xss_requires_post_write_and_readback_execution;write_method=POST"
    )


def test_get_and_post_same_parameter_keeps_reflected_get_proof_valid() -> None:
    target = "http://target.test/search"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "body_form",
                "name": "q",
            },
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "q",
            },
        ],
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "method": "GET",
                "evidence_refs": ["ev-reflected-execution"],
            }
        ],
    )

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="xss",
        target=target,
        evidence_refs=["ev-reflected-execution"],
        contract={
            **proof_lane_contract("xss"),
            "method": "GET",
            "parameter": "q",
        },
    )

    assert missing == ""


def test_differential_preflight_requires_both_atomic_evidence_refs() -> None:
    opportunity = {
        "opportunity_id": "evidence-opportunity-sqli",
        "target": "http://target.test/sqli",
        "method": "GET",
        "parameter": "id",
        "fact_kinds": ["http_differential"],
        "evidence_refs": ["ev-control", "ev-payload"],
        "evidence_atom_groups": [
            {
                "kind": "http_differential",
                "evidence_refs": ["ev-control", "ev-payload"],
            }
        ],
        "suggested_claim_classes": ["sqli"],
    }
    state = _state(obligations={}, evidence_opportunities=[opportunity])

    half_pair = _missing_claim_lane_evidence(
        state,
        claim_class="sqli",
        target="http://target.test/sqli",
        evidence_refs=["ev-control"],
        claim_goal="prove",
    )
    full_pair = _missing_claim_lane_evidence(
        state,
        claim_class="sqli",
        target="http://target.test/sqli",
        evidence_refs=["ev-control", "ev-payload"],
        claim_goal="prove",
    )

    assert half_pair.startswith("sqli_requires_")
    assert full_pair == ""


def test_credential_success_page_creates_brute_force_control_evidence() -> None:
    state = _state(obligations={})
    target = "http://" + "target.test/session"
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": (
            "HTTP/1.1 200 OK\n\n<h2>Login</h2>"
            "<p>Welcome to the password protected area alice</p>"
        ),
        "request_arguments": {
            "url": target + "?username=alice&password=correct",
            "method": "GET",
        },
        "evidence_refs": ["ev-credential-success"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    kinds = {row["kind"] for row in state.evidence_facts}
    assert {"credential_accepted", "credential_validity_oracle"} <= kinds
    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if "brute_force" in (row.get("suggested_claim_classes") or ())
    )
    assert opportunity["claim_ready"] is False


def test_brute_force_requires_a_discrete_absence_or_validity_oracle() -> None:
    target = "http://target.test/login"
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "credential_accepted",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-login"],
            },
            {
                "kind": "bounded_repetition_observation",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-intruder"],
            },
            {
                "kind": "http_differential",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-intruder"],
            },
        ],
    )
    kwargs = {
        "claim_class": "brute_force",
        "target": target,
        "evidence_refs": ["ev-login", "ev-intruder"],
        "contract": proof_lane_contract("brute_force"),
    }

    missing = _missing_claim_lane_evidence(state, **kwargs)

    assert "missing_one_of=credential_validity_oracle,rate_limit_absence" in missing
    assert "http_differential" not in proof_lane_contract("brute_force")[
        "one_of_evidence_kinds"
    ]

    state.evidence_facts.append(
        {
            "kind": "rate_limit_absence",
            "target": target,
            "method": "POST",
            "evidence_refs": ["ev-intruder"],
        }
    )
    assert _missing_claim_lane_evidence(state, **kwargs) == ""


def test_explicit_refresh_allows_an_intentional_identical_observation() -> None:
    state = _state(obligations={})
    turn = {
        "decision": "execute_tools",
        "phase_label": "validate",
        "reason": "Refresh after the target state changed.",
        "tool_calls": [
            {
                "call_id": "refresh-action",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/item?id=1",
                    "intentional_refresh": True,
                },
            }
        ],
    }

    for _index in range(4):
        state.pending_tool_calls = []
        state.loop_condition = ""
        state, condition = validate_agent_decision_turn(state, turn)
        assert condition == "execute_tools"
        assert state.pending_tool_calls


def test_exact_get_receipts_survive_the_recent_result_tail_but_posts_do_not() -> None:
    state = _state()
    get_result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "call_id": "get-1",
        "request_arguments": {
            "method": "GET",
            "url": "http://target.test/item?id=1",
        },
        "summary": "HTTP/1.1 200 OK",
        "evidence_refs": ["ev-get"],
        "artifact_refs": {"workflow_stdout": "artifacts/get.json"},
        "turn_index": 1,
    }
    post_result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "call_id": "post-1",
        "request_arguments": {
            "method": "POST",
            "url": "http://target.test/item",
            "body": "id=1",
        },
        "summary": "HTTP/1.1 200 OK",
        "evidence_refs": ["ev-post"],
        "turn_index": 1,
    }

    _record_read_receipts(state, (get_result, post_result))

    get_receipt = host_read_receipt_for(
        state,
        "curl_http_probe",
        get_result["request_arguments"],
    )
    post_receipt = host_read_receipt_for(
        state,
        "curl_http_probe",
        post_result["request_arguments"],
    )
    assert get_receipt is not None
    assert get_receipt["call_id"] == "get-1"
    assert post_receipt is None

    state.budget["transcript_compaction_epoch"] = 1
    get_receipt_after_compaction = host_read_receipt_for(
        state,
        "curl_http_probe",
        get_result["request_arguments"],
    )
    assert get_receipt_after_compaction is not None
    assert get_receipt_after_compaction["call_id"] == "get-1"


def test_immutable_artifact_read_receipt_survives_compaction() -> None:
    state = _state()
    result = {
        "tool_id": "resource_read",
        "status": "success",
        "call_id": "read-1",
        "request_arguments": {
            "uri": "artifacts/runs/example/evidence/000001.html",
            "mode": "full",
        },
        "summary": "resource_read ok",
        "evidence_refs": ["ev-read"],
        "turn_index": 1,
    }
    _record_read_receipts(state, (result,))
    state.budget["transcript_compaction_epoch"] = 3

    receipt = host_read_receipt_for(
        state,
        "resource_read",
        result["request_arguments"],
    )

    assert receipt is not None
    assert receipt["call_id"] == "read-1"


def test_dynamic_workboard_read_receipt_expires_after_compaction() -> None:
    state = _state()
    result = {
        "tool_id": "resource_read",
        "status": "success",
        "call_id": "context-1",
        "request_arguments": {"uri": "netsec://current-context", "mode": "full"},
        "summary": "current context",
        "evidence_refs": ["ev-context"],
        "turn_index": 1,
    }
    _record_read_receipts(state, (result,))
    state.budget["transcript_compaction_epoch"] = 1

    assert (
        host_read_receipt_for(state, "resource_read", result["request_arguments"])
        is None
    )


@pytest.mark.parametrize(
    "uri",
    [
        "netsec://context/task-1",
        "netsec://mcp/server-1/resource-1",
        "netsec://tool-inventory",
    ],
)
def test_non_observation_virtual_resources_expire_after_compaction(uri: str) -> None:
    state = _state()
    result = {
        "tool_id": "resource_read",
        "status": "success",
        "call_id": "virtual-1",
        "request_arguments": {"uri": uri, "mode": "full"},
        "summary": "virtual resource",
        "evidence_refs": ["ev-virtual"],
        "turn_index": 1,
    }
    _record_read_receipts(state, (result,))
    state.budget["transcript_compaction_epoch"] = 1

    assert host_read_receipt_for(state, "resource_read", {"uri": uri}) is None


def test_obligation_memory_is_bounded_without_dropping_live_or_finding_work() -> None:
    obligations = {
        "obligation:open": {
            "id": "obligation:open",
            "status": "testing",
            "claim_kind": "hypothesis",
        },
        "obligation:finding": {
            "id": "obligation:finding",
            "status": "accepted",
            "claim_kind": "finding",
        },
    }
    obligations.update(
        {
            f"obligation:terminal:{index}": {
                "id": f"obligation:terminal:{index}",
                "status": "not_attempted",
                "claim_kind": "hypothesis",
            }
            for index in range(400)
        }
    )
    state = _state(obligations=obligations)

    _bound_obligations(state)

    assert len(state.obligations) == 256
    assert "obligation:open" in state.obligations
    assert "obligation:finding" in state.obligations
    assert "obligation:terminal:399" in state.obligations
    assert "obligation:terminal:0" not in state.obligations


def test_hypothesis_memory_keeps_live_work_when_terminal_history_is_large() -> None:
    hypotheses = [
        {
            "id": "hyp-live-old",
            "claim": "A live mechanism remains open.",
            "claim_class": "novel_workflow",
            "target": "http://target.test/workflow",
            "status": "testing",
        },
        *[
            {
                "id": f"hyp-terminal-{index}",
                "claim": "Terminal record.",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "status": "refuted",
            }
            for index in range(600)
        ],
    ]
    state = _state(obligations={}, hypotheses=hypotheses)

    _bound_hypotheses(state)

    assert len(state.hypotheses) == 512
    assert state.hypotheses[0]["id"] == "hyp-live-old"
    assert state.hypotheses[-1]["id"] == "hyp-terminal-599"


def test_target_session_identity_cannot_change_mid_run() -> None:
    state = _state(scope_snapshot_id="scope-1", risk_mode="open_mode")
    _bind_target_session_identity(state)
    original_fingerprint = state.budget["session_identity_fingerprint"]

    state.target = "http://other-target.test/"

    with pytest.raises(ValueError, match="target_session_identity_changed"):
        _bind_target_session_identity(state)
    state.target = "http://target.test/"
    _bind_target_session_identity(state)
    assert state.budget["session_identity_fingerprint"] == original_fingerprint


def test_claim_reference_cannot_bind_a_finding_to_the_target_review_obligation() -> None:
    state = _state(
        evidence_facts=[
            {
                "kind": "content_readback",
                "target": "http://target.test/config/config.inc.php.bak",
                "method": "GET",
                "summary": "The backup response did not contain source credentials.",
                "evidence_refs": ["ev-backup"],
            }
        ],
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_class": "target_review",
                "claim_kind": "coverage",
                "target": "http://target.test/",
                "method": "GET",
                "status": "testing",
            },
            "obligation:hypothesis:hyp-sqli": {
                "id": "obligation:hypothesis:hyp-sqli",
                "source_hypothesis_id": "hyp-sqli",
                "claim_class": "sqli",
                "claim_kind": "finding",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-proof"],
            },
        }
    )
    claim = {
        "obligation_id": "obligation:objective:target_review",
        "claim_kind": "finding",
        "claim_class": "sqli",
        "target": "http://target.test/item",
        "method": "GET",
        "parameter": "id",
    }

    assert _resolve_obligation_reference(
        state,
        claim["obligation_id"],
        claim,
    ) == "obligation:objective:target_review"
    with pytest.raises(ValueError, match="claim_obligation_semantic_mismatch"):
        _ensure_claim_obligation(
            state,
            claim,
            requested_obligation_id="obligation:objective:target_review",
        )


def test_finding_claim_is_rematerialized_instead_of_bound_to_target_review() -> None:
    target = "http://target.test/file=/app/secret"
    state = _state(
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_class": "target_review",
                "claim_kind": "coverage",
                "target": "http://target.test/",
                "method": "GET",
                "status": "testing",
            }
        },
        evidence_refs=["ev-secret"],
        evidence_facts=[
            {
                "kind": "file_readback",
                "target": target,
                "method": "GET",
                "auth_mode": "anonymous",
                "summary": "HTTP/1.1 200 OK; secret content returned",
                "evidence_refs": ["ev-secret"],
            }
        ],
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "phase_label": "validate",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:objective:target_review",
                    "claim_kind": "finding",
                    "claim_class": "info_disclosure",
                    "target": target,
                    "method": "GET",
                    "evidence_refs": ["ev-secret"],
                    "claim": "The traversal route discloses the secret file.",
                    "report_fields": {
                        "title": "Secret disclosed",
                        "description": "The traversal route returned the secret.",
                        "risk_level": "high",
                        "impact": "An unauthenticated user can read the secret.",
                        "poc": "GET /file=/app/secret",
                        "remediation": "Restrict file reads to web_assets.",
                    },
                }
            ],
        },
    )

    claim = updated.claim_submissions[0]
    assert claim["obligation_id"] != "obligation:objective:target_review"
    assert claim["obligation_id"] in updated.obligations
    assert updated.obligations[claim["obligation_id"]]["claim_class"] == "info_disclosure"


def test_related_auth_and_brute_force_claim_bind_to_the_exact_obligation() -> None:
    state = _state(
        obligations={
            "obligation:claim-revision:auth-surface": {
                "id": "obligation:claim-revision:auth-surface",
                "claim_class": "auth",
                "claim_kind": "finding",
                "target": "http://target.test/vulnerabilities/brute",
                "method": "GET",
                "parameter": "username",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-brute"],
            }
        }
    )
    claim = {
        "obligation_id": "obligation:claim-revision:auth-surface",
        "claim_kind": "finding",
        "claim_class": "brute_force",
        "target": "http://target.test/vulnerabilities/brute",
        "method": "GET",
        "parameter": "username",
    }

    resolved = _ensure_claim_obligation(
        state,
        claim,
        requested_obligation_id="obligation:claim-revision:auth-surface",
    )

    assert resolved == "obligation:claim-revision:auth-surface"
    assert state.obligations[resolved]["claim_class"] == "auth"


def test_exact_open_obligation_is_not_merged_into_an_accepted_semantic_duplicate() -> None:
    state = _state(
        evidence_facts=[
            {
                "kind": "command_output",
                "target": "http://target.test/exec",
                "method": "POST",
                "summary": "Marker and uid output returned by the target.",
                "evidence_refs": ["ev-command"],
            }
        ],
        obligations={
            "obligation:hypothesis:accepted-command": {
                "id": "obligation:hypothesis:accepted-command",
                "claim_class": "command_injection",
                "effect_kind": "execution",
                "target": "http://target.test/exec",
            "method": "POST",
                "parameter": "ip",
                "status": "accepted",
                "evidence_refs": ["ev-command"],
            },
            "obligation:hypothesis:open-command": {
                "id": "obligation:hypothesis:open-command",
                "claim_class": "command_injection",
                "effect_kind": "execution",
                "target": "http://target.test/exec",
                "method": "POST",
                "parameter": "ip",
                "status": "needs_evidence",
                "retry_open": True,
            },
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:hypothesis:open-command",
                    "evidence_refs": ["ev-command"],
                    "report_fields": {
                        "title": "Command injection",
                        "description": "The ip parameter executes shell commands.",
                        "risk_level": "high",
                        "impact": "The target returned command output.",
                        "poc": "POST ip=127.0.0.1;id",
                        "remediation": "Use an allowlist and avoid shell concatenation.",
                    },
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert [row["obligation_id"] for row in updated.claim_submissions] == [
        "obligation:hypothesis:open-command"
    ]
    assert updated.obligations["obligation:hypothesis:open-command"]["status"] == (
        "needs_evidence"
    )
    assert not any(
        row.get("kind") == "duplicate_claim_merged"
        for row in updated.memory
    )


def test_exact_claim_backfills_missing_transport_fields_before_identity_check() -> None:
    obligation_id = "obligation:hypothesis:hyp-captcha"
    state = _state(
        obligations={
            obligation_id: {
                "id": obligation_id,
                "source_hypothesis_id": "hyp-captcha",
                "claim_class": "csrf",
                "effect_kind": "custom",
                "claim": "The captcha password change lacks a CSRF token.",
                "target": "http://target.test/vulnerabilities/captcha",
                "status": "ready_for_claim",
            }
        }
    )
    claim = {
        "obligation_id": obligation_id,
        "claim_class": "csrf",
        "claim_kind": "finding",
        "target": "http://target.test/vulnerabilities/captcha/",
        "method": "POST",
        "parameter": "password_new,password_conf",
        "evidence_refs": ["ev-csrf"],
    }

    resolved = _ensure_claim_obligation(
        state,
        claim,
        requested_obligation_id=obligation_id,
    )

    assert resolved == obligation_id
    assert state.obligations[obligation_id]["method"] == "POST"
    assert state.obligations[obligation_id]["parameter"] == (
        "password_new,password_conf"
    )


def test_one_claim_identity_conflict_does_not_discard_valid_batch_siblings() -> None:
    bad_id = "obligation:hypothesis:hyp-bad"
    good_id = "obligation:hypothesis:hyp-good"
    state = _state(
        obligations={
            bad_id: {
                "id": bad_id,
                "source_hypothesis_id": "hyp-bad",
                "claim_class": "novel_bad_effect",
                "effect_kind": "custom",
                "claim": "The bad lane changes target state.",
                "target": "http://target.test/bad",
                "method": "POST",
                "parameter": "mode",
                "status": "testing",
            },
            good_id: {
                "id": good_id,
                "source_hypothesis_id": "hyp-good",
                "claim_class": "novel_good_effect",
                "effect_kind": "custom",
                "claim": "The good lane changes target state.",
                "target": "http://target.test/good",
                "method": "POST",
                "parameter": "mode",
                "status": "testing",
            },
        }
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": bad_id,
                    "claim_class": "novel_bad_effect",
                    "target": "http://target.test/wrong",
                "method": "POST",
                    "parameter": "mode",
                    "evidence_refs": ["ev-bad"],
                },
                {
                    "obligation_id": good_id,
                    "claim_class": "novel_good_effect",
                    "target": "http://target.test/good",
                "method": "POST",
                    "parameter": "mode",
                    "evidence_refs": ["ev-good"],
                },
            ],
        },
    )

    assert condition == "submit_claims"
    assert [row["obligation_id"] for row in updated.claim_submissions] == [good_id]
    assert any(
        row.get("kind") == "claim_binding_deferred"
        and row.get("obligation_id") == bad_id
        for row in updated.memory
    )
    assert any(
        json.loads(message["content"]).get("kind") == "claim_binding_partitioned"
        for message in updated.transcript
        if message.get("role") == "user"
        and str(message.get("content") or "").lstrip().startswith("{")
    )


def test_exact_obligation_keeps_precise_parameter_when_claim_lists_form_companions() -> None:
    obligation_id = "obligation:hypothesis:hyp-message"
    state = _state(
        obligations={
            obligation_id: {
                "id": obligation_id,
                "source_hypothesis_id": "hyp-message",
                "claim_class": "novel_message_effect",
                "effect_kind": "custom",
                "claim": "The message field reaches a vulnerable sink.",
                "target": "http://target.test/guestbook",
                "method": "POST",
                "parameter": "message",
                "status": "testing",
            }
        }
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": obligation_id,
                    "claim_class": "novel_message_effect",
                    "target": "http://target.test/guestbook",
                "method": "POST",
                    "parameter": "submit,message",
                    "evidence_refs": ["ev-message"],
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["parameter"] == "message"


def test_repeated_semantic_duplicate_submission_trips_a_circuit_breaker() -> None:
    state = _state(
        obligations={
            "obligation:hypothesis:accepted-sqli": {
                "id": "obligation:hypothesis:accepted-sqli",
                "source_hypothesis_id": "hyp-accepted",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "accepted",
                "evidence_refs": ["ev-sqli"],
            },
            "obligation:hypothesis:duplicate-sqli": {
                "id": "obligation:hypothesis:duplicate-sqli",
                "source_hypothesis_id": "hyp-duplicate",
                "source_hypothesis_aliases": ["alias-duplicate-sqli"],
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-sqli"],
            },
        }
    )
    turn = {
        "decision": "submit_claims",
        "claim_submissions": [
            {
                "obligation_id": "alias-duplicate-sqli",
                "evidence_refs": ["ev-sqli"],
            }
        ],
    }
    evidence_variant = {
        "decision": "submit_claims",
        "claim_submissions": [
            {
                "obligation_id": "obligation:hypothesis:duplicate-sqli",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "evidence_refs": ["ev-sqli", "ev-new-readback"],
            }
        ],
    }

    first, _condition = validate_agent_decision_turn(state, turn)
    second, condition = validate_agent_decision_turn(first, evidence_variant)

    assert condition == ""
    assert second.budget["semantic_duplicate_submit_count"] == 2
    assert second.budget["semantic_duplicate_breaker_tripped"] is True
    assert second.budget["claim_submission_cooldown_until_turn"] == 10
    assert second.budget["claim_submission_cooldown_obligation_ids"] == [
        "obligation:hypothesis:duplicate-sqli"
    ]
    assert second.budget["claim_repair_active"] is False
    assert any(
        row.get("kind") == "semantic_duplicate_breaker_tripped"
        for row in second.memory
    )
    with pytest.raises(ValueError, match="claim_submission_cooldown_active"):
        validate_agent_decision_turn(
            second,
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        **evidence_variant["claim_submissions"][0],
                        "obligation_id": "alias-duplicate-sqli",
                        "evidence_refs": ["ev-sqli", "ev-third-readback"],
                    }
                ],
            },
        )

    distinct_state = second.model_copy(deep=True)
    distinct_state.obligations["obligation:distinct"] = {
        "id": "obligation:distinct",
        "claim_class": "custom_signal",
        "effect_kind": "custom",
        "claim_kind": "hypothesis",
        "target": "http://target.test/other",
        "method": "GET",
        "parameter": "q",
        "status": "ready_for_claim",
        "evidence_refs": ["ev-other"],
    }
    progressed, condition = validate_agent_decision_turn(
        distinct_state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:distinct",
                    "claim_class": "custom_signal",
                    "target": "http://target.test/other",
                    "method": "GET",
                    "parameter": "q",
                    "evidence_refs": ["ev-other"],
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert [row["obligation_id"] for row in progressed.claim_submissions] == [
        "obligation:distinct"
    ]


def test_coverage_claim_is_deferred_when_a_ready_finding_exists() -> None:
    state = _state(
        evidence_facts=[
            {
                "kind": "http_differential",
                "target": "http://target.test/item",
                "summary": "Control and payload responses differ.",
                "evidence_refs": ["ev-proof"],
            }
        ],
        obligations={
            "obligation:hypothesis:hyp-sqli": {
                "id": "obligation:hypothesis:hyp-sqli",
                "source_hypothesis_id": "hyp-sqli",
                "claim_class": "sqli",
                "claim_kind": "finding",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-proof"],
                "report_fields": {
                    "title": "SQL injection",
                    "risk_level": "high",
                    "impact": "Database readback",
                    "poc": "id=payload",
                    "remediation": "Parameterize the query.",
                    "description": "The id input reaches SQL.",
                },
            },
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_class": "target_review",
                "claim_kind": "coverage",
                "target": "http://target.test/",
                "method": "GET",
                "status": "testing",
            },
        }
    )

    update, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:objective:target_review",
                    "claim_kind": "coverage",
                    "claim_class": "target_review",
                    "target": "http://target.test/",
                    "evidence_ref": "ev-review",
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert [
        claim["obligation_id"] for claim in update.claim_submissions
    ] == ["obligation:hypothesis:hyp-sqli"]
    assert update.budget["coverage_claim_deferred_for_ready_findings"] == [
        "obligation:hypothesis:hyp-sqli"
    ]
    assert any(
        row.get("kind") == "coverage_claim_deferred_for_ready_findings"
        for row in update.memory
    )


def test_host_runner_invokes_bounded_memory_maintenance_every_ten_turns() -> None:
    maintenance_turns: list[int] = []
    calls = 0

    def model_turn(_state):
        nonlocal calls
        calls += 1
        if calls >= 11:
            return {"decision": "finish"}
        return {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": f"memory-call-{calls}",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": f"http://target.test/health?n={calls}"},
                }
            ],
        }

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda calls, _state: tuple(
            {
                "call_id": str(call.get("call_id") or ""),
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "HTTP/1.1 200 OK",
            }
            for call in calls
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=20,
        maintenance_callback=lambda current: maintenance_turns.append(
            current.turn_index
        ),
    )

    result = runner.run(
        _state(
            obligations={},
            input_points=[],
            discovered_endpoints=[],
        )
    )

    assert result.status == "finished", result.reason
    assert maintenance_turns == [10]


def test_eighty_turn_contract_simulation_keeps_prompt_bounded_and_terminates() -> None:
    assembler = HostTargetPromptAssembler()
    prompt_chars: list[int] = []
    context_chars: list[int] = []
    maintenance_turns: list[int] = []
    calls = 0

    def model_turn(state):
        nonlocal calls
        calls += 1
        prompt = assembler(state)
        prompt_chars.append(
            len(json.dumps(prompt.messages, ensure_ascii=False))
        )
        context_chars.append(len(prompt.context_message["content"]))
        if calls > 80:
            return {"decision": "finish"}
        return {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": f"bounded-{calls}",
                    "tool_id": "curl_http_probe",
                    "arguments": {
                        "url": f"http://target.test/health?turn={calls}"
                    },
                }
            ],
        }

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda calls, _state: tuple(
            {
                "call_id": str(call.get("call_id") or ""),
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "HTTP/1.1 200 OK",
            }
            for call in calls
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=96,
        maintenance_callback=lambda current: maintenance_turns.append(
            current.turn_index
        ),
    )

    result = runner.run(_state(obligations={}))

    assert result.status == "finished"
    assert len(prompt_chars) == 81
    assert max(prompt_chars) < 120_000
    assert max(context_chars) < 15_000
    assert maintenance_turns == list(range(10, 81, 10))
    assert not any(
        row.get("role") == "user"
        and json.loads(str(row.get("content") or "{}")).get("kind")
        == "current_target_state"
        for row in result.state.transcript
    )
    assert any(
        row.get("kind") == "transcript_compaction"
        for row in result.state.context_metrics
    )


def test_host_transcript_compaction_keeps_cache_rebuild_runway() -> None:
    # R107 compacted twice at a 316.8K watermark. A small window or a high
    # post-compaction ratio would re-bill the cached suffix far more often.
    assert _HOST_TRANSCRIPT_COMPACT_TO_RATIO <= 0.25


def test_target_unreachable_has_a_hard_settlement_model_call_cap() -> None:
    calls: list[int] = []
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: calls.append(1) or {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=8,
        max_settlement_turns=16,
    )
    state = _state(
        budget={
            "settlement_mode": True,
            "target_unreachable": True,
            "proof_budget_handoff_reason": "target_unreachable",
            "settlement_model_calls_used": 4,
            "settlement_model_call_limit": 4,
        }
    )

    updated = HostTargetLoopState.model_validate(runner._agent_turn_node(state))

    assert calls == []
    assert updated.terminal_status == "budget_exhausted"
    assert updated.budget["coverage_disposition"] == (
        "partial_after_settlement_model_call_limit"
    )
    assert updated.budget["terminal_reason"] == "target_unreachable"


def test_target_unreachable_settlement_allows_exactly_one_model_turn() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=8,
        max_settlement_turns=16,
    )
    state = _state(budget={"max_turns": 8, "turn_index": 8})

    runner._enter_settlement_after_proof_budget(
        state,
        force=True,
        reason="target_unreachable",
    )

    assert state.budget["settlement_model_call_limit"] == 1
    assert state.budget["proof_budget_handoff_reason"] == "target_unreachable"


def _sqli_proof_fact(target: str, evidence_ref: str) -> dict:
    return {
        "kind": "sql_injection_signal",
        "target": target,
        "evidence_refs": [evidence_ref],
    }


def test_coverage_lane_checkpoint_surfaces_observed_but_unopened_mechanisms() -> None:
    requirements = [
        {
            "class": "xss",
            "canonical_class": "xss",
            "class_basis": "surface_semantics_requires_proof_or_justified_narrowing",
            "unit": {
                "endpoint": "http://target.test/comment",
                "method": "POST",
                "location": "body_form",
                "name": "body",
            },
        },
        {
            "class": "file_upload",
            "canonical_class": "file_upload",
            "class_basis": "surface_semantics_requires_proof_or_justified_narrowing",
            "unit": {
                "endpoint": "http://target.test/upload",
                "method": "POST",
                "location": "upload",
                "name": "uploaded",
            },
        },
    ]
    state = _state(
        obligations={},
        turn_index=6,
        input_points=[row["unit"] for row in requirements],
        coverage_gaps={"coverage_requirements": requirements},
    )

    _append_coverage_lane_checkpoint(state)

    message = json.loads(state.transcript[-1]["content"])
    assert message["kind"] == "coverage_lane_checkpoint"
    assert {
        row["class"]
        for row in message["breadth_candidates"]
        if row.get("kind") == "mechanism"
    } == {"xss", "file_upload"}
    checkpoint_mechanism = next(
        row for row in message["breadth_candidates"] if row.get("kind") == "mechanism"
    )
    assert checkpoint_mechanism["endpoint"]
    assert "proof_lane" not in checkpoint_mechanism
    assert checkpoint_mechanism["capability_route"]["tools"]
    assert checkpoint_mechanism["capability_route"]["one_of_evidence"]
    before = len(state.transcript)
    state.turn_index = 12
    _append_coverage_lane_checkpoint(state)
    assert len(state.transcript) == before + 1
    escalation = json.loads(state.transcript[-1]["content"])
    assert escalation["kind"] == "coverage_lane_starvation_escalation"
    assert state.budget["coverage_lane_required_candidates"]


def test_oversized_checkpoint_history_keeps_guidance_and_counts_only() -> None:
    payload = {
        "kind": "coverage_closure_checkpoint",
        "instruction": "Close the live frontier before opening unrelated work.",
        "frontier": {
            "debt_count": 120,
            "recommended_surfaces": [
                {"endpoint": f"http://target.test/{index}", "reason": "x" * 500}
                for index in range(120)
            ],
        },
    }

    message = _guidance_transcript_message(payload)
    content = json.loads(message["content"])

    assert message["role"] == "user"
    assert len(message["content"]) <= 3_000
    assert content["kind"] == "coverage_closure_checkpoint"
    assert content["instruction"] == payload["instruction"]
    assert content["_history_compacted"] is True
    assert content["frontier_keys"] == ["debt_count", "recommended_surfaces"]
    assert "recommended_surfaces" not in content


def test_small_checkpoint_history_remains_byte_stable() -> None:
    payload = {
        "kind": "native_tool_call_recovery",
        "instruction": "Emit the next valid decision.",
        "attempt": 1,
    }

    message = _guidance_transcript_message(payload)

    assert message == {
        "role": "user",
        "content": json.dumps(payload, ensure_ascii=False, sort_keys=True),
    }


def test_coverage_lane_starvation_requires_a_grounded_breadth_action() -> None:
    candidate = {
        "class": "xss",
        "unit": {
            "endpoint": "http://target.test/comment",
            "method": "POST",
            "location": "body_form",
            "name": "body",
        },
    }
    state = _state(
        obligations={},
        budget={"coverage_lane_required_candidates": [candidate]},
    )

    unrelated_turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/unrelated"},
            }
        ],
    }
    first, first_condition = validate_agent_decision_turn(state, unrelated_turn)

    assert first_condition == "execute_tools"
    assert first.budget["coverage_lane_miss_count"] == 1
    assert first.budget["coverage_lane_required_candidates"]

    second, second_condition = validate_agent_decision_turn(first, unrelated_turn)

    assert second_condition == "execute_tools"
    assert "coverage_lane_required_candidates" not in second.budget
    assert second.budget["coverage_lane_deferred_candidates"] == [candidate]
    assert second.memory[-1]["kind"] == "coverage_breadth_deferred"

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/comment"},
                }
            ],
        },
    )

    assert condition == "execute_tools"
    assert "coverage_lane_required_candidates" not in updated.budget


def test_input_review_debt_is_batched_per_endpoint_and_method() -> None:
    units = [
        {
            "endpoint": "http://target.test/search",
            "method": "GET",
            "location": "query",
            "name": name,
        }
        for name in ("q", "page", "sort")
    ]
    state = _state(
        obligations={},
        turn_index=6,
        input_points=units,
        coverage_gaps={"unreviewed_units": units, "coverage_requirements": []},
    )

    _append_coverage_lane_checkpoint(state)

    candidates = [
        row
        for row in json.loads(state.transcript[-1]["content"])["breadth_candidates"]
        if row.get("kind") == "input_review"
    ]
    assert len(candidates) == 1
    assert candidates[0]["endpoint"] == "http://target.test/search"
    assert candidates[0]["method"] == "GET"
    assert candidates[0]["inputs"] == ["q", "page", "sort"]


def test_repeatedly_deferred_breadth_debt_is_advisory_not_a_platform_veto() -> None:
    candidate = {
        "kind": "input_review",
        "unit": {
            "endpoint": "http://target.test/search",
            "method": "GET",
            "location": "page_batch",
            "name": "",
        },
        "inputs": ["q", "page"],
        "basis": "unreviewed_input_batch",
    }
    state = _state(
        obligations={},
        budget={
            "coverage_lane_required_candidates": [candidate],
            "coverage_lane_miss_count": 1,
            "coverage_lane_defer_count": 1,
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/unrelated"},
                }
            ],
        },
    )

    assert condition == "execute_tools"
    assert updated.pending_tool_calls
    assert updated.budget["coverage_lane_advisory_count"] == 1
    assert "coverage_lane_hard_required" not in updated.budget
    assert any(
        row.get("kind") == "coverage_breadth_deferred"
        for row in updated.memory
    )


def test_coverage_debt_age_survives_addition_of_new_frontier_items() -> None:
    first = {
        "endpoint": "http://target.test/first",
        "method": "GET",
        "location": "query",
        "name": "q",
    }
    second = {
        "endpoint": "http://target.test/second",
        "method": "POST",
        "location": "body_form",
        "name": "body",
    }
    state = _state(
        obligations={},
        turn_index=6,
        input_points=[first],
        coverage_gaps={"unreviewed_units": [first], "coverage_requirements": []},
    )

    _append_coverage_lane_checkpoint(state)
    assert json.loads(state.transcript[-1]["content"])["kind"] == (
        "coverage_lane_checkpoint"
    )
    assert state.budget.get("coverage_lane_required_candidates") is None

    state.turn_index = 12
    state.input_points.append(second)
    state.coverage_gaps = {
        "unreviewed_units": [first, second],
        "coverage_requirements": [],
    }
    _append_coverage_lane_checkpoint(state)

    escalation = json.loads(state.transcript[-1]["content"])
    assert escalation["kind"] == "coverage_lane_starvation_escalation"
    assert any(
        row["unit"]["endpoint"] == first["endpoint"]
        for row in state.budget["coverage_lane_required_candidates"]
    )


def test_addressing_one_required_debt_does_not_reset_other_ages() -> None:
    first = {
        "kind": "mechanism",
        "class": "xss",
        "unit": {
            "endpoint": "http://target.test/comment",
            "method": "POST",
            "location": "body_form",
            "name": "body",
        },
    }
    second = {
        "kind": "mechanism",
        "class": "file_upload",
        "unit": {
            "endpoint": "http://target.test/upload",
            "method": "POST",
            "location": "upload",
            "name": "uploaded",
        },
    }
    first_key = _coverage_candidate_key(first)
    second_key = _coverage_candidate_key(second)
    state = _state(
        obligations={},
        budget={
            "coverage_lane_required_candidates": [first, second],
            "coverage_lane_candidate_ages": {
                first_key: 2,
                second_key: 3,
            },
        },
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/comment"},
                }
            ],
        },
    )

    ages = updated.budget["coverage_lane_candidate_ages"]
    assert first_key not in ages
    assert ages[second_key] == 3


def test_deferred_breadth_gate_observes_its_cooldown() -> None:
    unit = {
        "endpoint": "http://target.test/next",
        "method": "GET",
        "location": "query",
        "name": "q",
    }
    state = _state(
        obligations={},
        turn_index=18,
        input_points=[unit],
        coverage_gaps={"unreviewed_units": [unit], "coverage_requirements": []},
        budget={"coverage_lane_cooldown_until_turn": 24},
    )

    _append_coverage_lane_checkpoint(state)

    assert "coverage_lane_required_candidates" not in state.budget
    assert state.transcript == []


def test_local_tool_paths_do_not_become_target_routes() -> None:
    assert _canonical_endpoint("http://target.test/usr/bin/bash") == ""
    assert _canonical_endpoint(
        "http://target.test/home/kali/.local/share/sqlmap/output/results.csv"
    ) == ""


def test_placeholder_endpoint_is_not_reintroduced_by_host_state_updates() -> None:
    state = _state(obligations={})

    _merge_discovered_endpoints(
        state,
        (
            {
                "endpoint": "http://target.test/OUTPUTMARKER",
                "method": "GET",
            },
            {
                "endpoint": "http://target.test/vulnerabilities/csp/MYCSPMARK8",
                "method": "GET",
            },
            {
                "endpoint": "http://target.test/vulnerabilities/csp/r117cspmarker",
                "method": "GET",
            },
            {
                "endpoint": "http://target.test/marker",
                "method": "GET",
            },
        ),
        target=state.target,
    )

    assert [row["endpoint"] for row in state.discovered_endpoints] == [
        "http://target.test/marker"
    ]


def test_blank_endpoint_observation_does_not_erase_derivation_priority() -> None:
    endpoint = "http://" + "target.test/" + "hack" + "able"
    state = _state(
        obligations={},
        discovered_endpoints=[{"endpoint": endpoint, "method": "GET"}],
    )
    rich = {
        "endpoint": endpoint,
        "method": "GET",
        "source_ref": "ev-namespace",
        "source_kind": "upload_parent_namespace",
        "derivation_reason": "The upload namespace may expose sibling entries.",
        "priority": "high",
    }
    _merge_discovered_endpoints(state, [rich], target=state.target)
    _merge_discovered_endpoints(
        state,
        [{"endpoint": endpoint, "method": "GET"}],
        target=state.target,
    )
    row = next(item for item in state.discovered_endpoints if item["endpoint"] == endpoint)
    assert row["source_ref"] == "ev-namespace"
    assert row["source_kind"] == "upload_parent_namespace"
    assert row["priority"] == "high"
    assert "sibling" in row["derivation_reason"]


def test_state_change_stage_urls_count_as_surface_focus() -> None:
    surfaces = _surface_focus_from_turn(
        {
            "tool_calls": [
                {
                    "tool_id": "http_state_change_workflow",
                    "arguments": {
                        "baseline": {"url": "http://target.test/account"},
                        "change": {"url": "http://target.test/account/password"},
                        "rollback": {"url": "http://target.test/account/password"},
                        "readback": {"url": "http://target.test/account"},
                    },
                }
            ]
        }
    )

    assert surfaces == (
        "http://target.test/account",
        "http://target.test/account/password",
    )


def test_resource_read_budget_is_enforced_for_the_whole_host_session() -> None:
    state = _state(budget={"resource_reads_used": _MAX_HOST_RESOURCE_READS})

    allowed, blocked = _bounded_resource_read_batch(
        state,
        (
            {
                "call_id": "call-read",
                "tool_id": "resource_read",
                "arguments": {"uri": "artifacts/evidence.txt", "mode": "full"},
            },
            {
                "call_id": "call-curl",
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/"},
            },
        ),
    )

    assert [row["call_id"] for row in allowed] == ["call-curl"]
    assert blocked[0]["status"] == "blocked"
    assert blocked[0]["error"] == "resource_read_budget_exhausted"


def test_same_artifact_cannot_be_reopened_more_than_twice_without_mutation() -> None:
    uri = "artifacts/runs/test/evidence/000001.stdout.txt"
    first = {"uri": uri, "query": "first marker"}
    second = {"uri": uri, "query": "second marker"}
    third = {"uri": uri, "query": "third marker"}
    state = _state(
        budget={
            "resource_reads_used": 2,
            "read_receipts": {
                "schema_version": "netsec.host_read_receipts/1",
                "epoch": 0,
                "items": {
                    host_tool_reuse_key("resource_read", first): {
                        "tool_id": "resource_read",
                        "status": "success",
                        "turn_index": 2,
                        "request_arguments": first,
                    },
                    host_tool_reuse_key("resource_read", second): {
                        "tool_id": "resource_read",
                        "status": "success",
                        "turn_index": 3,
                        "request_arguments": second,
                    },
                },
            },
        }
    )

    allowed, blocked = _bounded_resource_read_batch(
        state,
        (
            {
                "call_id": "third-read",
                "tool_id": "resource_read",
                "arguments": third,
            },
        ),
    )

    assert allowed == []
    assert blocked[0]["error"] == "artifact_read_limit_reached"
    assert blocked[0]["payload"]["read_count"] == 2

    state.recent_results.append(
        {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "turn_index": 4,
            "request_arguments": {
                "change": {"url": "http://target.test/item", "method": "POST"}
            },
        }
    )
    allowed, blocked = _bounded_resource_read_batch(
        state,
        (
            {
                "call_id": "refresh-after-change",
                "tool_id": "resource_read",
                "arguments": {**third, "fresh_observation": True},
            },
        ),
    )

    assert blocked == []
    assert [row["call_id"] for row in allowed] == ["refresh-after-change"]


def test_repeated_artifact_reads_emit_an_efficiency_checkpoint() -> None:
    uri = "artifacts/runs/test/evidence/000001.stdout.txt"
    state = _state()

    _record_artifact_read_efficiency(
        state,
        (
            {
                "tool_id": "resource_read",
                "status": "success",
                "request_arguments": {"uri": uri, "query": "first marker"},
            },
            {
                "tool_id": "resource_read",
                "status": "success",
                "request_arguments": {"uri": uri, "query": "second marker"},
            },
        ),
        prior_resource_uris={uri},
    )

    message = json.loads(state.transcript[-1]["content"])
    assert message["kind"] == "artifact_read_efficiency_checkpoint"
    assert message["repeated_artifact_uris"] == [uri]
    assert message["repeat_count"] == 2
    assert state.budget["artifact_repeat_read_count"] == 2


def test_tool_actions_increment_session_resource_read_usage() -> None:
    state = _state(
        obligations={},
        budget={"resource_reads_used": 3, "max_tool_calls": 10},
        pending_tool_calls=[
            {
                "call_id": "call-read",
                "tool_id": "resource_read",
                "arguments": {"uri": "artifacts/evidence.txt", "mode": "full"},
            }
        ],
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda calls, _state: (
            {
                **dict(calls[0]),
                "status": "success",
                "summary": "resource read",
                "payload": {},
                "artifact_refs": {},
                "evidence_refs": [],
                "request_arguments": dict(calls[0]["arguments"]),
            },
        ),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner._tool_actions_node(state)
    updated = HostTargetLoopState.model_validate(result)

    assert updated.budget["resource_reads_used"] == 4
    assert updated.budget["resource_reads_remaining"] == 124
    assert _canonical_endpoint(
        "http://target.test/home/kali/netsec/skills/example/SKILL.md"
    ) == ""
    assert _canonical_endpoint("http://target.test/home/kali/netsec") == ""
    assert _canonical_endpoint("http://target.test/*") == ""
    assert _canonical_endpoint("http://target.test/home/dashboard") == (
        "http://target.test/home/dashboard"
    )
    assert _canonical_endpoint(
        "http://target.test/upload -> http://target.test/uploads/result.php"
    ) == "http://target.test/upload"


def test_exploration_frontier_switches_after_three_turns_on_one_surface() -> None:
    state = _state(
        discovered_endpoints=[
            {"endpoint": "http://target.test/a", "method": "GET"},
            {"endpoint": "http://target.test/b", "method": "POST"},
        ],
        visited_endpoints=["http://target.test/a"],
    )
    turn = {
        "tool_calls": [
            {
                "function": {
                    "name": "tool_call",
                    "arguments": json.dumps(
                        {
                            "tool_id": "curl_http_probe",
                            "arguments": {"url": "http://target.test/a"},
                        }
                    ),
                }
            }
        ]
    }

    assert _surface_focus_from_turn(turn) == ("http://target.test/a",)
    for _ in range(3):
        _update_surface_focus(state, turn)

    frontier = exploration_frontier(state)

    assert frontier["switch_recommended"] is True
    assert frontier["recommended_surfaces"][0]["endpoint"] == "http://target.test/b"
    before = len(state.transcript)
    _append_exploration_switch_checkpoint(state)
    _append_exploration_switch_checkpoint(state)
    assert len(state.transcript) == before + 1
    assert json.loads(state.transcript[-1]["content"])["kind"] == (
        "exploration_switch_checkpoint"
    )
    _update_surface_focus(state, turn)
    assert state.budget["exploration_fairness_violation_count"] == 1

    switched = state.model_copy(deep=True)
    switched.budget["exploration_switch_required_surfaces"] = ["http://target.test/a"]
    _update_surface_focus(
        switched,
        {
            "tool_calls": [
                {
                    "function": {
                        "name": "curl_http_probe",
                        "arguments": json.dumps({"url": "http://target.test/b"}),
                    }
                }
            ]
        },
    )
    assert switched.budget["exploration_switch_completed_count"] == 1


def test_exploration_frontier_marks_unproven_client_and_credential_lanes() -> None:
    xss_unit = {
        "endpoint": "http://target.test/comments",
        "method": "POST",
        "location": "body_form",
        "name": "comment",
    }
    brute_unit = {
        "endpoint": "http://target.test/session",
        "method": "POST",
        "location": "body_form",
        "name": "password",
        "declared_type": "password",
    }
    user_unit = {**brute_unit, "name": "username", "declared_type": "text"}
    state = _state(
        obligations={},
        turn_index=96,
        input_points=[xss_unit, user_unit, brute_unit],
        budget={"max_turns": 96},
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=96,
        max_settlement_turns=4,
    )

    frontier = exploration_frontier(state)
    by_class = {
        row["mechanism_class"]: row
        for row in frontier["high_value_proof_surfaces"]
    }
    classes = set(by_class)

    assert {"xss", "brute_force"} <= classes
    assert by_class["xss"]["method"] == "POST"
    assert by_class["xss"]["parameter"] == "comment"
    assert by_class["xss"]["units"] == [
        {"method": "POST", "location": "body_form", "name": "comment"}
    ]
    assert by_class["brute_force"]["method"] == "POST"
    assert by_class["brute_force"]["parameter"] == "password"
    runner._enter_settlement_after_proof_budget(state)
    assert state.budget["proof_tail_reason"] == (
        "high_value_proof_lane_before_settlement"
    )


def test_stale_needs_evidence_hypothesis_does_not_hide_a_live_upload_lane() -> None:
    target = "http://target.test/upload"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "upload",
                "name": "file",
            }
        ],
        hypotheses=[
            {
                "id": "hyp-stale-upload",
                "claim": "The upload control may accept a stored artifact.",
                "claim_class": "file_upload",
                "target": target,
                "method": "POST",
                "parameter": "file",
                "status": "needs_evidence",
            }
        ],
        applicability_records=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "upload",
                "name": "file",
                "classes": ["file_upload"],
                "basis": ["observed_upload"],
                "reason": "An upload control was observed.",
                "decided_by": "model",
            }
        ],
    )

    frontier = exploration_frontier(state)

    upload_rows = [
        row
        for row in frontier["recommended_surfaces"]
        if row.get("endpoint") == target
        and row.get("mechanism_class") == "file_upload"
    ]
    assert upload_rows
    assert upload_rows[0]["currently_proving"] is False
    assert any(
        row.get("endpoint") == target
        and row.get("mechanism_class") == "file_upload"
        for row in frontier["mandatory_closure_surfaces"]
    )


def test_high_priority_derived_namespace_stays_in_the_proof_frontier() -> None:
    endpoint = "http://" + "target.test/namespace"
    state = _state(
        obligations={},
        discovered_endpoints=[
            {
                "endpoint": endpoint,
                "method": "GET",
                "source_ref": "ev-parent-index",
                "source_kind": "upload_parent_namespace",
                "priority": "high",
            }
        ],
    )

    frontier = exploration_frontier(state)
    row = next(
        item
        for item in frontier["high_value_proof_surfaces"]
        if item["endpoint"] == endpoint
    )

    assert row["source_kind"] == "upload_parent_namespace"
    assert row["priority"] == "high"
    assert "unvisited_endpoint" in row["reasons"]


def test_mandatory_frontier_keeps_every_high_watermark_gap_lane() -> None:
    base = "http://target.test"
    namespace = base + "/namespace"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": base + "/account/password",
                "method": "GET",
                "location": "query",
                "name": "password_new",
            },
            {
                "endpoint": base + "/account/password",
                "method": "GET",
                "location": "query",
                "name": "password_conf",
            },
            {
                "endpoint": base + "/credential",
                "method": "GET",
                "location": "query",
                "name": "username",
            },
            {
                "endpoint": base + "/credential",
                "method": "GET",
                "location": "query",
                "name": "password",
            },
            {
                "endpoint": base + "/csp",
                "method": "POST",
                "location": "body_form",
                "name": "include",
            },
            {
                "endpoint": base + "/comments",
                "method": "GET",
                "location": "query",
                "name": "comment",
            },
            {
                "endpoint": base + "/records",
                "method": "GET",
                "location": "query",
                "name": "id",
            },
        ],
        discovered_endpoints=[
            {
                "endpoint": namespace,
                "method": "GET",
                "source_ref": "ev-parent-index",
                "source_kind": "upload_parent_namespace",
                "priority": "high",
            }
        ],
    )

    rows = _mandatory_proof_rows(exploration_frontier(state))
    mechanisms = {row["mechanism_class"] for row in rows}
    endpoints = {row["endpoint"] for row in rows}

    assert {"csrf", "brute_force", "xss", "sqli"} <= mechanisms
    assert namespace in endpoints
    assert any(
        row["action_contract"]["tool_id"] == "http_replay_workflow"
        for row in rows
        if row["mechanism_class"] == "sqli"
    )


def test_resource_read_continues_the_previous_surface_focus() -> None:
    state = _state(
        surface_focus_streaks={"http://target.test/a": 2},
        last_surface_targets=["http://target.test/a"],
    )

    _update_surface_focus(
        state,
        {
            "tool_calls": [
                {
                    "function": {
                        "name": "resource_read",
                        "arguments": json.dumps(
                            {"uri": "artifacts/runs/example/evidence/1.txt"}
                        ),
                    }
                }
            ]
        },
    )

    assert state.surface_focus_streaks == {"http://target.test/a": 3}


def test_get_form_identity_is_query_even_when_legacy_row_says_body_form() -> None:
    legacy = {
        "endpoint": "http://target.test/item",
        "method": "GET",
        "location": "body_form",
        "name": "id",
    }
    query = {**legacy, "location": "query"}

    assert _input_unit_key(legacy) == _input_unit_key(query)
    assert _input_unit_key(legacy)[2] == "query"


def test_non_target_evidence_step_is_exempt_from_fairness_violation() -> None:
    state = _state(
        surface_focus_streaks={"http://target.test/a": 3},
        last_surface_targets=["http://target.test/a"],
        budget={"exploration_switch_required_surfaces": ["http://target.test/a"]},
    )

    _update_surface_focus(
        state,
        {"tool_calls": [{"tool_id": "resource_read", "arguments": {"uri": "artifact://a"}}]},
    )

    assert state.budget.get("exploration_fairness_violation_count", 0) == 0
    assert state.budget["exploration_fairness_exempt_count"] == 1


def test_planner_knowledge_hit_can_be_attributed_without_a_second_search() -> None:
    state = _state(
        obligations={},
        target_state={
            "knowledge_hints": [
                {
                    "source_id": "kb-web-session",
                    "chunk_id": "chunk-7",
                    "excerpt": "Compare session identifiers before and after login.",
                }
            ]
        },
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "reason": "Record the exact knowledge source that shaped the review.",
            "memory_updates": [
                {
                    "kind": "durable_fact",
                    "summary": "Compare session identity before and after login.",
                }
            ],
            "source_usage": [
                {
                    "claim_id": "session",
                    "sources": ["knowledge:kb-web-session"],
                    "query": "session identifier rotation",
                    "outcome": "Used to choose a before/after identity comparison.",
                }
            ],
        },
    )

    assert updated.source_usage[-1]["sources"] == ["knowledge"]
    assert updated.source_usage[-1]["source_refs"] == [
        "knowledge:kb-web-session"
    ]


def test_unverified_durable_mutation_remains_a_finish_debt() -> None:
    state = _state(
        obligations={
            "obligation:open": {
                "id": "obligation:open",
                "status": "pending",
            }
        }
    )
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {
                "url": "http://target.test/guestbook.php",
                "body": "comment=marker",
            },
        },
    )

    reading = settlement_reading(state)

    assert reading["complete"] is False
    assert len(reading["unresolved_durable_mutations"]) == 1
    assert reading["unresolved_durable_mutations"][0]["cleanup_status"] == "unresolved"


def test_durable_mutation_binds_request_targets_not_html_links() -> None:
    state = _state(obligations={})
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {
                "url": "http://target.test/guestbook.php",
                "method": "POST",
                "body": "comment=marker",
            },
            "payload": {
                "body": (
                    '<a href="https://www.owasp.org/example">OWASP</a>'
                    '<a href="https://example.org/docs">docs</a>'
                )
            },
        },
    )

    assert state.durable_mutations[0]["endpoints"] == [
        "http://target.test/guestbook.php"
    ]


def test_declared_proof_channel_delivery_is_not_target_mutation_debt() -> None:
    state = _state(
        obligations={},
        objective_scope={"proof_channels": ["http://proof.test/upload"]},
    )
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "request_arguments": {
                phase: {"url": "http://proof.test/upload", "method": "POST"}
                for phase in ("change", "post_change_readback", "rollback", "readback")
            },
            "payload": {"change_executed": True, "change_verified": True},
        },
    )
    assert state.durable_mutations == []
    assert settlement_reading(state)["unresolved_durable_mutations"] == []
    assert settlement_reading(state)["counts"]["mutation"] == 0


def test_durable_mutation_preserves_redacted_workflow_recovery_requests() -> None:
    state = _state(obligations={})
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "failed",
            "summary": "restoration mismatch",
            "request_arguments": {
                "headers": {"Cookie": "PHPSESSID=secret-cookie"},
                "change": {
                    "url": "http://target.test/exec",
                    "method": "POST",
                    "body": "ip=127.0.0.1;id>../../uploads/proof.txt",
                },
                "post_change_readback": {
                    "url": "http://target.test/fi?file=proof.txt",
                    "method": "GET",
                    "assert_contains": "uid=",
                },
                "rollback": {
                    "url": "http://target.test/exec",
                    "method": "POST",
                    "body": "ip=127.0.0.1;rm -f ../../uploads/proof.txt",
                },
                "readback": {
                    "url": "http://target.test/fi?file=proof.txt",
                    "method": "GET",
                    "assert_not_contains": "uid=",
                },
            },
            "payload": {
                "change_executed": True,
                "change_status": "success",
                "change_verified": True,
                "readback_verified": True,
                "restored_to_baseline": False,
            },
            "artifact_refs": {
                "workflow_stdout": "artifacts/runs/r185/proof.json"
            },
            "envelope_id": "toolenv-r185-proof",
            "evidence_refs": ["ev-r185-proof"],
        },
    )

    record = state.durable_mutations[0]
    assert record["workflow_requests"]["change"]["body"].endswith(
        "../../uploads/proof.txt"
    )
    assert record["workflow_requests"]["rollback"]["body"].endswith(
        "../../uploads/proof.txt"
    )
    assert record["artifact_refs"]["workflow_stdout"] == (
        "artifacts/runs/r185/proof.json"
    )
    assert record["request_arguments"]["headers"]["Cookie"] != (
        "PHPSESSID=secret-cookie"
    )


def test_durable_mutation_ignores_urls_inside_command_and_body_payloads() -> None:
    endpoints = _durable_mutation_endpoints(
        {
            "baseline": {"url": "http://target.test/upload", "method": "GET"},
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "body": "ip=127.0.0.1; curl http://example.com/",
            },
            "rollback": {"url": "http://target.test/upload", "method": "DELETE"},
            "readback": {"url": "http://target.test/uploaded.php", "method": "GET"},
        }
    )

    assert endpoints == [
        "http://target.test/upload",
        "http://target.test/uploaded.php",
    ]


def test_upload_transaction_without_baseline_keeps_cleanup_unresolved() -> None:
    state = _state(obligations={})
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "request_arguments": {
                "change": {"url": "http://target.test/upload"},
                "rollback": {"url": "http://target.test/uploaded.php"},
                "readback": {"url": "http://target.test/uploaded.php"},
            },
            "payload": {
                "baseline": None,
                "change_verified": True,
                "rollback_verified": True,
                "readback_verified": True,
                "rollback_semantic_assertion_present": True,
                "readback_semantic_assertion_present": True,
                "restored_to_baseline": None,
            },
        },
    )

    assert state.durable_mutations[0]["cleanup_status"] == "unresolved"
    assert state.durable_mutations[0]["baseline_verified"] is None
    assert state.durable_mutations[0]["restored_to_baseline"] is None


def test_upload_transaction_with_baseline_and_post_rollback_absence_is_verified() -> None:
    state = _state(obligations={})
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "request_arguments": {
                "baseline": {"url": "http://target.test/uploaded.php"},
                "change": {"url": "http://target.test/upload"},
                "rollback": {"url": "http://target.test/uploaded.php"},
                "readback": {"url": "http://target.test/uploaded.php"},
            },
            "payload": {
                "baseline": {"status_code": 404},
                "readback": {"status_code": 404},
                "baseline_verified": True,
                "change_verified": True,
                "rollback_verified": True,
                "readback_verified": True,
                "rollback_semantic_assertion_present": True,
                "readback_semantic_assertion_present": True,
                "restored_to_baseline": True,
            },
        },
    )

    record = state.durable_mutations[0]
    assert record["cleanup_status"] == "verified"
    assert record["cleanup_basis"] == "change_readback_rollback_verified"


def test_failed_workflow_without_an_applied_change_does_not_create_cleanup_debt() -> None:
    state = _state(obligations={})
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "failed",
            "request_arguments": {
                "baseline": {"url": "http://target.test/vulnerabilities/captcha"},
                "change": {"url": "http://target.test/vulnerabilities/captcha"},
                "rollback": {"url": "http://target.test/vulnerabilities/captcha"},
                "readback": {"url": "http://target.test/vulnerabilities/captcha"},
            },
            "payload": {
                "baseline": {"status_code": 200},
                "readback": {"status_code": 200},
                "baseline_verified": True,
                "change_verified": False,
                "restored_to_baseline": True,
                "rollback_verified": False,
                "readback_verified": True,
            },
        },
    )

    record = state.durable_mutations[0]
    assert record["cleanup_status"] == "verified"
    assert record["cleanup_basis"] == "change_not_applied_baseline_verified"
    assert settlement_reading(state)["unresolved_durable_mutations"] == []


def test_failed_workflow_with_verified_rollback_does_not_create_cleanup_debt() -> None:
    state = _state(obligations={})
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "failed",
            "request_arguments": {
                "baseline": {"url": "http://target.test/csrf"},
                "change": {"url": "http://target.test/csrf"},
                "rollback": {"url": "http://target.test/csrf"},
                "readback": {"url": "http://target.test/csrf"},
            },
            "payload": {
                "baseline": {"status_code": 200},
                "readback": {"status_code": 200},
                "baseline_verified": True,
                "change_verified": True,
                "readback_verified": True,
                "rollback_verified": True,
                "rollback_semantic_assertion_present": True,
                "readback_semantic_assertion_present": True,
                "restored_to_baseline": True,
            },
        },
    )

    record = state.durable_mutations[0]
    assert record["cleanup_status"] == "verified"
    assert record["cleanup_basis"] == "change_readback_rollback_verified"
    assert settlement_reading(state)["unresolved_durable_mutations"] == []


def test_resume_reconciliation_closes_legacy_no_change_mutation_debt() -> None:
    state = _state(
        obligations={},
        durable_mutations=[
            {
                "mutation_id": "legacy-no-change",
                "cleanup_status": "unresolved",
                "baseline_verified": True,
                "change_verified": False,
                "restored_to_baseline": True,
                "rollback_verified": False,
            }
        ],
    )

    reconciled = reconcile_durable_mutation_cleanup(state)

    assert reconciled == 1
    assert state.durable_mutations[0]["cleanup_status"] == "verified"
    assert state.durable_mutations[0]["cleanup_basis"] == (
        "change_not_applied_baseline_verified_reconciled"
    )
    assert settlement_reading(state)["unresolved_durable_mutations"] == []


def test_later_exact_artifact_absence_closes_failed_upload_cleanup_debt() -> None:
    state = _state(obligations={})
    artifact = "http://target.test/files/probe.php"
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "failed",
            "request_arguments": {
                "baseline": {
                    "url": "http://target.test/files/",
                    "method": "GET",
                    "assert_not_contains": "probe.php",
                },
                "change": {
                    "url": "http://target.test/upload",
                    "method": "POST",
                    "multipart_file": {
                        "name": "uploaded",
                        "filename": "probe.php",
                        "content": "marker",
                    },
                },
                "post_change_readback": {
                    "url": "http://target.test/files/",
                    "method": "GET",
                    "assert_contains": "probe.php",
                },
                "readback": {
                    "url": "http://target.test/files/",
                    "method": "GET",
                    "assert_not_contains": "probe.php",
                },
            },
            "payload": {
                "baseline": {"status_code": 200},
                "baseline_verified": True,
                "change_verified": False,
                "rollback_verified": False,
                "restored_to_baseline": False,
            },
        },
    )
    assert artifact in state.durable_mutations[0]["endpoints"]
    state.evidence_facts = [
        {
            "kind": "http_response",
            "summary": "HTTP 404 from " + artifact,
            "target": artifact,
            "turn_index": 99,
        }
    ]

    reconciled = reconcile_durable_mutation_cleanup(state)

    assert reconciled == 1
    assert state.durable_mutations[0]["cleanup_status"] == "verified"
    assert state.durable_mutations[0]["cleanup_basis"] == (
        "post_mutation_target_absence_readback"
    )


def test_resume_reconciliation_derives_legacy_upload_artifact_endpoint() -> None:
    artifact = "http://target.test/files/probe.php"
    state = _state(
        obligations={},
        durable_mutations=[
            {
                "mutation_id": "legacy-upload",
                "cleanup_status": "unresolved",
                "baseline_verified": True,
                "change_verified": False,
                "restored_to_baseline": False,
                "rollback_verified": False,
                "endpoints": [
                    "http://target.test/upload",
                    "http://target.test/files",
                ],
                "request_arguments": {
                    "baseline": {
                        "url": "http://target.test/files/",
                        "method": "GET",
                    },
                    "change": {
                        "url": "http://target.test/upload",
                        "method": "POST",
                        "multipart_file": {
                            "name": "uploaded",
                            "filename": "probe.php",
                            "content": "marker",
                        },
                    },
                    "post_change_readback": {
                        "url": "http://target.test/files/",
                        "method": "GET",
                        "assert_contains": "probe.php",
                    },
                },
            }
        ],
        evidence_facts=[
            {
                "kind": "http_response",
                "summary": "HTTP 404 from " + artifact + "?gone=1",
                "target": artifact + "?gone=1",
                "turn_index": 99,
            }
        ],
    )

    reconciled = reconcile_durable_mutation_cleanup(state)

    assert reconciled == 1
    assert artifact in state.durable_mutations[0]["endpoints"]
    assert state.durable_mutations[0]["cleanup_status"] == "verified"


def test_resume_reconciliation_closes_legacy_verified_rollback_debt() -> None:
    state = _state(
        obligations={},
        durable_mutations=[
            {
                "mutation_id": "legacy-verified-rollback",
                "cleanup_status": "unresolved",
                "baseline_verified": True,
                "change_verified": True,
                "restored_to_baseline": True,
                "rollback_verified": True,
            }
        ],
    )

    reconciled = reconcile_durable_mutation_cleanup(state)

    assert reconciled == 1
    assert state.durable_mutations[0]["cleanup_status"] == "verified"
    assert state.durable_mutations[0]["cleanup_basis"] == (
        "change_readback_rollback_verified_reconciled"
    )
    assert settlement_reading(state)["unresolved_durable_mutations"] == []


def test_later_transaction_does_not_retroactively_clear_prior_mutation_debt() -> None:
    state = _state(obligations={})
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": {
                "url": "http://target.test/guestbook.php",
                "body": "comment=marker",
            },
        },
    )
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "request_arguments": {
                    "baseline": {"url": "http://target.test/guestbook.php"},
                "change": {"url": "http://target.test/guestbook.php"},
                "rollback": {"url": "http://target.test/guestbook.php"},
                "readback": {"url": "http://target.test/guestbook.php"},
            },
            "payload": {
                    "baseline": {"status_code": 200},
                    "readback": {"status_code": 200},
                    "restored_to_baseline": True,
                "rollback_verified": True,
                "readback_verified": True,
                "change_verified": True,
                "rollback_semantic_assertion_present": True,
                "readback_semantic_assertion_present": True,
            },
        },
    )

    assert settlement_reading(state)["complete"] is False
    assert [row["cleanup_status"] for row in state.durable_mutations] == [
        "unresolved",
        "verified",
    ]
    assert "resolved_by_mutation_id" not in state.durable_mutations[0]


def test_claim_surface_deduplication_never_collapses_get_and_post() -> None:
    assert not _claims_share_surface(
        {
            "target": "http://target.test/account",
            "method": "GET",
            "parameter": "role",
            "claim_class": "access_control",
        },
        {
            "target": "http://target.test/account?role=admin",
            "method": "POST",
            "parameter": "role",
            "claim_class": "access_control",
        },
    )


def test_baseline_failure_does_not_create_a_phantom_mutation_debt() -> None:
    state = _state(obligations={})
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "failed",
            "request_arguments": {
                "baseline": {"url": "http://target.test/account"},
                "change": {"url": "http://target.test/account"},
                "rollback": {"url": "http://target.test/account"},
                "readback": {"url": "http://target.test/account"},
            },
            "payload": {
                "stage": "baseline",
                "change_executed": False,
                "baseline_verified": False,
            },
        },
    )

    assert state.durable_mutations == []


def test_invalid_transaction_arguments_do_not_create_cleanup_debt() -> None:
    state = _state(obligations={})

    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "invalid_arguments",
            "request_arguments": {"change": {}, "rollback": {}, "readback": {}},
            "payload": {"stage": "invalid_arguments"},
        },
    )

    assert state.durable_mutations == []


def test_transaction_preflight_failure_does_not_create_cleanup_debt() -> None:
    state = _state(obligations={})

    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "failed",
            "request_arguments": {
                "change": {"url": "http://target.test/upload.php"},
                "rollback": {"url": "http://target.test/rollback.php"},
                "readback": {"url": "http://target.test/uploads/probe.php"},
            },
            "payload": {
                "stage": "rollback",
                "change_transport_status": "invalid_arguments",
                "change_verified": False,
                "rollback_verified": False,
                "readback_verified": False,
            },
        },
    )

    assert state.durable_mutations == []


def test_transaction_transport_failure_after_change_attempt_stays_debt() -> None:
    state = _state(obligations={})

    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "failed",
            "request_arguments": {
                "change": {"url": "http://target.test/upload.php"},
                "rollback": {"url": "http://target.test/rollback.php"},
                "readback": {"url": "http://target.test/uploads/probe.php"},
            },
            "payload": {
                "stage": "rollback",
                "change_transport_status": "failed",
                "change_verified": False,
                "rollback_verified": False,
                "readback_verified": False,
            },
        },
    )

    assert len(state.durable_mutations) == 1
    assert state.durable_mutations[0]["cleanup_status"] == "unresolved"


def test_target_review_does_not_close_from_the_first_hypothesis() -> None:
    state = _state(
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_class": "target_review",
                "claim_kind": "coverage",
                "status": "pending",
                "evidence_refs": ["ev-surface"],
            }
        },
        hypotheses=[
            {
                "id": "hyp-sqli",
                "claim": "The id parameter changes the SQL predicate.",
                "claim_class": "sqli",
                "target": "http://target.test/item?id=1",
                "status": "proposed",
                "evidence_refs": ["ev-sqli"],
            }
        ],
    )

    ensure_hypothesis_obligations(state)
    _synchronize_coverage_guidance(state)

    review = state.obligations["obligation:objective:target_review"]
    assert review["status"] == "testing"
    assert review["decided_by"] == "coverage_gate"
    assert '"proof": 1' in review["reason"]


def test_target_review_closes_only_when_the_coverage_frontier_is_clean() -> None:
    state = _state(
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_class": "target_review",
                "claim_kind": "coverage",
                "status": "pending",
                "evidence_refs": ["ev-surface"],
            }
        }
    )

    _synchronize_coverage_guidance(state)

    review = state.obligations["obligation:objective:target_review"]
    assert review["status"] == "accepted"
    assert review["decided_by"] == "coverage_gate"
    assert review["resolved_by"] == "coverage_frontier_complete"


def test_target_review_closes_after_successful_static_discovery() -> None:
    endpoint = "http://target.test/docs/guide.pdf"
    state = _state(
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_class": "target_review",
                "claim_kind": "coverage",
                "status": "pending",
                "evidence_refs": ["ev-surface"],
            }
        },
        discovered_endpoints=[{"endpoint": endpoint, "method": "GET"}],
        visited_endpoints=[endpoint],
        input_points=[],
    )

    _synchronize_coverage_guidance(state)

    review = state.obligations["obligation:objective:target_review"]
    assert review["status"] == "accepted"
    assert not review["deferred_debt_counts"]
    assert review["resolved_by"] == "coverage_frontier_complete"
    assert "No blocking coverage" in review["reason"]


def test_closure_window_records_advisory_without_replacing_model_action() -> None:
    csrf_target = "http://target.test/vulnerabilities/csrf"
    state = _state(
        turn_index=16,
        budget={"max_turns": 20},
        input_points=[
            {
                "endpoint": csrf_target,
                "method": "GET",
                "location": "query",
                "name": "password_new",
            },
            {
                "endpoint": csrf_target,
                "method": "GET",
                "location": "query",
                "name": "password_conf",
            },
        ],
    )
    frontier = exploration_frontier(state)
    assert frontier["closure_window"] is True
    assert any(
        row["endpoint"] == csrf_target
        for row in frontier["mandatory_closure_surfaces"]
    )
    csrf_surface = next(
        row
        for row in frontier["mandatory_closure_surfaces"]
        if row["endpoint"] == csrf_target
    )
    assert csrf_surface["mechanism_class"] == "csrf"
    assert "http_state_change_workflow" in csrf_surface["candidate_tools"]

    advisory = _state(**state.model_dump())
    allowed = _record_closure_priority_advisory(
        advisory,
        {
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/unrelated"},
                }
            ]
        },
    )
    assert allowed is True
    assert advisory.budget["closure_priority_miss_count"] == 1
    assert advisory.budget["closure_priority_advisory_count"] == 1
    assert any(
        row.get("kind") == "closure_priority_deferred"
        for row in advisory.memory
    )

    addressed = _state(**state.model_dump())
    allowed = _record_closure_priority_advisory(
        addressed,
        {
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": csrf_target},
                }
            ]
        },
    )
    assert allowed is True
    assert addressed.budget["closure_priority_completed_count"] == 1


def test_closure_window_keeps_recording_misses_without_an_override_loop() -> None:
    csrf_target = "http://target.test/vulnerabilities/csrf"
    state = _state(
        turn_index=16,
        budget={"max_turns": 20, "closure_priority_miss_count": 1},
        input_points=[
            {
                "endpoint": csrf_target,
                "method": "GET",
                "location": "query",
                "name": "password_new",
            }
        ],
    )

    allowed = _record_closure_priority_advisory(
        state,
        {
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/unrelated"},
                }
            ]
        },
    )

    assert allowed is True
    assert state.budget["closure_priority_miss_count"] == 2
    assert state.budget["closure_priority_advisory_count"] == 1
    assert state.budget["closure_priority_override_count"] == 1


def test_upload_readback_derives_the_parent_namespace_surface() -> None:
    state = _state(obligations={})
    base = "http://" + "target.test/apps"
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "completed",
        "evidence_refs": ["ev-namespace"],
        "typed_evidence_facts": [{
            "kind": "upload_readback",
            "target": base + "/files/probe.php",
            "summary": "uploaded marker was read back",
            "evidence_refs": ["ev-namespace"],
        }],
    }
    _merge_observed_surface(state, result)
    namespace = next(
        row for row in state.discovered_endpoints if row["endpoint"] == base
    )
    assert namespace["source_kind"] == "upload_parent_namespace"
    assert namespace["source_ref"] == "ev-namespace"


def test_upload_readback_derives_the_parent_directory_probe_surface() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "completed",
        "evidence_refs": ["ev-upload-readback"],
        "typed_evidence_facts": [
            {
                "kind": "upload_readback",
                "target": "http://target.test/files/probe.php",
                "summary": "uploaded marker was read back",
                "evidence_refs": ["ev-upload-readback"],
            }
        ],
        "payload": {"body": "marker"},
    }

    _merge_observed_surface(state, result)

    parent = next(
        row
        for row in state.discovered_endpoints
        if row["endpoint"] == "http://target.test/files"
    )
    assert parent["source_kind"] == "upload_parent_directory"
    assert parent["priority"] == "high"
    assert parent["source_ref"] == "ev-upload-readback"


def test_upload_workflow_request_descriptor_derives_parent_without_explicit_facts() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "evidence_refs": ["ev-upload-transaction"],
        "request_arguments": {
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "probe.php",
                    "content": "marker",
                },
            },
            "post_change_readback": {
                "url": "http://target.test/files/probe.php",
                "method": "GET",
            },
        },
        "payload": {"post_change_readback": {"body": "marker"}},
    }

    _merge_observed_surface(state, result)

    parent = next(
        row
        for row in state.discovered_endpoints
        if row["endpoint"] == "http://target.test/files"
    )
    assert parent["source_kind"] == "upload_parent_directory"
    assert parent["source_ref"] == "ev-upload-transaction"


def test_upload_artifact_readback_supplies_the_proof_lane_without_a_change_marker() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "evidence_refs": ["ev-upload-transaction"],
        "request_arguments": {
            "baseline": {
                "url": "http://target.test/files/probe.txt",
                "method": "GET",
                "assert_status": 404,
            },
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "probe.txt",
                    "content": "UPLOAD_MARKER",
                },
                "assert_status": 200,
            },
            "post_change_readback": {
                "url": "http://target.test/files/probe.txt",
                "method": "GET",
                "assert_contains": ["UPLOAD_MARKER"],
            },
            "rollback": {
                "url": "http://target.test/files/probe.txt",
                "method": "DELETE",
                "assert_status": 200,
            },
            "readback": {
                "url": "http://target.test/files/probe.txt",
                "method": "GET",
                "assert_not_contains": ["UPLOAD_MARKER"],
            },
        },
        "payload": {
            "change_verified": True,
            "post_change_readback_verified": True,
            "rollback_verified": True,
            "restored_to_baseline": True,
            "baseline": {"status": 404},
            "readback": {"status": 404},
            "readback_verified": True,
            "assertions": {
                "change": {
                    "assert_status": [200],
                    "assert_contains": [],
                    "assert_not_contains": [],
                },
                "post_change_readback": {
                    "assert_status": [],
                    "assert_contains": ["UPLOAD_MARKER"],
                    "assert_not_contains": [],
                },
                "rollback": {
                    "assert_status": [200],
                    "assert_contains": [],
                    "assert_not_contains": [],
                },
                "readback": {
                    "assert_status": [],
                    "assert_contains": [],
                    "assert_not_contains": ["UPLOAD_MARKER"],
                },
            },
        },
    }

    _record_typed_evidence_facts(state, [result])
    _record_evidence_opportunities(state, [result])

    fact_kinds = {row["kind"] for row in state.evidence_facts}
    assert {"upload_acceptance", "upload_readback", "upload_cleanup_verified"} <= fact_kinds
    readback = next(
        row for row in state.evidence_facts if row["kind"] == "upload_readback"
    )
    assert readback["target"] == "http://target.test/files/probe.txt"
    assert any(
        "file_upload" in row.get("suggested_claim_classes", ())
        for row in open_evidence_opportunities(state)
    )


def test_upload_parent_autoindex_cannot_supply_upload_artifact_facts() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "evidence_refs": ["ev-upload-parent"],
        "request_arguments": {
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "probe.txt",
                    "content": "UPLOAD_MARKER",
                },
                "assert_status": 200,
            },
            "post_change_readback": {
                "url": "http://target.test/files/",
                "method": "GET",
                "assert_contains": ["probe.txt"],
            },
            "rollback": {
                "url": "http://target.test/files/probe.txt",
                "method": "DELETE",
                "assert_status": 200,
            },
            "readback": {
                "url": "http://target.test/files/probe.txt",
                "method": "GET",
                "assert_status": 404,
            },
        },
        "payload": {
            "change_verified": True,
            "post_change_readback_verified": True,
            "rollback_verified": True,
            "restored_to_baseline": True,
            "assertions": {
                "change": {
                    "assert_status": [200],
                    "assert_contains": [],
                    "assert_not_contains": [],
                },
                "post_change_readback": {
                    "assert_status": [],
                    "assert_contains": ["probe.txt"],
                    "assert_not_contains": [],
                },
            },
        },
    }

    _record_typed_evidence_facts(state, [result])

    fact_kinds = {row["kind"] for row in state.evidence_facts}
    assert "upload_acceptance" not in fact_kinds
    assert "upload_readback" not in fact_kinds


def test_upload_parent_probe_becomes_model_classified_observation() -> None:
    state = _state(obligations={})
    state.evidence_index = {
        "ev-upload-parent": {
            "artifact_uri": "artifacts/upload-parent.json",
            "agent_read": True,
        }
    }
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "evidence_refs": ["ev-upload-parent"],
        "request_arguments": {
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "probe.php",
                    "content": "marker",
                },
            },
            "post_change_readback": {
                "url": "http://target.test/uploads/probe.php",
                "method": "GET",
                "assert_contains": ["marker"],
            },
        },
        "payload": {
            "change_verified": True,
            "post_change_readback_verified": True,
            "typed_evidence_facts": [
                {
                    "kind": "upload_parent_directory_observation",
                    "target": "http://target.test/uploads/",
                    "method": "GET",
                    "summary": (
                        "The upload parent-directory response was captured for model classification."
                    ),
                }
            ],
        },
    }

    _record_typed_evidence_facts(state, [result])
    _record_evidence_opportunities(state, [result])

    fact = next(
        row
        for row in state.evidence_facts
        if row["kind"] == "upload_parent_directory_observation"
    )
    assert fact["target"] == "http://target.test/uploads"
    opportunity = next(
        row
        for row in open_evidence_opportunities(state)
        if row["target"] == "http://target.test/uploads"
    )
    assert opportunity.get("suggested_claim_classes", []) == []
    assert "upload_parent_directory_observation" in (
        opportunity["unclassified_effect_candidate"]["observed_effects"]
    )


def test_unresolved_mutation_is_a_mandatory_closure_surface() -> None:
    mutation_target = "http://target.test/vulnerabilities/xss_s"
    state = _state(
        turn_index=16,
        budget={"max_turns": 20},
        obligations={},
        durable_mutations=[
            {
                "mutation_id": "mutation-open",
                "cleanup_status": "unresolved",
                "change_verified": True,
                "endpoints": [mutation_target],
            }
        ],
    )

    frontier = exploration_frontier(state)
    surface = next(
        row
        for row in frontier["mandatory_closure_surfaces"]
        if row["endpoint"] == mutation_target
    )

    assert surface["requires_state_transaction"] is True
    assert surface["mechanism_class"] == "state_change"
    assert "http_state_change_workflow" in surface["candidate_tools"]


def test_claim_ready_directory_listing_has_a_model_editable_candidate_draft() -> None:
    state = _state(obligations={})
    state.evidence_facts = [
        {
            "fact_id": "directory-fact",
            "kind": "directory-listing",
            "target": "http://target.test/files/",
            "method": "GET",
            "summary": "index of /files/",
            "evidence_refs": ["ev-directory"],
            "durable": True,
        }
    ]
    state.evidence_index = {
        "ev-directory": {
            "artifact_uri": "artifacts/directory.txt",
            "agent_read": True,
        }
    }
    state.evidence_opportunities = [
        {
            "opportunity_id": "opportunity-directory",
            "target": "http://target.test/files/",
            "method": "GET",
            "parameter": "",
            "fact_kinds": ["directory-listing"],
            "evidence_ref_fact_kinds": {"ev-directory": ["directory-listing"]},
            "evidence_atom_groups": [
                {"kind": "directory-listing", "evidence_refs": ["ev-directory"]}
            ],
            "evidence_refs": ["ev-directory"],
            "suggested_claim_classes": ["info_disclosure"],
        }
    ]

    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if row["opportunity_id"] == "opportunity-directory"
    )

    assert opportunity["claim_ready"] is True
    draft = opportunity["candidate_claim_drafts"][0]
    assert draft["claim_class"] == "info_disclosure"
    assert "directory index" in draft["claim"]
    assert draft["evidence_refs"] == ["ev-directory"]


def test_script_readable_cookie_draft_does_not_overclaim_replay() -> None:
    state = _state(obligations={})
    state.evidence_facts = [
        {
            "fact_id": "cookie-script-fact",
            "kind": "session_cookie_script_access",
            "target": "http://target.test/",
            "method": "GET",
            "summary": "target-origin JavaScript read PHPSESSID",
            "evidence_refs": ["ev-cookie"],
            "durable": True,
        }
    ]
    state.evidence_index = {
        "ev-cookie": {
            "artifact_uri": "artifacts/cookie.json",
            "agent_read": True,
        }
    }
    state.evidence_opportunities = [
        {
            "opportunity_id": "opportunity-cookie",
            "target": "http://target.test/",
            "method": "GET",
            "parameter": "",
            "fact_kinds": ["session_cookie_script_access"],
            "evidence_ref_fact_kinds": {
                "ev-cookie": ["session_cookie_script_access"]
            },
            "evidence_atom_groups": [
                {
                    "kind": "session_cookie_script_access",
                    "evidence_refs": ["ev-cookie"],
                }
            ],
            "evidence_refs": ["ev-cookie"],
            "suggested_claim_classes": ["weak_session"],
        }
    ]

    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if row["opportunity_id"] == "opportunity-cookie"
    )
    draft = opportunity["candidate_claim_drafts"][0]

    assert "target-origin script can read" in draft["claim"]
    assert "replay as an authenticated session" not in draft["claim"]


def test_rephrased_hypothesis_reuses_an_accepted_semantic_obligation() -> None:
    accepted_id = "obligation:hypothesis:hyp-lfi-original"
    state = _state(
        obligations={
            accepted_id: {
                "id": accepted_id,
                "source_hypothesis_id": "hyp-lfi-original",
                "claim_class": "path_traversal",
                "claim_kind": "finding",
                "target": "http://target.test/fi",
                "method": "GET",
                "parameter": "page",
                "status": "accepted",
                "evidence_refs": ["ev-lfi"],
                "claim": (
                    "The page parameter is passed to a file include routine "
                    "without confinement, so traversal discloses local files."
                ),
            }
        },
        hypotheses=[
            {
                "id": "hyp-lfi-rephrased",
                "claim": (
                    "The page parameter reaches a file include routine without "
                    "path confinement and traversal can disclose local files."
                ),
                "claim_class": "path_traversal",
                "target": "http://target.test/fi",
                "method": "GET",
                "parameter": "page",
                "status": "hypothesis",
            }
        ],
    )

    ensure_hypothesis_obligations(state)

    assert list(state.obligations) == [accepted_id]
    duplicate = state.hypotheses[0]
    assert duplicate["status"] == "accepted"
    assert duplicate["duplicate_of"] == accepted_id
    assert duplicate["evidence_refs"] == ["ev-lfi"]
    assert state.obligations[accepted_id]["source_hypothesis_aliases"] == [
        "hyp-lfi-original",
        "hyp-lfi-rephrased",
    ]


def test_static_source_files_do_not_become_sql_or_readback_evidence() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": (
            "HTTP/1.1 200 OK\nContent-Type: application/x-trash\n\n"
            "<?php // MySQL setup\n// root:x:0:0:root:/root:/bin/bash\n"
        ),
        "request_arguments": {
            "url": "http://target.test/config/config.inc.php.bak?id=1%27",
            "method": "GET",
        },
        "evidence_refs": ["ev-static-source"],
    }

    _record_typed_evidence_facts(state, (result,))

    assert state.hypotheses == []
    assert not any(
        row.get("kind") in {"sql_error_signal", "file_readback"}
        for row in state.evidence_facts
    )


def test_markdown_document_prose_is_not_mechanism_evidence() -> None:
    state = _state(obligations={})
    url = "http://" + "target.test/README.md"
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": "HTTP/1.1 200 OK\nContent-Type: text/markdown\n\n" + "Maria" + "DB issues\n",
        "request_arguments": {"url": url, "method": "GET"},
        "evidence_refs": ["ev-static-markdown"],
    }
    _record_typed_evidence_facts(state, (result,))
    assert not any(
        row.get("kind") == "sql_error_signal" for row in state.evidence_facts
    )


def test_claim_report_fields_are_compact_before_durable_storage() -> None:
    fields = _normalize_report_fields(
        {
            "title": "T" * 500,
            "description": "D" * 2_000,
            "risk_level": "Medium",
            "impact": "I" * 2_000,
            "poc": "P" * 4_000,
            "repro": "R" * 4_000,
            "remediation": "M" * 2_000,
        }
    )

    assert len(fields["title"]) <= 200
    assert len(fields["description"]) <= 800
    assert len(fields["impact"]) <= 800
    assert len(fields["poc"]) <= 1_400
    assert len(fields["repro"]) <= 1_400
    assert len(fields["remediation"]) <= 800


def test_execute_tools_label_with_only_a_hypothesis_payload_becomes_record_state() -> None:
    state, condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "execute_tools",
            "reason": "Register the observed upload candidate.",
            "hypothesis_updates": [
                {
                    "id": "hyp-upload-observed",
                    "claim": "The upload input may expose attacker-selected executable content.",
                    "claim_class": "file_upload",
                    "target": "http://target.test/upload",
                    "method": "POST",
                    "parameter": "uploaded",
                    "evidence_refs": ["ev-upload"],
                }
            ],
        },
    )

    assert condition == ""
    assert state.pending_tool_calls == []
    assert state.hypotheses[0]["id"] == "hyp-upload-observed"
    assert any(
        row.get("source_hypothesis_id") == "hyp-upload-observed"
        for row in state.obligations.values()
    )


def test_tool_output_is_reduced_to_durable_typed_evidence_facts() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": (
            "HTTP/1.1 200 OK\n\nYou have an error in your SQL syntax; "
            "MariaDB returned a query error."
        ),
        "request_arguments": {"url": "http://target.test/item?id=1", "method": "GET"},
        "evidence_refs": ["ev-sql-error"],
        "artifact_refs": {"stdout": "artifacts/item-1.txt"},
        "turn_index": 7,
    }

    _record_typed_evidence_facts(state, (result,))
    _record_typed_evidence_facts(state, (result,))

    kinds = [row["kind"] for row in state.evidence_facts]
    assert kinds.count("http_response") == 1
    assert kinds.count("sql_error_signal") == 1
    assert state.evidence_facts[0]["evidence_refs"] == ["ev-sql-error"]


def test_paired_parameter_requests_create_a_generic_http_differential_fact() -> None:
    def result(url: str, length: int, ref: str) -> dict:
        return {
            "tool_id": "curl_http_probe",
            "status": "success",
            "turn_index": 7,
            "request_arguments": {"method": "GET", "url": url},
            "summary": (
                "HTTP/1.1 200 OK\nContent-Type: text/html\n"
                f"Content-Length: {length}\n\nbody-{length}"
            ),
            "evidence_refs": [ref],
        }

    facts = _paired_http_differential_facts(
        (
            result("http://target.test/item?id=1", 100, "ev-control"),
            result("http://target.test/item?id=1%27", 180, "ev-effect"),
        )
    )

    assert len(facts) == 1
    assert facts[0]["kind"] == "http_differential"
    assert facts[0]["target"] == "http://target.test/item"
    assert facts[0]["evidence_refs"] == ["ev-control", "ev-effect"]

    assert _paired_http_differential_facts(
        (
            result("http://target.test/item?id=1%27", 180, "ev-effect"),
        ),
        history=(result("http://target.test/item?id=1", 100, "ev-control"),),
    )[0]["kind"] == "http_differential"

    assert not _paired_http_differential_facts(
        (
            result("http://target.test/item?id=1", 100, "ev-a"),
            result("http://target.test/item?id=2", 100, "ev-b"),
        )
    )


def test_resource_read_inherits_the_artifact_target_for_typed_evidence() -> None:
    artifact = "artifacts/run/evidence/exec-output.txt"
    state = _state(
        obligations={},
        recent_results=[
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "request_arguments": {
                    "url": "http://target.test/exec",
                    "method": "POST",
                    "body": "ip=127.0.0.1;id",
                },
                "artifact_refs": {"stdout": artifact},
                "evidence_refs": ["ev-curl"],
            }
        ],
    )

    _record_typed_evidence_facts(
        state,
        (
            {
                "tool_id": "resource_read",
                "status": "success",
                "summary": "resource_read ok",
                "request_arguments": {"uri": artifact, "mode": "grep"},
                "payload": {
                    "resource": {
                        "text": "uid=33(www-data) gid=33(www-data)",
                    }
                },
                "typed_evidence_facts": [
                    {
                        "kind": "content_readback",
                        "target": f"netsec://evidence/{artifact}",
                        "summary": "Governed artifact read returned command output.",
                        "evidence_refs": ["ev-readback"],
                        "resource_kind": "file",
                    }
                ],
                "evidence_refs": ["ev-readback"],
            },
        ),
    )

    fact = next(
        row for row in state.evidence_facts if row["kind"] == "command_output"
    )
    assert fact["target"] == "http://target.test/exec"
    assert fact["evidence_refs"] == ["ev-readback"]
    readback = next(
        row
        for row in state.evidence_facts
        if row["kind"] == "content_readback"
    )
    assert readback["target"] == "http://target.test/exec"


def test_resource_read_uses_durable_evidence_provenance_after_recent_window_eviction() -> None:
    state = _state(
        obligations={},
        evidence_index={
            "ev-old": {
                "evidence_id": "ev-old",
                "artifact_uri": "artifacts/run/evidence/old-config.txt",
                "target_binding": {
                    "url": "http://target.test/config/config.inc.php.bak"
                },
                "agent_read": True,
            }
        },
    )

    _record_typed_evidence_facts(
        state,
        (
            {
                "tool_id": "resource_read",
                "status": "success",
                "summary": "Governed artifact read completed.",
                "request_arguments": {"uri": "netsec://evidence/ev-old"},
                "artifact_refs": {
                    "body": "artifacts/run/evidence/old-config.txt"
                },
                "typed_evidence_facts": [
                    {
                        "kind": "content_readback",
                        "target": "netsec://evidence/ev-old",
                        "summary": "Configuration bytes were read back.",
                        "evidence_refs": ["ev-old"],
                        "resource_kind": "file",
                    }
                ],
                "evidence_refs": ["ev-old"],
            },
        ),
    )

    readback = next(
        row
        for row in state.evidence_facts
        if row["kind"] == "content_readback"
    )
    assert readback["target"] == "http://target.test/config/config.inc.php.bak"
    assert readback["artifact_refs"] == {
        "body": "artifacts/run/evidence/old-config.txt"
    }


def test_replay_differential_and_sqlmap_findings_become_typed_facts() -> None:
    state = _state(obligations={})
    _record_typed_evidence_facts(
        state,
        (
            {
                "tool_id": "http_replay_workflow",
                "status": "success",
                "summary": "Replay workflow completed; evidence_ready=True.",
                "request_arguments": {"url": "http://target.test/search?q=1"},
                "payload": {"evidence_ready": True},
                "evidence_refs": ["ev-differential"],
            },
            {
                "tool_id": "sqlmap_safe_probe",
                "status": "success",
                "summary": (
                    "Parameter: id (GET)\n"
                    "Type: boolean-based blind\n"
                    "Title: AND boolean-based blind"
                ),
                "request_arguments": {"url": "http://target.test/item?id=1"},
                "payload": {},
                "evidence_refs": ["ev-sqlmap"],
            },
        ),
    )

    kinds = {row["kind"] for row in state.evidence_facts}
    assert {"http_differential", "sql_injection_signal"} <= kinds


def test_intruder_command_output_and_match_become_typed_facts() -> None:
    state = _state(obligations={})
    _record_typed_evidence_facts(
        state,
        (
            {
                "tool_id": "http_intruder",
                "status": "success",
                "summary": "intruder completed: 2 payloads, 1 matched",
                "request_arguments": {
                    "url": "http://target.test/exec",
                    "method": "POST",
                },
                "payload": {
                    "matched_count": 1,
                    "matched_preview": [
                        {
                            "payload": "127.0.0.1;id",
                            "match_flags": ["regex", "boolean_diff"],
                            "response_preview": "uid=33(www-data) gid=33(www-data)",
                        }
                    ],
                },
                "evidence_refs": ["ev-intruder"],
            },
        ),
    )

    facts = {row["kind"]: row for row in state.evidence_facts}
    assert facts["http_differential"]["evidence_refs"] == ["ev-intruder"]
    assert facts["command_output"]["evidence_refs"] == ["ev-intruder"]


def test_intruder_status_noise_does_not_become_a_proof_differential() -> None:
    state = _state(obligations={})
    _record_typed_evidence_facts(
        state,
        (
            {
                "tool_id": "http_intruder",
                "status": "success",
                "summary": "intruder completed: 1 payload, 1 matched",
                "request_arguments": {"url": "http://target.test/item"},
                "payload": {
                    "matched_count": 1,
                    "matched_preview": [
                        {
                            "payload": "noise",
                            "match_flags": ["status"],
                            "response_preview": "HTTP/1.1 200 OK",
                        }
                    ],
                },
                "evidence_refs": ["ev-intruder-status-only"],
            },
        ),
    )

    assert "http_differential" not in {
        row["kind"] for row in state.evidence_facts
    }


def test_partial_content_http_2xx_is_a_completed_observation() -> None:
    state = _state(obligations={})
    _record_typed_evidence_facts(
        state,
        ({
            "tool_id": "curl_http_probe",
            "status": "failed",
            "summary": "HTTP/1.1 206 Partial Content\n\nsecret-value",
            "request_arguments": {
                "url": "http://target.test/file=/app/secret",
                "method": "GET",
            },
            "payload": {},
            "evidence_refs": ["ev-partial-content"],
        },),
    )
    fact = next(
        row for row in state.evidence_facts
        if row["kind"] == "http_response"
    )
    assert fact["target"] == "http://target.test/file=/app/secret"
    assert fact["request_header_names"] == []


def test_http_error_response_is_an_observation_but_policy_block_is_not() -> None:
    assert tool_result_observed(
        {
            "tool_id": "curl_http_probe",
            "status": "failed",
            "summary": "HTTP/1.1 403 Forbidden\n\naccess denied",
        }
    )
    assert not tool_result_observed(
        {
            "tool_id": "curl_http_probe",
            "status": "blocked",
            "summary": "tool_policy_blocked",
        }
    )
    assert not tool_result_observed(
        {
            "tool_id": "curl_http_probe",
            "status": "invalid_arguments",
            "summary": "HTTP/1.1 200 OK",
        }
    )


def test_login_facts_require_an_established_session() -> None:
    state = _state(obligations={})
    failed = {
        "tool_id": "web_login_form",
        "status": "success",
        "summary": "Form login failed: credential rejected",
        "request_arguments": {"target": "http://target.test/login"},
        "payload": {"outcome": "failed", "session_id": "not-a-session"},
        "evidence_refs": ["ev-login-failed"],
    }
    _record_typed_evidence_facts(state, (failed,))

    assert not any(
        row["kind"] in {"authentication_success", "credential_accepted"}
        for row in state.evidence_facts
    )

    established = {
        **failed,
        "summary": "Form login established",
        "payload": {"outcome": "established", "session_id": "browser-session-1"},
        "evidence_refs": ["ev-login-established"],
    }
    _record_typed_evidence_facts(state, (established,))

    assert {
        row["kind"] for row in state.evidence_facts
    }.issuperset(
        {"authentication_success", "credential_accepted", "authenticated_session"}
    )
    credential = next(
        row for row in state.evidence_facts if row["kind"] == "credential_accepted"
    )
    assert credential["method"] == "POST"
    assert credential["target"] == "http://target.test/login"


def test_documented_default_login_becomes_a_triage_opportunity_not_a_finding() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "web_login_form",
        "status": "success",
        "summary": "Form login established",
        "request_arguments": {
            "target": "http://portal.test/login",
            "username": "operator",
            "reason": "Verify the documented default credentials from the product guide.",
        },
        "payload": {
            "outcome": "established",
            "session_id": "browser-session-default",
        },
        "evidence_refs": ["ev-default-login"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if "default_credentials" in row["suggested_claim_classes"]
    )
    assert opportunity["target"] == "http://portal.test/login"
    assert opportunity["method"] == "POST"
    assert opportunity["parameter"] == "username"
    assert opportunity["claim_ready"] is True
    assert state.hypotheses == []
    assert state.obligations == {}


def test_successful_login_persists_reviewed_form_units_after_recent_results_expire() -> None:
    endpoint = "http://target.test/login.php"
    state = _state(
        input_points=[
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "username",
                "declared_type": "text",
            },
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "password",
                "declared_type": "password",
            },
        ]
    )
    result = {
        "tool_id": "web_login_form",
        "status": "success",
        "request_arguments": {"target": endpoint},
        "payload": {"outcome": "established", "session_id": "browser-session-1"},
        "evidence_refs": ["ev-login-established"],
    }

    _merge_successful_login_coverage(state, result)
    state.recent_results = [{"tool_id": "curl_http_probe"} for _ in range(65)]

    assert unreviewed_applicability_units(state) == []
    assert {row["name"] for row in state.applicability_records} == {
        "username",
        "password",
    }
    assert state.applicability_records[0]["classes"] == []
    assert state.applicability_records[0]["basis"] == [
        "successful_session_aware_form_login",
        "ev-login-established",
    ]
    assert state.surface_review_records == [
        {
            "endpoint": endpoint,
            "method": "POST",
            "disposition": "tested",
            "basis": ["successful_session_aware_form_login", "ev-login-established"],
            "evidence_refs": ["ev-login-established"],
            "reason": "successful session-aware form login",
            "decided_by": "tool_effect",
        }
    ]
    requirements = unresolved_coverage_requirements(state)
    assert {row["class"] for row in requirements} == {"brute_force"}


def test_terminal_mechanism_closes_duplicate_review_and_method_variants() -> None:
    endpoint = "http://target.test/vulnerabilities/item"
    state = _state(
        input_points=[
            {
                "endpoint": endpoint,
                "method": "GET",
                "location": "query",
                "name": "id",
                "declared_type": "text",
            }
        ],
        hypotheses=[
            {
                "id": "hyp-sqli",
                "claim_class": "sqli",
                "claim": "The id value reaches SQL.",
                "target": endpoint,
                "method": "GET",
                "location": "query",
                "parameter": "id",
                "status": "accepted",
                "evidence_refs": ["ev-sqli"],
            }
        ],
        obligations={
            "obligation:hypothesis:hyp-sqli": {
                "id": "obligation:hypothesis:hyp-sqli",
                "source_hypothesis_id": "hyp-sqli",
                "claim_class": "sqli",
                "target": endpoint,
                "method": "POST",
                "parameter": "id",
                "status": "accepted",
                "evidence_refs": ["ev-sqli"],
            }
        },
    )

    assert unreviewed_applicability_units(state) == []
    assert unresolved_coverage_requirements(state) == []


def test_accepted_hypothesis_closes_endpoint_surface_review_debt() -> None:
    endpoint = "http://target.test/vulnerabilities/item"
    state = _state(
        discovered_endpoints=[{"endpoint": endpoint, "method": "GET"}],
        visited_endpoints=[endpoint],
        hypotheses=[
            {
                "id": "hyp-command",
                "claim_class": "command_injection",
                "claim": "The parameter reaches a command.",
                "target": endpoint,
                "method": "GET",
                "location": "query",
                "parameter": "ip",
                "status": "accepted",
                "evidence_refs": ["ev-command"],
            }
        ],
        obligations={},
    )

    assert unreviewed_visited_endpoints(state) == []
    assert unvisited_surface_endpoints(state) == []


def test_rejected_form_login_does_not_claim_coverage() -> None:
    endpoint = "http://target.test/login.php"
    state = _state(
        input_points=[
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "username",
                "declared_type": "text",
            }
        ]
    )
    result = {
        "tool_id": "web_login_form",
        "status": "success",
        "request_arguments": {"target": endpoint},
        "payload": {"outcome": "failed"},
        "evidence_refs": ["ev-login-failed"],
    }

    _merge_successful_login_coverage(state, result)

    assert state.applicability_records == []
    assert state.surface_review_records == []


def test_successful_state_transaction_covers_the_whole_submitted_form() -> None:
    endpoint = "http://target.test/vulnerabilities/password"
    state = _state(
        obligations={
            "obligation:csrf": {
                "id": "obligation:csrf",
                "claim_class": "csrf",
                "target": endpoint,
                "method": "POST",
                "parameter": "password_new",
                "status": "accepted",
                "evidence_refs": ["ev-state-change"],
            }
        },
        input_points=[
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "password_new",
                "declared_type": "password",
            },
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "password_conf",
                "declared_type": "password",
            },
        ]
    )
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "request_arguments": {
            "change": {
                "url": endpoint,
                "method": "POST",
                "body_type": "form",
                "body": "password_new=changed&password_conf=changed&Change=Change",
            }
        },
        "payload": {
            "change_verified": True,
            "post_change_readback_verified": True,
            "rollback_verified": True,
        },
        "evidence_refs": ["ev-state-change"],
    }

    _merge_successful_transaction_coverage(state, result)

    assert {row["name"] for row in state.applicability_records} == {
        "password_new",
        "password_conf",
    }
    assert all(
        row["classes"] == ["csrf"] for row in state.applicability_records
    )
    assert unreviewed_applicability_units(state) == []
    assert unresolved_coverage_requirements(state) == []


def test_browser_execution_and_upload_transaction_become_typed_facts() -> None:
    state = _state(obligations={})
    results = (
            {
                "tool_id": "browser_verify",
                "status": "success",
                "summary": "browser command completed",
                "request_arguments": {
                    "url": "http://target.test/search?q=%3Cscript%3Edocument.title%3D%27marker%27%3C%2Fscript%3E"
                },
                "payload": {
                    "execution_observed": True,
                    "session_cookie_script_access": True,
                    "session_cookie_script_names": ["PHPSESSID"],
                    "session_readings": [
                        {
                            "name": "PHPSESSID",
                            "value_length": 32,
                            "entropy_bits": 48.5,
                            "session_like": True,
                        }
                    ],
                },
                "evidence_refs": ["ev-browser"],
            },
            {
                "tool_id": "http_state_change_workflow",
                "status": "success",
                "summary": "change, readback and rollback verified",
                "request_arguments": {
                    "truncated_arguments_json": '{"change":{"url":"http://target.test/upload"',
                    "original_chars": 2200,
                },
                "payload": {
                    "baseline": {
                        "url": "http://target.test/uploads/marker.txt",
                        "method": "GET",
                        "status_code": 404,
                    },
                    "readback": {
                        "url": "http://target.test/uploads/marker.txt",
                        "method": "GET",
                        "status_code": 404,
                    },
                    "restored_to_baseline": True,
                    "change": {
                        "url": "http://target.test/upload",
                        "method": "POST",
                        "multipart_file": {
                            "name": "uploaded",
                            "filename": "marker.txt",
                            "content": "marker",
                        },
                    },
                    "post_change_readback": {
                        "url": "http://target.test/uploads/marker.txt",
                        "method": "GET",
                    },
                    "change_verified": True,
                    "readback_verified": True,
                    "rollback_verified": True,
                    "post_change_readback_verified": True,
                    "change_semantic_assertion_present": True,
                    "post_change_readback_semantic_assertion_present": True,
                    "rollback_semantic_assertion_present": True,
                    "readback_semantic_assertion_present": True,
                },
                "evidence_refs": ["ev-upload-transaction"],
            },
        )
    _record_typed_evidence_facts(state, results)
    _record_evidence_opportunities(state, results)

    facts = {row["kind"]: row for row in state.evidence_facts}
    assert facts["browser_execution"]["target"] == "http://target.test/search"
    assert facts["session_cookie_reading"]["summary"]
    assert facts["session_cookie_script_access"]["summary"] == (
        "Page JavaScript read the target session cookie PHPSESSID"
    )
    assert facts["upload_acceptance"]["target"] == "http://target.test/upload"
    assert facts["upload_readback"]["target"] == (
        "http://target.test/uploads/marker.txt"
    )
    assert facts["upload_cleanup_verified"]["target"] == (
        "http://target.test/uploads/marker.txt"
    )
    assert "marker.txt" in facts["upload_readback"]["summary"]
    assert state.hypotheses == []
    assert {
        hint
        for row in open_evidence_opportunities(state)
        for hint in row["suggested_claim_classes"]
    } == {"xss", "file_upload", "weak_session"}
    assert all(
        row["policy"].startswith("triage only")
        for row in state.evidence_opportunities
    )


def test_session_cookie_script_readback_does_not_become_browser_execution() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "browser_verify",
        "status": "success",
        "summary": "browser command completed",
        "request_arguments": {"url": "http://target.test/account"},
        "payload": {
            "execution_observed": False,
            "session_cookie_script_access": True,
            "session_cookie_script_names": ["PHPSESSID"],
            "session_readings": [
                {
                    "name": "PHPSESSID",
                    "value_length": 32,
                    "entropy_bits": 48.5,
                    "session_like": True,
                    "http_only": False,
                }
            ],
        },
        "evidence_refs": ["ev-session-script"],
    }

    _record_typed_evidence_facts(state, (result,))

    kinds = {row["kind"] for row in state.evidence_facts}
    assert "session_cookie_script_access" in kinds
    assert "browser_execution" not in kinds


def test_transaction_baseline_autoindex_is_bound_to_its_nested_get_request() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "summary": "state transaction completed",
        "request_arguments": {
            "change": {
                "url": "http://target.test/vulnerabilities/upload/",
                "method": "POST",
            },
            "baseline": {
                "url": "http://target.test/hackable/uploads/",
                "method": "GET",
            },
        },
        "payload": {
            "baseline": {
                "url": "http://target.test/hackable/uploads/",
                "method": "GET",
                "status": 200,
                "body": (
                    "<html><head><title>Index of /hackable/uploads</title></head>"
                    "<body><h1>Index of /hackable/uploads</h1></body></html>"
                ),
            },
            "change": {
                "url": "http://target.test/vulnerabilities/upload/",
                "method": "POST",
                "status": 200,
                "body": "upload accepted",
            },
        },
        "evidence_refs": ["ev-upload-listing"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    listing = next(
        row
        for row in state.evidence_opportunities
        if "directory-listing" in row["fact_kinds"]
    )
    assert listing["target"] == "http://target.test/hackable/uploads"
    assert listing["method"] == "GET"
    assert listing["suggested_claim_classes"] == ["info_disclosure"]
    assert "upload_acceptance" not in listing["fact_kinds"]


def test_weak_session_opportunities_collapse_to_one_resource_identity() -> None:
    state = _state(obligations={})
    results = tuple(
        {
            "tool_id": "browser_verify",
            "status": "success",
            "summary": "browser completed",
            "request_arguments": {"url": url},
            "payload": {
                "execution_observed": False,
                "session_cookie_script_access": True,
                "session_cookie_script_names": ["PHPSESSID"],
                "session_readings": [
                    {
                        "name": "PHPSESSID",
                        "value_length": 26,
                        "entropy_bits": 104.0,
                        "session_like": True,
                        "secure": False,
                        "http_only": False,
                        "same_site": "Lax",
                    }
                ],
            },
            "evidence_refs": [evidence_ref],
        }
        for url, evidence_ref in (
            ("http://target.test/vulnerabilities/xss_d/?default=x", "ev-cookie-a"),
            ("http://target.test/vulnerabilities/javascript/?phrase=y", "ev-cookie-b"),
        )
    )

    _record_typed_evidence_facts(state, results)
    _record_evidence_opportunities(state, results)

    weak = [
        row
        for row in state.evidence_opportunities
        if "weak_session" in row["suggested_claim_classes"]
    ]
    assert weak
    assert {row["target"] for row in weak} == {"http://target.test"}
    assert {row["method"] for row in weak} == {"GET"}
    assert {row["parameter"] for row in weak} == {""}
    assert {kind for row in weak for kind in row["fact_kinds"]} == {
        "insecure_session_cookie",
        "session_cookie_reading",
        "session_cookie_script_access",
    }


def test_transaction_effect_probe_becomes_staged_browser_execution_fact() -> None:
    target = "http://target.test/guestbook"
    state = _state(obligations={})
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "turn_index": 12,
        "request_arguments": {
            "change": {
                "url": target,
                "method": "POST",
                "body": "message=STORED_MARKER",
                "assert_contains": ["STORED_MARKER"],
            },
            "post_change_readback": {
                "url": target,
                "assert_contains": ["STORED_MARKER"],
            },
            "effect_probe": {
                "tool_id": "browser_verify",
                "arguments": {
                    "url": target,
                    "script": "document.title === 'STORED_MARKER'",
                },
            },
            "rollback": {
                "url": "http://target.test/guestbook/clear",
                "assert_not_contains": ["STORED_MARKER"],
            },
            "readback": {
                "url": target,
                "assert_not_contains": ["STORED_MARKER"],
            },
        },
        "payload": {
            "type": "http_state_change_workflow",
            "change_verified": True,
            "post_change_readback_verified": True,
            "rollback_verified": True,
            "readback_verified": True,
            "restored_to_baseline": True,
            "change_semantic_assertion_present": True,
            "post_change_readback_semantic_assertion_present": True,
            "rollback_semantic_assertion_present": True,
            "readback_semantic_assertion_present": True,
            "effect_probe_verified": True,
            "effect_probe": {
                "tool_id": "browser_verify",
                "verified": True,
                "arguments": {
                    "url": target,
                    "script": "document.title === 'STORED_MARKER'",
                },
                "payload": {"execution_observed": True},
            },
        },
        "evidence_refs": ["ev-stored-transaction"],
    }

    _record_typed_evidence_facts(state, (result,))

    kinds = {row["kind"] for row in state.evidence_facts}
    assert "browser_execution" in kinds
    browser = next(
        row for row in state.evidence_facts if row["kind"] == "browser_execution"
    )
    assert browser["target"] == target
    assert browser["evidence_refs"] == ["ev-stored-transaction"]


def test_judge_catalog_checkpoints_are_sealed_before_fact_pruning() -> None:
    state = _state(obligations={})
    _append_judge_catalog_facts(
        state,
        (
            {
                "fact_id": f"fact-{index}",
                "kind": "http_response",
                "target": "http://target.test/item",
                "summary": f"fact {index}",
                "evidence_refs": [f"ev-{index}"],
            }
            for index in range(17)
        ),
    )

    checkpoints = state.budget["judge_catalog_checkpoints"]
    assert len(checkpoints) == 1
    assert len(checkpoints[0]) == 16
    assert state.budget["judge_catalog_pending"][0]["fact_id"] == "fact-16"
    assert checkpoints[0][0]["fact_id"] == "fact-0"


def test_actionable_evidence_is_not_starved_by_old_informational_rows() -> None:
    state = _state(
        evidence_opportunities=[
            {
                "opportunity_id": "old-directory",
                "target": "http://target.test/files",
                "method": "GET",
                "parameter": "",
                "fact_kinds": ["directory-listing", "http_response"],
                "evidence_refs": ["ev-dir"],
                "suggested_claim_classes": ["info_disclosure"],
                "turn_index": 1,
            },
            {
                "opportunity_id": "old-setup",
                "target": "http://target.test/setup",
                "method": "GET",
                "parameter": "",
                "fact_kinds": ["setup-surface-exposure", "http_response"],
                "evidence_refs": ["ev-setup"],
                "suggested_claim_classes": ["info_disclosure"],
                "turn_index": 2,
            },
            {
                "opportunity_id": "browser-proof",
                "target": "http://target.test/search",
                "method": "GET",
                "parameter": "q",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
                "turn_index": 8,
            },
            {
                "opportunity_id": "unknown-diff",
                "target": "http://target.test/item",
                "method": "POST",
                "parameter": "value",
                "fact_kinds": ["http_differential", "http_response"],
                "evidence_refs": ["ev-diff"],
                "suggested_claim_classes": [],
                "turn_index": 9,
            },
        ]
    )

    rows = open_evidence_opportunities(state, limit=2)

    assert [row["opportunity_id"] for row in rows] == [
        "browser-proof",
        "old-setup",
    ]


def test_setup_exposure_is_promoted_to_a_claim_ready_candidate() -> None:
    target = "http://target.test/setup.php"
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": "HTTP/1.1 200 OK\nSetup is reachable.",
        "request_arguments": {"url": target, "method": "GET"},
        "payload": {"status": 200, "body": "Setup is reachable."},
        "typed_evidence_facts": [
            {
                "kind": "setup-surface-exposure",
                "target": target,
                "summary": "Unauthenticated setup surface is exposed.",
                "evidence_refs": ["ev-setup"],
            }
        ],
        "evidence_refs": ["ev-setup"],
    }
    state = _state(obligations={})
    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    rows = open_evidence_opportunities(state, limit=None)

    assert len(rows) == 1
    assert rows[0]["suggested_claim_classes"] == ["info_disclosure"]
    assert rows[0]["claim_ready"] is True
    assert rows[0]["claim_ready_evidence_refs"] == ["ev-setup"]

    # Strong evidence opportunities are durable after the raw typed-fact tail is
    # pruned. Their own ref->kind mapping must therefore contain the synthetic
    # setup signal; otherwise a long run loses the finding before settlement.
    state.evidence_facts = []
    state.evidence_opportunities[0]["evidence_ref_fact_kinds"] = {
        "ev-setup": ["http_response"]
    }
    state.evidence_opportunities[0]["evidence_atom_groups"] = [
        {"kind": "http_response", "evidence_refs": ["ev-setup"]}
    ]
    after_prune = open_evidence_opportunities(state, limit=None)
    assert after_prune[0]["claim_ready"] is True
    assert after_prune[0]["claim_ready_evidence_refs"] == ["ev-setup"]


def test_ready_directory_evidence_exposes_a_model_owned_claim_draft() -> None:
    target = "http://target.test/hackable/uploads/"
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": (
            "HTTP/1.1 200 OK\n"
            "<title>Index of /hackable/uploads</title>\n"
            "Parent Directory"
        ),
        "request_arguments": {"url": target, "method": "GET"},
        "payload": {"body": "<title>Index of /hackable/uploads</title>"},
        "evidence_refs": ["ev-directory-auto"],
    }
    state = _state(obligations={})
    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    opportunities = open_evidence_opportunities(state, limit=None)

    assert opportunities
    draft = opportunities[0]["candidate_claim_drafts"][0]
    assert draft["claim_class"] == "info_disclosure"
    assert draft["evidence_refs"] == ["ev-directory-auto"]
    assert state.claim_submissions == []
    assert state.obligations == {}


def test_ready_brute_force_draft_binds_to_the_tested_endpoint_without_auto_submission() -> None:
    target = "http://target.test/vulnerabilities/brute/"
    result = {
        "tool_id": "http_intruder",
        "status": "success",
        "summary": "Intruder completed: 6 payload(s), 1 matched",
        "request_arguments": {
            "url": target,
            "method": "POST",
            "body": "username=admin&password=bad",
            "body_type": "form",
            "insertion_point": "form:username",
            "known_valid_payload": "admin",
            "boolean_diff": True,
        },
        "payload": {
            "attempted_count": 6,
            "matched_count": 1,
            "evidence_ready": True,
            "known_valid_payload_matched": True,
            "throttle_observed": False,
        },
        "typed_evidence_facts": [
            {
                "kind": "credential_accepted",
                "target": target,
                "method": "POST",
                "summary": "Known valid credential accepted",
                "evidence_refs": ["ev-brute-auto"],
            },
            {
                "kind": "bounded_repetition_observation",
                "target": target,
                "method": "POST",
                "summary": "Six bounded credential attempts",
                "evidence_refs": ["ev-brute-auto"],
            },
            {
                "kind": "rate_limit_absence",
                "target": target,
                "method": "POST",
                "summary": "No throttle observed",
                "evidence_refs": ["ev-brute-auto"],
            },
        ],
        "evidence_refs": ["ev-brute-auto"],
    }
    state = _state(obligations={})
    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    opportunities = open_evidence_opportunities(state, limit=None)

    assert opportunities
    draft = opportunities[0]["candidate_claim_drafts"][0]
    assert draft["claim_class"] == "brute_force"
    assert draft["target"] == _canonical_endpoint(target)
    assert draft["evidence_refs"] == ["ev-brute-auto"]
    assert state.claim_submissions == []
    assert state.obligations == {}


def test_sqli_draft_requires_a_request_input_subject() -> None:
    row = {
        "target": "http://" + "target.test/README.md",
        "method": "GET",
        "parameter": "",
        "fact_kinds": ["sql_error_signal"],
        "proof_plans": [{
            "claim_ready": True,
            "claim_class": "sqli",
            "claim_ready_evidence_refs": ["ev-static-doc"],
        }],
    }
    assert _candidate_claim_drafts(row) == []


def test_sqli_candidate_draft_is_conservative_about_database_readback() -> None:
    row = {
        "target": "http://target.test/vulnerabilities/sqli",
        "method": "GET",
        "parameter": "id",
        "fact_kinds": ["sql_error_signal", "http_differential"],
        "evidence_ref_auth_modes": {"ev-sqli-auto": ["credentialed_request"]},
        "proof_plans": [
            {
                "claim_ready": True,
                "claim_class": "sqli",
                "effect_kind": "data_access",
                "claim_ready_evidence_refs": ["ev-sqli-auto"],
            }
        ],
    }

    drafts = _candidate_claim_drafts(row)

    assert drafts
    assert drafts[0]["claim_class"] == "sqli"
    assert "SQL injection" in drafts[0]["report_fields"]["title"]
    assert "users table" not in drafts[0]["claim"].casefold()
    assert drafts[0]["report_fields"]["risk_level"] == "medium"
    assert "C:L/I:N/A:N" in drafts[0]["report_fields"]["cvss"]


def test_directory_listing_opportunity_preserves_anonymous_request_provenance() -> None:
    target = "http://target.test/hackable/uploads/"
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "summary": "state-change workflow completed",
        "request_arguments": {
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "assert_contains": ["uploaded"],
            },
            "post_change_readback": {
                "url": target,
                "method": "GET",
                "auth_mode": "anonymous",
                "assert_contains": ["Index of"],
            },
            "rollback": {
                "url": "http://target.test/upload",
                "method": "POST",
                "assert_contains": ["removed"],
            },
            "readback": {
                "url": target,
                "method": "GET",
                "auth_mode": "anonymous",
                "assert_not_contains": ["probe"],
            },
        },
        "payload": {
            "post_change_readback": {
                "url": target,
                "method": "GET",
                "status_code": 200,
                "body": "<title>Index of /hackable/uploads</title>",
            }
        },
        "evidence_refs": ["ev-uploads"],
    }
    state = _state(obligations={})
    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    rows = open_evidence_opportunities(state, limit=None)
    directory = next(
        row
        for row in rows
        if "directory-listing" in row.get("fact_kinds", ())
    )

    assert directory["target"] == _canonical_endpoint(target)
    assert directory["evidence_ref_auth_modes"]["ev-uploads"] == ["anonymous"]


def test_upload_parent_listing_uses_the_directory_resource_not_the_upload_action() -> None:
    parent = "http://target.test/hackable/uploads/"
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "upload_parent_directory_observation",
                "target": parent,
                "evidence_refs": ["ev-parent"],
            }
        ],
        evidence_index={"ev-parent": {"agent_read": True}},
    )
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "summary": "<title>Index of /hackable/uploads</title>",
        "request_arguments": {
            "url": "http://target.test/vulnerabilities/upload",
            "method": "GET",
        },
        "evidence_refs": ["ev-parent"],
    }

    _record_evidence_opportunities(state, (result,))

    directory = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if "directory-listing" in row.get("fact_kinds", ())
    )
    assert directory["target"] == _canonical_endpoint(parent)
    assert directory["method"] == "GET"
    assert directory["parameter"] == ""


def test_resource_level_opportunities_do_not_crowd_sibling_evidence() -> None:
    root = "http://target.test/"
    state = _state(
        evidence_opportunities=[
            {
                "opportunity_id": f"weak-{index}",
                "target": root,
                "method": "GET",
                "parameter": parameter,
                    "fact_kinds": [
                        "insecure_session_cookie",
                        "session_cookie_reading",
                        "session_cookie_script_access",
                    ],
                "evidence_refs": [f"ev-weak-{index}"],
                "suggested_claim_classes": ["weak_session"],
                "turn_index": 10 + index,
            }
            for index, parameter in enumerate(("name", "phrase"), 1)
        ]
        + [
            {
                "opportunity_id": "blind-sqli",
                "target": "http://target.test/blind",
                "method": "GET",
                "parameter": "id",
                "fact_kinds": ["http_differential", "http_response"],
                "evidence_refs": ["ev-blind"],
                "suggested_claim_classes": [],
                "turn_index": 20,
            }
        ]
    )

    rows = open_evidence_opportunities(state, limit=6)

    assert len(rows) == 2
    weak = next(row for row in rows if row["suggested_claim_classes"] == ["weak_session"])
    assert weak["parameter"] == ""
    assert weak["opportunity_ids"] == ["weak-1", "weak-2"]
    assert {row["opportunity_id"] for row in rows} == {"weak-1", "blind-sqli"}


def test_identical_surface_opportunities_merge_across_tool_result_ids() -> None:
    state = _state(
        evidence_opportunities=[
            {
                "opportunity_id": "browser-call-a",
                "target": "http://target.test/javascript",
                "method": "GET",
                "parameter": "phrase",
                "fact_kinds": ["browser_execution", "html_execution_sink"],
                "evidence_refs": ["ev-browser-a"],
                "suggested_claim_classes": ["xss"],
                "observations": ["script executed"],
                "turn_index": 8,
            },
            {
                "opportunity_id": "browser-call-b",
                "target": "http://target.test/javascript",
                "method": "GET",
                "parameter": "phrase",
                "fact_kinds": ["http_differential", "http_response"],
                "evidence_refs": ["ev-browser-b"],
                "suggested_claim_classes": [],
                "observations": ["same DOM sink"],
                "turn_index": 9,
            },
        ]
    )

    rows = open_evidence_opportunities(state, limit=None)

    assert len(rows) == 1
    assert rows[0]["opportunity_id"] == "browser-call-a"
    assert rows[0]["opportunity_ids"] == ["browser-call-a", "browser-call-b"]
    assert rows[0]["evidence_refs"] == ["ev-browser-a", "ev-browser-b"]
    assert rows[0]["suggested_claim_classes"] == ["xss"]
    assert rows[0]["turn_index"] == 9


def test_browser_assertion_without_injected_markup_is_not_xss_evidence() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "browser_verify",
        "status": "success",
        "summary": "control title loaded",
        "request_arguments": {"url": "http://target.test/search?q=control"},
        "payload": {"execution_observed": True},
        "evidence_refs": ["ev-control-browser"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    assert "browser_execution" not in {
        row["kind"] for row in state.evidence_facts
    }
    assert not any(
        row.get("claim_class") == "xss" for row in state.hypotheses
    )


def test_target_emitted_dialog_is_browser_execution_without_payload_in_url() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "browser_verify",
        "status": "success",
        "summary": "stored page emitted a dialog",
        "request_arguments": {"url": "http://target.test/guestbook"},
        "payload": {
            "execution_observed": True,
            "dialogs": [{"type": "alert", "trigger": "navigation"}],
        },
        "evidence_refs": ["ev-stored-xss"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    assert any(
        row["kind"] == "browser_execution" for row in state.evidence_facts
    )
    assert state.hypotheses == []
    assert {
        hint
        for row in open_evidence_opportunities(state)
        for hint in row["suggested_claim_classes"]
    } == {"xss"}


def test_satisfied_browser_marker_assertion_proves_stored_execution() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "browser_verify",
        "status": "success",
        "summary": "stored marker changed the page title",
        "request_arguments": {"url": "http://target.test/guestbook"},
        "payload": {
            "execution_observed": True,
            "execution_assertions": [
                {
                    "script": "document.title === 'STORED_XSS_MARKER'",
                    "trigger": "action:0:expect",
                    "satisfied": True,
                }
            ],
            "dialogs": [],
            "page_errors": [],
        },
        "evidence_refs": ["ev-stored-xss-marker"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    assert any(
        row["kind"] == "browser_execution" for row in state.evidence_facts
    )


def test_satisfied_numeric_probe_marker_proves_stored_execution() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "browser_verify",
        "status": "success",
        "summary": "stored marker executed without payload in the verification URL",
        "request_arguments": {"url": "http://target.test/guestbook"},
        "payload": {
            "execution_observed": True,
            "execution_assertions": [
                {
                    "script": "window.__sxq===7",
                    "trigger": "action:0:expect",
                }
            ],
            "dialogs": [],
            "page_errors": [],
        },
        "evidence_refs": ["ev-stored-xss-numeric-marker"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    assert any(
        row["kind"] == "browser_execution" for row in state.evidence_facts
    )
    assert any(
        "xss" in row["suggested_claim_classes"]
        for row in open_evidence_opportunities(state)
    )


def test_terminal_obligation_closes_an_earlier_sparse_hypothesis() -> None:
    state = _state(
        hypotheses=[
            {
                "id": "hyp-sparse-upload",
                "claim": "The upload module accepts attacker-selected files.",
                "claim_class": "file_upload",
                "target": "http://target.test/upload",
                "status": "hypothesis",
                "evidence_refs": [],
            }
        ]
    )
    obligation = {
        "id": "obligation:claim-upload",
        "claim_class": "file_upload",
        "target": "http://target.test/upload",
        "method": "POST",
        "parameter": "uploaded",
        "status": "accepted",
        "evidence_refs": ["ev-upload"],
    }

    _reconcile_terminal_hypothesis_status(state, obligation, status="accepted")

    assert state.hypotheses[0]["status"] == "accepted"
    assert state.hypotheses[0]["matched_terminal_obligation_id"] == (
        "obligation:claim-upload"
    )
    assert state.hypotheses[0]["evidence_refs"] == ["ev-upload"]


def test_terminal_identity_closes_ready_alias_and_cannot_move_backwards() -> None:
    target = "http://target.test/"
    state = _state(
        hypotheses=[
            {
                "id": "claim-session-canonical",
                "claim": (
                    "PHPSESSID lacks Secure and HttpOnly and is sent over "
                    "plaintext HTTP."
                ),
                "claim_class": "weak_session",
                "target": target,
                "status": "testing",
            },
            {
                "id": "hyp-session-alias",
                "claim": (
                    "The PHPSESSID session cookie lacks Secure, lacks HttpOnly "
                    "and is transported over plaintext HTTP."
                ),
                "claim_class": "weak_session",
                "target": target,
                "status": "ready_for_claim",
            },
        ],
        obligations={
            "obligation:hypothesis:claim-session-canonical": {
                "id": "obligation:hypothesis:claim-session-canonical",
                "source_hypothesis_id": "claim-session-canonical",
                "claim_class": "weak_session",
                "claim": (
                    "PHPSESSID lacks Secure and HttpOnly and is sent over "
                    "plaintext HTTP."
                ),
                "target": target,
                "status": "testing",
            },
            "obligation:hypothesis:hyp-session-alias": {
                "id": "obligation:hypothesis:hyp-session-alias",
                "source_hypothesis_id": "hyp-session-alias",
                "claim_class": "weak_session",
                "claim": (
                    "The PHPSESSID session cookie lacks Secure, lacks HttpOnly "
                    "and is transported over plaintext HTTP."
                ),
                "target": target,
                "status": "ready_for_claim",
            },
        },
    )
    canonical_id = "obligation:hypothesis:claim-session-canonical"
    canonical = state.obligations[canonical_id]
    _reconcile_terminal_hypothesis_status(state, canonical, status="accepted")
    state.obligations[canonical_id]["status"] = "accepted"
    _apply_source_hypothesis_verdict(
        state,
        "claim-session-canonical",
        status="accepted",
    )

    assert _terminal_source_verdict_alias(
        state,
        "hyp-session-alias",
        obligation_id="obligation:hypothesis:hyp-session-alias",
    ) == canonical_id
    assert _terminal_source_verdict_alias(
        state,
        "claim-session-canonical",
        obligation_id=canonical_id,
        incoming_status="needs_evidence",
    ) == canonical_id
    _apply_source_hypothesis_verdict(
        state,
        "hyp-session-alias",
        status="needs_evidence",
    )
    alias_hypothesis = next(
        row for row in state.hypotheses if row["id"] == "hyp-session-alias"
    )
    assert alias_hypothesis["status"] == "accepted"
    assert state.memory[-1]["kind"] == "terminal_hypothesis_status_preserved"


def test_overbroad_needs_evidence_creates_bounded_narrow_revision_task() -> None:
    state = _state(
        obligations={
            "obligation:sqli-broad": {
                "id": "obligation:sqli-broad",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "needs_evidence",
            }
        }
    )
    obligation = state.obligations["obligation:sqli-broad"]
    _record_claim_revision_requirement(
        state,
        obligation,
        status="needs_evidence",
        verdict={
            "supported_core": "Boolean/error-based SQL injection is demonstrated.",
            "missing": ["Credential-table extraction and lateral impact are unproven."],
            "evidence_refs": ["ev-control", "ev-payload"],
        },
    )

    requirement = state.budget["claim_revision_opportunities"][0]
    assert requirement["supported_core"].startswith("Boolean/error-based")
    assert requirement["model_claim_text_required"] is True
    assert requirement["new_identity_required"] is True
    assert requirement["evidence_refs"] == ["ev-control", "ev-payload"]
    assert requirement["attempt_count"] == 1
    revision_obligation_id = requirement["obligation_id"]
    resolved = _ensure_claim_obligation(
        state,
        {
            "obligation_id": revision_obligation_id,
            "claim": "Boolean SQL comparison differs between control and payload.",
            "claim_class": "sqli",
            "target": "http://target.test/item",
            "method": "GET",
            "parameter": "id",
            "evidence_refs": ["ev-control", "ev-payload"],
        },
        requested_obligation_id=revision_obligation_id,
    )
    assert resolved == revision_obligation_id
    assert state.obligations[revision_obligation_id]["claim"].startswith(
        "Boolean SQL comparison"
    )
    state.obligations["obligation:sqli-broad"]["retry_open"] = True
    assert _coalesce_open_claim_alias(
        state,
        revision_obligation_id,
        state.obligations[revision_obligation_id],
    ) == revision_obligation_id
    assert "duplicate_of" not in state.obligations[revision_obligation_id]

    _record_claim_revision_requirement(
        state,
        {
            **obligation,
            "id": "obligation:sqli-narrow",
            "status": "accepted",
            "source_obligation_id": "obligation:sqli-broad",
        },
        status="accepted",
        verdict={"evidence_refs": ["ev-control", "ev-payload"]},
    )
    assert state.budget["claim_revision_opportunities"] == []
    assert state.obligations["obligation:sqli-broad"]["status"] == "not_attempted"
    assert state.obligations["obligation:sqli-broad"]["superseded_by"] == (
        "obligation:sqli-narrow"
    )


def test_claim_revision_attempt_stops_after_one_narrow_retry() -> None:
    state = _state(
        obligations={
            "obligation:sqli-broad": {
                "id": "obligation:sqli-broad",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "needs_evidence",
            }
        }
    )
    obligation = state.obligations["obligation:sqli-broad"]
    verdict = {
        "supported_core": "Boolean SQL comparison is demonstrated.",
        "missing": ["Impact is unsupported."],
        "evidence_refs": ["ev-control", "ev-payload"],
    }
    _record_claim_revision_requirement(
        state,
        obligation,
        status="needs_evidence",
        verdict=verdict,
    )
    _record_claim_revision_requirement(
        state,
        {**obligation, "id": "obligation:sqli-narrow"},
        status="needs_evidence",
        verdict=verdict,
    )

    assert state.budget["claim_revision_opportunities"] == []
    assert state.budget["claim_revision_limitations"][0]["claim_class"] == "sqli"
    assert state.obligations["obligation:sqli-broad"]["status"] == "not_attempted"
    assert state.memory[-1]["kind"] == "claim_revision_attempt_exhausted"


def test_terminal_claim_revision_is_not_reopened_by_repeated_feedback() -> None:
    state = _state(
        obligations={
            "obligation:sqli-broad": {
                "id": "obligation:sqli-broad",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "needs_evidence",
            }
        }
    )
    obligation = state.obligations["obligation:sqli-broad"]
    verdict = {
        "supported_core": "Boolean SQL comparison is demonstrated.",
        "missing": ["Impact remains unsupported."],
        "evidence_refs": ["ev-control", "ev-payload"],
    }
    _record_claim_revision_requirement(
        state,
        obligation,
        status="needs_evidence",
        verdict=verdict,
    )
    requirement = state.budget["claim_revision_opportunities"][0]
    revision_obligation_id = requirement["obligation_id"]
    state.obligations[revision_obligation_id]["status"] = "not_attempted"
    state.obligations[revision_obligation_id]["retry_open"] = False

    _record_claim_revision_requirement(
        state,
        obligation,
        status="needs_evidence",
        verdict=verdict,
    )

    assert state.obligations[revision_obligation_id]["status"] == "not_attempted"
    assert state.obligations[revision_obligation_id]["retry_open"] is False
    assert all(
        row.get("revision_id") != requirement["revision_id"]
        for row in state.budget["claim_revision_opportunities"]
    )


def test_new_evidence_opens_a_new_revision_after_terminal_revision() -> None:
    state = _state(
        obligations={
            "obligation:xss-broad": {
                "id": "obligation:xss-broad",
                "claim_kind": "finding",
                "claim_class": "xss",
                "target": "http://target.test/xss_d",
                "method": "GET",
                "parameter": "default",
                "status": "needs_evidence",
            }
        }
    )
    obligation = state.obligations["obligation:xss-broad"]
    first = {
        "supported_core": "A DOM sink exists, but execution was not observed.",
        "missing": ["Browser execution evidence."],
        "evidence_refs": ["ev-source", "ev-marker"],
    }
    _record_claim_revision_requirement(
        state,
        obligation,
        status="refuted",
        verdict=first,
    )
    first_requirement = state.budget["claim_revision_opportunities"][0]
    state.obligations[first_requirement["obligation_id"]]["status"] = "refuted"
    state.obligations[first_requirement["obligation_id"]]["retry_open"] = False

    _record_claim_revision_requirement(
        state,
        obligation,
        status="refuted",
        verdict={
            "supported_core": "A later browser artifact recorded the exact injected dialog.",
            "missing": [],
            "evidence_refs": ["ev-source", "ev-marker", "ev-dialog"],
        },
    )

    latest = state.budget["claim_revision_opportunities"][-1]
    assert latest["revision_id"] != first_requirement["revision_id"]
    assert "ev-dialog" in latest["evidence_refs"]
    assert "stronger supported effect" in latest["instruction"]


def test_weak_session_claim_does_not_inherit_an_unrelated_form_parameter() -> None:
    state = _state(
        input_points=[
            {
                "endpoint": "http://target.test/",
                "method": "GET",
                "location": "query",
                "name": "name",
            }
        ]
    )

    assert _observed_claim_subject(
        state,
        {
            "claim_class": "weak_session",
            "target": "http://target.test/",
            "claim": "PHPSESSID lacks Secure and HttpOnly.",
        },
    ) == ("", "")


def test_verified_session_identifier_sequence_becomes_claim_ready_weakness() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "http_replay_workflow",
        "status": "success",
        "summary": "Generated two target session identifiers.",
        "request_arguments": {"url": "http://target.test/session/generate"},
        "payload": {
            "session_identifier_sequence": ["4100", "4101"],
            "session_identifier_sequence_verified": True,
        },
        "evidence_refs": ["ev-session-sequence"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    fact = next(
        row
        for row in state.evidence_facts
        if row["kind"] == "session_identifier_sequence_observation"
    )
    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if "weak_session" in row["suggested_claim_classes"]
    )
    assert fact["target"] == "http://target.test"
    assert opportunity["claim_ready"] is True
    assert opportunity["claim_ready_evidence_refs"] == ["ev-session-sequence"]


def test_csp_policy_observation_is_routed_to_the_observed_post_proof_lane() -> None:
    target = "http://target.test/report"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "body_form",
                "name": "include",
                "declared_type": "text",
            }
        ],
    )
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": (
            "HTTP/1.1 200 OK\n"
            "Content-Security-Policy: script-src 'self' https://helper.test\n"
            '<form method="post"><input name="include"></form>'
        ),
        "request_arguments": {"url": target, "method": "GET"},
        "evidence_refs": ["ev-csp-policy"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    fact = next(
        row
        for row in state.evidence_facts
        if row["kind"] == "csp_policy_observation"
    )
    assert fact["details"]["allowed_script_sources"] == [
        "self",
        "https://helper.test",
    ]
    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if "csp_policy_observation" in row["fact_kinds"]
    )
    plan = next(
        row for row in opportunity["proof_plans"] if row["claim_class"] == "xss"
    )
    assert plan["claim_transport"] == {
        "target": target,
        "method": "POST",
        "parameter": "include",
    }
    assert plan["claim_ready"] is False
    assert plan["missing_evidence"] == ["browser_execution"]
    assert plan["browser_action_template"]["parameter_selector"] == '[name="include"]'
    assert plan["browser_action_template"]["required_action_kinds"] == [
        "fill",
        "click",
        "expect",
    ]
    assert "browser_execution_at_sink" in {
        row["step"] for row in plan["required_sequence"]
    }
    frontier = exploration_frontier(state)
    csp_surface = next(
        row
        for row in frontier["high_value_proof_surfaces"]
        if row["endpoint"] == target and row["mechanism_class"] == "xss"
    )
    assert csp_surface["policy_constraints"]["allowed_script_sources"] == [
        "self",
        "https://helper.test",
    ]
    mandatory = _mandatory_proof_rows(frontier)
    mandatory_csp = next(
        row
        for row in mandatory
        if row["endpoint"] == target and row["mechanism_class"] == "xss"
    )
    assert mandatory_csp["action_contract"]["policy_constraints"] == {
        "allowed_script_sources": ["self", "https://helper.test"],
    }


def test_weak_session_semantic_identity_ignores_incidental_parameters() -> None:
    target = "http://target.test/"
    identities = {
        _hypothesis_semantic_identity(
            {
                "claim_class": "weak_session",
                "target": target,
                "method": "GET",
                "parameter": parameter,
            }
        )
        for parameter in ("default", "include", "phpsessid")
    }

    assert identities == {(target.rstrip("/"), "GET", "", "weak_session")}


def test_same_surface_claim_alias_is_merged_before_the_judge() -> None:
    target = "http://target.test/"
    canonical_id = "obligation:hypothesis:hyp-session"
    alias_id = "obligation:hypothesis:claim-session"
    state = _state(
        hypotheses=[
            {
                "id": "hyp-session",
                "claim": "PHPSESSID lacks Secure and HttpOnly over plaintext HTTP.",
                "claim_class": "weak_session",
                "target": target,
                "status": "ready_for_claim",
            },
            {
                "id": "claim-session",
                "claim": "The PHPSESSID cookie lacks Secure and HttpOnly and uses HTTP.",
                "claim_class": "weak_session",
                "target": target,
                "status": "testing",
            },
        ],
        obligations={
            canonical_id: {
                "id": canonical_id,
                "source_hypothesis_id": "hyp-session",
                "claim": "PHPSESSID lacks Secure and HttpOnly over plaintext HTTP.",
                "claim_class": "weak_session",
                "target": target,
                "status": "ready_for_claim",
                "evidence_refs": ["ev-cookie"],
            },
            alias_id: {
                "id": alias_id,
                "source_hypothesis_id": "claim-session",
                "claim": "The PHPSESSID cookie lacks Secure and HttpOnly and uses HTTP.",
                "claim_class": "weak_session",
                "target": target,
                "status": "testing",
                "evidence_refs": ["ev-cookie"],
            },
        },
    )

    resolved = _ensure_claim_obligation(
        state,
        {
            "obligation_id": alias_id,
            "claim": "The PHPSESSID cookie lacks Secure and HttpOnly and uses HTTP.",
            "claim_class": "weak_session",
            "target": target,
            "method": "GET",
            "evidence_refs": ["ev-cookie"],
        },
        requested_obligation_id=alias_id,
    )

    assert resolved == canonical_id
    assert state.obligations[alias_id]["status"] == "not_attempted"
    assert state.obligations[alias_id]["duplicate_of"] == canonical_id
    assert state.memory[-1]["kind"] == "pre_judge_claim_alias_merged"


def test_unknown_effect_hypothesis_does_not_require_a_fixed_claim_class() -> None:
    normalized = _normalize_hypothesis_update(
        {},
        {
            "id": "hyp-supply-chain",
            "claim": "A dependency changes the effect of a trusted update.",
            "effect_kind": "dependency_compromise",
            "target": "http://target.test/update",
            "required_evidence_kinds": ["cross_identity"],
        },
        index=0,
        objective_scope={},
    )

    assert normalized["claim_class"] == "custom_dependency_compromise"
    assert normalized["effect_kind"] == "dependency_compromise"
    assert normalized["required_evidence_kinds"] == ["cross_identity"]


def test_hypothesis_without_id_gets_a_stable_identity() -> None:
    row = {
        "claim": "The redirect target may leave the approved origin.",
        "claim_class": "open_redirect",
        "target": "http://target.test/redirect",
    }

    first = _normalize_hypothesis_update(
        {},
        row,
        index=0,
        objective_scope={},
    )
    second = _normalize_hypothesis_update(
        {},
        row,
        index=0,
        objective_scope={},
    )

    assert first["id"].startswith("hyp:")
    assert first["id"] == second["id"]


def test_coverage_sync_builds_the_durable_target_graph() -> None:
    state = _state(
        obligations={},
        target_state={
            "auth_context": {
                "identities": [{"identity_id": "admin", "roles": ["admin"]}],
                "sessions": [
                    {
                        "session_id": "session-admin",
                        "identity_id": "admin",
                        "authenticated": True,
                    }
                ],
            }
        },
        discovered_endpoints=[
            {"endpoint": "http://target.test/admin/users", "method": "POST"}
        ],
        input_points=[
            {
                "endpoint": "http://target.test/admin/users",
                "method": "POST",
                "location": "body_form",
                "name": "role",
            }
        ],
    )

    _synchronize_coverage_guidance(state)

    assert {actor.actor_id for actor in state.target_graph.actors} == {
        "actor:anonymous",
        "admin",
    }
    assert any(resource.kind == "input" for resource in state.target_graph.resources)
    assert state.target_graph.boundaries


def test_cleanup_assertion_absence_is_not_browser_execution_proof() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "browser_verify",
        "status": "success",
        "summary": "cleanup marker was absent",
        "request_arguments": {"url": "http://target.test/guestbook"},
        "payload": {
            "execution_observed": True,
            "execution_assertions": [
                {
                    "script": "document.title !== 'STORED_XSS_MARKER'",
                    "trigger": "action:0:expect",
                    "satisfied": True,
                }
            ],
            "dialogs": [],
            "page_errors": [],
        },
        "evidence_refs": ["ev-clean-browser"],
    }

    _record_typed_evidence_facts(state, (result,))

    assert not any(
        row["kind"] == "browser_execution" for row in state.evidence_facts
    )


def test_evidence_opportunity_never_creates_a_platform_vulnerability_hypothesis() -> None:
    state = _state(
        obligations={
            "obligation:existing-xss": {
                "id": "obligation:existing-xss",
                "claim_class": "xss",
                "claim_kind": "finding",
                "target": "http://target.test/search",
                "method": "GET",
                "parameter": "q",
                "status": "testing",
            }
        }
    )
    result = {
        "tool_id": "browser_verify",
        "status": "success",
        "summary": "browser command completed",
        "request_arguments": {
            "url": "http://target.test/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
        },
        "payload": {"execution_observed": True},
        "evidence_refs": ["ev-xss"],
    }

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    assert state.hypotheses == []
    opportunity = open_evidence_opportunities(state)[0]
    assert opportunity["evidence_refs"] == ["ev-xss"]
    assert opportunity["evidence_preview"] == "browser command completed"


def test_unclassified_http_differential_is_preserved_for_model_triage() -> None:
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "http_differential",
                "target": "http://target.test/item",
                "summary": "control and payload responses differ",
                "evidence_refs": ["ev-control", "ev-effect"],
            }
        ],
    )
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": "HTTP/1.1 200 OK",
        "request_arguments": {
            "method": "GET",
            "url": "http://target.test/item?id=payload",
        },
        "evidence_refs": ["ev-effect"],
    }

    _record_evidence_opportunities(state, (result,))

    opportunity = open_evidence_opportunities(state)[0]
    assert "http_differential" in opportunity["fact_kinds"]
    assert opportunity["suggested_claim_classes"] == []
    assert opportunity["unclassified_effect_candidate"]["candidate_kind"] == (
        "unclassified_target_effect"
    )
    assert opportunity["unclassified_effect_candidate"]["observed_effects"] == [
        "http_differential"
    ]
    assert state.hypotheses == []


def test_upload_facts_require_semantic_cleanup_assertion_in_new_workflows() -> None:
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "summary": "transport completed",
        "request_arguments": {
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "marker.txt",
                    "content": "marker",
                },
            }
        },
        "payload": {
            "change_verified": True,
            "readback_verified": True,
            "rollback_verified": True,
            "post_change_readback_verified": False,
            "rollback_semantic_assertion_present": False,
            "readback_semantic_assertion_present": False,
        },
        "evidence_refs": ["ev-upload-transaction"],
    }
    state = _state(obligations={})
    _record_typed_evidence_facts(state, (result,))

    assert "upload_cleanup_verified" not in {
        row["kind"] for row in state.evidence_facts
    }

    verified_state = _state(obligations={})
    _record_typed_evidence_facts(
        verified_state,
        (
            {
                **result,
                    "request_arguments": {
                        **result["request_arguments"],
                        "post_change_readback": {
                            "url": "http://target.test/uploads/marker.txt",
                            "method": "GET",
                            "assert_contains": ["marker"],
                        },
                        "readback": {
                            "url": "http://target.test/uploads/marker.txt",
                            "method": "GET",
                            "assert_not_contains": ["marker"],
                        },
                    },
                "payload": {
                    **result["payload"],
                    "baseline": {"status_code": 404},
                    "readback": {"status_code": 404},
                    "restored_to_baseline": True,
                    "post_change_readback_verified": True,
                    "change_semantic_assertion_present": True,
                    "post_change_readback_semantic_assertion_present": True,
                    "rollback_semantic_assertion_present": True,
                    "readback_semantic_assertion_present": True,
                },
            },
        ),
    )
    assert "upload_cleanup_verified" in {
        row["kind"] for row in verified_state.evidence_facts
    }


def test_self_reported_semantic_flags_cannot_replace_actual_assertions() -> None:
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "summary": "workflow claimed success",
        "request_arguments": {
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "marker.txt",
                    "content": "marker",
                },
            },
            "rollback": {
                "url": "http://target.test/cleanup",
                "method": "DELETE",
            },
            "readback": {"url": "http://target.test/uploads"},
        },
        "payload": {
            "change_verified": True,
            "post_change_readback_verified": True,
            "readback_verified": True,
            "rollback_verified": True,
            "change_semantic_assertion_present": True,
            "post_change_readback_semantic_assertion_present": True,
            "rollback_semantic_assertion_present": True,
            "readback_semantic_assertion_present": True,
            "assertions": {
                "change": {"assert_status": 200},
                "post_change_readback": {"assert_status": 200},
                "rollback": {"assert_status": 204},
                "readback": {"assert_status": 200},
            },
        },
        "evidence_refs": ["ev-r111-false-state-change"],
    }
    state = _state(obligations={})
    _record_typed_evidence_facts(state, (result,))

    kinds = {row["kind"] for row in state.evidence_facts}
    assert "state_change_readback" not in kinds
    assert "upload_acceptance" not in kinds
    assert "upload_readback" not in kinds
    assert "upload_cleanup_verified" not in kinds


def test_failed_upload_cleanup_keeps_exploit_proof_and_separate_cleanup_debt() -> None:
    url = "http://target.test/upload.php"
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "failed",
        "summary": "upload marker was executed; cleanup could not be verified",
        "request_arguments": {
            "change": {
                "url": url,
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "marker.php",
                    "content": "<?php echo 'CHAIN_MARKER'; ?>",
                },
            },
            "rollback": {
                "url": "http://target.test/uploads/marker.php",
                "method": "DELETE",
            },
                "post_change_readback": {
                    "url": "http://target.test/uploads/marker.php",
                    "method": "GET",
                    "assert_contains": ["CHAIN_MARKER"],
                },
        },
        "payload": {
            "change_verified": True,
            "post_change_readback_verified": True,
            "change_semantic_assertion_present": True,
            "post_change_readback_semantic_assertion_present": True,
            "readback_verified": False,
            "rollback_verified": False,
            "rollback_semantic_assertion_present": False,
            "readback_semantic_assertion_present": False,
        },
        "evidence_refs": ["ev-upload-proof", "ev-cleanup-failed"],
    }
    state = _state(obligations={})

    _record_typed_evidence_facts(state, (result,))
    _record_durable_mutation_outcome(state, result)

    fact_kinds = {row["kind"] for row in state.evidence_facts}
    assert {"upload_acceptance", "upload_readback"} <= fact_kinds
    assert "upload_cleanup_verified" not in fact_kinds
    assert state.hypotheses == []
    assert state.durable_mutations[-1]["cleanup_status"] == "unresolved"
    assert state.durable_mutations[-1]["change_verified"] is True


def test_csrf_transaction_recovers_request_descriptor_from_artifact_payload() -> None:
    url = "http://target.test/password"
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "summary": "State-change workflow completed.",
        # Durable tool tails truncate large argument JSON. The artifact payload
        # remains the authoritative request descriptor for typed evidence.
        "request_arguments": {
            "truncated_arguments_json": '{"asset_id":"asset-1","change":{"url":"http://target.test/password"',
            "original_chars": 2400,
        },
        "payload": {
                "baseline": {"status_code": 200},
                "readback": {"status_code": 200},
                "restored_to_baseline": True,
            "change": {
                "url": url,
                "method": "POST",
                "body": "password_new=probe&password_conf=probe&Change=Change",
            },
            "change_verified": True,
            "post_change_readback_verified": True,
            "readback_verified": True,
            "rollback_verified": True,
            "cross_site_verified": True,
            "rollback_semantic_assertion_present": True,
            "readback_semantic_assertion_present": True,
        },
        "evidence_refs": ["ev-csrf-transaction"],
    }
    state = _state(obligations={})

    _record_typed_evidence_facts(state, (result,))
    _record_evidence_opportunities(state, (result,))

    csrf_fact = next(
        row for row in state.evidence_facts if row["kind"] == "csrf_state_change"
    )
    assert csrf_fact["target"] == url
    assert "probe" not in csrf_fact["target"]
    assert state.hypotheses == []
    assert open_evidence_opportunities(state)[0]["suggested_claim_classes"] == [
        "csrf"
    ]


def test_tokenless_host_transaction_without_cross_site_proof_is_not_csrf() -> None:
    url = "http://target.test/password"
    result = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "summary": "Tokenless state-change workflow completed.",
        "request_arguments": {
            "change": {
                "url": url,
                "method": "POST",
                "body": "password_new=probe&password_conf=probe",
            }
        },
        "payload": {
            "change_verified": True,
            "post_change_readback_verified": True,
            "rollback_verified": True,
            "cross_site_verified": False,
            "change_semantic_assertion_present": True,
            "post_change_readback_semantic_assertion_present": True,
            "readback_semantic_assertion_present": True,
        },
        "evidence_refs": ["ev-tokenless-same-site"],
    }
    state = _state(obligations={})

    _record_typed_evidence_facts(state, (result,))

    assert "csrf_state_change" not in {
        row["kind"] for row in state.evidence_facts
    }


def test_csrf_claim_requires_the_transaction_lane_evidence() -> None:
    state = _state(
        obligations={
            "obligation:csrf": {
                "id": "obligation:csrf",
                "claim_class": "csrf",
                "claim_kind": "finding",
                "target": "http://target.test/password",
                "method": "POST",
                "parameter": "",
                "status": "testing",
            }
        },
    )
    common = {
        "obligation_id": "obligation:csrf",
        "evidence_refs": ["ev-page"],
        "report_fields": {
            "title": "CSRF on password change",
            "risk_level": "medium",
            "description": "A tokenless password change is accepted.",
            "impact": "An attacker can change the account password.",
            "poc": "Submit the password form without a token.",
            "remediation": "Require and verify an anti-CSRF token.",
        },
    }

    with pytest.raises(ValueError, match="claim_lane_evidence_missing"):
        validate_agent_decision_turn(
            state,
            {"decision": "submit_claims", "claim_submissions": [common]},
        )

    state.evidence_facts = [
        {
            "kind": "csrf_state_change",
            "target": "http://target.test/password",
            "method": "POST",
            "evidence_refs": ["ev-page"],
        }
    ]
    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "submit_claims", "claim_submissions": [common]},
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["obligation_id"] == "obligation:csrf"


def test_one_under_proven_claim_does_not_discard_valid_claims_in_the_batch() -> None:
    target = "http://target.test/password"
    report_fields = {
        "title": "Claim",
        "risk_level": "medium",
        "description": "A target-bound security effect was proven.",
        "impact": "The tested effect changes target state.",
        "poc": "Send the recorded request.",
        "remediation": "Apply the appropriate control.",
    }
    state = _state(
        obligations={
            "obligation:csrf": {
                "id": "obligation:csrf",
                "claim_class": "csrf",
                "claim_kind": "finding",
                "target": target,
                "method": "POST",
                "status": "ready_for_claim",
            },
            "obligation:stored-xss": {
                "id": "obligation:stored-xss",
                "claim_class": "xss",
                "claim_kind": "finding",
                "target": "http://target.test/guestbook",
                "method": "POST",
                "status": "ready_for_claim",
            },
        },
        evidence_facts=[
            {
                "kind": "csrf_state_change",
                "target": target,
                "method": "POST",
                "evidence_refs": ["ev-csrf"],
            }
        ],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:csrf",
                    "evidence_refs": ["ev-csrf"],
                    "report_fields": report_fields,
                },
                {
                    "obligation_id": "obligation:stored-xss",
                    "evidence_refs": ["ev-reflection-only"],
                    "report_fields": report_fields,
                },
            ],
        },
    )

    assert condition == "submit_claims"
    assert [row["obligation_id"] for row in updated.claim_submissions] == [
        "obligation:csrf"
    ]
    assert updated.obligations["obligation:stored-xss"]["status"] == "testing"
    assert updated.budget["claim_repair_deferred_obligation_ids"] == [
        "obligation:stored-xss"
    ]
    assert any(
        '"kind": "claim_batch_partitioned"'
        in str(message.get("content") or "")
        for message in updated.transcript
    )


def test_xss_claim_requires_browser_execution_not_reflection() -> None:
    state = _state(
        obligations={
            "obligation:xss": {
                "id": "obligation:xss",
                "claim_class": "xss",
                "target": "http://target.test/search",
                "method": "GET",
                "parameter": "q",
                "status": "testing",
            }
        },
    )
    claim = {
        "obligation_id": "obligation:xss",
        "claim_class": "xss",
        "target": "http://target.test/search",
        "method": "GET",
        "parameter": "q",
        "evidence_refs": ["ev-reflection"],
    }

    with pytest.raises(
        ValueError, match="xss_requires_browser_execution_evidence"
    ) as excinfo:
        validate_agent_decision_turn(
            state,
            {"decision": "submit_claims", "claim_submissions": [claim]},
        )
    assert "missing_all=browser_execution" in str(excinfo.value)
    assert "preferred_tools=" in str(excinfo.value)

    state.evidence_facts = [
        {
            "kind": "browser_execution",
            "target": "http://target.test/search",
            "evidence_refs": ["ev-reflection"],
        }
    ]
    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "submit_claims", "claim_submissions": [claim]},
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["obligation_id"] == "obligation:xss"


def test_path_traversal_claim_rejects_reflection_only_differential() -> None:
    target = "http://target.test/view-source"
    state = _state(
        obligations={
            "obligation:traversal": {
                "id": "obligation:traversal",
                "claim_class": "path_traversal",
                "target": target,
                "method": "GET",
                "parameter": "id",
                "status": "testing",
            }
        },
        evidence_facts=[
            {
                "kind": "http_differential",
                "target": target,
                "evidence_refs": ["ev-reflection"],
            }
        ],
    )
    claim = {
        "obligation_id": "obligation:traversal",
        "claim_class": "path_traversal",
        "target": target,
        "method": "GET",
        "parameter": "id",
        "evidence_refs": ["ev-reflection"],
    }

    with pytest.raises(
        ValueError,
        match="path_traversal_requires_target_bound_file_readback",
    ):
        validate_agent_decision_turn(
            state,
            {"decision": "submit_claims", "claim_submissions": [claim]},
        )

    state.evidence_facts = [
        {
            "kind": "content_readback",
            "target": target,
            "evidence_refs": ["ev-reflection"],
        }
    ]
    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "submit_claims", "claim_submissions": [claim]},
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["obligation_id"] == "obligation:traversal"


@pytest.mark.parametrize(
    ("claim_class", "proof_kind"),
    (
        ("sqli", "sql_injection_signal"),
        ("command_injection", "command_output"),
        ("path_traversal", "file_readback"),
    ),
)
def test_control_effect_classes_require_a_typed_proof_lane(
    claim_class: str,
    proof_kind: str,
) -> None:
    obligation_id = f"obligation:{claim_class}"
    state = _state(
        obligations={
            obligation_id: {
                "id": obligation_id,
                "claim_class": claim_class,
                "target": "http://target.test/input",
                "method": "GET",
                "parameter": "value",
                "status": "testing",
            }
        }
    )
    claim = {
        "obligation_id": obligation_id,
        "evidence_refs": ["ev-generic-response"],
    }

    with pytest.raises(ValueError, match="claim_lane_evidence_missing"):
        validate_agent_decision_turn(
            state,
            {"decision": "submit_claims", "claim_submissions": [claim]},
        )

    state.evidence_facts = [
        {
            "kind": proof_kind,
            "target": "http://target.test/input",
            "evidence_refs": ["ev-generic-response"],
        }
    ]
    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "submit_claims", "claim_submissions": [claim]},
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["obligation_id"] == obligation_id


def test_claim_without_id_binds_to_the_single_ready_obligation() -> None:
    state = _state(
        obligations={
            "obligation:auth": {
                "id": "obligation:auth",
                "claim_class": "auth",
                "claim_kind": "finding",
                "target": "http://target.test/login",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-auth"],
            }
        },
        evidence_facts=[
            {
                "kind": "credential_accepted",
                "target": "http://target.test/login",
                "summary": "The login form established an authenticated session.",
                "evidence_refs": ["ev-auth"],
            }
        ],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "target": "http://target.test/login",
                    "evidence_refs": ["ev-auth"],
                    "report_fields": {
                        "title": "Default credentials accepted",
                        "risk_level": "medium",
                        "description": "The target accepted the lab's default credentials.",
                        "impact": "An unauthenticated caller obtains an authenticated session.",
                        "poc": "Submit the documented lab credential pair.",
                        "remediation": "Rotate default credentials and require strong authentication.",
                    },
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["obligation_id"] == "obligation:auth"
    assert any(
        row.get("kind") == "claim_obligation_auto_bound"
        for row in updated.memory
    )


def test_auth_claim_reuses_target_origin_login_context_evidence() -> None:
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "authenticated_session",
                "target": "http://target.test/login",
                "summary": "A session-aware login established an authenticated session.",
                "evidence_refs": ["ev-auth-session"],
            }
        ],
    )

    refs = _augment_auth_context_evidence_refs(
        state,
        claim_class="auth",
        target="http://target.test/account",
        evidence_refs=["ev-page-effect"],
    )

    assert refs == ["ev-page-effect", "ev-auth-session"]
    assert state.memory[-1]["kind"] == "auth_context_evidence_auto_bound"


def test_claim_without_an_existing_obligation_materializes_one() -> None:
    state = _state(obligations={})

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "claim_id": "claim-auto-materialize",
                    "claim": "The generated endpoint returns attacker-controlled content.",
                    "claim_class": "content_spoofing",
                    "target": "http://target.test/generated",
                    "method": "GET",
                    "evidence_refs": ["ev-generated"],
                    "report_fields": {
                        "title": "Generated endpoint content spoofing",
                        "description": "The generated endpoint returned the attacker marker.",
                        "risk_level": "medium",
                        "impact": "The response can be influenced by an attacker.",
                        "poc": "GET /generated with the marker.",
                        "remediation": "Validate and encode generated content.",
                    },
                }
            ],
        },
    )

    assert condition == "submit_claims"
    obligation_id = updated.claim_submissions[0]["obligation_id"]
    assert obligation_id in updated.obligations
    assert updated.obligations[obligation_id]["claim_class"] == "content_spoofing"
    assert updated.obligations[obligation_id]["target"] == "http://target.test/generated"


def test_duplicate_claims_in_one_batch_are_merged_not_repaired() -> None:
    state = _state(
        obligations={
            "obligation:duplicate": {
                "id": "obligation:duplicate",
                "claim_class": "target_specific_abuse",
                "claim_kind": "testing",
                "target": "http://target.test/input",
                "status": "testing",
            }
        }
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:duplicate",
                    "evidence_refs": ["ev-one"],
                },
                {
                    "obligation_id": "obligation:duplicate",
                    "evidence_refs": ["ev-two"],
                },
            ],
        },
    )

    assert condition == "submit_claims"
    assert len(updated.claim_submissions) == 1
    assert updated.claim_submissions[0]["evidence_refs"] == ["ev-one", "ev-two"]
    assert any(
        row.get("kind") == "duplicate_claim_submission_merged"
        for row in updated.memory
    )


def test_refutation_claim_accepts_target_bound_control_evidence() -> None:
    state = _state(
        obligations={
            "obligation:refute-xss": {
                "id": "obligation:refute-xss",
                "claim_class": "xss",
                "claim_kind": "testing",
                "claim": "The reflected value is not executable in a browser.",
                "target": "http://target.test/search",
                "method": "GET",
                "parameter": "q",
                "status": "testing",
            }
        },
        evidence_facts=[
            {
                "kind": "http_response",
                "target": "http://target.test/search",
                "evidence_refs": ["ev-control"],
            }
        ],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:refute-xss",
                    "claim_goal": "refute",
                    "evidence_refs": ["ev-control"],
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["claim_goal"] == "refute"


def test_semantically_duplicate_claim_is_merged_without_another_judge() -> None:
    state = _state(
        obligations={
            "obligation:accepted-auth": {
                "id": "obligation:accepted-auth",
                "claim_class": "auth",
                "claim_kind": "finding",
                "target": "http://target.test/login.php",
                "method": "POST",
                "parameter": "username,password,user_token",
                "status": "accepted",
                "evidence_refs": ["ev-auth-1"],
            },
            "obligation:duplicate-auth": {
                "id": "obligation:duplicate-auth",
                "claim_class": "auth",
                "claim_kind": "finding",
                "target": "http://target.test/login.php",
                "method": "POST",
                "parameter": "user_token,password,username",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-auth-2"],
            },
        }
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:duplicate-auth",
                    "evidence_refs": ["ev-auth-2"],
                }
            ],
        },
    )

    assert condition == ""
    assert updated.claim_submissions == []
    assert updated.obligations["obligation:accepted-auth"]["evidence_refs"] == [
        "ev-auth-1",
        "ev-auth-2",
    ]
    duplicate = updated.obligations["obligation:duplicate-auth"]
    assert duplicate["status"] == "not_attempted"
    assert duplicate["duplicate_of"] == "obligation:accepted-auth"
    assert any(row.get("kind") == "duplicate_claim_merged" for row in updated.memory)


def test_terminal_refutation_is_not_rewritten_by_surface_duplicate_dedup(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "netsec_agent_framework.host_target_loop._missing_claim_lane_evidence",
        lambda *_args, **_kwargs: (),
    )
    state = _state(
        obligations={
            "obligation:accepted-config": {
                "id": "obligation:accepted-config",
                "claim_class": "info_disclosure",
                "claim_kind": "finding",
                "claim": "The config directory is listable.",
                "target": "http://target.test/config",
                "method": "GET",
                "status": "accepted",
                "evidence_refs": ["ev-listing"],
            },
            "obligation:refuted-backup": {
                "id": "obligation:refuted-backup",
                "claim_class": "info_disclosure",
                "claim_kind": "finding",
                "claim": "The backup file exposes source credentials.",
                "target": "http://target.test/config/config.inc.php.bak",
                "method": "GET",
                "status": "refuted",
                "evidence_refs": ["ev-backup"],
                "reason": "The response was a generic error page.",
            },
        }
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:refuted-backup",
                    "claim_class": "info_disclosure",
                    "claim": "The backup file exposes source credentials.",
                    "target": "http://target.test/config/config.inc.php.bak",
                    "method": "GET",
                    "evidence_refs": ["ev-backup"],
                    "report_fields": {
                        "title": "Backup source disclosure",
                        "description": "A backup source file may expose credentials.",
                        "risk_level": "medium",
                        "impact": "Potential configuration disclosure.",
                        "poc": "GET the cited backup artifact and compare the response.",
                        "remediation": "Remove backup files from the web root.",
                    },
                }
            ],
        },
    )

    assert updated.obligations["obligation:refuted-backup"]["status"] == "refuted"
    assert not any(
        row.get("kind") == "duplicate_claim_merged"
        and row.get("duplicate_obligation_id") == "obligation:refuted-backup"
        for row in updated.memory
    )


def test_claim_revision_exhaustion_preserves_a_terminal_source_obligation() -> None:
    source_obligation = {
        "id": "obligation:source-config",
        "claim_class": "info_disclosure",
        "claim_kind": "finding",
        "claim": "The backup file exposes source credentials.",
        "target": "http://target.test/config/config.inc.php.bak",
        "method": "GET",
        "status": "refuted",
        "evidence_refs": ["ev-backup"],
    }
    state = _state(obligations={source_obligation["id"]: source_obligation})
    verdict = {
        "supported_core": "The configured database host is localhost.",
        "missing": ["No source credentials were recovered."],
        "evidence_refs": ["ev-backup"],
    }

    _record_claim_revision_requirement(
        state,
        source_obligation,
        status="refuted",
        verdict=verdict,
    )
    revision = next(
        row
        for row in state.obligations.values()
        if row.get("revision_required") is True
    )
    revision_id = str(revision["id"])
    state.obligations[revision_id] = {
        **state.obligations[revision_id],
        "status": "testing",
        "retry_open": False,
    }

    _record_claim_revision_requirement(
        state,
        source_obligation,
        status="refuted",
        verdict=verdict,
    )

    assert state.obligations[source_obligation["id"]]["status"] == "refuted"
    assert state.obligations[revision_id]["status"] == "not_attempted"
    assert any(
        row.get("kind") == "terminal_claim_source_preserved"
        and row.get("obligation_id") == source_obligation["id"]
        for row in state.memory
    )


def test_claim_revision_feedback_does_not_revive_a_terminal_revision() -> None:
    source_obligation = {
        "id": "obligation:source-config",
        "claim_class": "info_disclosure",
        "claim_kind": "finding",
        "claim": "The backup file exposes source credentials.",
        "target": "http://target.test/config/config.inc.php.bak",
        "method": "GET",
        "status": "refuted",
        "evidence_refs": ["ev-backup"],
    }
    state = _state(obligations={source_obligation["id"]: source_obligation})
    verdict = {
        "supported_core": "The configured database host is localhost.",
        "missing": ["No source credentials were recovered."],
        "evidence_refs": ["ev-backup"],
    }
    _record_claim_revision_requirement(
        state,
        source_obligation,
        status="refuted",
        verdict=verdict,
    )
    revision = next(
        row
        for row in state.obligations.values()
        if row.get("revision_required") is True
    )
    revision_id = str(revision["id"])
    state.obligations[revision_id] = {
        **state.obligations[revision_id],
        "status": "refuted",
        "retry_open": False,
    }

    _record_claim_revision_requirement(
        state,
        source_obligation,
        status="refuted",
        verdict=verdict,
    )

    assert state.obligations[revision_id]["status"] == "refuted"


def test_accepted_revision_does_not_rewrite_a_terminal_broad_source() -> None:
    source_obligation = {
        "id": "obligation:source-config",
        "claim_class": "info_disclosure",
        "claim_kind": "finding",
        "claim": "The backup file exposes database credentials.",
        "target": "http://target.test/config/config.inc.php.bak",
        "method": "GET",
        "status": "refuted",
        "evidence_refs": ["ev-backup"],
    }
    state = _state(obligations={source_obligation["id"]: source_obligation})
    verdict = {
        "supported_core": "The configured database host is localhost.",
        "missing": ["No database credentials were recovered."],
        "evidence_refs": ["ev-backup"],
    }
    _record_claim_revision_requirement(
        state,
        source_obligation,
        status="refuted",
        verdict=verdict,
    )
    revision = next(
        row
        for row in state.obligations.values()
        if row.get("revision_required") is True
    )
    revision_id = str(revision["id"])
    state.obligations[revision_id] = {
        **state.obligations[revision_id],
        "status": "testing",
        "retry_open": False,
    }

    _record_claim_revision_requirement(
        state,
        {
            **source_obligation,
            "id": "obligation:accepted-config",
            "claim": "The backup file exposes the configured database host.",
            "status": "accepted",
            "source_obligation_id": source_obligation["id"],
        },
        status="accepted",
        verdict={
            "supported_core": "The backup file contains the configured database host.",
            "evidence_refs": ["ev-backup"],
        },
    )

    assert state.obligations[source_obligation["id"]]["status"] == "refuted"
    assert state.obligations[revision_id]["status"] == "not_attempted"
    assert any(
        row.get("kind") == "terminal_claim_source_preserved"
        and row.get("obligation_id") == source_obligation["id"]
        for row in state.memory
    )


def test_claim_method_and_parameter_follow_unambiguous_observed_inputs() -> None:
    target = "http://target.test/exec"
    state = _state(
        input_points=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "body_form",
                "name": "ip",
            }
        ],
        evidence_facts=[
            {
                "kind": "command_output",
                "target": target,
                "method": "POST",
                "summary": "uid=33(www-data)",
                "evidence_refs": ["ev-cmdi"],
            }
        ],
        hypotheses=[
            {
                "id": "hyp-cmdi",
                "claim": "The ip field reaches a shell command.",
                "claim_class": "command_injection",
                "target": target,
                "status": "hypothesis",
            }
        ],
        obligations={
            "obligation:hypothesis:hyp-cmdi": {
                "id": "obligation:hypothesis:hyp-cmdi",
                "source_hypothesis_id": "hyp-cmdi",
                "claim_class": "command_injection",
                "target": target,
                "method": "GET",
                "parameter": "",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-cmdi"],
            }
        },
    )
    claim = {
        "obligation_id": "obligation:hypothesis:hyp-cmdi",
        "target": target,
        "method": "GET",
        "parameter": "",
        "claim_class": "command_injection",
        "claim": "The ip field executes a shell command.",
        "evidence_refs": ["ev-cmdi"],
        "report_fields": {
            "title": "OS command injection",
            "description": "The ip field reaches a shell.",
            "risk_level": "critical",
            "impact": "Commands run as the web user.",
            "poc": "POST ip=127.0.0.1;id",
            "remediation": "Use a fixed command and validated address.",
        },
    }

    assert _observed_claim_subject(state, claim) == ("POST", "ip")
    updated, _condition = validate_agent_decision_turn(
        state,
        {"decision": "submit_claims", "claim_submissions": [claim]},
    )

    assert updated.claim_submissions[0]["method"] == "POST"
    assert updated.claim_submissions[0]["parameter"] == "ip"
    obligation = updated.obligations["obligation:hypothesis:hyp-cmdi"]
    assert obligation["method"] == "POST"
    assert obligation["parameter"] == "ip"
    assert updated.hypotheses[0]["method"] == "POST"
    assert updated.hypotheses[0]["parameter"] == "ip"


def test_claim_subject_inference_does_not_rewrite_an_explicit_other_method() -> None:
    target = "http://target.test/action"
    state = _state(
        input_points=[
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "id",
            }
        ]
    )
    claim = {
        "target": target,
        "method": "DELETE",
        "parameter": "resource",
        "claim_class": "xss",
        "report_fields": {"poc": "GET " + target},
    }

    assert _observed_claim_subject(state, claim) == ("", "")


def test_claim_subject_inference_does_not_join_multiple_parameters() -> None:
    target = "http://target.test/comment"
    state = _state(
        input_points=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "body_form",
                "name": name,
            }
            for name in ("author", "message")
        ]
    )
    claim = {
        "target": target,
        "method": "POST",
        "parameter": "",
        "claim_class": "xss",
        "report_fields": {"poc": "POST " + target},
    }

    assert _observed_claim_subject(state, claim) == ("POST", "")


def test_evidence_opportunity_can_materialize_a_judge_ready_claim() -> None:
    target = "http://target.test/js"
    state = _state(
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "summary": "browser marker executed",
                "evidence_refs": ["ev-browser"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-browser",
                "target": target,
                "method": "POST",
                "parameter": "phrase",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
            }
        ]
    )
    claim = {
        "obligation_id": "opportunity:browser",
        "target": target,
        "claim_class": "xss",
        "claim": "The phrase field executes in the target browser context.",
        "evidence_refs": ["ev-browser"],
        "report_fields": {
            "title": "Client-side code execution",
            "description": "The observed browser sink executed the submitted marker.",
            "risk_level": "high",
            "impact": "Target-origin script execution.",
            "poc": "POST phrase=<marker assertion>",
            "remediation": "Encode the value for its output context.",
        },
    }

    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "submit_claims", "claim_submissions": [claim]},
    )

    assert condition == "submit_claims"
    submitted = updated.claim_submissions[0]
    assert submitted["method"] == "POST"
    assert submitted["parameter"] == "phrase"
    assert submitted["source_opportunity_id"] == "evidence-opportunity-browser"
    obligation = updated.obligations[submitted["obligation_id"]]
    assert obligation["claim_class"] == "xss"
    assert obligation["status"] in {"ready_for_claim", "testing"}
    assert obligation["evidence_refs"] == ["ev-browser"]


def test_evidence_opportunity_claim_rejects_unbound_evidence() -> None:
    state = _state(
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-browser",
                "target": "http://target.test/js",
                "method": "POST",
                "parameter": "phrase",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
            }
        ]
    )

    with pytest.raises(ValueError, match="claim_evidence_opportunity_mismatch") as exc:
        validate_agent_decision_turn(
            state,
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "opportunity:evidence-opportunity-browser",
                        "target": "http://target.test/js",
                        "claim_class": "xss",
                        "claim": "The phrase field executes a marker.",
                        "evidence_refs": ["ev-other"],
                        "report_fields": {},
                    }
                ],
            },
        )
    assert "expected=ev-browser" in str(exc.value)
    assert "submitted=ev-other" in str(exc.value)


def test_new_lane_valid_evidence_can_upgrade_an_existing_opportunity() -> None:
    target = "http://target.test/config.inc.php.bak"
    state = _state(
        evidence_facts=[
            {
                "kind": "content_readback",
                "target": target,
                "summary": "configuration source was read back",
                "evidence_refs": ["ev-readback-new"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-config-source",
                "target": target,
                "method": "GET",
                "parameter": "",
                "fact_kinds": ["http_differential"],
                "evidence_refs": ["ev-differential-old"],
                "suggested_claim_classes": ["info_disclosure"],
            }
        ],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "opportunity:evidence-opportunity-config-source",
                    "target": target,
                    "method": "GET",
                    "claim_class": "info_disclosure",
                    "claim": "The configuration backup is served as readable source.",
                    "evidence_refs": ["ev-readback-new"],
                    "report_fields": {
                        "title": "Configuration source disclosure",
                        "description": "The backup path returned readable configuration source.",
                        "risk_level": "medium",
                        "impact": "Database configuration can be disclosed.",
                        "poc": "GET /config/config.inc.php.bak",
                        "remediation": "Remove backups outside the web root.",
                    },
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["source_opportunity_id"] == (
        "evidence-opportunity-config-source"
    )
    opportunity = next(
        row
        for row in updated.evidence_opportunities
        if row["opportunity_id"] == "evidence-opportunity-config-source"
    )
    assert "ev-readback-new" in opportunity["evidence_refs"]


def test_new_target_evidence_with_wrong_lane_reports_the_lane_gap() -> None:
    target = "http://target.test/xss_s"
    state = _state(
        evidence_facts=[
            {
                "kind": "http_differential",
                "target": target,
                "summary": "control and payload responses differ",
                "evidence_refs": ["ev-differential-new"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-stored-xss",
                "target": target,
                "method": "POST",
                "parameter": "message",
                "fact_kinds": ["html_execution_sink"],
                "evidence_refs": ["ev-reflection-old"],
                "suggested_claim_classes": ["xss"],
            }
        ],
    )

    with pytest.raises(ValueError, match="claim_lane_evidence_missing"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "opportunity:evidence-opportunity-stored-xss",
                        "target": target,
                        "method": "POST",
                        "parameter": "message",
                        "claim_class": "xss",
                        "claim": "A marker executes in the browser.",
                        "evidence_refs": ["ev-differential-new"],
                    }
                ],
            },
        )


def test_claim_binding_error_becomes_a_targeted_submit_repair() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-browser",
                "target": "http://target.test/js",
                "method": "POST",
                "parameter": "phrase",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
            }
        ]
    )

    updated = runner._model_contract_repair_state(
        state,
        {},
        ValueError(
            "claim_evidence_opportunity_mismatch:"
            "evidence-opportunity-browser:claim_evidence_is_not_bound:"
            "expected=ev-browser:submitted=ev-other"
        ),
    )

    assert updated.budget["contract_repair_without_tools"] is True
    assert updated.budget["claim_submit_repair_active"] is True
    assert updated.budget["claim_submit_repair_opportunity_ids"] == [
        "evidence-opportunity-browser"
    ]


def test_deferred_claim_does_not_poison_surface_dedupe_for_a_valid_sibling() -> None:
    target = "http://target.test/xss_s"
    state = _state(
        evidence_facts=[
            {
                "kind": "http_differential",
                "target": target,
                "evidence_refs": ["ev-storage-diff"],
            },
            {
                "kind": "browser_execution",
                "target": target,
                "evidence_refs": ["ev-browser"],
            },
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-storage-diff",
                "target": target,
                "method": "POST",
                "parameter": "txtName",
                "fact_kinds": ["http_differential"],
                "evidence_refs": ["ev-storage-diff"],
                "suggested_claim_classes": [],
            },
            {
                "opportunity_id": "evidence-opportunity-browser",
                "target": target,
                "method": "GET",
                "parameter": "",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
            },
        ],
    )
    report_fields = {
        "title": "Stored cross-site scripting",
        "description": "Stored guestbook content executes in the target origin.",
        "risk_level": "high",
        "impact": "An authenticated viewer executes attacker-controlled JavaScript.",
        "poc": "Open the stored guestbook page and observe the marker execute.",
        "remediation": "Encode stored content for the HTML output context.",
    }

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "opportunity:evidence-opportunity-storage-diff",
                    "target": target,
                    "method": "POST",
                    "parameter": "txtName",
                    "claim_class": "xss",
                    "claim": "The guestbook stores an unencoded value.",
                    "evidence_refs": ["ev-storage-diff"],
                    "report_fields": report_fields,
                },
                {
                    "obligation_id": "opportunity:evidence-opportunity-browser",
                    "target": target,
                    "method": "GET",
                    "parameter": "",
                    "claim_class": "xss",
                    "claim": "Stored guestbook content executes in the browser.",
                    "evidence_refs": ["ev-browser"],
                    "report_fields": report_fields,
                },
            ],
        },
    )

    assert len(updated.claim_submissions) == 1
    assert updated.claim_submissions[0]["evidence_refs"] == ["ev-browser"]
    assert updated.claim_submissions[0]["source_opportunity_id"] == (
        "evidence-opportunity-browser"
    )
    assert any(
        row.get("kind") == "claim_deferred_for_missing_proof_lane"
        for row in updated.memory
    )
    assert len(updated.deferred_claim_drafts) == 1
    deferred = updated.deferred_claim_drafts[0]
    assert deferred["claim_class"] == "xss"
    assert deferred["method"] == "POST"
    assert deferred["parameter"] == "txtName"
    assert deferred["reason"] == (
        "claim_evidence_transport_method_mismatch;required_method=POST"
    )


def test_upload_claim_requires_acceptance_and_independent_readback() -> None:
    state = _state(
        evidence_facts=[
            {
                "kind": "upload_acceptance",
                "target": "http://target.test/upload",
                "method": "POST",
                "evidence_refs": ["ev-upload"],
            }
        ],
        obligations={
            "obligation:upload": {
                "id": "obligation:upload",
                "claim_class": "file_upload",
                "class": "file_upload",
                "claim_kind": "finding",
                "target": "http://target.test/upload",
                "method": "POST",
                "parameter": "file",
                "status": "testing",
            }
        },
    )
    claim = {
        "obligation_id": "obligation:upload",
        "claim_class": "file_upload",
        "target": "http://target.test/upload",
        "method": "POST",
        "parameter": "file",
        "evidence_refs": ["ev-upload"],
        "report_fields": {
            "title": "File upload execution",
            "description": "The target accepted and independently served an attacker file.",
            "risk_level": "high",
            "impact": "The uploaded server-side file was available for execution.",
            "poc": "POST a marker file and GET its returned location.",
            "remediation": "Reject executable uploads and serve user content outside the web root.",
        },
    }

    with pytest.raises(ValueError, match="file_upload_requires_acceptance"):
        validate_agent_decision_turn(
            state,
            {"decision": "submit_claims", "claim_submissions": [claim]},
        )

    state.evidence_facts.extend(
        (
            {
                "kind": "upload_readback",
                "target": "http://target.test/upload",
                "method": "POST",
                "evidence_refs": ["ev-upload"],
            },
        )
    )
    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "submit_claims", "claim_submissions": [claim]},
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["obligation_id"] == "obligation:upload"
    assert not any(
        row.get("kind") == "upload_cleanup_verified"
        for row in updated.evidence_facts
    )


def test_local_shell_multipart_is_recorded_but_requires_structured_verification() -> None:
    state = _state(obligations={})
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "local_shell_command",
            "status": "success",
            "request_arguments": {
                "command": (
                    "curl -F uploaded=@probe.php "
                    "http://target.test/upload.php"
                )
            },
            "payload": {
                "stdout": (
                    "--- CHANGE\nuploaded successfully uploaded!\n"
                    "--- READBACK\nGET /uploads/probe.php => 200 marker\n"
                    "--- ROLLBACK\nrollback complete\n"
                    "--- VERIFY ROLLBACK\npost_rollback_code=404\n"
                )
            },
        },
    )

    assert len(state.durable_mutations) == 1
    assert state.durable_mutations[0]["tool_id"] == "local_shell_command"
    assert state.durable_mutations[0]["cleanup_status"] == "unresolved"
    assert settlement_reading(state)["complete"] is False


def test_verified_cleanup_removes_disposable_endpoint_from_coverage_debt() -> None:
    state = _state(
        obligations={},
        discovered_endpoints=[
            {
                "endpoint": "http://target.test/uploads/probe.php",
                "method": "GET",
            }
        ],
    )
    _record_durable_mutation_outcome(
        state,
        {
            "tool_id": "http_state_change_workflow",
            "status": "success",
            "request_arguments": {
                "baseline": {"url": "http://target.test/uploads/probe.php"},
                "change": {"url": "http://target.test/upload.php"},
                "readback": {"url": "http://target.test/uploads/probe.php"},
                "rollback": {"url": "http://target.test/uploads/probe.php"},
            },
            "payload": {
                "baseline": {"status_code": 404},
                "readback": {"status_code": 404},
                "restored_to_baseline": True,
                "change_verified": True,
                "readback_verified": True,
                "rollback_verified": True,
                "rollback_semantic_assertion_present": True,
                "readback_semantic_assertion_present": True,
            },
        },
    )

    assert state.durable_mutations[0]["cleanup_status"] == "verified"
    assert "http://target.test/uploads/probe.php" in state.durable_mutations[0][
        "endpoints"
    ]
    assert unvisited_surface_endpoints(state) == []


def test_two_transport_failure_batches_close_target_obligations() -> None:
    state = _state(
        target="http://target.test:19100/",
        obligations={
            "obligation:blind": {
                "id": "obligation:blind",
                "status": "needs_evidence",
                "target": "http://target.test:19100/blind",
                "claim_class": "sqli",
            }
        },
    )
    failure = {
        "tool_id": "curl_http_probe",
        "status": "failed",
        "request_arguments": {"url": "http://target.test:19100/blind?id=1"},
        "error": "curl: (28) Operation timed out with 0 bytes received",
        "call_id": "call-1",
    }

    assert _record_target_reachability_outcomes(state, (failure,)) is False
    assert state.budget["target_unreachable_streak"] == 1

    assert _record_target_reachability_outcomes(
        state,
        ({**failure, "call_id": "call-2"},),
    )
    assert state.budget["target_unreachable"]["consecutive_failed_batches"] == 2
    assert state.obligations["obligation:blind"]["status"] == "not_attempted"
    assert "target_unreachable" in state.obligations["obligation:blind"]["missing"]
    assert state.budget["target_unreachable"]["blocked_obligation_ids"] == [
        "obligation:blind"
    ]


def test_browser_selector_timeout_is_not_target_unreachable() -> None:
    target = "http://target.test/vulnerabilities/xss_s/"
    state = _state(
        target=target,
        obligations={
            "obligation:stored-xss": {
                "id": "obligation:stored-xss",
                "status": "needs_evidence",
                "target": target,
                "claim_class": "xss",
            }
        },
    )
    selector_failure = {
        "tool_id": "browser_verify",
        "status": "failed",
        "request_arguments": {"url": target},
        "summary": "browser_verify failed: timeout",
        "payload": {"failure_stage": "browser_action"},
        "call_id": "browser-selector-1",
    }

    assert _record_target_reachability_outcomes(state, (selector_failure,)) is False
    assert _record_target_reachability_outcomes(
        state,
        ({**selector_failure, "call_id": "browser-selector-2"},),
    ) is False
    assert "target_unreachable" not in state.budget
    assert state.obligations["obligation:stored-xss"]["status"] == "needs_evidence"


def test_browser_navigation_network_error_still_counts_as_unreachable() -> None:
    target = "http://target.test/vulnerabilities/xss_s/"
    state = _state(
        target=target,
        obligations={
            "obligation:stored-xss": {
                "id": "obligation:stored-xss",
                "status": "needs_evidence",
                "target": target,
                "claim_class": "xss",
            }
        },
    )
    network_failure = {
        "tool_id": "browser_verify",
        "status": "failed",
        "request_arguments": {"url": target},
        "summary": "browser_verify failed: timeout",
        "payload": {"failure_stage": "browser_navigation"},
        "call_id": "browser-network-1",
    }

    assert _record_target_reachability_outcomes(state, (network_failure,)) is False
    assert _record_target_reachability_outcomes(
        state,
        ({**network_failure, "call_id": "browser-network-2"},),
    ) is True
    assert state.budget["target_unreachable"]["consecutive_failed_batches"] == 2


def test_browser_failure_repair_facts_reach_the_model_and_block_repeat_shape() -> None:
    repair_facts = {
        "schema_version": "netsec.browser_action_repair/1",
        "failure_stage": "browser_action",
        "failed_action_kind": "fill",
        "failed_selector": "[name='txtname']",
        "requested_field_name": "txtname",
        "available_fields": [
            {
                "name": "txtName",
                "type": "text",
                "selector": '[name="txtName" i]',
            }
        ],
        "suggested_selectors": ['[name="txtName" i]'],
        "instruction": "Use an exact available field selector.",
    }
    prior_arguments = {
        "url": "http://target.test/xss_s",
        "script": {
            "actions": [
                {"kind": "fill", "selector": "[name='txtname']", "value": "FIRST"},
                {"kind": "click", "selector": "input[type=submit]"},
            ]
        },
    }
    state = _state(obligations={})
    _record_tool_repair_facts(
        state,
        (
            {
                "tool_id": "browser_verify",
                "status": "failed",
                "request_arguments": prior_arguments,
                "payload": {"repair_facts": repair_facts},
                "summary": "Page.fill timeout",
                "turn_index": 5,
            },
        ),
    )

    tool_message = _tool_transcript_message(
        {
            "tool_id": "browser_verify",
            "status": "failed",
            "request_arguments": prior_arguments,
            "payload": {"repair_facts": repair_facts},
            "summary": "Page.fill timeout",
        }
    )
    assert json.loads(tool_message["content"])["repair_facts"] == repair_facts

    repeat_turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "call_id": "repeat-failed-browser",
                "tool_id": "browser_verify",
                "arguments": {
                    "url": "http://target.test/xss_s",
                    "script": {
                        "actions": [
                            {
                                "kind": "fill",
                                "selector": "[name='txtname']",
                                "value": "CHANGED-MARKER",
                            },
                            {
                                "kind": "click",
                                "selector": "input[type=submit]",
                            },
                        ]
                    },
                },
            }
        ],
    }
    blocked, condition = validate_agent_decision_turn(state, repeat_turn)

    assert condition == ""
    assert blocked.pending_tool_calls == []
    breaker = next(
        json.loads(row["content"])
        for row in reversed(blocked.transcript)
        if row.get("role") == "user"
        and json.loads(row["content"]).get("kind") == "model_action_loop_breaker"
    )
    assert breaker["repair_facts"]["suggested_selectors"] == [
        '[name="txtName" i]'
    ]


def test_browser_failure_shape_is_stable_across_payload_marker_changes() -> None:
    first = {
        "url": "http://target.test/xss_s",
        "script": {
            "actions": [
                {"kind": "fill", "selector": "[name='txtname']", "value": "ONE"},
                {"kind": "click", "selector": "input[type=submit]"},
            ]
        },
    }
    second = {
        **first,
        "script": {
            "actions": [
                {"kind": "fill", "selector": "[name='txtname']", "value": "TWO"},
                {"kind": "click", "selector": "input[type=submit]"},
            ]
        },
    }

    assert _tool_failure_action_key("browser_verify", first) == (
        _tool_failure_action_key("browser_verify", second)
    )


def test_state_change_failure_shape_ignores_marker_but_detects_structural_repairs() -> None:
    first = {
        "baseline": {"url": "http://target.test/guestbook", "assert_contains": ["txtname"]},
        "change": {
            "url": "http://target.test/guestbook",
            "method": "POST",
            "body_type": "form",
            "body": {"txtname": "ONE", "mtxMessage": "ONE"},
            "assert_contains": ["ONE"],
        },
        "rollback": {
            "url": "http://target.test/guestbook",
            "method": "POST",
            "body_type": "form",
            "body": {"btnClear": "Clear"},
        },
        "readback": {"url": "http://target.test/guestbook", "assert_not_contains": ["ONE"]},
    }
    marker_only_change = {
        **first,
        "change": {
            **first["change"],
            "body": {"txtname": "TWO", "mtxMessage": "TWO"},
            "assert_contains": ["TWO"],
        },
        "readback": {
            **first["readback"],
            "assert_not_contains": ["TWO"],
        },
    }
    field_repair = {
        **first,
        "baseline": {
            **first["baseline"],
            "assert_contains": ["txtName"],
        },
        "change": {
            **first["change"],
            "body": {"txtName": "ONE", "mtxMessage": "ONE"},
        },
    }
    status_repair = {
        **first,
        "change": {**first["change"], "assert_status": [200]},
    }

    base_key = _tool_failure_action_key("http_state_change_workflow", first)
    assert _tool_failure_action_key(
        "http_state_change_workflow", marker_only_change
    ) == base_key
    assert _tool_failure_action_key(
        "http_state_change_workflow", field_repair
    ) != base_key
    assert _tool_failure_action_key(
        "http_state_change_workflow", status_repair
    ) != base_key


def test_repeated_browser_payload_misses_switch_away_from_the_same_sink() -> None:
    target = "http://" + "target.test/xss_d"
    state = _state(obligations={})

    def result(marker: str) -> dict:
        return {
            "tool_id": "browser_verify",
            "status": "success",
            "request_arguments": {"url": target + "?default=" + marker},
            "payload": {
                "execution_observed": False,
                "final_url": target + "?default=%3C%2Foption%3E%3Csvg%20onload%3D...",
                "text_sample": "<%2Foption><svg onload%3D...>",
                "evaluations": [{
                    "kind": "expect",
                    "script": f"document.title === '{marker}'",
                    "satisfied": False,
                }],
                "execution_assertions": [],
            },
        }

    _record_browser_no_effect_attempts(state, (result("MARK1"),))
    _record_browser_no_effect_attempts(state, (result("MARK2"),))

    reminder = next(
        json.loads(row["content"])
        for row in state.transcript
        if json.loads(row["content"]).get("kind") == "browser_execution_reflexion_required"
    )
    assert reminder["attempt_count"] == 1
    assert reminder["encoded_reserved_syntax_detected"] is True
    assert "only the marker" in reminder["instruction"]
    assert "decodeURI" in reminder["instruction"]
    assert "mandatory proof surface" in reminder["instruction"]


def test_encoded_reserved_syntax_triggers_browser_reflexion_after_one_attempt() -> None:
    target = "http://" + "target.test/xss_d"
    state = _state(obligations={})
    result = {
        "tool_id": "browser_verify",
        "status": "success",
        "request_arguments": {"url": target + "?default=ENCODED"},
        "payload": {
            "execution_observed": False,
            "final_url": target + "?default=%3C%2Foption%3E%3Csvg%20onload%3D...",
            "text_sample": "<%2Foption><svg onload%3D...>",
            "evaluations": [{
                "kind": "expect",
                "script": "document.title === 'ENCODED'",
                "satisfied": False,
            }],
        },
    }

    _record_browser_no_effect_attempts(state, (result,))

    reminder = next(
        json.loads(row["content"])
        for row in state.transcript
        if json.loads(row["content"]).get("kind")
        == "browser_execution_reflexion_required"
    )
    assert reminder["attempt_count"] == 1
    assert reminder["encoded_reserved_syntax_detected"] is True
    assert "decodeURI" in reminder["instruction"]


def test_action_reflexion_is_tail_only_and_clears_after_a_successful_repair() -> None:
    state = _state(obligations={}, turn_index=10)
    assembler = HostTargetPromptAssembler()
    before = assembler(state)
    repair_facts = {
        "failure_stage": "browser_action",
        "failed_action_kind": "fill",
        "failed_selector": "[name='txtname']",
        "suggested_selectors": ['[name="txtName" i]'],
    }
    failure = {
        "tool_id": "browser_verify",
        "status": "failed",
        "turn_index": 10,
        "request_arguments": {
            "url": "http://target.test/xss_s",
            "script": {
                "actions": [
                    {"kind": "fill", "selector": "[name='txtname']", "value": "ONE"},
                    {"kind": "click", "selector": "input[type=submit]"},
                ]
            },
        },
        "payload": {"repair_facts": repair_facts},
        "summary": "Page.fill timeout",
    }

    _record_tool_repair_facts(state, (failure,))
    _append_action_reflexion_checkpoint(state, (failure,))
    after = assembler(state)

    assert before.messages[:2] == after.messages[:2]
    assert before.segment_metrics["system_sha"] == after.segment_metrics["system_sha"]
    assert before.segment_metrics["scope_sha"] == after.segment_metrics["scope_sha"]
    after_context = json.loads(after.context_message["content"])
    assert after_context["budget"]["active_action_reflexion"][
        "repair_facts"
    ]["suggested_selectors"] == ['[name="txtName" i]']
    reflexion = json.loads(state.transcript[-1]["content"])
    assert reflexion["kind"] == "action_reflexion_required"
    assert reflexion["repair_facts"]["suggested_selectors"] == [
        '[name="txtName" i]'
    ]
    assert state.budget["active_action_reflexion"]["attempt_count"] == 1

    repaired_result = {
        "tool_id": "browser_verify",
        "status": "success",
        "turn_index": 11,
        "request_arguments": {
            "url": "http://target.test/xss_s",
            "script": {
                "actions": [
                    {
                        "kind": "fill",
                        "selector": '[name="txtName" i]',
                        "value": "REPAIRED",
                    },
                    {"kind": "click", "selector": "input[type=submit]"},
                ]
            },
        },
        "summary": "browser action completed",
    }
    failure_key = _tool_failure_action_key(
        "browser_verify", failure["request_arguments"]
    )
    assert failure_key in state.budget["tool_repair_facts"]
    _record_tool_repair_facts(state, (repaired_result,))
    _append_action_reflexion_checkpoint(state, (repaired_result,))

    assert "active_action_reflexion" not in state.budget
    assert failure_key not in state.budget["tool_repair_facts"]
    assert state.memory[-1]["kind"] == "action_reflexion_resolved"
    assert sum(
        json.loads(row["content"]).get("kind") == "action_reflexion_required"
        for row in state.transcript
        if row.get("role") == "user"
    ) == 1


def test_invalid_tool_arguments_create_a_generic_reflexion_fact() -> None:
    state = _state(obligations={}, turn_index=12)
    failure = {
        "tool_id": "http_state_change_workflow",
        "status": "invalid_arguments",
        "turn_index": 12,
        "request_arguments": {"baseline": "not-an-object"},
        "payload": {
            "error": "tool_arguments_invalid",
            "missing": ["change", "rollback", "readback"],
            "available_request_fields": ["baseline", "change", "readback", "rollback"],
        },
        "summary": "tool_arguments_invalid: missing=change,rollback,readback",
    }

    _record_tool_repair_facts(state, (failure,))
    _append_action_reflexion_checkpoint(state, (failure,))

    reflexion = json.loads(state.transcript[-1]["content"])
    assert reflexion["kind"] == "action_reflexion_required"
    assert reflexion["repair_facts"]["failure_stage"] == "tool_arguments"
    assert reflexion["repair_facts"]["missing"] == [
        "change",
        "rollback",
        "readback",
    ]
    assert reflexion["repair_facts"]["available_request_fields"] == [
        "baseline",
        "change",
        "readback",
        "rollback",
    ]


def test_failed_state_change_semantic_contract_creates_structured_reflexion() -> None:
    state = _state(obligations={}, turn_index=13)
    failure = {
        "tool_id": "http_state_change_workflow",
        "status": "failed",
        "turn_index": 13,
        "request_arguments": {
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
            }
        },
        "payload": {
            "stage": "baseline",
            "repair_facts": {
                "failure_stage": "baseline",
                "failed_action_kind": "http_state_change_workflow",
                "error_type": "state_change_semantic_contract",
                "error": "assertion_failed: txtname",
                "available_form_action": "/guestbook",
                "available_form_method": "POST",
                "available_fields": [
                    {
                        "name": "txtName",
                        "type": "text",
                        "value": "",
                        "required": True,
                        "selector": 'input[name="txtName"]',
                    },
                    {
                        "name": "mtxMessage",
                        "type": "textarea",
                        "value": "",
                        "required": False,
                        "selector": 'textarea[name="mtxMessage"]',
                    },
                ],
                "expected_change_status": [302],
                "actual_change_status": 200,
            },
        },
        "summary": "State-change workflow stopped at baseline",
    }

    _record_tool_repair_facts(state, (failure,))
    _append_action_reflexion_checkpoint(state, (failure,))

    reflexion = json.loads(state.transcript[-1]["content"])
    repair = reflexion["repair_facts"]
    assert reflexion["kind"] == "action_reflexion_required"
    assert repair["failure_stage"] == "baseline"
    assert repair["available_form_action"] == "/guestbook"
    assert repair["available_form_method"] == "POST"
    assert repair["available_fields"][0]["name"] == "txtName"
    assert repair["available_fields"][0]["required"] is True
    assert repair["expected_change_status"] == [302]
    assert repair["actual_change_status"] == 200


def test_reflexion_reminder_is_appended_after_the_tool_result_pair() -> None:
    arguments = {
        "url": "http://target.test/xss_s",
        "script": {
            "actions": [
                {"kind": "fill", "selector": "[name='txtname']", "value": "ONE"},
                {"kind": "click", "selector": "input[type=submit]"},
            ]
        },
    }
    state = _state(
        obligations={},
        pending_tool_calls=[
            {
                "call_id": "browser-failed",
                "tool_id": "browser_verify",
                "arguments": arguments,
            }
        ],
    )
    repair_facts = {
        "failure_stage": "browser_action",
        "failed_action_kind": "fill",
        "failed_selector": "[name=txtname]",
        "suggested_selectors": ['[name="txtName" i]'],
    }
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda calls, _state: tuple(
            {
                "call_id": call["call_id"],
                "tool_id": "browser_verify",
                "status": "failed",
                "request_arguments": call["arguments"],
                "payload": {"repair_facts": repair_facts},
                "summary": "Page.fill timeout",
            }
            for call in calls
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=8,
    )

    updated = HostTargetLoopState.model_validate(runner._tool_actions_node(state))

    assert updated.transcript[-2]["role"] == "tool"
    assert updated.transcript[-2]["tool_call_id"] == "browser-failed"
    assert updated.transcript[-1]["role"] == "user"
    assert json.loads(updated.transcript[-1]["content"])["kind"] == (
        "action_reflexion_required"
    )


def test_form_input_aliases_keep_the_evidence_bound_field_case() -> None:
    endpoint = "http://target.test/vulnerabilities/xss_s"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "txtName",
                "declared_type": "text",
                "source_ref": "ev-tool-form",
                "tool_id": "curl_http_probe",
            },
            {
                "endpoint": endpoint,
                "method": "POST",
                "location": "body_form",
                "name": "txtname",
            },
        ],
    )

    _merge_input_points(state, ())
    completed = _complete_applicability_identity(
        state,
        {
            "endpoint": endpoint,
            "method": "POST",
            "location": "body_form",
            "name": "txtname",
        },
    )

    assert [row["name"] for row in state.input_points] == ["txtName"]
    assert completed["name"] == "txtName"


def test_coverage_sync_collapses_case_aliases_before_frontier_projection() -> None:
    endpoint = "http://target.test/search"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": endpoint,
                "method": "GET",
                "location": "query",
                "name": "query",
                "source_ref": "ev-form",
                "tool_id": "curl_http_probe",
            },
            {
                "endpoint": endpoint,
                "method": "GET",
                "location": "query",
                "name": "Query",
            },
        ],
    )

    _synchronize_coverage_guidance(state)

    assert [row["name"] for row in state.input_points] == ["query"]
    assert state.coverage_gaps["input_point_count"] == 1
    assert state.coverage_gaps["unreviewed_unit_count"] == 1


def test_unreachable_target_forces_settlement_without_a_third_probe() -> None:
    model_turns = {"count": 0}
    executed_calls = {"count": 0}

    def model_turn(state: HostTargetLoopState):
        model_turns["count"] += 1
        if state.budget.get("target_unreachable"):
            return {
                "decision": "finish",
                "reason": "Target transport is unavailable; preserve the blocked debt.",
            }
        return {
            "decision": "execute_tools",
            "reason": "Check whether the target is alive.",
            "tool_calls": [
                {
                    "call_id": f"probe-{model_turns['count']}",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/login.php"},
                }
            ],
        }

    def execute_tools(calls, _state):
        executed_calls["count"] += len(calls)
        return tuple(
            {
                "call_id": str(call.get("call_id") or ""),
                "tool_id": "curl_http_probe",
                "status": "failed",
                "request_arguments": dict(call.get("arguments") or {}),
                "error": "curl: (28) Operation timed out with 0 bytes received",
            }
            for call in calls
        )

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=execute_tools,
        verify_claims=lambda _claims, _state: (),
        max_turns=10,
    )
    result = runner.run(_state(obligations={}, target="http://target.test/"))

    assert result.status == "budget_exhausted"
    assert result.reason == "target_unreachable"
    assert executed_calls["count"] == 2
    assert result.state.budget["target_unreachable_streak"] == 2
    assert result.state.budget["proof_budget_handoff_reason"] == "target_unreachable"
    assert result.state.budget.get("settlement_model_partial_finish") is not True
    assert result.state.budget["coverage_disposition"] == (
        "partial_after_target_unreachable"
    )
    assert result.state.phase_label == "close"


def test_control_verb_is_rejected_as_a_tool_before_execution() -> None:
    state = _state()
    with pytest.raises(ValueError, match="control_name_is_not_a_tool:decision"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "execute_tools",
                "reason": "model selected tools",
                "tool_calls": [
                    {
                        "call_id": "call-control",
                        "tool_id": "decision",
                        "arguments": {"reason": "model selected tools"},
                    }
                ],
            },
        )


def test_worker_budget_exhaustion_cannot_leave_host_state_finished() -> None:
    state = _state(obligations={}, terminal_status="finished")

    reconciled = reconcile_host_terminal_outcome(
        state,
        worker_status="budget_exhausted",
        reason="terminal_coverage_incomplete",
    )

    assert reconciled.terminal_status == "budget_exhausted"
    assert reconciled.budget["coverage_disposition"] == "partial_at_runtime_completion"
    assert reconciled.budget["exhausted_reason"] == "terminal_coverage_incomplete"
    assert reconciled.budget["completion_state_reconciled_from"] == "finished"


def test_already_downgraded_worker_state_still_marks_the_persisted_finished_revision() -> None:
    state = _state(obligations={}, terminal_status="budget_exhausted")

    reconciled = reconcile_host_terminal_outcome(
        state,
        worker_status="budget_exhausted",
        reason="terminal_coverage_incomplete",
        prior_terminal_status="finished",
    )

    assert reconciled.terminal_status == "budget_exhausted"
    assert reconciled.budget["completion_state_reconciled_from"] == "finished"
    assert reconciled.budget["completion_state_reconciliation"] == (
        "worker_terminal_outcome_overrides_host_state"
    )


def test_normalized_tool_call_uses_tool_id_for_surface_focus() -> None:
    turn = {
        "tool_calls": [
            {
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/normalized"},
            }
        ]
    }

    assert _surface_focus_from_turn(turn) == (
        "http://target.test/normalized",
    )


def test_final_quarter_emits_one_coverage_closure_checkpoint() -> None:
    state = _state(
        turn_index=77,
        budget={"max_turns": 96},
        discovered_endpoints=[
            {"endpoint": "http://target.test/unvisited", "method": "GET"}
        ],
    )

    _append_coverage_closure_checkpoint(state)
    _append_coverage_closure_checkpoint(state)

    messages = [
        json.loads(message["content"])
        for message in state.transcript
        if "coverage_closure_checkpoint" in str(message.get("content") or "")
    ]
    assert len(messages) == 1
    assert messages[0]["kind"] == "coverage_closure_checkpoint"
    assert messages[0]["frontier"]["closure_window"] is True


def test_coverage_open_hypotheses_follow_typed_hypothesis_state() -> None:
    state = _state(
        hypotheses=[
            {"id": "hyp-old", "status": "accepted", "claim_class": "sqli"},
            {"id": "hyp-live", "status": "testing", "claim_class": "xss"},
        ],
        coverage_gaps={
            "open_hypotheses": [
                {"id": "hyp-old", "status": "accepted"},
            ]
        },
    )

    _synchronize_coverage_guidance(state)

    assert state.coverage_gaps["open_hypothesis_count"] == 1
    assert [row["id"] for row in state.coverage_gaps["open_hypotheses"]] == [
        "hyp-live"
    ]


def test_accepted_landed_artifact_claim_closes_its_source_input_identity() -> None:
    unit = {
        "endpoint": "http://target.test/upload",
        "method": "POST",
        "location": "upload",
        "name": "uploaded",
    }
    state = _state(
        obligations={
            "obligation:upload": {
                "id": "obligation:upload",
                "claim_class": "unrestricted_file_upload",
                "target": "http://target.test/upload -> http://target.test/uploads/result.php",
                "method": "POST",
                "parameter": "uploaded",
                "status": "accepted",
            }
        },
        input_points=[unit],
        applicability_records=[
            {
                **unit,
                "classes": ["file_upload"],
                "narrowed": [],
                "basis": ["ev-upload"],
                "reason": "The accepted upload claim binds this source input.",
            }
        ],
    )

    assert unresolved_coverage_requirements(state) == []


def test_terminal_claim_resubmission_is_absorbed_without_killing_the_loop() -> None:
    state = _state(
        obligations={
            "obligation:accepted": {
                "id": "obligation:accepted",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "accepted",
            }
        },
        budget={"settlement_mode": True},
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:accepted",
                    "evidence_refs": ["ev-1"],
                }
            ],
        },
    )

    assert condition == ""
    assert updated.claim_submissions == []
    assert updated.obligations["obligation:accepted"]["status"] == "accepted"
    assert "ev-1" not in updated.obligations["obligation:accepted"].get(
        "evidence_refs", []
    )
    assert any(
        row["kind"] == "terminal_claim_resubmission_ignored"
        for row in updated.memory
    )


def test_new_browser_evidence_on_a_refuted_claim_opens_a_judge_revision() -> None:
    target = "http://target.test/vulnerabilities/xss_d"
    original_id = "obligation:hypothesis:dom-xss-underclaim"
    state = _state(
        obligations={
            original_id: {
                "id": original_id,
                "claim_kind": "finding",
                "claim": (
                    "The DOM module writes location data into a sink, but script "
                    "execution was not demonstrated."
                ),
                "claim_class": "xss",
                "effect_kind": "client_execution",
                "target": target,
                "method": "GET",
                "parameter": "default",
                "status": "refuted",
                "retry_open": False,
                "evidence_refs": ["ev-source", "ev-underclaim"],
            }
        },
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "method": "GET",
                "evidence_refs": ["ev-live-dialog"],
            }
        ],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": original_id,
                    "claim": (
                        "The DOM module executes the submitted fragment payload in "
                        "the target browser and records the marker in a live dialog."
                    ),
                    "claim_class": "xss",
                    "target": target,
                    "method": "GET",
                    "parameter": "default",
                    "evidence_refs": [
                        "ev-source",
                        "ev-underclaim",
                        "ev-live-dialog",
                    ],
                    "report_fields": {
                        "title": "DOM XSS executes in the target browser",
                        "description": "The DOM sink executes the submitted marker.",
                        "risk_level": "high",
                        "impact": "Script executes in the target origin.",
                        "poc": "GET /vulnerabilities/xss_d/?default=<svg onload=alert(1)>",
                        "remediation": "Avoid writing untrusted location data into DOM sinks.",
                    },
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.obligations[original_id]["status"] == "refuted"
    revisions = [
        (obligation_id, row)
        for obligation_id, row in updated.obligations.items()
        if obligation_id.startswith("obligation:claim-revision:")
    ]
    assert len(revisions) == 1
    revision_id, revision = revisions[0]
    assert revision["status"] == "ready_for_claim"
    assert "live dialog" in revision["claim"]
    assert revision["evidence_refs"] == [
        "ev-source",
        "ev-underclaim",
        "ev-live-dialog",
    ]
    assert updated.claim_submissions[0]["obligation_id"] == revision_id
    assert any(
        row["kind"] == "terminal_claim_resubmission_revision_opened"
        and row["revision_obligation_id"] == revision_id
        for row in updated.memory
    )


def test_empty_claim_submission_requires_a_bounded_contract_repair() -> None:
    with pytest.raises(ValueError, match="submit_claims_requires_non_empty"):
        validate_agent_decision_turn(
            _state(),
            {"decision": "submit_claims", "claim_submissions": []},
        )


def test_missing_native_tool_calls_enter_settlement_instead_of_failing() -> None:
    state = _state()
    empty_turn = {
        "decision": "execute_tools",
        "reason": "I will inspect the stored XSS workflow.",
        "tool_calls": [],
    }

    first, condition = validate_agent_decision_turn(state, empty_turn)
    second, condition_two = validate_agent_decision_turn(first, empty_turn)
    third, condition_three = validate_agent_decision_turn(second, empty_turn)

    assert condition == condition_two == condition_three == ""
    assert first.budget["native_tool_call_miss_count"] == 1
    assert first.budget.get("settlement_mode") is not True
    assert second.budget["native_tool_call_miss_count"] == 2
    assert second.terminal_status == ""
    assert second.budget.get("settlement_mode") is not True
    assert third.budget["native_tool_call_miss_count"] == 3
    assert third.budget["settlement_mode"] is True
    assert third.terminal_status == ""
    fourth, _ = validate_agent_decision_turn(third, empty_turn)
    assert fourth.terminal_status == "finished"
    assert fourth.loop_condition == FINISH
    assert fourth.budget["completion_mode"] in {
        "truthful_partial_finish",
        "deferred_low_value_coverage",
    }
    assert fourth.budget["decision_loop_breaker_count"] == 3
    assert fourth.budget["settlement_control_recovery_count"] == 1
    assert fourth.memory[-1]["kind"] == "settlement_control_recovery"


def test_valid_native_tool_call_resets_no_call_recovery_counter() -> None:
    state = _state(budget={"native_tool_call_miss_count": 1})

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "reason": "Read the target response.",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {
                        "url": "http://target.test/",
                        "reason": "read",
                    },
                }
            ],
        },
    )

    assert condition == "execute_tools"
    assert "native_tool_call_miss_count" not in updated.budget
    assert len(updated.pending_tool_calls) == 1


def test_runner_closes_truthfully_after_persistent_missing_native_calls() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "reason": "The provider omitted the native call.",
            "tool_calls": [],
        },
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=6,
        max_settlement_turns=2,
    )

    result = runner.run(_state(obligations={}))

    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["settlement_auto_triggered_reason"] == (
        "native_tool_call_contract_missing"
    )
    assert result.state.budget["decision_loop_breaker_count"] == 3
    assert result.state.budget["settlement_control_recovery_count"] == 1


def test_host_claim_batches_allow_eight_claims() -> None:
    assert _MAX_CLAIMS_PER_TURN == 8


def test_tool_batch_transcript_is_bounded_as_one_cached_context_unit() -> None:
    results = tuple(
        {
            "call_id": f"call-{index}",
            "tool_id": "resource_read",
            "status": "success",
            "summary": f"resource_read {index}",
            "payload": {"content": f"MARKER-{index}-" + ("x" * 20_000)},
            "request_arguments": {},
            "evidence_refs": [f"ev-{index}"],
            "typed_evidence_facts": [
                {
                    "kind": "file_readback",
                    "target": f"http://target.test/{index}",
                    "summary": f"MARKER-{index}",
                    "evidence_refs": [f"ev-{index}"],
                }
            ],
        }
        for index in range(8)
    )

    messages = _tool_transcript_messages(results)
    content_chars = [len(message["content"]) for message in messages]

    assert len(messages) == 8
    assert max(content_chars) < 800
    assert sum(content_chars) < 4_000
    for index, message in enumerate(messages):
        parsed = json.loads(message["content"])
        assert f"MARKER-{index}-" in parsed["output"]
        assert parsed["evidence_refs"] == [f"ev-{index}"]
        assert parsed["typed_evidence_facts"][0]["kind"] == "file_readback"


def test_network_tool_summary_batch_preserves_markers_within_budget() -> None:
    results = tuple(
        {
            "call_id": f"call-{index}",
            "tool_id": "curl_http_probe",
            "status": "success",
            "summary": (
                f"HTTP/1.1 200 OK\nHEAD-MARKER-{index}\n"
                + ("body " * 4_000)
                + f"\nTAIL-MARKER-{index}"
            ),
            "request_arguments": {"url": f"http://target.test/{index}"},
            "evidence_refs": [f"ev-{index}"],
        }
        for index in range(4)
    )

    messages = _tool_transcript_messages(results)
    total_chars = sum(len(message["content"]) for message in messages)

    assert total_chars < 4_000
    for index, message in enumerate(messages):
        parsed = json.loads(message["content"])
        assert f"HEAD-MARKER-{index}" in parsed["summary"]
        assert f"TAIL-MARKER-{index}" in parsed["summary"]


def test_host_loop_is_one_target_session_not_a_stage_pipeline() -> None:
    graph = build_host_target_agent_loop_graph_spec()

    assert [node.node_id for node in graph.nodes] == [
        INITIALIZE,
        AGENT_TURN,
        TOOL_ACTIONS,
        HUMAN_GATE,
        VERIFY_CLAIMS,
        FINISH,
    ]
    assert graph.entrypoint == INITIALIZE
    assert graph.terminal_nodes == (FINISH,)
    assert len(graph.edges) < 16
    assert graph.metadata["stage_boundary"] == "target_session_agent_loop"
    assert graph.metadata["lifecycle_roles"] == [
        "enumerate",
        "decide",
        "prove",
        "verify",
        "close",
    ]
    assert graph.metadata["node_role_map"][AGENT_TURN] == "decide"
    assert graph.metadata["node_role_map"][TOOL_ACTIONS] == "prove"
    assert graph.metadata["node_role_map"][HUMAN_GATE] == "control_plane_interrupt"


def test_agent_turn_can_batch_independent_tools() -> None:
    state, condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "phase_label": "validate",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/a"}},
                {"tool_id": "browser_verify", "arguments": {"url": "http://target.test/b"}},
            ],
        },
    )

    assert condition == "execute_tools"
    assert len(state.pending_tool_calls) == 2
    assert all(call["call_id"] for call in state.pending_tool_calls)
    assistant = next(row for row in state.transcript if row.get("role") == "assistant")
    assert [row["id"] for row in assistant["tool_calls"]] == [
        call["call_id"] for call in state.pending_tool_calls
    ]
    assert state.phase_label == "validate"


def test_agent_turn_records_capability_source_attribution() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(source_tools_used=["skill", "knowledge"]),
        {
            "decision": "execute_tools",
            "source_usage": [
                {
                    "claim_id": "obligation:custom",
                    "class": "target_specific_abuse",
                    "sources": ["skill", "knowledge"],
                    "query": "custom parser confusion",
                    "outcome": "provided a differential test strategy",
                }
            ],
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item"},
                }
            ],
        },
    )

    assert state.source_usage == [
        {
            "claim_id": "obligation:custom",
            "scope": "claim",
            "class": "target_specific_abuse",
            "sources": ["skill", "knowledge"],
            "source_refs": [],
            "query": "custom parser confusion",
            "outcome": "provided a differential test strategy",
            "no_source_reason": "",
            "decided_by": "model",
            "turn_index": 1,
        }
    ]


def test_repeated_source_attribution_is_collapsed_to_one_durable_row() -> None:
    state = _state(
        loaded_skills={
            "wstg-athn-02": {
                "name": "wstg-athn-02",
                "guidance": "Validate default credentials with controls.",
            }
        },
        source_tools_used=["skill"],
    )
    row = {
        "claim_id": "session",
        "scope": "session",
        "sources": ["skill:wstg-athn-02"],
        "outcome": "Selected a credential oracle.",
    }

    first, _ = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "source_usage": [row],
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/login.php"}}
            ],
        },
    )
    second, _ = validate_agent_decision_turn(
        first,
        {
            "decision": "execute_tools",
            "source_usage": [
                {
                    **row,
                    "outcome": "Selected a credential oracle with a rejection control.",
                }
            ],
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/login.php"}}
            ],
        },
    )

    assert len(second.source_usage) == 1
    assert second.source_usage[0]["source_refs"] == ["skill:wstg-athn-02"]
    assert second.source_usage[0]["outcome"].endswith("rejection control.")


def test_applicability_updates_remove_stale_unreviewed_units() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(
            coverage_gaps={
                "unreviewed_units": [
                    {
                        "endpoint": "http://target.test/item",
                        "method": "GET",
                        "location": "query",
                        "name": "id",
                    }
                ],
                "claimed_class_count": 0,
            }
        ),
        {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item?id=1"},
                }
            ],
            "applicability_records": [
                {
                    "endpoint": "http://target.test/item",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                    "classes": ["sqli"],
                    "basis": ["paired response"],
                    "reason": "The parameter reaches the SQL sink.",
                }
            ],
        },
    )

    assert state.coverage_gaps["unreviewed_units"] == []
    assert state.coverage_gaps["unreviewed_unit_count"] == 0


def test_applicability_identity_is_completed_from_the_observed_inventory() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(
            input_points=[
                {
                    "endpoint": "http://target.test/csp",
                    "method": "POST",
                    "location": "body_form",
                    "name": "include",
                }
            ]
        ),
        {
            "decision": "record_state",
            "applicability_records": [
                {
                    "endpoint": "http://target.test/csp",
                    "name": "include",
                    "classes": ["xss"],
                    "basis": ["script sink observed"],
                    "reason": "The include value reaches a script src sink.",
                }
            ],
        },
    )

    record = state.applicability_records[0]
    assert record["method"] == "POST"
    assert record["location"] == "body_form"


def test_unknown_capability_source_kind_degrades_to_attribution_warning() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "source_usage": [
                {
                    "claim_id": "obligation:custom",
                    "sources": ["made_up_source"],
                }
            ],
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item"},
                }
            ],
        },
    )

    assert state.source_usage[0]["sources"] == []
    assert "made_up_source" in state.source_usage[0]["no_source_reason"]


def test_unobserved_source_kind_cannot_claim_actual_equipment_use() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "source_usage": [
                {
                    "claim_id": "obligation:custom",
                    "sources": ["experience"],
                }
            ],
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item"},
                }
            ],
        },
    )

    assert state.source_usage[0]["sources"] == []
    assert "experience" in state.source_usage[0]["no_source_reason"]


def test_finding_claim_requires_model_authored_report_fields() -> None:
    state = _state(
        obligations={
            "obligation:finding": {
                "id": "obligation:finding",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "claim": "The id parameter is SQL injectable.",
                "target": "http://target.test/item",
                "status": "testing",
            }
        },
        evidence_facts=[
            _sqli_proof_fact("http://target.test/item", "ev-proof")
        ],
    )

    with pytest.raises(ValueError, match="claim_report_fields_missing"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:finding",
                        "evidence_refs": ["ev-proof"],
                    }
                ],
            },
        )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:finding",
                    "evidence_refs": ["ev-proof"],
                    "report_fields": {
                        "title": "SQL injection in id",
                        "description": "The id value changes SQL evaluation.",
                        "risk_level": "high",
                        "impact": "An authenticated attacker can read database rows.",
                        "poc": "GET /item?id=1%27 HTTP/1.1",
                        "remediation": "Use parameterized queries.",
                        "impact_untrusted": "ignored",
                    },
                }
            ],
        },
    )

    fields = updated.obligations["obligation:finding"]["report_fields"]
    assert fields["title"] == "SQL injection in id"
    assert fields["risk_level"] == "high"
    assert "impact_untrusted" not in fields
    assert updated.claim_submissions[0]["report_fields"] == fields
    assistant = next(
        row for row in updated.transcript if row.get("role") == "assistant"
    )
    recorded = json.loads(assistant["content"])
    assert recorded["claim_obligation_ids"] == ["obligation:finding"]
    assert recorded["claim_report_titles"] == ["SQL injection in id"]
    assert "An authenticated attacker can read database rows." not in assistant["content"]


def test_required_objective_claim_keeps_model_authored_report_fields() -> None:
    fields = {
        "title": "SQL injection in the id parameter",
        "description": "The id value changes SQL evaluation.",
        "risk_level": "medium",
        "impact": "Authenticated users can read database rows.",
        "poc": "GET /sqli/?id=1%27",
        "remediation": "Use parameterized queries.",
    }

    updated, condition = validate_agent_decision_turn(
        _state(
            obligations={
                "obligation:objective:sqli": {
                    "id": "obligation:objective:sqli",
                    "claim_kind": "objective",
                    "claim_class": "sqli",
                    "status": "ready_for_claim",
                    "evidence_refs": ["ev_tool_sqli"],
                }
            },
            evidence_facts=[
                _sqli_proof_fact(
                    "http://target.test/",
                    "ev_tool_sqli",
                )
            ],
        ),
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:objective:sqli",
                    "evidence_refs": ["ev_tool_sqli"],
                    "report_fields": fields,
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.loop_condition == VERIFY_CLAIMS
    assert updated.obligations["obligation:objective:sqli"]["report_fields"] == fields
    assert updated.claim_submissions[0]["report_fields"] == fields


def test_ready_for_claim_does_not_block_other_coverage_during_proof() -> None:
    state = _state(
        obligations={
            "obligation:ready": {
                "id": "obligation:ready",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "claim": "SQL injection is proven.",
                "target": "http://target.test/item",
                "status": "testing",
                "evidence_refs": ["ev-proof"],
            }
        }
    )
    turn = {
        "decision": "execute_tools",
        "obligation_updates": [
            {"id": "obligation:ready", "status": "ready_for_claim"}
        ],
        "tool_calls": [
            {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
        ],
    }

    updated, _condition = validate_agent_decision_turn(state, turn)

    assert updated.obligations["obligation:ready"]["status"] == "ready_for_claim"
    assert updated.pending_tool_calls[0]["tool_id"] == "curl_http_probe"
    assert updated.memory[-1]["kind"] == "claim_ready_continued"
    blocked, condition = validate_agent_decision_turn(updated, turn)
    assert condition == ""
    assert blocked.pending_tool_calls == []
    assert blocked.budget["decision_loop_breaker_count"] == 1
    assert any(
        row.get("instruction") == "ready_obligation_action_stalled"
        for row in blocked.memory
    )


def test_repeated_target_action_without_ledger_progress_is_stopped() -> None:
    state = _state(obligations={})
    turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/item",
                    "method": "GET",
                },
            }
        ],
    }

    first, _ = validate_agent_decision_turn(state, turn)
    second, _ = validate_agent_decision_turn(first, turn)
    blocked, condition = validate_agent_decision_turn(second, turn)
    assert condition == ""
    assert blocked.pending_tool_calls == []
    assert blocked.budget["decision_loop_breaker_count"] == 1
    assert any(
        row.get("instruction") == "agent_action_stalled_no_progress"
        for row in blocked.memory
    )


def test_repeating_an_action_that_already_succeeded_is_blocked_immediately() -> None:
    recurring = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "request_arguments": {
            "url": "http://target.test/item",
            "method": "GET",
        },
        "summary": "HTTP/1.1 200 OK",
    }
    state = _state(obligations={}, recent_results=[recurring])
    turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "call_id": "repeat-success",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/item",
                    "method": "GET",
                },
            }
        ],
    }

    blocked, condition = validate_agent_decision_turn(state, turn)

    assert condition == ""
    assert blocked.pending_tool_calls == []
    assert blocked.budget["decision_loop_breaker_count"] == 1


def test_browser_action_identity_is_stable_across_json_string_serialization() -> None:
    script = {
        "actions": [
            {
                "kind": "expect",
                "script": "document.title.includes('marker-1234')",
            }
        ]
    }
    state = _state(
        obligations={},
        recent_results=[
            {
                "tool_id": "browser_verify",
                "status": "success",
                "turn_index": 5,
                "request_arguments": {
                    "url": "http://target.test/xss_s",
                    "script": script,
                },
                "summary": "browser execution completed",
            }
        ],
    )
    turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "call_id": "repeat-browser",
                "tool_id": "browser_verify",
                "arguments": {
                    "url": "http://target.test/xss_s",
                    "script": json.dumps(script),
                },
            }
        ],
    }

    blocked, condition = validate_agent_decision_turn(state, turn)

    assert condition == ""
    assert blocked.pending_tool_calls == []
    assert any(
        row.get("instruction") == "previously_successful_action_requires_refresh"
        for row in blocked.memory
    )


def test_same_read_is_allowed_after_a_successful_state_change() -> None:
    prior_read = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "turn_index": 5,
        "request_arguments": {
            "url": "http://target.test/item",
            "method": "GET",
        },
        "summary": "HTTP/1.1 302 Found",
    }
    login = {
        "tool_id": "web_login_form",
        "status": "success",
        "turn_index": 6,
        "summary": "session established",
    }
    state = _state(obligations={}, recent_results=[prior_read, login])
    turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "call_id": "post-login-read",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/item",
                    "method": "GET",
                },
            }
        ],
    }

    updated, condition = validate_agent_decision_turn(state, turn)

    assert condition == "execute_tools"
    assert updated.pending_tool_calls[0]["call_id"] == "post-login-read"


@pytest.mark.parametrize(
    "state_change",
    [
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "turn_index": 6,
            "request_arguments": {
                "url": "http://target.test/item",
                "method": "POST",
                "body": "comment=marker",
            },
            "summary": "HTTP/1.1 200 OK",
        },
        {
            "tool_id": "browser_verify",
            "status": "success",
            "turn_index": 6,
            "request_arguments": {
                "url": "http://target.test/item",
                "script": {
                    "actions": [
                        {"kind": "fill", "selector": "[name=comment]", "value": "marker"},
                        {"kind": "click", "selector": "#preview"},
                    ]
                },
            },
            "summary": "browser action completed",
        },
    ],
)
def test_same_read_is_allowed_after_any_successful_target_mutation(
    state_change: dict[str, Any],
) -> None:
    prior_read = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "turn_index": 5,
        "request_arguments": {
            "url": "http://target.test/item",
            "method": "GET",
        },
        "summary": "HTTP/1.1 200 OK",
    }
    state = _state(obligations={}, recent_results=[prior_read, state_change])
    turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "call_id": "post-mutation-read",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/item",
                    "method": "GET",
                },
            }
        ],
    }

    updated, condition = validate_agent_decision_turn(state, turn)

    assert condition == "execute_tools"
    assert updated.pending_tool_calls[0]["call_id"] == "post-mutation-read"


def test_same_successful_read_is_blocked_even_after_unrelated_actions() -> None:
    prior_read = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "turn_index": 5,
        "request_arguments": {
            "url": "http://target.test/item",
            "method": "GET",
        },
        "summary": "HTTP/1.1 200 OK",
    }
    unrelated = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "turn_index": 6,
        "request_arguments": {
            "url": "http://target.test/other",
            "method": "GET",
        },
        "summary": "HTTP/1.1 200 OK",
    }
    state = _state(obligations={}, recent_results=[prior_read, unrelated])
    turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "call_id": "stale-repeat",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/item",
                    "method": "GET",
                },
            }
        ],
    }

    blocked, condition = validate_agent_decision_turn(state, turn)

    assert condition == ""
    assert blocked.pending_tool_calls == []
    assert any(
        row.get("instruction") == "previously_successful_action_requires_refresh"
        for row in blocked.memory
    )


def test_unrelated_mutation_does_not_authorize_repeating_a_prior_read() -> None:
    prior_read = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "turn_index": 5,
        "request_arguments": {
            "url": "http://target.test/vulnerabilities/sqli/?id=1",
            "method": "GET",
        },
        "summary": "HTTP/1.1 200 OK",
    }
    unrelated_write = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "turn_index": 6,
        "request_arguments": {
            "change": {
                "url": "http://target.test/vulnerabilities/upload/",
                "method": "POST",
            }
        },
        "summary": "unrelated upload changed another surface",
    }
    state = _state(obligations={}, recent_results=[prior_read, unrelated_write])
    turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "call_id": "stale-after-unrelated-write",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/vulnerabilities/sqli/?id=1",
                    "method": "GET",
                },
            }
        ],
    }

    blocked, condition = validate_agent_decision_turn(state, turn)

    assert condition == ""
    assert blocked.pending_tool_calls == []
    assert any(
        row.get("instruction") == "previously_successful_action_requires_refresh"
        for row in blocked.memory
    )


def test_stale_successful_read_is_recognized_after_recent_result_eviction() -> None:
    arguments = {
        "url": "http://target.test/item",
        "method": "GET",
    }
    receipt_key = host_tool_reuse_key("curl_http_probe", arguments)
    state = _state(
        obligations={},
        recent_results=[],
        budget={
            "read_receipts": {
                "schema_version": "netsec.host_read_receipts/1",
                "epoch": 0,
                "items": {
                    receipt_key: {
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "turn_index": 5,
                        "request_arguments": arguments,
                    }
                },
            }
        },
    )
    turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "call_id": "stale-after-eviction",
                "tool_id": "curl_http_probe",
                "arguments": arguments,
            }
        ],
    }

    blocked, condition = validate_agent_decision_turn(state, turn)

    assert condition == ""
    assert blocked.pending_tool_calls == []
    assert any(
        row.get("instruction") == "previously_successful_action_requires_refresh"
        for row in blocked.memory
    )


def test_successful_truncated_state_change_result_still_breaks_identical_repeat() -> None:
    arguments = {
        "baseline": {"url": "http://target.test/xss_s", "method": "GET"},
        "change": {
            "url": "http://target.test/xss_s",
            "method": "POST",
            "body": "txtName=marker&mtxMessage=payload",
        },
        "rollback": {"url": "http://target.test/xss_s", "method": "POST"},
        "readback": {"url": "http://target.test/xss_s", "method": "GET"},
    }
    recurring = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "argument_fingerprint": host_tool_reuse_key(
            "http_state_change_workflow",
            arguments,
        ),
        "request_arguments": {
            "truncated_arguments_json": '{"change":{"url":"http://target.test/xss_s"',
            "original_chars": 1800,
        },
        "summary": "State-change workflow completed.",
    }
    state = _state(obligations={}, recent_results=[recurring])
    turn = {
        "decision": "execute_tools",
        "tool_calls": [
            {
                "call_id": "repeat-state-change",
                "tool_id": "http_state_change_workflow",
                "arguments": arguments,
            }
        ],
    }

    blocked, condition = validate_agent_decision_turn(state, turn)

    assert condition == ""
    assert blocked.pending_tool_calls == []
    assert blocked.budget["decision_loop_breaker_count"] == 1


def test_ready_for_claim_requires_bound_evidence() -> None:
    with pytest.raises(ValueError, match="ready_for_claim_requires_bound_evidence"):
        validate_agent_decision_turn(
            _state(
                obligations={
                    "obligation:none": {
                        "id": "obligation:none",
                        "claim_kind": "finding",
                        "claim_class": "sqli",
                        "claim": "SQL injection is claimed.",
                        "target": "http://target.test/item",
                        "status": "testing",
                    }
                }
            ),
            {
                "decision": "execute_tools",
                "obligation_updates": [
                    {"id": "obligation:none", "status": "ready_for_claim"}
                ],
                "tool_calls": [
                    {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
                ],
            },
        )


def test_claim_after_source_lookup_records_non_blocking_attribution_gap() -> None:
    state = _state(
        obligations={
            "obligation:finding": {
                "id": "obligation:finding",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "claim": "The input changes SQL evaluation.",
                "target": "http://target.test/item",
                "status": "testing",
                "evidence_refs": ["ev-proof"],
            }
        },
        recent_results=[
            {
                "tool_id": "knowledge_search",
                "status": "success",
                "summary": "returned one relevant knowledge chunk",
            }
        ],
        source_tools_used=["knowledge"],
        evidence_facts=[
            _sqli_proof_fact("http://target.test/item", "ev-proof")
        ],
    )
    claim = {
        "obligation_id": "obligation:finding",
        "evidence_refs": ["ev-proof"],
        "report_fields": {
            "title": "SQL injection in item",
            "description": "The item query result changes with attacker input.",
            "risk_level": "high",
            "impact": "The query result changes based on attacker input.",
            "poc": "GET /item?id=1%27 HTTP/1.1",
            "remediation": "Use parameterized queries.",
        },
    }

    fallback, _condition = validate_agent_decision_turn(
        state,
        {"decision": "submit_claims", "claim_submissions": [claim]},
    )
    assert fallback.source_usage[-1]["no_source_reason"].startswith(
        "platform_observed_unattributed_source_tools:"
    )
    assert fallback.budget["source_usage_gap_count"] == 1

    repaired, _condition = validate_agent_decision_turn(
        fallback,
        {
            "decision": "submit_claims",
            "claim_submissions": [claim],
            "source_usage": [
                {
                    "claim_id": "session",
                    "scope": "session",
                    "sources": ["knowledge"],
                    "query": "SQL verification strategy",
                    "outcome": "selected the paired-response evidence shape",
                }
            ],
        },
    )
    assert repaired.budget["source_usage_gap_count"] == 0
    assert any(
        row.get("resolved_by") == "model_session_attribution"
        for row in repaired.source_usage
    )

    settlement = state.model_copy(deep=True)
    settlement.budget["settlement_mode"] = True
    fallback, _condition = validate_agent_decision_turn(
        settlement,
        {"decision": "submit_claims", "claim_submissions": [claim]},
    )
    assert fallback.source_usage[-1]["no_source_reason"].startswith(
        "settlement_source_attribution_missing:"
    )
    assert fallback.budget["source_usage_gap_count"] == 1

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [claim],
            "source_usage": [
                {
                    "claim_id": "obligation:finding",
                    "sources": ["knowledge"],
                    "query": "SQL differential validation",
                    "outcome": "selected the paired-response evidence shape",
                }
            ],
        },
    )
    assert updated.source_usage[-1]["claim_id"] == "obligation:finding"

    session_scoped = state.model_copy(deep=True)
    session_scoped.source_usage = [
        {
            "claim_id": "session",
            "scope": "session",
            "sources": ["knowledge"],
            "query": "SQL verification strategy",
            "outcome": "selected paired-response evidence",
        }
    ]
    with_session, _condition = validate_agent_decision_turn(
        session_scoped,
        {"decision": "submit_claims", "claim_submissions": [claim]},
    )
    assert with_session.budget.get("source_usage_gap_count", 0) == 0


def test_record_state_accepts_source_attribution_as_the_typed_state_record() -> None:
    state = _state(source_tools_used=["skill"])

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "validate",
            "reason": "Record how the loaded skill shaped the proof strategy.",
            "source_usage": [
                {
                    "claim_id": "session",
                    "scope": "session",
                    "sources": ["skill"],
                    "query": "authentication testing guidance",
                    "outcome": "selected a session-aware control and readback check",
                }
            ],
        },
    )

    assert condition == ""
    assert updated.source_usage[-1]["claim_id"] == "session"
    assert updated.source_usage[-1]["sources"] == ["skill"]
    assert updated.budget.get("source_usage_gap_count", 0) == 0


def test_session_source_gap_is_counted_once_across_multiple_claims() -> None:
    state = _state(
        obligations={
            "obligation:a": {
                "id": "obligation:a",
                "claim_class": "custom_a",
                "status": "testing",
                "evidence_refs": ["ev-a"],
            },
            "obligation:b": {
                "id": "obligation:b",
                "claim_class": "custom_b",
                "status": "testing",
                "evidence_refs": ["ev-b"],
            },
        },
        source_tools_used=["knowledge"],
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {"obligation_id": "obligation:a", "evidence_refs": ["ev-a"]},
                {"obligation_id": "obligation:b", "evidence_refs": ["ev-b"]},
            ],
        },
    )

    platform_gaps = [
        row
        for row in updated.source_usage
        if row.get("decided_by") == "platform"
    ]
    assert len(platform_gaps) == 1
    assert platform_gaps[0]["scope"] == "session"
    assert updated.budget["source_usage_gap_count"] == 1


def test_claim_repair_can_run_tools_before_settlement() -> None:
    state = _state(
        obligations={
            "obligation:finding": {
                "id": "obligation:finding",
                "claim_kind": "objective",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-before-repair"],
            }
        },
        budget={
            "claim_repair_active": True,
            "claim_repair_tool_calls_remaining": 8,
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "browser_verify",
                    "arguments": {"url": "http://target.test/"},
                }
            ],
        },
    )

    assert condition == "execute_tools"
    assert updated.pending_tool_calls[0]["tool_id"] == "browser_verify"


def test_repeated_same_claim_contract_failure_uses_one_exact_safe_draft() -> None:
    obligation_id = "obligation:hypothesis:claim_repeated_xss"
    target = "http://target.test/vulnerabilities/xss_r"
    state = _state(
        obligations={
            obligation_id: {
                "id": obligation_id,
                "status": "ready_for_claim",
                "claim_class": "xss",
                "target": target,
                "method": "GET",
                "parameter": "name",
                "evidence_refs": ["ev-browser"],
            }
        },
        evidence_index={
            "ev-browser": {
                "evidence_id": "ev-browser",
                "target": target,
                "auth_modes": ["authenticated"],
                "agent_read": True,
            }
        },
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "evidence_refs": ["ev-browser"],
                "auth_modes": ["authenticated"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "opportunity-repeated-xss",
                "target": target,
                "method": "GET",
                "parameter": "name",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
                "proof_plans": [
                    {
                        "claim_class": "xss",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-browser"],
                    }
                ],
            }
        ],
        budget={
            "claim_repair_active": True,
            "claim_repair_obligation_ids": [obligation_id],
            "claim_contract_failure_counts": {obligation_id: 1},
        },
    )
    error = ValueError(
        "claim_lane_evidence_missing:"
        + json.dumps(
            {
                "deferred_claims": [
                    {
                        "obligation_id": obligation_id,
                        "reason": "xss_claim_exceeds_evidence:cross_user_execution",
                    }
                ]
            }
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=8,
    )

    updated = runner._model_contract_repair_state(state, {}, error)

    assert updated.budget["claim_submit_repair_active"] is True
    assert updated.budget["contract_repair_without_tools"] is True
    assert updated.budget["claim_repair_active"] is False
    assert updated.budget["claim_submit_repair_obligation_ids"] == [obligation_id]
    draft = updated.budget["claim_repair_safe_drafts"][obligation_id]
    assert draft["claim_class"] == "xss"
    assert "cross-user" not in draft["claim"].casefold()
    assert "another user" not in draft["report_fields"]["impact"].casefold()


def test_second_claim_contract_failure_applies_exact_safe_draft_before_judge() -> None:
    obligation_id = "obligation:hypothesis:claim_r187_reflected_xss"
    target = "http://target.test/vulnerabilities/xss_r"
    safe_draft = {
        "claim_class": "xss",
        "claim": (
            "GET http://target.test/vulnerabilities/xss_r parameter name causes "
            "target-origin execution of attacker-controlled client-side content."
        ),
        "evidence_refs": ["ev-browser"],
        "method": "GET",
        "parameter": "name",
        "target": target,
        "report_fields": {
            "title": "Client-side script execution at the target origin",
            "description": "The name parameter executes script at the target origin.",
            "impact": (
                "Attacker-controlled client-side content executed at the observed target "
                "sink. No cross-user delivery or credential theft is asserted."
            ),
            "poc": "Replay the cited browser artifact.",
            "repro": "Use the cited target-bound browser evidence.",
            "remediation": "Apply context-aware output encoding.",
            "cwe": "CWE-79",
            "risk_level": "medium",
        },
        "obligation_id": obligation_id,
        "source": "platform_projected_from_obligation_evidence",
    }
    state = _state(
        obligations={
            obligation_id: {
                "id": obligation_id,
                "status": "ready_for_claim",
                "claim_class": "xss",
                "claim_kind": "finding",
                "target": target,
                "method": "GET",
                "parameter": "name",
                "evidence_refs": ["ev-browser"],
            }
        },
        evidence_refs=["ev-browser"],
        evidence_index={
            "ev-browser": {
                "evidence_id": "ev-browser",
                "target": target,
                "auth_modes": ["authenticated"],
                "agent_read": True,
            }
        },
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "evidence_refs": ["ev-browser"],
                "auth_modes": ["authenticated"],
            }
        ],
        budget={
            "claim_contract_failure_counts": {obligation_id: 2},
            "claim_repair_safe_drafts": {obligation_id: safe_draft},
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": obligation_id,
                    "claim_class": "xss",
                    "claim_kind": "finding",
                    "target": target,
                    "method": "GET",
                    "parameter": "name",
                    "claim": "This delivers cross-user execution to every victim.",
                    "evidence_refs": ["ev-browser"],
                    "report_fields": {
                        "title": "Reflected XSS",
                        "description": "Reflected input executes.",
                        "impact": "Cross-user execution steals every user's credentials.",
                        "poc": "Open the reflected payload.",
                        "remediation": "Encode output.",
                        "risk_level": "high",
                    },
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.loop_condition == VERIFY_CLAIMS
    assert len(updated.claim_submissions) == 1
    submitted = updated.claim_submissions[0]
    assert submitted["claim"] == safe_draft["claim"]
    assert submitted["report_fields"] == safe_draft["report_fields"]
    assert "cross-user" not in submitted["claim"].casefold()
    assert obligation_id in updated.budget["claim_safe_draft_applied_ids"]


def test_settlement_finish_submits_exact_safe_claims_before_partial_finish() -> None:
    target = "http://target.test/vulnerabilities/xss_r"
    opportunity_id = "evidence-opportunity-r187-reflected-xss"
    state = _state(
        obligations={},
        evidence_refs=["ev-browser"],
        evidence_index={
            "ev-browser": {
                "evidence_id": "ev-browser",
                "target": target,
                "auth_modes": ["authenticated"],
                "agent_read": True,
            }
        },
        evidence_facts=[
            {
                "kind": "browser_execution",
                "target": target,
                "evidence_refs": ["ev-browser"],
                "auth_modes": ["authenticated"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": opportunity_id,
                "target": target,
                "method": "GET",
                "parameter": "name",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
                "proof_plans": [
                    {
                        "claim_class": "xss",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-browser"],
                    }
                ],
            }
        ],
        budget={
            "settlement_mode": True,
            "proof_budget_handoff_turn": 9,
            "max_settlement_turns": 16,
            "max_turns": 10,
        },
        turn_index=25,
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "finish", "reason": "Tools are frozen."},
    )

    assert condition == "submit_claims"
    assert updated.loop_condition == VERIFY_CLAIMS
    assert len(updated.claim_submissions) == 1
    submitted_obligation_id = updated.claim_submissions[0]["obligation_id"]
    assert submitted_obligation_id.startswith("obligation:hypothesis:")
    assert submitted_obligation_id in updated.obligations
    assert updated.obligations[submitted_obligation_id]["claim_class"] == "xss"
    assert updated.claim_submissions[0]["claim_class"] == "xss"
    assert updated.claim_submissions[0]["evidence_refs"] == ["ev-browser"]
    assert updated.budget["settlement_safe_draft_auto_submit_count"] == 1
    assert any(
        row.get("kind") == "settlement_safe_drafts_submitted"
        for row in updated.memory
        if isinstance(row, dict)
    )
    assert any(
        row.get("kind") == "settlement_safe_draft_obligations_materialized"
        and row.get("opportunity_obligations", {}).get(opportunity_id)
        == submitted_obligation_id
        for row in updated.memory
        if isinstance(row, dict)
    )


def test_r187_frozen_state_projects_the_claim_ready_safe_drafts() -> None:
    fixture = ROOT / "docs" / "history" / "runs" / "r187-final-state.json"
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    state = HostTargetLoopState.model_validate(payload["state"])

    obligation_ids, opportunity_ids = claim_ready_ids(state)
    drafts = _settlement_safe_claim_drafts(state, obligation_ids, opportunity_ids)

    by_target = {str(row.get("target") or ""): row for row in drafts}
    assert len(drafts) == 6
    assert all(
        str(row.get("obligation_id") or "").startswith("obligation:")
        and str(row.get("obligation_id") or "") in state.obligations
        for row in drafts
    )
    reflected_xss = by_target["http://127.0.0.1:9100/vulnerabilities/xss_r"]
    assert reflected_xss["claim_class"] == "xss"
    assert reflected_xss["evidence_refs"] == [
        "ev_tool_host_asset_url_bafd3a744caf88caff06_handoff_036508131d799cb8:91f61d354a1df1d78aab59ae"
    ]
    assert "http://127.0.0.1:9100/hackable/users" in by_target
    assert "http://127.0.0.1:9100/hackable/uploads" in by_target


def test_settlement_entry_seeds_claim_ready_evidence_without_model_action() -> None:
    target = "http://target.test/setup.php"
    state = _state(
        obligations={},
        evidence_refs=["ev-setup"],
        evidence_index={
            "ev-setup": {
                "evidence_id": "ev-setup",
                "target": target,
                "auth_modes": ["authenticated"],
                "agent_read": True,
            }
        },
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-setup",
                "target": target,
                "method": "GET",
                "parameter": "",
                "fact_kinds": ["setup-surface-exposure", "http_response"],
                "evidence_refs": ["ev-setup"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-setup"],
                "suggested_claim_classes": ["info_disclosure"],
                "proof_plans": [
                    {
                        "claim_class": "info_disclosure",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-setup"],
                    }
                ],
            }
        ],
        budget={"settlement_mode": True, "max_settlement_turns": 16},
    )

    assert _seed_settlement_claim_submissions(state) is True

    assert state.loop_condition == VERIFY_CLAIMS
    assert len(state.claim_submissions) == 1
    obligation_id = state.claim_submissions[0]["obligation_id"]
    assert obligation_id.startswith("obligation:hypothesis:")
    assert obligation_id in state.obligations
    assert state.budget["settlement_safe_draft_auto_submit_count"] == 1

    runner = HostTargetLoopRunner(
        model_turn=lambda *_args, **_kwargs: {},
        execute_tools=lambda *_args, **_kwargs: [],
        verify_claims=lambda *_args, **_kwargs: {"verdicts": []},
    )
    assert runner._route_from_initialize(state) == VERIFY_CLAIMS


def test_claim_ready_evidence_is_promoted_before_unrelated_model_work() -> None:
    target = "http://target.test/xss.php"
    state = _state(
        obligations={},
        evidence_refs=["ev-browser"],
        evidence_index={
            "ev-browser": {
                "evidence_id": "ev-browser",
                "target": target,
                "auth_modes": ["credentialed_request"],
                "agent_read": True,
            }
        },
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-xss",
                "target": target,
                "method": "GET",
                "parameter": "name",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
                "proof_plans": [
                    {
                        "claim_class": "xss",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-browser"],
                    }
                ],
            }
        ],
        budget={},
    )

    assert _seed_ready_claim_submissions(state) is True
    assert state.loop_condition == VERIFY_CLAIMS
    assert len(state.claim_submissions) == 1
    claim = state.claim_submissions[0]
    assert claim["claim_class"] == "xss"
    assert claim["evidence_refs"] == ["ev-browser"]
    assert claim["obligation_id"] in state.obligations
    assert state.budget["auto_claim_promotion_count"] == 1
    assert state.budget["auto_claim_promotion_fingerprints"]

    state.claim_submissions = []
    state.loop_condition = ""
    assert _seed_ready_claim_submissions(state) is False


def test_agent_turn_routes_claim_ready_evidence_without_model_text() -> None:
    target = "http://target.test/xss.php"
    state = _state(
        obligations={},
        evidence_refs=["ev-browser"],
        evidence_index={
            "ev-browser": {
                "evidence_id": "ev-browser",
                "target": target,
                "auth_modes": ["credentialed_request"],
                "agent_read": True,
            }
        },
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-xss-direct",
                "target": target,
                "method": "GET",
                "parameter": "name",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
                "proof_plans": [
                    {
                        "claim_class": "xss",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-browser"],
                    }
                ],
            }
        ],
        budget={},
    )
    model_calls: list[str] = []
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: model_calls.append("called") or {},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=4,
    )

    payload = runner._agent_turn_node(state)

    assert model_calls == []
    assert payload["loop_condition"] == VERIFY_CLAIMS
    assert len(payload["claim_submissions"]) == 1


def test_ready_claim_checkpoint_does_not_hide_aged_breadth_frontier() -> None:
    target = "http://target.test/xss.php"
    state = _state(
        obligations={},
        evidence_refs=["ev-browser"],
        evidence_index={
            "ev-browser": {
                "evidence_id": "ev-browser",
                "target": target,
                "auth_modes": ["credentialed_request"],
                "agent_read": True,
            }
        },
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-xss",
                "target": target,
                "method": "GET",
                "parameter": "name",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": ["ev-browser"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-browser"],
                "suggested_claim_classes": ["xss"],
                "proof_plans": [
                    {
                        "claim_class": "xss",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-browser"],
                    }
                ],
            }
        ],
        discovered_endpoints=[
            {"endpoint": "http://target.test/another-surface", "method": "GET"}
        ],
        visited_endpoints=[],
        turn_index=6,
        budget={},
    )

    _prepare_turn_guidance(state)

    kinds = []
    for message in state.transcript:
        try:
            kinds.append(json.loads(str(message.get("content") or "{}")).get("kind"))
        except (TypeError, ValueError):
            continue
    assert "ready_claim_batch_checkpoint" in kinds
    assert "coverage_lane_checkpoint" in kinds


def test_claim_ready_auto_promotion_does_not_run_inside_claim_repair() -> None:
    target = "http://target.test/setup.php"
    state = _state(
        obligations={},
        evidence_refs=["ev-setup"],
        evidence_index={
            "ev-setup": {
                "evidence_id": "ev-setup",
                "target": target,
                "auth_modes": ["unauthenticated"],
                "agent_read": True,
            }
        },
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-setup",
                "target": target,
                "method": "GET",
                "parameter": "",
                "fact_kinds": ["setup-surface-exposure"],
                "evidence_refs": ["ev-setup"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-setup"],
                "suggested_claim_classes": ["info_disclosure"],
                "proof_plans": [
                    {
                        "claim_class": "info_disclosure",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-setup"],
                    }
                ],
            }
        ],
        budget={"claim_repair_active": True},
    )

    assert _seed_ready_claim_submissions(state) is False
    assert state.claim_submissions == []


def test_claim_cooldown_is_visible_as_obligation_scoped_not_global() -> None:
    visible = model_visible_budget_snapshot(
        {
            "claim_submission_cooldown_until_turn": 95,
            "claim_submission_cooldown_obligation_ids": ["obligation:one"],
            "claim_binding_cooldown_until_turn": 91,
            "claim_binding_cooldown_obligation_ids": ["obligation:two"],
        }
    )

    assert visible["claim_submission_cooldown_obligation_ids"] == ["obligation:one"]
    assert visible["claim_submission_cooldown_scope"] == (
        "only claim_submission_cooldown_obligation_ids"
    )
    assert visible["claim_binding_cooldown_scope"] == (
        "only claim_binding_cooldown_obligation_ids"
    )


def test_r189_frozen_state_promotes_ready_evidence_and_bounds_prompt() -> None:
    fixture = ROOT / "docs" / "history" / "runs" / "r189-frozen-state.json.gz"
    with gzip.open(fixture, "rt", encoding="utf-8-sig") as handle:
        payload = json.load(handle)
    state = HostTargetLoopState.model_validate(payload["state"])

    prompt = HostTargetPromptAssembler()(state)
    assert prompt.segment_metrics["history_projection_chunk_count"] > 0
    assert prompt.segment_metrics["history_projection_compacted_messages"] > 0
    assert prompt.segment_metrics["prompt_chars"] < 250_000

    assert _seed_ready_claim_submissions(state) is True
    assert len(state.claim_submissions) == 4
    assert {
        (claim["claim_class"], claim["target"])
        for claim in state.claim_submissions
    } == {
        ("xss", "http://127.0.0.1:9100/vulnerabilities/csp"),
        (
            "info_disclosure",
            "http://127.0.0.1:9100/vulnerabilities/upload",
        ),
        ("default_credentials", "http://127.0.0.1:9100/login.php"),
        ("info_disclosure", "http://127.0.0.1:9100/hackable/uploads"),
    }
    assert all(
        claim["evidence_refs"] and claim["report_fields"]
        for claim in state.claim_submissions
    )


def test_r192_frozen_state_projects_a_smaller_cache_safe_prompt() -> None:
    fixture = ROOT / "docs" / "history" / "runs" / "r192-frozen-state.json.gz"
    with gzip.open(fixture, "rt", encoding="utf-8") as handle:
        payload = json.load(handle)
    state = HostTargetLoopState.model_validate(payload["state"])

    prompt = HostTargetPromptAssembler()(state)
    metrics = prompt.segment_metrics

    assert state.budget["transcript_max_tokens"] == 316_800
    assert metrics["history_projection_chunk_count"] > 0
    assert metrics["history_projection_compacted_messages"] > 0
    assert metrics["history_projection_full_tail_messages"] <= 8
    assert metrics["prompt_chars"] < 155_000

    assert reconcile_durable_mutation_cleanup(state) == 1
    assert state.durable_mutations
    assert all(
        row["cleanup_status"] == "verified"
        for row in state.durable_mutations
    )
    rows = _mandatory_proof_rows(exploration_frontier(state))
    mechanisms = {row["mechanism_class"] for row in rows}
    endpoints = {row["endpoint"] for row in rows}
    assert {"csrf", "brute_force", "xss", "sqli"} <= mechanisms
    assert {
        "http://127.0.0.1:9100/vulnerabilities/csp",
        "http://127.0.0.1:9100/vulnerabilities/xss_d",
        "http://127.0.0.1:9100/vulnerabilities/sqli_blind",
    } <= endpoints
    assert not any(
        row["mechanism_class"] == "state_change" for row in rows
    )


def test_settlement_runner_judges_seeded_claim_before_model_turn() -> None:
    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    target = "http://target.test/setup.php"
    model_calls: list[dict[str, Any]] = []
    observed_claims: list[dict[str, Any]] = []

    def verify_claims(claims, _state):
        rows = [dict(claim) for claim in claims]
        observed_claims.extend(rows)
        return {
            "verdicts": [
                {
                    "obligation_id": row["obligation_id"],
                    "status": "accepted",
                    "reason": "Seeded evidence satisfies the proof plan.",
                    "claim_kind": "finding",
                    "claim_class": row["claim_class"],
                    "target": row["target"],
                    "method": row["method"],
                    "parameter": row["parameter"],
                    "evidence_refs": row["evidence_refs"],
                    "report_fields": row["report_fields"],
                }
                for row in rows
            ]
        }

    def model_turn(_state):
        decision = {
            "decision": "finish",
            "reason": "Seeded claim was judged.",
            "phase_label": "close",
        }
        model_calls.append(decision)
        return decision

    state = _state(
        obligations={},
        evidence_refs=["ev-setup"],
        evidence_index={
            "ev-setup": {
                "evidence_id": "ev-setup",
                "target": target,
                "auth_modes": ["authenticated"],
                "agent_read": True,
            }
        },
        evidence_facts=[
            {
                "kind": "setup-surface-exposure",
                "target": target,
                "evidence_refs": ["ev-setup"],
                "auth_modes": ["authenticated"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-setup-runner",
                "target": target,
                "method": "GET",
                "parameter": "",
                "fact_kinds": ["setup-surface-exposure", "http_response"],
                "evidence_refs": ["ev-setup"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-setup"],
                "suggested_claim_classes": ["info_disclosure"],
                "proof_plans": [
                    {
                        "claim_class": "info_disclosure",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-setup"],
                    }
                ],
            }
        ],
        budget={
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 0,
            "max_turns": 16,
            "max_settlement_turns": 16,
        },
    )
    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=verify_claims,
        max_turns=16,
        max_settlement_turns=16,
    )

    result = runner.run(state)
    ledger = build_canonical_domain_ledger(result.state)

    assert observed_claims
    assert observed_claims[0]["obligation_id"].startswith("obligation:hypothesis:")
    assert model_calls == []
    assert len(ledger.findings) == 1
    assert ledger.summary()["accepted_verdict_count"] == 1


def test_auth_gated_surface_remains_a_retry_candidate_after_login() -> None:
    target = "http://target.test/diagnostics"
    state = _state(
        obligations={},
        target_state={},
        discovered_endpoints=[{"endpoint": target, "method": "GET"}],
    )
    _merge_observed_surface(
        state,
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "summary": "HTTP/1.1 302 Found\nLocation: /login",
            "request_arguments": {"url": target, "method": "GET"},
            "evidence_refs": ["ev-auth-gated"],
        },
    )

    assert target not in state.visited_endpoints
    assert state.target_state["post_auth_retry_surfaces"][0]["endpoint"] == target

    _merge_successful_login_coverage(
        state,
        {
            "tool_id": "web_login_form",
            "status": "success",
            "payload": {"outcome": "established", "session_id": "session-1"},
            "request_arguments": {"target": "http://target.test/login"},
            "evidence_refs": ["ev-login"],
        },
    )
    _synchronize_coverage_guidance(state)
    _prepare_turn_guidance(state)

    assert state.target_state["authenticated_retry_candidates"][0]["endpoint"] == target
    assert state.coverage_gaps["authenticated_retry_candidates"][0]["endpoint"] == target
    assert any(
        json.loads(row.get("content") or "{}").get("kind")
        == "authenticated_retry_candidates"
        for row in state.transcript
        if isinstance(row, dict)
    )

    _merge_observed_surface(
        state,
        {
            "tool_id": "curl_http_probe",
            "status": "success",
            "summary": "HTTP/1.1 200 OK\nruntime diagnostics",
            "request_arguments": {"url": target, "method": "GET"},
            "evidence_refs": ["ev-auth-diagnostics"],
        },
    )
    assert "authenticated_retry_candidates" not in state.target_state


def test_saved_auth_gated_surfaces_promote_when_resuming_with_a_session() -> None:
    target = "http://target.test/protected"
    state = _state(
        obligations={},
        target_state={
            "auth_context": {
                "authenticated_session_count": 1,
                "usable_session_count": 1,
                "sessions": [
                    {
                        "session_id": "session-resume",
                        "authenticated": True,
                        "usable": True,
                    }
                ],
            },
        },
        evidence_facts=[
            {
                "kind": "http_response",
                "target": target,
                "method": "GET",
                "summary": f"HTTP 302 from {target}",
                "evidence_refs": ["ev-redirect"],
                "session_attached": False,
                "cookie_present": False,
            }
        ],
        discovered_endpoints=[{"endpoint": target, "method": "GET"}],
    )

    _synchronize_coverage_guidance(state)

    assert "post_auth_retry_surfaces" not in state.target_state
    assert state.target_state["authenticated_retry_candidates"][0]["endpoint"] == target
    assert state.coverage_gaps["authenticated_retry_candidates"][0]["endpoint"] == target
    assert any(
        row.get("kind") == "authenticated_retry_candidates_promoted_on_reconcile"
        for row in state.memory
    )


def test_typed_state_snapshot_is_recorded_once_for_prefix_reuse() -> None:
    assembler = HostTargetPromptAssembler()
    state = _state(obligations={})
    first_prompt = assembler(state)
    first_turn = {
        "decision": "execute_tools",
        "phase_label": "validate",
        "tool_calls": [
            {
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/"},
            }
        ],
        "_host_target_context_message": first_prompt.context_message,
    }

    updated, _condition = validate_agent_decision_turn(state, first_turn)
    second_prompt = assembler(updated)

    # The exact snapshot the model saw is recorded once. It becomes part of the
    # next provider prefix, so the following request can reuse the prior prompt
    # instead of replacing a mutable tail and paying for the whole suffix again.
    assert first_prompt.messages[0] == second_prompt.messages[0]
    assert sum(
        1
        for message in second_prompt.messages
        if message == second_prompt.context_message
    ) == 1
    assert second_prompt.messages[-1] != first_prompt.messages[-1]
    assert second_prompt.segment_metrics["transient_contexts_omitted"] == 0
    context_content = first_prompt.context_message["content"]
    assert any(
        row.get("content") == context_content
        for row in updated.transcript
        if isinstance(row, dict)
    )
    assert any(
        message.get("content") == context_content
        for message in second_prompt.messages
    )


def test_repeated_turns_keep_one_replay_safe_context_anchor() -> None:
    assembler = HostTargetPromptAssembler()
    state = _state(obligations={})
    context_sizes: list[int] = []

    for turn_index in range(1, 9):
        prompt = assembler(state)
        context_sizes.append(len(prompt.context_message["content"]))
        assert sum(
            row == prompt.context_message for row in prompt.messages
        ) == 1
        state, condition = validate_agent_decision_turn(
            state,
            {
                "decision": "execute_tools",
                "phase_label": "validate",
                "tool_calls": [
                    {
                        "call_id": f"call-{turn_index}",
                        "tool_id": "curl_http_probe",
                        "arguments": {
                            "url": f"http://target.test/item?id={turn_index}"
                        },
                    }
                ],
                "_host_target_context_message": prompt.context_message,
            },
        )
        assert condition == "execute_tools"
        state.transcript.append(
            {
                "role": "tool",
                "tool_call_id": f"call-{turn_index}",
                "content": '{"kind":"tool_result","status":"success","summary":"ok"}',
            }
        )
        state.pending_tool_calls = []

    assert max(context_sizes) - min(context_sizes) < 1_000
    replayable = [
        row for row in state.transcript if row.get("context_replay_safe")
    ]
    assert len(replayable) == 8
    assert len({
        (row.get("context_turn_index"), row.get("content"))
        for row in replayable
    }) == 8
    final_prompt = assembler(state)
    assert final_prompt.segment_metrics["replay_context_message_count"] == 8
    assert final_prompt.segment_metrics["replay_contexts_omitted"] == 0


def test_resume_filter_keeps_replay_safe_context_and_drops_legacy_snapshots() -> None:
    legacy = {
        "role": "user",
        "content": json.dumps({"kind": "current_target_state", "turn_index": 1}),
    }
    replayable = {
        **legacy,
        "context_replay_safe": True,
        "context_turn_index": 1,
    }

    assert _is_transient_target_context_message(legacy) is True
    assert _is_transient_target_context_message(replayable) is False


def test_host_turns_keep_durable_history_and_context_tails_append_only() -> None:
    assembler = HostTargetPromptAssembler()
    prompts: list[tuple[dict[str, Any], ...]] = []
    calls = 0

    def model_turn(state: HostTargetLoopState) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        prompt = assembler(state)
        prompts.append(prompt.messages)
        if calls < 3:
            return {
                "decision": "execute_tools",
                "phase_label": "validate",
                "tool_calls": [
                    {
                        "call_id": f"call-cache-probe-{calls}",
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": f"http://target.test/item?id={calls}"},
                    }
                ],
                "_host_target_context_message": prompt.context_message,
            }
        return {
            "decision": "finish",
            "phase_label": "close",
            "_host_target_context_message": prompt.context_message,
        }

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda calls, _state: tuple(
            {
                "call_id": call["call_id"],
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "HTTP/1.1 200 OK",
            }
            for call in calls
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=4,
    )

    result = runner.run(_state(obligations={}, input_points=[], discovered_endpoints=[]))

    assert result.status == "finished", result.reason
    assert len(prompts) == 3
    # The complete prior provider request is now a byte-stable prefix. The next
    # prompt appends the new decision/tool context after it.
    assert prompts[1][: len(prompts[0])] == prompts[0]
    assert prompts[2][: len(prompts[1])] == prompts[1]
    assert any(
        row.get("context_replay_safe")
        for row in result.state.transcript
        if isinstance(row, dict)
    )


def test_finish_rejects_untried_model_classes_and_unreviewed_units() -> None:
    state = _state(
        obligations={},
        coverage_gaps={
            "coverage_requirements": [
                {
                    "class": "open_redirect",
                    "class_basis": "model",
                    "unit": {
                        "endpoint": "http://target.test/item",
                        "method": "GET",
                        "location": "query",
                        "name": "next",
                    },
                },
                {
                    "class": "ssti",
                    "class_basis": "floor",
                    "unit": {
                        "endpoint": "http://target.test/item",
                        "method": "GET",
                        "location": "query",
                        "name": "next",
                    },
                },
            ],
            "unreviewed_units": [
                {
                    "endpoint": "http://target.test/item",
                    "method": "GET",
                    "location": "query",
                    "name": "next",
                }
            ],
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "finish", "phase_label": "close"},
    )

    assert condition == ""
    rejection = json.loads(updated.transcript[-1]["content"])
    assert rejection["kind"] == "finish_rejected"
    assert rejection["reason"] == "completion_policy_blocking_debt"
    assert rejection["blocking_debt_count"] > 0
    assert {
        row["class"] for row in rejection["remaining_coverage_requirements"]
    }.issuperset({"open_redirect", "ssrf"})
    assert rejection["unreviewed_applicability_units"] == []


def test_finish_rejects_unvisited_endpoints_discovered_from_tool_bytes() -> None:
    state = _state(
        obligations={},
        discovered_endpoints=[
            {
                "endpoint": "http://target.test/vulnerabilities/sqli/",
                "method": "GET",
                "source_ref": "ev-index",
            }
        ],
        visited_endpoints=[],
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {"decision": "finish", "phase_label": "close"},
    )

    rejection = json.loads(updated.transcript[-1]["content"])
    assert rejection["reason"] == "completion_policy_blocking_debt"
    assert any(
        row["kind"] == "endpoint_visit"
        for row in rejection["blocking_debts"]
    )
    assert rejection["unvisited_surface_endpoints"] == [
        {
            "endpoint": "http://target.test/vulnerabilities/sqli",
            "method": "GET",
            "source_ref": "ev-index",
                "frontier_priority": 6,
                "frontier_reasons": ["nested_application_route"],
        }
    ]


def test_finish_rejects_model_applicable_class_without_a_verdict() -> None:
    unit = {
        "endpoint": "http://target.test/vulnerabilities/xss_d",
        "method": "GET",
        "location": "query",
        "name": "default",
    }
    state = _state(
        obligations={},
        input_points=[unit],
        coverage_gaps={"unreviewed_units": [], "coverage_requirements": []},
        applicability_records=[
            {
                **unit,
                "classes": ["xss"],
                "narrowed": [],
                "basis": ["the selected value feeds a client-side DOM sink"],
                "reason": "xss remains applicable; browser execution was not achieved",
                "decided_by": "model",
            }
        ],
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {"decision": "finish", "phase_label": "close"},
    )

    rejection = json.loads(updated.transcript[-1]["content"])
    assert rejection["reason"] == "completion_policy_blocking_debt"
    assert any(
        row["kind"] == "mechanism"
        for row in rejection["blocking_debts"]
    )
    requirements = rejection["remaining_coverage_requirements"]
    assert len(requirements) == 1
    requirement = requirements[0]
    assert requirement["class"] == "xss"
    assert requirement["unit"] == unit
    assert requirement["basis"] in {
        "model_applicability_requires_verdict_or_narrowing",
        "surface_semantics_requires_review_or_justified_narrowing",
    }
    assert requirement["evidence_shape"]


def test_visiting_a_static_discovered_endpoint_is_an_observation() -> None:
    state = _state(
        obligations={},
        discovered_endpoints=[
            {
                "endpoint": "http://target.test/vulnerabilities/sqli/",
                "method": "GET",
                "source_ref": "ev-index",
            }
        ],
        visited_endpoints=["http://target.test/vulnerabilities/sqli/"],
    )

    assert unvisited_surface_endpoints(state) == []
    assert unreviewed_visited_endpoints(state) == []


def test_blocked_surface_review_remains_incomplete_coverage() -> None:
    state = _state(
        obligations={},
        discovered_endpoints=[
            {
                "endpoint": "http://target.test/account/delete",
                "method": "GET",
                "source_ref": "ev-index",
            }
        ],
        surface_review_records=[
            {
                "endpoint": "http://target.test/account/delete",
                "method": "GET",
                "disposition": "blocked",
                "basis": ["the link is a state-changing account action"],
                "reason": "requesting it would destroy target state",
                "decided_by": "model",
            }
        ],
    )

    assert unvisited_surface_endpoints(state)[0]["endpoint"].endswith(
        "/account/delete"
    )
    reading = settlement_reading(state)
    assert reading["complete"] is False
    assert reading["counts"]["endpoint_visit"] == 1
    assert reading["canonical_coverage"]["endpoint_visit_debt_count"] == 1


def test_terminal_surface_review_is_preserved_when_a_duplicate_tries_to_downgrade_it() -> None:
    state = _state(
        obligations={},
        surface_review_records=[
            {
                "endpoint": "http://target.test/static",
                "method": "GET",
                "disposition": "tested",
                "basis": ["baseline page was reviewed"],
                "evidence_refs": ["ev-static"],
                "reason": "The endpoint semantics were reviewed.",
            }
        ],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/static",
                    "method": "GET",
                    "disposition": "blocked",
                    "basis": ["new uncertainty"],
                    "evidence_refs": [],
                    "reason": "Re-open the endpoint for more work.",
                }
            ],
        },
    )

    assert condition == ""
    assert updated.surface_review_records[0]["disposition"] == "tested"
    assert any(
        row.get("kind") == "surface_review_terminal_preserved"
        and row.get("discarded_disposition") == "blocked"
        for row in updated.memory
    )


def test_surface_review_without_observed_basis_does_not_close_the_endpoint() -> None:
    state = _state(
        obligations={},
        discovered_endpoints=[
            {
                "endpoint": "http://target.test/account/delete",
                "method": "GET",
                "source_ref": "ev-index",
            }
        ],
        surface_review_records=[
            {
                "endpoint": "http://target.test/account/delete",
                "method": "GET",
                "disposition": "blocked",
                "basis": [],
                "reason": "looks risky",
            }
        ],
    )

    assert unvisited_surface_endpoints(state)[0]["endpoint"].endswith("/account/delete")


def test_model_applicability_requires_a_verdict_or_an_explicit_narrowing() -> None:
    unit = {
        "endpoint": "http://target.test/graphql",
        "method": "POST",
        "location": "body_json",
        "name": "query",
    }
    state = _state(
        obligations={},
        input_points=[unit],
        coverage_gaps={"unreviewed_units": [unit], "coverage_requirements": []},
        applicability_records=[
            {
                **unit,
                "classes": ["graphql_batching_abuse"],
                "basis": ["the response accepted a JSON operation envelope"],
                "narrowed": [],
                "reason": "",
                "decided_by": "model",
            }
        ],
    )

    unresolved = unresolved_coverage_requirements(state)
    assert len(unresolved) == 1
    assert unresolved[0]["class"] == "graphql_batching_abuse"
    assert unresolved[0]["unit"]["name"] == "query"
    assert unresolved[0]["basis"] == (
        "model_applicability_requires_verdict_or_narrowing"
    )
    assert unreviewed_applicability_units(state) == []


def test_terminal_hypothesis_does_not_hide_other_inputs_on_the_same_endpoint() -> None:
    first = {
        "endpoint": "http://target.test/search",
        "method": "GET",
        "location": "query",
        "name": "q",
    }
    second = {
        "endpoint": "http://target.test/search",
        "method": "GET",
        "location": "query",
        "name": "sort",
    }
    state = _state(
        obligations={},
        input_points=[first, second],
        coverage_gaps={
            "unreviewed_units": [first, second],
            "unreviewed_unit_count": 2,
        },
        hypotheses=[
            {
                "id": "hyp-q",
                "claim": "q is reflected",
                "claim_class": "xss",
                "target": first["endpoint"],
                "method": "GET",
                "location": "query",
                "parameter": "q",
                "status": "accepted",
            }
        ],
    )

    unresolved = unreviewed_applicability_units(state, limit=None)

    assert [row["name"] for row in unresolved] == ["sort"]


def test_terminal_hypothesis_cannot_be_mutated_in_place() -> None:
    state = _state(
        obligations={
            "obligation:hypothesis:hyp-accepted": {
                "id": "obligation:hypothesis:hyp-accepted",
                "source_hypothesis_id": "hyp-accepted",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "accepted",
            }
        },
        hypotheses=[
            {
                "id": "hyp-accepted",
                "claim": "The id parameter reaches SQL.",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "status": "accepted",
            }
        ],
    )

    with pytest.raises(ValueError, match="terminal_hypothesis_cannot_be_mutated"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/item"},
                    }
                ],
                "hypothesis_updates": [
                    {
                        "id": "hyp-accepted",
                        "claim": "A different SQL proposition.",
                        "claim_class": "sqli",
                        "target": "http://target.test/item",
                        "method": "GET",
                        "parameter": "id",
                        "status": "testing",
                    }
                ],
            },
        )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item"},
                }
            ],
            "hypothesis_updates": [
                {
                    "id": "hyp-refined",
                    "claim": "A narrower SQL proposition needs new proof.",
                    "claim_class": "sqli",
                    "target": "http://target.test/item",
                    "method": "GET",
                    "parameter": "id",
                    "status": "testing",
                }
            ],
        },
    )

    statuses = {row["id"]: row["status"] for row in updated.hypotheses}
    assert statuses["hyp-accepted"] == "accepted"
    assert statuses["hyp-refined"] == "testing"


def test_applicability_narrowing_uses_canonical_unit_identity() -> None:
    requirement_unit = {
        "endpoint": "http://target.test/vulnerabilities/sqli/",
        "method": "GET",
        "location": "query",
        "name": "id",
    }
    state = _state(
        obligations={},
        input_points=[requirement_unit],
        coverage_gaps={
            "unreviewed_units": [],
            "coverage_requirements": [
                {
                    "unit": requirement_unit,
                    "class": "ssti",
                    "class_basis": "model",
                }
            ],
        },
        applicability_records=[
            {
                "endpoint": "http://target.test/vulnerabilities/sqli",
                "method": "get",
                "location": "url",
                "name": "id",
                "classes": [],
                "basis": ["literal delimiters were returned without evaluation"],
                    "narrowed": ["ssti", "sqli"],
                "reason": "no template sink was observed",
            }
        ],
    )

    assert unresolved_coverage_requirements(state) == []


def test_non_claim_surface_classes_do_not_create_finish_gates() -> None:
    unit = {
        "endpoint": "http://target.test/login.php",
        "method": "POST",
        "location": "body_form",
        "name": "username",
    }
    state = _state(
        obligations={},
        input_points=[unit],
        coverage_gaps={
            "unreviewed_units": [],
            "coverage_requirements": [
                {
                    "unit": unit,
                    "class": "authentication_surface",
                    "class_basis": "model",
                }
            ],
        },
    )

    assert unresolved_coverage_requirements(state) == []


def test_an_unknown_class_enters_proof_work_only_when_the_model_hypothesises_it() -> None:
    updated, _condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "execute_tools",
            "hypothesis_updates": [
                {
                    "id": "hyp-graphql-batching",
                    "claim": "Batching two aliases bypasses the per-request rate limit.",
                    "claim_class": "graphql_batching_abuse",
                    "target": "http://target.test/graphql",
                    "method": "POST",
                    "parameter": "query",
                    "evidence_criteria": ["both alias results are returned in one response"],
                    "falsification_criteria": ["the second alias is rejected or throttled"],
                    "status": "hypothesis",
                }
            ],
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/graphql"},
                }
            ],
        },
    )

    assert any(
        row.get("claim_class") == "graphql_batching_abuse"
        for row in updated.obligations.values()
    )


def test_surface_hints_create_review_debt_without_a_fixed_class_matrix() -> None:
    unit = {
        "endpoint": "http://target.test/item",
        "method": "GET",
        "location": "query",
        "name": "id",
    }
    state = _state(
        obligations={},
        input_points=[unit],
        coverage_gaps={
            "unreviewed_units": [unit],
            "coverage_requirements": [],
        },
    )

    # The observed `id` shape creates one concrete SQLi review question for this
    # input. The model can test it or narrow it with evidence; this is not a full
    # vulnerability-class product over every discovered input.
    unresolved = unresolved_coverage_requirements(state)
    assert len(unresolved) == 1
    assert unresolved[0]["class"] == "sqli"
    assert unresolved[0]["unit"]["name"] == "id"
    assert unresolved[0]["basis"] == (
        "surface_semantics_requires_review_or_justified_narrowing"
    )
    assert [
        (row["endpoint"], row["method"], row["location"], row["name"])
        for row in unreviewed_applicability_units(state)
    ] == [(unit["endpoint"], unit["method"], unit["location"], unit["name"])]

    hint_state = state.model_copy(deep=True)
    hint_state.turn_index = 6
    _append_coverage_lane_checkpoint(hint_state)
    hint_message = json.loads(hint_state.transcript[-1]["content"])
    assert {
        row["class"]
            for row in hint_message["breadth_candidates"]
            if row.get("kind") == "mechanism"
    } == {"sqli"}

    state.applicability_records = [
        {
            **unit,
            "classes": [],
            "narrowed": ["sqli"],
            "basis": ["The control accepts an opaque lookup key."],
            "reason": "No target-observed mechanism is currently supported.",
            "decided_by": "model",
        }
    ]
    state.coverage_gaps["unreviewed_units"] = []

    assert unresolved_coverage_requirements(state) == []
    assert unreviewed_applicability_units(state) == []


def test_successful_request_automatically_records_input_review_without_a_class() -> None:
    unit = {
        "endpoint": "http://target.test/search",
        "method": "POST",
        "location": "body_form",
        "name": "q",
        "declared_type": "text",
    }
    state = _state(
        obligations={},
        input_points=[unit],
        coverage_gaps={"unreviewed_units": [unit]},
        evidence_opportunities=[
            {
                "opportunity_id": "opp-search",
                "target": unit["endpoint"],
                "method": "POST",
                "parameter": "q",
                "evidence_refs": ["ev-search-control"],
            }
        ],
    )
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": "HTTP/1.1 200 OK",
        "request_arguments": {
            "url": unit["endpoint"],
            "method": "POST",
            "body": "q=control",
        },
        "evidence_refs": ["ev-search-control"],
    }

    _merge_exercised_input_coverage(state, result)
    _synchronize_coverage_guidance(state)

    assert len(state.applicability_records) == 1
    record = state.applicability_records[0]
    assert record["name"] == "q"
    assert record["classes"] == []
    assert record["decided_by"] == "tool_effect"
    assert "ev-search-control" in record["basis"]
    assert unreviewed_applicability_units(state) == []
    assert len(open_evidence_opportunities(state)) == 1

    state.evidence_opportunities = [
        {
            "opportunity_id": "opp-strong-effect",
            "target": unit["endpoint"],
            "method": "POST",
            "parameter": "q",
            "evidence_refs": ["ev-search-control"],
        }
    ]
    assert len(open_evidence_opportunities(state)) == 1
    state.applicability_records[0]["decided_by"] = "model"
    assert len(open_evidence_opportunities(state)) == 1


def test_more_than_sixty_four_input_reviews_are_not_forgotten() -> None:
    units = [
        {
            "endpoint": f"http://target.test/items/{index}",
            "method": "GET",
            "location": "query",
            "name": "id",
        }
        for index in range(100)
    ]
    state = _state(
        obligations={},
        input_points=units,
        applicability_records=[
            {
                **unit,
                "classes": [],
                "basis": [f"ev-{index}"],
                "reason": "A target-bound request exercised this field.",
                "decided_by": "tool_effect",
            }
            for index, unit in enumerate(units)
        ],
    )

    _synchronize_coverage_guidance(state)

    assert len(state.applicability_records) == 100
    assert unreviewed_applicability_units(state, limit=None) == []


def test_inventory_truncation_is_explicit_partial_coverage() -> None:
    units = [
        {
            "endpoint": f"http://target.test/items/{index}",
            "method": "GET",
            "location": "query",
            "name": "id",
        }
        for index in range(2_050)
    ]
    state = _state(obligations={}, input_points=units)

    _synchronize_coverage_guidance(state)
    reading = settlement_reading(state)

    assert state.inventory_overflow["input_points"] == 2
    assert reading["counts"]["inventory_overflow"] == 1
    assert reading["complete"] is False


def test_model_declared_unknown_evidence_contract_overrides_class_defaults() -> None:
    target = "http://target.test/workflow"
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "kind": "callback",
                "target": target,
                "evidence_refs": ["ev-custom-effect"],
            }
        ],
    )
    contract = {
        "required_evidence_kinds": ["callback"],
        "one_of_evidence_kinds": [],
        "evidence_shape": "target-specific effect observed through a callback",
    }

    missing = _missing_claim_lane_evidence(
        state,
        claim_class="novel_workflow_confusion",
        target=target,
        evidence_refs=["ev-custom-effect"],
        contract=contract,
    )

    assert missing == ""
    assert _missing_claim_lane_evidence(
        state,
        claim_class="novel_workflow_confusion",
        target=target,
        evidence_refs=["ev-custom-effect"],
        contract={**contract, "required_evidence_kinds": ["different_effect"]},
    ).startswith("claim_evidence_contract_unsatisfied")


def test_claim_with_unknown_evidence_ref_is_deferred_before_judge() -> None:
    target = "http://target.test/"
    state = _state(
        target=target,
        evidence_refs=["ev-known"],
        evidence_index={
            "ev-known": {
                "tool_id": "curl_http_probe",
                "summary": "known target observation",
            }
        },
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_class": "target_review",
                "claim_kind": "coverage",
                "target": target,
                "method": "GET",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-known"],
            }
        },
    )

    with pytest.raises(ValueError) as excinfo:
        validate_agent_decision_turn(
            state,
            {
                "decision": "submit_claims",
                "phase_label": "validate",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:objective:target_review",
                        "claim_class": "target_review",
                        "claim_kind": "coverage",
                        "claim_goal": "refute",
                        "target": target,
                        "method": "GET",
                        "evidence_refs": ["ev-known", "ev-fabricated"],
                        "reason": "The cited evidence disproves the review proposition.",
                    }
                ],
            },
        )

    assert "claim_evidence_ref_unknown:ev-fabricated" in str(excinfo.value)


def test_opportunity_facts_satisfy_evidence_contracts_after_fact_compaction() -> None:
    weak_target = "http://target.test/"
    docs_target = "http://target.test/docs"
    state = _state(
        obligations={},
        evidence_facts=[],
        evidence_opportunities=[
            {
                "opportunity_id": "weak-session",
                "target": weak_target,
                "method": "GET",
                "parameter": "",
                    "fact_kinds": [
                        "insecure_session_cookie",
                        "session_cookie_reading",
                        "session_cookie_script_access",
                    ],
                "evidence_refs": ["ev-weak"],
                "suggested_claim_classes": ["weak_session"],
            },
            {
                "opportunity_id": "directory-listing",
                "target": docs_target,
                "method": "GET",
                "parameter": "",
                "fact_kinds": ["directory-listing", "http_response"],
                "evidence_refs": ["ev-docs"],
                "suggested_claim_classes": ["info_disclosure"],
            },
        ],
    )

    assert _missing_claim_lane_evidence(
        state,
        claim_class="weak_session",
        target=weak_target,
        evidence_refs=["ev-weak"],
        contract=proof_lane_contract("weak_session"),
    ) == ""
    assert _missing_claim_lane_evidence(
        state,
        claim_class="info_disclosure",
        target=docs_target,
        evidence_refs=["ev-docs"],
        contract=proof_lane_contract("info_disclosure"),
    ) == ""


def test_same_surface_class_evidence_can_close_an_equivalent_reviewed_unit() -> None:
    endpoint = "http://target.test/xss_s"
    accepted = {
        "endpoint": endpoint,
        "method": "POST",
        "location": "body_form",
        "name": "message",
    }
    equivalent = {**accepted, "name": "name"}
    state = _state(
        obligations={
            "obligation:xss": {
                "id": "obligation:xss",
                "claim_class": "xss",
                "target": endpoint,
                "method": "POST",
                "parameter": "message",
                "status": "accepted",
                "evidence_refs": ["ev-browser-xss"],
            }
        },
        input_points=[accepted, equivalent],
        applicability_records=[
            {
                **equivalent,
                "classes": ["xss"],
                "basis": ["ev-browser-xss"],
                "narrowed": [],
                "reason": "The same browser proof covers this form field.",
            }
        ],
    )

    assert unresolved_coverage_requirements(state) == []

    state.applicability_records[0]["basis"] = ["ev-unrelated"]
    assert len(unresolved_coverage_requirements(state)) == 1


def test_abbreviated_evidence_suffixes_in_prose_close_a_covered_unit() -> None:
    endpoint = "http://target.test/vulnerabilities/xss_s"
    accepted = {
        "endpoint": endpoint,
        "method": "POST",
        "location": "body_form",
        "name": "message",
    }
    equivalent = {**accepted, "name": "name"}
    full_ref = "ev_tool_run_namespace:c58dc1d19c97827b9eba7b06"
    shorthand_ref = "79de51b7e30b10fca0e04bf0"
    state = _state(
        obligations={
            "obligation:xss": {
                "id": "obligation:xss",
                "claim_class": "xss",
                "target": endpoint,
                "method": "POST",
                "parameter": "message",
                "status": "accepted",
                "evidence_refs": [full_ref],
            }
        },
        input_points=[accepted, equivalent],
        applicability_records=[
            {
                **equivalent,
                "classes": ["xss"],
                "basis": [
                    f"A browser proof executed the stored value ({full_ref}, :{shorthand_ref})"
                ],
                "narrowed": [],
                "reason": "The same browser proof covers this form field.",
            }
        ],
    )

    assert unresolved_coverage_requirements(state) == []


def test_empty_applicability_shell_does_not_count_as_review() -> None:
    unit = {
        "endpoint": "http://target.test/item",
        "method": "GET",
        "location": "query",
        "name": "id",
    }
    state = _state(
        obligations={},
        input_points=[unit],
        coverage_gaps={"unreviewed_units": [unit]},
        applicability_records=[{**unit, "classes": [], "basis": [], "narrowed": [], "reason": ""}],
    )

    assert unreviewed_applicability_units(state)[0]["name"] == "id"


def test_tool_result_surface_inventory_is_merged_in_one_turn() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-index",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/index.php"},
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-index",
                "tool_id": "curl_http_probe",
                "status": "success",
                "request_arguments": {"url": "http://target.test/index.php"},
                "discovered_endpoints": [
                    {
                        "endpoint": "http://target.test/vulnerabilities/exec/",
                        "method": "GET",
                        "source_ref": "ev-index",
                    }
                ],
                "discovered_input_points": [
                    {
                        "endpoint": "http://target.test/vulnerabilities/exec/",
                        "method": "POST",
                        "location": "body_form",
                        "name": "ip",
                        "source_ref": "ev-index",
                    }
                ],
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(_state(obligations={}))

    assert result.state.visited_endpoints == [
        "http://target.test/index.php"
    ]
    assert result.state.input_points[0]["name"] == "ip"
    assert result.state.discovered_endpoints[0]["endpoint"] == (
        "http://target.test/vulnerabilities/exec"
    )
    assert result.state.coverage_gaps["unreviewed_unit_count"] == 1
    assert result.state.coverage_gaps["unvisited_endpoint_count"] == 1
    assert result.state.coverage_gaps["unreviewed_visited_endpoint_count"] == 0


def test_redirect_to_login_is_not_a_content_visit() -> None:
    state = _state(obligations={})
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": "HTTP/1.1 302 Found\nLocation: ../../login.php\n\n",
        "request_arguments": {
            "url": "http://target.test/vulnerabilities/xss_r/",
            "method": "GET",
        },
        "evidence_refs": ["ev-login-redirect"],
    }

    _merge_observed_surface(state, result)
    assert state.visited_endpoints == []

    result["summary"] = "GET completed"
    result["payload"] = {"status_code": 302, "location": "../../login.php"}
    _merge_observed_surface(state, result)
    assert state.visited_endpoints == []

    result["summary"] = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html></html>"
    result.pop("payload")
    _merge_observed_surface(state, result)
    assert state.visited_endpoints == ["http://target.test/vulnerabilities/xss_r"]


def test_followed_redirect_chain_is_not_a_content_visit() -> None:
    target = "http://target.test/protected"
    state = _state(obligations={}, target_state={})
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": (
            "HTTP/1.1 302 Found\nLocation: /login.php\n\n"
            "HTTP/1.1 200 OK\nContent-Type: text/html\n\n"
            "<html>login form</html>"
        ),
        "request_arguments": {"url": target, "method": "GET"},
        "evidence_refs": ["ev-followed-login-redirect"],
    }

    _merge_observed_surface(state, result)

    assert state.visited_endpoints == []
    assert state.target_state["post_auth_retry_surfaces"][0]["endpoint"] == target


def test_observed_post_records_method_aware_endpoint_visit() -> None:
    target = "http://target.test/guestbook"
    state = _state(target=target)
    result = {
        "tool_id": "curl_http_probe",
        "status": "success",
        "summary": "HTTP/1.1 200 OK",
        "payload": {"body": "guestbook entry accepted"},
        "request_arguments": {
            "url": target,
            "method": "POST",
            "body": "message=probe",
        },
    }

    _merge_observed_surface(state, result)

    assert state.visited_endpoints == [target]
    assert state.visited_endpoint_methods[target] == ["POST"]


def test_tool_search_result_rows_are_visible_to_the_agent() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-search",
                    "tool_id": "tool_search",
                    "arguments": {"query": "parameter discovery"},
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-search",
                "tool_id": "tool_search",
                "status": "success",
                "summary": "Tool Runtime search returned 1 capability result.",
                "payload": {
                    "type": "tool_search_result",
                    "query": "parameter discovery",
                    "results": [
                        {
                            "tool_id": "arjun_parameter_discovery",
                            "purpose": "Discover hidden HTTP parameters.",
                            "capabilities": ["parameter_discovery"],
                            "schema": "tool_detail",
                            "required_arguments": ["url"],
                            "schema_summary": "required=url; arguments=url:string, method:string",
                        }
                    ],
                },
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(_state(obligations={}))
    tool_message = next(
        row for row in result.state.transcript if row.get("role") == "tool"
    )

    assert "arjun_parameter_discovery" in tool_message["content"]
    assert "Discover hidden HTTP parameters" in tool_message["content"]
    assert result.state.tool_shortlist[0]["tool_id"] == "arjun_parameter_discovery"
    context = json.loads(
        HostTargetPromptAssembler()(result.state).context_message["content"]
    )
    assert context["capability_shortlist"][0]["tool_id"] == (
        "arjun_parameter_discovery"
    )
    assert context["capability_shortlist"][0]["required_arguments"] == ["url"]
    assert "url:string" in context["capability_shortlist"][0]["schema_summary"]

    _merge_tool_shortlist(
        result.state,
        {
            "tool_id": "arjun_parameter_discovery",
            "status": "success",
        },
    )
    assert result.state.tool_shortlist[0]["used_count"] == 1

    _merge_tool_shortlist(
        result.state,
        {"tool_id": "knowledge_search", "status": "success"},
    )
    assert result.state.source_tools_used == ["knowledge"]


def test_model_can_add_a_structured_surface_the_parser_cannot_see() -> None:
    updated, _condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "execute_tools",
            "surface_endpoint_updates": [
                {
                    "endpoint": "http://target.test/api/graphql",
                    "method": "POST",
                    "source_ref": "ev-js-bundle",
                },
                {
                    "endpoint": "http://outside.test/collect",
                    "method": "POST",
                    "source_ref": "untrusted-model-output",
                }
            ],
            "input_unit_updates": [
                {
                    "endpoint": "http://target.test/api/graphql",
                    "method": "POST",
                    "location": "body_json",
                    "name": "operationName",
                    "source_ref": "ev-js-bundle",
                },
                {
                    "endpoint": "http://outside.test/collect",
                    "method": "POST",
                    "location": "body_json",
                    "name": "event",
                    "source_ref": "untrusted-model-output",
                }
            ],
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/api/graphql"},
                }
            ],
        },
    )

    assert updated.input_points[0]["name"] == "operationName"
    assert updated.discovered_endpoints[0]["endpoint"] == "http://target.test/api/graphql"
    assert all("outside.test" not in row["endpoint"] for row in updated.input_points)
    assert all("outside.test" not in row["endpoint"] for row in updated.discovered_endpoints)
    assert updated.coverage_gaps["unreviewed_unit_count"] == 1


def test_judged_class_and_justified_narrowing_close_coverage_requirements() -> None:
    unit = {
        "endpoint": "http://target.test/item",
        "method": "GET",
        "location": "query",
        "name": "next",
    }
    obligations = {
        "obligation:redirect": {
            "id": "obligation:redirect",
            "claim_class": "open_redirect",
            "target": "http://target.test/item?next=x",
            "method": "GET",
            "parameter": "next",
            "status": "refuted",
        },
        "obligation:sqli": {
            "id": "obligation:sqli",
            "claim_class": "sqli",
            "target": "http://target.test/item?next=x",
            "method": "GET",
            "parameter": "next",
            "status": "accepted",
        },
    }
    state = _state(
        obligations=obligations,
        coverage_gaps={
            "coverage_requirements": [
                {"class": "open_redirect", "unit": unit, "class_basis": "model"},
                {"class": "ssti", "unit": unit, "class_basis": "model"},
            ],
            "unreviewed_units": [unit],
        },
        applicability_records=[
            {
                "endpoint": unit["endpoint"],
                "method": unit["method"],
                "location": unit["location"],
                "name": unit["name"],
                "classes": ["sqli"],
                "narrowed": ["ssti", "ssrf"],
                "basis": ["ev-static-response"],
                "reason": "The observed response is static and evaluates no template expression.",
                "decided_by": "model",
            }
        ],
    )

    assert unresolved_coverage_requirements(state) == []
    assert unreviewed_applicability_units(state) == []


def test_decision_records_model_applicability_without_second_platform_judge() -> None:
    unit = {
        "endpoint": "http://target.test/search",
        "method": "GET",
        "location": "query",
        "name": "q",
    }
    updated, _condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "finish",
            "applicability_records": [
                {
                    **unit,
                    "classes": ["sqli", "xss", "ssti"],
                    "basis": ["observed reflected query value", "SQL error differential"],
                    "reason": "Observed response semantics support these mechanism candidates.",
                }
            ],
        },
    )

    assert updated.applicability_records == [
        {
            **unit,
            "classes": ["sqli", "xss", "ssti"],
            "basis": ["observed reflected query value", "SQL error differential"],
            "narrowed": [],
            "reason": "Observed response semantics support these mechanism candidates.",
            "decided_by": "model",
        }
    ]


def test_applicability_narrowed_must_list_class_codes_not_booleans() -> None:
    with pytest.raises(ValueError, match="applicability_narrowed_must_list_class_codes"):
        validate_agent_decision_turn(
            _state(obligations={}),
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/"},
                    }
                ],
                "applicability_records": [
                    {
                        "endpoint": "http://target.test/search",
                        "method": "GET",
                        "location": "query",
                        "name": "q",
                        "classes": ["open_redirect"],
                        "narrowed": ["True"],
                        "basis": ["no Location header"],
                        "reason": "not applicable",
                    }
                ],
            },
        )


def test_tool_observations_are_promoted_to_bounded_durable_target_state() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-evidence",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item?id=1"},
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-evidence",
                "tool_id": "curl_http_probe",
                "status": "success",
                "evidence_refs": ["ev-canonical"],
                "evidence_records": [
                    {
                        "evidence_id": "ev-canonical",
                        "artifact_uri": "artifacts/ev-canonical.json",
                        "artifact_hash": "sha256:abc",
                        "summary": "baseline and candidate responses differ",
                        "target_binding": {"url": "http://target.test/item?id=1"},
                    }
                ],
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(
        _state(
            recent_results=[
                {"call_id": f"old-{index}", "status": "success"}
                for index in range(80)
            ],
            evidence_refs=[f"ev-old-{index}" for index in range(600)],
        )
    )

    assert len(result.state.recent_results) == 64
    assert len(result.state.evidence_refs) == 512
    assert "ev-canonical" in result.state.evidence_refs
    observations = result.state.target_state["observations"]
    assert observations == [
        {
            "observation_id": "ev-canonical",
            "tool_id": "curl_http_probe",
            "status": "success",
            "turn_index": 1,
            "target": "http://target.test/item?id=1",
            "method": "",
            "url": "http://target.test/item?id=1",
            "summary": "baseline and candidate responses differ",
            "key_facts": [],
            "artifact_uri": "artifacts/ev-canonical.json",
            "artifact_hash": "sha256:abc",
            "observed_at": "",
        }
    ]
    assert result.state.target_state["observation_count"] == 1


def test_resource_read_marks_only_the_explicit_evidence_record_as_read() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-read",
                    "tool_id": "resource_read",
                    "arguments": {"uri": "item.json"},
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-read",
                "tool_id": "resource_read",
                "status": "success",
                "evidence_refs": ["ev-one"],
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(
        _state(
            evidence_index={
                "ev-one": {
                    "evidence_id": "ev-one",
                    "artifact_uri": "/tmp/one/item.json",
                },
                "ev-two": {
                    "evidence_id": "ev-two",
                    "artifact_uri": "/tmp/two/item.json",
                },
            }
        )
    )

    assert result.state.evidence_index["ev-one"]["agent_read"] is True
    assert "agent_read" not in result.state.evidence_index["ev-two"]


def test_successful_tool_without_top_level_summary_still_has_a_usable_observation() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-bash",
                    "tool_id": "kali_bash_exec",
                    "arguments": {"command": "curl -s http://target.test/"},
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-bash",
                "tool_id": "kali_bash_exec",
                "status": "success",
                "summary": "",
                "payload": {
                    "status": 200,
                    "stdout": "DVWA login page",
                },
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(_state(obligations={}))

    tool_message = next(
        row for row in result.state.transcript if row.get("role") == "tool"
    )
    content = json.loads(tool_message["content"])
    assert content["summary"]
    assert "DVWA login page" in content["summary"]
    assert result.state.target_state["observations"][0]["summary"]
    assert "DVWA login page" in result.state.target_state["observations"][0]["summary"]
    durable = result.state.recent_results[-1]
    assert "DVWA login page" in durable["summary"]
    assert "payload" not in durable
    assert "envelope" not in durable
    assert "evidence_records" not in durable


def test_successful_tool_evidence_is_already_read_without_a_second_resource_read() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-probe",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item?id=1"},
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-probe",
                "tool_id": "curl_http_probe",
                "status": "success",
                "evidence_refs": ["ev-tool"],
                "evidence_records": [
                    {
                        "evidence_id": "ev-tool",
                        "artifact_uri": "artifacts/runs/probe.txt",
                        "artifact_hash": "sha256:abc",
                    }
                ],
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(_state())

    assert result.state.evidence_index["ev-tool"]["agent_read"] is True


def test_artifact_resource_scheme_credits_the_read_even_with_double_artifacts() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-read",
                    "tool_id": "resource_read",
                    "arguments": {
                        "uri": "netsec://artifacts/artifacts/runs/probe.txt"
                    },
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-read",
                "tool_id": "resource_read",
                "status": "success",
                "evidence_refs": ["ev-read-envelope"],
                "request_arguments": {
                    "uri": "netsec://artifacts/artifacts/runs/probe.txt"
                },
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(
        _state(
            evidence_index={
                "ev-probe": {
                    "evidence_id": "ev-probe",
                    "artifact_uri": "artifacts/runs/probe.txt",
                }
            }
        )
    )

    assert result.state.evidence_index["ev-probe"]["agent_read"] is True


def test_artifact_resource_scheme_credits_workspace_artifact_path() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-read",
                    "tool_id": "resource_read",
                    "arguments": {
                        "uri": "netsec://artifacts/runs/probe.txt"
                    },
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-read",
                "tool_id": "resource_read",
                "status": "success",
                "evidence_refs": ["ev-read-envelope"],
                "request_arguments": {
                    "uri": "netsec://artifacts/runs/probe.txt"
                },
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(
        _state(
            evidence_index={
                "ev-probe": {
                    "evidence_id": "ev-probe",
                    "artifact_uri": "artifacts/runs/probe.txt",
                }
            }
        )
    )

    assert result.state.evidence_index["ev-probe"]["agent_read"] is True


def test_evidence_resource_uri_credits_that_evidence_id() -> None:
    evidence_id = "ev_tool_run:probe"
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-read",
                    "tool_id": "resource_read",
                    "arguments": {
                        "uri": f"netsec://evidence/{evidence_id}"
                    },
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "call_id": "call-read",
                "tool_id": "resource_read",
                "status": "success",
                "evidence_refs": ["ev-read-envelope"],
                "request_arguments": {
                    "uri": f"netsec://evidence/{evidence_id}"
                },
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(
        _state(
            evidence_index={
                evidence_id: {
                    "evidence_id": evidence_id,
                    "artifact_uri": "artifacts/runs/probe.txt",
                }
            }
        )
    )

    assert result.state.evidence_index[evidence_id]["agent_read"] is True


def test_execute_tools_does_not_duplicate_commands_in_assistant_json() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "reason": "probe once",
            "tool_calls": [
                {
                    "call_id": "call-1",
                    "tool_id": "kali_bash_exec",
                    "arguments": {"command": "printf 'large-command-marker'"},
                }
            ],
        },
    )

    assistant = next(row for row in state.transcript if row["role"] == "assistant")
    content = json.loads(assistant["content"])
    assert content["decision"] == "execute_tools"
    assert "tool_calls" not in content
    assert assistant["tool_calls"][0]["id"] == "call-1"


def test_historical_tool_arguments_are_bounded_after_execution() -> None:
    long_command = "echo " + ("x" * 20_000)
    state, _condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-large",
                    "tool_id": "kali_bash_exec",
                    "arguments": {"command": long_command},
                }
            ],
        },
    )

    assistant = next(row for row in state.transcript if row["role"] == "assistant")
    historical_arguments = assistant["tool_calls"][0]["function"]["arguments"]
    parsed = json.loads(historical_arguments)
    assert assistant["tool_calls"][0]["id"] == "call-large"
    assert len(historical_arguments) <= 600
    assert parsed["original_chars"] > 20_000
    assert "truncated_historical_arguments" in parsed


def test_contract_repair_names_the_judge_owned_path() -> None:
    correction = _contract_repair_correction(
        "obligation_status_requires_judge:"
        "obligation:custom:validated"
    )

    assert "Judge-owned" in correction
    assert "submit_claims" in correction


def test_contract_repair_explains_the_non_tool_terminal_paths() -> None:
    correction = _contract_repair_correction(
        "execute_tools requires at least one tool call"
    )

    assert "provider-native" in correction
    assert "finish" in correction
    assert "applicability_records" in correction
    assert "empty tool batch" in correction


def test_contract_repair_cycle_without_ledger_progress_stops_partial() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state()

    state = runner._model_contract_repair_state(
        state,
        {},
        ValueError("execute_tools requires at least one tool call"),
    )
    assert state.terminal_status == ""
    assert state.budget["contract_repair_cycles_without_ledger_progress"] == 1
    assert state.budget["contract_repair_without_tools"] is True

    state = runner._model_contract_repair_state(
        state,
        {},
        ValueError("record_state requires at least one coverage record"),
    )
    assert state.terminal_status == ""
    assert state.budget["contract_repair_cycles_without_ledger_progress"] == 2
    # Simulate both bounded recovery cycles having already been used. The next
    # no-progress cycle must still fail closed instead of recovering forever.
    state.budget["contract_recovery_count"] = 2

    state = runner._model_contract_repair_state(
        state,
        {},
        ValueError("execute_tools requires at least one tool call"),
    )

    assert state.terminal_status == "contract_repair_exhausted"
    assert state.budget["terminal_reason"] == "contract_repair_loop_no_progress"
    assert state.budget["exhausted_reason"] == "contract_repair_loop_no_progress"
    assert state.budget["coverage_disposition"] == (
        "partial_after_contract_repair_no_ledger_progress"
    )
    assert state.memory[-1]["kind"] == "contract_repair_loop_stopped"


def test_evidence_gap_correction_is_not_a_model_contract_failure() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={},
        budget={},
    )

    updated = runner._model_contract_repair_state(
        state,
        {},
        ValueError(
            'claim_lane_evidence_missing:{"deferred_claims":[]}'
        ),
    )

    assert updated.budget.get("model_contract_failures", 0) == 0
    assert updated.budget["workflow_correction_count"] == 1
    assert updated.budget["consecutive_model_contract_failures"] == 1


def test_exhausted_claim_repair_defers_one_claim_without_killing_target_session() -> None:
    obligation_id = "obligation:hyp-cmdi"
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            obligation_id: {
                "id": obligation_id,
                "claim_class": "command_injection",
                "target": "http://target.test/exec",
                "method": "POST",
                "parameter": "ip",
                "status": "ready_for_claim",
                "ready_for_claim": True,
            }
        },
        budget={"consecutive_model_contract_failures": 3},
    )

    updated = runner._model_contract_repair_state(
        state,
        {},
        ValueError(
            "claim_lane_evidence_missing:"
            f"{obligation_id}:command_injection_requires_command_output_or_bound_differential"
        ),
    )

    assert updated.terminal_status == ""
    assert updated.obligations[obligation_id]["status"] == "testing"
    assert updated.obligations[obligation_id]["ready_for_claim"] is False
    assert updated.budget["claim_repair_deferred_obligation_ids"] == [
        obligation_id
    ]
    assert updated.budget["claim_repair_active"] is False
    assert updated.memory[-1]["kind"] == "claim_repair_deferred"


def test_active_claim_repair_is_deferred_even_when_the_next_error_becomes_empty_claim() -> None:
    obligation_id = "obligation:hyp-setup"
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            obligation_id: {
                "id": obligation_id,
                "claim_class": "info_disclosure",
                "target": "http://target.test/setup.php",
                "status": "ready_for_claim",
                "ready_for_claim": True,
            }
        },
        budget={
            "consecutive_model_contract_failures": 3,
            "claim_repair_active": True,
            "claim_repair_obligation_ids": [obligation_id],
            "claim_repair_tool_turns_remaining": 2,
            "claim_repair_tool_calls_remaining": 8,
        },
    )

    updated = runner._model_contract_repair_state(
        state,
        {},
        ValueError(
            "submit_claims_requires_non_empty_claim_submissions: emit at least one"
        ),
    )

    assert updated.terminal_status == ""
    assert updated.obligations[obligation_id]["status"] == "testing"
    assert updated.budget["claim_repair_active"] is False
    assert updated.budget["claim_repair_deferred_obligation_ids"] == [
        obligation_id
    ]
    assert updated.memory[-1]["kind"] == "claim_repair_deferred"


def test_structured_lane_gap_defers_a_claim_id_not_yet_materialized_in_state() -> None:
    obligation_id = "obligation:hypothesis:claim_new_auth"
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={},
        budget={"consecutive_model_contract_failures": 3},
    )

    updated = runner._model_contract_repair_state(
        state,
        {},
        ValueError(
            "claim_lane_evidence_missing:"
            + json.dumps(
                {
                    "deferred_claims": [
                        {
                            "obligation_id": obligation_id,
                            "reason": "authenticated_session_required",
                        }
                    ]
                },
                separators=(",", ":"),
            )
        ),
    )

    assert updated.terminal_status == ""
    assert updated.budget["claim_repair_active"] is False
    assert updated.budget["claim_repair_deferred_obligation_ids"] == [
        obligation_id
    ]


def test_deferred_claim_is_not_resubmitted_during_its_cooldown() -> None:
    obligation_id = "obligation:hyp-cmdi-cooldown"
    state = _state(
        obligations={
            obligation_id: {
                "id": obligation_id,
                "claim_kind": "finding",
                "claim_class": "command_injection",
                "target": "http://target.test/exec",
                "method": "POST",
                "parameter": "ip",
                "status": "ready_for_claim",
                "ready_for_claim": True,
                "report_fields": {
                    "title": "Command injection",
                    "description": "Observed command execution.",
                    "risk_level": "high",
                    "impact": "Command execution.",
                    "poc": "127.0.0.1;id",
                    "remediation": "Do not pass user input to a shell.",
                },
            }
        },
        budget={
            "claim_lane_cooldown_until_turn": 5,
            "claim_repair_deferred_obligation_ids": [obligation_id],
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": obligation_id,
                    "evidence_refs": ["ev-same-unbound-noise"],
                }
            ],
        },
    )

    assert condition == ""
    assert updated.claim_submissions == []
    assert updated.memory[-1]["kind"] == "claim_lane_cooldown_enforced"
    message = json.loads(updated.transcript[-1]["content"])
    assert message["kind"] == "claim_lane_cooldown"
    assert message["obligation_ids"] == [obligation_id]


def test_empty_submit_claims_repair_names_the_typed_alternatives() -> None:
    correction = _contract_repair_correction(
        "submit_claims requires at least one claim"
    )

    assert "claim_submissions" in correction
    assert "obligation_id" in correction
    assert "record_state" in correction
    assert "next tool-enabled turn" in correction


def test_record_state_repair_names_the_next_surface_review_batch() -> None:
    correction = _contract_repair_correction("record_state_no_progress")

    assert "No typed coverage fact changed" in correction
    assert "unreviewed_units" in correction
    assert "surface_review_records" in correction
    assert "at most 10 actual records" in correction
    assert "up to 10 exact endpoint/method" in correction
    assert "return decision=finish now" in correction


def test_record_state_rejects_count_only_summary_without_typed_records() -> None:
    with pytest.raises(ValueError, match="record_state_summary_without_records"):
        validate_agent_decision_turn(
            _state(),
            {
                "decision": "record_state",
                "applicability_update_count": 25,
                "surface_review_update_count": 16,
            },
        )


def test_record_state_keeps_one_bounded_coverage_batch_and_marks_the_remainder() -> None:
    endpoints = [
        {"endpoint": f"http://target.test/item/{index}", "method": "GET"}
        for index in range(11)
    ]
    records = [
        {
            "endpoint": f"http://target.test/item/{index}",
            "method": "GET",
            "disposition": "tested",
            "basis": ["GET returned the normal page shell"],
                "evidence_refs": [f"ev-{index}"],
            "reason": "The endpoint was fetched and reviewed.",
        }
        for index in range(11)
    ]

    state, _condition = validate_agent_decision_turn(
        _state(
            discovered_endpoints=endpoints,
            coverage_gaps={"unvisited_endpoint_count": len(endpoints)},
        ),
        {"decision": "record_state", "surface_review_records": records},
    )

    assert len(state.surface_review_records) == 10
    truncated = next(
        row for row in state.memory if row.get("kind") == "coverage_record_batch_truncated"
    )
    assert truncated["surface_review_omitted"] == 1


def test_failed_contract_repair_is_reopened_for_an_explicit_resume() -> None:
    state = _state(
        terminal_status="failed",
        loop_condition="",
        transcript=[
            {"role": "assistant", "content": '{"decision":"record_state"}'},
            {
                "role": "user",
                "content": '{"kind":"host_target_contract_repair","error":"record_state_no_progress"}',
            },
        ],
        budget={
            "failure_reason": "model_contract_repair_exhausted",
            "contract_repair_without_tools": True,
            "model_contract_failures": 3,
            "consecutive_model_contract_failures": 3,
            "model_contract_failure_signature": "record_state_no_progress",
        },
    )

    assert reopen_failed_host_target_after_resume(state) is True
    assert state.terminal_status == ""
    assert state.loop_condition == ""
    assert "failure_reason" not in state.budget
    assert "contract_repair_without_tools" not in state.budget
    assert state.budget["model_contract_failures"] == 0
    assert state.budget["resume_count"] == 1
    assert json.loads(state.transcript[-1]["content"])["kind"] == (
        "host_target_resumed_after_contract_failure"
    )


def test_contract_repair_exhaustion_is_reopenable_without_replaying_old_loop() -> None:
    state = _state(
        terminal_status="contract_repair_exhausted",
        loop_condition="",
        transcript=[
            {"role": "assistant", "content": '{"decision":"record_state"}'},
            {
                "role": "user",
                "content": (
                    '{"kind":"host_target_contract_repair",'
                    '"error":"record_state_no_progress"}'
                ),
            },
        ],
        budget={
            "terminal_reason": "contract_repair_loop_no_progress",
            "exhausted_reason": "contract_repair_loop_no_progress",
            "model_contract_failures": 3,
            "consecutive_model_contract_failures": 3,
            "contract_repair_cycles_without_ledger_progress": 2,
            "semantic_duplicate_submit_count": 2,
            "semantic_duplicate_breaker_tripped": True,
        },
    )

    assert reopen_failed_host_target_after_resume(state) is True
    assert state.terminal_status == ""
    assert "terminal_reason" not in state.budget
    assert "exhausted_reason" not in state.budget
    assert "contract_repair_cycles_without_ledger_progress" not in state.budget
    assert "semantic_duplicate_submit_count" not in state.budget
    assert "semantic_duplicate_breaker_tripped" not in state.budget
    assert state.budget["model_contract_failures"] == 0
    assert json.loads(state.transcript[-1]["content"])["kind"] == (
        "host_target_resumed_after_contract_failure"
    )


def test_resume_strips_repair_tail_even_when_compaction_removed_failed_decision() -> None:
    state = _state(
        terminal_status="failed",
        loop_condition="",
        transcript=[
            {
                "role": "tool",
                "tool_call_id": "call-1",
                "content": '{"kind":"tool_result","status":"success"}',
            },
            {
                "role": "user",
                "content": (
                    '{"kind":"host_target_contract_repair",'
                    '"error":"record_state_no_progress"}'
                ),
            },
            {
                "role": "user",
                "content": (
                    '{"kind":"host_target_contract_repair",'
                    '"error":"record_state_no_progress"}'
                ),
            },
        ],
        budget={
            "failure_reason": "model_contract_repair_exhausted",
            "contract_repair_without_tools": True,
            "model_contract_failures": 3,
            "consecutive_model_contract_failures": 3,
            "model_contract_failure_signature": "record_state_no_progress",
        },
    )

    assert reopen_failed_host_target_after_resume(state) is True
    assert [message["role"] for message in state.transcript] == ["tool", "user"]
    assert json.loads(state.transcript[-1]["content"])["kind"] == (
        "host_target_resumed_after_contract_failure"
    )
    assert state.budget["model_contract_failures"] == 0
    assert state.budget["consecutive_model_contract_failures"] == 0


def test_settlement_accepts_coverage_disposition_mislabeled_as_execute_tools() -> None:
    updated, condition = validate_agent_decision_turn(
        _state(
            settlement_mode=True,
            budget={"settlement_mode": True},
            visited_endpoints=["http://target.test/search"],
        ),
        {
            "decision": "execute_tools",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/search",
                    "method": "GET",
                    "disposition": "tested",
                    "basis": ["bounded GET completed"],
                    "evidence_refs": ["ev-tool-1"],
                    "reason": "The already observed GET surface was reviewed.",
                }
            ],
        },
    )

    assert condition == ""
    assert updated.surface_review_records[-1]["disposition"] == "tested"


def test_settlement_native_tool_intent_is_immediately_corrected() -> None:
    state = _state(
        turn_index=36,
        budget={
            "max_turns": 36,
            "settlement_mode": True,
            "max_settlement_turns": 4,
            "claim_repair_active": True,
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
            ],
        },
    )

    assert condition == ""
    assert updated.pending_tool_calls == []
    assert updated.budget["settlement_control_recovery_count"] == 1
    assert updated.budget.get("model_contract_failures") is None
    assert updated.budget.get("decision_loop_breaker_count") is None
    assert updated.memory[-1]["kind"] == "settlement_control_recovery"
    recovery = json.loads(str(updated.transcript[-1]["content"]))
    assert recovery["kind"] == "native_tool_call_recovery"
    assert "New target probes are frozen in settlement" in recovery["instruction"]
    assert "every call is resource_read" in recovery["instruction"]


def test_budget_handoff_reserves_a_final_settlement_tail() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=100,
        max_settlement_turns=4,
    )
    state = _state(
        turn_index=10,
        budget={
            "max_turns": 100,
            "per_run_token_budget": 1000,
        },
        model_usage={
            "prompt_tokens": 700,
            "completion_tokens": 20,
        },
    )

    assert runner._budget_handoff_reason(state) == "token_budget_reserve"
    assert runner._route_to_next_turn(state) == AGENT_TURN
    assert state.budget["settlement_mode"] is True
    assert state.budget["proof_budget_handoff_done"] is True
    assert state.budget["settlement_token_reserve"] > 0
    assert state.budget["effective_turn_limit"] == 104
    assert runner._budget_stop_reason(state) == ""


def test_settlement_boundary_resets_only_the_consecutive_repair_streak() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=96,
        max_settlement_turns=4,
    )
    state = _state(
        turn_index=96,
        budget={
            "max_turns": 96,
            "model_contract_failures": 32,
            "consecutive_model_contract_failures": 3,
            "model_contract_failure_signature": "proof_failure",
            "contract_repair_ledger_fingerprint": "stale",
        },
    )

    runner._enter_settlement_after_proof_budget(
        state,
        force=True,
        reason="proof_turn_budget_exhausted",
    )

    assert state.budget["settlement_mode"] is True
    assert state.budget["model_contract_failures"] == 32
    assert "consecutive_model_contract_failures" not in state.budget
    assert "model_contract_failure_signature" not in state.budget
    assert "contract_repair_ledger_fingerprint" not in state.budget


def test_compensated_sibling_state_change_authorizes_credential_oracle_refresh() -> None:
    workflow = {
        "tool_id": "http_state_change_workflow",
        "status": "success",
        "request_arguments": {
            "change": {
                "url": "http://target.test/vulnerabilities/csrf/",
                "method": "GET",
                "query_params": {
                    "password_new": "temporary",
                    "password_conf": "temporary",
                },
            },
            "rollback": {
                "url": "http://target.test/vulnerabilities/csrf/",
                "method": "GET",
            },
        },
    }

    assert _state_change_is_relevant_to_read(
        {
            "url": "http://target.test/vulnerabilities/brute/",
            "method": "GET",
        },
        workflow,
    )


def test_proof_tail_scales_for_distinct_mandatory_surfaces() -> None:
    surfaces = [
        {"endpoint": f"http://target.test/mechanism/{index}"}
        for index in range(5)
    ]
    surfaces.append({"endpoint": "http://target.test/mechanism/0"})

    assert _proof_tail_turn_allowance(surfaces) == 10
    assert _proof_tail_turn_allowance(
        [{"endpoint": f"http://target.test/mechanism/{index}"} for index in range(12)]
    ) == 12


def test_observation_control_survives_durable_result_compaction() -> None:
    call = {
        "call_id": "call-refresh",
        "tool_id": "curl_http_probe",
        "arguments": {
            "url": "http://target.test/credential-oracle",
            "method": "GET",
            "fresh_observation": True,
            "reuse_policy": "refresh",
        },
    }
    result = {
        "call_id": "call-refresh",
        "tool_id": "curl_http_probe",
        "status": "success",
        "request_arguments": call["arguments"],
        "turn_index": 5,
    }
    result["observation_control"] = _execution_observation_control(result, call)
    result["intentional_refresh"] = True

    compact = _compact_durable_tool_result(result)

    assert compact["observation_control"] == {
        "fresh_observation": True,
        "reuse_policy": "refresh",
    }
    assert compact["intentional_refresh"] is True


def test_new_evidence_at_the_proof_boundary_gets_one_bounded_proof_tail() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=16,
    )
    state = _state(
        turn_index=2,
        obligations={
            "obligation:accepted": {
                "id": "obligation:accepted",
                "status": "accepted",
                "claim_kind": "finding",
                "evidence_refs": ["ev-accepted"],
                "judged_turn_index": 2,
                "evidence_turn_index": 2,
            }
        },
        input_points=[
            {
                "endpoint": "http://target.test/sibling",
                "method": "GET",
                "location": "query",
                "name": "id",
            }
        ],
        budget={"max_turns": 2},
    )

    runner._enter_settlement_after_proof_budget(state)

    assert state.budget.get("settlement_mode") is not True
    assert state.budget["proof_tail_used"] is True
    assert state.budget["proof_tail_turns"] == 6
    assert state.budget["proof_tail_segments"] == 1
    assert state.budget["proof_tail_baseline_debt_count"] > 0
    assert runner._effective_turn_limit(state) == 8
    assert state.memory[-1]["kind"] == "proof_tail_granted"

    state.turn_index = 9
    runner._enter_settlement_after_proof_budget(state)
    assert state.budget["settlement_mode"] is True


def test_unvisited_endpoint_at_the_proof_boundary_gets_a_breadth_tail() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=16,
    )
    state = _state(
        turn_index=2,
        obligations={},
        discovered_endpoints=[
            {
                "endpoint": "http://target.test/not-yet-visited",
                "method": "GET",
                "source_ref": "ev-surface",
            }
        ],
        budget={"max_turns": 2},
    )

    runner._enter_settlement_after_proof_budget(state)

    assert state.budget.get("settlement_mode") is not True
    assert state.budget["proof_tail_used"] is True
    assert state.budget["proof_tail_turns"] == 6
    assert state.budget["proof_tail_reason"] == (
        "unvisited_surface_frontier_before_settlement"
    )
    assert runner._effective_turn_limit(state) == 8


def test_mandatory_state_change_debt_gets_a_proof_tail_before_settlement() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=8,
    )
    state = _state(
        turn_index=2,
        obligations={},
        input_points=[
            {
                "endpoint": "http://target.test/change-password",
                "method": "GET",
                "location": "query",
                "name": "password_new",
            }
        ],
        budget={"max_turns": 2},
    )

    runner._enter_settlement_after_proof_budget(
        state,
        force=True,
        reason="proof_turn_budget_exhausted",
    )

    assert state.budget.get("settlement_mode") is not True
    assert state.budget["proof_tail_used"] is True
    assert state.budget["proof_tail_reason"] == (
        "mandatory_closure_surfaces_before_settlement"
    )
    assert runner._effective_turn_limit(state) == 8


def test_new_evidence_alone_does_not_extend_a_proof_tail() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=16,
    )
    state = _state(
        turn_index=2,
        obligations={
            "obligation:accepted": {
                "id": "obligation:accepted",
                "status": "accepted",
                "claim_kind": "finding",
                "evidence_refs": ["ev-accepted"],
                "judged_turn_index": 2,
                "evidence_turn_index": 2,
            }
        },
        input_points=[
            {
                "endpoint": "http://target.test/sibling",
                "method": "GET",
                "location": "query",
                "name": "id",
            }
        ],
        budget={"max_turns": 2},
    )
    runner._enter_settlement_after_proof_budget(state)
    assert state.budget["proof_tail_segments"] == 1

    state.turn_index = 14
    state.obligations["obligation:accepted"]["evidence_turn_index"] = 10
    state.obligations["obligation:accepted"]["judged_turn_index"] = 10
    runner._enter_settlement_after_proof_budget(state)

    assert state.budget["proof_tail_segments"] == 1
    assert state.budget.get("settlement_mode") is True


def test_typed_evidence_alone_does_not_extend_a_proof_tail() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=16,
    )
    state = _state(
        turn_index=2,
        obligations={},
        evidence_facts=[
            {
                "kind": "http_response",
                "target": "http://target.test/not-yet-visited",
                "turn_index": 2,
            }
        ],
        discovered_endpoints=[
            {
                "endpoint": "http://target.test/not-yet-visited",
                "method": "GET",
                "source_ref": "ev-surface",
            }
        ],
        budget={"max_turns": 2},
    )
    runner._enter_settlement_after_proof_budget(state)
    assert state.budget["proof_tail_segments"] == 1

    state.turn_index = 8
    state.evidence_facts.append(
        {
            "kind": "content_readback",
            "target": "http://target.test/not-yet-visited",
            "turn_index": 7,
        }
    )
    runner._enter_settlement_after_proof_budget(state)

    assert state.budget["proof_tail_segments"] == 1
    assert state.budget.get("settlement_mode") is True


def test_recent_evidence_shortly_before_the_boundary_still_gets_a_proof_tail() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=10,
        max_settlement_turns=4,
    )
    state = _state(
        turn_index=10,
        obligations={
            "obligation:accepted": {
                "id": "obligation:accepted",
                "status": "accepted",
                "claim_kind": "finding",
                "evidence_refs": ["ev-accepted"],
                "judged_turn_index": 7,
                "evidence_turn_index": 7,
            }
        },
        input_points=[
            {
                "endpoint": "http://target.test/sibling",
                "method": "GET",
                "location": "query",
                "name": "id",
            }
        ],
        budget={"max_turns": 10},
    )

    runner._enter_settlement_after_proof_budget(state)

    assert state.budget.get("settlement_mode") is not True
    assert state.budget["proof_tail_used"] is True
    assert state.budget["proof_tail_reason"] == "recent_evidence_before_settlement"


def test_accepted_evidence_without_remaining_work_does_not_burn_a_proof_tail() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=8,
    )
    state = _state(
        turn_index=2,
        obligations={
            "obligation:accepted": {
                "id": "obligation:accepted",
                "status": "accepted",
                "claim_kind": "finding",
                "evidence_refs": ["ev-accepted"],
                "judged_turn_index": 2,
                "evidence_turn_index": 2,
            }
        },
        budget={"max_turns": 2},
    )

    runner._enter_settlement_after_proof_budget(state)

    assert "proof_tail_segments" not in state.budget


def test_proof_tail_requires_confirmed_progress_not_activity(monkeypatch) -> None:
    import netsec_agent_framework.host_target_loop as host_loop

    state = _state(
        turn_index=12,
        evidence_facts=[
            {
                "kind": "http_response",
                "target": "http://target.test/item",
                "turn_index": 5,
            }
        ],
        obligations={
            "obligation:open": {
                "id": "obligation:open",
                "status": "testing",
            }
        },
        budget={
            "max_turns": 6,
            "proof_tail_used": True,
            "proof_tail_turns": 6,
            "proof_tail_end_turn": 12,
            "proof_tail_segments": 1,
            "proof_tail_baseline_evidence_turn": 5,
            "proof_tail_baseline_debt_count": 10,
            "proof_tail_baseline_blocking_debt_count": 5,
            "proof_tail_baseline_accepted_count": 1,
            "max_settlement_turns": 8,
        },
    )
    monkeypatch.setattr(
        host_loop,
        "settlement_reading",
        lambda _state: {
            "debt_count": 4,
            "blocking_debt_count": 5,
            "accepted_finding_count": 1,
        },
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=6,
        max_settlement_turns=8,
    )

    runner._enter_settlement_after_proof_budget(state)

    assert state.budget["proof_tail_segments"] == 1
    assert state.budget["settlement_mode"] is True


def test_proof_tail_does_not_extend_after_tail_exhaustion(monkeypatch) -> None:
    import netsec_agent_framework.host_target_loop as host_loop

    state = _state(
        turn_index=12,
        obligations={"obligation:open": {"id": "obligation:open", "status": "testing"}},
        budget={
            "max_turns": 6,
            "proof_tail_used": True,
            "proof_tail_turns": 6,
            "proof_tail_end_turn": 12,
            "proof_tail_segments": 1,
            "proof_tail_baseline_blocking_debt_count": 5,
            "proof_tail_baseline_accepted_count": 1,
            "max_settlement_turns": 8,
        },
    )
    monkeypatch.setattr(
        host_loop,
        "settlement_reading",
        lambda _state: {
            "debt_count": 4,
            "blocking_debt_count": 5,
            "accepted_finding_count": 2,
        },
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=6,
        max_settlement_turns=8,
    )

    runner._enter_settlement_after_proof_budget(state)

    assert state.budget["proof_tail_segments"] == 1
    assert state.budget["settlement_mode"] is True


def test_proof_tail_does_not_extend_for_debt_reclassification_alone(monkeypatch) -> None:
    import netsec_agent_framework.host_target_loop as host_loop

    state = _state(
        turn_index=12,
        obligations={"obligation:open": {"id": "obligation:open", "status": "testing"}},
        budget={
            "max_turns": 6,
            "proof_tail_used": True,
            "proof_tail_turns": 6,
            "proof_tail_end_turn": 12,
            "proof_tail_segments": 1,
            "proof_tail_baseline_blocking_debt_count": 5,
            "proof_tail_baseline_accepted_count": 1,
            "max_settlement_turns": 8,
        },
    )
    monkeypatch.setattr(
        host_loop,
        "settlement_reading",
        lambda _state: {
            "debt_count": 4,
            "blocking_debt_count": 4,
            "accepted_finding_count": 1,
        },
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=6,
        max_settlement_turns=8,
    )

    runner._enter_settlement_after_proof_budget(state)

    assert state.budget["proof_tail_segments"] == 1
    assert state.budget["settlement_mode"] is True


def test_budget_handoff_converts_a_late_tool_decision_into_settlement() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=100,
        max_settlement_turns=4,
    )
    state = _state(
        turn_index=10,
        budget={
            "max_turns": 100,
            "per_run_token_budget": 1000,
        },
        model_usage={
            "prompt_tokens": 700,
            "completion_tokens": 20,
        },
        pending_tool_calls=[
            {"call_id": "late-call", "tool_id": "curl_http_probe", "arguments": {}}
        ],
    )
    state.loop_condition = "execute_tools"

    assert runner._route_from_agent_turn(state) == AGENT_TURN
    assert state.budget["settlement_mode"] is True
    assert state.pending_tool_calls == []


def test_budget_handoff_does_not_hide_an_actual_hard_stop() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=100,
        max_settlement_turns=4,
    )
    state = _state(
        turn_index=10,
        budget={
            "max_turns": 100,
            "per_run_token_budget": 1000,
        },
        model_usage={
            "prompt_tokens": 1000,
            "completion_tokens": 0,
        },
    )

    assert runner._route_to_next_turn(state) == "budget_exhausted"


def test_host_settlement_reopens_only_when_its_budget_is_raised() -> None:
    state = _state(
        phase_label="validate",
        budget={
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 48,
            "proof_budget_handoff_reason": "token_budget_reserve",
            "settlement_phase_before": "validate",
            "settlement_basis_per_run_token_budget": 100_000,
            "settlement_basis_max_turns": 48,
            "per_run_token_budget": 100_000,
            "max_turns": 48,
        },
    )
    old_budget = dict(state.budget)

    assert reopen_host_settlement_after_budget_raise(state, old_budget) == ""
    assert state.budget["settlement_mode"] is True

    state.budget["per_run_token_budget"] = 140_000
    assert (
        reopen_host_settlement_after_budget_raise(state, old_budget)
        == "per_run_token_budget_increased"
    )
    assert "settlement_mode" not in state.budget
    assert "proof_budget_handoff_done" not in state.budget
    assert state.phase_label == "validate"
    assert state.context_metrics[-1]["kind"] == "settlement_reopened_by_budget_raise"


def test_budget_raise_reopens_a_terminal_settlement_run() -> None:
    state = _state(
        phase_label="close",
        terminal_status="budget_exhausted",
        budget={
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_reason": "proof_turn_budget_exhausted",
            "settlement_phase_before": "verify",
            "settlement_basis_per_run_token_budget": 100_000,
            "settlement_basis_max_turns": 96,
            "per_run_token_budget": 100_000,
            "max_turns": 120,
            "exhausted_reason": "settlement_coverage_incomplete",
            "terminal_reason": "settlement_coverage_incomplete",
        },
    )
    previous = {**state.budget, "max_turns": 96}

    assert (
        reopen_host_settlement_after_budget_raise(state, previous)
        == "proof_turn_budget_increased"
    )
    assert state.terminal_status == ""
    assert "exhausted_reason" not in state.budget
    assert "terminal_reason" not in state.budget
    assert state.phase_label == "verify"


def test_host_settlement_stays_closed_when_a_different_budget_changes() -> None:
    state = _state(
        budget={
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_reason": "proof_turn_budget_exhausted",
            "settlement_basis_per_run_token_budget": 100_000,
            "settlement_basis_max_turns": 48,
            "per_run_token_budget": 140_000,
            "max_turns": 48,
        },
    )
    previous = {**state.budget, "per_run_token_budget": 100_000}

    assert reopen_host_settlement_after_budget_raise(state, previous) == ""
    assert state.budget["settlement_mode"] is True


def test_legacy_settlement_without_a_recorded_phase_reopens_in_a_valid_phase() -> None:
    state = _state(
        phase_label="close",
        budget={
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "settlement_basis_per_run_token_budget": 100_000,
            "settlement_basis_max_turns": 48,
            "per_run_token_budget": 140_000,
            "max_turns": 48,
        },
    )
    previous = {**state.budget, "per_run_token_budget": 100_000}

    assert (
        reopen_host_settlement_after_budget_raise(state, previous)
        == "per_run_token_budget_increased"
    )
    assert "settlement_mode" not in state.budget
    assert state.phase_label == "verify"
    HostTargetLoopState.model_validate(state.model_dump(mode="json"))


def test_no_tool_contract_repair_rejects_tool_actions_even_if_provider_surfaces_one() -> None:
    state = _state(
        turn_index=12,
        budget={
            "contract_repair_without_tools": True,
        },
    )

    with pytest.raises(
        ValueError,
        match="contract_repair_without_tools_forbids_tool_actions",
    ):
        validate_agent_decision_turn(
            state,
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/"},
                    }
                ],
            },
        )

    correction = _contract_repair_correction(
        "contract_repair_without_tools_forbids_tool_actions"
    )
    assert "Do not return execute_tools" in correction
    assert "submit_claims" in correction


def test_proof_handoff_stays_closed_even_if_resume_inflated_max_turns() -> None:
    state = _state(
        turn_index=41,
        budget={
            "max_turns": 82,
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 36,
            "max_settlement_turns": 10,
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
            ],
        },
    )

    assert condition == ""
    assert updated.pending_tool_calls == []
    assert updated.budget["settlement_mode"] is True
    assert updated.budget["settlement_control_recovery_count"] == 1


def test_settlement_allows_read_only_coverage_disposition() -> None:
    updated, condition = validate_agent_decision_turn(
        _state(
            turn_index=36,
            obligations={},
            input_points=[
                {
                    "endpoint": "http://target.test/search",
                    "method": "GET",
                    "location": "query",
                    "name": "q",
                }
            ],
            budget={
                "max_turns": 36,
                "settlement_mode": True,
                "max_settlement_turns": 8,
            },
        ),
        {
            "decision": "record_state",
            "phase_label": "close",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/search",
                    "method": "GET",
                    "disposition": "tested",
                    "basis": ["bounded GET completed"],
                    "evidence_refs": ["ev-tool-1"],
                    "reason": "The input was reviewed from existing evidence.",
                }
            ],
        },
    )

    assert condition == ""
    assert updated.surface_review_records[-1]["disposition"] == "tested"


def test_settlement_record_state_cannot_introduce_new_target_facts() -> None:
    with pytest.raises(ValueError, match="settlement_decision_not_allowed:record_state"):
        validate_agent_decision_turn(
            _state(
                turn_index=36,
                obligations={},
                budget={"settlement_mode": True},
            ),
            {
                "decision": "record_state",
                "applicability_records": [
                    {
                        "endpoint": "http://target.test/search",
                        "method": "GET",
                        "location": "query",
                        "name": "q",
                        "classes": ["sqli"],
                        "basis": ["ev-existing"],
                        "reason": "Review existing evidence.",
                    }
                ],
                "input_unit_updates": [
                    {
                        "endpoint": "http://target.test/search",
                        "method": "GET",
                        "location": "query",
                        "name": "new",
                    }
                ],
            },
        )


def test_record_state_persists_coverage_and_ignores_mixed_tool_work() -> None:
    state, condition = validate_agent_decision_turn(
        _state(
            turn_index=36,
            obligations={},
            budget={"max_turns": 36},
        ),
        {
            "decision": "record_state",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
            ],
            "applicability_records": [
                {
                    "endpoint": "http://target.test/",
                    "method": "GET",
                    "location": "query",
                    "name": "q",
                    "basis": ["observed"],
                    "reason": "recorded",
                }
            ],
        },
    )

    assert condition == ""
    assert state.pending_tool_calls == []
    assert state.applicability_records[0]["name"] == "q"
    assert any(
        row.get("kind") == "record_state_non_coverage_fields_ignored"
        and row.get("fields") == ["tool_calls"]
        for row in state.memory
    )


def test_no_tools_repair_keeps_valid_coverage_and_ignores_planned_actions() -> None:
    state, condition = validate_agent_decision_turn(
        _state(
            turn_index=36,
            obligations={},
            input_points=[
                {
                    "endpoint": "http://target.test/",
                    "method": "GET",
                    "location": "query",
                    "name": "q",
                }
            ],
            budget={
                "max_turns": 36,
                "contract_repair_without_tools": True,
            },
        ),
        {
            "decision": "record_state",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
            ],
            "hypothesis_updates": [{"id": "H-ignored", "claim": "must not land"}],
            "applicability_records": [
                {
                    "endpoint": "http://target.test/",
                    "method": "GET",
                    "location": "query",
                    "name": "q",
                    "classes": [],
                    "basis": ["baseline response was static"],
                    "narrowed": ["xss"],
                    "reason": "No reflection or browser sink was observed for this unit.",
                }
            ],
        },
    )

    assert condition == ""
    assert state.applicability_records[0]["name"] == "q"
    assert all(row.get("id") != "H-ignored" for row in state.hypotheses)
    assert state.pending_tool_calls == []
    assert any(
        row.get("kind") == "record_state_noncoverage_fields_ignored"
        for row in state.memory
    )


def test_record_state_records_coverage_while_obligations_stay_open() -> None:
    state, condition = validate_agent_decision_turn(
        _state(
            turn_index=36,
            obligations={
                "obligation:open": {
                    "id": "obligation:open",
                    "status": "needs_evidence",
                    "retry_open": True,
                }
            },
            discovered_endpoints=[
                {"endpoint": "http://target.test/static", "method": "GET"}
            ],
            budget={"max_turns": 36},
        ),
        {
            "decision": "record_state",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/static",
                    "method": "GET",
                    "disposition": "not_applicable",
                    "basis": ["baseline navigation"],
                    "reason": "Static asset has no input channel.",
                }
            ],
        },
    )

    assert condition == ""
    assert state.obligations["obligation:open"]["status"] == "needs_evidence"
    assert state.surface_review_records[0]["disposition"] == "not_applicable"


def test_record_state_rejects_an_incomplete_surface_review_specifically() -> None:
    with pytest.raises(ValueError, match="surface_review_record_incomplete"):
        validate_agent_decision_turn(
            _state(
                turn_index=36,
                obligations={},
            budget={"max_turns": 36},
            ),
            {
                "decision": "record_state",
                "surface_review_records": [
                    {
                        "endpoint": "http://target.test/static",
                        "method": "GET",
                        "disposition": "not_applicable",
                        "reason": "No basis means this row must be rejected.",
                    }
                ],
            },
        )


def test_record_state_keeps_valid_surface_reviews_when_a_sibling_row_is_malformed() -> None:
    state, condition = validate_agent_decision_turn(
        _state(
            obligations={},
            discovered_endpoints=[
                {"endpoint": "http://target.test/static", "method": "GET"},
                {"endpoint": "http://target.test/other", "method": "GET"},
            ],
        ),
        {
            "decision": "record_state",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/static",
                    "method": "GET",
                    "disposition": "not_applicable",
                    "reason": "Malformed row without an observed basis.",
                },
                {
                    "endpoint": "http://target.test/other",
                    "method": "GET",
                    "disposition": "not_applicable",
                    "basis": ["baseline navigation"],
                    "reason": "Static endpoint has no input channel.",
                },
            ],
        },
    )

    assert condition == ""
    assert [row["endpoint"] for row in state.surface_review_records] == [
        "http://target.test/other"
    ]
    assert state.memory[-1]["kind"] == "surface_review_rows_rejected"


def test_surface_review_aliases_preserve_evidence_and_reduce_contract_errors() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "record_state",
            "surface_review_records": [
                {
                    "target": "http://target.test/setup.php",
                    "method": "GET",
                    "disposition": "tested",
                    "observations": [
                        "ev-setup",
                        "The setup page exposed environment details without authentication.",
                    ],
                    "explanation": "The target-bound page was reviewed as an information disclosure.",
                }
            ],
        },
    )

    assert state.surface_review_records[0]["endpoint"] == (
        "http://target.test/setup.php"
    )
    assert state.surface_review_records[0]["evidence_refs"] == ["ev-setup"]
    assert state.surface_review_records[0]["disposition"] == "tested"
    assert not any(
        row.get("kind") == "surface_review_rows_rejected" for row in state.memory
    )


def test_open_proof_repair_keeps_tools_available_after_repeated_coverage() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:open": {
                "id": "obligation:open",
                "claim_class": "sqli",
                "status": "testing",
            }
        },
        budget={},
    )

    repaired = runner._model_contract_repair_state(
        state,
        {"decision": "record_state"},
        ValueError("record_state_no_progress"),
    )

    assert "contract_repair_without_tools" not in repaired.budget
    correction = json.loads(repaired.transcript[-1]["content"])
    assert "Open proof obligations remain" in correction["correction"]


def test_surface_review_semantic_disposition_is_normalized_and_closes_endpoint() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(
            obligations={},
            discovered_endpoints=[
                {
                    "endpoint": "http://target.test/item",
                    "method": "GET",
                }
            ],
        ),
        {
            "decision": "record_state",
            "reason": "Persist the live review of an already-tested endpoint.",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/item",
                    "method": "GET",
                    "disposition": "testable_surface",
                    "basis": ["ev_tool_1"],
                    "evidence_refs": ["ev_tool_1"],
                    "reason": "The endpoint was requested and its response was inspected.",
                }
            ],
        },
    )

    assert state.surface_review_records[0]["disposition"] == "tested"
    assert unvisited_surface_endpoints(state, limit=None) == []


def test_tested_surface_disposition_alias_is_normalized() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "record_state",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/item",
                    "method": "GET",
                    "disposition": "tested_surface",
                    "basis": ["ev_tool_1"],
                    "evidence_refs": ["ev_tool_1"],
                    "reason": "The observed endpoint was requested and inspected.",
                }
            ],
        },
    )

    assert state.surface_review_records[0]["disposition"] == "tested"


def test_unknown_surface_review_disposition_has_a_specific_contract_error() -> None:
    with pytest.raises(
        ValueError,
        match="surface_review_disposition_invalid:0:invented",
    ):
        validate_agent_decision_turn(
            _state(obligations={}),
            {
                "decision": "record_state",
                "surface_review_records": [
                    {
                        "endpoint": "http://target.test/item",
                        "method": "GET",
                        "disposition": "invented",
                        "basis": ["ev_tool_1"],
                        "reason": "This must fail with the exact bad disposition.",
                    }
                ],
            },
        )


def test_mechanism_deferred_is_a_nonterminal_block_not_a_contract_failure() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "record_state",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/vulnerabilities/csp",
                    "method": "GET",
                    "disposition": "mechanism_deferred",
                    "basis": ["ev_csp"],
                    "evidence_refs": ["ev_csp"],
                    "reason": "The CSP lane needs a separate bounded proof attempt.",
                }
            ],
        },
    )

    assert state.surface_review_records[0]["disposition"] == "blocked"
    assert settlement_reading(state)["complete"] is False


def test_hypothesis_updates_merge_by_identity_instead_of_growing_duplicates() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(
            hypotheses=[
                {
                    "id": "hyp-custom",
                    "claim": "first wording",
                    "claim_class": "custom_abuse",
                    "target": "http://target.test/",
                    "status": "proposed",
                }
            ]
        ),
        {
            "decision": "execute_tools",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
            ],
            "hypothesis_updates": [
                {
                    "id": "hyp-custom",
                    "claim": "refined wording",
                    "claim_class": "custom_abuse",
                    "target": "http://target.test/",
                    "status": "testing",
                }
            ],
        },
    )

    assert len(state.hypotheses) == 1
    assert state.hypotheses[0] == {
        "id": "hyp-custom",
        "claim": "refined wording",
        "claim_class": "custom_abuse",
            "effect_kind": "custom",
        "claim_kind": "finding",
        "target": "http://target.test/",
        "status": "testing",
        "evidence_refs": [],
        "evidence_criteria": [],
        "falsification_criteria": [],
        "why": [],
            "last_updated_turn_index": 1,
    }


def test_same_surface_and_class_merge_across_model_generated_hypothesis_ids() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(
            hypotheses=[
                {
                    "id": "hyp-sqli-first",
                    "claim": "The id parameter is injectable.",
                    "claim_class": "sqli",
                    "target": "http://target.test/item?id=1",
                    "method": "GET",
                    "parameter": "id",
                    "status": "testing",
                }
            ],
            obligations={},
        ),
        {
            "decision": "execute_tools",
            "reason": "Refine the same proof unit with fresh evidence.",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item?id=1"},
                }
            ],
            "hypothesis_updates": [
                {
                    "id": "hyp-sqli-second",
                    "claim": "UNION extraction proves the same id injection.",
                    "claim_class": "sqli",
                    "target": "http://target.test/item?id=1",
                    "method": "GET",
                    "parameter": "id",
                    "status": "testing",
                }
            ],
        },
    )

    assert len(state.hypotheses) == 1
    assert state.hypotheses[0]["id"] == "hyp-sqli-first"
    assert state.hypotheses[0]["source_hypothesis_aliases"] == [
        "hyp-sqli-second"
    ]
    assert _resolve_obligation_reference(
        state,
        "obligation:hypothesis:hyp-sqli-second",
    ) == "obligation:hypothesis:hyp-sqli-first"


def test_open_obligation_follows_hypothesis_refinement_without_status_change() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(
            obligations={
                "obligation:hypothesis:hyp-custom": {
                    "id": "obligation:hypothesis:hyp-custom",
                    "claim": "candidate is reachable without authentication",
                    "claim_class": "sqli",
                    "status": "needs_evidence",
                    "retry_open": True,
                }
            }
        ),
        {
            "decision": "execute_tools",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
            ],
            "hypothesis_updates": [
                {
                    "id": "hyp-custom",
                    "claim": "authenticated input is vulnerable to SQL injection",
                    "claim_class": "sqli",
                    "target": "http://target.test/item?id=1",
                    "status": "validated",
                }
            ],
        },
    )

    obligation = state.obligations["obligation:hypothesis:hyp-custom"]
    assert obligation["claim"] == "authenticated input is vulnerable to SQL injection"
    assert obligation["target"] == "http://target.test/item?id=1"
    assert obligation["status"] == "needs_evidence"


def test_hypothesis_testing_status_is_projected_on_its_open_obligation() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item?id=1"},
                }
            ],
            "hypothesis_updates": [
                {
                    "id": "hyp-testing",
                    "claim": "the id parameter supports data readback",
                    "claim_class": "sqli",
                    "target": "http://target.test/item?id=1",
                    "status": "testing",
                }
            ],
        },
    )

    assert (
        state.obligations["obligation:hypothesis:hyp-testing"]["status"]
        == "testing"
    )


def test_hypothesis_update_requires_a_falsifiable_claim_class_and_target() -> None:
    try:
        validate_agent_decision_turn(
            _state(),
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/"},
                    }
                ],
                "hypothesis_updates": [
                    {
                        "id": "hyp-incomplete",
                        "claim": "the login page exists",
                    }
                ],
            },
        )
    except ValueError as exc:
        assert "hypothesis_update_missing_field:0:claim_class,target" in str(exc)
    else:  # pragma: no cover - assertion guard
        raise AssertionError("an incomplete hypothesis must fail closed")


def test_hypothesis_update_cannot_bypass_the_operator_objective_scope() -> None:
    try:
        validate_agent_decision_turn(
            _state(
                objective_scope={
                    "execution_categories": ["sqli"],
                    "completion_categories": ["sqli"],
                    "excluded_categories": ["xss"],
                }
            ),
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/"},
                    }
                ],
                "hypothesis_updates": [
                    {
                        "id": "hyp-xss",
                        "claim": "the search field executes injected script",
                        "claim_class": "xss",
                        "target": "http://target.test/search",
                    }
                ],
            },
        )
    except ValueError as exc:
        assert "hypothesis_update_out_of_scope:0:xss:excluded" in str(exc)
    else:  # pragma: no cover - assertion guard
        raise AssertionError("excluded proof work must fail closed")


def test_hypothesis_cannot_use_a_surface_or_coverage_pseudo_class() -> None:
    try:
        validate_agent_decision_turn(
            _state(
                objective_scope={
                    "non_claim_classes": ["target_review", "technology"],
                }
            ),
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/"},
                    }
                ],
                "hypothesis_updates": [
                    {
                        "id": "hyp-reset",
                        "claim": "an anonymous request can reset the database",
                        "claim_class": "target_review",
                        "target": "http://target.test/setup.php",
                    }
                ],
            },
        )
    except ValueError as exc:
        assert (
            "hypothesis_update_uses_surface_class:0:target_review"
            in str(exc)
        )
    else:  # pragma: no cover - assertion guard
        raise AssertionError("surface pseudo-classes must not open proof work")


def test_hypothesis_update_is_materialized_before_claim_validation() -> None:
    state, condition = validate_agent_decision_turn(
        _state(
            obligations={
                "obligation:review": {
                    "id": "obligation:review",
                    "claim_class": "target_review",
                    "claim_kind": "coverage",
                    "claim": "review the target surfaces",
                    "target": "http://target.test/",
                    "status": "pending",
                }
            },
            evidence_facts=[
                _sqli_proof_fact(
                    "http://target.test/item?id=1",
                    "ev-control",
                )
            ],
        ),
        {
            "decision": "submit_claims",
            "hypothesis_updates": [
                {
                    "id": "hyp-sqli",
                    "claim": "the id parameter changes SQL evaluation",
                    "claim_class": "sqli",
                    "target": "http://target.test/item?id=1",
                    "evidence_refs": ["ev-control"],
                }
            ],
            "claim_submissions": [
                {
                    "obligation_id": "obligation:review",
                    "evidence_refs": ["ev-review"],
                },
                {
                    "obligation_id": "obligation:hypothesis:hyp-sqli",
                    "evidence_refs": ["ev-control"],
                    "report_fields": {
                        "title": "SQL injection in id",
                        "description": "The id value changes SQL evaluation.",
                        "risk_level": "high",
                        "impact": "An attacker can change SQL evaluation.",
                        "poc": "GET /item?id=1%27 HTTP/1.1",
                        "remediation": "Use parameterized queries.",
                    },
                },
            ],
        },
    )

    assert condition == "submit_claims"
    assert state.loop_condition == VERIFY_CLAIMS
    obligation = state.obligations["obligation:hypothesis:hyp-sqli"]
    assert obligation["claim_kind"] == "finding"
    assert obligation["claim"] == "the id parameter changes SQL evaluation"
    assert obligation["target"] == "http://target.test/item?id=1"


def test_refined_hypothesis_gets_a_new_obligation_after_original_was_refuted() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(
            hypotheses=[
                {
                    "id": "hyp-custom",
                    "claim": "authenticated input is vulnerable to SQL injection",
                    "claim_class": "sqli",
                    "target": "http://target.test/item?id=1",
                    "status": "validated",
                }
            ],
            obligations={
                "obligation:hypothesis:hyp-custom": {
                    "id": "obligation:hypothesis:hyp-custom",
                    "claim": "candidate is reachable without authentication",
                    "claim_class": "sqli",
                    "status": "refuted",
                    "retry_open": False,
                }
            },
        ),
        {
            "decision": "execute_tools",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
            ],
        },
    )

    assert state.obligations["obligation:hypothesis:hyp-custom"]["status"] == "refuted"
    revisions = [
        row
        for obligation_id, row in state.obligations.items()
        if obligation_id.startswith("obligation:hypothesis:hyp-custom:rev-")
    ]
    assert len(revisions) == 1
    assert revisions[0]["claim"] == "authenticated input is vulnerable to SQL injection"
    assert revisions[0]["status"] == "pending"


def test_semantic_claim_binds_to_the_open_judge_revision_without_an_id() -> None:
    target = "http://target.test/file=/app/secret"
    state = _state(
        obligations={
            "obligation:hypothesis:original": {
                "id": "obligation:hypothesis:original",
                "claim_class": "path_traversal",
                "claim_kind": "finding",
                "target": target,
                "method": "GET",
                "status": "refuted",
            },
            "obligation:claim-revision:original": {
                "id": "obligation:claim-revision:original",
                "claim_class": "path_traversal",
                "claim_kind": "finding",
                "target": target,
                "method": "GET",
                "status": "pending",
                "reason": "Model must author a narrower exact claim.",
            },
        }
    )
    claim = {
        "claim_kind": "finding",
        "claim_class": "path_traversal",
        "target": target,
        "method": "GET",
        "claim": "The route serves the absolute /app/secret path.",
    }

    resolved = _ensure_claim_obligation(
        state,
        claim,
        requested_obligation_id="",
    )

    assert resolved == "obligation:claim-revision:original"


def test_model_can_reopen_needs_evidence_but_accepted_resubmission_is_absorbed() -> None:
    retry_state, _condition = validate_agent_decision_turn(
        _state(
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "needs_evidence",
                    "retry_open": True,
                }
            }
        ),
        {
            "decision": "execute_tools",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
            ],
            "obligation_updates": [
                {
                    "id": "obligation:custom",
                    "status": "testing",
                }
            ],
        },
    )

    assert retry_state.obligations["obligation:custom"]["status"] == "testing"
    assert retry_state.obligations["obligation:custom"]["retry_open"] is False

    accepted_state, condition = validate_agent_decision_turn(
        _state(
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "accepted",
                }
            }
        ),
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {"obligation_id": "obligation:custom", "evidence_ref": "ev-1"}
            ],
        },
    )

    assert condition == ""
    assert accepted_state.claim_submissions == []
    assert accepted_state.obligations["obligation:custom"]["status"] == "accepted"


def test_unknown_phase_and_duplicate_tool_call_ids_fail_closed() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "phase_label": "made_up_internal_node",
            "tool_calls": [
                {
                    "call_id": "call-one",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/a"},
                }
            ],
        },
    )

    assert state.phase_label == "observe"
    try:
        validate_agent_decision_turn(
            _state(),
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "call_id": "call-duplicate",
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/a"},
                    },
                    {
                        "call_id": "call-duplicate",
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/b"},
                    },
                ],
            },
        )
    except ValueError as exc:
        assert "unique" in str(exc)
    else:  # pragma: no cover - assertion guard
        raise AssertionError("duplicate provider call ids must be rejected")


def test_identical_calls_in_one_model_batch_execute_once() -> None:
    state, condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "reason": "Read the same target observation once.",
            "tool_calls": [
                {
                    "call_id": f"call-{index}",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/same"},
                }
                for index in range(4)
            ],
        },
    )

    assert condition == "execute_tools"
    assert len(state.pending_tool_calls) == 1
    suppressed = next(
        row
        for row in state.memory
        if row.get("kind") == "duplicate_tool_calls_suppressed"
    )
    assert suppressed["suppressed_count"] == 3
    assert suppressed["original_call_count"] == 4
    assert suppressed["executed_call_count"] == 1


def test_distinct_calls_in_one_model_batch_remain_distinct() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "call_id": "call-a",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/a"},
                },
                {
                    "call_id": "call-b",
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/b"},
                },
            ],
        },
    )

    assert len(state.pending_tool_calls) == 2
    assert not any(
        row.get("kind") == "duplicate_tool_calls_suppressed"
        for row in state.memory
    )


def test_one_turn_cannot_inflate_the_tool_batch_or_state_update_sets() -> None:
    try:
        validate_agent_decision_turn(
            _state(),
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "call_id": f"call-{index}",
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": f"http://target.test/{index}"},
                    }
                    for index in range(13)
                ],
            },
        )
    except ValueError as exc:
        assert "too_many_tool_calls" in str(exc)
    else:  # pragma: no cover - assertion guard
        raise AssertionError("an unbounded tool batch must be rejected")

    try:
        validate_agent_decision_turn(
            _state(),
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "call_id": "call-one",
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/"},
                    }
                ],
                "memory_updates": [
                    {"kind": "fact", "summary": str(index)}
                    for index in range(65)
                ],
            },
        )
    except ValueError as exc:
        assert "too_many_state_updates" in str(exc)
    else:  # pragma: no cover - assertion guard
        raise AssertionError("unbounded state updates must be rejected")


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("memory_updates", 7),
        ("applicability_records", 2),
        ("surface_review_records", "one"),
    ),
)
def test_scalar_model_array_fields_are_repairable_contract_errors(
    field: str,
    value: object,
) -> None:
    with pytest.raises(ValueError, match=f"model_field_must_be_array:{field}"):
        validate_agent_decision_turn(
            _state(),
            {
                "decision": "record_state",
                field: value,
            },
        )


def test_no_tool_repair_can_open_a_hypothesis_from_observed_coverage() -> None:
    unit = {
        "endpoint": "http://target.test/item",
        "method": "GET",
        "location": "query",
        "name": "id",
    }
    state = _state(
        obligations={},
        input_points=[unit],
        budget={"contract_repair_without_tools": True},
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "validate",
            "applicability_records": [
                {
                    **unit,
                    "classes": ["sqli"],
                    "basis": ["ev-blind-differential"],
                    "narrowed": [],
                    "reason": "TRUE and FALSE controls produced different bodies.",
                }
            ],
            "hypothesis_updates": [
                {
                    "id": "H-BLIND-SQLI",
                    "claim": "The id parameter carries a boolean SQL-injection oracle.",
                    "claim_class": "sqli",
                    "target": "http://target.test/item",
                    "method": "GET",
                    "parameter": "id",
                    "evidence_refs": ["ev-blind-differential"],
                    "evidence_criteria": ["TRUE and FALSE produce distinct observations"],
                    "falsification_criteria": ["both controls are byte-identical"],
                    "status": "hypothesis",
                }
            ],
        },
    )

    assert "obligation:hypothesis:H-BLIND-SQLI" in updated.obligations
    assert updated.obligations["obligation:hypothesis:H-BLIND-SQLI"]["status"] == "hypothesis"
    assert condition == ""


def test_settlement_reserve_covers_bounded_closure_turns() -> None:
    assert _settlement_budget_reserve(2_000_000, 10) == 768_000
    assert _settlement_budget_reserve(300_000, 10) == 150_000
    assert _settlement_budget_reserve(50_000, 10) == 25_000
    assert _settlement_budget_reserve(0, 10) == 0


def test_durable_memory_reinforces_in_place_and_survives_bookkeeping_pressure() -> None:
    state = _state(memory=[])
    state.turn_index = 1
    _merge_memory_update(
        state,
        {
            "kind": "instruction",
            "summary": "Never test outside approved scope.",
            "memory_id": "scope-rule",
        },
    )
    state.turn_index = 2
    _merge_memory_update(
        state,
        {
            "kind": "instruction",
            "summary": "Never test outside approved scope.",
            "memory_id": "scope-rule",
            "reason": "operator constraint",
        },
    )

    assert len(state.memory) == 1
    assert state.memory[0]["kind"] == "operator_instruction"
    assert state.memory[0]["reinforcement_count"] == 2

    state.memory.extend(
        {"kind": "bookkeeping", "summary": f"event {index}"}
        for index in range(200)
    )
    retained = _trim_memory_rows(state.memory)

    assert len(retained) <= 128
    assert any(row.get("memory_id") == "scope-rule" for row in retained)
    assert retained[-1]["summary"] == "event 199"


def test_parent_marks_a_subagent_result_consumed_when_it_waits_for_it() -> None:
    state = _state()
    _merge_subagent_result(
        state,
        {
            "tool_id": "agent_spawn",
            "request_arguments": {
                "obligation_id": "obligation:custom",
                "profile": "validator",
            },
            "payload": {"agent_id": "child-1", "status": "running"},
        },
    )
    assert state.subagents["child-1"]["result_consumed"] is False

    _merge_subagent_result(
        state,
        {
            "tool_id": "agent_wait",
            "payload": {
                "messages": [
                    {
                        "agent_id": "child-1",
                        "status": "completed",
                        "result": {"summary": "counterexample produced"},
                    }
                ]
            },
        },
    )

    assert state.subagents["child-1"]["result_consumed"] is True


def test_claim_submission_goes_to_independent_judge() -> None:
    state, condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:custom",
                    "evidence_ref": "ev_target",
                    "claim": "custom effect reproduced",
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert state.claim_submissions[0]["evidence_ref"] == "ev_target"


def test_finish_is_blocked_while_required_obligations_are_open() -> None:
    state = _state()

    assert open_obligation_ids(state) == ("obligation:custom",)
    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "finish"},
    )

    assert condition == ""
    rejection = json.loads(updated.transcript[-1]["content"])
    assert rejection["kind"] == "finish_rejected"
    assert rejection["reason"] == "completion_policy_blocking_debt"
    assert any(row["kind"] == "proof" for row in rejection["blocking_debts"])


def test_model_cannot_mark_an_obligation_terminal_without_the_judge() -> None:
    try:
        validate_agent_decision_turn(
            _state(),
            {
                "decision": "finish",
                "obligation_updates": [
                    {
                        "id": "obligation:custom",
                        "status": "accepted",
                    }
                ],
            },
        )
    except ValueError as exc:
        assert "judge" in str(exc)
    else:  # pragma: no cover - assertion guard
        raise AssertionError("a proving Agent must not author its own terminal verdict")


def test_finish_is_allowed_after_terminal_obligations() -> None:
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
                "retry_open": False,
            }
        }
    )

    finished, condition = validate_agent_decision_turn(
        state,
        {"decision": "finish"},
    )

    assert condition == "finish"
    assert finished.turn_index == 1


def test_claim_can_resolve_one_stale_hypothesis_alias_to_its_typed_obligation() -> None:
    state = _state(
        obligations={
            "obligation:hypothesis:hyp-sqli-union-error": {
                "id": "obligation:hypothesis:hyp-sqli-union-error",
                "source_hypothesis_id": "hyp-sqli-union-error",
                "status": "ready_for_claim",
                "claim_class": "sqli",
                "evidence_refs": ["ev-sqli"],
            }
        },
        evidence_facts=[
            _sqli_proof_fact("http://target.test/item", "ev-sqli")
        ],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:hypothesis:hyp-sqli-union",
                    "source_hypothesis_id": "hyp-sqli-union-error",
                    "evidence_refs": ["ev-sqli"],
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["obligation_id"] == (
        "obligation:hypothesis:hyp-sqli-union-error"
    )
    assert any(
        row.get("kind") == "claim_obligation_alias_resolved"
        for row in updated.memory
    )


def test_namespaced_skill_source_is_attributed_to_an_observed_skill_call() -> None:
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        },
        loaded_skills={
            "wstg-injection": {
                "name": "wstg-injection",
                "summary": "SQL injection methodology",
                "guidance": "Use control and differential probes.",
            }
        },
        source_tools_used=["skill"],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "finish",
            "source_usage": [
                {
                    "claim_id": "obligation:custom",
                    "sources": ["skill:wstg-injection"],
                    "query": "SQL injection methodology",
                    "outcome": "selected a UNION/readback proof.",
                }
            ],
        },
    )

    assert condition == "finish"
    assert updated.source_usage[0]["sources"] == ["skill"]
    assert updated.source_usage[0]["source_refs"] == ["skill:wstg-injection"]
    assert updated.source_usage[0]["no_source_reason"] == ""


def test_bare_loaded_skill_name_is_attributed_instead_of_rejected() -> None:
    state = _state(
        obligations={},
        loaded_skills={
            "wstg-sess-05": {
                "name": "wstg-sess-05",
                "summary": "CSRF methodology",
                "guidance": "Use a state transaction.",
            }
        },
        source_tools_used=["skill"],
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/",
                    "method": "GET",
                    "disposition": "not_applicable",
                    "basis": ["ev-1"],
                    "reason": "No state-changing GET was present.",
                }
            ],
            "source_usage": [
                {
                    "claim_id": "session",
                    "scope": "session",
                    "sources": ["wstg-sess-05"],
                    "outcome": "Shaped the CSRF transaction design.",
                }
            ],
        },
    )

    row = updated.source_usage[-1]
    assert row["sources"] == ["skill"]
    assert row["source_refs"] == ["skill:wstg-sess-05"]
    assert row["no_source_reason"] == ""


def test_bare_knowledge_source_id_is_attributed() -> None:
    state = _state(
        obligations={},
        target_state={
            "knowledge_hints": [
                {"source_id": "kb-session-cookie", "chunk_id": "kb-session-cookie:1:abc"}
            ]
        },
        source_tools_used=["knowledge"],
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/",
                    "method": "GET",
                    "disposition": "not_applicable",
                    "basis": ["ev-1"],
                    "reason": "No state-changing GET was present.",
                }
            ],
            "source_usage": [
                {
                    "claim_id": "session",
                    "scope": "session",
                    "sources": ["kb-session-cookie"],
                    "outcome": "Explained the cookie review.",
                }
            ],
        },
    )

    row = updated.source_usage[-1]
    assert row["sources"] == ["knowledge"]
    assert row["source_refs"] == ["knowledge:kb-session-cookie"]
    assert row["no_source_reason"] == ""


def test_source_none_sentinel_is_a_grounded_no_source_declaration() -> None:
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        }
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "finish",
            "source_usage": [
                {
                    "claim_id": "obligation:custom",
                    "sources": ["none"],
                }
            ],
        },
    )

    assert condition == "finish"
    assert updated.source_usage[0]["sources"] == []
    assert updated.source_usage[0]["no_source_reason"] == "model_declared_no_source"


def test_namespaced_skill_source_without_skill_load_is_not_presented_as_used() -> None:
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        },
        source_tools_used=["skill"],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "finish",
            "source_usage": [
                {
                    "claim_id": "obligation:custom",
                    "sources": ["skill:wstg-injection"],
                    "query": "SQL injection methodology",
                    "outcome": "selected a UNION/readback proof.",
                }
            ],
        },
    )

    assert condition == "finish"
    assert updated.source_usage[0]["sources"] == ["skill"]
    assert updated.source_usage[0]["source_refs"] == []
    assert "unobserved_source_refs:skill:wstg-injection" in updated.source_usage[0][
        "no_source_reason"
    ]


def test_bare_skill_name_remains_attributable_after_loaded_projection_is_empty() -> None:
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        },
        observed_skill_names=["wstg-info-05"],
        source_tools_used=["skill"],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "finish",
            "source_usage": [
                {
                    "claim_id": "obligation:custom",
                    "sources": ["wstg-info-05"],
                    "query": "response metadata review",
                    "outcome": "used the observed methodology source",
                }
            ],
        },
    )

    assert condition == "finish"
    assert updated.source_usage[0]["sources"] == ["skill"]
    assert updated.source_usage[0]["source_refs"] == ["skill:wstg-info-05"]
    assert updated.source_usage[0]["no_source_reason"] == ""


def test_skill_search_result_is_retained_as_observed_source_identity() -> None:
    state = _state(obligations={}, source_tools_used=["skill"])

    _merge_source_shortlist(
        state,
        {
            "tool_id": "skill_search",
            "status": "success",
            "request_arguments": {"query": "response metadata"},
            "payload": {
                "results": [
                    {
                        "name": "wstg-info-05",
                        "summary": "Review response metadata",
                    }
                ]
            },
        },
    )

    assert state.observed_skill_names == ["wstg-info-05"]
    assert state.source_shortlist[0]["name"] == "wstg-info-05"


def test_shadow_runner_completes_tool_claim_verify_loop() -> None:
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
                        "evidence_ref": "ev_tool",
                    }
                ],
            },
            {"decision": "finish"},
            {"decision": "finish"},
            {"decision": "finish"},
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=lambda calls, _state: (
            {
                "tool_id": calls[0]["tool_id"],
                "status": "completed",
                "evidence_refs": ["ev_tool"],
            },
        ),
        verify_claims=lambda claims, _state: (
            {
                "obligation_id": claims[0]["obligation_id"],
                "status": "accepted",
                "evidence_ref": claims[0]["evidence_ref"],
                "reason": "target effect reproduced",
            },
        ),
        max_turns=8,
    )

    result = runner.run(_state())

    assert result.status == "finished"
    assert result.state.turn_index == 3
    assert result.state.evidence_refs == ["ev_tool"]
    assert result.state.obligations["obligation:custom"]["status"] == "accepted"
    assert result.state.obligations["obligation:custom"]["judged_turn_index"] == 2
    assert result.state.obligations["obligation:custom"]["evidence_turn_index"] == 2


def test_host_loop_executes_and_attributes_skill_knowledge_and_mcp_sources() -> None:
    turns = iter(
        (
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "skill_search",
                        "arguments": {"query": "transactional CSRF proof"},
                    },
                    {
                        "tool_id": "knowledge_search",
                        "arguments": {"query": "CSRF state change verification"},
                    },
                    {
                        "tool_id": "external_mcp:knowledge:lookup",
                        "arguments": {"query": "CSRF evidence"},
                    },
                ],
            },
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "skill_load",
                        "arguments": {"name": "csrf-proof"},
                    }
                ],
            },
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:custom",
                        "evidence_ref": "ev-capability",
                        "report_fields": {
                            "title": "Bounded CSRF proof",
                            "risk_level": "medium",
                            "impact": "An authorized test observed a reversible target state change.",
                            "poc": "POST with a marker and read back the changed state.",
                            "remediation": "Require an anti-CSRF token.",
                            "description": "The request changed state and was rolled back.",
                        },
                    }
                ],
                "source_usage": [
                    {
                        "claim_id": "obligation:custom",
                        "sources": ["skill", "knowledge", "external_mcp"],
                        "query": "CSRF state-change proof",
                        "outcome": "Selected the transactional verification method.",
                    }
                ],
            },
            {"decision": "finish"},
        )
    )

    def execute_tools(calls, _state):
        results = []
        for call in calls:
            tool_id = str(call.get("tool_id") or "")
            if tool_id == "skill_load":
                payload = {
                    "skill": {
                        "name": "csrf-proof",
                        "body": "Use a state-change/readback/rollback workflow.",
                    }
                }
            elif tool_id.startswith("external_mcp:"):
                payload = {"result": {"reference": "CSRF token required"}}
            else:
                payload = {"results": [{"tool_id": "http_state_change_workflow"}]}
            results.append(
                {
                    "tool_id": tool_id,
                    "status": "completed",
                    "payload": payload,
                    "evidence_refs": ["ev-capability"] if tool_id!="skill_search" else [],
                    "discovered_endpoints": (
                        [{"endpoint": "http://target.test/from-skill-example", "method": "GET"}]
                        if tool_id == "skill_load"
                        else []
                    ),
                }
            )
        return tuple(results)

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=execute_tools,
        verify_claims=lambda claims, _state: (
            {
                "obligation_id": claims[0]["obligation_id"],
                "status": "accepted",
                "evidence_ref": claims[0]["evidence_ref"],
                "reason": "The bounded state change was observed and rolled back.",
            },
        ),
        max_turns=10,
    )

    result = runner.run(_state())

    assert result.status == "finished"
    assert set(result.state.source_tools_used) >= {
        "skill",
        "knowledge",
        "external_mcp",
    }
    assert result.state.tool_usage["skill_search"]["calls"] == 1
    assert result.state.tool_usage["knowledge_search"]["calls"] == 1
    assert result.state.tool_usage["external_mcp:knowledge:lookup"]["calls"] == 1
    assert result.state.tool_usage["skill_load"]["calls"] == 1
    assert (
        result.state.tool_usage["external_mcp:knowledge:lookup"]["source"]
        == "external_mcp"
    )
    assert result.state.source_usage[0]["sources"] == [
        "skill",
        "knowledge",
        "external_mcp",
    ]
    assert result.state.loaded_skills["csrf-proof"]["summary"] == ""
    assert "state-change/readback/rollback" in result.state.loaded_skills["csrf-proof"]["guidance"]
    assert "http://target.test/from-skill-example" not in {
        row.get("endpoint") for row in result.state.discovered_endpoints
    }


def test_skill_discovery_survives_transcript_compaction_and_is_visible_in_context() -> None:
    state = _state()
    _merge_source_shortlist(
        state,
        {
            "tool_id": "skill_search",
            "status": "completed",
            "payload": {
                "query": "stateful Web proof",
                "results": [
                    {
                        "name": "stateful-web-proof",
                        "summary": "Use bounded change, readback and restore.",
                        "score": 42,
                        "tags": ["web", "transaction"],
                    }
                ],
            },
        },
    )

    context = json.loads(
        HostTargetPromptAssembler()(state).context_message["content"]
    )

    assert state.source_shortlist[0]["name"] == "stateful-web-proof"
    assert state.source_shortlist[0]["loaded"] is False
    assert context["source_shortlist"][0]["name"] == "stateful-web-proof"
    assert context["source_shortlist"][0]["loaded"] is False


def test_judge_evidence_shape_is_preserved_on_the_obligation_ledger() -> None:
    turns = iter(
        (
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:custom",
                        "evidence_refs": ["ev-readback"],
                        "report_fields": {
                            "title": "Target-specific abuse",
                            "description": "The target returned the exact readback marker.",
                            "risk_level": "medium",
                            "impact": "The caller can read the target-controlled marker.",
                            "poc": "Request the bound target and compare the marker.",
                            "remediation": "Remove the unsafe target-specific behavior.",
                        },
                    }
                ],
            },
            {"decision": "finish"},
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda claims, _state: (
            {
                "obligation_id": claims[0]["obligation_id"],
                "status": "accepted",
                "evidence_refs": ["ev-readback"],
                "evidence_shape": "readback",
                "evidence_shapes": ["readback"],
                "claim_kind": "finding",
                "decided_by": "host_evidence_judge",
                "depth": "l4",
                "reason": "The caller read back the exact file marker.",
            },
        ),
        max_turns=6,
    )

    result = runner.run(_state())
    obligation = result.state.obligations["obligation:custom"]

    assert result.status == "finished"
    assert obligation["evidence_shape"] == "readback"
    assert obligation["evidence_shapes"] == ["readback"]
    assert obligation["claim_kind"] == "finding"
    assert obligation["decided_by"] == "host_evidence_judge"


def test_shadow_runner_returns_waiting_gate_without_losing_state() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "request_gate",
            "phase_label": "exploit",
            "pending_gate": {
                "gate_type": "high_risk_action",
                "reason": "bounded exploit execution requires approval",
            },
        },
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(_state())

    assert result.status == "waiting_gate"
    assert result.state.pending_gate["gate_type"] == "high_risk_action"
    assert result.state.phase_label == "exploit"


def test_open_mode_cannot_create_a_human_gate() -> None:
    with pytest.raises(ValueError, match="request_gate_forbidden_in_open_mode"):
        validate_agent_decision_turn(
            _state(risk_mode="open_mode"),
            {
                "decision": "request_gate",
                "phase_label": "exploit",
                "pending_gate": {
                    "gate_type": "high_risk_action",
                    "reason": "open mode must execute through the policy boundary",
                },
            },
        )


def test_shadow_runner_fails_closed_on_invalid_judge_verdict() -> None:
    turns = iter(
        (
            {
                "decision": "submit_claims",
                "claim_submissions": [{"obligation_id": "obligation:custom"}],
            },
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: ({"status": "accepted"},),
    )

    result = runner.run(_state())

    assert result.status == "failed"
    assert result.reason == "claim_judge_contract_invalid"


def test_shadow_runner_has_a_turn_budget() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [{"tool_id": "curl_http_probe", "arguments": {}}],
        },
        execute_tools=lambda _calls, _state: ({"status": "completed"},),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(_state())

    assert result.status == "budget_exhausted"
    assert result.reason == "max_turns_exhausted"


def test_claim_settlement_records_unfixable_lane_gap_honestly() -> None:
    model_turns = iter(
        (
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:custom",
                        "evidence_refs": ["ev-proof"],
                    }
                ],
            },
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:custom",
                        "evidence_refs": ["ev-proof"],
                    }
                ],
            },
            {"decision": "finish"},
            {"decision": "finish"},
            {"decision": "finish"},
        )
    )
    verdicts = iter(
        (
            {
                "obligation_id": "obligation:custom",
                "status": "needs_evidence",
                "evidence_refs": ["ev-proof"],
                "missing": ["readback"],
                "reason": "Need one more read.",
            },
            {
                "obligation_id": "obligation:custom",
                "status": "needs_evidence",
                "evidence_refs": ["ev-proof"],
                "missing": ["readback"],
                "reason": "The same missing evidence was not produced.",
            },
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(model_turns),
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: next(verdicts),
        max_turns=2,
        max_settlement_turns=2,
    )

    result = runner.run(
        _state(
            turn_index=1,
            budget={"max_turns": 2, "max_settlement_turns": 2},
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "ready_for_claim",
                    "evidence_refs": ["ev-proof"],
                }
            },
        )
    )

    assert result.status == "finished", result.reason
    assert result.state.turn_index <= 6
    assert result.state.budget["judge_evidence_tail_segments"] == 1
    assert result.state.obligations["obligation:custom"]["status"] == "not_attempted"
    assert result.state.budget["claim_repair_active"] is False
    assert result.state.budget["settlement_mode"] is True
    assert result.state.budget["terminal_guard_finished_partial"] is True
    assert result.state.budget["terminal_guard_partial_budget_exhausted"] is False
    assert result.state.budget["terminal_guard_completion_safe"] is False
    assert not settlement_reading(result.state)["complete"]


def test_early_claim_verification_returns_to_proof_without_settlement() -> None:
    model_states: list[HostTargetLoopState] = []
    model_turns = iter(
        (
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:custom",
                        "evidence_refs": ["ev-proof"],
                    }
                ],
            },
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/next"},
                    }
                ],
            },
            {"decision": "finish"},
        )
    )

    def model_turn(state: HostTargetLoopState) -> dict:
        model_states.append(state.model_copy(deep=True))
        return next(model_turns)

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: ({"status": "completed"},),
        verify_claims=lambda claims, _state: (
            {
                "obligation_id": claims[0]["obligation_id"],
                "status": "accepted",
                "evidence_refs": ["ev-proof"],
                "reason": "Bound proof accepted.",
            },
        ),
        max_turns=8,
        max_settlement_turns=2,
    )

    result = runner.run(
        _state(
            budget={"max_turns": 8, "max_settlement_turns": 2},
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "ready_for_claim",
                    "evidence_refs": ["ev-proof"],
                }
            },
        )
    )

    assert result.status == "finished"
    assert model_states[1].budget.get("settlement_mode") is not True
    assert model_states[1].turn_index == 1


def test_concrete_needs_evidence_reopens_one_bounded_proof_tail() -> None:
    model_states: list[HostTargetLoopState] = []
    executed_calls: list[dict] = []
    model_turns = iter(
        (
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {"obligation_id": "obligation:custom", "evidence_refs": ["ev-1"]}
                ],
            },
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "browser_verify",
                        "arguments": {"url": "http://target.test/"},
                    }
                ],
            },
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {"obligation_id": "obligation:custom", "evidence_refs": ["ev-2"]}
                ],
            },
            {"decision": "finish"},
            {"decision": "finish"},
        )
    )
    verdicts = iter(
        (
            {
                "obligation_id": "obligation:custom",
                "status": "needs_evidence",
                "evidence_refs": ["ev-1"],
                "missing": ["browser execution"],
                "reason": "A browser-side observation is still required.",
            },
            {
                "obligation_id": "obligation:custom",
                "status": "accepted",
                "evidence_refs": ["ev-2"],
                "reason": "Repair evidence accepted.",
            },
        )
    )

    def model_turn(state: HostTargetLoopState) -> dict:
        model_states.append(state.model_copy(deep=True))
        return next(model_turns)

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda calls, _state: (
            executed_calls.extend(dict(call) for call in calls) or ()
        ),
        verify_claims=lambda _claims, _state: next(verdicts),
        max_turns=1,
        max_settlement_turns=4,
    )

    result = runner.run(
        _state(budget={"max_turns": 1, "max_settlement_turns": 4})
    )

    assert result.status == "finished"
    assert len(model_states) >= 1
    assert result.state.turn_index >= 1
    assert executed_calls
    assert result.state.obligations["obligation:custom"]["status"] == "accepted"
    assert result.state.budget["judge_evidence_tail_segments"] == 1
    assert any(
        row.get("kind") == "judge_evidence_tail_granted"
        for row in result.state.memory
    )


def test_judge_evidence_tail_requires_a_concrete_gap_and_cannot_repeat() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_settlement_turns=4,
    )
    state = _state(budget={"settlement_mode": True})
    vague = ({"obligation_id": "obligation:custom", "status": "needs_evidence"},)

    assert runner._grant_judge_evidence_tail(
        state,
        vague,
        ("obligation:custom",),
    ) is False

    concrete = (
        {
            "obligation_id": "obligation:custom",
            "status": "needs_evidence",
            "missing": ["browser execution"],
        },
    )
    assert runner._grant_judge_evidence_tail(
        state,
        concrete,
        ("obligation:custom",),
    ) is True
    state.budget["settlement_mode"] = True
    assert runner._grant_judge_evidence_tail(
        state,
        concrete,
        ("obligation:custom",),
    ) is False


def test_last_proof_claim_finishes_when_coverage_was_recorded_before_freeze() -> None:
    unit = {
        "endpoint": "http://target.test/item",
        "method": "GET",
        "location": "query",
        "name": "id",
    }
    model_states: list[HostTargetLoopState] = []
    turns = iter(
        (
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:r52-style-final-claim",
                        "evidence_refs": ["ev-proof"],
                    }
                ],
            },
            {
                "decision": "record_state",
                "applicability_records": [
                    {
                        **unit,
                        "classes": [],
                        "narrowed": ["sqli"],
                        "basis": ["ev-coverage"],
                        "reason": "Observed query has no SQL sink.",
                    }
                ],
            },
            {"decision": "finish"},
        )
    )

    def model_turn(state: HostTargetLoopState) -> dict:
        model_states.append(state.model_copy(deep=True))
        return next(turns)

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (
            {
                "obligation_id": "obligation:r52-style-final-claim",
                "status": "accepted",
                "evidence_refs": ["ev-proof"],
                "reason": "Accepted final proof.",
            },
        ),
        max_turns=1,
        max_settlement_turns=2,
    )

    result = runner.run(
        _state(
            obligations={
                "obligation:r52-style-final-claim": {
                    "id": "obligation:r52-style-final-claim",
                    "claim_class": "sqli",
                    "target": unit["endpoint"],
                    "method": unit["method"],
                    "parameter": unit["name"],
                    "status": "pending",
                }
            },
            input_points=[unit],
            evidence_facts=[
                _sqli_proof_fact(unit["endpoint"], "ev-proof")
            ],
            applicability_records=[
                {
                    **unit,
                    "classes": ["sqli"],
                    "basis": ["ev-coverage"],
                    "narrowed": [],
                    "reason": "The SQL-shaped input was already reviewed.",
                }
            ],
            budget={"max_turns": 1, "max_settlement_turns": 2},
        )
    )

    assert result.status == "finished"
    assert len(model_states) == 1
    assert result.state.obligations["obligation:r52-style-final-claim"]["status"] == "accepted"
    assert result.state.obligations["obligation:r52-style-final-claim"][
        "evidence_turn_index"
    ] == 1
    assert result.state.applicability_records[0]["narrowed"] == []


def test_tool_work_at_proof_budget_automatically_enters_settlement() -> None:
    model_states: list[HostTargetLoopState] = []
    model_turns = iter(
        (
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
                ],
            },
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/next"}}
                ],
            },
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:custom",
                        "evidence_refs": ["ev-proof"],
                    }
                ],
            },
            {"decision": "finish"},
        )
    )

    def model_turn(state: HostTargetLoopState) -> dict:
        model_states.append(state.model_copy(deep=True))
        return next(model_turns)

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: ({"status": "completed"},),
        verify_claims=lambda _claims, _state: (
            {
                "obligation_id": "obligation:custom",
                "status": "accepted",
                "evidence_refs": ["ev-proof"],
                "reason": "Bound proof accepted.",
            },
        ),
        max_turns=2,
        max_settlement_turns=2,
    )

    result = runner.run(
        _state(
            budget={"max_turns": 2, "max_settlement_turns": 2},
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "pending",
                    "evidence_refs": ["ev-proof"],
                }
            }
        )
    )

    assert result.status == "finished"
    assert len(model_states) == 3
    assert result.state.budget["settlement_auto_finish_reason"] == (
        "judge_verdict_closed_canonical_frontier"
    )
    assert model_states[1].budget.get("settlement_mode") is not True
    assert model_states[2].budget["settlement_mode"] is True
    assert model_states[2].budget["proof_budget_handoff_done"] is True
    assert model_states[2].turn_index == 2
    prior_transcript = model_states[1].transcript
    assert len(model_states[2].transcript) > len(prior_transcript)
    assert model_states[2].transcript[: len(prior_transcript)] == prior_transcript
    assert any(
        json.loads(row["content"]).get("kind") == "settlement_handoff"
        for row in model_states[2].transcript[len(prior_transcript) :]
        if row.get("role") == "user"
    )
    assert any(
        "coverage_closure_checkpoint" in row["content"]
        for row in model_states[2].transcript
        if row.get("role") == "user"
    )
    assert result.state.turn_index == 3


def test_record_state_at_proof_budget_can_finish_without_another_model_turn() -> None:
    model_states: list[HostTargetLoopState] = []
    model_turns = iter(
        (
            {
                "decision": "record_state",
                "phase_label": "close",
                "applicability_records": [
                    {
                        "endpoint": "http://target.test/item",
                        "method": "GET",
                        "location": "query",
                        "name": "id",
                        "classes": [],
                        "basis": ["baseline response was static"],
                        "narrowed": ["sqli"],
                        "reason": "No SQL sink was observed for this unit.",
                    }
                ],
                "surface_review_records": [
                    {
                        "endpoint": "http://target.test/static",
                        "method": "GET",
                        "disposition": "not_applicable",
                        "basis": ["baseline navigation"],
                        "reason": "Static asset has no input channel.",
                    }
                ],
            },
            {"decision": "finish", "phase_label": "close"},
        )
    )

    def model_turn(state: HostTargetLoopState) -> dict:
        model_states.append(state.model_copy(deep=True))
        return next(model_turns)

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=2,
    )

    result = runner.run(
        _state(
            turn_index=1,
            budget={"max_turns": 2, "max_settlement_turns": 2},
            obligations={},
            input_points=[
                {
                    "endpoint": "http://target.test/item",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                }
            ],
            discovered_endpoints=[
                {"endpoint": "http://target.test/static", "method": "GET"}
            ],
        )
    )

    assert result.status == "finished"
    assert len(model_states) == 1
    assert result.state.applicability_records[0]["name"] == "id"
    assert result.state.surface_review_records[0]["endpoint"] == "http://target.test/static"


@pytest.mark.parametrize("invalid_decision", ("execute_tools", "submit_claims"))
def test_no_tool_terminal_decision_repair_switches_to_json_only_and_recovers(
    invalid_decision: str,
) -> None:
    model_states: list[HostTargetLoopState] = []
    model_turns = iter(
        (
            {"decision": invalid_decision, "reason": "missing required payload"},
            {
                "decision": "record_state",
                "phase_label": "close",
                "applicability_records": [
                    {
                        "endpoint": "http://target.test/item",
                        "method": "GET",
                        "location": "query",
                        "name": "id",
                        "classes": [],
                        "basis": ["baseline response was static"],
                        "narrowed": ["sqli"],
                        "reason": "No SQL sink was observed for this unit.",
                    }
                ],
            },
            {"decision": "finish", "phase_label": "close"},
        )
    )

    def model_turn(state: HostTargetLoopState) -> dict:
        model_states.append(state.model_copy(deep=True))
        return next(model_turns)

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=8,
        max_settlement_turns=2,
    )
    result = runner.run(
        _state(
            obligations={},
            input_points=[
                {
                    "endpoint": "http://target.test/item",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                }
            ],
        )
    )

    assert result.status == "finished"
    if invalid_decision == "execute_tools":
        assert model_states[1].budget["native_tool_call_miss_count"] == 1
        assert "contract_repair_without_tools" not in model_states[1].budget
    else:
        assert model_states[1].budget["contract_repair_without_tools"] is True
    assert not any(
        row["kind"] == "empty_claim_submission_ignored"
        for row in model_states[1].memory
    )
    assert len(model_states) == 2
    assert result.state.budget["settlement_auto_finish_reason"] == (
        "canonical_frontier_clean_after_record_state"
    )
    assert result.state.applicability_records[0]["name"] == "id"


def test_terminal_claim_resubmit_does_not_restore_settlement_coverage_mutation() -> None:
    unit = {
        "endpoint": "http://target.test/item",
        "method": "GET",
        "location": "query",
        "name": "id",
    }
    model_turns = iter(
        (
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:accepted",
                        "evidence_refs": ["ev-1"],
                    }
                ],
            },
            {
                "decision": "record_state",
                "phase_label": "close",
                "applicability_records": [
                    {
                        **unit,
                        "classes": [],
                        "narrowed": ["sqli"],
                        "basis": ["ev-1"],
                        "reason": "The unit was observed with no SQL sink.",
                    }
                ],
            },
            {"decision": "finish", "phase_label": "close"},
        )
    )

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(model_turns),
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=8,
        max_settlement_turns=2,
    )
    result = runner.run(
        _state(
            obligations={
                "obligation:accepted": {
                    "id": "obligation:accepted",
                    "claim_class": "sqli",
                    "target": "http://target.test/item",
                    "method": "GET",
                    "parameter": "id",
                    "status": "accepted",
                    "evidence_refs": ["ev-1"],
                }
            },
            input_points=[unit],
            applicability_records=[
                {
                    **unit,
                    "classes": ["sqli"],
                    "basis": ["ev-1"],
                    "narrowed": [],
                    "reason": "The SQL-shaped input was already reviewed.",
                }
            ],
            budget={"settlement_mode": True, "max_turns": 8, "max_settlement_turns": 2},
        )
    )

    assert result.status == "finished"
    assert result.state.applicability_records[0]["narrowed"] == []


def test_settlement_finishes_without_a_record_state_turn() -> None:
    model_states: list[HostTargetLoopState] = []
    model_turns = iter(
        (
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
                ],
            },
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/next"}}
                ],
                "surface_review_records": [
                    {
                        "endpoint": "http://target.test/static",
                        "method": "GET",
                        "disposition": "not_applicable",
                        "basis": ["baseline navigation"],
                        "reason": "Static asset has no input channel.",
                    }
                ],
            },
            {"decision": "finish", "phase_label": "close"},
        )
    )

    def model_turn(state: HostTargetLoopState) -> dict:
        model_states.append(state.model_copy(deep=True))
        return next(model_turns)

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: ({"status": "completed"},),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=2,
    )

    result = runner.run(
        _state(
            budget={"max_turns": 2, "max_settlement_turns": 2},
            obligations={},
            discovered_endpoints=[
                {"endpoint": "http://target.test/static", "method": "GET"}
            ],
        )
    )

    assert result.status == "finished"
    assert model_states[2].budget["settlement_mode"] is True
    assert model_states[2].budget["proof_budget_handoff_done"] is True
    assert result.state.turn_index == 3
    assert result.state.budget.get("settlement_auto_finish_reason") is None
    assert result.state.surface_review_records[0]["endpoint"] == "http://target.test/static"


def test_shadow_runner_enforces_session_tool_budget_before_another_tool_batch() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}}
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": 1},
        },
        execute_tools=lambda _calls, _state: ({"status": "success"},),
        verify_claims=lambda _claims, _state: (),
        max_turns=8,
    )

    result = runner.run(
        _state(
            budget={
                "max_turns": 8,
                "max_tool_calls": 1,
            }
        )
    )

    assert result.status == "budget_exhausted"
    assert result.reason == "tool_call_budget_exhausted"
    assert result.state.model_usage["calls"] == 1


def test_shadow_runner_stops_before_model_when_engagement_budget_is_spent() -> None:
    model_calls = 0

    def model_turn(_state):
        nonlocal model_calls
        model_calls += 1
        return {"decision": "finish"}

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(
        _state(
            budget={
                "max_turns": 8,
                "claim_uncached_remaining": 0,
                "claim_uncached_baseline": 0,
            }
        )
    )

    assert result.status == "budget_exhausted"
    assert result.reason == "engagement_uncached_budget_exhausted"
    assert model_calls == 0


def test_worker_envelope_uncached_budget_is_a_hard_stop() -> None:
    model_calls = 0

    def model_turn(_state):
        nonlocal model_calls
        model_calls += 1
        return {"decision": "finish"}

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(
        _state(
            budget={
                "max_turns": 8,
                "engagement_uncached_remaining": 0,
                "claim_uncached_baseline": 0,
            }
        )
    )

    assert result.status == "budget_exhausted"
    assert result.reason == "engagement_uncached_budget_exhausted"
    assert model_calls == 0


def test_invalid_model_turn_is_repaired_inside_the_same_target_session() -> None:
    turns = iter(
        (
            {"decision": "do_something_undefined"},
            {"decision": "finish", "usage": {"prompt_tokens": 10}},
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(
        _state(
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "accepted",
                }
            }
        )
    )

    assert result.status == "finished"
    assert result.state.turn_index == 2
    assert result.state.budget["model_contract_failures"] == 1
    assert any(
        json.loads(message["content"]).get("kind") == "host_target_contract_repair"
        for message in result.state.transcript
        if message.get("role") == "user"
        and str(message.get("content") or "").startswith("{")
    )


def test_non_json_model_output_is_repaired_instead_of_failing_the_run() -> None:
    calls = 0

    def model_turn(_state):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ValueError("Host target model did not return a JSON decision")
        return {"decision": "finish"}

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(
        _state(
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "accepted",
                }
            }
        )
    )

    assert result.status == "finished"
    assert result.state.budget["model_contract_failures"] == 1
    repair = next(
        json.loads(message["content"])
        for message in result.state.transcript
        if message.get("role") == "user"
        and str(message.get("content") or "").startswith("{")
        and json.loads(message["content"]).get("kind")
        == "host_target_contract_repair"
    )
    assert "Plain prose" in repair["correction"]


def test_model_contract_repair_is_bounded() -> None:
    calls = 0

    def invalid_model_turn(_state):
        nonlocal calls
        calls += 1
        return {"decision": "still_invalid"}

    runner = HostTargetLoopRunner(
        model_turn=invalid_model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=20,
    )

    result = runner.run(_state())

    assert result.status == "contract_repair_exhausted"
    assert result.state.terminal_status == "contract_repair_exhausted"
    assert result.state.budget["exhausted_reason"] == "coverage_contract_repair_exhausted"
    assert result.state.budget["contract_recovery_count"] == 2
    assert calls == 12


def test_alternating_contract_failures_enter_bounded_proof_recovery() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:open": {
                "id": "obligation:open",
                "status": "pending",
            }
        }
    )
    errors = (
        ValueError("execute_tools requires at least one tool call"),
        ValueError("Host target model did not return a JSON decision"),
        ValueError("surface_review_disposition_invalid:0:<empty>"),
        ValueError("Host target model did not return a JSON decision again"),
    )

    for error in errors:
        state = runner._model_contract_repair_state(state, {}, error)

    assert state.terminal_status == ""
    assert state.budget["contract_recovery_count"] == 1
    assert "consecutive_model_contract_failures" not in state.budget
    assert state.budget["model_contract_failures"] == 4
    assert state.memory[-1]["kind"] == "contract_recovery_started"


def test_proof_recovery_cycles_are_bounded() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:open": {
                "id": "obligation:open",
                "status": "testing",
            }
        }
    )
    error = ValueError("Host target model did not return a JSON decision")

    for _ in range(4):
        state = runner._model_contract_repair_state(state, {}, error)
    assert state.budget["contract_recovery_count"] == 1
    assert state.terminal_status == ""

    for _ in range(4):
        state = runner._model_contract_repair_state(state, {}, error)
    assert state.budget["contract_recovery_count"] == 2
    assert state.terminal_status == ""

    for _ in range(4):
        state = runner._model_contract_repair_state(state, {}, error)
    assert state.terminal_status == "contract_repair_exhausted"


def test_target_review_alone_still_counts_as_live_work_for_recovery() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "status": "testing",
            }
        }
    )
    error = ValueError("Host target model did not return a JSON decision")

    for _ in range(4):
        state = runner._model_contract_repair_state(state, {}, error)

    assert state.terminal_status == ""
    assert state.budget["contract_recovery_count"] == 1
    assert state.memory[-1]["kind"] == "contract_recovery_started"


def test_target_review_terminal_status_is_not_reopened_by_new_coverage_debt() -> None:
    state = _state(
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_class": "target_review",
                "target": "http://target.test/",
                "status": "accepted",
            }
        },
        discovered_endpoints=[
            {"endpoint": "http://target.test/new", "method": "GET"}
        ],
    )

    _synchronize_target_review_obligation(state)

    assert state.obligations["obligation:objective:target_review"]["status"] == (
        "accepted"
    )


def test_claim_lane_gap_enters_bounded_tool_repair_instead_of_json_retry() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:xss": {
                "id": "obligation:xss",
                "claim_class": "xss",
                "status": "ready_for_claim",
            }
        }
    )

    state = runner._model_contract_repair_state(
        state,
        {},
        ValueError(
            "claim_lane_evidence_missing:obligation:xss:"
            "xss_requires_browser_execution_evidence"
        ),
    )

    assert state.budget["claim_repair_active"] is True
    assert state.budget["claim_repair_obligation_ids"] == ["obligation:xss"]
    assert state.budget["claim_repair_tool_turns_remaining"] >= 2
    assert state.budget["claim_repair_tool_calls_remaining"] >= 8
    correction = json.loads(state.transcript[-1]["content"])["correction"]
    assert "Do not resubmit" in correction
    assert "Chromium-observed" in correction


def test_content_readback_satisfies_information_disclosure_lane() -> None:
    target = "http://target.test/config/config.inc.php.bak"
    state = _state(
        evidence_refs=["ev-config"],
        evidence_facts=[
            {
                "fact_id": "fact-config",
                "kind": "content_readback",
                "target": target,
                "summary": "Configuration bytes were read back from the target.",
                "evidence_refs": ["ev-config"],
                "resource_kind": "file",
            }
        ],
        obligations={
            "obligation:config": {
                "id": "obligation:config",
                "claim_class": "info_disclosure",
                "effect_kind": "disclosure",
                "target": target,
                "method": "GET",
                "parameter": "",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-config"],
            }
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:config",
                    "evidence_refs": ["ev-config"],
                    "report_fields": {
                        "title": "Exposed configuration backup",
                        "description": "The target served a PHP configuration backup.",
                        "risk_level": "high",
                        "impact": "Database configuration is readable.",
                        "poc": "GET /config/config.inc.php.bak",
                        "remediation": "Remove backup files and rotate secrets.",
                    },
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert len(updated.claim_submissions) == 1
    assert updated.claim_submissions[0]["obligation_id"] == "obligation:config"


def test_exact_evidence_opportunity_fills_omitted_claim_evidence_refs() -> None:
    target = "http://target.test"
    state = _state(
        obligations={},
        evidence_facts=[
            {
                "fact_id": "fact-weak",
                "kind": "insecure_session_cookie",
                "target": target,
                "summary": "The session cookie lacks Secure and HttpOnly.",
                "evidence_refs": ["ev-weak"],
            },
            {
                "fact_id": "fact-session",
                "kind": "session_cookie_reading",
                "target": target,
                "summary": "The browser read the target-issued session cookie.",
                "evidence_refs": ["ev-weak"],
            },
                {
                    "fact_id": "fact-script-access",
                    "kind": "session_cookie_script_access",
                    "target": target,
                    "summary": "Page JavaScript read PHPSESSID from document.cookie.",
                    "evidence_refs": ["ev-weak"],
                },
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-weak",
                "target": target,
                "method": "GET",
                "parameter": "",
                "fact_kinds": [
                    "insecure_session_cookie",
                    "session_cookie_reading",
                        "session_cookie_script_access",
                ],
                "evidence_refs": ["ev-weak"],
                "suggested_claim_classes": ["weak_session"],
            }
        ],
    )
    claim = {
        "obligation_id": "opportunity:evidence-opportunity-weak",
        "claim_class": "weak_session",
        "effect_kind": "disclosure",
        "target": target,
        "method": "GET",
        "parameter": "",
    }

    assert _bind_claim_to_evidence_opportunity(
        state,
        claim,
        "opportunity:evidence-opportunity-weak",
    ) is True
    assert claim["evidence_refs"] == ["ev-weak"]
    assert _missing_claim_lane_evidence(
        state,
        claim_class="weak_session",
        effect_kind="disclosure",
        target=target,
        evidence_refs=claim["evidence_refs"],
        contract={"method": "GET", "effect_kind": "disclosure"},
    ) == ""


def test_claim_lane_cooldown_cannot_route_an_empty_queue_to_verify() -> None:
    target = "http://target.test/item"
    state = _state(
        obligations={
            "obligation:disclosure": {
                "id": "obligation:disclosure",
                "claim_class": "info_disclosure",
                "effect_kind": "disclosure",
                "target": target,
                "method": "GET",
                "parameter": "",
                "status": "testing",
                "evidence_refs": ["ev-browser"],
            }
        },
        evidence_facts=[
            {
                "fact_id": "fact-browser",
                "kind": "browser_execution",
                "target": target,
                "summary": "Browser execution was observed.",
                "evidence_refs": ["ev-browser"],
            }
        ],
        budget={
            "claim_repair_deferred_obligation_ids": ["obligation:disclosure"],
            "claim_lane_cooldown_until_turn": 999,
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:disclosure",
                    "evidence_refs": ["ev-browser"],
                }
            ],
        },
    )

    assert updated.claim_submissions == []
    assert updated.loop_condition == ""
    assert condition == ""
    assert json.loads(updated.transcript[-1]["content"])["kind"] == "claim_lane_cooldown"


def test_one_unidentifiable_claim_does_not_discard_a_valid_batch_member() -> None:
    state = _state(
        evidence_refs=["ev-target"],
        budget={"claim_lane_cooldown_until_turn": 999},
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:custom",
                    "evidence_refs": ["ev-target"],
                    "report_fields": {
                        "title": "Target-specific abuse",
                        "description": "The target changes behavior for the tested input.",
                        "risk_level": "medium",
                        "impact": "The caller can influence target behavior.",
                        "poc": "GET /item?q=marker",
                        "remediation": "Reject unsafe input.",
                    },
                },
                {"reason": "missing identity fields"},
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.loop_condition == VERIFY_CLAIMS
    assert [row["obligation_id"] for row in updated.claim_submissions] == [
        "obligation:custom"
    ]
    assert any(
        json.loads(message.get("content") or "{}").get("kind")
        == "claim_identity_partitioned"
        for message in updated.transcript
        if isinstance(message, dict)
    )


def test_vulnerability_claim_kind_requires_finding_report_fields() -> None:
    state = _state(evidence_refs=["ev-target"])

    with pytest.raises(ValueError, match="claim_report_fields_missing"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:custom",
                        "claim_kind": "vulnerability",
                        "claim_class": "target_specific_abuse",
                        "target": "http://target.test/item",
                        "method": "GET",
                        "parameter": "q",
                        "claim": "The q parameter changes target behavior.",
                        "evidence_refs": ["ev-target"],
                    }
                ],
            },
        )


def test_vulnerability_claim_kind_is_canonicalized_to_finding() -> None:
    state = _state(evidence_refs=["ev-target"])

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:custom",
                    "claim_kind": "vulnerability",
                    "claim_class": "target_specific_abuse",
                    "target": "http://target.test/item",
                    "method": "GET",
                    "parameter": "q",
                    "claim": "The q parameter changes target behavior.",
                    "evidence_refs": ["ev-target"],
                    "report_fields": {
                        "title": "Target-specific abuse",
                        "description": "The q parameter changes behavior.",
                        "risk_level": "medium",
                        "impact": "The caller can influence target behavior.",
                        "poc": "GET /item?q=marker",
                        "remediation": "Reject unsafe input.",
                    },
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert updated.claim_submissions[0]["claim_kind"] == "finding"
    assert updated.obligations["obligation:custom"]["claim_kind"] == "finding"


def test_empty_claim_verification_never_calls_judge_or_fails_host() -> None:
    judge_called = False

    def verify_claims(_claims, _state):
        nonlocal judge_called
        judge_called = True
        raise AssertionError("empty claim queue must not reach the Judge")

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=verify_claims,
    )
    state = _state(obligations={}, claim_submissions=[])

    updated = HostTargetLoopState.model_validate(
        runner._verify_claims_node(state)
    )

    assert judge_called is False
    assert updated.loop_condition == ""
    assert any(
        row.get("kind") == "claim_verify_skipped_empty_queue"
        for row in updated.memory
    )


def test_judge_with_no_rows_becomes_non_accepting_recoverable_disposition() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "claim_class": "target_specific_abuse",
                "claim_kind": "finding",
                "target": "http://target.test/",
                "method": "GET",
                "parameter": "",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-target"],
            }
        },
        evidence_refs=["ev-target"],
        claim_submissions=[
            {
                "obligation_id": "obligation:custom",
                "claim_class": "target_specific_abuse",
                "claim_kind": "finding",
                "target": "http://target.test/",
                "method": "GET",
                "parameter": "",
                "evidence_refs": ["ev-target"],
            }
        ],
    )

    updated = HostTargetLoopState.model_validate(
        runner._verify_claims_node(state)
    )

    assert updated.terminal_status == ""
    assert updated.obligations["obligation:custom"]["status"] == "needs_evidence"
    assert updated.claim_submissions == []
    assert any(
        row.get("kind") == "claim_judge_no_rows_recovered"
        for row in updated.memory
    )


def test_terminal_obligation_ignores_a_late_needs_evidence_judge_row() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: {
            "verdicts": [
                {
                    "obligation_id": "obligation:terminal",
                    "status": "needs_evidence",
                    "reason": "late duplicate judge row",
                }
            ]
        },
    )
    terminal_row = {
        "id": "obligation:terminal",
        "claim_class": "sqli",
        "claim_kind": "finding",
        "target": "http://target.test/item",
        "method": "GET",
        "parameter": "id",
        "status": "not_attempted",
        "retry_open": False,
        "evidence_refs": ["ev-terminal"],
    }
    state = _state(
        obligations={"obligation:terminal": terminal_row},
        evidence_refs=["ev-terminal"],
        claim_submissions=[
            {
                "obligation_id": "obligation:terminal",
                "claim_class": "sqli",
                "claim_kind": "finding",
                "target": "http://target.test/item",
                "method": "GET",
                "parameter": "id",
                "evidence_refs": ["ev-terminal"],
            }
        ],
        budget={},
    )

    updated = HostTargetLoopState.model_validate(
        runner._verify_claims_node(state)
    )

    assert updated.obligations["obligation:terminal"]["status"] == "not_attempted"
    assert updated.obligations["obligation:terminal"]["retry_open"] is False
    assert updated.obligations["obligation:terminal"]["evidence_refs"] == [
        "ev-terminal"
    ]
    assert any(
        row.get("kind") == "terminal_judge_status_ignored"
        for row in updated.memory
    )


def test_missing_claim_with_open_proof_gets_one_control_only_repair() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:sqli": {
                "id": "obligation:sqli",
                "claim_class": "sqli",
                "status": "hypothesis",
            }
        },
        budget={"contract_repair_without_tools": True},
    )

    updated = runner._model_contract_repair_state(
        state,
        {},
        ValueError(
            "submit_claims_requires_non_empty_claim_submissions: emit at least one"
        ),
    )

    assert updated.budget["contract_repair_without_tools"] is True
    assert updated.budget.get("claim_repair_active") is not True
    assert updated.budget["model_contract_failure_signature"] == (
        "submit_claims_without_claims"
    )


def test_empty_claim_repair_targets_exact_evidence_ready_work() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:ready": {
                "id": "obligation:ready",
                "claim_class": "sqli",
                "status": "ready_for_claim",
                "target": "http://target.test/item",
                "evidence_refs": ["ev-ready"],
            }
        }
    )

    updated = runner._model_contract_repair_state(
        state,
        {},
        ValueError(
            "submit_claims_requires_non_empty_claim_submissions: emit at least one"
        ),
    )

    assert updated.budget["contract_repair_without_tools"] is True
    assert updated.budget["claim_submit_repair_active"] is True
    assert updated.budget["claim_submit_repair_obligation_ids"] == [
        "obligation:ready"
    ]


def test_no_tool_contract_repair_is_cleared_after_one_repair_turn() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        obligations={
            "obligation:sqli": {
                "id": "obligation:sqli",
                "claim_class": "sqli",
                "status": "testing",
            }
        },
        budget={"contract_repair_without_tools": True},
    )

    updated = runner._model_contract_repair_state(
        state,
        {},
        ValueError("claim_requires_known_obligation:<empty>"),
    )

    assert "contract_repair_without_tools" not in updated.budget
    correction = json.loads(updated.transcript[-1]["content"])["correction"]
    assert "execute_tools" in correction


def test_coverage_repair_exhaustion_after_terminal_obligations_is_partial_not_runtime_failure() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "still_invalid"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=20,
    )

    result = runner.run(
        _state(
            obligations={
                "obligation:kept": {
                    "id": "obligation:kept",
                    "status": "accepted",
                    "target": "http://target.test/item",
                    "method": "POST",
                    "parameter": "search",
                    "claim_class": "sqli",
                }
            },
            applicability_records=[
                {
                    "endpoint": "http://target.test/item",
                    "method": "POST",
                    "location": "body_form",
                    "name": "search",
                    "classes": ["xss"],
                    "narrowed": [],
                    "basis": ["response is rendered without the input"],
                    "reason": "",
                    "decided_by": "model",
                }
            ],
        )
    )

    assert result.status == "contract_repair_exhausted"
    assert result.state.terminal_status == "contract_repair_exhausted"
    assert result.state.budget["coverage_disposition"] == (
        "partial_after_coverage_contract_repairs"
    )
    assert result.state.budget["exhausted_reason"] == (
        "coverage_contract_repair_exhausted"
    )
    assert result.state.budget["settlement_unresolved_coverage_requirements"][0][
        "class"
    ] == "xss"


def test_contract_repair_exhaustion_with_clean_terminal_ledger_finishes() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "still_invalid"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=20,
    )

    result = runner.run(
        _state(
            obligations={
                "obligation:done": {
                    "id": "obligation:done",
                    "status": "accepted",
                }
            }
        )
    )

    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["coverage_disposition"] == (
        "terminal_after_coverage_contract_repairs"
    )


def test_different_recoverable_contract_errors_do_not_exhaust_the_session() -> None:
    turns = iter(
        (
            {"decision": "execute_tools", "tool_calls": []},
            {"decision": "record_state"},
            {"decision": "still_invalid"},
            {"decision": "finish"},
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=20,
    )

    result = runner.run(_state(obligations={}))

    assert result.status == "finished"
    assert result.state.budget["model_contract_failures"] == 3
    assert result.state.budget["decision_loop_breaker_count"] == 1
    assert "consecutive_model_contract_failures" not in result.state.budget
    assert "model_contract_failure_signature" not in result.state.budget


def test_decision_journal_preserves_exact_replay_inputs_and_redacts_secrets() -> None:
    state = _state(obligations={})
    turn = {
        "decision": "execute_tools",
        "phase_label": "validate",
        "reason": "Replay this exact request.",
        "tool_calls": [
            {
                "call_id": "call-journal",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/login.php",
                    "method": "POST",
                    "password": "journal-secret",
                },
            }
        ],
    }

    update, _condition = validate_agent_decision_turn(state, turn)

    journal = update.decision_journal[-1]
    assert journal["schema_version"] == "netsec.host_model_decision_journal/1"
    assert journal["turn_index"] == 1
    assert journal["effective_decision"] == "execute_tools"
    assert journal["tool_calls"][0]["call_id"] == "call-journal"
    assert journal["tool_calls"][0]["arguments"]["url"].endswith("/login.php")
    assert "journal-secret" not in json.dumps(journal)


def test_decision_journal_replaces_same_turn_and_stays_bounded() -> None:
    state = _state(
        obligations={},
        decision_journal=[
            {"turn_index": index + 1, "effective_decision": "finish"}
            for index in range(128)
        ],
    )
    turn = {
        "decision": "record_state",
        "phase_label": "close",
        "reason": "One bounded disposition.",
        "applicability_records": [
            {
                "endpoint": "http://target.test/",
                "method": "GET",
                "name": "",
                "classes": ["target_review"],
                "narrowed": ["target_review"],
                "reason": "Already observed.",
                "basis": ["ev-existing"],
                "evidence_refs": ["ev-existing"],
                "decided_by": "model",
            }
        ],
    }

    update, _condition = validate_agent_decision_turn(state, turn)

    assert len(update.decision_journal) == 128
    assert [row["turn_index"] for row in update.decision_journal].count(1) == 1
    assert update.decision_journal[-1]["effective_decision"] == "record_state"


def test_lifetime_contract_failures_do_not_stop_a_recovering_session() -> None:
    turns: list[dict[str, Any]] = []
    for index in range(13):
        turns.append({"decision": "still_invalid"})
        turns.append(
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "call_id": f"recover-{index}",
                        "tool_id": "resource_read",
                            "arguments": {
                                "uri": "netsec://current-context",
                                "max_chars": 1_000 + index,
                            },
                    }
                ],
            }
        )
    turns.append({"decision": "finish"})
    iterator = iter(turns)
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(iterator),
        execute_tools=lambda _calls, _state: (
            {"status": "success", "summary": "recovery evidence"},
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=64,
    )

    result = runner.run(
        _state(
            obligations={},
            budget={
                "max_turns": 64,
                "max_tool_calls": 256,
            },
        )
    )

    assert result.status == "finished"
    assert result.state.budget["model_contract_failures"] == 13
    assert "consecutive_model_contract_failures" not in result.state.budget


def test_empty_submit_claims_on_clean_frontier_finishes_without_repair_churn() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "submit_claims", "claim_submissions": []},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=8,
    )

    result = runner.run(_state(obligations={}))

    assert result.status == "finished"
    assert result.state.budget["empty_claim_auto_finish_reason"] == (
        "no_ready_obligations_and_frontier_complete"
    )
    assert result.state.budget.get("model_contract_failures", 0) == 0


def test_polluted_applicability_name_is_rejected_before_it_enters_the_ledger() -> None:
    state = _state()
    with pytest.raises(ValueError, match="applicability_record_invalid_name"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "record_state",
                "applicability_records": [
                    {
                        "endpoint": "http://target.test/xss_d",
                        "method": "GET",
                        "location": "query",
                        "name": "...[truncated]\nHTTP/1.1 200 OK",
                        "classes": [],
                        "narrowed": ["xss"],
                        "basis": ["ev-1"],
                        "reason": "not applicable",
                    }
                ],
            },
        )


def test_resource_level_applicability_gets_a_stable_subject_without_a_fake_input() -> None:
    updated, condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "record_state",
            "applicability_records": [
                {
                    "endpoint": "http://target.test/change-password",
                    "method": "POST",
                    "location": "",
                    "name": "",
                    "classes": ["csrf"],
                    "narrowed": ["csrf"],
                    "basis": ["ev-state-transaction"],
                    "reason": "The request changed state without a CSRF token.",
                }
            ],
        },
    )

    assert condition == ""
    row = updated.applicability_records[-1]
    assert row["location"] == "resource"
    assert row["name"] == "csrf"


def test_resource_applicability_normalizes_a_descriptive_name_to_the_class_identity() -> None:
    updated, condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "record_state",
            "applicability_records": [
                {
                    "endpoint": "http://target.test/source",
                    "method": "GET",
                    "location": "resource",
                    "name": "source selector chooses bundled module source",
                    "classes": ["path_traversal"],
                    "narrowed": ["path_traversal"],
                    "basis": ["ev-source-response"],
                    "reason": "The target returned a module source listing, not file bytes.",
                }
            ],
        },
    )

    assert condition == ""
    row = updated.applicability_records[-1]
    assert row["location"] == "resource"
    assert row["name"] == "path_traversal"


def test_implicit_resource_applicability_normalizes_descriptive_name() -> None:
    updated, condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "record_state",
            "applicability_records": [
                {
                    "endpoint": "http://target.test/install",
                    "method": "GET",
                    "classes": ["info_disclosure"],
                    "narrowed": ["info_disclosure"],
                    "basis": ["ev-install-page"],
                    "reason": "The page is a public install-state disclosure.",
                }
            ],
        },
    )

    assert condition == ""
    row = updated.applicability_records[-1]
    assert row["location"] == "resource"
    assert row["name"] == "info_disclosure"


def test_classed_applicability_normalizes_a_descriptive_subject_on_any_location() -> None:
    updated, condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "record_state",
            "applicability_records": [
                {
                    "endpoint": "http://target.test/vulnerabilities/exec",
                    "method": "GET",
                    "location": "query",
                    "name": "exec path traversal / file readback",
                    "classes": ["info_disclosure"],
                    "narrowed": ["info_disclosure"],
                    "basis": ["ev-exec-response"],
                    "reason": "The target response was bound at the resource level.",
                }
            ],
        },
    )

    assert condition == ""
    row = updated.applicability_records[-1]
    assert row["location"] == "resource"
    assert row["name"] == "info_disclosure"


def test_applicability_location_qualifier_uses_the_canonical_input_identity() -> None:
    updated, condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "record_state",
            "applicability_records": [
                {
                    "endpoint": "http://target.test/vulnerabilities/exec",
                    "method": "GET",
                    "location": "query:ip",
                    "name": "ip",
                    "classes": [],
                    "narrowed": ["sqli"],
                    "basis": ["ev-exec-output"],
                    "reason": "The response contains shell output, not a database error.",
                }
            ],
        },
    )

    assert condition == ""
    row = updated.applicability_records[-1]
    assert row["location"] == "query"
    assert row["name"] == "ip"


def test_applicability_judgement_requires_basis_and_reason() -> None:
    with pytest.raises(
        ValueError,
        match="applicability_judgement_requires_evidence_and_reason",
    ):
        validate_agent_decision_turn(
            _state(obligations={}),
            {
                "decision": "record_state",
                "applicability_records": [
                    {
                        "endpoint": "http://target.test/vulnerabilities/exec",
                        "method": "GET",
                        "location": "query",
                        "name": "ip",
                        "classes": [],
                        "narrowed": ["sqli"],
                        "basis": [],
                        "reason": "",
                    }
                ],
            },
        )


def test_resource_disposition_without_classes_uses_narrowed_identity() -> None:
    updated, condition = validate_agent_decision_turn(
        _state(obligations={}),
        {
            "decision": "record_state",
            "applicability_records": [
                {
                    "endpoint": "http://target.test/config/config.inc.php",
                    "method": "GET",
                    "location": "",
                    "name": "",
                    "classes": [],
                    "narrowed": ["info_disclosure"],
                    "basis": ["ev-empty-response"],
                    "reason": "The resource returned an empty executable response.",
                }
            ],
        },
    )

    assert condition == ""
    row = updated.applicability_records[-1]
    assert row["location"] == "resource"
    assert row["name"] == "info_disclosure"


def test_settlement_contract_repair_exhaustion_finishes_partial_truthfully() -> None:
    calls = 0

    def invalid_record_state(_state):
        nonlocal calls
        calls += 1
        return {
            "decision": "record_state",
            "surface_review_records": [
                {
                    "endpoint": "http://target.test/static",
                    "method": "GET",
                    "disposition": "not_applicable",
                    "reason": "Missing basis is intentionally invalid.",
                }
            ],
        }

    runner = HostTargetLoopRunner(
        model_turn=invalid_record_state,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=8,
    )

    result = runner.run(
        _state(
            turn_index=2,
            obligations={
                "obligation:open": {
                    "id": "obligation:open",
                    "status": "needs_evidence",
                    "retry_open": False,
                    "missing": ["target became unreachable"],
                }
            },
            discovered_endpoints=[
                {"endpoint": "http://target.test/static", "method": "GET"}
            ],
            budget={
                "max_turns": 2,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 2,
                "max_settlement_turns": 8,
            },
        )
    )

    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["coverage_disposition"] == "partial_after_model_finish"
    assert result.state.budget["completion_mode"] == "truthful_partial_finish"
    assert result.state.obligations["obligation:open"]["status"] == "not_attempted"
    assert result.state.obligations["obligation:open"]["retry_open"] is False
    assert result.state.budget["settlement_unresolved_obligation_ids"] == [
        "obligation:open"
    ]
    assert result.state.budget["contract_repeated_shape_closed_count"] == 1
    assert result.state.budget["contract_repeated_shape_closed_signature"] == (
        "surface_review_record_incomplete"
    )
    assert result.state.budget["settlement_partial_closeout_reason"] == (
        "repeated_settlement_contract_failure_shape"
    )
    assert calls == 2


def test_settlement_model_finish_allows_a_truthful_partial_result() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "finish",
            "reason": "Evidence supporting the remaining debt is unavailable.",
            "phase_label": "close",
        },
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=4,
    )
    result = runner.run(
        _state(
            turn_index=2,
            obligations={
                "obligation:open": {
                    "id": "obligation:open",
                    "claim_class": "xss",
                    "target": "http://target.test/xss",
                    "status": "needs_evidence",
                    "retry_open": False,
                }
            },
            budget={
                "max_turns": 2,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 2,
                "max_settlement_turns": 4,
            },
        )
    )

    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["settlement_model_partial_finish"] is True
    assert result.state.budget["terminal_guard_finished_partial"] is True
    assert result.state.budget["terminal_guard_partial_budget_exhausted"] is False
    assert result.state.obligations["obligation:open"]["status"] == "not_attempted"
    assert result.state.budget["coverage_disposition"] == (
        "partial_after_model_finish"
    )
    assert result.state.budget["completion_mode"] == "truthful_partial_finish"


def test_finish_checkpoint_uses_the_reconciled_partial_terminal_status() -> None:
    checkpoints: list[tuple[str, str]] = []

    def checkpoint(state: HostTargetLoopState, node_id: str) -> None:
        checkpoints.append((node_id, state.terminal_status))

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=4,
        checkpoint=checkpoint,
    )
    state = _state(
        turn_index=2,
        obligations={
            "obligation:open": {
                "id": "obligation:open",
                "claim_class": "xss",
                "target": "http://target.test/xss",
                "status": "needs_evidence",
                "retry_open": False,
            }
        },
        budget={
            "max_turns": 2,
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 2,
            "max_settlement_turns": 4,
            "settlement_model_partial_finish": True,
            "coverage_disposition": "partial_after_model_finish",
        },
    )

    payload = runner._finish_node(state)

    assert payload["terminal_status"] == "finished"
    assert checkpoints[-1] == ("finish", "finished")


def test_settlement_requires_one_model_source_attribution_before_finish() -> None:
    state = _state(
        obligations={},
        source_tools_used=["knowledge"],
        budget={
            "max_turns": 2,
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 2,
            "max_settlement_turns": 4,
        },
        turn_index=2,
    )
    finish = {"decision": "finish", "reason": "Evidence work is complete."}

    rejected, condition = validate_agent_decision_turn(state, finish)

    assert condition == ""
    assert rejected.budget[
        "settlement_finish_source_attribution_rejections"
    ] == 1
    assert any(
        row.get("kind") == "settlement_finish_rejected_for_source_attribution"
        for row in rejected.memory
    )

    accepted, condition = validate_agent_decision_turn(
        rejected,
        {
            **finish,
            "source_usage": [
                {
                    "claim_id": "session",
                    "scope": "session",
                    "sources": [],
                    "no_source_reason": (
                        "The retrieved knowledge was evaluated but did not materially "
                        "change the evidence-backed claim set."
                    ),
                }
            ],
        },
    )

    assert condition == FINISH
    assert accepted.terminal_status == ""
    assert accepted.budget.get("settlement_model_partial_finish") is None


def test_settlement_permits_governed_artifact_reads_but_not_new_target_probes() -> None:
    state = _state(
        obligations={},
        budget={
            "max_turns": 2,
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 2,
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "reason": "Read an artifact that already exists for claim triage.",
            "tool_calls": [
                {
                    "tool_id": "resource_read",
                    "arguments": {"uri": "artifacts/runs/host/evidence/000001.stdout.txt"},
                }
            ],
        },
    )

    assert condition == "execute_tools"
    assert updated.pending_tool_calls[0]["tool_id"] == "resource_read"

    corrected, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "execute_tools",
            "reason": "Try a new network probe after proof closed.",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/new-surface"},
                }
            ],
        },
    )

    assert condition == ""
    assert corrected.pending_tool_calls == []
    assert corrected.budget["settlement_control_recovery_count"] == 1


def test_settlement_finish_first_rejects_dispositionable_coverage_debt() -> None:
    unit = {
        "endpoint": "http://target.test/captcha",
        "method": "POST",
        "location": "body_form",
        "name": "password_new",
    }
    state = _state(
        obligations={},
        input_points=[unit],
        budget={
            "max_turns": 2,
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 2,
            "max_settlement_turns": 4,
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "finish",
            "phase_label": "close",
            "reason": "No further target tools are available.",
        },
    )

    assert condition == ""
    assert updated.loop_condition == ""
    assert updated.budget["settlement_finish_disposition_rejections"] == 1
    assert updated.budget.get("settlement_model_partial_finish") is None
    assert any(
        row.get("kind") == "settlement_finish_rejected_for_disposition"
        for row in updated.memory
    )


def test_repeated_settlement_finish_preserves_unsubmitted_ready_claim_as_partial() -> None:
    model_calls = 0

    def model_turn(_state: HostTargetLoopState) -> dict:
        nonlocal model_calls
        model_calls += 1
        return {
            "decision": "finish",
            "reason": "No further target tools are available.",
            "phase_label": "close",
        }

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=4,
    )
    result = runner.run(
        _state(
            turn_index=2,
            obligations={
                "obligation:ready": {
                    "id": "obligation:ready",
                    "status": "ready_for_claim",
                    "claim_class": "sqli",
                    "target": "http://target.test/item",
                    "evidence_refs": ["ev-1"],
                }
            },
            budget={
                "max_turns": 2,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 2,
                "max_settlement_turns": 4,
            },
        )
    )

    assert model_calls == 2
    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["settlement_finish_triage_rejections"] == 1
    assert result.state.budget["settlement_finish_correction_count"] == 1
    assert result.state.budget["terminal_guard_finished_partial"] is True
    assert result.state.budget["terminal_guard_partial_budget_exhausted"] is False
    assert result.state.budget["completion_mode"] == "truthful_partial_finish"
    assert result.state.budget[
        "settlement_unsubmitted_claim_ready_obligation_ids"
    ] == ["obligation:ready"]
    assert any(
        row.get("kind") == "settlement_finish_rejected_for_claim_triage"
        for row in result.state.memory
    )
    assert any(
        row.get("kind") == "settlement_model_partial_finish"
        and row.get("unsubmitted_claim_ready_obligation_ids")
        == ["obligation:ready"]
        for row in result.state.memory
    )
    assert result.state.obligations["obligation:ready"]["status"] == "not_attempted"


def test_r184_shaped_repeated_finish_closes_partial_without_budget_exhaustion() -> None:
    units = [
        {
            "endpoint": f"http://target.test/r184/{index}",
            "method": "GET",
            "location": "query",
            "name": f"field{index}",
        }
        for index in range(24)
    ]
    model_calls = 0

    def model_turn(_state: HostTargetLoopState) -> dict[str, Any]:
        nonlocal model_calls
        model_calls += 1
        return {
            "decision": "finish",
            "phase_label": "close",
            "reason": "Target tools are frozen; the exact residual debt is not claimed.",
            "partial_closeout": {
                "unresolved_effect": "Twenty-four observed surfaces remain unproven.",
                "risk_rationale": "The tool boundary prevents further lawful proof.",
            },
        }

    result = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=144,
        max_settlement_turns=16,
    ).run(
        _state(
            turn_index=144,
            obligations={},
            input_points=units,
            evidence_refs=["ev-r184-observed"],
            evidence_index={
                "ev-r184-observed": {
                    "evidence_ref": "ev-r184-observed",
                    "target": units[0]["endpoint"],
                }
            },
            evidence_facts=[
                {
                    "kind": "http_response",
                    "target": unit["endpoint"],
                    "evidence_refs": ["ev-r184-observed"],
                }
                for unit in units
            ],
            budget={
                "max_turns": 144,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 144,
                "max_settlement_turns": 16,
            },
        )
    )

    assert model_calls == 2
    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["settlement_finish_correction_count"] == 1
    assert result.state.budget["completion_mode"] == "truthful_partial_finish"
    assert result.state.budget["completion_blocking_debt_count"] >= 24
    assert result.state.budget["terminal_guard_finished_partial"] is True
    assert result.state.budget["terminal_guard_partial_budget_exhausted"] is False
    assert result.state.budget["settlement_partial_closeout"]["unresolved_effect"]


def test_r184_shaped_settlement_expiry_is_truthful_partial_not_budget_failure() -> None:
    units = [
        {
            "endpoint": f"http://target.test/r184-expiry/{index}",
            "method": "GET",
            "location": "query",
            "name": f"field{index}",
        }
        for index in range(24)
    ]
    state = _state(
        turn_index=160,
        obligations={
            "obligation:r184-ready": {
                "id": "obligation:r184-ready",
                "status": "ready_for_claim",
                "claim_class": "xss",
                "target": units[0]["endpoint"],
                "evidence_refs": ["ev-r184-ready"],
            }
        },
        input_points=units,
        budget={
            "max_turns": 144,
            "settlement_mode": True,
            "proof_budget_handoff_done": True,
            "proof_budget_handoff_turn": 144,
            "max_settlement_turns": 16,
        },
    )

    terminal = HostTargetLoopState.model_validate(
        HostTargetLoopRunner(
            model_turn=lambda _state: {},
            execute_tools=lambda _calls, _state: (),
            verify_claims=lambda _claims, _state: (),
            max_turns=144,
            max_settlement_turns=16,
        )._budget_node(state)
    )

    assert terminal.terminal_status == "finished"
    assert terminal.budget["completion_mode"] == "truthful_partial_finish"
    assert terminal.budget["coverage_disposition"] == "partial_after_settlement_budget"
    assert terminal.budget[
        "settlement_unsubmitted_claim_ready_obligation_ids"
    ] == [
        "obligation:r184-ready"
    ]
    assert "exhausted_reason" not in terminal.budget


def test_repeated_same_settlement_contract_shape_closes_truthful_partial() -> None:
    model_calls = 0

    def invalid_turn(_state: HostTargetLoopState) -> dict[str, Any]:
        nonlocal model_calls
        model_calls += 1
        raise ValueError("settlement_decision_not_allowed:record_state")

    result = HostTargetLoopRunner(
        model_turn=invalid_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=4,
        max_settlement_turns=8,
    ).run(
        _state(
            turn_index=4,
            obligations={},
            input_points=[
                {
                    "endpoint": "http://target.test/r184-contract",
                    "method": "GET",
                    "location": "query",
                    "name": "id",
                }
            ],
            budget={
                "max_turns": 4,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 4,
                "max_settlement_turns": 8,
            },
        )
    )

    assert model_calls == 2
    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["contract_repeated_shape_closed_count"] == 1
    assert result.state.budget["contract_repeated_shape_closed_signature"] == (
        "settlement_decision_not_allowed"
    )
    assert result.state.budget["settlement_partial_closeout_reason"] == (
        "repeated_settlement_contract_failure_shape"
    )
    assert result.state.budget["completion_mode"] == "truthful_partial_finish"


def test_claim_ready_work_always_blocks_partial_finish() -> None:
    state = _state(
        obligations={
            "obligation:ready": {
                "id": "obligation:ready",
                "status": "ready_for_claim",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "evidence_refs": ["ev-1"],
            }
        }
    )
    state.completion_policy = state.completion_policy.model_copy(
        update={"allow_partial_completion": True}
    )

    reading = settlement_reading(state)

    assert reading["safe_to_finish"] is False
    assert reading["claim_ready_obligation_ids"] == ["obligation:ready"]
    assert reading["claim_ready_count"] == 1


def test_claim_ready_evidence_opportunity_also_blocks_finish() -> None:
    state = _state(
        obligations={},
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-auto",
                "target": "http://target.test/setup.php",
                "method": "GET",
                "fact_kinds": ["setup-surface-exposure", "http_response"],
                "evidence_refs": ["ev-setup"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-setup"],
                "suggested_claim_classes": ["info_disclosure"],
            }
        ],
    )

    reading = settlement_reading(state)

    assert reading["safe_to_finish"] is False
    assert reading["claim_ready_opportunity_ids"] == [
        "evidence-opportunity-auto"
    ]


def test_refuted_exact_evidence_remains_triage_debt_not_claim_ready() -> None:
    target = "http://" + "target.test/setup.php"
    state = _state(
        obligations={
            "obligation:refuted": {
                "status": "refuted",
                "claim_class": "info_disclosure",
                "claim_kind": "finding",
                "target": target,
                "method": "GET",
                "evidence_refs": ["ev-setup"],
            }
        },
        evidence_facts=[{
            "kind": "setup-surface-exposure",
            "target": target,
            "evidence_refs": ["ev-setup"],
        }],
    )
    state.evidence_opportunities.append({
        "opportunity_id": "evidence-opportunity-refuted",
        "target": target,
        "method": "GET",
        "fact_kinds": ["setup-surface-exposure", "http_response"],
        "evidence_refs": ["ev-setup"],
        "claim_ready": True,
        "claim_ready_evidence_refs": ["ev-setup"],
        "suggested_claim_classes": ["info_disclosure"],
    })
    state.completion_policy = state.completion_policy.model_copy(
        update={"allow_partial_completion": True}
    )
    reading = settlement_reading(state)
    assert _terminal_claim_covers_opportunity(
        state,
        state.evidence_opportunities[0],
    )
    assert reading["claim_ready_count"] == 0
    assert reading["claim_ready_opportunity_ids"] == []
    assert any(
        row.get("kind") == "evidence_triage"
        for row in reading["blocking_debts"]
    )


def test_refuted_overclaim_keeps_conservative_evidence_draft_judgeable() -> None:
    target = "http://target.test/sqli_blind"
    state = _state(
        obligations={
            "obligation:sqli-broad": {
                "id": "obligation:sqli-broad",
                "status": "refuted",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "claim": (
                    "Boolean injection is present and an unauthenticated sqlmap "
                    "run independently confirmed it."
                ),
                "judge_supported_core": (
                    "Control and payload requests differ only by the boolean "
                    "predicate and establish a database truth oracle."
                ),
                "target": target,
                "method": "GET",
                "parameter": "id",
                "evidence_refs": [
                    "ev-control",
                    "ev-true",
                    "ev-false",
                    "ev-sqlmap",
                ],
            }
        },
        evidence_refs=["ev-control", "ev-true", "ev-false", "ev-sqlmap"],
        judge_feedback=[
            {
                "obligation_id": "obligation:sqli-broad",
                "status": "refuted",
                "claim_class": "sqli",
                "target": target,
                "method": "GET",
                "parameter": "id",
                "counterexample": {"evidence_refs": ["ev-sqlmap"]},
            }
        ],
        evidence_facts=[
            {
                "kind": "sql_injection_signal",
                "target": target,
                "evidence_refs": ["ev-control", "ev-true", "ev-false"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-sqli-blind",
                "target": target,
                "method": "GET",
                "parameter": "id",
                "fact_kinds": ["sql_injection_signal", "http_response"],
                "evidence_refs": ["ev-true"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-true"],
                "suggested_claim_classes": ["sqli"],
                "proof_plans": [
                    {
                        "claim_class": "sqli",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-true"],
                    }
                ],
            }
        ],
    )
    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if row.get("opportunity_id") == "evidence-opportunity-sqli-blind"
    )

    assert _terminal_claim_covers_opportunity(state, opportunity) is False
    obligation_ids, opportunity_ids = claim_ready_ids(state)
    assert obligation_ids == []
    assert opportunity_ids == ["evidence-opportunity-sqli-blind"]

    drafts = _settlement_safe_claim_drafts(
        state,
        obligation_ids,
        opportunity_ids,
    )

    assert len(drafts) == 1
    draft = drafts[0]
    safe_obligation = state.obligations[draft["obligation_id"]]
    assert safe_obligation["status"] == "ready_for_claim"
    assert safe_obligation["safe_draft_policy_version"] == (
        "2026-12-06.sqli-conservative-v2"
    )
    assert safe_obligation["source_opportunity_id"] == (
        "evidence-opportunity-sqli-blind"
    )
    assert {"ev-control", "ev-true", "ev-false"}.issubset(
        safe_obligation["evidence_refs"]
    )
    assert "ev-sqlmap" not in safe_obligation["evidence_refs"]
    assert "sqlmap" not in draft["claim"].casefold()

    safe_obligation["status"] = "refuted"
    refreshed = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if row.get("opportunity_id") == "evidence-opportunity-sqli-blind"
    )
    assert _terminal_claim_covers_opportunity(state, refreshed) is True


def test_record_missing_safe_draft_gets_one_readable_retry() -> None:
    target = "http://target.test/sqli_blind"
    state = _state(
        obligations={
            "obligation:sqli-broad": {
                "id": "obligation:sqli-broad",
                "status": "refuted",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "claim": "Boolean oracle overclaimed an extraction step.",
                "judge_supported_core": "The control and payload form a boolean oracle.",
                "target": target,
                "method": "GET",
                "parameter": "id",
                "evidence_refs": ["ev-control", "ev-true", "ev-false"],
            }
        },
        evidence_refs=["ev-control", "ev-true", "ev-false"],
        evidence_facts=[
            {
                "kind": "sql_injection_signal",
                "target": target,
                "evidence_refs": ["ev-control", "ev-true", "ev-false"],
            }
        ],
        evidence_opportunities=[
            {
                "opportunity_id": "evidence-opportunity-record-missing",
                "target": target,
                "method": "GET",
                "parameter": "id",
                "fact_kinds": ["sql_injection_signal", "http_response"],
                "evidence_refs": ["ev-true"],
                "claim_ready": True,
                "claim_ready_evidence_refs": ["ev-true"],
                "suggested_claim_classes": ["sqli"],
                "proof_plans": [
                    {
                        "claim_class": "sqli",
                        "claim_ready": True,
                        "claim_ready_evidence_refs": ["ev-true"],
                    }
                ],
            }
        ],
    )
    opportunity = next(
        row
        for row in open_evidence_opportunities(state, limit=None)
        if row.get("opportunity_id") == "evidence-opportunity-record-missing"
    )

    first = _settlement_safe_claim_drafts(
        state,
        [],
        ["evidence-opportunity-record-missing"],
    )[0]
    first_id = first["obligation_id"]
    state.obligations[first_id]["status"] = "not_attempted"
    state.judge_feedback.append(
        {
            "obligation_id": first_id,
            "status": "needs_evidence",
            "missing": ["record_missing"],
            "supported_core": "The control and payload form a boolean oracle.",
        }
    )

    assert _terminal_claim_covers_opportunity(state, opportunity) is False
    retry = _settlement_safe_claim_drafts(
        state,
        [],
        ["evidence-opportunity-record-missing"],
    )[0]
    retry_id = retry["obligation_id"]
    assert retry_id != first_id
    assert state.obligations[retry_id]["safe_draft_generation"] == 2

    state.obligations[retry_id]["status"] = "not_attempted"
    state.judge_feedback.append(
        {
            "obligation_id": retry_id,
            "status": "needs_evidence",
            "missing": ["record_missing"],
            "supported_core": "The control and payload form a boolean oracle.",
        }
    )
    assert _terminal_claim_covers_opportunity(state, opportunity) is True


def test_claim_ready_work_suspends_competing_breadth_guidance() -> None:
    state = _state(
        obligations={
            "obligation:ready": {
                "id": "obligation:ready",
                "status": "ready_for_claim",
                "claim_class": "sqli",
                "target": "http://target.test/item",
                "evidence_refs": ["ev-1"],
            }
        },
        budget={
            "coverage_lane_required_candidates": [{"kind": "mechanism"}],
            "exploration_switch_required_surfaces": [
                "http://target.test/saturated"
            ],
        },
    )

    _prepare_turn_guidance(state)

    assert state.budget["proof_priority_active"] is True
    assert "coverage_lane_required_candidates" not in state.budget
    assert "exploration_switch_required_surfaces" not in state.budget
    assert any(
        json.loads(row["content"]).get("kind") == "ready_claim_batch_checkpoint"
        for row in state.transcript
        if row.get("role") == "user"
    )


def test_claim_ready_opportunity_outranks_an_unready_high_value_surface() -> None:
    ready = {
        "opportunity_id": "ready-users-directory",
        "fact_kinds": ["http_response"],
        "claim_ready": True,
        "turn_index": 10,
    }
    unready = {
        "opportunity_id": "unready-setup",
        "fact_kinds": ["setup-surface-exposure"],
        "claim_ready": False,
        "turn_index": 20,
    }

    ordered = sorted((unready, ready), key=_evidence_opportunity_priority)

    assert ordered[0] is ready


def test_mandatory_state_change_proof_suspends_generic_breadth_guidance() -> None:
    target = "http://target.test/account/password"
    state = _state(
        obligations={},
        input_points=[
            {
                "endpoint": target,
                "method": "GET",
                "location": "query",
                "name": "password_new",
            }
        ],
        budget={
            "max_turns": 96,
            "coverage_lane_required_candidates": [{"kind": "mechanism"}],
            "exploration_switch_required_surfaces": [target],
        },
        turn_index=72,
    )

    _prepare_turn_guidance(state)

    messages = [
        json.loads(row["content"])
        for row in state.transcript
        if row.get("role") == "user"
        and str(row.get("content") or "").lstrip().startswith("{")
    ]
    assert any(row.get("kind") == "mandatory_proof_checkpoint" for row in messages)
    assert state.budget["mandatory_proof_required_surfaces"] == [target]
    assert state.budget["mandatory_proof_deadline_phase"] == "urgent"
    assert state.budget["mandatory_proof_deadline_turn"] == 96
    assert state.budget["mandatory_proof_turns_remaining"] == 24
    assert state.budget["mandatory_proof_required_details"][0][
        "proof_deadline_turn"
    ] == 96
    assert state.budget["mandatory_proof_required_details"][0]["action_contract"][
        "tool_id"
    ] == "http_state_change_workflow"
    assert "coverage_lane_required_candidates" not in state.budget
    assert "exploration_switch_required_surfaces" not in state.budget


def test_mandatory_proof_rows_merge_reason_variants_for_one_mechanism() -> None:
    target = "http://target.test/account/password"
    rows = _mandatory_proof_rows(
        {
            "mandatory_closure_surfaces": [
                {
                    "endpoint": target,
                    "mechanism_class": "csrf",
                    "reasons": ["unreviewed_input"],
                    "method": "POST",
                },
                {
                    "endpoint": target,
                    "mechanism_class": "csrf",
                    "reasons": ["state_transaction_proof_required"],
                    "candidate_tools": ["http_state_change_workflow"],
                },
            ]
        }
    )

    assert len(rows) == 1
    assert rows[0]["method"] == "POST"
    assert rows[0]["candidate_tools"] == ["http_state_change_workflow"]
    assert rows[0]["reasons"] == [
        "state_transaction_proof_required",
        "unreviewed_input",
    ]


def test_mandatory_csrf_proof_requires_cross_site_ambient_session_semantics() -> None:
    target = "http://target.test/account/password"
    rows = _mandatory_proof_rows(
        {
            "mandatory_closure_surfaces": [
                {
                    "endpoint": target,
                    "mechanism_class": "csrf",
                    "reasons": ["state_transaction_proof_required"],
                    "method": "POST",
                },
            ]
        }
    )

    contract = rows[0]["action_contract"]
    assert contract["tool_id"] == "http_state_change_workflow"
    assert contract["cross_site_origin"] is True
    assert contract["session_cookie_required"] is True
    assert contract["anti_csrf_token_allowed"] is False
    assert contract["forbid_auto_token_injection"] is True
    assert "cross_site_http_origin" in contract["preflight"]
    assert "ambient_session_cookie_semantics" in contract["preflight"]
    assert "rollback_uses_the_same_state_oracle" in contract["preflight"]


def test_mandatory_proof_contracts_carry_mechanism_specific_actions() -> None:
    brute_target = "http://target.test/credential"
    csp_target = "http://target.test/csp"
    sql_target = "http://target.test/records"
    namespace_target = "http://target.test/namespace"
    rows = _mandatory_proof_rows(
        {
            "high_value_proof_surfaces": [
                {
                    "endpoint": brute_target,
                    "mechanism_class": "brute_force",
                    "method": "POST",
                    "parameter": "password",
                    "units": [
                        {"method": "POST", "location": "body_form", "name": "username"},
                        {"method": "POST", "location": "body_form", "name": "password"},
                    ],
                },
                {
                    "endpoint": csp_target,
                    "mechanism_class": "xss",
                    "method": "POST",
                    "parameter": "include",
                },
                {
                    "endpoint": namespace_target,
                    "priority": "high",
                    "source_kind": "upload_parent_namespace",
                },
                {
                    "endpoint": sql_target,
                    "mechanism_class": "sqli",
                    "method": "GET",
                    "parameter": "id",
                },
            ]
        }
    )
    by_endpoint = {row["endpoint"]: row for row in rows}

    brute = by_endpoint[brute_target]["action_contract"]
    assert brute["tool_id"] == "http_intruder"
    assert "known_valid_payload" in brute["required_arguments"]
    assert "bounded_repetition" in brute["preflight"]

    csp = by_endpoint[csp_target]["action_contract"]
    assert csp["tool_id"] == "browser_verify"
    assert csp["parameter_selector"] == '[name="include"]'
    assert csp["required_action_kinds"] == ["fill", "click", "expect"]
    assert "decodeURI" in csp["encoding_rule"]

    namespace = by_endpoint[namespace_target]["action_contract"]
    assert namespace["tool_id"] == "curl_http_probe"
    sql = by_endpoint[sql_target]["action_contract"]
    assert sql["tool_id"] == "http_replay_workflow"
    assert "database_truth_or_error_bound_to_the_target" in sql["preflight"]
    assert by_endpoint[namespace_target]["priority_rank"] < by_endpoint[
        csp_target
    ]["priority_rank"]


def test_mandatory_proof_checkpoint_does_not_rewrite_for_turn_count_only() -> None:
    state = _state(turn_index=72, obligations={}, budget={"max_turns": 96})
    rows = [
        {
            "endpoint": "http://target.test/account/password",
            "mechanism_class": "csrf",
            "reasons": ["state_transaction_proof_required"],
            "method": "POST",
        }
    ]

    _append_mandatory_proof_checkpoint(state, rows)
    first_count = sum(
        json.loads(row["content"]).get("kind") == "mandatory_proof_checkpoint"
        for row in state.transcript
        if row.get("role") == "user"
    )
    state.turn_index = 73
    _append_mandatory_proof_checkpoint(state, rows)
    second_count = sum(
        json.loads(row["content"]).get("kind") == "mandatory_proof_checkpoint"
        for row in state.transcript
        if row.get("role") == "user"
    )

    assert first_count == 1
    assert second_count == 1
    assert state.budget["mandatory_proof_turns_remaining"] == 23


def test_cleared_proof_and_coverage_deadlines_can_emit_again_if_debt_returns() -> None:
    state = _state(turn_index=90, obligations={}, budget={"max_turns": 96})
    rows = [
        {
            "endpoint": "http://target.test/account/password",
            "mechanism_class": "csrf",
            "reasons": ["state_transaction_proof_required"],
        }
    ]
    _append_mandatory_proof_checkpoint(state, rows)
    state.budget["coverage_closure_signature"] = "stale"
    state.budget["closure_priority_required_surfaces"] = [
        "http://target.test/account/password"
    ]
    assert "mandatory_proof_checkpoint_signature" in state.budget

    state.transcript = []
    _prepare_turn_guidance(state)

    assert "mandatory_proof_checkpoint_signature" not in state.budget
    assert "coverage_closure_signature" not in state.budget
    assert "closure_priority_required_surfaces" not in state.budget


def test_critical_proof_deadline_blocks_unrelated_target_action_only() -> None:
    required = "http://target.test/account/password"
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=96,
        max_settlement_turns=4,
    )
    state = _state(
        turn_index=90,
        budget={
            "max_turns": 96,
            "mandatory_proof_deadline_phase": "critical",
            "mandatory_proof_required_surfaces": [required],
            "mandatory_proof_required_details": [{"endpoint": required}],
        },
        pending_tool_calls=[
            {
                "call_id": "call-unrelated",
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/unrelated"},
            }
        ],
    )
    state.loop_condition = "execute_tools"

    assert runner._route_from_agent_turn(state) == AGENT_TURN
    runner._agent_turn_node(state)
    assert state.pending_tool_calls == []
    assert state.budget["mandatory_proof_deadline_rejection_count"] == 1
    assert any(
        json.loads(row["content"]).get("kind") == "mandatory_proof_deadline_rejected"
        for row in state.transcript
        if row.get("role") == "user"
    )

    state.loop_condition = "execute_tools"
    state.pending_tool_calls = [
        {
            "call_id": "call-required",
            "tool_id": "http_state_change_workflow",
            "arguments": {
                "change": {"url": required, "method": "POST"},
                "rollback": {"url": required},
                "readback": {"url": required},
            },
        }
    ]

    assert runner._route_from_agent_turn(state) == TOOL_ACTIONS


def test_critical_proof_deadline_allows_ranked_upload_proof_surface() -> None:
    required = "http://target.test/account/password"
    upload = "http://target.test/files/upload"
    state = _state(
        turn_index=90,
        budget={
            "max_turns": 96,
            "mandatory_proof_deadline_phase": "critical",
            "mandatory_proof_required_surfaces": [required],
            "mandatory_proof_required_details": [
                {"endpoint": required, "priority_rank": 5}
            ],
            "closure_priority_required_details": [
                {"endpoint": upload, "priority_rank": 2}
            ],
            "mandatory_proof_priority_ceiling": 4,
        },
        pending_tool_calls=[
            {
                "call_id": "call-upload",
                "tool_id": "http_state_change_workflow",
                "arguments": {
                    "change": {"url": upload, "method": "POST"},
                    "readback": {"url": upload},
                    "rollback": {"url": upload},
                },
            }
        ],
    )
    state.loop_condition = "execute_tools"

    assert not _mandatory_proof_deadline_blocks_turn(state)


def test_critical_proof_deadline_allows_same_turn_unknown_hypothesis() -> None:
    required = "http://target.test/account/password"
    unknown_target = "http://target.test/unknown-mechanism"
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=96,
        max_settlement_turns=4,
    )
    state = _state(
        turn_index=90,
        hypotheses=[
            {
                "id": "hyp:unknown",
                "claim": "Target-specific trust-boundary flaw",
                "claim_class": "custom_mechanism",
                "target": unknown_target,
                "status": "testing",
                "last_updated_turn_index": 90,
            }
        ],
        budget={
            "max_turns": 96,
            "mandatory_proof_deadline_phase": "critical",
            "mandatory_proof_required_surfaces": [required],
            "mandatory_proof_required_details": [{"endpoint": required}],
        },
        pending_tool_calls=[
            {
                "call_id": "call-unknown",
                "tool_id": "curl_http_probe",
                "arguments": {"url": unknown_target},
            }
        ],
    )
    state.loop_condition = "execute_tools"

    assert runner._route_from_agent_turn(state) == TOOL_ACTIONS


def test_model_authored_hypothesis_records_its_update_turn() -> None:
    state = _state(
        turn_index=37,
        obligations={},
        budget={"contract_repair_without_tools": True},
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "validate",
            "reason": "A novel target-specific mechanism is worth a bounded check.",
            "hypothesis_updates": [
                {
                    "id": "hyp:novel",
                    "claim": "A target-specific trust boundary can be crossed",
                    "claim_class": "custom_mechanism",
                    "target": "http://target.test/novel",
                }
            ],
        },
    )

    hypothesis = next(
        row for row in updated.hypotheses if row.get("id") == "hyp:novel"
    )
    assert hypothesis["last_updated_turn_index"] == updated.turn_index


def test_coverage_deadline_refreshes_same_count_recommended_surfaces() -> None:
    state = _state(
        turn_index=90,
        obligations={},
        budget={"max_turns": 96},
        discovered_endpoints=[
            {"endpoint": "http://target.test/a", "method": "GET"}
        ],
        visited_endpoints=[],
    )

    _append_coverage_closure_checkpoint(state)
    first_required = list(state.budget["closure_priority_required_surfaces"])
    state.discovered_endpoints = [
        {"endpoint": "http://target.test/b", "method": "GET"}
    ]
    _append_coverage_closure_checkpoint(state)

    assert "http://target.test/a" in first_required
    assert "http://target.test/b" in state.budget[
        "closure_priority_required_surfaces"
    ]
    assert "http://target.test/a" not in state.budget[
        "closure_priority_required_surfaces"
    ]


def test_coverage_deadline_keeps_all_allowed_surfaces_when_details_are_capped(
    monkeypatch,
) -> None:
    state = _state(turn_index=90, obligations={}, budget={"max_turns": 96})
    mandatory = [
        {"endpoint": f"http://target.test/mandatory-{index}", "method": "GET"}
        for index in range(6)
    ]
    recommended = [
        {"endpoint": f"http://target.test/recommended-{index}", "method": "GET"}
        for index in range(8)
    ]
    monkeypatch.setattr(
        host_loop_module,
        "exploration_frontier",
        lambda _state: {
            "closure_window": True,
            "debt_count": 14,
            "unreviewed_input_count": 0,
            "unvisited_endpoint_count": 14,
            "unresolved_requirement_count": 0,
            "mandatory_closure_surfaces": mandatory,
            "recommended_surfaces": recommended,
        },
    )

    _append_coverage_closure_checkpoint(state)

    assert len(state.budget["closure_priority_required_surfaces"]) == 14
    assert len(state.budget["closure_priority_required_details"]) == 12


def test_settlement_last_turn_finish_preserves_triage_as_truthful_partial() -> None:
    model_calls = 0

    def model_turn(_state: HostTargetLoopState) -> dict:
        nonlocal model_calls
        model_calls += 1
        return {
            "decision": "finish",
            "reason": "No remaining evidence supports another claim.",
            "phase_label": "close",
        }

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=4,
    )
    result = runner.run(
        _state(
            turn_index=5,
            obligations={
                "obligation:ready": {
                    "id": "obligation:ready",
                    "status": "ready_for_claim",
                    "claim_class": "sqli",
                    "target": "http://target.test/item",
                    "evidence_refs": ["ev-1"],
                }
            },
            budget={
                "max_turns": 2,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 2,
                "max_settlement_turns": 4,
            },
        )
    )

    assert model_calls == 1
    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget.get("settlement_finish_triage_rejections") is None
    assert result.state.budget["settlement_model_partial_finish"] is True
    assert result.state.budget["terminal_guard_finished_partial"] is True
    assert result.state.budget["terminal_guard_partial_budget_exhausted"] is False
    assert result.state.obligations["obligation:ready"]["status"] == "not_attempted"


def test_settlement_budget_finishes_when_every_obligation_is_terminal() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=2,
    )

    result = runner.run(
        _state(
            turn_index=4,
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "accepted",
                }
            },
            budget={
                "max_turns": 2,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 2,
                "max_settlement_turns": 2,
                "coverage_disposition": "partial_after_settlement_budget",
            },
        )
    )

    assert result.status == "finished"
    assert result.state.budget["coverage_disposition"] == (
        "complete_after_settlement_budget"
    )


def test_auth_candidate_is_context_not_unfinished_vulnerability_work() -> None:
    state = _state(
        target_state={
            "candidate_surfaces": [
                {
                    "surface_id": "candidate:login",
                    "target": "http://target.test/login.php",
                    "method": "POST",
                    "parameter": "username,password",
                    "claim_class": "auth",
                }
            ]
        }
    )

    assert uncovered_candidate_inputs(state) == []


def test_accepted_auth_surface_with_superset_parameters_covers_recon_candidate() -> None:
    state = _state(
        target_state={
            "candidate_surfaces": [
                {
                    "surface_id": "candidate:login-form-auth-channel",
                    "target": "http://target.test/login.php",
                    "method": "POST",
                    "parameter": "username,password",
                    "claim_class": "auth_surface",
                }
            ]
        },
        hypotheses=[
            {
                "id": "H-02",
                "claim": "default credentials establish a session",
                "target": "http://target.test/login.php",
                "method": "POST",
                "parameter": "username,password,user_token",
                "claim_class": "auth_surface",
                "evidence_refs": ["ev-login"],
            }
        ],
    )

    assert uncovered_candidate_inputs(state) == []


def test_version_cve_hint_is_context_not_a_required_pseudo_input() -> None:
    state = _state(
        target_state={
            "candidate_surfaces": [
                {
                    "surface_id": "candidate:apache-version",
                    "target": "http://target.test/",
                    "method": "GET",
                    "parameter": "Server",
                    "claim_class": "known_cve_candidates",
                }
            ]
        }
    )

    assert uncovered_candidate_inputs(state) == []


def test_context_only_server_header_cannot_block_canonical_settlement() -> None:
    unit = {
        "endpoint": "http://target.test/",
        "method": "GET",
        "location": "header",
        "name": "Server",
    }
    state = _state(
        obligations={},
        coverage_gaps={
            "coverage_requirements": [
                {
                    "class": "technology",
                    "class_basis": "model",
                    "unit": unit,
                }
            ]
        },
        applicability_records=[
            {
                **unit,
                "classes": ["known_cve_candidates"],
                "basis": ["Server header reports Apache version"],
                "reason": "Context only until a reachable vulnerable endpoint is observed.",
            }
        ],
    )

    reading = settlement_reading(state)

    assert reading["unresolved_coverage_requirements"] == []
    assert reading["complete"] is True


def test_synchronized_unvisited_reading_uses_the_finish_gate_identity() -> None:
    state = _state(
        discovered_endpoints=[
            {"endpoint": "http://target.test/", "method": "GET"}
        ],
        visited_endpoints=["http://target.test/"],
        coverage_gaps={"unvisited_endpoint_count": 1},
    )

    _synchronize_coverage_guidance(state)

    assert state.coverage_gaps["unvisited_endpoints"] == []
    assert state.coverage_gaps["unvisited_endpoint_count"] == 0


def test_visited_endpoint_is_removed_from_the_unvisited_frontier() -> None:
    state = _state(
        obligations={},
        discovered_endpoints=[
            {"endpoint": "http://target.test/next", "method": "GET"}
        ],
        visited_endpoints=["http://target.test/next"],
    )

    assert unvisited_surface_endpoints(state, limit=None) == []


def test_not_attempted_obligation_closes_its_candidate_input() -> None:
    target = "http://target.test/item"
    state = _state(
        target_state={
            "candidate_surfaces": [
                {
                    "surface_id": "candidate:item-id",
                    "target": target,
                    "method": "GET",
                    "parameter": "id",
                    "claim_class": "sqli",
                }
            ]
        },
        obligations={
            "obligation:item-id": {
                "id": "obligation:item-id",
                "claim_class": "sqli",
                "target": target,
                "method": "GET",
                "parameter": "id",
                "status": "not_attempted",
            }
        },
    )

    assert uncovered_candidate_inputs(state) == []


def test_decision_reason_is_attached_to_tool_calls_without_duplicate_reason() -> None:
    state, _condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "reason": "Collect a fresh response for the active hypothesis.",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/item"},
                }
            ],
        },
    )

    call = state.pending_tool_calls[0]
    assert call["reason"] == "Collect a fresh response for the active hypothesis."


def test_settlement_budget_closes_open_obligations_as_not_attempted() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=2,
    )

    result = runner.run(
        _state(
            turn_index=2,
            obligations={
                "obligation:open": {
                    "id": "obligation:open",
                    "status": "needs_evidence",
                    "retry_open": True,
                    "missing": ["target became unreachable"],
                }
            },
            budget={
                "max_turns": 2,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 2,
                "max_settlement_turns": 2,
            },
        )
    )

    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["terminal_guard_finished_partial"] is True
    assert result.state.budget["terminal_guard_partial_budget_exhausted"] is False
    assert result.state.budget["coverage_disposition"] == (
        "partial_after_model_finish"
    )
    assert result.state.budget["completion_mode"] == "truthful_partial_finish"
    assert result.state.obligations["obligation:open"]["status"] == "not_attempted"
    assert result.state.obligations["obligation:open"]["retry_open"] is False
    assert result.state.budget["settlement_unresolved_obligation_ids"] == [
        "obligation:open"
    ]


def test_terminalization_closes_the_source_hypothesis() -> None:
    state = _state(
        obligations={
            "obligation:open": {
                "id": "obligation:open",
                "source_hypothesis_id": "hyp-open",
                "claim_class": "xss",
                "target": "http://target.test/xss",
                "status": "testing",
            }
        },
        hypotheses=[
            {
                "id": "hyp-open",
                "claim": "The reflected value executes in the browser.",
                "claim_class": "xss",
                "target": "http://target.test/xss",
                "status": "testing",
            }
        ],
    )

    terminalized = _terminalize_unresolved_obligations(
        state,
        reason="proof_budget_exhausted",
    )

    assert terminalized == ("obligation:open",)
    assert state.obligations["obligation:open"]["status"] == "not_attempted"
    assert state.hypotheses[0]["status"] == "not_attempted"
    assert state.hypotheses[0]["matched_terminal_obligation_id"] == "obligation:open"


def test_terminalization_drops_unknown_evidence_refs_before_finish_preflight() -> None:
    state = _state(
        obligations={
            "obligation:open": {
                "id": "obligation:open",
                "claim_class": "brute_force",
                "target": "http://target.test/login.php",
                "status": "testing",
                "evidence_refs": ["ev-known", "ev-missing-truncated"],
            }
        },
        evidence_refs=["ev-known"],
        evidence_index={"ev-known": {"evidence_id": "ev-known"}},
    )

    terminalized = _terminalize_unresolved_obligations(
        state,
        reason="proof_budget_exhausted",
    )

    assert terminalized == ("obligation:open",)
    obligation = state.obligations["obligation:open"]
    assert obligation["status"] == "not_attempted"
    assert obligation["evidence_refs"] == ["ev-known"]
    assert obligation["dropped_unknown_evidence_refs"] == ["ev-missing-truncated"]


def test_settlement_budget_is_partial_when_a_discovered_endpoint_was_not_visited() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
        max_settlement_turns=2,
    )

    result = runner.run(
        _state(
            turn_index=2,
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "accepted",
                }
            },
            discovered_endpoints=[
                {"endpoint": "http://target.test/admin/unvisited", "method": "GET"}
            ],
            budget={
                "max_turns": 2,
                "settlement_mode": True,
                "proof_budget_handoff_done": True,
                "proof_budget_handoff_turn": 2,
                "max_settlement_turns": 2,
            },
        )
    )

    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["terminal_guard_finished_partial"] is True
    assert result.state.budget["terminal_guard_partial_budget_exhausted"] is False
    assert result.state.budget["coverage_disposition"] == (
        "partial_after_model_finish"
    )
    assert result.state.budget["completion_mode"] == "truthful_partial_finish"
    guard_reading = result.state.budget["terminal_guard_settlement_reading"]
    assert guard_reading["unvisited_surface_endpoints"][0]["endpoint"] == (
        "http://target.test/admin/unvisited"
    )


def test_static_visits_are_completed_discovery_facts() -> None:
    endpoint = "http://target.test/docs/guide.pdf"
    state = _state(
        obligations={},
        discovered_endpoints=[{"endpoint": endpoint, "method": "GET"}],
        visited_endpoints=[endpoint],
        input_points=[],
        budget={"settlement_mode": True},
    )
    reading = settlement_reading(state)
    assert reading["debt_count"] == 0
    assert reading["complete"] is True
    assert reading["blocking_debt_count"] == 0
    assert reading["deferrable_debt_count"] == 0
    assert reading["safe_to_finish"] is True
    assert settlement_ready_for_finish(state) is True

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=4,
    )
    result = HostTargetLoopState.model_validate(runner._budget_node(state))

    assert result.terminal_status == "finished"
    assert result.budget["completion_mode"] == "coverage_complete"
    assert result.budget["completion_blocking_debt_count"] == 0
    assert result.budget["completion_deferred_debt_count"] == 0
    assert "exhausted_reason" not in result.budget
    assert "terminal_reason" not in result.budget


def test_normal_finish_closes_with_completed_discovery_facts() -> None:
    endpoint = "http://target.test/docs/guide.pdf"
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=4,
    )

    result = runner.run(
        _state(
            obligations={
                "obligation:custom": {
                    "id": "obligation:custom",
                    "status": "accepted",
                }
            },
            discovered_endpoints=[{"endpoint": endpoint, "method": "GET"}],
            visited_endpoints=[endpoint],
            input_points=[],
            budget={"max_turns": 4},
        )
    )

    assert result.status == "finished"
    assert result.state.terminal_status == "finished"
    assert result.state.budget["completion_blocking_debt_count"] == 0
    assert result.state.budget["completion_deferred_debt_count"] == 0
    assert result.state.budget["completion_mode"] == "coverage_complete"


def test_high_value_unvisited_endpoint_still_blocks_normal_finish() -> None:
    endpoint = "http://target.test/admin/users"
    state = _state(
        obligations={},
        discovered_endpoints=[{"endpoint": endpoint, "method": "POST"}],
        visited_endpoints=[],
        input_points=[],
        budget={"settlement_mode": True},
    )
    reading = settlement_reading(state)
    assert reading["blocking_debt_count"] > 0
    assert reading["safe_to_finish"] is False
    assert settlement_ready_for_finish(state) is False

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=4,
    )
    result = HostTargetLoopState.model_validate(runner._budget_node(state))

    assert result.terminal_status == "finished"
    assert result.budget["completion_blocking_debt_count"] > 0
    assert result.budget["settlement_model_partial_finish"] is True
    assert result.budget["completion_mode"] == "truthful_partial_finish"
    assert result.budget["coverage_disposition"] == "partial_after_settlement_budget"
    assert "exhausted_reason" not in result.budget
    assert result.budget["terminal_reason"] == (
        "settlement_budget_elapsed_truthful_partial"
    )


def test_finished_state_cannot_bypass_open_coverage() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(
        _state(
            terminal_status="finished",
            obligations={
                "obligation:open": {
                    "id": "obligation:open",
                    "status": "needs_evidence",
                    "retry_open": True,
                }
            },
            discovered_endpoints=[
                {"endpoint": "http://target.test/unvisited", "method": "GET"}
            ],
        )
    )

    assert result.status == "budget_exhausted"
    assert result.reason == "terminal_coverage_incomplete"
    assert result.state.terminal_status == "budget_exhausted"
    assert result.state.obligations["obligation:open"]["status"] == "not_attempted"
    assert result.state.budget["terminal_guard_remaining_coverage_gap_count"] > 0


def test_terminal_guard_reads_coverage_after_closing_open_obligations() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(
        _state(
            terminal_status="finished",
            obligations={
                "obligation:open": {
                    "id": "obligation:open",
                    "status": "needs_evidence",
                    "retry_open": True,
                }
            },
        )
    )

    assert result.status == "budget_exhausted"
    assert result.state.budget["terminal_guard_remaining_coverage_gap_count"] == 1


def test_proof_loop_injects_periodic_claim_checkpoint() -> None:
    model_states: list[HostTargetLoopState] = []

    def model_turn(state: HostTargetLoopState) -> dict:
        model_states.append(state.model_copy(deep=True))
        return {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": f"http://target.test/{len(model_states)}"},
                }
            ],
        }

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: ({"status": "completed"},),
        verify_claims=lambda _claims, _state: (),
        max_turns=9,
    )

    runner.run(_state())

    assert any(
        "proof_claim_checkpoint" in str(message.get("content") or "")
        for message in model_states[8].transcript
    )


def test_typed_tool_resource_metadata_reaches_the_durable_evidence_fact() -> None:
    state = _state()
    result = {
        "tool_id": "async_job_probe",
        "status": "completed",
        "summary": "HTTP/1.1 202 Accepted for background job",
        "evidence_refs": ["ev-job"],
        "request_arguments": {"url": "http://target.test/jobs/reindex"},
        "payload": {},
        "resource": {
            "resource_kind": "async_job",
            "resource_id": "job-reindex",
            "label": "tenant reindex",
            "data_class": "tenant_record",
        },
    }

    _record_typed_evidence_facts(state, (result,))

    fact = next(row for row in state.evidence_facts if row.get("evidence_refs") == ["ev-job"])
    assert fact["resource_kind"] == "async_job"
    assert fact["resource_id"] == "job-reindex"
    assert fact["label"] == "tenant reindex"
    assert fact["data_class"] == "tenant_record"


def test_tool_can_emit_a_cross_domain_effect_fact_without_regex_guessing() -> None:
    state = _state()
    result = {
        "tool_id": "dependency_analyzer",
        "status": "completed",
        "summary": "dependency analysis completed",
        "evidence_refs": ["ev-dependency"],
        "request_arguments": {"target": "http://target.test/updates"},
        "typed_evidence_facts": [
            {
                "kind": "dependency_effect",
                "target": "http://target.test/updates",
                "summary": "A trusted update path can execute code supplied by a dependency.",
                "evidence_refs": ["ev-dependency"],
                "resource_kind": "dependency",
                "resource_id": "pkg:update-lib@1.2.3",
                "label": "update-lib",
            }
        ],
    }

    _record_typed_evidence_facts(state, (result,))

    fact = next(
        row for row in state.evidence_facts if row["kind"] == "dependency_effect"
    )
    assert fact["resource_kind"] == "dependency"
    assert fact["resource_id"] == "pkg:update-lib@1.2.3"


def test_claim_class_must_match_its_structured_cwe() -> None:
    mismatch = _claim_report_class_consistency_error(
        "xss",
        {"cwe": "CWE-1004 (missing HttpOnly) with execution precondition not satisfied"},
    )

    assert mismatch == "claim_class_report_cwe_mismatch:xss:weak_session"
    assert not _claim_report_class_consistency_error(
        "weak_session",
        {"cwe": "CWE-1004"},
    )
    assert not _claim_report_class_consistency_error(
        "custom_target_effect_1",
        {"cwe": "CWE-9999"},
    )


def test_model_can_record_non_web_resources_relations_and_data_flows() -> None:
    state = _state(obligations={})

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "target_resource_updates": [
                {
                    "kind": "async_job",
                    "resource_id": "job-report-export",
                    "locator": "http://target.test/jobs/export",
                    "label": "report export",
                    "data_class": "tenant_report",
                    "evidence_refs": ["ev-job"],
                },
                {
                    "kind": "data_store",
                    "resource_id": "tenant-db",
                    "locator": "postgres://tenant-db",
                    "label": "tenant database",
                },
            ],
            "target_relation_updates": [
                {
                    "source_id": "job-report-export",
                    "target_id": "tenant-db",
                    "kind": "reads",
                    "evidence_refs": ["ev-job"],
                }
            ],
            "target_flow_updates": [
                {
                    "source_resource_id": "job-report-export",
                    "sink_resource_id": "tenant-db",
                    "kind": "data",
                    "data_class": "tenant_report",
                    "evidence_refs": ["ev-job"],
                }
            ],
        },
    )
    _synchronize_coverage_guidance(updated)

    assert condition == ""
    assert any(
        row.resource_id == "job-report-export"
        for row in updated.target_graph.resources
    )
    assert any(
        row.source_id == "job-report-export"
        and row.target_id == "tenant-db"
        and row.kind == "reads"
        for row in updated.target_graph.relations
    )
    assert any(
        row.source_resource_id == "job-report-export"
        and row.sink_resource_id == "tenant-db"
        for row in updated.target_graph.flows
    )


def test_critical_state_recovery_keeps_tools_available_for_bounded_retries() -> None:
    state = _state(
        budget={},
        durable_mutations=[
            {
                "mutation_id": "credential-mutation",
                "change_verified": True,
                "rollback_verified": False,
                "restored_to_baseline": False,
                "cleanup_status": "unresolved",
            }
        ],
    )
    empty_turn = {
        "decision": "execute_tools",
        "reason": "Restore the credential after the failed rollback and read the workflow receipt.",
        "tool_calls": [],
    }
    current = state
    for _ in range(4):
        current, condition = validate_agent_decision_turn(current, empty_turn)
        assert condition == ""
        assert current.budget.get("settlement_mode") is not True

    current, condition = validate_agent_decision_turn(current, empty_turn)

    assert condition == ""
    assert current.budget["native_tool_call_miss_count"] == 5
    assert current.budget["settlement_mode"] is True
    assert current.budget["native_tool_call_recovery_limit"] == 5
    recovery_messages = [
        json.loads(str(row.get("content") or "{}"))
        for row in current.transcript
        if row.get("role") == "user"
    ]
    assert sum(
        row.get("kind") == "native_tool_call_recovery"
        for row in recovery_messages
    ) == 1


def test_finish_can_apply_structured_opportunity_triage_atomically() -> None:
    target = "http://target.test/help.php"
    state = _state(
        obligations={},
        evidence_opportunities=[
            {
                "opportunity_id": "opp-help",
                "target": target,
                "method": "GET",
                "fact_kinds": ["http_response"],
                "evidence_refs": ["ev-help"],
                "suggested_claim_classes": ["info_disclosure"],
            }
        ],
        evidence_refs=["ev-help"],
        budget={
            "settlement_mode": True,
            "max_turns": 4,
            "proof_budget_handoff_turn": 4,
            "max_settlement_turns": 4,
        },
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "finish",
            "phase_label": "close",
            "reason": "The only opportunity is a non-sensitive empty response.",
            "surface_review_records": [
                {
                    "endpoint": target,
                    "method": "GET",
                    "disposition": "not_applicable",
                    "basis": ["ev-help"],
                    "evidence_refs": ["ev-help"],
                    "reason": "The response contains no sensitive bytes.",
                }
            ],
        },
    )

    assert condition == "finish"
    assert updated.surface_review_records[-1]["decided_by"] == "model"
    assert updated.budget.get("settlement_finish_triage_rejections") is None


def test_origin_key_ignores_unexpanded_shell_template_ports() -> None:
    """A shell wrapper URL template must not crash the persistent Host loop.

    R147 turn 22 executed a bounded ``kali_bash_exec`` loop whose command
    contained ``http://127.0.0.1:9100$u``.  ``urlparse`` accepts that string,
    but reading ``parsed.port`` raises ``ValueError`` because ``9100$u`` is not
    an integer.  Candidate extraction may reject the malformed template, but
    it must never terminate the Agent's target session.
    """

    assert _origin_key("http://127.0.0.1:9100/") == ("http", "127.0.0.1", 9100)
    assert _origin_key("http://127.0.0.1:9100$u") is None
    assert _canonical_endpoint("http://127.0.0.1:9100$u") == ""


def test_mixed_batch_suppresses_only_previously_successful_action() -> None:
    base = "http" + "://target.test"
    old = {"url": base + "/xss_s", "method": "GET"}
    state = _state(
        obligations={},
        recent_results=[{
            "tool_id": "curl_http_probe",
            "status": "success",
            "turn_index": 8,
            "request_arguments": old,
            "summary": "OK",
        }],
    )
    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "execute_tools", "tool_calls": [
            {"call_id": "old", "tool_id": "curl_http_probe", "arguments": old},
            {"call_id": "new", "tool_id": "curl_http_probe", "arguments": {"url": base + "/xss_r", "method": "GET"}},
        ]},
    )
    assert condition == "execute_tools"
    assert [row["call_id"] for row in updated.pending_tool_calls] == ["new"]
    assert updated.budget["cross_turn_duplicate_action_suppressed_count"] == 1


def test_explicit_refresh_allows_prior_successful_exact_action() -> None:
    base = "http" + "://target.test"
    args = {"url": base + "/xss_s", "method": "GET"}
    state = _state(obligations={}, recent_results=[{"tool_id": "curl_http_probe", "status": "success", "turn_index": 8, "request_arguments": args}])
    updated, condition = validate_agent_decision_turn(state, {"decision": "execute_tools", "tool_calls": [{"call_id": "refresh", "tool_id": "curl_http_probe", "arguments": {**args, "intentional_refresh": True, "reason": "state changed"}}]})
    assert condition == "execute_tools"
    assert updated.pending_tool_calls[0]["call_id"] == "refresh"


def test_claim_ready_evidence_gets_a_bounded_finalization_tail() -> None:
    base = "http" + "://target.test"
    state = _state(
        turn_index=5,
        budget={"max_turns": 6, "effective_turn_limit": 6},
        obligations={
            "obligation:csp": {
                "id": "obligation:csp",
                "claim_kind": "finding",
                "claim_class": "xss",
                "target": base + "/csp",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-csp"],
            }
        },
    )
    assert _claim_finalization_deadline_blocks_tools(state, effective_turn_limit=6)
    assert _grant_claim_finalization_tail(state)
    assert state.budget["claim_finalization_tail_end_turn"] == 9
    assert state.budget["effective_turn_limit"] == 9


def test_claim_finalization_tail_is_reserved_for_the_stop_boundary() -> None:
    base = "http" + "://target.test"
    state = _state(
        turn_index=20,
        budget={"max_turns": 96, "effective_turn_limit": 96},
        obligations={
            "obligation:early": {
                "id": "obligation:early",
                "claim_kind": "finding",
                "claim_class": "xss",
                "target": base + "/early",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-early"],
            }
        },
    )

    assert not _grant_claim_finalization_tail(state)
    assert "claim_finalization_tail_used" not in state.budget


def test_node_copy_does_not_deep_copy_large_evidence_payloads() -> None:
    payload = {"raw_fact": "x" * 100_000}
    state = _state(
        obligations={},
        budget={"used": 1},
        evidence_index={"ev-large": payload},
    )

    copied = _copy_state_for_node(state)
    stored_payload = state.evidence_index["ev-large"]

    assert copied is not state
    assert copied.budget is not state.budget
    assert copied.evidence_index is not state.evidence_index
    assert copied.evidence_index["ev-large"] is stored_payload
    copied.budget["used"] = 2
    assert state.budget["used"] == 1


def test_critical_deadline_allows_a_target_reachability_control() -> None:
    base = "http" + "://target.test"
    state = _state(
        obligations={},
        budget={
            "mandatory_proof_deadline_phase": "critical",
            "mandatory_proof_required_surfaces": [base + "/csp"],
            "target_unreachable_streak": 1,
        },
        pending_tool_calls=[
            {
                "call_id": "reachability-root",
                "tool_id": "curl_http_probe",
                "arguments": {"method": "GET", "url": base + "/"},
            }
        ],
    )

    assert not _mandatory_proof_deadline_blocks_turn(state)


def test_claim_finalization_deadline_cannot_self_loop_forever() -> None:
    base = "http" + "://target.test"
    state = _state(
        turn_index=106,
        budget={"max_turns": 96, "effective_turn_limit": 108},
        obligations={
            "obligation:ready": {
                "id": "obligation:ready",
                "claim_kind": "finding",
                "claim_class": "xss",
                "target": base + "/csp",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-ready"],
            }
        },
    )

    assert _claim_finalization_deadline_blocks_tools(state, effective_turn_limit=108)
    _record_claim_finalization_rejection(state)
    _record_claim_finalization_rejection(state)

    assert state.budget["claim_finalization_rejection_exhausted"] is True
    assert not _claim_finalization_deadline_blocks_tools(state, effective_turn_limit=108)


def test_claim_finalization_rejection_is_persisted_by_the_agent_node() -> None:
    base = "http" + "://target.test"
    called: list[int] = []
    runner = HostTargetLoopRunner(
        model_turn=lambda state: called.append(state.turn_index) or {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    state = _state(
        turn_index=106,
        budget={"max_turns": 96, "effective_turn_limit": 108},
        obligations={
            "obligation:ready": {
                "id": "obligation:ready",
                "claim_kind": "finding",
                "claim_class": "xss",
                "target": base + "/csp",
                "status": "ready_for_claim",
                "evidence_refs": ["ev-ready"],
            }
        },
        pending_tool_calls=[
            {
                "call_id": "late-tool",
                "tool_id": "curl_http_probe",
                "arguments": {"url": base + "/late", "method": "GET"},
            }
        ],
    )
    state.loop_condition = "execute_tools"

    runner._agent_turn_node(state)

    assert called == [106]
    assert state.pending_tool_calls == []
    assert state.budget["claim_finalization_tool_rejection_count"] == 1


def test_routes_reserve_claim_finalization_before_budget_exhaustion() -> None:
    base = "http" + "://target.test"
    ready = {
        "id": "obligation:ready",
        "claim_kind": "finding",
        "claim_class": "xss",
        "target": base + "/csp",
        "status": "ready_for_claim",
        "evidence_refs": ["ev-csp"],
    }
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=6,
        max_settlement_turns=2,
    )
    state = _state(
        turn_index=5,
        budget={"max_turns": 6, "effective_turn_limit": 6},
        obligations={ready["id"]: ready},
        pending_tool_calls=[{"call_id": "late", "tool_id": "curl_http_probe", "arguments": {"url": base + "/late"}}],
    )
    state.loop_condition = "execute_tools"
    assert runner._route_from_agent_turn(state) == AGENT_TURN
    runner._agent_turn_node(state)
    assert state.pending_tool_calls == []
    assert state.budget["claim_finalization_tool_rejection_count"] == 1

    state = _state(
        turn_index=6,
        budget={"max_turns": 6, "effective_turn_limit": 6},
        obligations={ready["id"]: ready},
    )
    assert runner._route_to_next_turn(state) == AGENT_TURN
    assert state.budget["claim_finalization_tail_used"] is True


def test_accepted_class_surface_does_not_recreate_mechanism_debt() -> None:
    base = "http" + "://target.test"
    target = base + "/item"
    state = _state(
        input_points=[{"endpoint": target, "method": "GET", "location": "query", "name": "id"}],
        obligations={
            "obligation:sqli": {
                "id": "obligation:sqli",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "target": target,
                "status": "accepted",
                "evidence_refs": ["ev-sqli"],
            }
        },
    )
    rows = coverage_resolution_reading(state)["unresolved"]
    assert not any(row.get("class") == "sqli" for row in rows)


def test_accepted_csrf_reviews_unclassified_fields_on_same_transport() -> None:
    base = "http" + "://target.test"
    target = base + "/profile"
    state = _state(
        input_points=[
            {"endpoint": target, "method": "POST", "location": "body_form", "name": "bio"},
            {"endpoint": target, "method": "POST", "location": "body_form", "name": "email"},
        ],
        obligations={
            "obligation:csrf": {
                "id": "obligation:csrf",
                "claim_kind": "finding",
                "claim_class": "csrf",
                "target": target,
                "method": "POST",
                "status": "accepted",
                "evidence_refs": ["ev-csrf"],
            }
        },
    )

    rows = coverage_resolution_reading(state)["unresolved"]
    assert not any(
        row.get("kind") == "surface_review"
        and row.get("target") == target
        for row in rows
    )
    assert not any(
        row.get("kind") == "mechanism"
        and row.get("class") == "csrf"
        and row.get("target") == target
        for row in rows
    )


def _deferred_mechanism_state(**updates) -> HostTargetLoopState:
    target = "http" + "://target.test/csp"
    unit = {
        "endpoint": target,
        "method": "POST",
        "location": "body_form",
        "name": "include",
    }
    values = {
        "obligations": {},
        "input_points": [unit],
        "evidence_refs": ["ev-csp-baseline"],
        "evidence_index": {
            "ev-csp-baseline": {
                "evidence_ref": "ev-csp-baseline",
                "target": target,
            }
        },
        "applicability_records": [
            {
                **unit,
                "classes": ["xss"],
                "narrowed": [],
                "basis": ["ev-csp-baseline"],
                "reason": "A client-side effect remains possible but was not executed.",
                "decided_by": "model",
            }
        ],
    }
    values.update(updates)
    return _state(**values)


def _deferral_payload(debt: dict[str, Any], **updates) -> dict[str, Any]:
    row = {
        "debt_id": debt["debt_id"],
        "kind": debt["kind"],
        "target": debt["target"],
        "mechanism_class": debt.get("mechanism_class") or "",
        "basis": ["ev-csp-baseline"],
        "evidence_refs": ["ev-csp-baseline"],
        "reason": "Target tools are frozen before the required execution can complete.",
        "unresolved_effect": "No confirmed client-side execution is claimed.",
        "risk_rationale": "The residual risk is retained explicitly for the report.",
    }
    row.update(updates)
    return row


def test_explicit_coverage_deferral_finishes_without_hiding_debt() -> None:
    state = _deferred_mechanism_state()
    before = settlement_reading(state)
    debt = next(row for row in before["blocking_debts"] if row["kind"] == "mechanism")

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "finish",
            "phase_label": "close",
            "reason": "Target observation is frozen; defer the exact unresolved proof.",
            "deferred_coverage_records": [_deferral_payload(debt)],
        },
    )

    assert condition == "finish"
    reading = settlement_reading(updated)
    assert reading["complete"] is False
    assert reading["safe_to_finish"] is True
    assert reading["blocking_debt_count"] == 0
    assert reading["explicit_deferral_debt_count"] == 1
    assert reading["explicit_deferrals"][0]["debt_id"] == debt["debt_id"]
    assert reading["explicit_deferrals"][0]["disposition"] == "explicit_deferral"


def test_deferral_accepts_a_unique_pre_merge_debt_id_alias() -> None:
    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    target = "http://target.test/merged"
    state = _state(
        obligations={},
        evidence_refs=["ev-1", "ev-2"],
        evidence_index={
            "ev-1": {"evidence_ref": "ev-1", "target": target},
            "ev-2": {"evidence_ref": "ev-2", "target": target},
        },
        evidence_opportunities=[
            {
                "opportunity_id": f"opp-{index}",
                "target": target,
                "method": "POST",
                "parameter": "message",
                "fact_kinds": ["browser_execution"],
                "evidence_refs": [f"ev-{index}"],
                "suggested_claim_classes": ["xss"],
            }
            for index in (1, 2)
        ],
    )
    debt = next(
        row
        for row in build_canonical_domain_ledger(state).coverage_debt
        if row.kind == "evidence_triage"
    )
    alias = next(
        row
        for row in debt.metadata["merged_debt_ids"]
        if row != debt.debt_id
    )

    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "close",
            "deferred_coverage_records": [
                _deferral_payload(
                    {
                        "debt_id": alias,
                        "kind": debt.kind,
                        "target": debt.target,
                    },
                    evidence_refs=["ev-1"],
                )
            ],
        },
    )

    assert updated.deferred_coverage_records[0]["debt_id"] == debt.debt_id


def test_finish_after_explicit_deferral_does_not_reopen_settlement() -> None:
    state = _deferred_mechanism_state()
    debt = next(
        row for row in settlement_reading(state)["blocking_debts"] if row["kind"] == "mechanism"
    )
    state, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "close",
            "deferred_coverage_records": [_deferral_payload(debt)],
        },
    )
    model_calls = [0]

    def model_turn(_state: HostTargetLoopState) -> dict[str, Any]:
        model_calls[0] += 1
        return {
            "decision": "finish",
            "phase_label": "close",
            "reason": "The explicit deferral is already recorded.",
        }

    result = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
    ).run(state)

    assert result.status == "finished", result.reason
    assert model_calls[0] == 1
    assert result.state.terminal_status == "finished"
    assert result.state.budget["completion_mode"] == "finished_with_explicit_deferral"
    assert result.state.budget["completion_blocking_debt_count"] == 0
    assert result.state.budget["completion_explicit_deferral_debt_count"] == 1


def test_explicit_coverage_deferral_cannot_be_fabricated_or_empty() -> None:
    state = _deferred_mechanism_state()

    with pytest.raises(ValueError, match="deferred_coverage_debt_identity_mismatch"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "record_state",
                "phase_label": "close",
                "deferred_coverage_records": [
                    {
                        "debt_id": "debt_fabricated",
                        "basis": ["unobserved claim"],
                        "evidence_refs": ["ev-does-not-exist"],
                        "reason": "skip this proof",
                        "unresolved_effect": "unknown",
                        "risk_rationale": "not needed",
                    }
                ],
            },
        )


def test_explicit_coverage_deferral_respects_completion_policy() -> None:
    state = _deferred_mechanism_state()
    state.completion_policy = state.completion_policy.model_copy(
        update={"mode": "coverage_complete"}
    )
    debt = next(
        row
        for row in settlement_reading(state)["blocking_debts"]
        if row["kind"] == "mechanism"
    )

    with pytest.raises(ValueError, match="risk_acceptance_not_permitted"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "record_state",
                "phase_label": "close",
                "deferred_coverage_records": [_deferral_payload(debt)],
            },
        )


def test_explicit_coverage_deferral_requires_exact_snapshot_identity() -> None:
    state = _deferred_mechanism_state()
    debt = next(
        row
        for row in settlement_reading(state)["blocking_debts"]
        if row["kind"] == "mechanism"
    )

    with pytest.raises(ValueError, match="identity_mismatch"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "record_state",
                "phase_label": "close",
                "deferred_coverage_records": [
                    _deferral_payload(debt, target="http://target.test/other")
                ],
            },
        )


def test_settlement_cannot_combine_deferral_with_new_target_facts() -> None:
    state = _deferred_mechanism_state(
        budget={
            "settlement_mode": True,
            "max_turns": 4,
            "proof_budget_handoff_turn": 4,
            "max_settlement_turns": 2,
        }
    )
    debt = next(
        row
        for row in settlement_reading(state)["blocking_debts"]
        if row["kind"] == "mechanism"
    )

    with pytest.raises(ValueError, match="settlement_decision_not_allowed"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "record_state",
                "phase_label": "close",
                "deferred_coverage_records": [_deferral_payload(debt)],
                "input_unit_updates": [
                    {
                        "endpoint": "http://target.test/new",
                        "method": "GET",
                        "location": "query",
                        "name": "q",
                    }
                ],
            },
        )


def test_deferred_coverage_survives_canonical_report_projection() -> None:
    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    state = _deferred_mechanism_state()
    debt = next(
        row
        for row in settlement_reading(state)["blocking_debts"]
        if row["kind"] == "mechanism"
    )
    updated, _condition = validate_agent_decision_turn(
        state,
        {
            "decision": "record_state",
            "phase_label": "close",
            "deferred_coverage_records": [_deferral_payload(debt)],
        },
    )

    ledger = build_canonical_domain_ledger(updated)
    assert any(row.debt_id == debt["debt_id"] for row in ledger.coverage_debt)
    disposition = next(
        row
        for row in ledger.coverage_dispositions
        if row.kind == "explicit_deferral" and row.status == "deferred"
    )
    assert disposition.evidence_refs == ("ev-csp-baseline",)


def test_r177_shaped_seventeen_deferrals_terminalize_without_budget_exhaustion() -> None:
    units = [
        {
            "endpoint": f"http://target.test/r177/{index}",
            "method": "GET",
            "location": "query",
            "name": f"field{index}",
        }
        for index in range(17)
    ]
    state = _state(
        obligations={},
        input_points=units,
        evidence_refs=["ev-r177-observed"],
        evidence_index={
            "ev-r177-observed": {
                "evidence_ref": "ev-r177-observed",
                "target": units[0]["endpoint"],
            }
        },
        evidence_facts=[
            {
                "kind": "http_response",
                "target": unit["endpoint"],
                "evidence_refs": ["ev-r177-observed"],
            }
            for unit in units
        ],
        applicability_records=[
            {
                **unit,
                "classes": ["xss" if index % 2 == 0 else "path_traversal"],
                "narrowed": [],
                "basis": ["ev-r177-observed"],
                "reason": "Target observation exists; the required proof is incomplete.",
                "decided_by": "model",
            }
            for index, unit in enumerate(units)
        ],
    )
    blocking = settlement_reading(state)["blocking_debts"]
    assert len(blocking) >= 17
    records = [
        _deferral_payload(
            debt,
            reason="The proof boundary froze the target before this observed debt closed.",
            unresolved_effect="The mechanism remains unproven and is not claimed.",
            risk_rationale="Residual risk remains visible and blocks a complete-coverage claim.",
            basis=["ev-r177-observed"],
            evidence_refs=["ev-r177-observed"],
        )
        for debt in blocking[:17]
    ]

    updated, condition = validate_agent_decision_turn(
        state,
        {
            "decision": "finish",
            "phase_label": "close",
            "reason": "Explicitly defer the exact residual frontier.",
            "deferred_coverage_records": records,
        },
    )
    reading = settlement_reading(updated)

    assert condition == "finish"
    assert reading["complete"] is False
    assert reading["safe_to_finish"] is True
    assert reading["explicit_deferral_debt_count"] == 17

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )
    terminal = HostTargetLoopState.model_validate(runner._finish_node(updated))
    assert terminal.terminal_status == "finished"
    assert terminal.budget["completion_mode"] == "finished_with_explicit_deferral"
    assert terminal.budget["coverage_disposition"] == "finished_with_explicit_deferral"
    assert terminal.budget["completion_explicit_deferral_debt_count"] == 17


def test_r177_finding_contract_debt_blocks_exact_deferral_finish() -> None:
    fixture = ROOT / "docs" / "history" / "runs" / "r177-final-state.json.gz"
    with gzip.open(fixture, "rt", encoding="utf-8") as handle:
        payload = json.load(handle)
    state = HostTargetLoopState.model_validate(payload["state"])
    state.deferred_coverage_records = []
    before = settlement_reading(state)
    assert before["blocking_debt_count"] == 18

    def evidence_for(target: str) -> list[str]:
        canonical = _canonical_endpoint(target)
        refs: list[str] = []
        for fact in state.evidence_facts:
            if _canonical_endpoint(fact.get("target")) == canonical:
                refs.extend(
                    str(value)
                    for value in fact.get("evidence_refs") or ()
                    if str(value)
                )
        for row in state.input_points:
            if _canonical_endpoint(row.get("endpoint")) == canonical:
                source_ref = str(row.get("source_ref") or "")
                if source_ref:
                    refs.append(source_ref)
        for evidence_ref, row in state.evidence_index.items():
            binding = row.get("target_binding") or {}
            row_target = row.get("target") or binding.get("url")
            if _canonical_endpoint(row_target) == canonical:
                refs.append(str(evidence_ref))
        return list(dict.fromkeys(refs))

    records = []
    for debt in before["blocking_debts"]:
        refs = evidence_for(str(debt["target"]))
        assert refs, debt["debt_id"]
        records.append(
            {
                "debt_id": debt["debt_id"],
                "kind": debt["kind"],
                "target": debt["target"],
                "mechanism_class": debt.get("mechanism_class") or "",
                "basis": [refs[0]],
                "evidence_refs": [refs[0]],
                "reason": "Target tools were frozen before the residual proof completed.",
                "unresolved_effect": "The unresolved mechanism remains unclaimed.",
                "risk_rationale": "The exact residual risk remains visible in the report.",
            }
        )

    try:
        validate_agent_decision_turn(
            state,
            {
                "decision": "finish",
                "phase_label": "close",
                "reason": "Explicitly defer the exact R177 residual debt snapshot.",
                "deferred_coverage_records": records,
            },
        )
    except ValueError as exc:
        assert "finding_contract" in str(exc)
        assert "not_deferable" in str(exc)
        return
    raise AssertionError("finding-contract debt must not be explicitly deferred")
