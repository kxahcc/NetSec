"""Proof refs must keep one stable vulnerability identity across levels."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.reporting import (  # noqa: E402
    _dedupe_host_validation_findings,
    _host_finding_verification,
    _host_validation_findings,
    report_ledger_consistency,
)
from netsec_control_plane.app_helpers import (  # noqa: E402
    _host_stage_refs_from_events,
    _ref_strings,
)
from netsec_control_plane.runner_helpers import (  # noqa: E402
    _FinalResponseState,
    _accepted_l3_finding_is_target_backed,
    _available_evidence_ref_ids,
    _enforce_proof_identity_contract,
    _l3_coverage_problems,
    _normalize_chosen_action_downgrade,
    _normalize_final_agent_response,
    _normalize_l3_candidate_identities,
    _normalize_node_contract,
    _normalize_proof_identity_aliases,
    _structured_refs_from_response,
)
from netsec_control_plane.store import AgentEventView  # noqa: E402


def test_ref_lists_resolve_objects_without_dict_repr_pollution() -> None:
    refs = _ref_strings(
        [
            "command_primitive:sqli",
            {"id": "l4_control:sqli", "proof_type": "readback"},
            "{'id': 'l5_impact:sqli', 'proof_type': 'readback'}",
            {"proof_type": "readback"},
        ]
    )

    assert refs == [
        "command_primitive:sqli",
        "l4_control:sqli",
        "l5_impact:sqli",
    ]

    events = (
        AgentEventView(
            event_id="evt_refs",
            event_type="agent_runtime.tool_loop_turn_recorded",
            actor="host",
            created_at=datetime.now(timezone.utc),
            payload={
                "metadata": {
                    "l4_control_refs": [
                        "l4_control:sqli",
                        {"id": "l4_control:sqli", "proof_type": "readback"},
                    ]
                }
            },
        ),
    )
    assert _host_stage_refs_from_events(
        events,
        "host-run",
        ("l4_control_refs",),
    ) == ("l4_control:sqli",)


def test_typed_proof_lists_keep_their_declared_identity() -> None:
    parsed = {
        "status": "completed",
        "l4_control_refs": ["l4_sqli"],
        "control_validations": [
            {
                "id": "l4_sqli",
                "candidate_ref": "candidate_sqli",
                "class": "sql_injection",
                "url": "http://target.test/vulnerabilities/sqli/",
                "method": "GET",
                "parameter": "id",
                "evidence_ref": "ev_l4",
            }
        ],
    }
    refs = _structured_refs_from_response(
        parsed,
        envelope={"node_id": "l4_control_validation"},
        task={"task_id": "task", "worker_kind": "host_pentest"},
    )

    declared = refs["declared_claim_objects"]
    assert declared[0]["candidate_ref"] == "candidate_sqli"
    assert declared[0]["parameter"] == "id"
    assert declared[0]["evidence_ref"] == "ev_l4"


def test_command_primitive_proof_aliases_survive_normalization() -> None:
    parsed = {
        "status": "completed",
        "proofs": [
            {
                "id": "command_primitive:sqli",
                "proof_channel_ref": "channel:sqli",
                "proof_lane_id": "sqli",
                "proof_class": "sql_injection",
                "proof_endpoint": "http://target.test/vulnerabilities/sqli/",
                "proof_method": "GET",
                "proof_parameter": "id",
                "proof_evidence_refs": ["ev_sqli", "ev_sqli_scanner"],
            }
        ],
    }
    _normalize_proof_identity_aliases(parsed, node_id="command_primitive_verification")
    refs = _structured_refs_from_response(
        parsed,
        envelope={"node_id": "command_primitive_verification"},
        task={"task_id": "task", "worker_kind": "host_pentest"},
    )

    assert list(refs["command_primitive_refs"]) == ["command_primitive:sqli"]
    declared = refs["declared_claim_objects"][0]
    assert declared["channel_ref"] == "channel:sqli"
    assert declared["class"] == "sql_injection"
    assert declared["endpoint"] == "http://target.test/vulnerabilities/sqli/"
    assert declared["method"] == "GET"
    assert declared["parameter"] == "id"
    assert declared["evidence_ref"] == "ev_sqli"
    assert declared["evidence_refs"] == ["ev_sqli", "ev_sqli_scanner"]
    assert parsed["evidence_ref_ids"] == ["ev_sqli", "ev_sqli_scanner"]

    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="command_primitive_verification",
        parsed=parsed,
        structured_refs=refs,
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_sqli", "ev_sqli_scanner"},
    )

    assert state.status == "completed"


def test_command_primitive_alias_normalization_does_not_resolve_missing_evidence() -> None:
    parsed = {
        "status": "completed",
        "proofs": [
            {
                "id": "command_primitive:sqli",
                "proof_channel_ref": "channel:sqli",
                "proof_class": "sql_injection",
                "proof_endpoint": "http://target.test/vulnerabilities/sqli/",
                "proof_method": "GET",
                "proof_parameter": "id",
                "proof_evidence_refs": ["ev_sqli"],
            }
        ],
    }
    _normalize_proof_identity_aliases(parsed, node_id="command_primitive_verification")
    refs = _structured_refs_from_response(
        parsed,
        envelope={"node_id": "command_primitive_verification"},
        task={"task_id": "task", "worker_kind": "host_pentest"},
    )
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="command_primitive_verification",
        parsed=parsed,
        structured_refs=refs,
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_other"},
    )

    assert state.status == "deferred"
    assert state.failure_attribution["proof_identity_problems"][0]["missing"] == [
        "proof_evidence_unresolved"
    ]


def test_available_evidence_ids_come_from_platform_sources() -> None:
    available = _available_evidence_ref_ids(
        envelope={
            "context_refs": {
                "state_refs": {"evidence_refs": ["ev_state"]},
                "extra_context": {"input_evidence_refs": ["ev_extra"]},
            },
            "input_evidence_records": [{"evidence_id": "ev_record"}],
        },
        task={
            "metadata": {
                "input_evidence_refs": ["ev_task"],
                "input_evidence_records": [{"evidence_ref": "ev_task_record"}],
            },
            "evidence_refs": ["ev_task_direct"],
        },
        evidence_aliases={"toolenv_state": "ev_alias"},
    )

    assert available == {
        "ev_state",
        "ev_record",
        "ev_task",
        "ev_task_record",
        "ev_task_direct",
        "ev_alias",
    }


def test_l4_evidence_only_downgrade_completes_without_fake_refs() -> None:
    envelope = {
        "node_id": "l4_control_validation",
        "attack_channels": [
            {
                "finding_id": "candidate:login",
                "channel_id": "obligation:web:input:login",
                "url": "http://target.test/login.php",
                "category": "login",
            }
        ],
    }
    parsed = {
        "status": "completed",
        "summary": "Differential exists, but attribution is not closed.",
        "next_action": "continue_with_evidence_only_finding",
        "chosen_action": {
            "action": "declare_downgrade_to_evidence_only",
            "target": "http://target.test/login.php",
            "reason": "attribution is not closed",
        },
        "evidence_ref_ids": ["ev_l4"],
        "repair_actions": [],
    }
    _normalize_chosen_action_downgrade(parsed, envelope=envelope)
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=list(parsed["repair_actions"]),
        metadata={},
        evidence_judgements=(),
    )
    _normalize_node_contract(
        state,
        node_id="l4_control_validation",
        parsed=parsed,
        envelope=envelope,
        task={"task_id": "task", "worker_kind": "host_pentest"},
        structured_refs={"l4_control_refs": ()},
        evidence_ref_ids=("ev_l4",),
    )

    assert state.status == "completed"
    assert state.metadata["downgraded_to_evidence_only"] is True
    assert state.next_action == "continue_with_evidence_only_finding"


def test_chosen_action_downgrade_requires_target_and_reason() -> None:
    parsed = {
        "chosen_action": {
            "action": "declare_downgrade_to_evidence_only",
            "target": "",
            "reason": "",
        },
        "repair_actions": [],
    }
    _normalize_chosen_action_downgrade(parsed, envelope={})

    assert parsed["repair_actions"] == []


def test_final_response_carries_the_normalized_downgrade_action() -> None:
    normalized = _normalize_final_agent_response(
        {
            "status": "completed",
            "summary": "evidence-only downgrade",
            "next_action": "continue_with_evidence_only_finding",
            "chosen_action": {
                "action": "declare_downgrade_to_evidence_only",
                "target": "http://target.test/login.php",
                "reason": "attribution is not closed",
            },
            "evidence_ref_ids": ["ev_l4"],
        },
        message={"role": "assistant", "content": "evidence-only downgrade"},
        envelope={
            "node_id": "l4_control_validation",
            "response_language": "en-US",
            "context_refs": {
                "attack_channels": [
                    {
                        "finding_id": "candidate:login",
                        "channel_id": "obligation:web:input:login",
                        "url": "http://target.test/login.php",
                    }
                ]
            },
        },
        task={"task_id": "task", "worker_kind": "host_pentest"},
    )

    assert "downgrade_to_evidence_only:candidate:login:reason=attribution is not closed" in normalized[
        "repair_actions"
    ]


def test_string_chosen_action_downgrade_uses_model_declared_observation_target() -> None:
    parsed = {
        "chosen_action": "downgrade_to_evidence_only",
        "thought_summary": "attribution is not closed",
        "observation_updates": [
            {
                "observation_id": "obs_l4",
                "proof_endpoint": "http://target.test/login.php",
                "detail": "negative differential",
            }
        ],
        "repair_actions": [],
    }
    envelope = {
        "context_refs": {
            "attack_channels": [
                {
                    "finding_id": "candidate:login",
                    "channel_id": "obligation:web:input:login",
                    "url": "http://target.test/login.php",
                }
            ]
        }
    }
    _normalize_chosen_action_downgrade(parsed, envelope=envelope)

    assert "downgrade_to_evidence_only:candidate:login:reason=attribution is not closed" in parsed[
        "repair_actions"
    ]


def test_top_level_decision_downgrade_is_recognized() -> None:
    parsed = {
        "status": "concluded_evidence_only",
        "decision": "downgrade_to_evidence_only",
        "summary": "control delta is absent",
        "l4_control_refs": [
            {
                "loop_id": "l4_login_control_loop",
                "target": "http://target.test/login.php",
                "control_delta": "none",
            }
        ],
        "repair_actions": [],
    }
    envelope = {
        "context_refs": {
            "attack_channels": [
                {
                    "finding_id": "candidate:login",
                    "channel_id": "obligation:web:input:login",
                    "url": "http://target.test/login.php",
                }
            ]
        }
    }
    _normalize_chosen_action_downgrade(parsed, envelope=envelope)

    assert "downgrade_to_evidence_only:candidate:login:reason=control delta is absent" in parsed[
        "repair_actions"
    ]


def test_l4_real_shape_probe_ref_and_evidence_envelope_survive_normalization() -> None:
    normalized = _normalize_final_agent_response(
        {
            "status": "concluded_evidence_only",
            "decision": "downgrade_to_evidence_only",
            "summary": "control delta is absent",
            "l4_control_refs": [
                {
                    "loop_id": "l4_login_control_loop",
                    "channel": "auth/login.php SQLi bypass",
                    "target": "http://target.test/login.php",
                    "probe_ref": "toolenv_probe",
                    "control_delta": "none",
                    "feedback_verdict": "control_holds_not_bypassed",
                }
            ],
            "command_primitive_refs": [
                {
                    "ref": "cmd_login_probe",
                    "evidence_envelope": "toolenv_probe",
                }
            ],
        },
        message={"role": "assistant", "content": "evidence-only downgrade"},
        envelope={
            "node_id": "l4_control_validation",
            "response_language": "en-US",
            "context_refs": {
                "attack_channels": [
                    {
                        "finding_id": "candidate:login",
                        "channel_id": "obligation:web:input:login",
                        "url": "http://target.test/login.php",
                    }
                ]
            },
        },
        task={"task_id": "task", "worker_kind": "host_pentest"},
        evidence_aliases={"toolenv_probe": "ev_probe"},
    )

    assert normalized["status"] == "completed"
    assert normalized["metadata"]["downgraded_to_evidence_only"] is True
    assert "ev_probe" in normalized["metadata"]["evidence_ref_ids"]
    assert any(
        action.startswith("downgrade_to_evidence_only:")
        for action in normalized["repair_actions"]
    )
    assert normalized["metadata"]["l4_control_refs"]


def test_proof_row_identity_joins_the_matching_judgement_row() -> None:
    normalized = _normalize_final_agent_response(
        {
            "status": "completed",
            "summary": "confirmed command primitive",
            "next_action": "continue",
            "command_primitive_refs": [
                {
                    "id": "command_primitive:sqli",
                    "channel_ref": "channel:sqli",
                    "class": "sql_injection",
                    "url": "http://target.test/vulnerabilities/sqli/",
                    "method": "GET",
                    "parameter": "id",
                    "evidence_ref": "ev_sqli",
                    "proof_type": "readback",
                }
            ],
            "evidence_judgements": [
                {
                    "channel_id": "channel:sqli",
                    "status": "accepted",
                    "evidence_id": "ev_sqli",
                }
            ],
        },
        message={"role": "assistant", "content": "confirmed"},
        envelope={
            "node_id": "command_primitive_verification",
            "response_language": "en-US",
        },
        task={"task_id": "task", "worker_kind": "host_pentest"},
    )

    row = normalized["evidence_judgements"][0]
    assert row["category"] == "sql_injection"
    assert row["target"] == "http://target.test/vulnerabilities/sqli/"
    assert row["method"] == "GET"
    assert row["parameter"] == "id"
    assert row["evidence_ref"] == "ev_sqli"
    assert row["claim_kind"] == "finding"


def test_unbound_proof_contract_is_repairable_not_accepted() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l4_control_validation",
        parsed={
            "l4_control_refs": [
                {
                    "id": "l4_sqli",
                    "class": "sql_injection",
                    "url": "http://target.test/vulnerabilities/sqli/",
                    "method": "GET",
                    "evidence_ref": "ev_l4",
                }
            ]
        },
        structured_refs={"l4_control_refs": ("l4_sqli",)},
        envelope={"response_language": "en-US"},
    )

    assert state.status == "deferred"
    assert state.blocker == "proof_identity_binding_missing"
    assert state.failure_attribution["proof_identity_problems"][0]["missing"] == [
        "proof_parameter",
        "proof_channel_ref",
    ]


def test_surface_pseudo_class_cannot_be_a_proof_identity() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed={
            "l3_candidates": [
                {
                    "id": "cand_surface",
                    "work_order_ref": "wo_surface",
                    "class": "http_surface_fingerprint",
                    "url": "http://target.test/",
                    "method": "GET",
                    "parameter": "none: surface observation",
                    "evidence_ref": "ev_surface",
                }
            ]
        },
        structured_refs={"l3_candidate_refs": ("cand_surface",)},
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_surface"},
    )

    assert state.status == "deferred"
    assert "proof_class" in state.failure_attribution["proof_identity_problems"][0]["missing"]


def test_l3_cannot_promote_an_unvalidated_observation_envelope() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed={
            "l3_candidates": [
                {
                    "id": "l3_service_reachable",
                    "work_order_ref": "wo_service_reachable",
                    "class": "other",
                    "url": "http://target.test/",
                    "method": "GET",
                    "parameter": "",
                    "evidence_ref": "toolenv_observation",
                }
            ]
        },
        structured_refs={"l3_candidate_refs": ("l3_service_reachable",)},
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_real_validation"},
    )

    assert state.status == "deferred"
    missing = state.failure_attribution["proof_identity_problems"][0]["missing"]
    assert "proof_class" in missing
    assert "proof_evidence_unresolved" in missing


def test_l3_accepts_a_work_order_bound_validated_evidence_ref() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed={
            "l3_candidates": [
                {
                    "id": "l3_sqli",
                    "work_order_ref": "wo_sqli",
                    "class": "sql_injection",
                    "url": "http://target.test/vulnerabilities/sqli/",
                    "method": "GET",
                    "parameter": "id",
                    "evidence_ref": "ev_real_validation",
                }
            ]
        },
        structured_refs={"l3_candidate_refs": ("l3_sqli",)},
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_real_validation"},
    )

    assert state.status == "completed"


def test_proof_identity_accepts_a_known_cwe_as_its_canonical_class() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed={
            "l3_candidates": [
                {
                    "id": "l3_sqli",
                    "channel_ref": "obligation:web:input:sqli",
                    "class": "CWE-89",
                    "url": "http://target.test/item",
                    "method": "GET",
                    "parameter": "id",
                    "evidence_ref": "ev_sqli",
                }
            ]
        },
        structured_refs={"l3_candidate_refs": ("l3_sqli",)},
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_sqli"},
    )

    assert state.status == "completed"


def test_novel_class_requires_an_explicit_mechanism() -> None:
    base = {
        "id": "l3_novel",
        "channel_ref": "obligation:web:input:http://target.test/item:POST:json:callback:prototype_pollution",
        "endpoint": "http://target.test/item",
        "method": "POST",
        "parameter": "callback",
        "evidence_ref": "ev_novel",
    }
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed={"l3_candidates": [{**base, "class": "prototype_pollution"}]},
        structured_refs={"l3_candidate_refs": ("l3_novel",)},
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_novel"},
    )
    assert state.status == "deferred"
    assert "proof_mechanism" in state.failure_attribution["proof_identity_problems"][0]["missing"]

    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed={
            "l3_candidates": [
                {
                    **base,
                    "class": "prototype_pollution",
                    "mechanism": "user-controlled sink reaches Object.assign without allow-listing",
                }
            ]
        },
        structured_refs={"l3_candidate_refs": ("l3_novel",)},
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_novel"},
    )
    assert state.status == "completed"


def test_a_proof_ref_without_a_complete_declared_object_is_rejected() -> None:
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )

    _enforce_proof_identity_contract(
        state,
        node_id="l4_control_validation",
        parsed={
            "l4_control_refs": ["l4_control:sqli"],
            "declared_claim_objects": [
                {
                    "id": "l4_control:sqli",
                    "channel_finding_id": "candidate:sqli",
                    "evidence_ref": "ev_sqli",
                }
            ],
        },
        structured_refs={"l4_control_refs": ("l4_control:sqli",)},
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_sqli"},
    )

    assert state.status == "deferred"
    missing = set(state.failure_attribution["proof_identity_problems"][0]["missing"])
    assert {"proof_class", "proof_endpoint", "proof_method", "proof_parameter"} <= missing


def test_proof_identity_normalizes_declared_class_spellings() -> None:
    """Equivalent class spellings are identity normalization, not retries."""

    parsed = {
        "l3_candidates": [
            {
                "id": "l3_cve",
                "channel_ref": "obligation:web:endpoint:http://target.test/:known_cve",
                "category": "other:known_cve",
                "endpoint": "http://target.test/",
                "method": "GET",
                "parameter": "none",
                "evidence_ref": "ev_cve",
            },
            {
                "id": "l3_default_creds",
                "channel_ref": "obligation:web:input:http://target.test/login:POST:form:username:auth",
                "category": "weak_credentials",
                "endpoint": "http://target.test/login",
                "method": "POST",
                "parameter": "username",
                "evidence_ref": "ev_credentials",
            },
            {
                "id": "l3_xss",
                "channel_ref": "obligation:web:input:http://target.test/search:GET:query:q:xss",
                "category": "xss_reflected",
                "endpoint": "http://target.test/search",
                "method": "GET",
                "parameter": "q",
                "evidence_ref": "ev_xss",
            },
        ]
    }
    _normalize_proof_identity_aliases(parsed, node_id="l3_safe_validation")
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed=parsed,
        structured_refs={
            "l3_candidate_refs": ("l3_cve", "l3_default_creds", "l3_xss")
        },
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_cve", "ev_credentials", "ev_xss"},
    )

    assert state.status == "completed"
    assert state.failure_attribution == {}


def test_observation_only_l3_row_is_not_a_vulnerability_proof_retry() -> None:
    parsed = {
        "l3_candidates": [
            {
                "id": "l3_apache_version",
                "channel_ref": (
                    "obligation:web:endpoint:http://target.test/:GET::apache_detect"
                ),
                "category": "other:apache_detect",
                "endpoint": "http://target.test/",
                "method": "GET",
                "parameter": "none: Server response header",
                "evidence_ref": "ev_server_header",
                "claim_kind": "observation",
                "information_source": "observation",
            }
        ]
    }
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed=parsed,
        structured_refs={"l3_candidate_refs": ("l3_apache_version",)},
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_server_header"},
    )

    assert state.status == "completed"
    assert state.failure_attribution == {}


def test_out_of_scope_l3_rows_do_not_enter_proof_identity_contract() -> None:
    parsed = {
        "l3_candidates": [
            {
                "id": "l3_sqli",
                "channel_ref": "obligation:web:input:http://target.test/login:POST:form:username:sqli",
                "category": "sqli",
                "endpoint": "http://target.test/login",
                "method": "POST",
                "parameter": "username",
                "evidence_ref": "ev_sqli",
            },
            {
                "id": "l3_xss",
                "channel_ref": "obligation:web:input:http://target.test/search:GET:query:q:xss",
                "category": "xss",
                "endpoint": "http://target.test/search",
                "method": "GET",
                "parameter": "q",
                "evidence_ref": "ev_xss",
            },
        ]
    }
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=(),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed=parsed,
        structured_refs={"l3_candidate_refs": ("l3_sqli", "l3_xss")},
        envelope={
            "response_language": "en-US",
            "context_refs": {
                "scope": {
                    "objectives": (
                        "Prove SQL injection. Do not test XSS or other classes."
                    )
                }
            },
        },
        evidence_ref_ids={"ev_sqli", "ev_xss"},
    )

    assert state.status == "completed"
    assert state.failure_attribution == {}
    assert state.metadata["proof_identity_out_of_scope_refs"] == ["l3_xss"]


def test_confirmed_verdict_covers_context_channel_without_promoting_it() -> None:
    channel = {
        "channel_id": "obligation:web:endpoint:http://target.test/:GET::apache_detect",
        "finding_id": "finding_apache",
        "category": "apache-detect",
        "url": "http://target.test/",
        "method": "GET",
        "param": "",
    }
    parsed = {
        "channel_verdicts": [
            {
                "channel_id": channel["channel_id"],
                "verdict": "confirmed",
                "evidence_ref": "ev_apache_banner",
                "reason": "The response carries the observed server banner.",
            }
        ]
    }
    envelope = {
        "node_id": "l3_safe_validation",
        "context_refs": {"attack_channels": [channel]},
    }

    refs = _structured_refs_from_response(
        parsed,
        envelope=envelope,
        task={"task_id": "task", "worker_kind": "host_pentest"},
    )

    assert _l3_coverage_problems(
        envelope,
        parsed,
        refs,
        [],
    ) == []
    assert refs.get("l3_candidate_refs", ()) == ()
    assert parsed.get("l3_candidates") is None


def test_confirmed_verdict_materializes_only_a_vulnerability_candidate() -> None:
    channel = {
        "channel_id": "obligation:web:input:http://target.test/item:GET:query:id:sqli",
        "finding_id": "candidate_sqli",
        "category": "sqli",
        "url": "http://target.test/item",
        "method": "GET",
        "param": "id",
    }
    parsed = {
        "channel_verdicts": [
            {
                "channel_id": channel["channel_id"],
                "verdict": "confirmed",
                "class": "sql_injection",
                "evidence_ref": "ev_sqli_delta",
                "reason": "A quote-mark request pair produced a database error delta.",
            }
        ]
    }
    refs = _structured_refs_from_response(
        parsed,
        envelope={
            "node_id": "l3_safe_validation",
            "context_refs": {"attack_channels": [channel]},
        },
        task={"task_id": "task", "worker_kind": "host_pentest"},
    )

    rows = parsed["l3_candidates"]
    assert len(rows) == 1
    assert rows[0]["channel_ref"] == channel["channel_id"]
    assert rows[0]["class"] == "sql_injection"
    assert rows[0]["method"] == "GET"
    assert rows[0]["parameter"] == "id"
    assert rows[0]["evidence_ref"] == "ev_sqli_delta"
    assert refs["l3_candidate_refs"] == (rows[0]["id"],)


def test_accepted_l3_finding_requires_class_target_evidence_and_observation() -> None:
    parsed = {
        "evidence_judgements": [
            {
                "evidence_refs": ["ev_sqli_delta"],
                "status": "accepted",
                "information_source": "observation",
                "claim_kind": "finding",
                "cwe": "CWE-89",
            }
        ]
    }

    assert _accepted_l3_finding_is_target_backed(parsed, ("ev_sqli_delta",))

    parsed["evidence_judgements"][0]["information_source"] = "knowledge"
    assert not _accepted_l3_finding_is_target_backed(parsed, ("ev_sqli_delta",))


def test_l3_candidate_and_judgement_rows_are_joined_by_exact_identity() -> None:
    channel = {
        "channel_id": "obligation:web:input:http://target.test/login.php:POST:form:username,password:auth",
        "category": "auth",
        "url": "http://target.test/login.php",
        "method": "POST",
        "param": "username,password",
    }
    parsed = {
        "l3_candidate_refs": [
            {
                "candidate_id": "l3_sqli",
                "cwe": "CWE-89",
                "endpoint": "http://target.test/login.php",
                "method": "POST",
                "title": "SQL injection in the login form",
            },
            {
                "candidate_id": "l3_bak",
                "cwe": "CWE-538",
                "endpoint": "http://target.test/login.php.bak",
                "method": "GET",
                "title": "Unauthenticated source disclosure",
            },
        ],
        "evidence_judgements": [
            {
                "status": "accepted",
                "cwe": "CWE-89",
                "evidence_ref_id": "ev_sqli",
                "evidence_refs": ["ev_sqli", "ev_sqli_second"],
                "shape": {
                    "target": "http://target.test/login.php",
                    "method": "POST",
                },
            },
            {
                "status": "accepted",
                "cwe": "CWE-538",
                "evidence_ref_id": "ev_bak",
                "shape": {
                    "target": "http://target.test/login.php.bak",
                    "method": "GET",
                },
            },
        ],
    }

    _normalize_l3_candidate_identities(
        parsed,
        node_id="l3_safe_validation",
        envelope={"context_refs": {"attack_channels": [channel]}},
    )

    sqli, backup = parsed["l3_candidate_refs"]
    assert sqli["class"] == "sqli"
    assert sqli["channel_ref"] == channel["channel_id"]
    assert sqli["parameter"] == "username,password"
    assert sqli["evidence_ref"] == "ev_sqli"
    assert backup["class"] == "info_disclosure"
    assert backup["channel_ref"] == "candidate:l3_bak"
    assert backup["parameter"] == ""
    assert backup["evidence_ref"] == "ev_bak"

    refs = _structured_refs_from_response(
        parsed,
        envelope={
            "node_id": "l3_safe_validation",
            "context_refs": {"attack_channels": [channel]},
        },
        task={"task_id": "task", "worker_kind": "host_pentest"},
    )
    state = _FinalResponseState(
        status="completed",
        summary="done",
        next_action="",
        blocker="",
        failure_attribution={},
        repair_actions=[],
        metadata={},
        evidence_judgements=tuple(parsed["evidence_judgements"]),
    )
    _enforce_proof_identity_contract(
        state,
        node_id="l3_safe_validation",
        parsed=parsed,
        structured_refs=refs,
        envelope={"response_language": "en-US"},
        evidence_ref_ids={"ev_sqli", "ev_bak"},
    )
    assert state.status == "completed"


def test_l4_and_l5_merge_into_one_target_bound_finding() -> None:
    sqli_endpoint = "http://target.test/vulnerabilities/sqli/"
    events = (
        AgentEventView(
            event_id="evt_l4",
            event_type="agent_runtime.tool_loop_turn_recorded",
            actor="host",
            created_at=datetime.now(timezone.utc),
            payload={
                "task_id": "task.host",
                "status": "completed",
                "summary": "Differential SQL response proves controlled id input.",
                "metadata": {
                    "l4_control_refs": ["l4_sqli"],
                    "evidence_ref_ids": ["ev_l4"],
                    "evidence_refs": [
                        {
                            "evidence_id": "ev_l4_full",
                            "artifact_uri": "artifacts/evidence/l4.json",
                            "target_binding": {"url": "http://target.test/vulnerabilities/sqli/"},
                        }
                    ],
                    "declared_claim_objects": [
                        {
                            "id": "l4_sqli",
                            "candidate_ref": "candidate_sqli",
                            "class": "sql_injection",
                            "url": sqli_endpoint,
                            "method": "GET",
                            "parameter": "id",
                            "evidence_ref": "ev_l4",
                        }
                    ],
                },
            },
        ),
        AgentEventView(
            event_id="evt_l5",
            event_type="agent_runtime.tool_loop_turn_recorded",
            actor="host",
            created_at=datetime.now(timezone.utc),
            payload={
                "task_id": "task.host",
                "status": "completed",
                "summary": "UNION readback returns the database version.",
                "metadata": {
                    "l5_impact_refs": ["l5_sqli"],
                    "evidence_ref_ids": ["ev_l5"],
                    "declared_claim_objects": [
                        {
                            "id": "l5_sqli",
                            "candidate_ref": "candidate_sqli",
                            "class": "sql_injection",
                            "url": sqli_endpoint,
                            "method": "GET",
                            "parameter": "id",
                            "evidence_ref": "ev_l5",
                        }
                    ],
                },
            },
        ),
    )
    wrong_candidate = SimpleNamespace(
        finding_id="candidate_login",
        title="Default credentials",
        category="auth",
        severity_signal="high",
        url="http://target.test/login.php",
        param="username/password",
        method="POST",
    )

    rows = _host_validation_findings(events, candidate_findings=(wrong_candidate,))

    assert len(rows) == 1
    row = rows[0]
    assert row["target"] == sqli_endpoint
    assert row["param"] == "id"
    assert row["method"] == "GET"
    assert row["proof_refs"] == ["l4_sqli", "l5_sqli"]
    assert row["evidence_refs"] == ["ev_l4", "ev_l4_full", "ev_l5"]
    assert all(not str(item).startswith("{") for item in row["evidence_refs"])
    assert row["finding_id"].startswith("obligation:web:input:")
    assert row["title"] != "Default credentials"
    assert _host_finding_verification(row) == (True, "")


def test_sparse_l5_merges_by_candidate_identity() -> None:
    endpoint = "http://target.test/vulnerabilities/sqli/"
    events = (
        AgentEventView(
            event_id="evt_l4_sparse",
            event_type="agent_runtime.tool_loop_turn_recorded",
            actor="host",
            created_at=datetime.now(timezone.utc),
            payload={
                "task_id": "task.host",
                "status": "completed",
                "summary": "Differential SQL response proves controlled id input.",
                "metadata": {
                    "l4_control_refs": ["l4_sqli"],
                    "evidence_ref_ids": ["ev_l4"],
                    "declared_claim_objects": [
                        {
                            "id": "l4_sqli",
                            "channel_finding_id": "candidate_sqli",
                            "class": "sql_injection",
                            "endpoint": endpoint,
                            "method": "GET",
                            "parameter": "id",
                            "evidence_ref": "ev_l4",
                        }
                    ],
                },
            },
        ),
        AgentEventView(
            event_id="evt_l5_sparse",
            event_type="agent_runtime.tool_loop_turn_recorded",
            actor="host",
            created_at=datetime.now(timezone.utc),
            payload={
                "task_id": "task.host",
                "status": "completed",
                "summary": "UNION readback returns the database version.",
                "metadata": {
                    "l5_impact_refs": ["l5_sqli"],
                    "evidence_ref_ids": ["ev_l5"],
                    "declared_claim_objects": [
                        {
                            "id": "l5_sqli",
                            "channel_finding_id": "candidate_sqli",
                            "note": "Database rows were read back.",
                        }
                    ],
                },
            },
        ),
    )

    rows = _host_validation_findings(events)

    assert len(rows) == 1
    assert rows[0]["proof_refs"] == ["l4_sqli", "l5_sqli"]
    assert rows[0]["target"] == endpoint
    assert rows[0]["param"] == "id"
    assert rows[0]["candidate_ref"] == "candidate_sqli"


def test_deduped_finding_preserves_all_covered_ledger_claims() -> None:
    endpoint = "http://target.test/vulnerabilities/sqli/"
    rows = _dedupe_host_validation_findings(
        (
            {
                "finding_id": "obligation_sqli",
                "candidate_ref": "candidate_sqli",
                "category": "sqli",
                "target": endpoint,
                "method": "GET",
                "param": "id",
                "proof_refs": ["l4_sqli"],
                "evidence_refs": ["ev_l4"],
                "ledger_claim_id": "obligation_sqli",
            },
            {
                "finding_id": "candidate_sqli",
                "category": "sqli",
                "target": "http://target.test/",
                "proof_refs": ["l5_sqli"],
                "evidence_refs": ["ev_l5"],
                "ledger_claim_id": "candidate_sqli",
            },
        )
    )

    assert len(rows) == 1
    assert rows[0]["ledger_claim_ids"] == ["obligation_sqli", "candidate_sqli"]
    assert set(rows[0]["proof_refs"]) == {"l4_sqli", "l5_sqli"}
    consistency = report_ledger_consistency(
        confirmed_rows=rows,
        accepted_finding_claim_ids=("obligation_sqli", "candidate_sqli"),
    )
    assert consistency["report_ledger_confirmed_row_count"] == 1
    assert consistency["report_ledger_covered_claim_count"] == 2
    assert consistency["report_ledger_consistent"] is True


def test_unbound_proof_ref_cannot_become_a_confirmed_finding() -> None:
    events = (
        AgentEventView(
            event_id="evt_unbound",
            event_type="agent_runtime.tool_loop_turn_recorded",
            actor="host",
            created_at=datetime.now(timezone.utc),
            payload={
                "task_id": "task.host",
                "status": "completed",
                "summary": "A proof ref without a declared vulnerability object.",
                "metadata": {
                    "l4_control_refs": ["l4_unknown"],
                    "evidence_ref_ids": ["ev_unbound"],
                },
            },
        ),
    )
    rows = _host_validation_findings(events)

    assert rows[0]["identity_binding_gap"] == "proof_identity_object_missing"
    assert _host_finding_verification(rows[0]) == (False, "finding_identity_unbound")
