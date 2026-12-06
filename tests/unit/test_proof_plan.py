from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.proof_plan import (  # noqa: E402
    build_proof_plan,
    enrich_opportunity_with_proof_plan,
)


def test_client_execution_is_not_claim_ready_from_http_reflection() -> None:
    plan = build_proof_plan(
        claim_class="xss",
        observed_evidence_kinds=("http_differential",),
    )

    assert plan["claim_ready"] is False
    assert plan["missing_evidence"] == ["browser_execution"]
    assert plan["next_action"] == "collect_missing_proof_evidence"
    assert "browser_verify" in plan["candidate_tools"]
    card = plan["capability_card"]
    assert "browser_session_at_exact_target_sink" in card["preconditions"]
    assert card["generic_http_fallback_only"] is True
    assert "browser_verify" in card["candidate_tool_refs"]
    assert "wstg-injection" in card["methodology_skill_refs"]


def test_state_changing_capability_card_carries_cleanup_contract() -> None:
    plan = build_proof_plan(
        claim_class="csrf",
        observed_evidence_kinds=(),
    )

    card = plan["capability_card"]
    assert card["risk_boundary"] == "state_changing_with_cleanup"
    assert "verified_rollback_and_identical_post_rollback_readback" in (
        card["cleanup_requirements"]
    )
    assert "http_state_change_workflow" in card["candidate_tool_refs"]


def test_dependency_capability_routes_to_cve_and_knowledge_sources() -> None:
    plan = build_proof_plan(
        claim_class="vulnerable_dependency",
        effect_kind="dependency_compromise",
        observed_evidence_kinds=("version_to_vulnerability",),
    )

    card = plan["capability_card"]
    assert "cve_lookup" in card["candidate_tool_refs"]
    assert "knowledge_search" in card["candidate_tool_refs"]
    assert plan["claim_ready"] is False
    assert plan["next_action"] == "collect_one_of_required_effect_evidence"


def test_client_execution_is_claim_ready_after_target_browser_execution() -> None:
    plan = build_proof_plan(
        claim_class="xss",
        observed_evidence_kinds=("http_differential", "browser_execution"),
    )

    assert plan["claim_ready"] is True
    assert plan["missing_evidence"] == []
    assert plan["next_action"] == "submit_evidence_backed_claim"


def test_disclosure_accepts_one_direct_observation_shape() -> None:
    plan = build_proof_plan(
        claim_class="info_disclosure",
        observed_evidence_kinds=("directory-listing",),
    )

    assert plan["claim_ready"] is True
    assert plan["satisfied_evidence_kinds"] == ["directory-listing"]


def test_weak_session_requires_a_script_replay_or_fixation_effect() -> None:
    observations_only = build_proof_plan(
        claim_class="weak_session",
        observed_evidence_kinds=(
            "insecure_session_cookie",
            "session_cookie_reading",
        ),
    )
    script_readback = build_proof_plan(
        claim_class="weak_session",
        observed_evidence_kinds=(
            "insecure_session_cookie",
            "session_cookie_reading",
            "session_cookie_script_access",
        ),
    )
    login_only = build_proof_plan(
        claim_class="weak_session",
        observed_evidence_kinds=("credential_accepted", "authenticated_session"),
    )

    assert observations_only["claim_ready"] is False
    assert observations_only["one_of_evidence_kinds"] == [
        "session_cookie_script_access",
        "session_replay_success",
        "session_fixation_signal",
        "session_identifier_sequence_observation",
    ]
    assert script_readback["claim_ready"] is True
    assert login_only["claim_ready"] is False


def test_weak_session_accepts_a_verified_target_identifier_sequence() -> None:
    sequence = build_proof_plan(
        claim_class="weak_session",
        observed_evidence_kinds=("session_identifier_sequence_observation",),
    )
    landing_only = build_proof_plan(
        claim_class="weak_session",
        observed_evidence_kinds=("http_response",),
    )

    assert sequence["claim_ready"] is True
    assert sequence["satisfied_evidence_kinds"] == [
        "session_identifier_sequence_observation"
    ]
    assert landing_only["claim_ready"] is False


def test_unknown_mechanism_can_declare_its_own_contract() -> None:
    plan = build_proof_plan(
        claim_class="novel_workflow_confusion",
        observed_evidence_kinds=("custom_trace",),
        required_evidence_kinds=("custom_trace",),
    )

    assert plan["contract_origin"] == "model_declared"
    assert plan["claim_ready"] is True


def test_unknown_class_without_a_contract_is_not_claim_ready() -> None:
    plan = build_proof_plan(
        claim_class="novel_workflow_confusion",
        observed_evidence_kinds=("http_differential",),
    )

    assert plan["contract_origin"] == "unresolved"
    assert plan["claim_ready"] is False
    assert plan["next_action"] == "declare_proof_contract"
    assert "model_declared_proof_contract" in plan["missing_evidence"]


def test_opportunity_keeps_unready_mechanism_as_actionable_proof_work() -> None:
    opportunity = enrich_opportunity_with_proof_plan(
        {
            "opportunity_id": "evidence-opportunity-csp",
            "suggested_claim_classes": ["xss"],
            "fact_kinds": ["http_differential"],
        }
    )

    assert opportunity["claim_ready"] is False
    assert opportunity["claim_ready_classes"] == []
    assert opportunity["next_action"] == "continue_proof"
    assert opportunity["missing_proof_evidence"] == ["browser_execution"]


def test_opportunity_readiness_uses_only_the_refs_that_satisfy_the_plan() -> None:
    opportunity = enrich_opportunity_with_proof_plan(
        {
            "opportunity_id": "evidence-opportunity-xss",
            "suggested_claim_classes": ["xss"],
            "fact_kinds": ["browser_execution", "http_differential"],
            "evidence_refs": ["ev-reflect", "ev-browser"],
            "evidence_ref_fact_kinds": {
                "ev-reflect": ["http_differential"],
                "ev-browser": ["browser_execution"],
            },
        }
    )

    plan = opportunity["proof_plans"][0]
    assert opportunity["claim_ready"] is True
    assert plan["claim_ready_evidence_refs"] == ["ev-browser"]
    assert opportunity["claim_ready_evidence_refs"] == ["ev-browser"]


def test_claim_projection_blocks_unread_upload_artifact() -> None:
    opportunity = enrich_opportunity_with_proof_plan(
        {
            "opportunity_id": "evidence-opportunity-upload",
            "target": "http://target.test/upload",
            "method": "POST",
            "parameter": "uploaded",
            "suggested_claim_classes": ["file_upload"],
            "fact_kinds": [
                "upload_acceptance",
                "upload_readback",
                "state_change_readback",
            ],
            "evidence_refs": ["ev-upload"],
            "evidence_ref_fact_kinds": {
                "ev-upload": [
                    "upload_acceptance",
                    "upload_readback",
                    "state_change_readback",
                ]
            },
        },
        evidence_index={
            "ev-upload": {
                "evidence_id": "ev-upload",
                "artifact_uri": "artifacts/run/upload.json",
                "agent_read": False,
            }
        },
    )

    plan = opportunity["proof_plans"][0]
    projection = plan["claim_projection"]
    assert opportunity["claim_ready"] is False
    assert projection["can_submit_claim"] is False
    assert projection["unread_evidence_refs"] == ["ev-upload"]
    assert projection["next_action"] == "read_claim_evidence_artifact"
    assert plan["next_action"] == "read_claim_evidence_artifact"
    assert "read_claim_evidence_artifact" in plan["missing_evidence"]


def test_claim_projection_allows_upload_after_artifact_read() -> None:
    opportunity = enrich_opportunity_with_proof_plan(
        {
            "opportunity_id": "evidence-opportunity-upload-read",
            "target": "http://target.test/upload",
            "method": "POST",
            "parameter": "uploaded",
            "suggested_claim_classes": ["file_upload"],
            "fact_kinds": [
                "upload_acceptance",
                "upload_readback",
                "state_change_readback",
            ],
            "evidence_refs": ["ev-upload"],
            "evidence_ref_fact_kinds": {
                "ev-upload": [
                    "upload_acceptance",
                    "upload_readback",
                    "state_change_readback",
                ]
            },
        },
        evidence_index={
            "ev-upload": {
                "evidence_id": "ev-upload",
                "artifact_uri": "artifacts/run/upload.json",
                "agent_read": True,
            }
        },
    )

    plan = opportunity["proof_plans"][0]
    assert opportunity["claim_ready"] is True
    assert plan["claim_projection"]["can_submit_claim"] is True
    assert plan["claim_projection"]["next_action"] == (
        "submit_evidence_backed_claim"
    )


def test_differential_readiness_keeps_control_and_payload_refs_atomic() -> None:
    opportunity = enrich_opportunity_with_proof_plan(
        {
            "opportunity_id": "evidence-opportunity-sqli",
            "suggested_claim_classes": ["sqli"],
            "fact_kinds": ["http_differential"],
            "evidence_refs": ["ev-control", "ev-payload"],
            "evidence_atom_groups": [
                {
                    "kind": "http_differential",
                    "evidence_refs": ["ev-control", "ev-payload"],
                }
            ],
        }
    )

    plan = opportunity["proof_plans"][0]
    assert plan["claim_ready"] is True
    assert plan["claim_ready_evidence_refs"] == ["ev-control", "ev-payload"]


def test_union_metadata_cannot_hide_a_missing_atomic_evidence_kind() -> None:
    opportunity = enrich_opportunity_with_proof_plan(
        {
            "opportunity_id": "evidence-opportunity-stale-union",
            "suggested_claim_classes": ["xss"],
            "fact_kinds": ["browser_execution", "http_differential"],
            "evidence_refs": ["ev-reflect"],
            "evidence_atom_groups": [
                {
                    "kind": "http_differential",
                    "evidence_refs": ["ev-reflect"],
                }
            ],
        }
    )

    plan = opportunity["proof_plans"][0]
    assert plan["claim_ready"] is False
    assert plan["missing_evidence"] == ["browser_execution"]
    assert plan["satisfied_evidence_kinds"] == []


def test_unclassified_opportunity_requires_a_model_owned_mechanism() -> None:
    opportunity = enrich_opportunity_with_proof_plan(
        {
            "opportunity_id": "evidence-opportunity-unknown",
            "suggested_claim_classes": [],
            "fact_kinds": ["http_differential"],
        }
    )

    assert opportunity["claim_ready"] is False
    assert opportunity["proof_plans"] == []
    assert opportunity["next_action"] == "declare_falsifiable_mechanism"


def test_transaction_and_resource_selectors_have_explicit_sequences() -> None:
    csrf = enrich_opportunity_with_proof_plan(
        {
            "target": "http://target.test/account/password",
            "method": "POST",
            "parameter": "password_new",
            "suggested_claim_classes": ["csrf"],
            "fact_kinds": [],
        }
    )
    traversal = enrich_opportunity_with_proof_plan(
        {
            "target": "http://target.test/view_source.php",
            "method": "GET",
            "parameter": "id",
            "suggested_claim_classes": ["path_traversal"],
            "fact_kinds": [],
        }
    )
    weak = enrich_opportunity_with_proof_plan(
        {
            "target": "http://target.test/",
            "method": "GET",
            "parameter": "",
            "suggested_claim_classes": ["weak_session"],
            "fact_kinds": ["insecure_session_cookie"],
        }
    )
    reflected_xss = enrich_opportunity_with_proof_plan(
        {
            "target": "http://target.test/search",
            "method": "GET",
            "parameter": "q",
            "suggested_claim_classes": ["xss"],
            "fact_kinds": ["http_differential"],
        }
    )
    stored_xss = enrich_opportunity_with_proof_plan(
        {
            "target": "http://target.test/guestbook",
            "method": "POST",
            "parameter": "message",
            "suggested_claim_classes": ["xss"],
            "fact_kinds": ["state_change_readback"],
        }
    )
    post_reflected_xss = enrich_opportunity_with_proof_plan(
        {
            "target": "http://target.test/csp",
            "method": "POST",
            "parameter": "include",
            "suggested_claim_classes": ["xss"],
            "fact_kinds": ["http_differential"],
        }
    )

    assert [row["step"] for row in csrf["proof_plans"][0]["required_sequence"]] == [
        "baseline_readback",
        "ambient_cross_site_context",
        "tokenless_change",
        "post_change_readback",
        "rollback",
        "post_rollback_readback",
    ]
    assert [row["step"] for row in traversal["proof_plans"][0]["required_sequence"]] == [
        "control_selector",
        "traversal_selector",
        "file_readback",
        "cleanup_if_written",
    ]
    assert [row["step"] for row in weak["proof_plans"][0]["required_sequence"]] == [
        "cookie_scope_readback",
        "script_or_replay_effect",
        "impact_boundary",
    ]
    assert [
        row["step"] for row in reflected_xss["proof_plans"][0]["required_sequence"]
    ] == [
        "control_observation",
        "payload_response",
        "browser_execution_at_sink",
    ]
    assert [row["step"] for row in stored_xss["proof_plans"][0]["required_sequence"]] == [
        "baseline_state_control",
        "stored_payload_write",
        "browser_execution_at_sink",
        "cleanup_or_restore",
        "post_cleanup_absence",
    ]
    assert [
        row["step"]
        for row in post_reflected_xss["proof_plans"][0]["required_sequence"]
    ] == [
        "control_observation",
        "payload_request_response",
        "independent_readback_if_state_changed",
        "browser_execution_at_sink",
        "cleanup_if_persisted",
        "post_cleanup_absence_if_persisted",
    ]
    assert post_reflected_xss["proof_plans"][0]["browser_action_template"] == {
        "parameter_selector": '[name="include"]',
        "submit_selector": (
            "form input[type='submit'], form button[type='submit'], "
            "form button:has-text('Include'), form button:has-text('Submit'), "
            "form button"
        ),
        "required_action_kinds": ["fill", "click", "expect"],
        "instruction": (
            "Submit the observed form in Chromium with the model-chosen "
                "marker payload, then submit an explicit expect action whose script "
                "names the same quoted marker and proves target-triggered execution. "
                "A GET navigation containing the parameter does not exercise a POST sink."
        ),
    }


def test_unauthenticated_disclosure_projection_prefers_anonymous_evidence() -> None:
    opportunity = enrich_opportunity_with_proof_plan(
        {
            "opportunity_id": "setup-surface",
            "target": "http://target.test/setup.php",
            "method": "GET",
            "parameter": "",
            "fact_kinds": ["setup-surface-exposure"],
            "evidence_refs": ["ev-credentialed", "ev-anonymous"],
            "evidence_ref_fact_kinds": {
                "ev-credentialed": ["setup-surface-exposure"],
                "ev-anonymous": ["setup-surface-exposure"],
            },
            "evidence_ref_auth_modes": {
                "ev-credentialed": ["credentialed_request"],
                "ev-anonymous": ["anonymous"],
            },
            "suggested_claim_classes": ["info_disclosure"],
        }
    )

    plan = opportunity["proof_plans"][0]
    assert plan["claim_ready"] is True
    assert plan["preferred_auth_modes"] == [
        "anonymous",
        "unauthenticated",
        "no_auth",
        "none",
    ]
    assert plan["claim_ready_evidence_refs"] == ["ev-anonymous"]
