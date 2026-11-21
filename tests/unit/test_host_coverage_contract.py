from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_coverage_contract import (  # noqa: E402
    infer_mechanism_requirements,
    proof_lane_contract,
)


def _classes(rows):
    return {row["class"] for row in rows}


def test_file_input_infers_upload_without_a_fixed_class_matrix() -> None:
    rows = infer_mechanism_requirements(
        (
            {
                "endpoint": "http://target.test/account",
                "method": "POST",
                "location": "multipart",
                "name": "avatar",
                "declared_type": "file",
            },
        )
    )

    assert _classes(rows) == {"file_upload"}
    assert rows[0]["class_basis"] == "surface_semantics"
    assert "readback" in rows[0]["evidence_shape"]


def test_textarea_infers_xss_and_password_change_infers_csrf() -> None:
    rows = infer_mechanism_requirements(
        (
            {
                "endpoint": "http://target.test/guestbook",
                "method": "POST",
                "location": "body_form",
                "name": "message",
                "declared_type": "textarea",
            },
            {
                "endpoint": "http://target.test/profile/password",
                "method": "POST",
                "location": "body_form",
                "name": "password_new",
                "declared_type": "password",
            },
        )
    )

    assert _classes(rows) == {"csrf", "xss"}


def test_username_password_pair_infers_the_session_aware_auth_lane() -> None:
    rows = infer_mechanism_requirements(
        (
            {
                "endpoint": "http://target.test/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "username",
                "declared_type": "text",
            },
            {
                "endpoint": "http://target.test/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "password",
                "declared_type": "password",
            },
        )
    )

    auth = next(row for row in rows if row["class"] == "auth")
    assert auth["unit"]["name"] == "username"
    assert "session-aware" in auth["why"]


def test_path_redirect_sql_and_command_names_create_targeted_candidates() -> None:
    rows = infer_mechanism_requirements(
        (
            {"endpoint": "http://target.test/show", "method": "GET", "location": "query", "name": "page"},
            {"endpoint": "http://target.test/go", "method": "GET", "location": "query", "name": "next"},
            {"endpoint": "http://target.test/items", "method": "GET", "location": "query", "name": "id"},
            {"endpoint": "http://target.test/ping", "method": "POST", "location": "body_form", "name": "host"},
        )
    )

    assert _classes(rows) == {
        "path_traversal",
        "open_redirect",
        "ssrf",
        "sqli",
        "command_injection",
    }


def test_context_only_controls_do_not_create_mechanism_debt() -> None:
    rows = infer_mechanism_requirements(
        (
            {
                "endpoint": "http://target.test/form",
                "method": "POST",
                "location": "body_form",
                "name": "csrf_token",
                "declared_type": "hidden",
                "is_token": True,
            },
            {
                "endpoint": "http://target.test/form",
                "method": "POST",
                "location": "body_form",
                "name": "submit",
                "declared_type": "submit",
            },
        )
    )

    assert rows == []


def test_documentation_selectors_do_not_create_false_sql_debt_but_require_path_review() -> None:
    rows = infer_mechanism_requirements(
        (
            {
                "endpoint": "http://target.test/vulnerabilities/view_help.php",
                "method": "GET",
                "location": "query",
                "name": "id",
                "sample": "javascript",
            },
            {
                "endpoint": "http://target.test/vulnerabilities/view_source.php",
                "method": "GET",
                "location": "query",
                "name": "id",
                "sample": "index",
            },
        )
    )

    assert {row["class"] for row in rows} == {"path_traversal"}
    assert {row["unit"]["endpoint"] for row in rows} == {
        "http://target.test/vulnerabilities/view_help.php",
        "http://target.test/vulnerabilities/view_source.php",
    }


def test_observed_script_and_csp_surfaces_infer_browser_xss_without_lfi_debt() -> None:
    rows = infer_mechanism_requirements(
        (
            {
                "endpoint": "http://target.test/vulnerabilities/csp",
                "method": "POST",
                "location": "body_form",
                "name": "include",
                "declared_type": "text",
            },
            {
                "endpoint": "http://target.test/vulnerabilities/xss_s",
                "method": "POST",
                "location": "body_form",
                "name": "mtxMessage",
                "declared_type": "textarea",
            },
        )
    )

    assert _classes(rows) == {"xss"}
    assert all(row["evidence_shape"].startswith("browser execution") for row in rows)


def test_semantics_cover_identity_template_ssrf_and_session_channels() -> None:
    rows = infer_mechanism_requirements(
        (
            {
                "endpoint": "http://target.test/account",
                "method": "GET",
                "location": "query",
                "name": "account_id",
            },
            {
                "endpoint": "http://target.test/render",
                "method": "POST",
                "location": "body_form",
                "name": "template",
            },
            {
                "endpoint": "http://target.test/fetch",
                "method": "POST",
                "location": "body_form",
                "name": "callback",
            },
            {
                "endpoint": "http://target.test/dashboard",
                "method": "GET",
                "location": "cookie",
                "name": "session_id",
            },
        )
    )

    assert _classes(rows) == {
        "access_control",
        "path_traversal",
        "ssti",
        "open_redirect",
        "ssrf",
        "session_fixation",
    }


def test_xss_lane_requires_browser_execution_and_upload_requires_restoration() -> None:
    xss = proof_lane_contract("stored_xss")
    upload = proof_lane_contract("unrestricted_file_upload")

    assert xss["class"] == "xss"
    assert xss["browser_execution_required"] is True
    assert "browser_verify" in xss["candidate_tools"]
    assert upload["class"] == "file_upload"
    assert upload["verified_change_readback_rollback_required"] is True
    assert upload["candidate_tools"][0] == "http_state_change_workflow"


def test_identity_and_session_lanes_name_their_effect_and_tools() -> None:
    access = proof_lane_contract("access_control")
    weak = proof_lane_contract("weak_session")

    assert "differential" in access["evidence_shape"]
    assert "http_replay_workflow" in access["candidate_tools"]
    assert "accepted" in weak["evidence_shape"]
    assert "browser_verify" in weak["candidate_tools"]
    assert "session_cookie_script_access" in weak["one_of_evidence_kinds"]


def test_direct_disclosure_evidence_is_not_forced_through_a_differential() -> None:
    disclosure = proof_lane_contract("info_disclosure")

    assert "directory-listing" in disclosure["one_of_evidence_kinds"]
    assert "setup-surface-exposure" in disclosure["one_of_evidence_kinds"]


def test_cookie_attribute_context_does_not_self_authorize_a_weak_session_claim() -> None:
    weak = proof_lane_contract("weak_session", effect_kind="disclosure")

    assert "insecure_session_cookie" not in weak["one_of_evidence_kinds"]
    assert "session_cookie_reading" not in weak["one_of_evidence_kinds"]
    assert "session_cookie_script_access" in weak["one_of_evidence_kinds"]
    assert "session_replay_success" in weak["one_of_evidence_kinds"]


def test_command_injection_lane_names_registered_differential_tools() -> None:
    command = proof_lane_contract("command_injection")

    assert command["candidate_tools"][0] == "http_intruder"
    assert "http_replay_workflow" in command["candidate_tools"]
    assert "curl_http_probe" in command["candidate_tools"]


def test_boolean_sqli_differential_matches_the_declared_evidence_shape() -> None:
    sqli = proof_lane_contract("sqli")

    assert "http_differential" in sqli["one_of_evidence_kinds"]
    assert "response difference" in sqli["evidence_shape"]


def test_diagnostic_surface_is_a_valid_info_disclosure_effect() -> None:
    disclosure = proof_lane_contract("info_disclosure")

    assert "diagnostic-surface-exposure" in disclosure["one_of_evidence_kinds"]


def test_path_traversal_lane_rejects_reflection_only_differential() -> None:
    traversal = proof_lane_contract("path_traversal")

    assert traversal["one_of_evidence_kinds"] == [
        "file_readback",
        "content_readback",
    ]
    assert "http_differential" not in traversal["one_of_evidence_kinds"]


def test_unknown_mechanism_can_declare_a_generic_effect_contract() -> None:
    contract = proof_lane_contract(
        "novel_workflow_confusion",
        required_evidence_kinds=("state_change_readback_rollback",),
        one_of_evidence_kinds=("callback", "http_differential"),
        evidence_shape="a target-specific workflow effect with independent readback",
    )

    assert contract["contract_origin"] == "model_declared"
    assert contract["required_evidence_kinds"] == [
        "state_change_readback_rollback"
    ]
    assert contract["one_of_evidence_kinds"] == ["callback", "http_differential"]
    assert contract["evidence_shape"].startswith("a target-specific")
    assert contract["candidate_tools"] == []


def test_effect_archetype_is_authoritative_over_the_claim_class() -> None:
    contract = proof_lane_contract("xss", effect_kind="state_change")

    assert contract["contract_origin"] == "effect_default"
    assert contract["effect_kind"] == "state_change"
    assert contract["browser_execution_required"] is False
    assert "csrf_state_change" in contract["one_of_evidence_kinds"]
    assert "browser_execution" not in contract["required_evidence_kinds"]


def test_effect_registry_covers_cross_domain_mechanisms_without_new_classes() -> None:
    dependency = proof_lane_contract(
        "novel_update_workflow",
        effect_kind="dependency_compromise",
    )
    race = proof_lane_contract(
        "novel_workflow_race",
        effect_kind="race_condition",
    )

    assert dependency["contract_origin"] == "effect_default"
    assert "dependency_effect" in dependency["one_of_evidence_kinds"]
    assert race["contract_origin"] == "effect_default"
    assert "race_observation" in race["one_of_evidence_kinds"]


def test_model_declared_evidence_cannot_weaken_an_effect_invariant() -> None:
    contract = proof_lane_contract(
        "novel_client_effect",
        effect_kind="client_execution",
        required_evidence_kinds=("custom_render_trace",),
    )

    assert contract["contract_origin"] == "model_declared"
    assert contract["required_evidence_kinds"] == [
        "browser_execution",
        "custom_render_trace",
    ]


def test_unknown_effect_without_declared_evidence_is_explicitly_unresolved() -> None:
    contract = proof_lane_contract(
        "novel_future_protocol_behavior",
        effect_kind="future_protocol_effect",
    )

    assert contract["contract_origin"] == "unresolved"
    assert contract["effect_kind"] == "future_protocol_effect"
    assert contract["required_evidence_kinds"] == []
    assert contract["one_of_evidence_kinds"] == []
