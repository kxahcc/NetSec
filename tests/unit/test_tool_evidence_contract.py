from __future__ import annotations

import sys
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_coverage_contract import proof_lane_contract  # noqa: E402
from netsec_agent_framework.tool_evidence_contract import (  # noqa: E402
    normalize_tool_typed_evidence_facts,
)


def _facts(
    tool_id: str,
    payload: dict,
    *,
    arguments: dict | None = None,
    target_binding: dict | None = None,
    tool_status: str = "",
) -> tuple[dict, ...]:
    return normalize_tool_typed_evidence_facts(
        tool_id=tool_id,
        payload=payload,
        request_arguments=arguments or {"url": "https://target.test/item?id=1"},
        evidence_refs=["ev-contract"],
        target_binding=target_binding or {},
        tool_status=tool_status,
    )


def test_browser_and_login_payloads_become_typed_effect_facts() -> None:
    browser = _facts("browser_verify", {"execution_observed": True})
    login = _facts(
        "web_login_form",
        {"outcome": "established", "session_id": "session-42"},
        arguments={"target": "https://target.test/login"},
    )

    assert {row["kind"] for row in browser} == {"browser_execution"}
    assert {row["kind"] for row in login} == {
        "credential_accepted",
        "authenticated_session",
    }
    assert all(row["resource_kind"] == "session" for row in login)


def test_browser_script_cookie_readback_becomes_session_effect_fact() -> None:
    browser = _facts(
        "browser_verify",
        {
            "session_cookie_script_access": True,
            "session_cookie_script_names": ["PHPSESSID"],
        },
    )

    assert {row["kind"] for row in browser} == {
        "session_cookie_script_access"
    }
    assert browser[0]["resource_kind"] == "session"
    assert "PHPSESSID" in browser[0]["summary"]


def test_content_security_policy_observation_is_preserved_for_proof() -> None:
    facts = _facts(
        "curl_http_probe",
        {
            "response_preview": (
                "HTTP/1.1 200 OK\r\n"
                "Content-Security-Policy: script-src 'self' https://helper.test\r\n\r\n"
                '<form method="post"><input name="include"></form>'
            )
        },
    )

    assert {row["kind"] for row in facts} == {"csp_policy_observation"}


def test_verified_session_identifier_sequence_becomes_weakness_fact() -> None:
    sequence = _facts(
        "http_replay_workflow",
        {
            "session_identifier_sequence": ["4100", "4101", "4102"],
            "session_identifier_sequence_verified": True,
        },
    )
    random_values = _facts(
        "http_replay_workflow",
        {"session_identifier_sequence": ["a91fd2", "2b8ae1"]},
    )

    assert {row["kind"] for row in sequence} == {
        "session_identifier_sequence_observation"
    }
    assert sequence[0]["resource_kind"] == "session"
    assert not any(
        row["kind"] == "session_identifier_sequence_observation"
        for row in random_values
    )


def test_transaction_and_differential_tools_emit_their_structural_evidence() -> None:
    transaction = _facts(
        "http_state_change_workflow",
        {
            "change_verified": True,
            "post_change_readback_verified": True,
            "rollback_verified": True,
            "cross_site_verified": True,
        },
        arguments={"change": {"url": "https://target.test/settings"}},
    )
    intruder = _facts(
        "http_intruder",
        {
            "matched_count": 1,
            "attempted_count": 6,
            "throttle_observed": False,
        },
        arguments={
            "url": "https://target.test/login",
            "insertion_point": "body_form:password",
        },
    )
    replay = _facts("http_replay_workflow", {"evidence_ready": True})

    assert {"state_change_readback", "csrf_state_change"} <= {
        row["kind"] for row in transaction
    }
    assert {
        "http_differential",
        "bounded_repetition_observation",
        "rate_limit_absence",
        "credential_validity_oracle",
    } <= {row["kind"] for row in intruder}
    assert replay[0]["kind"] == "http_differential"


def test_intruder_all_matched_does_not_emit_a_credential_oracle() -> None:
    facts = _facts(
        "http_intruder",
        {
            "attempted_count": 6,
            "matched_count": 6,
            "evidence_ready": False,
            "throttle_observed": False,
        },
        arguments={
            "url": "https://target.test/login",
            "insertion_point": "form:password",
        },
    )

    kinds = {row["kind"] for row in facts}
    assert "http_differential" not in kinds
    assert "credential_validity_oracle" not in kinds
    assert "bounded_repetition_observation" in kinds


def test_intruder_throttle_blocks_credential_oracle_and_absence_claim() -> None:
    facts = _facts(
        "http_intruder",
        {
            "attempted_count": 6,
            "matched_count": 5,
            "evidence_ready": True,
            "throttle_observed": True,
        },
        arguments={
            "url": "https://target.test/login",
            "insertion_point": "form:password",
        },
    )

    kinds = {row["kind"] for row in facts}
    assert "bounded_repetition_observation" in kinds
    assert "rate_limit_absence" not in kinds
    assert "credential_validity_oracle" not in kinds


def test_intruder_known_valid_control_emits_credential_accepted() -> None:
    facts = _facts(
        "http_intruder",
        {
            "attempted_count": 6,
            "matched_count": 1,
            "evidence_ready": True,
            "throttle_observed": False,
            "known_valid_payload_matched": True,
        },
        arguments={
            "url": "https://target.test/login",
            "insertion_point": "form:password",
        },
    )

    kinds = {row["kind"] for row in facts}
    assert {
        "credential_accepted",
        "credential_validity_oracle",
        "bounded_repetition_observation",
        "rate_limit_absence",
    } <= kinds


def test_http_headers_with_zero_body_do_not_become_content_readback() -> None:
    facts = _facts(
        "curl_http_probe",
        {
            "response_preview": (
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0"
                "\r\n\r\n"
            )
        },
        arguments={"url": "https://target.test/config/config.inc.php/path-info"},
    )

    assert not any(row["kind"] == "content_readback" for row in facts)


def test_transaction_effect_probe_emits_browser_execution_at_the_observed_sink() -> None:
    transaction = _facts(
        "http_state_change_workflow",
        {
            "change_verified": True,
            "post_change_readback_verified": True,
            "rollback_verified": True,
            "effect_probe_verified": True,
            "effect_probe": {
                "tool_id": "browser_verify",
                "verified": True,
                "arguments": {"url": "https://target.test/guestbook"},
                "payload": {"execution_observed": True},
            },
        },
        arguments={"change": {"url": "https://target.test/guestbook"}},
    )

    rows = {row["kind"]: row for row in transaction}
    assert {"state_change_readback", "browser_execution"} <= set(rows)
    assert rows["browser_execution"]["target"] == "https://target.test/guestbook"


def test_tokenless_state_change_is_not_csrf_without_cross_site_proof() -> None:
    transaction = _facts(
        "http_state_change_workflow",
        {
            "change_verified": True,
            "post_change_readback_verified": True,
            "rollback_verified": True,
        },
        arguments={"change": {"url": "https://target.test/settings"}},
    )

    kinds = {row["kind"] for row in transaction}
    assert "state_change_readback" in kinds
    assert "csrf_state_change" not in kinds


def test_cve_and_callback_tools_emit_cross_domain_resource_facts() -> None:
    cve = _facts(
        "cve_lookup",
        {"component": "cache-client", "version": "2.1", "count": 2},
        arguments={"target": "https://target.test/"},
    )
    callback = _facts(
        "interaction_poll",
        {"token": "callback-token", "records": [{"method": "GET"}]},
        arguments={"token": "callback-token"},
    )

    assert cve[0]["kind"] == "version_to_vulnerability"
    assert cve[0]["resource_kind"] == "dependency"
    assert callback[0]["kind"] == "callback_received"
    assert callback[0]["resource_kind"] == "callback"


def test_resource_read_and_file_like_http_response_emit_content_readback() -> None:
    artifact = _facts(
        "resource_read",
        {
            "type": "resource_read_result",
            "resource": {
                "uri": "artifacts/runs/sample/evidence/1.txt",
                "mimeType": "text/plain",
                "text": "CMDI_MARK_7c4a\nuid=33(www-data)\n",
            },
        },
        arguments={"uri": "artifacts/runs/sample/evidence/1.txt"},
        target_binding={"url": "https://target.test/exec"},
        tool_status="success",
    )
    config = _facts(
        "curl_http_probe",
        {
            "status": "success",
            "body": "$_DVWA['db_user'] = 'app';\n$_DVWA['db_password'] = 'test';",
        },
        arguments={"url": "https://target.test/config/config.inc.php.bak"},
        target_binding={"url": "https://target.test/config/config.inc.php.bak"},
    )

    assert artifact[0]["kind"] == "content_readback"
    assert artifact[0]["target"] == "https://target.test/exec"
    assert artifact[0]["resource_kind"] == "file"
    assert config[0]["kind"] == "content_readback"
    assert config[0]["target"].endswith("/config/config.inc.php.bak")


def test_tool_normalizer_never_invents_facts_without_evidence_or_structure() -> None:
    assert (
        normalize_tool_typed_evidence_facts(
            tool_id="browser_verify",
            payload={"execution_observed": True},
            request_arguments={"url": "https://target.test/"},
            evidence_refs=(),
        )
        == ()
    )
    assert _facts("curl_http_probe", {"body": "ordinary response"}) == ()


def test_every_proof_contract_candidate_tool_is_registered() -> None:
    registry = yaml.safe_load(
        (ROOT / "configs" / "shared" / "tool-registry.yaml").read_text(encoding="utf-8")
    )
    registered = {str(row["id"]) for row in registry["tools"]}
    registered.update(
        {"tool_search", "tool_detail", "resource_read", "prompt_get", "online_search", "tool_call"}
    )
    contracts = [
        proof_lane_contract(claim_class)
        for claim_class in (
            "xss",
            "file_upload",
            "csrf",
            "sqli",
            "command_injection",
            "path_traversal",
            "auth",
            "default_credentials",
            "brute_force",
            "ssrf",
            "ssti",
            "access_control",
            "session_fixation",
            "weak_session",
            "open_redirect",
        )
    ]
    contracts.extend(
        proof_lane_contract("novel_effect", effect_kind=effect_kind)
        for effect_kind in (
            "data_access",
            "execution",
            "client_execution",
            "state_change",
            "authentication",
            "authorization",
            "disclosure",
            "redirection",
            "server_side_request",
            "dependency_compromise",
            "race_condition",
            "parser_confusion",
        )
    )
    candidates = {
        str(tool_id)
        for contract in contracts
        for tool_id in contract["candidate_tools"]
    }

    assert candidates <= registered, sorted(candidates - registered)


def test_class_compatibility_constraints_are_additive_not_weakened() -> None:
    upload = proof_lane_contract("file_upload")
    dependency = proof_lane_contract(
        "novel_dependency_effect",
        effect_kind="dependency_compromise",
    )

    assert {"upload_acceptance", "upload_readback"} <= set(
        upload["required_evidence_kinds"]
    )
    assert dependency["required_evidence_kinds"] == ["version_to_vulnerability"]
    assert "dependency_effect" in dependency["one_of_evidence_kinds"]
