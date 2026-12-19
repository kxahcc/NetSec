"""Authentication must be handed to proof tools, not rediscovered blindly."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import _node_output_contract  # noqa: E402
from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    _apply_browser_session_to_tool_call,
    _browser_session_cookie_for_target,
    _contract_retry_plan,
    _recovery_claim_turn_cap,
    _TaskToolRuntime,
    _unwrap_nested_resource_read,
)
from netsec_legacy_v2_runtime.runner_tool_mixins import _BrowserSessionToolMixin  # noqa: E402


def test_command_primitive_contract_tells_the_model_to_reuse_sessions() -> None:
    contract = _node_output_contract(
        envelope={"node_id": "command_primitive_verification"},
        task={"worker_kind": "host_pentest", "metadata": {}},
    )
    text = json.dumps(contract, ensure_ascii=False)

    assert "live session-aware capabilities" in text
    assert "do not repeat login or reconstruct cookies manually" in text
    assert "generic shell" in text


def test_l3_contract_does_not_demand_rereading_current_task_evidence() -> None:
    contract = _node_output_contract(
        envelope={"node_id": "l3_safe_validation"},
        task={"worker_kind": "host_pentest", "metadata": {}},
    )
    text = json.dumps(contract, ensure_ascii=False)

    assert "Evidence produced by a tool call in this task is already opened" in text
    assert "resource_read only for prior/input evidence" in text
    assert "Never read a login artifact to extract a cookie" in text


def test_l3_shell_calls_are_blocked_in_favor_of_session_aware_tools() -> None:
    runtime = _TaskToolRuntime.__new__(_TaskToolRuntime)
    runtime.task = {"metadata": {"target_phase": "l3_safe_validation"}}

    assert runtime._l3_shell_tool_forbidden("kali_bash_exec", {"command": "curl http://target.test/"}) is True
    assert runtime._l3_shell_tool_forbidden("curl_http_probe", {"url": "http://target.test/"}) is False


def test_model_spawned_l3_validator_shell_calls_are_blocked_too() -> None:
    runtime = _TaskToolRuntime.__new__(_TaskToolRuntime)
    runtime.task = {
        "worker_kind": "safe_validation",
        "metadata": {"source": "agent_spawn", "target_phase": "l3_safe_validation"},
    }

    assert runtime._l3_shell_tool_forbidden("kali_bash_exec", {"command": "curl http://target.test/"}) is True


def test_l3_cannot_repeat_login_after_a_credential_session_exists() -> None:
    runtime = _TaskToolRuntime.__new__(_TaskToolRuntime)
    runtime.task = {"metadata": {"target_phase": "l3_safe_validation"}}
    runtime.envelope = {
        "context_refs": {
            "state_refs": {"credential_accepted_refs": ["ev_login"]},
        },
    }

    assert runtime._l3_shell_tool_forbidden("web_login_form", {"target": "http://target.test/login"}) is True
    assert runtime._l3_shell_tool_forbidden(
        "web_login_form",
        {
            "target": "http://target.test/login",
            "force_new_login": True,
        },
    ) is False
    assert runtime._l3_shell_tool_forbidden(
        "web_login_form",
        {
            "target": "http://target.test/login",
            "force_new_login": "false",
        },
    ) is True

    runtime.envelope = {"context_refs": {"state_refs": {}}}
    assert runtime._l3_shell_tool_forbidden("web_login_form", {"target": "http://target.test/login"}) is False


def test_command_primitive_cannot_repeat_login_after_a_credential_session_exists() -> None:
    runtime = _TaskToolRuntime.__new__(_TaskToolRuntime)
    runtime.task = {"metadata": {"target_phase": "command_primitive_verification"}}
    runtime.envelope = {
        "context_refs": {
            "state_refs": {"credential_accepted_refs": ["ev_login"]},
        },
    }

    assert runtime._l3_shell_tool_forbidden("web_login_form", {"target": "http://target.test/login"}) is True


def test_l3_cannot_repeat_login_when_a_browser_session_exists() -> None:
    runtime = _TaskToolRuntime.__new__(_TaskToolRuntime)
    runtime.task = {"metadata": {"target_phase": "l3_safe_validation"}}
    runtime.envelope = {"context_refs": {"state_refs": {}}}
    sessions = [
        {
            "session_id": "browser-session-1",
            "target": "http://target.test/login.php",
            "created_at": "2026-01-01T00:00:00Z",
            "cookies": {"PHPSESSID": "session-value"},
        }
    ]

    assert runtime._l3_shell_tool_forbidden(
        "web_login_form",
        {"target": "http://target.test/login.php"},
        browser_sessions=sessions,
    ) is True


def test_model_spawned_l3_subagent_cannot_bypass_session_aware_http_tools() -> None:
    runtime = _TaskToolRuntime.__new__(_TaskToolRuntime)
    runtime.task = {
        "worker_kind": "safe_validation",
        "metadata": {
            "source": "agent_spawn",
            "spawn_reason": "model_delegation",
            "target_phase": "l3_safe_validation",
        },
    }
    runtime.envelope = {}

    assert runtime._l3_shell_tool_forbidden("kali_bash_exec", {"command": "curl http://target.test/"}) is True


def test_final_contract_segments_cannot_execute_tools() -> None:
    runtime = _TaskToolRuntime.__new__(_TaskToolRuntime)
    runtime.task = {"metadata": {"tool_budget_exhausted_force_final": True}}
    assert runtime._final_contract_tool_forbidden() is True

    runtime.task = {
        "metadata": {
            "tool_budget_exhausted_force_final": True,
            "contract_repair_allow_tools": True,
        }
    }
    assert runtime._final_contract_tool_forbidden() is True


    runtime.task = {
        "metadata": {
            "contract_repair_only": True,
            "contract_repair_allow_tools": True,
        }
    }
    assert runtime._final_contract_tool_forbidden() is False

    runtime.task = {
        "metadata": {
            "tool_budget_exhausted_force_final": True,
            "node_budget_recovery": True,
            "target_phase": "l3_safe_validation",
            "target_phase_model_call_count": {"l3_safe_validation": 8},
            "node_budget_recovery_baseline_call_count": 6,
        }
    }
    assert runtime._final_contract_tool_forbidden() is False

    runtime.task = {
        "metadata": {
            "tool_budget_exhausted_force_final": True,
            "node_budget_recovery": True,
            "target_phase": "l3_safe_validation",
            "target_phase_model_call_count": {"l3_safe_validation": 10},
            "node_budget_recovery_baseline_call_count": 7,
        }
    }
    assert runtime._final_contract_tool_forbidden() is True


def test_node_budget_recovery_claims_have_a_three_turn_cap() -> None:
    assert _recovery_claim_turn_cap({"node_budget_recovery": True}, 16) == 3
    assert _recovery_claim_turn_cap({"node_budget_recovery": False}, 16) == 16


def test_proof_identity_retry_names_the_exact_missing_fields() -> None:
    class Config:
        max_total_turns_per_task = 48

    plan = _contract_retry_plan(
        {
            "status": "deferred",
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": ("proof_identity_invalid:command_primitive:cmdi",),
                "proof_identity_problems": [
                    {
                        "ref": "command_primitive:cmdi",
                        "missing": ["proof_class", "proof_method", "proof_parameter"],
                    }
                ],
            },
        },
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=Config(),
    )

    assert plan is not None
    assert "command_primitive:cmdi: missing proof_class, proof_method, proof_parameter" in plan["correction"]
    assert "id, channel_ref, class, endpoint or url, method, parameter, and evidence_ref" in plan["correction"]


def test_web_login_success_names_the_reuse_path() -> None:
    captured: dict[str, Any] = {}

    class Client:
        @staticmethod
        def post_json(path: str, payload: dict[str, Any]) -> dict[str, Any]:
            return {
                "outcome": "established",
                "reason": "session recorded",
                "session_id": "browser-session-1",
                "cookie_names": ("PHPSESSID", "security"),
                "post_login_url": "http://target.test/index.php",
                "observations": {},
            }

    class Mixer(_BrowserSessionToolMixin):
        envelope = {"response_language": "en-US"}
        client = Client()
        config = SimpleNamespace(
            engagement_id="eng-session-handoff",
            actor_id="agent_worker",
        )

        def _synthetic_result(self, **kwargs: Any) -> dict[str, Any]:
            captured.update(kwargs)
            return {"ok": True}

    Mixer()._call_browser_session_tool(
        "web_login_form",
        {
            "target": "http://target.test/login.php",
            "username": "admin",
            "password": "secret",
            "force_new_login": "false",
        },
    )

    assert "browser_session_list" in captured["summary"]
    assert "do not repeat the form login" in captured["summary"]
    assert "copy the session id into" in captured["summary"]


def test_web_login_is_blocked_when_a_target_session_exists() -> None:
    captured: dict[str, Any] = {}

    class Client:
        @staticmethod
        def get_json(path: str) -> dict[str, Any]:
            return {
                "sessions": [
                    {
                        "session_id": "browser-session-1",
                        "target": "http://target.test",
                        "cookies": {"PHPSESSID": "session-value"},
                        "authenticated": True,
                        "last_verified_at": datetime.now(timezone.utc).isoformat(),
                    }
                ]
            }

        @staticmethod
        def post_json(path: str, payload: dict[str, Any]) -> dict[str, Any]:
            raise AssertionError("web_login_form must not run when a target session exists")

    class Mixer(_BrowserSessionToolMixin):
        envelope = {"response_language": "en-US"}
        client = Client()
        config = SimpleNamespace(
            engagement_id="eng-session-handoff",
            actor_id="agent_worker",
        )

        def _synthetic_result(self, **kwargs: Any) -> dict[str, Any]:
            captured.update(kwargs)
            return {"ok": True}

    Mixer()._call_browser_session_tool(
        "web_login_form",
        {
            "target": "http://target.test/login.php",
            "username": "admin",
            "password": "secret",
            "force_new_login": "false",
        },
    )

    assert captured["status"] == "blocked"
    assert captured["stdout"]["blocked_reason"] == "existing_browser_session"


def test_web_login_can_force_a_fresh_credential_oracle() -> None:
    captured: dict[str, Any] = {}

    class Client:
        @staticmethod
        def get_json(path: str) -> dict[str, Any]:
            return {
                "sessions": [
                    {
                        "session_id": "browser-session-1",
                        "target": "http://target.test",
                        "cookies": {"PHPSESSID": "session-value"},
                        "authenticated": True,
                        "last_verified_at": datetime.now(timezone.utc).isoformat(),
                    }
                ]
            }

        @staticmethod
        def post_json(path: str, payload: dict[str, Any]) -> dict[str, Any]:
            return {
                "outcome": "established",
                "session_id": "fresh-session",
                "observations": {},
            }

    class Mixer(_BrowserSessionToolMixin):
        envelope = {"response_language": "en-US"}
        client = Client()
        config = SimpleNamespace(
            engagement_id="eng-session-handoff",
            actor_id="agent_worker",
        )

        def _synthetic_result(self, **kwargs: Any) -> dict[str, Any]:
            captured.update(kwargs)
            return {"ok": True}

    Mixer()._call_browser_session_tool(
        "web_login_form",
        {
            "target": "http://target.test/login.php",
            "username": "admin",
            "password": "changed-password",
            "force_new_login": True,
        },
    )

    assert captured["status"] == "success"
    assert "blocked_reason" not in captured["stdout"]


def test_web_login_is_allowed_when_the_authenticated_session_is_stale() -> None:
    captured: dict[str, Any] = {}

    class Client:
        @staticmethod
        def get_json(path: str) -> dict[str, Any]:
            return {
                "sessions": [
                    {
                        "session_id": "stale-session",
                        "target": "http://target.test",
                        "cookies": {"PHPSESSID": "old"},
                        "authenticated": True,
                        "last_verified_at": "2020-01-01T00:00:00Z",
                    }
                ]
            }

        @staticmethod
        def post_json(path: str, payload: dict[str, Any]) -> dict[str, Any]:
            return {
                "outcome": "established",
                "reason": "session refreshed",
                "session_id": "browser-refreshed",
                "observations": {},
            }

    class Mixer(_BrowserSessionToolMixin):
        envelope = {"response_language": "en-US"}
        client = Client()
        config = SimpleNamespace(
            engagement_id="eng-session-handoff",
            actor_id="agent_worker",
        )

        def _synthetic_result(self, **kwargs: Any) -> dict[str, Any]:
            captured.update(kwargs)
            return {"ok": True}

    Mixer()._call_browser_session_tool(
        "web_login_form",
        {
            "target": "http://target.test/login.php",
            "username": "admin",
            "password": "secret",
        },
    )

    assert captured["status"] == "success"
    assert "session refreshed" in captured["summary"]


def test_web_login_is_not_blocked_by_an_unauthenticated_cookie_session() -> None:
    captured: dict[str, Any] = {}

    class Client:
        @staticmethod
        def get_json(path: str) -> dict[str, Any]:
            return {
                "sessions": [
                    {
                        "session_id": "prelogin-cookie",
                        "target": "http://target.test",
                        "cookies": {"PHPSESSID": "pre-login"},
                        "authenticated": False,
                    }
                ]
            }

        @staticmethod
        def post_json(path: str, payload: dict[str, Any]) -> dict[str, Any]:
            return {
                "outcome": "established",
                "reason": "session recorded",
                "session_id": "browser-authenticated",
                "observations": {},
            }

    class Mixer(_BrowserSessionToolMixin):
        envelope = {"response_language": "en-US"}
        client = Client()
        config = SimpleNamespace(
            engagement_id="eng-session-handoff",
            actor_id="agent_worker",
        )

        def _synthetic_result(self, **kwargs: Any) -> dict[str, Any]:
            captured.update(kwargs)
            return {"ok": True}

    Mixer()._call_browser_session_tool(
        "web_login_form",
        {
            "target": "http://target.test/login.php",
            "username": "admin",
            "password": "secret",
        },
    )

    assert captured["status"] == "success"
    assert "Form login established" in captured["summary"]


def test_recorded_session_is_attached_to_http_tools_without_cookie_exposure() -> None:
    raw_call = {
        "id": "call-1",
        "function": {
            "name": "curl_http_probe",
            "arguments": "{\"url\":\"http://target.test/vulnerabilities/sqli/\"}",
        },
    }
    sessions = [
        {
            "session_id": "browser-session-1",
            "target": "http://target.test/login.php",
            "created_at": "2026-01-01T00:00:00Z",
            "cookies": {"PHPSESSID": "session-value", "security": "low"},
        }
    ]

    updated_call, arguments, session_id = _apply_browser_session_to_tool_call(
        raw_call=raw_call,
        tool_id="curl_http_probe",
        arguments={"url": "http://target.test/vulnerabilities/sqli/"},
        sessions=sessions,
    )

    assert session_id == "browser-session-1"
    assert arguments["cookie"] == "PHPSESSID=session-value; security=low"
    assert "session-value" in updated_call["function"]["arguments"]


def test_explicit_anonymous_request_never_receives_the_saved_session() -> None:
    raw_call = {
        "id": "call-anonymous",
        "function": {
            "name": "curl_http_probe",
            "arguments": (
                "{\"url\":\"http://target.test/setup.php\","
                "\"auth_mode\":\"anonymous\"}"
            ),
        },
    }
    sessions = [
        {
            "session_id": "browser-session-1",
            "target": "http://target.test/login.php",
            "created_at": "2026-01-01T00:00:00Z",
            "authenticated": True,
            "cookies": {"PHPSESSID": "session-value"},
        }
    ]

    updated_call, arguments, session_id = _apply_browser_session_to_tool_call(
        raw_call=raw_call,
        tool_id="curl_http_probe",
        arguments={
            "url": "http://target.test/setup.php",
            "auth_mode": "anonymous",
        },
        sessions=sessions,
    )

    assert session_id == ""
    assert "cookie" not in arguments
    assert updated_call == raw_call
    assert "session-value" not in updated_call["function"]["arguments"]


def test_authenticated_session_wins_over_a_newer_anonymous_session() -> None:
    cookie_header, session_id = _browser_session_cookie_for_target(
        [
            {
                "session_id": "authenticated-session",
                "target": "http://target.test/login.php",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "last_verified_at": datetime.now(timezone.utc).isoformat(),
                "authenticated": True,
                "cookies": {"PHPSESSID": "authenticated-value"},
            },
            {
                "session_id": "anonymous-session",
                "target": "http://target.test/",
                "created_at": "2026-01-02T00:00:00Z",
                "authenticated": False,
                "cookies": {"PHPSESSID": "anonymous-value"},
            },
        ],
        "http://target.test/vulnerabilities/xss_s/",
    )

    assert session_id == "authenticated-session"
    assert cookie_header == "PHPSESSID=authenticated-value"


def test_nested_resource_read_artifacts_unwrap_to_original_text() -> None:
    inner = {
        "type": "resource_read_result",
        "resource": {
            "uri": "artifacts/runs/run-1/evidence/original.stdout.txt",
            "text": "HTTP/1.1 200 OK\n\n<title>DVWA</title>",
        },
    }
    outer_text = json.dumps(inner, ensure_ascii=False)
    response = {
        "status": "ok",
        "uri": "artifacts/runs/run-1/evidence/resource_read.stdout.json",
        "text": outer_text,
    }

    unwrapped = _unwrap_nested_resource_read(response)

    assert unwrapped["text"] == "HTTP/1.1 200 OK\n\n<title>DVWA</title>"
    assert unwrapped["unwrapped_resource_read_result"] is True
    assert unwrapped["unwrapped_uri"] == "artifacts/runs/run-1/evidence/original.stdout.txt"


def test_nested_resource_read_artifacts_unwrap_serialized_responses() -> None:
    inner_response = {
        "schema_version": "v2.contracts/1",
        "uri": "artifacts/runs/run-1/evidence/resource-read-wrapper.json",
        "resolved_uri": "artifacts/runs/run-1/evidence/original.stdout.txt",
        "text": "HTTP/1.1 200 OK\n\n<title>DVWA</title>",
    }
    wrapper = {
        "type": "resource_read_result",
        "resource": {
            "uri": "artifacts/runs/run-1/evidence/resource-read-wrapper.json",
            "text": json.dumps(inner_response, ensure_ascii=False),
        },
    }
    response = {
        "status": "ok",
        "uri": "artifacts/runs/run-1/evidence/resource_read.stdout.json",
        "text": json.dumps(wrapper, ensure_ascii=False),
    }

    unwrapped = _unwrap_nested_resource_read(response)

    assert unwrapped["text"] == "HTTP/1.1 200 OK\n\n<title>DVWA</title>"
    assert unwrapped["unwrapped_resource_read_result"] is True
    assert unwrapped["unwrapped_uri"] == "artifacts/runs/run-1/evidence/original.stdout.txt"


def test_direct_resource_read_wrapper_is_unwrapped_before_model_observation() -> None:
    slice_text = json.dumps(
        {
            "schema_version": "netsec.tool_runtime_resource_slice/1",
            "mode": "head",
            "status": "ok",
            "resolved_uri": "/home/tester/artifacts/runs/run-1/evidence/httpx.json",
            "text": "HTTP/1.1 200 OK\nactual artifact bytes",
        },
        ensure_ascii=False,
    )
    response = {
        "type": "resource_read_result",
        "resource": {
            "uri": "artifacts/runs/run-1/evidence/httpx.json",
            "mimeType": "application/json",
            "text": slice_text,
        },
    }

    unwrapped = _unwrap_nested_resource_read(response)

    assert unwrapped["unwrapped_resource_read_result"] is True
    assert unwrapped["text"] == "HTTP/1.1 200 OK\nactual artifact bytes"
    assert unwrapped["resource"]["text"] == unwrapped["text"]


def test_recorded_session_is_attached_to_browser_verify() -> None:
    raw_call = {
        "id": "call-browser",
        "function": {
            "name": "browser_verify",
            "arguments": "{\"url\":\"http://target.test/vulnerabilities/xss_r/\"}",
        },
    }
    sessions = [
        {
            "session_id": "browser-session-1",
            "target": "http://target.test/login.php",
            "created_at": "2026-01-01T00:00:00Z",
            "cookies": {"PHPSESSID": "session-value", "security": "low"},
        }
    ]

    updated_call, arguments, session_id = _apply_browser_session_to_tool_call(
        raw_call=raw_call,
        tool_id="browser_verify",
        arguments={"url": "http://target.test/vulnerabilities/xss_r/"},
        sessions=sessions,
        cookie_jar_path="/tmp/netsec-browser-session.json",
    )

    assert session_id == "browser-session-1"
    assert arguments["load_cookie_jar_path"] == "/tmp/netsec-browser-session.json"
    assert "/tmp/netsec-browser-session.json" in updated_call["function"]["arguments"]


def test_browser_verify_keeps_an_explicit_cookie_jar() -> None:
    _call, arguments, session_id = _apply_browser_session_to_tool_call(
        raw_call={"function": {"name": "browser_verify", "arguments": "{}"}},
        tool_id="browser_verify",
        arguments={
            "url": "http://target.test/",
            "load_cookie_jar_path": "/tmp/explicit.jar",
        },
        sessions=[
            {
                "session_id": "browser-session-1",
                "target": "http://target.test/",
                "created_at": "2026-01-01T00:00:00Z",
                "cookies": {"session": "recorded"},
            }
        ],
        cookie_jar_path="/tmp/runtime.jar",
    )

    assert session_id == ""
    assert arguments["load_cookie_jar_path"] == "/tmp/explicit.jar"


def test_explicit_cookie_wins_over_recorded_session() -> None:
    _call, arguments, session_id = _apply_browser_session_to_tool_call(
        raw_call={"function": {"name": "curl_http_probe", "arguments": "{}"}},
        tool_id="curl_http_probe",
        arguments={"url": "http://target.test/", "cookie": "explicit=1"},
        sessions=[
            {
                "session_id": "browser-session-1",
                "target": "http://target.test/",
                "created_at": "2026-01-01T00:00:00Z",
                "cookies": {"session": "recorded"},
            }
        ],
    )

    assert session_id == ""
    assert arguments["cookie"] == "explicit=1"


def test_browser_session_id_in_cookie_is_replaced_with_recorded_cookies() -> None:
    _call, arguments, session_id = _apply_browser_session_to_tool_call(
        raw_call={"function": {"name": "curl_http_probe", "arguments": "{}"}},
        tool_id="curl_http_probe",
        arguments={
            "url": "http://target.test/vulnerabilities/csrf/",
            "cookie": "PHPSESSID=browser-session-1",
        },
        sessions=[
            {
                "session_id": "browser-session-1",
                "target": "http://target.test/login.php",
                "created_at": "2026-01-01T00:00:00Z",
                "cookies": {"PHPSESSID": "session-value", "security": "low"},
            }
        ],
    )

    assert session_id == "browser-session-1"
    assert arguments["cookie"] == "PHPSESSID=session-value; security=low"


def test_state_change_workflow_resolves_nested_session_id_cookies() -> None:
    updated_call, arguments, session_id = _apply_browser_session_to_tool_call(
        raw_call={"function": {"name": "tool_call", "arguments": "{}"}},
        tool_id="http_state_change_workflow",
        arguments={
            "change": {
                "url": "http://target.test/vulnerabilities/csrf/",
                "cookie": "PHPSESSID=browser-session-1",
            },
            "rollback": {"url": "http://target.test/vulnerabilities/csrf/"},
        },
        sessions=[
            {
                "session_id": "browser-session-1",
                "target": "http://target.test/login.php",
                "created_at": "2026-01-01T00:00:00Z",
                "cookies": {"PHPSESSID": "session-value", "security": "low"},
            }
        ],
    )

    assert session_id == "browser-session-1"
    assert updated_call["function"]["name"] == "http_state_change_workflow"
    assert arguments["change"]["headers"]["Cookie"] == (
        "PHPSESSID=session-value; security=low"
    )
    assert arguments["change"]["cookie"] == ""
    assert arguments["rollback"]["headers"]["Cookie"] == (
        "PHPSESSID=session-value; security=low"
    )


def test_state_change_workflow_binds_every_phase_and_browser_effect_probe() -> None:
    updated_call, arguments, session_id = _apply_browser_session_to_tool_call(
        raw_call={"function": {"name": "tool_call", "arguments": "{}"}},
        tool_id="http_state_change_workflow",
        arguments={
            "baseline": {"url": "http://target.test/vulnerabilities/xss_s/"},
            "change": {"url": "http://target.test/vulnerabilities/xss_s/"},
            "post_change_readback": {
                "url": "http://target.test/vulnerabilities/xss_s/"
            },
            "effect_probe": {
                "tool_id": "browser_verify",
                "arguments": {
                    "url": "http://target.test/vulnerabilities/xss_s/",
                    "script": {"kind": "expect", "script": "document.title"},
                },
            },
            "rollback": {"url": "http://target.test/vulnerabilities/xss_s/"},
            "readback": {"url": "http://target.test/vulnerabilities/xss_s/"},
        },
        sessions=[
            {
                "session_id": "browser-session-1",
                "target": "http://target.test/login.php",
                "created_at": "2026-01-01T00:00:00Z",
                "cookies": {
                    "PHPSESSID": "session-value",
                    "security": "low",
                },
            }
        ],
        cookie_jar_path="/tmp/netsec-browser-session.json",
    )

    expected_cookie = "PHPSESSID=session-value; security=low"
    assert session_id == "browser-session-1"
    for phase in (
        "baseline",
        "change",
        "post_change_readback",
        "rollback",
        "readback",
    ):
        assert arguments[phase]["headers"]["Cookie"] == expected_cookie
    assert arguments["effect_probe"]["arguments"]["load_cookie_jar_path"] == (
        "/tmp/netsec-browser-session.json"
    )
    assert updated_call["function"]["name"] == "http_state_change_workflow"


def test_tool_batch_passes_browser_sessions_to_each_call() -> None:
    captured: dict[str, Any] = {}

    class _CaptureRuntime(_TaskToolRuntime):
        def execute_model_tool_call(
            self,
            raw_call: dict[str, Any],
            *,
            suppress_reason: str = "",
            browser_sessions: Any = None,
        ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
            captured["suppress_reason"] = suppress_reason
            captured["browser_sessions"] = browser_sessions
            return {}, {}, {}

    runtime = _CaptureRuntime.__new__(_CaptureRuntime)
    sessions = [
        {
            "session_id": "browser-session-1",
            "target": "http://target.test/login.php",
            "cookies": {"PHPSESSID": "session-value"},
        }
    ]

    runtime.execute_model_tool_calls_batch(
        (({"function": {"name": "curl_http_probe", "arguments": "{}"}}, ""),),
        browser_sessions=sessions,
    )

    assert captured == {
        "suppress_reason": "",
        "browser_sessions": sessions,
    }
