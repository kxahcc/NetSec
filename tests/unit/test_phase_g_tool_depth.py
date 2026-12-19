from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl

from agent.core.executor import (  # noqa: E402
    ToolExecutor,
    _build_curl_http_probe,
    _run_subprocess_cancellable,
    _utf8_process_env,
)
from agent.core.models import Decision, PolicyDecision, ToolCall, ToolSpec  # noqa: E402
from agent.core.tool_registry import ToolRegistry  # noqa: E402
from agent.storage.evidence import EvidenceStore  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.agent_worker_runner import (  # noqa: E402
    AgentWorkerRunnerConfig,
    _TaskToolRuntime,
    _fold_chain_history,
    _fold_tool_message,
    _initial_messages,
    _normalize_browser_verify_arguments,
    _tool_schema_fingerprint,
)
from netsec_control_plane.context_planner import _tool_preflight  # noqa: E402
from netsec_control_plane.runner_tool_mixins import (  # noqa: E402
    _canonicalize_form_body_field_names,
    _extract_html_forms,
    _intruder_throttle_or_lockout,
    _normalize_assert_status,
    _normalize_intruder_payloads,
    _tool_schema_summary,
)
from netsec_control_plane.gate_timeout import (  # noqa: E402
    DEFAULT_GATE_AUTO_REJECT_SECONDS,
    DEFAULT_GATE_DEGRADE_SECONDS,
    DEFAULT_GATE_REMINDER_SECONDS,
    GateTimeoutPolicy,
    apply_gate_timeout_policy,
)
from netsec_control_plane.runner_helpers import (  # noqa: E402
    shell_specialized_tool_replacement,
    shell_uses_multipart_upload,
)


ROOT = Path(__file__).resolve().parents[2]


def test_state_change_form_fields_align_to_observed_html_names() -> None:
    forms = _extract_html_forms(
        """
        <form method="POST" action="/guestbook">
          <input type="text" name="txtName" />
          <textarea name="mtxMessage"></textarea>
          <button type="submit" name="btnSign" value="Sign Guestbook">Sign</button>
        </form>
        """
    )

    aligned, names = _canonicalize_form_body_field_names(
        "txtname=alice&mtxmessage=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        forms,
    )

    fields = dict(parse_qsl(str(aligned), keep_blank_values=True))
    assert fields["txtName"] == "alice"
    assert "mtxMessage" in fields
    assert "btnSign" in fields
    assert names == ["btnSign", "mtxMessage", "txtName"]


def test_intruder_payload_string_encodings_are_repaired_without_losing_bytes() -> None:
    assert _normalize_intruder_payloads('["a", "b;id"]') == ["a", "b;id"]
    assert _normalize_intruder_payloads("a\nb;id") == ["a", "b;id"]
    assert _normalize_intruder_payloads("single;id") == ["single;id"]


def test_intruder_throttle_detection_handles_status_and_lockout_text() -> None:
    assert _intruder_throttle_or_lockout(
        [{"response_status": 429, "response_preview": "Too Many Requests"}]
    )
    assert _intruder_throttle_or_lockout(
        [{"response_status": 200, "response_preview": "Account temporarily blocked"}]
    )
    assert not _intruder_throttle_or_lockout(
        [{"response_status": 200, "response_preview": "Invalid password"}]
    )


def test_tool_schema_summary_exposes_required_and_array_arguments() -> None:
    summary = _tool_schema_summary(
        {
            "input_schema": {
                "type": "object",
                "required": ["url", "insertion_point", "payloads"],
                "properties": {
                    "url": {"type": "string"},
                    "insertion_point": {"type": "string"},
                    "payloads": {"type": "array"},
                    "timeout_seconds": {"type": "integer"},
                },
            }
        }
    )

    assert "required=insertion_point, payloads, url" in summary
    assert "payloads*:array" in summary


def test_assert_status_contract_accepts_scalar_and_multi_status_forms() -> None:
    assert _normalize_assert_status(200) == (200,)
    assert _normalize_assert_status("403") == (403,)
    assert _normalize_assert_status([200, "403", 200]) == (200, 403)
    assert _normalize_assert_status(None) == ()

    for invalid in (True, "ok", [200, "nope"], [99], [600]):
        try:
            _normalize_assert_status(invalid)
        except ValueError:
            pass
        else:  # pragma: no cover - assertion guard
            raise AssertionError(f"invalid assert_status accepted: {invalid!r}")


def test_target_shell_binary_routes_to_registered_tool() -> None:
    assert shell_specialized_tool_replacement(
        {"command": "sqlmap -u 'http://target.test/item?id=1' --batch"}
    ) == "sqlmap_safe_probe"
    assert shell_specialized_tool_replacement(
        {"command": "curl -s http://target.test/login.php"}
    ) == "curl_http_probe"
    assert shell_specialized_tool_replacement(
        {
            "command": (
                "curl -d security=low -d seclev_submit=Submit "
                "http://target.test/security.php"
            )
        }
    ) == "http_state_change_workflow"
    assert shell_specialized_tool_replacement(
        {"command": "python parse_evidence.py /tmp/run.json"}
    ) == ""


def test_host_target_runtime_enforces_registered_tool_replacement() -> None:
    runtime = object.__new__(_TaskToolRuntime)
    runtime.task = {"metadata": {"host_target_loop": True}}
    runtime.envelope = {}
    runtime.registry = SimpleNamespace(get=lambda _tool_id: object())

    assert runtime._host_target_shell_replacement(
        "kali_bash_exec",
        {"command": "curl -s http://target.test/login.php"},
    ) == "curl_http_probe"
    assert runtime._host_target_shell_replacement(
        "local_shell_command",
        {"command": "curl -s http://target.test/login.php"},
    ) == "curl_http_probe"
    assert runtime._state_change_tool_forbidden(
        "curl_http_probe",
        {
            "url": "http://target.test/guestbook.php",
            "body": "comment=marker",
        },
    ) is True
    assert shell_uses_multipart_upload(
        {
            "command": (
                "curl -b $COOKIE -F uploaded=@probe.php "
                "http://target.test/vulnerabilities/upload/"
            )
        }
    ) is True
    assert runtime._state_change_tool_forbidden(
        "kali_bash_exec",
        {
            "command": (
                "curl -b $COOKIE -F uploaded=@probe.php "
                "http://target.test/vulnerabilities/upload/"
            )
        },
    ) is True
    assert runtime._state_change_tool_forbidden(
        "local_shell_command",
        {
            "command": (
                "curl -b $COOKIE -F uploaded=@probe.php "
                "http://target.test/vulnerabilities/upload/"
            )
        },
    ) is True
    assert runtime._state_change_tool_forbidden(
        "curl_http_probe",
        {
            "url": "http://target.test/vulnerabilities/upload/",
            "method": "POST",
            "multipart_file": {"field": "uploaded", "path": "/tmp/probe.php"},
            "multipart_fields": {"Upload": "Upload"},
        },
    ) is True
    assert runtime._host_target_shell_replacement(
        "local_shell_command",
        {
            "command": (
                "curl -F uploaded=@probe.php "
                "http://target.test/vulnerabilities/upload/"
            )
        },
    ) == "http_state_change_workflow"


def _write_minimal_config(tmp_path: Path) -> Path:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest:
run:
  mode: safe_mode
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [127.0.0.1]
  allow_subnet_targets: false
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    return config


def test_g17_tool_message_folds_to_one_line_with_retrieval_backlink() -> None:
    folded = _fold_tool_message(
        json.dumps(
            {
                "tool_id": "nmap_scan",
                "status": "completed",
                "summary": "Nmap found 3 open ports on 192.168.78.130",
                "envelope_id": "env-abc",
            }
        )
    )
    assert folded.startswith("tool nmap_scan completed:")
    assert "env-abc" in folded
    assert "resource_read(netsec://tool-result-envelope/env-abc)" in folded


def test_g17_chain_history_keeps_recent_tail_and_folds_older_turns() -> None:
    messages = [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "task"},
        {
            "role": "assistant",
            "content": "I will scan the host.",
        },
        {
            "role": "tool",
            "tool_call_id": "call-1",
            "name": "nmap_scan",
            "content": json.dumps(
                {
                    "tool_id": "nmap_scan",
                    "status": "completed",
                    "summary": "3 ports open",
                    "envelope_id": "env-1",
                }
            ),
        },
        {
            "role": "assistant",
            "content": "Next I will check the web service.",
        },
    ]
    folded = _fold_chain_history(messages[2:])
    assert len(folded) == 3
    assert any("tool nmap_scan completed" in line and "env-1" in line for line in folded)
    assert any(line.startswith("assistant:") for line in folded)


def test_g18_cancel_background_jobs_kills_persisted_jobs(tmp_path, monkeypatch) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=None,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-g18",
            config_path=str(config_path),
            tools_path="configs/tool-registry.yaml",
            execute_tools=True,
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )
    runtime.session.write_kali_shell_state(
        {
            "session_id": "s1",
            "job_id": "job-1",
            "job": {"pid": 123, "status": "running"},
            "kind": "background_job",
            "summary": "listener",
        }
    )
    calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        "netsec_control_plane.agent_worker_runner.call_registered_tool",
        lambda **kwargs: calls.append(kwargs) or {},
    )
    killed = runtime.cancel_background_jobs()
    assert killed == ("job-1",)
    assert calls
    assert calls[0]["tool_id"] == "kali_bash_kill"
    assert calls[0]["arguments"]["job_id"] == "job-1"
    assert calls[0]["execute"] is True


def test_g18_cancel_background_jobs_noop_when_execution_disabled(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=None,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-g18",
            config_path=str(config_path),
            tools_path="configs/tool-registry.yaml",
            execute_tools=False,
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )
    assert runtime.cancel_background_jobs() == ()


def test_g19_schema_fingerprint_tracks_schema_changes() -> None:
    first = _tool_schema_fingerprint(
        [
            {
                "function": {
                    "name": "nmap_scan",
                    "parameters": {"type": "object", "properties": {"ports": {"type": "string"}}},
                }
            }
        ]
    )
    second = _tool_schema_fingerprint(
        [
            {
                "function": {
                    "name": "nmap_scan",
                    "parameters": {"type": "object", "properties": {"ports": {"type": "array"}}},
                }
            }
        ]
    )
    assert first != second
    assert _tool_schema_fingerprint([]) != first


def test_g19_initial_messages_carries_refresh_note_when_catalog_hash_changed() -> None:
    envelope = {
        "agent_role": "supervisor",
        "node_id": "technology_waf",
        "node_phase": "web_surface_assessment",
        "system_prompt": "worker",
        "task_prompt": "",
        "response_contract": {},
        "tool_catalog": {
            "callable_tools": [
                {
                    "tool_id": "nmap_scan",
                    "availability": "available",
                    "callable": True,
                    "input_schema": {"type": "object"},
                }
            ]
        },
    }
    task = {
        "task_id": "t1",
        "worker_kind": "technology_waf",
        "objective": "verify",
        "metadata": {"tool_schema_hash": "stale-hash"},
    }
    messages = _initial_messages(envelope=envelope, task=task)
    user = {
        key: value
        for message in messages
        if message["role"] == "user"
        for key, value in json.loads(message["content"]).items()
    }
    assert "tool_catalog_refresh_note" in user


def test_g19_context_preflight_marks_manifest_refresh() -> None:
    catalog = {
        "bootstrap_tools": [],
        "callable_tools": [
            {
                "tool_id": "nmap_scan",
                "source": "native_registry",
                "availability": "available",
                "callable": True,
                "requires_human_gate": False,
                "requires_policy_decision": False,
            }
        ],
        "gated_tools": [],
        "unavailable_tools": [],
        "external_mcp_tools": [],
    }
    preflight = _tool_preflight(
        agent_role="supervisor",
        current_phase="web_surface_assessment",
        tool_catalog=catalog,
        tool_manifest_hash="hash-new",
        recorded_tool_manifest_hash="hash-old",
    )
    assert preflight.tool_manifest_refresh_required is True
    assert preflight.tool_manifest_hash == "hash-new"
    assert any("manifest changed" in warning for warning in preflight.warnings)

    fresh = _tool_preflight(
        agent_role="supervisor",
        current_phase="web_surface_assessment",
        tool_catalog=catalog,
        tool_manifest_hash="hash-same",
        recorded_tool_manifest_hash="hash-same",
    )
    assert fresh.tool_manifest_refresh_required is False


def test_g18_config_carries_tool_wall_clock_budget() -> None:
    config = AgentWorkerRunnerConfig(
        control_plane_url="http://127.0.0.1:8000",
        engagement_id="eng-g18",
    )
    assert config.max_tool_wall_clock_seconds > 0


def _aged_action_request(action_request_id: str, age_seconds: float) -> SimpleNamespace:
    return SimpleNamespace(
        action_request_id=action_request_id,
        status=SimpleNamespace(value="waiting_user"),
        created_at=datetime.now(timezone.utc) - timedelta(seconds=age_seconds),
        host_run_id="run-1",
        mission_id="m-1",
        conversation_id="c-1",
        graph_run_id="g-1",
    )


def test_g30_gate_timeout_ladder_reminds_then_degrades_then_rejects() -> None:
    remind = _aged_action_request("ar-remind", DEFAULT_GATE_REMINDER_SECONDS + 60)
    degrade = _aged_action_request("ar-degrade", DEFAULT_GATE_DEGRADE_SECONDS + 60)
    reject = _aged_action_request("ar-reject", DEFAULT_GATE_AUTO_REJECT_SECONDS + 60)

    specs = apply_gate_timeout_policy((remind, degrade, reject), ())
    by_id: dict[str, list[str]] = {}
    for spec in specs:
        request_id = str(spec["payload"]["action_request_id"])
        by_id.setdefault(request_id, []).append(str(spec["event_type"]))

    assert by_id["ar-remind"] == ["action_request.gate_reminder"]
    assert by_id["ar-degrade"] == ["action_request.gate_degraded"]
    assert by_id["ar-reject"] == [
        "action_request.decided",
        "action_request.gate_timeout_rejected",
    ]
    assert specs[0]["actor"] == "system:gate_timeout"


def test_g30_gate_timeout_policy_is_idempotent_and_disablable() -> None:
    request = _aged_action_request("ar-dup", DEFAULT_GATE_REMINDER_SECONDS + 60)
    marker = SimpleNamespace(
        payload={"action_request_id": "ar-dup"},
        event_type="action_request.gate_reminder",
    )
    specs = apply_gate_timeout_policy((request,), (marker,))
    assert specs == ()

    assert apply_gate_timeout_policy((request,), (), policy=GateTimeoutPolicy(enabled=False)) == ()


def test_g59_file_edit_patch_applies_verify_and_returns_diff(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    registry = ToolRegistry.from_file(str(ROOT / "configs" / "tool-registry.yaml"))
    store = EvidenceStore(tmp_path / "runs" / "run-1")
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    target = tmp_path / "script.py"
    target.write_text('TOKEN = "old"\nprint(TOKEN)\n', encoding="utf-8")

    output = executor.execute(
        registry.get("file_edit_patch"),
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                "file_edit_patch",
                {
                    "path": str(target),
                    "operations": [
                        {
                            "op": "replace",
                            "search": 'TOKEN = "old"',
                            "replace": 'TOKEN = "new"',
                            "count": 1,
                        }
                    ],
                    "verify": [
                        {"kind": "contains", "pattern": 'TOKEN = "new"'},
                        {"kind": "not_contains", "pattern": '"old"'},
                        {"kind": "regex", "pattern": r'TOKEN\s*=\s*"new"'},
                    ],
                },
            ),
        ),
    )

    assert output.status == "success"
    assert target.read_text(encoding="utf-8") == 'TOKEN = "new"\nprint(TOKEN)\n'
    payload = json.loads(output.stdout)
    assert payload["type"] == "file_edit_patch"
    assert payload["verification"] == [
        {"index": 0, "kind": "contains", "pattern": 'TOKEN = "new"', "passed": True},
        {"index": 1, "kind": "not_contains", "pattern": '"old"', "passed": True},
        {"index": 2, "kind": "regex", "pattern": r'TOKEN\s*=\s*"new"', "passed": True},
    ]
    assert payload["diff"].startswith("--- a/script.py")
    assert payload["before_sha256"] != payload["after_sha256"]


def test_g59_file_edit_patch_rejects_missing_search_and_failed_verify(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    registry = ToolRegistry.from_file(str(ROOT / "configs" / "tool-registry.yaml"))
    store = EvidenceStore(tmp_path / "runs" / "run-1")
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    target = tmp_path / "script.py"
    target.write_text('TOKEN = "old"\n', encoding="utf-8")
    tool = registry.get("file_edit_patch")

    missing = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                "file_edit_patch",
                {"path": str(target), "operations": [{"op": "replace", "search": "absent", "replace": "x"}]},
            ),
        ),
    )
    assert missing.status == "failed"
    assert "search text not found" in missing.summary

    verify_fail = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                "file_edit_patch",
                {
                    "path": str(target),
                    "operations": [{"op": "replace", "search": '"old"', "replace": '"new"'}],
                    "verify": [{"kind": "contains", "pattern": "still-old"}],
                },
            ),
        ),
    )
    assert verify_fail.status == "failed"
    assert "verification failed" in verify_fail.summary
    assert target.read_text(encoding="utf-8") == 'TOKEN = "old"\n'


class _FakeWorkflowClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.calls.append((path, payload))
        if path.endswith("/web-traffic/replay"):
            modified = bool(
                payload.get("headers_override")
                or payload.get("query_params_override")
                or payload.get("body_override") is not None
            )
            return {
                "exchange_id": "ex-1",
                "template_id": "tpl-1",
                "method": str(payload.get("method") or "GET"),
                "url": str(payload.get("url") or "http://target.test/"),
                "response_status": 403 if modified else 200,
                "response_length": 10 if modified else 100,
                "response_headers": {"Server": "nginx"},
                "response_preview": "blocked" if modified else "baseline body",
                "assertion_results": {
                    str(marker): True
                    for marker in payload.get("assert_contains") or ()
                },
                "error": "",
            }
        if path.endswith("/evidence-diff:compare"):
            return {
                "status": {"changed": True, "from": 200, "to": 403},
                "body_similarity": 0.1,
                "marker_changed": False,
                "differential": {},
            }
        if path.endswith("/web-traffic/intruder:run"):
            payloads = [str(item) for item in payload.get("payloads") or ()]
            return {
                "status": "completed",
                "run_id": "intruder-1",
                "baseline": {"response_status": 200},
                "results": [
                    {
                        "index": index,
                        "payload": item,
                        "response_status": 200,
                        "response_length": 100 + index,
                        "duration_ms": 10,
                        "match_flags": [],
                        "response_preview": "result",
                    }
                    for index, item in enumerate(payloads)
                ],
            }
        return {"template_id": "tpl-1"}


class _AllMatchedIntruderClient(_FakeWorkflowClient):
    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        if path.endswith("/web-traffic/intruder:run"):
            self.calls.append((path, dict(payload)))
            return {
                "status": "completed",
                "run_id": "all-matched",
                "baseline": {"response_status": 200, "response_length": 100},
                "results": [
                    {
                        "index": index,
                        "payload": item,
                        "matched": True,
                        "response_status": 200,
                        "response_length": 101,
                        "duration_ms": 10,
                        "match_flags": ["boolean_diff"],
                        "response_preview": "same response",
                    }
                    for index, item in enumerate(payload.get("payloads") or ())
                ],
            }
        return super().post_json(path, payload)


class _TokenFormWorkflowClient(_FakeWorkflowClient):
    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        response = super().post_json(path, payload)
        if path.endswith("/web-traffic/replay") and not payload.get(
            "headers_override"
        ):
            response["response_preview"] = (
                '<form method="post"><input type="hidden" '
                'name="user_token" value="server-token"></form>'
            )
        return response


class _MixedIntruderClient(_FakeWorkflowClient):
    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        if path.endswith("/web-traffic/intruder:run"):
            self.calls.append((path, dict(payload)))
            results = []
            for index, item in enumerate(payload.get("payloads") or ()):
                matched = item != "password"
                results.append(
                    {
                        "index": index,
                        "payload": item,
                        "matched": matched,
                        "response_status": 200,
                        "response_length": 100 if matched else 180,
                        "duration_ms": 10,
                        "match_flags": ["boolean_diff"] if matched else [],
                        "response_preview": "Login failed" if matched else "Welcome admin",
                    }
                )
            return {
                "status": "completed",
                "run_id": "mixed-differential",
                "baseline": {"response_status": 200, "response_length": 180},
                "results": results,
            }
        return super().post_json(path, payload)


def test_g41_replay_workflow_captures_modifies_replays_and_records_evidence(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-g41",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_replay_workflow(
        {
            "template_id": "tpl-1",
            "modifications": [{"field": "header:X-Test", "value": "1"}],
            "canary_markers": ["blocked"],
        }
    )

    assert result.output.status == "success"
    payload = json.loads(result.output.stdout)
    assert payload["stage"] == "completed"
    assert payload["baseline"]["status"] == 200
    assert payload["modified"]["status"] == 403
    assert payload["status_changed"] is True
    assert payload["evidence_ready"] is True
    assert client.calls[0][0].endswith("/web-traffic/replay")
    assert client.calls[1][0].endswith("/web-traffic/replay")
    assert client.calls[1][1].get("headers_override") == {"X-Test": "1"}
    assert any(path.endswith("/evidence-diff:compare") for path, _ in client.calls)


def test_g41_replay_workflow_requires_modifications(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-g41",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )
    result = runtime._call_http_replay_workflow({"template_id": "tpl-1"})
    assert result.output.status == "invalid_arguments"
    assert "modifications" in result.output.summary


def test_state_change_workflow_executes_rollback_and_readback(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/change",
                "assert_contains": ["ok"],
            },
            "rollback": {
                "url": "http://target.test/restore",
                "assert_contains": ["ok"],
            },
            "readback": {
                "url": "http://target.test/state",
                "assert_contains": ["ok"],
            },
        }
    )

    assert result.output.status == "success"
    payload = json.loads(result.output.stdout)
    assert payload["stage"] == "completed"
    assert payload["rollback_executed"] is True
    assert payload["change"]["status"] == 200
    assert payload["rollback"]["status"] == 200
    assert payload["readback"]["status"] == 200
    assert [path for path, _ in client.calls if path.endswith("/web-traffic/replay")] == [
        "/engagements/eng-state-change/web-traffic/replay",
        "/engagements/eng-state-change/web-traffic/replay",
        "/engagements/eng-state-change/web-traffic/replay",
    ]


def test_state_change_workflow_cross_site_origin_proves_tokenless_session_request(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-cross-site",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "cross_site_origin": "https://csrf-proof.invalid",
            "baseline": {
                "url": "http://target.test/account",
                "method": "GET",
                "assert_contains": ["old-state"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "change": {
                "url": "http://target.test/password",
                "method": "POST",
                "body_type": "form",
                "body": "password_new=new&password_conf=new&Change=Change",
                "assert_contains": ["Password Changed"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "post_change_readback": {
                "url": "http://target.test/account",
                "method": "GET",
                "assert_contains": ["new-state"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "rollback": {
                "url": "http://target.test/password",
                "method": "POST",
                "body_type": "form",
                "body": "password_new=old&password_conf=old&Change=Change",
                "assert_contains": ["Password Changed"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "readback": {
                "url": "http://target.test/account",
                "method": "GET",
                "assert_contains": ["old-state"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
        }
    )

    assert result.output.status == "success"
    payload = json.loads(result.output.stdout)
    assert payload["cross_site_origin"] == "https://csrf-proof.invalid"
    assert payload["cross_site_verified"] is True
    change_call = next(
        row
        for _, row in client.calls
        if isinstance(row.get("body_override"), str)
        and "password_new=new" in str(row.get("body_override"))
    )
    headers = change_call["headers_override"]
    assert headers["Origin"] == "https://csrf-proof.invalid"
    assert headers["Referer"] == "https://csrf-proof.invalid/"
    assert headers["Cookie"] == "PHPSESSID=session"


def test_state_change_workflow_rejects_same_origin_csrf_label(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-same-origin",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    result = runtime._call_http_state_change_workflow(
        {
            "cross_site_origin": "http://target.test",
            "change": {
                "url": "http://target.test/password",
                "assert_contains": ["ok"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "rollback": {
                "url": "http://target.test/password",
                "assert_contains": ["ok"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "readback": {
                "url": "http://target.test/account",
                "assert_contains": ["ok"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
        }
    )
    assert result.output.status == "invalid_arguments"
    assert "must differ" in result.output.summary


def test_state_change_workflow_cross_site_rejects_anti_csrf_token(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-token",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    result = runtime._call_http_state_change_workflow(
        {
            "cross_site_origin": "https://csrf-proof.invalid",
            "change": {
                "url": "http://target.test/password",
                "body_type": "form",
                "body": "password_new=new&user_token=secret&Change=Change",
                "assert_contains": ["ok"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "rollback": {
                "url": "http://target.test/password",
                "assert_contains": ["ok"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "readback": {
                "url": "http://target.test/account",
                "assert_contains": ["ok"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
        }
    )
    assert result.output.status == "invalid_arguments"
    assert "anti-CSRF token" in result.output.summary


def test_cross_site_workflow_does_not_auto_inject_an_anti_csrf_token(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _TokenFormWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-no-token-injection",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    result = runtime._call_http_state_change_workflow(
        {
            "cross_site_origin": "https://csrf-proof.invalid",
            "baseline": {
                "url": "http://target.test/password",
                "method": "GET",
                "assert_contains": ["token"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "change": {
                "url": "http://target.test/password",
                "method": "POST",
                "body_type": "form",
                "body": "password_new=new&password_conf=new&Change=Change",
                "assert_contains": ["ok"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "rollback": {
                "url": "http://target.test/password",
                "method": "POST",
                "body_type": "form",
                "body": "password_new=old&password_conf=old&Change=Change",
                "assert_contains": ["ok"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
            "readback": {
                "url": "http://target.test/password",
                "method": "GET",
                "assert_contains": ["token"],
                "headers": {"Cookie": "PHPSESSID=session"},
            },
        }
    )
    payload = json.loads(result.output.stdout)
    assert payload["auto_form_token_injected"] == ""
    change_call = next(
        row
        for _, row in client.calls
        if isinstance(row.get("body_override"), str)
        and "password_new=new" in str(row.get("body_override"))
    )
    assert "user_token=" not in str(change_call["body_override"])


def test_state_change_workflow_accepts_multi_status_assertions(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-status-list",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/change",
                "assert_status": [200, 403],
                "assert_contains": ["ok"],
            },
            "rollback": {
                "url": "http://target.test/restore",
                "assert_status": "200",
                "assert_contains": ["ok"],
            },
            "readback": {
                "url": "http://target.test/state",
                "assert_status": [200],
                "assert_contains": ["ok"],
            },
        }
    )

    assert result.output.status == "success"
    payload = json.loads(result.output.stdout)
    assert payload["assertions"]["change"]["assert_status"] == [200, 403]


def test_state_change_workflow_uses_readback_when_change_body_is_generic(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-independent-readback",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    state = {"stored": False}

    def fake_replay(arguments: dict[str, Any]):
        url = str(arguments.get("url") or "")
        method = str(arguments.get("method") or "GET").upper()
        if method == "POST" and url.endswith("/guestbook"):
            state["stored"] = True
            status, body = 200, "Guestbook entry accepted"
        elif url.endswith("/guestbook"):
            status, body = 200, ("STORED_MARKER" if state["stored"] else "clean")
        elif url.endswith("/clear"):
            state["stored"] = False
            status, body = 200, "Guestbook cleared"
        else:
            status, body = 404, "Not Found"
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary=f"HTTP/1.1 {status}",
            stdout={
                "response_status": status,
                "response_preview": body,
                "url": url,
                "method": method,
            },
            stderr="",
            command=("curl", url),
            request_arguments=arguments,
        )

    runtime._call_http_replay = fake_replay  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["STORED_MARKER"],
            },
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body_type": "form",
                "body": "message=STORED_MARKER",
                "assert_status": 200,
            },
            "post_change_readback": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["STORED_MARKER"],
            },
            "rollback": {
                "url": "http://target.test/clear",
                "method": "POST",
                "assert_contains": ["cleared"],
            },
            "readback": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["STORED_MARKER"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "success"
    assert payload["stage"] == "completed"
    assert payload["change_verified"] is True
    assert payload["post_change_readback_verified"] is True


def test_state_change_workflow_rejects_status_only_without_effect_oracle(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-status-only",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body_type": "form",
                "body": "message=marker",
                "assert_status": 200,
            },
            "rollback": {
                "url": "http://target.test/clear",
                "method": "POST",
                "assert_contains": ["cleared"],
            },
            "readback": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["marker"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "invalid_arguments"
    assert payload["missing_phases"] == ["change"]
    assert client.calls == []


def test_state_change_workflow_rejects_bad_status_before_any_mutation(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-status-invalid",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/change",
                "assert_status": ["not-a-status"],
                "assert_contains": ["ok"],
            },
            "rollback": {
                "url": "http://target.test/restore",
                "assert_contains": ["ok"],
            },
            "readback": {
                "url": "http://target.test/state",
                "assert_contains": ["ok"],
            },
        }
    )

    assert result.output.status == "invalid_arguments"
    payload = json.loads(result.output.stdout)
    assert payload["mutation_executed"] is False
    assert client.calls == []


def test_effect_probe_cookie_path_is_preflighted_before_mutation(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-effect-probe-preflight",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/change",
                "assert_contains": ["changed"],
            },
            "rollback": {
                "url": "http://target.test/restore",
                "assert_contains": ["restored"],
            },
            "readback": {
                "url": "http://target.test/state",
                "assert_contains": ["restored"],
            },
            "effect_probe": {
                "tool_id": "browser_verify",
                "arguments": {
                    "url": "http://target.test/state",
                    "script": {"include": [{"url": "/helper.js"}]},
                    "load_cookie_jar_path": "/home/operator/session.jar",
                },
            },
        }
    )

    assert result.output.status == "invalid_arguments"
    payload = json.loads(result.output.stdout)
    assert payload["error"] == "invalid_cookie_jar_path"
    assert payload["mutation_executed"] is False
    assert payload["invalid_paths"] == ["/home/operator/session.jar"]
    assert client.calls == []


def test_credential_change_requires_an_asserted_baseline(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-credential-baseline",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/change?password_new=x&password_conf=x"
            },
            "rollback": {"url": "http://target.test/change?password_new=original&password_conf=original"},
            "readback": {"url": "http://target.test/state", "assert_contains": "ok"},
        }
    )

    assert result.output.status == "invalid_arguments"
    payload = json.loads(result.output.stdout)
    assert payload["error"] == "credential_baseline_required"


def test_credential_baseline_and_restore_readback_use_the_same_request(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-credential-readback",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {"url": "http://target.test/state", "assert_contains": "ok"},
            "change": {
                "url": "http://target.test/change?password_new=x&password_conf=x",
                "assert_contains": ["ok"],
            },
            "rollback": {
                "url": "http://target.test/rollback",
                "assert_contains": ["ok"],
            },
            "readback": {"url": "http://target.test/state/restored", "assert_contains": "ok"},
        }
    )

    assert result.output.status == "invalid_arguments"
    payload = json.loads(result.output.stdout)
    assert payload["error"] == "credential_baseline_readback_mismatch"


def test_credential_baseline_is_normalized_to_a_read_only_oracle(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-credential-baseline-mutates",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )
    baseline_url = (
        "http://target.test/change?password_new=original"
        "&password_conf=original&Change=Change"
    )

    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {"url": baseline_url, "assert_contains": "Password Changed"},
            "change": {
                "url": (
                    "http://target.test/change?password_new=temporary"
                    "&password_conf=temporary&Change=Change"
                ),
                "assert_contains": "Password Changed",
            },
            "rollback": {
                "url": baseline_url,
                "assert_contains": "Password Changed",
            },
            "readback": {"url": baseline_url, "assert_contains": "Password Changed"},
        }
    )

    assert result.output.status == "success"
    baseline = result.output.request_arguments["baseline"]
    assert baseline["method"] == "GET"
    assert baseline["url"] == "http://target.test/change?Change=Change"
    assert "password_new" not in json.dumps(baseline)


def test_credential_baseline_and_readback_normalize_only_credential_fields(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-credential-normalized-transport",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/profile?user=admin",
                "assert_contains": "Password Changed",
            },
            "change": {
                "url": (
                    "http://target.test/change?password_new=temporary"
                    "&password_conf=temporary"
                ),
                "method": "GET",
                "assert_contains": "Password Changed",
            },
            "rollback": {
                "url": (
                    "http://target.test/change?password_new=password"
                    "&password_conf=password"
                ),
                "method": "GET",
                "assert_contains": "Password Changed",
            },
            "readback": {
                "url": (
                    "http://target.test/profile?user=admin"
                    "&password_new=password&password_conf=password"
                ),
                "method": "GET",
                "assert_contains": "Password Changed",
            },
        }
    )

    assert result.output.status == "success"
    assert result.output.request_arguments["baseline"]["url"] == (
        "http://target.test/profile?user=admin"
    )
    assert result.output.request_arguments["readback"]["url"] == (
        "http://target.test/profile?user=admin"
    )


def test_state_change_workflow_accepts_target_and_url_template_aliases(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-alias",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "target": "http://target.test/change",
                "assert_contains": ["ok"],
            },
            "rollback": {
                "url_template": "http://target.test/restore",
                "assert_contains": ["ok"],
            },
            "readback": {
                "target": "http://target.test/state",
                "assert_contains": ["ok"],
            },
        }
    )

    assert result.output.status == "success"
    template_urls = [
        payload.get("url")
        for path, payload in client.calls
        if path.endswith("/web-traffic/templates")
    ]
    assert template_urls == [
        "http://target.test/change",
        "http://target.test/restore",
        "http://target.test/state",
    ]


def test_state_change_workflow_accepts_nested_request_envelopes(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-nested",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "tool_id": "curl_http_probe",
                    "arguments": {
                        "target": "http://target.test/change",
                        "assert_contains": ["ok"],
                    },
            },
            "rollback": {
                "tool_id": "curl_http_probe",
                    "request": {
                        "url": "http://target.test/restore",
                        "assert_contains": ["ok"],
                    },
            },
            "readback": {
                    "arguments": {
                        "url": "http://target.test/state",
                        "assert_contains": ["ok"],
                    },
            },
        }
    )

    assert result.output.status == "success"
    assert len([path for path, _ in client.calls if path.endswith("/web-traffic/replay")]) == 3


def test_state_change_workflow_rejects_a_rollback_that_cannot_remove_the_marker(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-restoration-preflight",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["Guestbook"],
            },
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body": "message=%3Cscript%3EXSS_MARKER%3C%2Fscript%3E",
                "assert_contains": ["XSS_MARKER"],
            },
            "post_change_readback": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["XSS_MARKER"],
            },
            "rollback": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body": "message=cleanup-marker",
                "assert_contains": ["cleanup-marker"],
            },
            "readback": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["cleanup-marker"],
            },
        }
    )

    assert result.output.status == "invalid_arguments"
    assert json.loads(result.output.stdout)["error"] == (
        "rollback_readback_does_not_prove_restoration"
    )
    assert not any(path.endswith("/web-traffic/replay") for path, _ in client.calls)


def test_state_change_workflow_supports_multipart_upload_with_verified_cleanup(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-upload",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    calls: list[tuple[str, dict[str, Any]]] = []
    uploaded = {"present": False}

    def fake_transport(tool_id: str, arguments: dict[str, Any]):
        calls.append((tool_id, dict(arguments)))
        url = str(arguments.get("url") or "")
        if url.endswith("/upload"):
            uploaded["present"] = True
            status, body = 200, "UPLOAD_MARKER accepted"
        elif url.endswith("/cleanup"):
            uploaded["present"] = False
            status, body = 404, "Not Found"
        elif url.endswith("/uploads/probe.txt") and uploaded["present"]:
            status, body = 200, "UPLOAD_MARKER"
        else:
            status, body = 404, "Not Found"
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary=f"HTTP/1.1 {status}",
            stdout={"status": status, "body": body},
            stderr="",
            command=("curl", url),
            request_arguments=arguments,
        )

    runtime._call_tool_runtime = fake_transport  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                    "url": "http://target.test/uploads/probe.txt",
                "assert_status": 404,
                "assert_not_contains": ["UPLOAD_MARKER"],
            },
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "probe.txt",
                    "content": "UPLOAD_MARKER",
                    "content_type": "text/plain",
                },
                "assert_contains": ["UPLOAD_MARKER"],
            },
            "post_change_readback": {
                    "url": "http://target.test/uploads/probe.txt",
                "assert_status": 200,
                "assert_contains": ["UPLOAD_MARKER"],
            },
            "rollback": {
                "url": "http://target.test/cleanup",
                "assert_status": 404,
                "assert_not_contains": ["UPLOAD_MARKER"],
            },
            "readback": {
                    "url": "http://target.test/uploads/probe.txt",
                "assert_status": 404,
                "assert_not_contains": ["UPLOAD_MARKER"],
            },
        }
    )

    assert result.output.status == "success"
    payload = json.loads(result.output.stdout)
    assert payload["change_verified"] is True
    assert payload["post_change_readback_verified"] is True
    assert payload["readback_verified"] is True
    assert payload["rollback_verified"] is True
    assert payload["rollback_semantic_assertion_present"] is True
    assert [tool_id for tool_id, _ in calls] == [
        "curl_http_probe",
        "curl_http_probe",
        "curl_http_probe",
        "curl_http_probe",
        "curl_http_probe",
        "curl_http_probe",
    ]
    assert [arguments["url"] for _tool_id, arguments in calls] == [
        "http://target.test/uploads/probe.txt",
        "http://target.test/upload",
        "http://target.test/uploads/probe.txt",
        "http://target.test/uploads/",
        "http://target.test/cleanup",
        "http://target.test/uploads/probe.txt",
    ]
    assert calls[1][1]["multipart_file"]["filename"] == "probe.txt"
    assert calls[1][1]["reason"] == "http_state_change_workflow:change"
    assert [arguments["reason"] for _tool_id, arguments in calls] == [
        "http_state_change_workflow:baseline",
        "http_state_change_workflow:change",
        "http_state_change_workflow:post_change_readback",
        "http_state_change_workflow:upload_parent_directory",
        "http_state_change_workflow:rollback",
        "http_state_change_workflow:readback",
    ]
    assert "assert_contains" not in calls[1][1]


def test_state_change_workflow_auto_baselines_and_injects_form_token(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-auto-token",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    calls: list[dict[str, Any]] = []

    def fake_replay(arguments: dict[str, Any]):
        calls.append(dict(arguments))
        method = str(arguments.get("method") or "GET").upper()
        body = str(arguments.get("body") or "")
        if method == "POST" and "clear=1" in body:
            response_body = "cleared"
            status = 200
        elif method == "POST":
            response_body = "marker accepted" if "user_token=tok123" in body else "token rejected"
            status = 200
        elif len(calls) == 1:
            response_body = (
                "<form><input type='hidden' name='user_token' value='tok123'>"
                "</form>"
            )
            status = 200
        elif "assert_contains" in arguments:
            response_body = "marker accepted"
            status = 200
        else:
            response_body = (
                "<form><input type='hidden' name='user_token' value='tok123'>"
                "</form>"
            )
            status = 200
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary=f"HTTP/1.1 {status}",
            stdout={
                "response_status": status,
                "response_preview": response_body,
                "url": str(arguments.get("url") or ""),
                "method": method,
            },
            stderr="",
            command=("curl", str(arguments.get("url") or "")),
            request_arguments=arguments,
        )

    runtime._call_http_replay = fake_replay  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body_type": "form",
                "body": "txtname=probe&mtxmessage=marker&btnSign=Sign+Guestbook",
                "assert_contains": ["marker accepted"],
            },
            "post_change_readback": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["marker accepted"],
            },
            "rollback": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body_type": "form",
                "body": "clear=1",
                "assert_contains": ["cleared"],
            },
            "readback": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["marker accepted"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "success"
    assert payload["auto_baseline_generated"] is True
    assert payload["auto_form_token_injected"] == "user_token"
    assert calls[0]["method"] == "GET"
    assert "user_token=tok123" in calls[1]["body"]


def test_state_change_workflow_ignores_rotated_form_tokens_for_restoration(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-rotating-token",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    calls: list[dict[str, Any]] = []

    def fake_replay(arguments: dict[str, Any]):
        calls.append(dict(arguments))
        method = str(arguments.get("method") or "GET").upper()
        body = str(arguments.get("body") or "")
        if method == "POST" and "clear=1" in body:
            response_body, status = "cleared", 200
        elif method == "POST":
            response_body, status = "marker accepted", 200
        else:
            token = "tok-baseline" if len(calls) == 1 else "tok-readback"
            response_body = (
                "<form><input type='hidden' name='user_token' value='"
                + token
                + "'></form>"
            )
            status = 200
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary=f"HTTP/1.1 {status}",
            stdout={
                "response_status": status,
                "response_preview": response_body,
                "url": str(arguments.get("url") or ""),
                "method": method,
            },
            stderr="",
            command=("curl", str(arguments.get("url") or "")),
            request_arguments=arguments,
        )

    runtime._call_http_replay = fake_replay  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/state",
                "method": "POST",
                "body_type": "form",
                "body": "value=changed",
                "assert_contains": ["marker accepted"],
            },
            "rollback": {
                "url": "http://target.test/state",
                "method": "POST",
                "body_type": "form",
                "body": "clear=1",
                "assert_contains": ["cleared"],
            },
            "readback": {
                "url": "http://target.test/state",
                "assert_not_contains": ["marker accepted"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "success"
    assert payload["auto_baseline_generated"] is True
    assert payload["restored_to_baseline"] is True
    assert calls[0]["method"] == "GET"
    assert str(calls[-1].get("method") or "GET").upper() == "GET"


def test_upload_workflow_synthesizes_absence_baseline_for_cleanup(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-upload-auto-baseline",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    calls: list[dict[str, Any]] = []

    def fake_transport(tool_id: str, arguments: dict[str, Any]):
        calls.append(dict(arguments))
        url = str(arguments.get("url") or "")
        method = str(arguments.get("method") or "GET").upper()
        if url.endswith("/upload"):
            status, body = 200, "uploaded"
        elif url.endswith("/uploads/probe.php") and method == "GET" and len(calls) == 3:
            status, body = 200, "UPLOAD_MARKER"
        elif url.endswith("/cleanup"):
            status, body = 200, "deleted"
        else:
            status, body = 404, "Not Found"
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary=f"HTTP/1.1 {status}",
            stdout={"status": status, "body": body},
            stderr="",
            command=("curl", url),
            request_arguments=arguments,
        )

    runtime._call_tool_runtime = fake_transport  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "probe.php",
                    "content": "UPLOAD_MARKER",
                    "content_type": "application/x-php",
                },
                "assert_contains": ["uploaded"],
            },
            "post_change_readback": {
                "url": "http://target.test/uploads/probe.php",
                "assert_contains": ["UPLOAD_MARKER"],
                "load_cookie_jar_path": "artifacts/session.jar",
            },
            "rollback": {
                "url": "http://target.test/cleanup",
                "assert_contains": ["deleted"],
            },
            "readback": {
                "url": "http://target.test/uploads/probe.php",
                "assert_not_contains": ["UPLOAD_MARKER"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "success"
    assert payload["auto_baseline_generated"] is True
    assert payload["baseline"]["status"] == 404
    assert payload["restored_to_baseline"] is True
    assert calls[0]["url"] == "http://target.test/uploads/probe.php"
    assert calls[0]["method"] == "GET"


def test_upload_workflow_probes_parent_directory_before_cleanup(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-upload-parent-probe",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    calls: list[tuple[str, dict[str, Any]]] = []
    state = {"uploaded": False}

    def fake_transport(tool_id: str, arguments: dict[str, Any]):
        calls.append((tool_id, dict(arguments)))
        url = str(arguments.get("url") or "")
        method = str(arguments.get("method") or "GET").upper()
        if url.endswith("/upload") and method == "POST":
            state["uploaded"] = True
            status, body = 200, "File uploaded"
        elif url.endswith("/uploads/probe.php") and state["uploaded"]:
            status, body = 200, "UPLOAD_MARKER"
        elif url.endswith("/uploads/"):
            status = 200
            body = (
                '<a href="probe.php">probe.php</a>'
                if state["uploaded"]
                else "<html></html>"
            )
        elif url.endswith("/cleanup"):
            state["uploaded"] = False
            status, body = 200, "deleted"
        else:
            status, body = 404, "Not Found"
        return runtime._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=f"HTTP/1.1 {status}",
            stdout={
                "response_status": status,
                "response_preview": body,
                "url": url,
                "method": method,
            },
            stderr="",
            command=("curl", url),
            request_arguments=arguments,
        )

    runtime._call_tool_runtime = fake_transport  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/uploads/probe.php",
                "assert_not_contains": ["UPLOAD_MARKER"],
            },
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "multipart_file": {
                    "name": "uploaded",
                    "filename": "probe.php",
                    "content": "UPLOAD_MARKER",
                },
                "assert_status": 200,
            },
            "post_change_readback": {
                "url": "http://target.test/uploads/probe.php",
                "assert_contains": ["UPLOAD_MARKER"],
            },
            "rollback": {
                "url": "http://target.test/cleanup",
                "method": "POST",
                "assert_contains": ["deleted"],
            },
            "readback": {
                "url": "http://target.test/uploads/probe.php",
                "assert_not_contains": ["UPLOAD_MARKER"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    urls = [arguments.get("url") for _tool_id, arguments in calls]
    assert result.output.status == "success"
    assert urls.index("http://target.test/uploads/") < urls.index(
        "http://target.test/cleanup"
    )
    assert "exposure_observed" not in payload["upload_parent_directory_probe"]
    parent_call = next(
        arguments
        for _tool_id, arguments in calls
        if arguments.get("url") == "http://target.test/uploads/"
    )
    assert "load_cookie_jar_path" not in parent_call
    assert payload["typed_evidence_facts"][0]["kind"] == (
        "upload_parent_directory_observation"
    )


def test_upload_parent_autoindex_is_not_the_uploaded_artifact_readback(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-upload-parent-not-artifact",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    def fake_transport(tool_id: str, arguments: dict[str, Any]):
        url = str(arguments.get("url") or "")
        method = str(arguments.get("method") or "GET").upper()
        if url.endswith("/upload") and method == "POST":
            status, body = 200, "file upload form"
        elif url.endswith("/uploads/"):
            status, body = 200, '<a href="probe.txt">probe.txt</a>'
        elif url.endswith("/uploads/probe.txt") and method == "DELETE":
            status, body = 200, "deleted"
        elif url.endswith("/uploads/probe.txt"):
            status, body = 404, "Not Found"
        else:
            status, body = 200, "File Upload"
        return runtime._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=f"HTTP/1.1 {status}",
            stdout={"status": status, "body": body},
            stderr="",
            command=("curl", url),
            request_arguments=arguments,
        )

    runtime._call_tool_runtime = fake_transport  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/uploads/probe.txt",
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
                "url": "http://target.test/uploads/",
                "assert_contains": ["probe.txt"],
            },
            "rollback": {
                "url": "http://target.test/uploads/probe.txt",
                "method": "DELETE",
                "assert_status": 200,
            },
            "readback": {
                "url": "http://target.test/uploads/probe.txt",
                "assert_status": 404,
                "assert_not_contains": ["probe.txt"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "failed"
    assert payload["stage"] == "post_change_readback"
    assert payload["change_verified"] is False


def test_stored_xss_workflow_proves_browser_execution_and_restoration(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-stored-xss-full-proof",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    calls: list[tuple[str, dict[str, Any]]] = []
    stored = {"marker": False}

    def fake_replay(arguments: dict[str, Any]):
        calls.append(("curl_http_probe", dict(arguments)))
        method = str(arguments.get("method") or "GET").upper()
        body = str(arguments.get("body") or "")
        if method == "POST" and "STORED_MARKER" in body:
            stored["marker"] = True
            response_body = "Guestbook entry accepted: STORED_MARKER"
        elif method == "POST" and "clear=1" in body:
            stored["marker"] = False
            response_body = "Guestbook cleared"
        elif stored["marker"]:
            response_body = "<script>document.title='STORED_MARKER'</script>STORED_MARKER"
        else:
            response_body = "clean guestbook"
        if method == "GET" and not stored["marker"]:
            response_body += (
                '<form method="post"><input type="hidden" name="user_token" '
                'value="tok123"></form>'
            )
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary="HTTP/1.1 200",
            stdout={
                "response_status": 200,
                "response_preview": response_body,
                "url": str(arguments.get("url") or ""),
                "method": method,
            },
            stderr="",
            command=("curl", str(arguments.get("url") or "")),
            request_arguments=arguments,
        )

    def fake_runtime(tool_id: str, arguments: dict[str, Any]):
        calls.append((tool_id, dict(arguments)))
        return runtime._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary="browser execution observed",
            stdout={
                "execution_observed": stored["marker"],
                "execution_assertions": [
                    {
                        "script": "document.title === 'STORED_MARKER'",
                        "satisfied": stored["marker"],
                    }
                ],
            },
            stderr="",
            command=("browser", str(arguments.get("url") or "")),
            request_arguments=arguments,
        )

    runtime._call_http_replay = fake_replay  # type: ignore[method-assign]
    runtime._call_tool_runtime = fake_runtime  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body_type": "form",
                "body": "txtname=probe&mtxmessage=STORED_MARKER&btnSign=Sign+Guestbook",
                "assert_contains": ["STORED_MARKER"],
            },
            "post_change_readback": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["STORED_MARKER"],
            },
            "effect_probe": {
                "tool_id": "browser_verify",
                "arguments": {
                    "url": "http://target.test/guestbook",
                    "assertion": "runtime",
                    "script": "document.title === 'STORED_MARKER'",
                },
            },
            "rollback": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body_type": "form",
                "body": "clear=1",
                "assert_contains": ["Guestbook cleared"],
            },
            "readback": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["STORED_MARKER"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "success"
    assert payload["stage"] == "completed"
    assert payload["auto_baseline_generated"] is True
    assert payload["auto_form_token_injected"] == "user_token"
    assert payload["effect_probe_verified"] is True
    assert payload["restored_to_baseline"] is True
    assert payload["rollback_verified"] is True
    assert [tool_id for tool_id, _arguments in calls] == [
        "curl_http_probe",
        "curl_http_probe",
        "curl_http_probe",
        "browser_verify",
        "curl_http_probe",
        "curl_http_probe",
    ]
    assert "user_token=tok123" in calls[1][1]["body"]
    assert calls[3][1]["url"] == "http://target.test/guestbook"


def test_state_change_workflow_runs_stored_effect_probe_before_rollback(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-browser-effect",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    calls: list[tuple[str, dict[str, Any]]] = []

    def fake_runtime(tool_id: str, arguments: dict[str, Any]):
        calls.append((tool_id, dict(arguments)))
        if tool_id == "browser_verify":
            return runtime._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary="browser execution observed",
                stdout={"execution_observed": True},
                stderr="",
                command=("browser", arguments.get("url", "")),
                request_arguments=arguments,
            )
        status, body = 200, "STORED_MARKER"
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary=f"HTTP/1.1 {status}",
            stdout={"status": status, "body": body},
            stderr="",
            command=("curl", str(arguments.get("url") or "")),
            request_arguments=arguments,
        )

    def fake_replay(arguments: dict[str, Any]):
        calls.append(("curl_http_probe", dict(arguments)))
        body = (
            "clean"
            if arguments.get("assert_not_contains")
            else "STORED_MARKER"
        )
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary="HTTP/1.1 200",
            stdout={
                "response_status": 200,
                "response_preview": body,
                "url": str(arguments.get("url") or ""),
                "method": str(arguments.get("method") or "GET"),
            },
            stderr="",
            command=("curl", str(arguments.get("url") or "")),
            request_arguments=arguments,
        )

    runtime._call_tool_runtime = fake_runtime  # type: ignore[method-assign]
    runtime._call_http_replay = fake_replay  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["STORED_MARKER"],
            },
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body": "message=STORED_MARKER",
                "assert_contains": ["STORED_MARKER"],
            },
            "post_change_readback": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["STORED_MARKER"],
            },
            "effect_probe": {
                "tool_id": "browser_verify",
                "arguments": {
                    "url": "http://target.test/guestbook",
                    "script": "document.title === 'STORED_MARKER'",
                    "assertion": "runtime",
                },
            },
            "rollback": {
                "url": "http://target.test/guestbook/clear",
                "assert_not_contains": ["STORED_MARKER"],
            },
            "readback": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["STORED_MARKER"],
            },
        }
    )

    assert result.output.status == "success"
    payload = json.loads(result.output.stdout)
    assert payload["effect_probe_verified"] is True
    assert payload["effect_probe"]["payload"]["execution_observed"] is True
    assert [tool_id for tool_id, _arguments in calls] == [
        "curl_http_probe",
        "curl_http_probe",
        "curl_http_probe",
        "browser_verify",
        "curl_http_probe",
        "curl_http_probe",
    ]
    assert calls[3][1]["url"] == "http://target.test/guestbook"
    assert calls[3][1]["reason"] == "http_state_change_workflow:effect_probe"
    assert calls[4][1]["url"] == "http://target.test/guestbook/clear"


def test_stored_xss_browser_execution_proves_change_without_response_echo(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-stored-xss-effect-without-echo",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    def fake_runtime(tool_id: str, arguments: dict[str, Any]):
        if tool_id == "browser_verify":
            return runtime._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary="runtime execution observed",
                stdout={
                    "execution_observed": True,
                    "url": "http://target.test/guestbook",
                    "title": "R161_STORED_MARKER",
                },
                stderr="",
                command=("browser", arguments.get("url", "")),
                request_arguments=arguments,
            )
        raise AssertionError(tool_id)

    def fake_replay(arguments: dict[str, Any]):
        # The write and readback return ordinary pages, not the stored marker.
        body = "clean" if arguments.get("assert_not_contains") else "normal response"
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary="HTTP/1.1 200",
            stdout={
                "response_status": 200,
                "response_preview": body,
                "url": str(arguments.get("url") or ""),
                "method": str(arguments.get("method") or "GET"),
            },
            stderr="",
            command=("curl", str(arguments.get("url") or "")),
            request_arguments=arguments,
        )

    runtime._call_tool_runtime = fake_runtime  # type: ignore[method-assign]
    runtime._call_http_replay = fake_replay  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["R161_STORED_MARKER"],
            },
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "body": "txtName=R161_STORED_MARKER&mtxMessage=payload",
                "assert_contains": ["R161_STORED_MARKER"],
            },
            "post_change_readback": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["R161_STORED_MARKER"],
            },
            "effect_probe": {
                "tool_id": "browser_verify",
                "arguments": {
                    "url": "http://target.test/guestbook",
                    "script": "document.title === 'R161_STORED_MARKER'",
                },
            },
            "rollback": {
                "url": "http://target.test/guestbook/clear",
                "assert_not_contains": ["R161_STORED_MARKER"],
            },
            "readback": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["R161_STORED_MARKER"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "success"
    assert payload["change_verified"] is True
    assert payload["post_change_readback_verified"] is True
    assert payload["effect_probe_verified"] is True
    assert payload["rollback_verified"] is True


def test_invalid_state_change_effect_probe_stops_before_mutation(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-invalid-probe",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    calls: list[tuple[str, dict[str, Any]]] = []
    runtime._call_tool_runtime = lambda tool_id, arguments: calls.append(
        (tool_id, dict(arguments))
    )  # type: ignore[method-assign]

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/change",
                "method": "POST",
                "assert_contains": ["changed"],
            },
            "effect_probe": {"tool_id": "curl_http_probe", "arguments": {"url": "x"}},
            "rollback": {
                "url": "http://target.test/rollback",
                "assert_contains": ["restored"],
            },
            "readback": {
                "url": "http://target.test/readback",
                "assert_contains": ["restored"],
            },
        }
    )

    assert result.output.status == "invalid_arguments"
    assert "effect_probe_invalid" in result.output.stderr
    assert calls == []


def test_failed_state_change_effect_probe_still_runs_compensation(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-failed-effect",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    calls: list[str] = []

    def fake_runtime(tool_id: str, arguments: dict[str, Any]):
        calls.append(tool_id)
        return runtime._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary="browser loaded without execution",
            stdout={"execution_observed": False},
            stderr="",
            command=("browser", arguments.get("url", "")),
            request_arguments=arguments,
        )

    def fake_replay(arguments: dict[str, Any]):
        calls.append("curl_http_probe")
        body = "clean" if arguments.get("assert_not_contains") else "STORED_MARKER"
        return runtime._synthetic_result(
            tool_id="curl_http_probe",
            status="success",
            summary="HTTP/1.1 200",
            stdout={
                "response_status": 200,
                "response_preview": body,
                "url": str(arguments.get("url") or ""),
                "method": str(arguments.get("method") or "GET"),
            },
            stderr="",
            command=("curl", str(arguments.get("url") or "")),
            request_arguments=arguments,
        )

    runtime._call_tool_runtime = fake_runtime  # type: ignore[method-assign]
    runtime._call_http_replay = fake_replay  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["STORED_MARKER"],
            },
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "assert_contains": ["STORED_MARKER"],
            },
            "post_change_readback": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["STORED_MARKER"],
            },
            "effect_probe": {
                "tool_id": "browser_verify",
                "arguments": {"url": "http://target.test/guestbook"},
            },
            "rollback": {
                "url": "http://target.test/guestbook/clear",
                "assert_not_contains": ["STORED_MARKER"],
            },
            "readback": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["STORED_MARKER"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "failed"
    assert payload["stage"] == "effect_probe"
    assert payload["effect_probe_verified"] is False
    assert payload["rollback_verified"] is True
    assert calls[-2:] == ["curl_http_probe", "curl_http_probe"]


def test_state_change_workflow_does_not_report_login_page_as_success_and_still_rolls_back(
    tmp_path,
) -> None:
    class _FailedAssertionClient(_FakeWorkflowClient):
        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            response = super().post_json(path, payload)
            if path.endswith("/web-traffic/replay"):
                response["response_preview"] = "Login"
                response["assertion_results"] = {
                    str(marker): False
                    for marker in payload.get("assert_contains") or ()
                }
            return response

    config_path = _write_minimal_config(tmp_path)
    client = _FailedAssertionClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-auth",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/change",
                "assert_contains": ["Password Changed"],
            },
            "rollback": {
                "url": "http://target.test/restore",
                "assert_contains": ["Password Changed"],
            },
            "readback": {
                "url": "http://target.test/state",
                "assert_contains": ["password_new"],
            },
        }
    )

    assert result.output.status == "failed"
    payload = json.loads(result.output.stdout)
    assert payload["stage"] == "rollback"
    assert payload["change_verified"] is False
    assert payload["rollback_attempted"] is True
    assert payload["rollback_executed"] is True
    assert payload["rollback_verified"] is False
    assert payload["readback_verified"] is False
    assert len([path for path, _ in client.calls if path.endswith("/web-traffic/replay")]) == 3


def test_state_change_assertions_use_full_response_results_not_preview_truncation(
    tmp_path,
) -> None:
    class _LongPageClient(_FakeWorkflowClient):
        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            response = super().post_json(path, payload)
            if path.endswith("/web-traffic/replay"):
                response["response_preview"] = "x" * 800
                response["assertion_results"] = {
                    str(marker): True
                    for marker in payload.get("assert_contains") or ()
                }
            return response

    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_LongPageClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-long-page-assertion",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/account",
                "assert_contains": ["Password Changed"],
            },
            "change": {
                "url": "http://target.test/change",
                "method": "POST",
                "body": "password_new=new&password_conf=new&Change=Change",
                "assert_contains": ["Password Changed"],
            },
            "post_change_readback": {
                "url": "http://target.test/account",
                "assert_contains": ["Password Changed"],
            },
            "rollback": {
                "url": "http://target.test/change",
                "method": "POST",
                "body": "password_new=old&password_conf=old&Change=Change",
                "assert_contains": ["Password Changed"],
            },
            "readback": {
                "url": "http://target.test/account",
                "assert_contains": ["Password Changed"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "success"
    assert payload["change_verified"] is True
    assert payload["rollback_verified"] is True
    assert payload["readback_verified"] is True


def test_state_change_workflow_requires_rollback(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )
    result = runtime._call_http_state_change_workflow(
        {"change": {"url": "http://target.test/change"}}
    )
    assert result.output.status == "invalid_arguments"
    assert "rollback" in result.output.summary


def test_state_change_workflow_rejects_status_only_pseudo_mutations(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-status-only-mutation",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/upload",
                "method": "POST",
                "assert_status": 200,
            },
            "rollback": {
                "url": "http://target.test/cleanup",
                "method": "DELETE",
                "assert_status": 200,
            },
            "readback": {
                "url": "http://target.test/uploads",
                "assert_status": 200,
            },
        }
    )

    assert result.output.status == "invalid_arguments"
    payload = json.loads(result.output.stdout)
    assert payload["error"] == "content_assertion_required"
    assert payload["missing_phases"] == ["change", "readback"]
    assert client.calls == []


def test_one_shot_state_change_requests_are_blocked(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {"target_phase": "l3_safe_validation"}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    assert runtime._state_change_tool_forbidden(
        "curl_http_probe",
        {
            "url": "http://target.test/change?password_new=x&password_conf=x",
            "reason": "tokenless state-change probe",
        },
    )
    assert not runtime._state_change_tool_forbidden(
        "curl_http_probe",
        {"url": "http://target.test/page", "reason": "read response"},
    )


def test_state_change_workflow_preserves_server_side_assertions(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-assertions",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "change": {
                "url": "http://target.test/change",
                "assert_contains": ["Password Changed"],
            },
            "rollback": {
                "url": "http://target.test/restore",
                "assert_contains": ["Password Changed"],
            },
            "readback": {
                "url": "http://target.test/state",
                "assert_contains": ["password_new"],
            },
        }
    )

    assert result.output.status == "success"
    payload = json.loads(result.output.stdout)
    assert payload["change"]["assertions"] == {"Password Changed": True}
    assert payload["rollback"]["assertions"] == {"Password Changed": True}
    assert payload["readback"]["assertions"] == {"password_new": True}


def test_state_change_template_accepts_scalar_query_params(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-scalar-query",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    template_id = runtime._ensure_web_traffic_template(
        {
            "method": "GET",
            "url": "http://target.test/vulnerabilities/brute/",
            "query_params": {
                "username": "admin",
                "password": "password",
                "Login": "",
            },
        }
    )

    assert template_id == "tpl-1"
    template_payload = next(
        payload
        for path, payload in client.calls
        if path.endswith("/web-traffic/templates")
    )
    assert template_payload["query_params"] == {
        "Login": [""],
        "password": ["password"],
        "username": ["admin"],
    }


def test_http_intruder_accepts_scalar_query_params_as_real_fields(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-intruder-scalar-query",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    result = runtime._call_http_intruder(
        {
            "method": "GET",
            "url": "http://target.test/vulnerabilities/brute/",
            "query_params": {
                "username": "admin",
                "password": "password",
                "Login": "Login",
            },
            "insertion_point": "query:password",
            "payloads": ["wrong-1", "wrong-2", "wrong-3", "wrong-4", "password"],
            "known_valid_payload": "password",
        }
    )

    assert result.output.status != "invalid_arguments", result.output.summary
    template_payload = next(
        payload
        for path, payload in client.calls
        if path.endswith("/web-traffic/templates")
    )
    assert template_payload["query_params"]["username"] == ["admin"]
    assert template_payload["query_params"]["password"] == ["password"]
    assert template_payload["query_params"]["Login"] == ["Login"]


def test_state_change_workflow_applies_shared_headers_and_string_assertions(
    tmp_path,
) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-shared-headers",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "safe_mode", "target": {}},
    )

    result = runtime._call_http_state_change_workflow(
        {
            "headers": {"Cookie": "PHPSESSID=session; security=low"},
                "baseline": {
                    "url": "http://target.test/change",
                    "assert_contains": "blocked",
                },
            "change": {
                "url": "http://target.test/change",
                "assert_contains": "blocked",
            },
            "post_change_readback": {
                    "url": "http://target.test/change",
                "assert_contains": "blocked",
            },
            "rollback": {
                "url": "http://target.test/restore",
                "assert_contains": "blocked",
            },
            "readback": {
                    "url": "http://target.test/change",
                    "assert_contains": "blocked",
            },
        }
    )

    assert result.output.status == "success"
    replay_payloads = [
        payload
        for path, payload in client.calls
        if path.endswith("/web-traffic/replay")
    ]
    assert len(replay_payloads) == 5
    assert all(
        payload["headers_override"]
        == {"Cookie": "PHPSESSID=session; security=low"}
        for payload in replay_payloads
    )


def test_g42_poc_sandbox_run_isolates_runs_and_cleans_up(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    registry = ToolRegistry.from_file(str(ROOT / "configs" / "tool-registry.yaml"))
    store = EvidenceStore(tmp_path / "runs" / "run-1")
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    output = executor.execute(
        registry.get("poc_sandbox_run"),
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                "poc_sandbox_run",
                {
                    "name": "demo",
                    "script": (
                        "import json, os\n"
                        "print(json.loads(os.environ['POC_INPUTS_JSON']))\n"
                        "open('out.txt', 'w').write('ok')\n"
                    ),
                    "inputs": {"x": 1},
                },
            ),
        ),
    )

    assert output.status == "success"
    payload = json.loads(output.stdout)
    assert payload["type"] == "poc_sandbox_run"
    assert payload["cleaned_up"] is True
    assert payload["returncode"] == 0
    assert Path(payload["sandbox_dir"]).exists() is False
    assert "x" in payload["inputs_keys"]
    assert payload["stdout_preview"].strip() == "{'x': 1}"


def test_g42_poc_sandbox_run_rejects_missing_script(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    registry = ToolRegistry.from_file(str(ROOT / "configs" / "tool-registry.yaml"))
    store = EvidenceStore(tmp_path / "runs" / "run-1")
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    output = executor.execute(
        registry.get("poc_sandbox_run"),
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall("poc_sandbox_run", {"name": "empty"}),
        ),
    )
    assert output.status in {"failed", "invalid_arguments"}
    assert "script" in output.summary


def test_http_intruder_rejects_marker_only_and_weak_credential_repetition(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-intruder-contract",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )
    base = {
        "url": "http://target.test/login.php",
        "method": "POST",
        "body": "username=admin&password=password",
        "body_type": "form",
        "boolean_diff": True,
    }

    marker = runtime._call_http_intruder(
        {**base, "insertion_point": "PASSMARK", "payloads": ["wrong"]}
    )
    marker_payload = json.loads(marker.output.stdout)
    assert marker.output.status == "invalid_arguments"
    assert marker_payload["error"] == "insertion_point_format_invalid"

    short = runtime._call_http_intruder(
        {**base, "insertion_point": "form:password", "payloads": ["a", "b"]}
    )
    short_payload = json.loads(short.output.stdout)
    assert short.output.status == "invalid_arguments"
    assert short_payload["error"] == "credential_repetition_requires_five_payloads"
    assert "form:password" in short_payload["available_insertion_points"]

    absent = runtime._call_http_intruder(
        {
            **base,
            "insertion_point": "form:not_present",
            "payloads": ["a", "b", "c", "d", "e"],
        }
    )
    absent_payload = json.loads(absent.output.stdout)
    assert absent.output.status == "invalid_arguments"
    assert absent_payload["error"] == "insertion_point_not_in_request"

    query_short = runtime._call_http_intruder(
        {
            "url": "http://target.test/login?username=admin&password=password",
            "method": "GET",
            "insertion_point": "query:password",
            "payloads": ["a", "b"],
            "boolean_diff": True,
        }
    )
    query_short_payload = json.loads(query_short.output.stdout)
    assert query_short.output.status == "invalid_arguments"
    assert (
        query_short_payload["error"]
        == "credential_repetition_requires_five_payloads"
    )
    assert "query:password" in query_short_payload["available_insertion_points"]

    json_absent = runtime._call_http_intruder(
        {
            "url": "http://target.test/api/login",
            "method": "POST",
            "body": '{"username":"admin","password":"password"}',
            "body_type": "json",
            "insertion_point": "json:missing",
            "payloads": ["a", "b", "c", "d", "e"],
            "boolean_diff": True,
        }
    )
    json_absent_payload = json.loads(json_absent.output.stdout)
    assert json_absent.output.status == "invalid_arguments"
    assert json_absent_payload["error"] == "insertion_point_not_in_request"
    assert "json:password" in json_absent_payload["available_insertion_points"]

    header_absent = runtime._call_http_intruder(
        {
            "url": "http://target.test/api",
            "method": "GET",
            "headers": {"X-Trace": "baseline"},
            "insertion_point": "header:X-Missing",
            "payloads": ["a", "b"],
            "boolean_diff": True,
        }
    )
    header_absent_payload = json.loads(header_absent.output.stdout)
    assert header_absent.output.status == "invalid_arguments"
    assert header_absent_payload["error"] == "insertion_point_not_in_request"


def test_http_intruder_infers_real_form_field_and_comma_payload_list(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-intruder-normalize",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    result = runtime._call_http_intruder(
        {
            "url": "http://target.test/login.php",
            "method": "POST",
            "body": "username=admin&password=password",
            "body_type": "form",
            "insertion_point": "password",
            "payloads": "bad1,bad2,bad3,bad4,bad5,password",
            "boolean_diff": True,
        }
    )

    assert result.output.status == "success"
    run_call = next(
        payload
        for path, payload in client.calls
        if path.endswith("/web-traffic/intruder:run")
    )
    assert run_call["insertion_point"] == "form:password"
    assert len(run_call["payloads"]) == 6


def test_http_intruder_repairs_absent_query_kind_when_body_has_field(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-intruder-remap",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    result = runtime._call_http_intruder(
        {
            "url": "http://target.test/login.php",
            "method": "POST",
            "body": "username=admin&password=password",
            "body_type": "form",
            "insertion_point": "query:password",
            "payloads": ["a", "b", "c", "d", "e"],
            "boolean_diff": True,
        }
    )

    assert result.output.status == "success"
    run_call = next(
        payload
        for path, payload in client.calls
        if path.endswith("/web-traffic/intruder:run")
    )
    assert run_call["insertion_point"] == "form:password"


def test_http_intruder_all_matched_is_not_a_validity_oracle(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _AllMatchedIntruderClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-intruder-all-matched",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    result = runtime._call_http_intruder(
        {
            "url": "http://target.test/login.php",
            "method": "POST",
            "body": "username=admin&password=password",
            "body_type": "form",
            "insertion_point": "password",
            "payloads": ["bad1", "bad2", "bad3", "bad4", "bad5", "password"],
            "boolean_diff": True,
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "failed"
    assert payload["evidence_ready"] is False
    assert payload["ambiguity"] == "all_payloads_matched"
    assert payload["differential_profile"]["all_payloads_matched"] is True
    assert payload["differential_profile"]["discriminating_match"] is False


def test_http_intruder_reports_known_valid_control_membership(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_AllMatchedIntruderClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-intruder-known-valid",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    result = runtime._call_http_intruder(
        {
            "url": "http://target.test/login.php",
            "method": "POST",
            "body": "username=admin&password=password",
            "body_type": "form",
            "insertion_point": "password",
            "payloads": ["bad1", "bad2", "bad3", "bad4", "bad5", "password"],
            "known_valid_payload": "password",
            "boolean_diff": True,
        }
    )

    payload = json.loads(result.output.stdout)
    assert payload["known_valid_payload_matched"] is True


def test_http_intruder_exposes_the_unmatched_validity_side(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _MixedIntruderClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-intruder-mixed",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    result = runtime._call_http_intruder(
        {
            "url": "http://target.test/login.php",
            "method": "POST",
            "body": "username=admin&password=password",
            "body_type": "form",
            "insertion_point": "password",
            "payloads": ["bad1", "bad2", "bad3", "bad4", "bad5", "password"],
            "boolean_diff": True,
        }
    )

    payload = json.loads(result.output.stdout)
    assert payload["evidence_ready"] is True
    assert payload["matched_count"] == 5
    assert payload["unmatched_preview"] == [
        {
            "index": 5,
            "payload": "password",
            "response_status": 200,
            "response_length": 180,
            "duration_ms": 10,
            "response_preview": "Welcome admin",
        }
    ]


def test_web_traffic_template_splits_inline_query_into_query_params(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    client = _FakeWorkflowClient()
    runtime = _TaskToolRuntime(
        client=client,  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-template-query",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    runtime._ensure_web_traffic_template(
        {
            "url": "http://target.test/brute/?username=admin&password=password&Login=Login",
            "method": "GET",
            "query_params": {"Login": ["Override"]},
        }
    )

    template_call = next(
        payload
        for path, payload in client.calls
        if path.endswith("/web-traffic/templates")
    )
    assert template_call["url"] == "http://target.test/brute/"
    assert template_call["query_params"] == {
        "Login": ["Override"],
        "username": ["admin"],
        "password": ["password"],
    }


def test_browser_verify_normalizes_script_string_and_assertion_alias() -> None:
    normalized = _normalize_browser_verify_arguments(
        {
            "url": "http://target.test/guestbook",
            "script": "document.title === 'STORED_MARKER'",
            "assertion": "runtime",
        }
    )

    assert normalized == {
        "url": "http://target.test/guestbook",
        "script": {
            "kind": "expect",
            "script": "document.title === 'STORED_MARKER'",
        },
    }


def test_browser_verify_unwraps_json_string_action_sequences() -> None:
    actions = {
        "actions": [
            {"kind": "fill", "selector": "[name='txtname']", "value": "probe"},
            {"kind": "fill", "selector": "[name='mtxmessage']", "value": "marker"},
            {"kind": "click", "selector": "form input[type='submit']"},
            {"kind": "expect", "script": "document.title.includes('marker')"},
        ]
    }

    normalized = _normalize_browser_verify_arguments(
        {"url": "http://target.test/xss_s", "script": json.dumps(actions)}
    )

    assert normalized["script"] == actions
    assert normalized["script"]["actions"][0]["kind"] == "fill"


def test_helper_subprocesses_emit_utf8_on_non_utf8_console_codepages() -> None:
    completed = _run_subprocess_cancellable(
        [sys.executable, "-c", "print('\\u00a0')"],
        timeout=10,
        cancellation=None,
        env=_utf8_process_env(),
    )

    assert completed.returncode == 0
    assert completed.stdout.rstrip("\r\n") == "\u00a0"


def test_curl_multipart_file_path_reads_agent_owned_content(tmp_path) -> None:
    artifact = tmp_path / "artifacts" / "upload.php"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("<?php echo 'UPLOAD_MARKER'; ?>", encoding="utf-8")
    tool = ToolSpec(
        id="curl_http_probe",
        binary="curl",
        category="web_enumeration",
        phases=("validation",),
        risk_level="low",
        timeout_seconds=30,
    )

    plan = _build_curl_http_probe(
        tool,
        {
            "url": "http://target.test/upload",
            "method": "POST",
            "multipart_file": {
                "name": "uploaded",
                "filename": "probe.php",
                "path": str(artifact),
            },
        },
    )

    assert plan.stdin == "<?php echo 'UPLOAD_MARKER'; ?>"
    assert "uploaded=@-;filename=probe.php" in " ".join(plan.argv)


def test_state_change_failure_exposes_exact_form_repair_facts(tmp_path) -> None:
    config_path = _write_minimal_config(tmp_path)
    runtime = _TaskToolRuntime(
        client=_FakeWorkflowClient(),  # type: ignore[arg-type]
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng-state-change-repair-facts",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        ),
        task={"task_id": "t1", "metadata": {}},
        envelope={"risk_mode": "open_mode", "target": {}},
    )

    def fake_transport(tool_id: str, arguments: dict[str, Any]):
        body = (
            '<form action="/guestbook" method="POST">'
            '<input name="txtName" type="text" required>'
            '<textarea name="mtxMessage"></textarea>'
            '<input name="btnSign" type="submit" value="Sign Guestbook">'
            "</form>"
        )
        return runtime._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary="HTTP/1.1 200",
            stdout={"response_status": 200, "response_preview": body},
            stderr="",
            command=("curl", str(arguments.get("url") or "")),
            request_arguments=arguments,
        )

    runtime._call_tool_runtime = fake_transport  # type: ignore[method-assign]
    result = runtime._call_http_state_change_workflow(
        {
            "baseline": {
                "url": "http://target.test/guestbook",
                "assert_contains": ["txtname"],
            },
            "change": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "multipart_fields": {"txtName": "probe", "mtxMessage": "probe"},
                "assert_contains": ["probe"],
            },
            "rollback": {
                "url": "http://target.test/guestbook",
                "method": "POST",
                "multipart_fields": {"btnClear": "Clear Guestbook"},
            },
            "readback": {
                "url": "http://target.test/guestbook",
                "assert_not_contains": ["probe"],
            },
        }
    )

    payload = json.loads(result.output.stdout)
    assert result.output.status == "failed"
    assert payload["stage"] == "baseline"
    repair = payload["repair_facts"]
    assert repair["failure_stage"] == "baseline"
    assert repair["available_form_method"] == "POST"
    assert repair["available_form_action"] == "/guestbook"
    assert [row["name"] for row in repair["available_fields"]] == [
        "txtName",
        "mtxMessage",
        "btnSign",
    ]
    assert repair["available_fields"][0]["required"] is True
