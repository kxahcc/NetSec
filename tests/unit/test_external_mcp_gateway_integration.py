from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    _AgentWorkerStreamInterrupted,
    AgentWorkerRunnerConfig,
    _TaskToolRuntime,
    _post_tool_loop_turn,
)
from netsec_control_plane.agent_interrupts import (  # noqa: E402
    clear_agent_task_interrupt,
    signal_agent_task_interrupt,
)


class _ExternalMCPClient:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = list(responses)
        self.posts: list[tuple[str, dict[str, Any]]] = []

    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.posts.append((path, payload))
        if not self.responses:
            raise AssertionError("unexpected external MCP control-plane call")
        return self.responses.pop(0)


def _runtime(tmp_path: Path, responses: list[dict[str, Any]]) -> tuple[_TaskToolRuntime, _ExternalMCPClient]:
    config_text = (ROOT / "configs" / "shared" / "runtime.defaults.yaml").read_text(encoding="utf-8")
    config_path = tmp_path / "runtime.yaml"
    config_path.write_text(
        config_text.replace(
            "output_dir: artifacts/runs",
            f"output_dir: {(tmp_path / 'runs').as_posix()}",
        ).replace(
            "allowed_hosts: []",
            "allowed_hosts: [127.0.0.1]",
        ),
        encoding="utf-8",
    )
    client = _ExternalMCPClient(responses)
    runtime = _TaskToolRuntime(
        client=client,
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://control-plane.test",
            engagement_id="eng-external-mcp-gateway",
            actor_id="agent-worker-test",
            config_path=str(config_path),
            tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
            execute_tools=True,
        ),
        task={
            "task_id": "task-external-mcp-gateway",
            "agent_role": "host_pentest",
            "worker_kind": "host_tool_runtime",
            "phase": "l3_safe_validation",
            "target_asset_ids": ["asset-1"],
            "host_run_id": "host-run-1",
        },
        envelope={"risk_mode": "open_mode", "node_phase": "l3_safe_validation"},
    )
    return runtime, client


def test_agent_worker_external_mcp_route_uses_the_gateway_contract(tmp_path: Path) -> None:
    response = {
        "status": "called",
        "decision": "allow",
        "result": {
            "answer": "external context only",
            "resource_uri": "knowledge://cve/CVE-2026-0003",
        },
        "response_preview": "External context returned.",
        "error": "",
    }
    runtime, client = _runtime(
        tmp_path,
        [response, dict(response)],
    )

    observed = runtime._call_external_mcp_tool(
        "external_mcp:knowledge:cve_lookup",
        {"component": "apache", "reason": "correlate technology context"},
        confirmed=True,
    )

    assert observed.output.status == "success"
    assert observed.output.summary == "External context returned."
    payload = json.loads(observed.output.stdout)
    assert payload["status"] == "success"
    assert payload["decision"] == "allow"
    assert payload["result"]["answer"] == "external context only"
    assert payload["artifact_refs"] == {
        "external_mcp_resource": "netsec://mcp/knowledge/knowledge%3A%2F%2Fcve%2FCVE-2026-0003"
    }
    assert payload["gateway_trace"]["information_source"] == "external_mcp"
    assert payload["gateway_trace"]["evidence_count"] == 0
    assert payload["gateway_trace"]["resource_count"] == 1
    assert payload["gateway_trace"]["engagement_id"] == "eng-external-mcp-gateway"
    assert payload["gateway_trace"]["agent_role"] == "host_pentest"
    assert payload["gateway_trace"]["worker_kind"] == "host_tool_runtime"
    assert payload["gateway_trace"]["run_id"]
    assert observed.gateway_trace == payload["gateway_trace"]

    call_record, _envelope, _tool_message = runtime.execute_model_tool_call(
        {
            "id": "call-external-mcp-gateway",
            "type": "function",
            "function": {
                "name": "tool_call",
                "arguments": json.dumps(
                    {
                        "tool_id": "external_mcp:knowledge:cve_lookup",
                        "arguments": {"component": "apache"},
                        "reason": "correlate external context",
                    }
                ),
            },
        }
    )

    assert call_record["status"] == "completed"
    assert call_record["gateway_trace"]["information_source"] == "external_mcp"
    assert call_record["gateway_trace"]["engagement_id"] == "eng-external-mcp-gateway"
    assert call_record["gateway_trace"]["evidence_count"] == 0

    client.responses.append({})
    _post_tool_loop_turn(
        client,
        runtime.config,
        task_path="/engagements/eng-external-mcp-gateway/agent-runtime/tasks/task-external-mcp-gateway",
        task=runtime.task,
        lease_id="lease-1",
        worker_id="worker-1",
        holder_id="holder-1",
        execution_id="execution-1",
        turn_index=1,
        llm_message={"role": "assistant", "content": "external context retrieved"},
        status="running",
        summary="External MCP context retrieved.",
        next_action="continue",
        tool_calls=(call_record,),
        update_task=False,
        release_lease=False,
        metadata={
            "provider": {"provider": "zhipu", "model": "glm-5.3-flash"},
            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
        },
    )

    turn_payload = client.posts[-1][1]
    assert turn_payload["execution_id"] == "execution-1"
    assert turn_payload["turn_index"] == 1
    assert turn_payload["tool_calls"][0]["gateway_trace"]["information_source"] == "external_mcp"
    assert turn_payload["metadata"]["gateway_trace_count"] == 1
    assert list(turn_payload["metadata"]["gateway_trace_sources"]) == ["external_mcp"]
    assert turn_payload["metadata"]["usage"]["prompt_tokens"] == 100
    assert client.posts[0][0] == (
        "/engagements/eng-external-mcp-gateway/mcp-connectors/knowledge/tools/cve_lookup:call"
    )
    assert client.posts[0][1]["arguments"] == {"component": "apache"}
    assert client.posts[0][1]["confirmed"] is True


def test_agent_worker_external_mcp_human_gate_is_not_a_failure(tmp_path: Path) -> None:
    runtime, _client = _runtime(
        tmp_path,
        [
            {
                "status": "blocked",
                "decision": "needs_user_gate",
                "result": {},
                "response_preview": "External tool requires operator approval.",
                "error": "",
            }
        ],
    )

    observed = runtime._call_external_mcp_tool(
        "external_mcp:ticketing:ticket.create",
        {"title": "report handoff"},
        confirmed=False,
    )

    assert observed.output.status == "needs_user_gate"
    assert observed.output.summary == "External tool requires operator approval."
    payload = json.loads(observed.output.stdout)
    assert payload["decision"] == "needs_user_gate"
    assert payload["gateway_trace"]["status"] == "needs_user_gate"
    assert payload["gateway_trace"]["evidence_count"] == 0


def test_agent_worker_external_mcp_repeat_policy_is_suppressed_before_execution(tmp_path: Path) -> None:
    blocked = {
        "status": "blocked",
        "decision": "block",
        "result": {
            "blocked_reason": "state_change_requires_rollback_workflow",
            "replacement_tools": ["http_state_change_workflow"],
        },
        "error": "state change requires the rollback workflow",
    }
    runtime, client = _runtime(tmp_path, [blocked])
    arguments = {"title": "external state change", "reason": "test external policy"}

    first = runtime._call_external_mcp_tool(
        "external_mcp:ticketing:ticket.create",
        arguments,
        confirmed=True,
    )
    second = runtime._call_external_mcp_tool(
        "external_mcp:ticketing:ticket.create",
        arguments,
        confirmed=True,
    )

    assert first.output.status == "blocked"
    assert second.output.status == "policy_violation_repeat"
    second_payload = json.loads(second.output.stdout)
    assert second_payload["result"]["error"] == "repeat_policy_violation_suppressed"
    assert len(client.posts) == 1


def test_agent_worker_native_registered_tool_uses_gateway_validation_and_trace(tmp_path: Path) -> None:
    runtime, client = _runtime(tmp_path, [])

    result = runtime._call_tool_runtime("nmap_host_discovery", {})

    assert result.output.status == "invalid_arguments"
    assert result.gateway_trace["information_source"] == "native_tool_runtime"
    assert result.gateway_trace["engagement_id"] == "eng-external-mcp-gateway"
    assert result.gateway_trace["agent_role"] == "host_pentest"
    assert result.gateway_trace["worker_kind"] == "host_tool_runtime"
    assert result.gateway_trace["run_id"]
    payload = json.loads(result.output.stdout)
    assert payload["error"] == "tool_arguments_invalid"
    assert runtime._native_tool_gateway_calls[-1]["status"] == "invalid_arguments"
    assert client.posts == []

    valid = runtime._call_tool_runtime(
        "nmap_host_discovery",
        {"target": "127.0.0.1", "reason": "unit dry-run gateway path"},
    )

    assert valid.output.status in {"dry_run", "success"}
    assert valid.gateway_trace["information_source"] == "native_tool_runtime"
    assert valid.gateway_trace["status"] == valid.output.status
    assert valid.gateway_trace["envelope_id"]
    assert valid.gateway_trace["evidence_count"] >= 0


def test_native_tool_gateway_receives_task_interrupt_cancellation(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import netsec_legacy_v2_runtime.agent_worker_runner as runner_module

    runtime, _client = _runtime(tmp_path, [])
    captured: dict[str, Any] = {}

    def fake_call_registered_tool(**kwargs: Any) -> dict[str, Any]:
        captured.update(kwargs)
        cancellation = kwargs["cancellation"]
        captured["cancelled"] = cancellation.cancelled
        captured["cancellation_reason"] = cancellation.reason
        return {
            "structuredContent": {
                "tool": {"id": kwargs["tool_id"], "risk_level": "low"},
                "policy_decision": {
                    "decision": "allow",
                    "reasons": ["test"],
                    "arguments": kwargs["arguments"],
                },
                "output": {
                    "tool_id": kwargs["tool_id"],
                    "command": ("test",),
                    "status": "success",
                    "returncode": 0,
                    "stdout": "{}",
                    "stderr": "",
                    "started_at": "2026-10-29T00:00:00Z",
                    "ended_at": "2026-10-29T00:00:01Z",
                    "summary": "fake native tool",
                },
            },
            "isError": False,
        }

    monkeypatch.setattr(runner_module, "call_registered_tool", fake_call_registered_tool)
    signal_agent_task_interrupt(
        "eng-external-mcp-gateway",
        str(runtime.task.get("task_id") or ""),
        reason="host_run_cancelled",
    )
    try:
        result = runtime._call_tool_runtime(
            "nmap_host_discovery",
            {"target": "127.0.0.1", "reason": "cancellation plumbing"},
        )
    finally:
        clear_agent_task_interrupt(
            "eng-external-mcp-gateway",
            str(runtime.task.get("task_id") or ""),
        )

    cancellation = captured["cancellation"]
    assert captured["cancelled"] is True
    assert captured["cancellation_reason"] == "host_run_cancelled"
    assert result.output.status == "success"


def test_agent_worker_web_traffic_first_party_tool_uses_gateway_trace(tmp_path: Path) -> None:
    runtime, client = _runtime(tmp_path, [])

    result = runtime._call_tool_runtime("http_replay", {})

    assert result.output.status == "invalid_arguments"
    assert result.gateway_trace["information_source"] == "native_tool_runtime"
    assert result.gateway_trace["engagement_id"] == "eng-external-mcp-gateway"
    assert result.gateway_trace["agent_role"] == "host_pentest"
    assert result.gateway_trace["worker_kind"] == "host_tool_runtime"
    payload = json.loads(result.output.stdout)
    assert payload["error"] == "tool_arguments_invalid"
    assert runtime._native_tool_gateway_calls[-1]["status"] == "invalid_arguments"
    assert client.posts == []


def test_agent_worker_browser_session_first_party_tool_uses_gateway_trace(tmp_path: Path) -> None:
    runtime, client = _runtime(tmp_path, [])

    result = runtime._call_tool_runtime("browser_session_observe", {})

    assert result.output.status == "invalid_arguments"
    assert result.gateway_trace["information_source"] == "native_tool_runtime"
    assert result.gateway_trace["engagement_id"] == "eng-external-mcp-gateway"
    assert result.gateway_trace["agent_role"] == "host_pentest"
    assert result.gateway_trace["worker_kind"] == "host_tool_runtime"
    payload = json.loads(result.output.stdout)
    assert payload["error"] == "tool_arguments_invalid"
    assert runtime._native_tool_gateway_calls[-1]["status"] == "invalid_arguments"
    assert client.posts == []


def test_agent_worker_poc_and_canary_tools_use_gateway_trace(tmp_path: Path) -> None:
    runtime, client = _runtime(tmp_path, [])

    poc = runtime._call_tool_runtime("poc_contract_verify", {})
    canary = runtime._call_tool_runtime("canary_create", {})

    assert poc.output.status == "invalid_arguments"
    assert canary.output.status == "invalid_arguments"
    for result in (poc, canary):
        assert result.gateway_trace["information_source"] == "native_tool_runtime"
        assert result.gateway_trace["engagement_id"] == "eng-external-mcp-gateway"
        assert result.gateway_trace["agent_role"] == "host_pentest"
        assert result.gateway_trace["worker_kind"] == "host_tool_runtime"
        assert json.loads(result.output.stdout)["error"] == "tool_arguments_invalid"
    assert client.posts == []


def test_agent_worker_zap_first_party_tool_uses_gateway_trace(tmp_path: Path) -> None:
    runtime, client = _runtime(tmp_path, [])

    result = runtime._call_tool_runtime("zap_spider", {})

    assert result.output.status == "invalid_arguments"
    assert result.gateway_trace["information_source"] == "native_tool_runtime"
    assert result.gateway_trace["engagement_id"] == "eng-external-mcp-gateway"
    assert result.gateway_trace["agent_role"] == "host_pentest"
    assert result.gateway_trace["worker_kind"] == "host_tool_runtime"
    assert json.loads(result.output.stdout)["error"] == "tool_arguments_invalid"
    assert runtime._native_tool_gateway_calls[-1]["status"] == "invalid_arguments"
    assert client.posts == []


def test_agent_worker_platform_tool_families_use_gateway_trace(tmp_path: Path) -> None:
    runtime, client = _runtime(tmp_path, [])
    cases = (
        "roe_check",
        "spa_snapshot_record",
        "api_contract_import",
        "payload_generate",
        "cve_lookup",
        "run_history_search",
    )

    for tool_id in cases:
        result = runtime._call_tool_runtime(tool_id, {})

        assert result.output.status == "invalid_arguments", tool_id
        assert result.gateway_trace["information_source"] == "native_tool_runtime", tool_id
        assert result.gateway_trace["engagement_id"] == "eng-external-mcp-gateway", tool_id
        assert result.gateway_trace["agent_role"] == "host_pentest", tool_id
        assert result.gateway_trace["worker_kind"] == "host_tool_runtime", tool_id
        assert json.loads(result.output.stdout)["error"] == "tool_arguments_invalid", tool_id

    assert client.posts == []


def test_agent_worker_task_tools_use_gateway_trace(tmp_path: Path) -> None:
    runtime, client = _runtime(tmp_path, [])

    prioritisation = runtime._call_tool_runtime("stage1_prioritisation", {})
    identity = runtime._call_tool_runtime("test_identity_read", {})

    assert prioritisation.output.status == "invalid_arguments"
    assert identity.output.status == "invalid_arguments"
    for result in (prioritisation, identity):
        assert result.gateway_trace["information_source"] == "native_tool_runtime"
        assert result.gateway_trace["engagement_id"] == "eng-external-mcp-gateway"
        assert result.gateway_trace["agent_role"] == "host_pentest"
        assert result.gateway_trace["worker_kind"] == "host_tool_runtime"
    assert client.posts == []


def test_agent_worker_knowledge_tool_uses_gateway_trace(tmp_path: Path) -> None:
    runtime, client = _runtime(tmp_path, [])

    result = runtime._call_tool_runtime("knowledge_search", {})

    assert result.output.status == "invalid_arguments"
    assert result.gateway_trace["information_source"] == "native_tool_runtime"
    assert result.gateway_trace["engagement_id"] == "eng-external-mcp-gateway"
    assert result.gateway_trace["agent_role"] == "host_pentest"
    assert result.gateway_trace["worker_kind"] == "host_tool_runtime"
    assert "missing reason" in result.output.summary
    assert "missing reason, query" in result.output.summary
    assert client.posts == []


def test_agent_worker_stops_before_tool_when_interrupt_lands_after_model(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import netsec_legacy_v2_runtime.agent_worker_runner as runner_module

    runtime, _client = _runtime(tmp_path, [])

    def fail_if_called(tool_id: str, arguments: dict[str, Any]) -> Any:
        raise AssertionError("interrupted worker must not dispatch a tool")

    runtime._call_tool_runtime = fail_if_called
    monkeypatch.setattr(
        runner_module,
        "agent_task_interrupt_pending",
        lambda engagement_id, task_id: (True, "host_run_cancelled"),
    )

    try:
        runtime.execute_model_tool_call(
            {
                "id": "call-interrupted-tool",
                "type": "function",
                "function": {
                    "name": "nmap_host_discovery",
                    "arguments": json.dumps(
                        {"target": "127.0.0.1", "reason": "interrupted before dispatch"}
                    ),
                },
            }
        )
    except _AgentWorkerStreamInterrupted as exc:
        assert exc.reason == "host_run_cancelled"
    else:
        raise AssertionError("expected the tool dispatch to be interrupted")


def test_agent_worker_does_not_mint_evidence_when_interrupt_lands_during_tool(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import netsec_legacy_v2_runtime.agent_worker_runner as runner_module

    runtime, _client = _runtime(tmp_path, [])
    interrupt_state = {"pending": False}

    def pending(_engagement_id: str, _task_id: str) -> tuple[bool, str]:
        return interrupt_state["pending"], "host_run_cancelled"

    def execute_tool(tool_id: str, arguments: dict[str, Any]) -> Any:
        interrupt_state["pending"] = True
        return runtime._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary="tool returned after cancellation",
            stdout={"cancelled_during_tool": True},
            stderr="",
            command=("tool-runtime", tool_id),
            request_arguments=arguments,
        )

    def fail_envelope(*args: object, **kwargs: object) -> Any:
        raise AssertionError("cancelled tool result must not be enveloped")

    runtime._call_tool_runtime = execute_tool
    monkeypatch.setattr(runner_module, "agent_task_interrupt_pending", pending)
    monkeypatch.setattr(runner_module, "_build_envelope_for_result", fail_envelope)

    try:
        runtime.execute_model_tool_call(
            {
                "id": "call-interrupted-during-tool",
                "type": "function",
                "function": {
                    "name": "nmap_host_discovery",
                    "arguments": json.dumps(
                        {"target": "127.0.0.1", "reason": "interrupted during tool"}
                    ),
                },
            }
        )
    except _AgentWorkerStreamInterrupted as exc:
        assert exc.reason == "host_run_cancelled"
    else:
        raise AssertionError("expected the post-tool cancellation check to fire")
