from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_agent_framework.tool_gateway import (  # noqa: E402
    PolicyViolationTracker,
    ExternalMCPToolGateway,
    ToolDispatchGateway,
    ToolGatewayResult,
    ToolRuntimeCallableGateway,
    canonical_external_mcp_resource_uri,
    durable_mutation_signal,
    normalize_tool_runtime_result,
    normalize_registered_json_arguments,
    validate_tool_arguments,
)


def test_durable_mutation_signal_targets_writes_without_blocking_reads() -> None:
    assert durable_mutation_signal(
        "curl_http_probe",
        {"url": "http://target.test/profile", "body": "update=1"},
    ) == "durable_state_term"
    assert durable_mutation_signal(
        "curl_http_probe",
        {"url": "http://target.test/search", "method": "POST", "body": "q=update"},
    ) == ""
    assert durable_mutation_signal(
        "curl_http_probe",
        {"url": "http://target.test/guestbook.php", "method": "GET"},
    ) == ""
    assert durable_mutation_signal(
        "curl_http_probe",
        {"url": "http://target.test/api/updates", "method": "GET"},
    ) == ""
    assert durable_mutation_signal(
        "curl_http_probe",
        {
            "url": "http://target.test/vulnerabilities/upload",
            "method": "GET",
            "query_params": {"file": ["probe.txt"]},
        },
    ) == ""
    assert durable_mutation_signal(
        "kali_bash_exec",
        {
            "command": (
                "curl -X POST http://target.test/guestbook.php "
                "-d 'comment=marker'"
            )
        },
    ) == "shell_http_mutation"
    assert durable_mutation_signal(
        "http_state_change_workflow",
        {"change": {}, "rollback": {}, "readback": {}},
    ) == ""


REGISTRY = ToolRegistry.from_file(str(ROOT / "configs" / "shared" / "tool-registry.yaml"))


class _RecordingGateway:
    def __init__(self, *, status: str) -> None:
        self.status = status
        self.calls: list[dict[str, object]] = []

    def execute(self, tool_id: str, arguments: dict[str, object]) -> ToolGatewayResult:
        self.calls.append({"tool_id": tool_id, "arguments": dict(arguments)})
        return ToolGatewayResult(
            tool_id=tool_id,
            status=self.status,
            payload={"gateway": self.status},
            request_arguments=dict(arguments),
        )


def test_registry_schema_is_the_model_facing_schema() -> None:
    model_tool = next(
        item
        for item in REGISTRY.to_deepseek_tools()
        if item["function"]["name"] == "http_state_change_workflow"
    )

    assert model_tool["function"]["parameters"] == REGISTRY.parameters_schema(
        "http_state_change_workflow"
    )


def test_registry_required_fields_match_handler_contracts() -> None:
    schema = REGISTRY.parameters_schema("stage1_prioritisation")

    assert schema["required"] == ["reason", "items"]
    items = schema["properties"]["items"]
    assert items["type"] == "array"
    assert "required" not in items
    assert items["items"]["required"] == ["unit", "priority", "reason", "evidence_refs"]


def test_gateway_argument_validation_names_missing_unknown_and_type_errors() -> None:
    problems = validate_tool_arguments(
        tool_id="http_state_change_workflow",
        arguments={
            "change": "not-an-object",
            "unexpected": True,
        },
        registry=REGISTRY,
    )

    assert problems["error"] == "tool_arguments_invalid"
    assert problems["missing"] == ["reason", "rollback", "readback"]
    assert problems["unknown"] == ["unexpected"]
    assert problems["type_errors"] == ["change: expected object, got str"]


def test_dispatch_gateway_routes_native_and_external_mcp_through_one_entry() -> None:
    native = _RecordingGateway(status="success")
    external = _RecordingGateway(status="needs_user_gate")
    gateway = ToolDispatchGateway(
        native_gateway=native,
        external_mcp_gateway=external,
    )

    native_result = gateway.execute(
        "http_state_change_workflow",
        {"reason": "validate state change"},
    )
    external_result = gateway.execute(
        "external_mcp:knowledge:cve_lookup",
        {"component": "apache"},
    )

    assert native_result.status == "success"
    assert external_result.status == "needs_user_gate"
    assert native.calls == [
        {"tool_id": "http_state_change_workflow", "arguments": {"reason": "validate state change"}}
    ]
    assert external.calls == [
        {"tool_id": "external_mcp:knowledge:cve_lookup", "arguments": {"component": "apache"}}
    ]
    assert gateway.calls == [*native.calls, *external.calls]


def test_gateway_rejects_invalid_arguments_before_calling_the_executor() -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    def executor(tool_id: str, arguments: dict[str, object]) -> object:
        calls.append((tool_id, arguments))
        return object()

    gateway = ToolRuntimeCallableGateway(
        executor,
        engagement_id="eng-gateway",
        run_id="run-gateway",
        registry=REGISTRY,
    )
    result = gateway.execute(
        "http_state_change_workflow",
        {"change": {"url": "http://target.test/change"}},
    )

    assert result.status == "invalid_arguments"
    assert result.payload["missing"] == ["reason", "rollback", "readback"]
    assert result.error == "tool_arguments_invalid"
    assert calls == []
    assert gateway.calls[0]["status"] == "invalid_arguments"


def test_registered_json_text_accepts_a_structured_model_argument() -> None:
    arguments = {
        "reason": "prove that the reflected handler executes in the browser",
        "url": "http://target.test/xss?name=<script>alert(1)</script>",
        "script": {
            "check_dialogs": True,
            "marker": "alert(1)",
            "capture_dom": True,
        },
    }

    normalized = normalize_registered_json_arguments(
        tool_id="browser_verify",
        arguments=arguments,
        registry=REGISTRY,
    )

    assert isinstance(normalized["script"], str)
    assert json.loads(normalized["script"]) == arguments["script"]
    assert validate_tool_arguments(
        tool_id="browser_verify",
        arguments=normalized,
        registry=REGISTRY,
    ) == {}
    # The original caller payload is not mutated and non-JSON-text fields keep
    # their provider type.
    assert isinstance(arguments["script"], dict)


def test_gateway_turns_unknown_and_broken_tools_into_recoverable_observations() -> None:
    def executor(tool_id: str, _arguments: dict[str, object]) -> object:
        raise RuntimeError(f"executor exploded for {tool_id}")

    gateway = ToolRuntimeCallableGateway(
        executor,
        engagement_id="eng-gateway",
        run_id="run-gateway",
        known_tool_ids={"tool_search"},
    )

    unknown = gateway.execute("not_in_payload", {})
    broken = gateway.execute("tool_search", {"query": "csrf cookie jar"})

    assert unknown.status == "unknown_tool"
    assert "current function tool payload" in unknown.payload["correction"]
    assert broken.status == "failed"
    assert broken.payload["error_type"] == "RuntimeError"
    assert "executor exploded" in broken.error
    assert len(gateway.calls) == 2


def test_gateway_normalizes_tool_runtime_evidence_identity() -> None:
    output = SimpleNamespace(
        tool_id="http_state_change_workflow",
        command=("web-traffic", "state-change-workflow"),
        status="success",
        returncode=0,
        stdout=json.dumps({"stage": "completed"}),
        stderr="",
        started_at="2026-10-28T15:00:00Z",
        ended_at="2026-10-28T15:00:01Z",
        artifact_paths=("artifacts/runs/gateway/stdout.json",),
        parsed_findings=(),
        summary="workflow completed",
        request_arguments={
            "reason": "test",
            "change": {"url": "http://target.test/change"},
            "rollback": {"url": "http://target.test/restore"},
        },
    )
    gateway = ToolRuntimeCallableGateway(
        lambda tool_id, arguments: SimpleNamespace(output=output),
        engagement_id="eng-gateway",
        run_id="run-gateway",
        agent_role="host_pentest",
        worker_kind="host_pentest",
        asset_id="asset-target",
        registry=REGISTRY,
    )

    result = gateway.execute(
        "http_state_change_workflow",
        {
            "reason": "test",
            "change": {"url": "http://target.test/change"},
            "rollback": {"url": "http://target.test/restore"},
            "readback": {"url": "http://target.test/state"},
        },
    )

    assert result.status == "success"
    assert result.envelope["engagement_id"] == "eng-gateway"
    assert result.envelope["run_id"] == "run-gateway"
    assert result.evidence_refs
    assert result.evidence_refs[0].startswith("ev_tool_")
    assert result.evidence_records[0]["target_binding"]["asset_id"] == "asset-target"
    assert result.request_arguments["url"] == "http://target.test/change"
    assert gateway.calls[0]["envelope_id"] == result.envelope["envelope_id"]
    assert gateway.calls[0]["engagement_id"] == "eng-gateway"
    assert gateway.calls[0]["run_id"] == "run-gateway"
    assert gateway.calls[0]["agent_role"] == "host_pentest"
    assert gateway.calls[0]["worker_kind"] == "host_pentest"
    assert gateway.calls[0]["information_source"] == "native_tool_runtime"


def test_non_json_tool_output_keeps_its_runtime_summary_as_payload() -> None:
    output = SimpleNamespace(
        tool_id="curl_http_probe",
        status="success",
        stdout="HTTP/1.1 200 OK\nServer: Apache/2.4.25",
        stderr="",
        artifact_paths=("artifacts/runs/gateway/http.stdout.txt",),
        summary="HTTP/1.1 200 OK",
        request_arguments={"url": "http://target.test/"},
    )

    result = normalize_tool_runtime_result(
        SimpleNamespace(output=output),
        engagement_id="eng-gateway",
        run_id="run-gateway",
        asset_id="asset-target",
    )

    assert result.payload["summary"] == "HTTP/1.1 200 OK"
    assert result.envelope["summary"] == "HTTP/1.1 200 OK"
    assert result.artifact_refs


def test_gateway_result_round_trips_the_contract() -> None:
    result = ToolGatewayResult.from_mapping(
        {
            "tool_id": "roe_check",
            "status": "invalid_arguments",
            "payload": {"missing": ["tool_id"]},
            "artifact_refs": {"workflow_stdout": "artifacts/stdout.json"},
            "evidence_refs": ["ev_tool_test"],
            "request_arguments": {"category": "csrf"},
            "envelope": {"envelope_id": "toolenv_test"},
            "evidence_records": [{"evidence_id": "ev_tool_test"}],
            "error": "tool_arguments_invalid",
        }
    )

    assert result.tool_id == "roe_check"
    assert result.status == "invalid_arguments"
    assert result.envelope["envelope_id"] == "toolenv_test"
    assert result.evidence_records == ({"evidence_id": "ev_tool_test"},)


def test_policy_tracker_converges_repeated_deterministic_violations() -> None:
    tracker = PolicyViolationTracker(threshold=2)
    first = ToolGatewayResult(
        tool_id="curl_http_probe",
        status="blocked",
        payload={
            "blocked_reason": "state_change_requires_rollback_workflow",
            "replacement_tools": ["http_state_change_workflow"],
        },
        request_arguments={"reason": "state change", "url": "http://target.test/change"},
    )

    assert tracker.record(first) is None
    correction = tracker.record(first)

    assert correction is not None
    assert correction.status == "policy_violation_repeat"
    assert correction.payload["blocked_reason"] == "state_change_requires_rollback_workflow"
    assert correction.payload["occurrences"] == 2
    assert correction.payload["replacement_tools"] == ["http_state_change_workflow"]
    assert correction.error == "policy_violation_repeat:state_change_requires_rollback_workflow"


def test_gateway_suppresses_an_exact_repeated_policy_violation_before_execution() -> None:
    arguments = {
        "reason": "state change",
        "change": {"url": "http://target.test/change"},
        "rollback": {"url": "http://target.test/restore"},
            "readback": {"url": "http://target.test/state"},
    }
    calls: list[dict[str, object]] = []

    def executor(tool_id: str, arguments: dict[str, object]) -> object:
        calls.append(dict(arguments))
        return SimpleNamespace(
            output=SimpleNamespace(
                tool_id=tool_id,
                command=("tool-runtime", tool_id),
                status="blocked",
                returncode=0,
                stdout=json.dumps(
                    {
                        "blocked_reason": "state_change_requires_rollback_workflow",
                        "replacement_tools": ["http_state_change_workflow"],
                    }
                ),
                stderr="state_change_requires_rollback_workflow",
                started_at="2026-10-29T00:00:00Z",
                ended_at="2026-10-29T00:00:01Z",
                artifact_paths=(),
                parsed_findings=(),
                summary="blocked by policy",
                request_arguments=dict(arguments),
            )
        )

    gateway = ToolRuntimeCallableGateway(
        executor,
        engagement_id="eng-policy",
        run_id="run-policy",
        registry=REGISTRY,
    )
    first = gateway.execute("http_state_change_workflow", arguments)
    second = gateway.execute("http_state_change_workflow", arguments)

    assert first.status == "blocked"
    assert first.payload["blocked_reason"] == "state_change_requires_rollback_workflow"
    assert second.status == "policy_violation_repeat"
    assert second.payload["error"] == "repeat_policy_violation_suppressed"
    assert len(calls) == 1
    assert gateway.calls[-1]["status"] == "policy_violation_repeat"


def test_external_mcp_gateway_normalizes_context_without_target_evidence() -> None:
    class Response:
        tool_id = "external_mcp:cve:cve_by_product"
        status = "called"
        result = {"candidates": [{"cve_id": "CVE-2026-0001"}]}
        arguments = {"component": "example", "version": "1.0"}
        error = ""

    gateway = ExternalMCPToolGateway(lambda tool_id, arguments: Response())

    result = gateway.execute(
        "external_mcp:cve:cve_by_product",
        {"component": "example", "version": "1.0"},
    )

    assert result.status == "success"
    assert result.tool_id == "external_mcp:cve:cve_by_product"
    assert result.payload["candidates"][0]["cve_id"] == "CVE-2026-0001"
    assert result.request_arguments == {"component": "example", "version": "1.0"}
    assert result.evidence_records == ()
    assert result.envelope == {}
    assert gateway.calls[0]["information_source"] == "external_mcp"
    assert gateway.calls[0]["evidence_count"] == 0


def test_external_mcp_gateway_accepts_control_plane_mapping_responses() -> None:
    response = {
        "tool_id": "external_mcp:cve:cve_by_product",
        "status": "called",
        "decision": "allow",
        "result": {"candidates": [{"cve_id": "CVE-2026-0002"}]},
        "arguments": {"component": "example", "version": "2.0"},
        "response_preview": "CVE lookup returned one candidate.",
        "error": "",
    }

    gateway = ExternalMCPToolGateway(lambda _tool_id, _arguments: response)

    result = gateway.execute(
        "external_mcp:cve:cve_by_product",
        {"component": "example", "version": "2.0"},
    )

    assert result.status == "success"
    assert result.payload["candidates"][0]["cve_id"] == "CVE-2026-0002"
    assert result.payload["decision"] == "allow"
    assert result.payload["response_preview"] == "CVE lookup returned one candidate."
    assert result.request_arguments == {"component": "example", "version": "2.0"}
    assert result.evidence_records == ()
    assert gateway.calls[0]["information_source"] == "external_mcp"
    assert gateway.calls[0]["decision"] == "allow"
    assert gateway.calls[0]["evidence_count"] == 0


def test_external_mcp_gateway_keeps_human_gate_distinct_from_failure() -> None:
    gateway = ExternalMCPToolGateway(
        lambda _tool_id, _arguments: {
            "status": "called",
            "decision": "needs_user_gate",
            "result": {},
            "error": "",
        }
    )

    result = gateway.execute("external_mcp:ticketing:ticket.create", {"title": "report"})

    assert result.status == "needs_user_gate"
    assert result.error == ""
    assert result.evidence_records == ()
    assert gateway.calls[0]["status"] == "needs_user_gate"


def test_external_mcp_gateway_suppresses_a_repeated_policy_violation() -> None:
    calls: list[str] = []

    def executor(_tool_id: str, _arguments: dict[str, object]) -> dict[str, object]:
        calls.append("called")
        return {
            "status": "blocked",
            "decision": "block",
            "result": {
                "blocked_reason": "state_change_requires_rollback_workflow",
                "replacement_tools": ["http_state_change_workflow"],
            },
        }

    gateway = ExternalMCPToolGateway(executor)
    arguments = {"title": "external state change"}

    first = gateway.execute("external_mcp:ticketing:ticket.create", arguments)
    second = gateway.execute("external_mcp:ticketing:ticket.create", arguments)

    assert first.status == "blocked"
    assert first.payload["blocked_reason"] == "state_change_requires_rollback_workflow"
    assert second.status == "policy_violation_repeat"
    assert second.payload["error"] == "repeat_policy_violation_suppressed"
    assert calls == ["called"]


def test_external_mcp_gateway_addresses_resources_without_target_evidence() -> None:
    gateway = ExternalMCPToolGateway(
        lambda _tool_id, _arguments: {
            "status": "called",
            "decision": "allow",
            "result": {
                "resource_uri": "cve://CVE-2026-0003",
                "resources": [
                    {"uri": "cve://CVE-2026-0003"},
                    {"uri": "cve://CVE-2026-0004"},
                ],
            },
        }
    )

    result = gateway.execute(
        "external_mcp:cve:cve_lookup",
        {"component": "example"},
    )

    assert result.artifact_refs == {
        "external_mcp_resource": "netsec://mcp/cve/cve%3A%2F%2FCVE-2026-0003",
        "external_mcp_resource_1": "netsec://mcp/cve/cve%3A%2F%2FCVE-2026-0004",
    }
    assert result.evidence_records == ()
    assert gateway.calls[0]["resource_count"] == 2
    assert canonical_external_mcp_resource_uri(
        tool_id="external_mcp:cve:cve_lookup",
        resource_uri="netsec://mcp/cve/cve%3A%2F%2FCVE-2026-0003",
    ) == "netsec://mcp/cve/cve%3A%2F%2FCVE-2026-0003"
