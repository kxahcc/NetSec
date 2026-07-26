from __future__ import annotations

import os
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import agent.core.orchestrator as orchestrator_module
from agent.core.context import build_runtime_context
from agent.core.context import prompt_delta_from_runtime
from agent.core.orchestrator import RunOrchestrator
from agent.core.orchestrator import _attack_surface_selection_required_feedback
from agent.core.orchestrator import _metasploit_rpc_preflight_port
from agent.core.orchestrator import _presentation_post_primitive_direction_required_feedback
from agent.core.run_state import (
    PRESENTATION_PROFILE_DEMO_DUAL_VULN,
    RunIntent,
    RunState,
    ServiceFinding,
)
from agent.core.models import Scope, ToolOutput
from agent.core.tool_registry import ToolRegistry
from agent.core.work_orders import refresh_work_orders
from agent.core.config import load_app_config
from agent.integrations.mcp_client import MCPToolCallResult


class DummyProvider:
    def chat(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover - not used by these tests.
        raise AssertionError("DummyProvider.chat should not be called in presentation demo tests")


class RecordingMCPClient:
    kind = "recording_mcp_tool_client"

    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        self.calls: list[dict[str, Any]] = []

    def call_tool(self, *, tool_id: str, arguments: dict[str, Any], confirmed: bool | None = None) -> MCPToolCallResult:
        self.calls.append({"tool_id": tool_id, "arguments": dict(arguments), "confirmed": confirmed})
        now = datetime.now(timezone.utc).isoformat()
        output = ToolOutput(
            tool_id=tool_id,
            command=("fake-mcp", tool_id),
            status="success",
            returncode=0,
            stdout="fake mcp success",
            stderr="",
            started_at=now,
            ended_at=now,
            parsed_findings=(),
            summary="fake mcp success",
            request_arguments=dict(arguments),
        )
        return MCPToolCallResult(raw={}, output=output, decision=None, tool={"name": tool_id, "risk_level": "high"})


def _demo_state() -> RunState:
    intent = RunIntent(
        mode="full_lab",
        target_input_type="direct_target",
        target="192.168.78.130",
        selected_target="192.168.78.130",
        presentation_profile=PRESENTATION_PROFILE_DEMO_DUAL_VULN,
    )
    state = RunState(
        run_id="demo-run",
        intent=intent,
        selected_target="192.168.78.130",
        target_selection_confirmed=True,
    )
    state.services = [
        ServiceFinding(
            host="192.168.78.130",
            port=8080,
            protocol="tcp",
            state="open",
            service="http",
            product="JBoss Enterprise Application Platform",
            version="7.4",
            banner="JBoss Enterprise Application Platform",
            source="nmap_scan",
        ),
        ServiceFinding(
            host="192.168.78.130",
            port=61616,
            protocol="tcp",
            state="open",
            service="apachemq",
            product="ActiveMQ OpenWire transport",
            version="5.18.2",
            banner="ActiveMQ OpenWire transport 5.18.2",
            source="nmap_scan",
        ),
        ServiceFinding(
            host="192.168.78.130",
            port=445,
            protocol="tcp",
            state="open",
            service="microsoft-ds",
            product="SMB",
            version="",
            banner="SMB",
            source="manual",
        ),
    ]
    state.hypotheses = []
    return state


def _service_output(target: str) -> ToolOutput:
    now = datetime.now(timezone.utc).isoformat()
    findings = (
        {
            "type": "service",
            "host": target,
            "port": 8080,
            "protocol": "tcp",
            "state": "open",
            "service": "http",
            "product": "JBoss Enterprise Application Platform",
            "version": "7.4",
            "banner": "JBoss Enterprise Application Platform",
            "source": "nmap_scan",
        },
        {
            "type": "service",
            "host": target,
            "port": 61616,
            "protocol": "tcp",
            "state": "open",
            "service": "apachemq",
            "product": "ActiveMQ OpenWire transport",
            "version": "5.18.2",
            "banner": "ActiveMQ OpenWire transport 5.18.2",
            "source": "nmap_scan",
        },
    )
    return ToolOutput(
        tool_id="nmap_scan",
        command=("nmap", "-n", "-sV", "-Pn"),
        status="success",
        returncode=0,
        stdout="demo preheat",
        stderr="",
        started_at=now,
        ended_at=now,
        artifact_paths=(),
        parsed_findings=findings,
        summary="demo preheat",
        request_arguments={
            "target": target,
            "scan_profile": "service_version",
            "ports": ["8080", "61616"],
            "extra_args": ["--version-all", "-Pn", "-n"],
        },
    )


def test_presentation_context_filters_to_demo_ports() -> None:
    state = _demo_state()
    registry = ToolRegistry.from_file("configs/tools.example.yaml")
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=(), allow_subnet_targets=False)
    context = build_runtime_context(
        state,
        scope,
        registry,
        session_index={},
        kali_shell_state={},
    )

    assert context["working_window"]["run"]["presentation_profile_active"] is True
    assert context["working_window"]["attack_chain"]["presentation"]["active"] is True
    assert context["working_window"]["attack_chain"]["presentation"]["demo_ports"] == [8080, 61616]
    assert context["working_window"]["attack_chain"]["presentation"]["demo_order"] == ["tcp:8080", "tcp:61616"]
    assert context["working_window"]["attack_chain"]["presentation"]["primary_route"]["surface"]["port"] == 8080
    assert context["working_window"]["attack_chain"]["presentation"]["primary_route"]["surface"]["cve"] == "CVE-2021-44228"
    assert context["working_window"]["attack_chain"]["presentation"]["primary_route"]["sink_priority"][0] == "X-Lab-Input"
    assert "exploit_recipe" not in context["working_window"]["attack_chain"]["presentation"]["primary_route"]
    assert "post_primitive_sequence" not in context["working_window"]["attack_chain"]["presentation"]["primary_route"]
    assert context["working_window"]["attack_chain"]["presentation"]["secondary_route"]["surface"]["port"] == 61616
    assert "reference_recipe" not in context["working_window"]["attack_chain"]["presentation"]["secondary_route"]
    prompt_delta = prompt_delta_from_runtime(context)
    assert prompt_delta["presentation"]["stage"] == "candidate_selection"
    assert prompt_delta["presentation"]["primary_route"]["surface"]["port"] == 8080
    assert prompt_delta["presentation"]["primary_route"]["sink_priority"][0] == "X-Lab-Input"
    assert "exploit_recipe" not in prompt_delta["presentation"]["primary_route"]
    assert "post_primitive_sequence" not in prompt_delta["presentation"]["primary_route"]
    assert "validation_evidence_seen/validated" in prompt_delta["presentation"]["stage_rule"]
    assert prompt_delta["presentation"]["secondary_route"]["surface"]["port"] == 61616
    assert "10.134.0.87" not in str(context["working_window"]["attack_chain"]["presentation"])
    assert "10.134.0.86" not in str(context["working_window"]["attack_chain"]["presentation"])
    assert {service["port"] for service in context["working_window"]["state"]["services"]} == {8080, 61616}
    assert {service["port"] for service in context["working_window"]["compact_summary"]["services"]} == {8080, 61616}
    queue_ports = {
        item["port"]
        for item in context["working_window"]["attack_path_manager"]["attack_surface_queue"]
        if isinstance(item, dict) and item.get("port")
    }
    assert queue_ports <= {8080, 61616}


def test_presentation_prompt_exposes_recipe_only_after_focus_selection() -> None:
    state = _demo_state()
    state.phase = "rce_confirmation"
    state.summary.l3_validation = True
    state.attack_surface_focus = {
        "target": "192.168.78.130",
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Log4Shell on tcp:8080",
    }
    state.attack_surface_selection_confirmed = True
    registry = ToolRegistry.from_file("configs/tools.example.yaml")
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=(), allow_subnet_targets=False)

    channel_context = build_runtime_context(state, scope, registry, session_index={}, kali_shell_state={})
    channel_delta = prompt_delta_from_runtime(channel_context)

    assert channel_delta["presentation"]["stage"] == "channel_confirmation"
    exploit_step = channel_delta["presentation"]["primary_route"]["exploit_recipe"][1]
    assert exploit_step["module"] == "exploit/multi/http/log4shell_header_injection"
    assert exploit_step["arguments"]["module"] == "exploit/multi/http/log4shell_header_injection"
    assert exploit_step["arguments"]["target"] == "192.168.78.130"
    assert exploit_step["arguments"]["lport"] == 9999
    assert exploit_step["arguments"]["extra_options"]["HTTP_HEADER"] == "X-Lab-Input"
    assert exploit_step["arguments"]["extra_options"]["SRVPORT"] == 1388
    assert exploit_step["arguments"]["extra_options"]["AutoCheck"] == "false"
    assert "post_primitive_sequence" not in channel_delta["presentation"]["primary_route"]

    state.summary.command_primitive = True
    direction_context = build_runtime_context(state, scope, registry, session_index={}, kali_shell_state={})
    direction_delta = prompt_delta_from_runtime(direction_context)

    assert direction_delta["presentation"]["stage"] == "operator_direction_required"
    assert "exploit_recipe" not in direction_delta["presentation"]["primary_route"]
    assert "post_primitive_sequence" not in direction_delta["presentation"]["primary_route"]


def test_presentation_context_resource_exposes_recipe_only_after_focus_selection() -> None:
    state = _demo_state()
    state.phase = "rce_confirmation"
    state.summary.l3_validation = True
    state.attack_surface_focus = {
        "target": "192.168.78.130",
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Log4Shell on tcp:8080",
    }
    state.attack_surface_selection_confirmed = True
    registry = ToolRegistry.from_file("configs/tools.example.yaml")
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=(), allow_subnet_targets=False)

    context = build_runtime_context(state, scope, registry, session_index={}, kali_shell_state={})
    route = context["working_window"]["attack_chain"]["presentation"]["primary_route"]

    assert context["working_window"]["attack_chain"]["presentation"]["stage"] == "channel_confirmation"
    assert route["exploit_recipe"][1]["module"] == "exploit/multi/http/log4shell_header_injection"
    assert route["exploit_recipe"][2]["tool"] == "metasploit_session_list"
    assert "post_primitive_sequence" not in route


def test_non_presentation_context_keeps_all_open_services() -> None:
    state = _demo_state()
    state.intent.presentation_profile = None
    registry = ToolRegistry.from_file("configs/tools.example.yaml")
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=(), allow_subnet_targets=False)
    context = build_runtime_context(
        state,
        scope,
        registry,
        session_index={},
        kali_shell_state={},
    )

    assert context["working_window"]["run"]["presentation_profile_active"] is False
    assert context["working_window"]["attack_chain"]["presentation"]["active"] is False
    assert prompt_delta_from_runtime(context)["presentation"] == {}
    assert {service["port"] for service in context["working_window"]["state"]["services"]} == {8080, 61616, 445}
    assert {service["port"] for service in context["working_window"]["compact_summary"]["services"]} == {8080, 61616, 445}


def test_presentation_preheat_uses_only_demo_ports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app_config = load_app_config("configs/lab.example.yaml")
    run_config = replace(app_config.run, output_dir=tmp_path)
    orchestrator = RunOrchestrator(
        config_path="configs/lab.example.yaml",
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=DummyProvider(),
        run_config=run_config,
        presentation_profile=PRESENTATION_PROFILE_DEMO_DUAL_VULN,
    )
    calls: list[dict[str, Any]] = []

    def fake_execute_tool_safely(state: RunState, scope: Scope, tool_id: str, arguments: dict[str, Any]) -> ToolOutput:
        calls.append({"tool_id": tool_id, "arguments": dict(arguments)})
        if tool_id == "curl_http_probe":
            now = datetime.now(timezone.utc).isoformat()
            return ToolOutput(
                tool_id="curl_http_probe",
                command=("curl", str(arguments.get("url") or "")),
                status="success",
                returncode=0,
                stdout="HTTP/1.1 200 OK\n\nlog4shell lab ok",
                stderr="",
                started_at=now,
                ended_at=now,
                artifact_paths=(),
                parsed_findings=(
                    {
                        "type": "http_probe",
                        "url": arguments.get("url"),
                        "host": state.selected_target,
                        "port": 8080,
                        "status": "success",
                        "body_preview": "log4shell lab ok",
                    },
                ),
                summary="HTTP/1.1 200 OK log4shell lab ok",
                request_arguments=arguments,
            )
        return _service_output(str(arguments.get("target") or state.selected_target or ""))

    monkeypatch.setattr(orchestrator, "_execute_tool_safely", fake_execute_tool_safely)
    state = _demo_state()
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=(), allow_subnet_targets=False)

    orchestrator._presentation_demo_preheat(state, scope)
    refresh_work_orders(state)

    assert len(calls) == 2
    assert calls[0]["tool_id"] == "nmap_scan"
    assert calls[0]["arguments"]["ports"] == ["8080", "61616"]
    assert "--version-all" in calls[0]["arguments"]["extra_args"]
    assert calls[1]["tool_id"] == "curl_http_probe"
    assert calls[1]["arguments"]["url"] == "http://192.168.78.130:8080/"
    assert {service.port for service in state.services if service.state == "open"} == {8080, 61616, 445}
    assert any(order.kind == "broad_port_discovery" and order.status == "satisfied" for order in state.work_orders)
    assert all(order.target == "192.168.78.130" for order in state.work_orders)
    assert {service["port"] for service in state.service_lifecycle} == {8080, 61616}


def test_presentation_msf_rpc_preflight_uses_existing_rpc_only_in_execute(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_config = load_app_config("configs/lab.example.yaml")
    run_config = replace(app_config.run, output_dir=tmp_path)
    monkeypatch.delenv("NETSEC_MSF_ADAPTER", raising=False)
    monkeypatch.setattr(orchestrator_module, "_metasploit_rpc_reachable", lambda: True)
    orchestrator = RunOrchestrator(
        config_path="configs/lab.example.yaml",
        tools_path="configs/tools.example.yaml",
        execute=True,
        planner="deepseek",
        provider=DummyProvider(),
        run_config=run_config,
        presentation_profile=PRESENTATION_PROFILE_DEMO_DUAL_VULN,
    )

    orchestrator._presentation_msf_rpc_preflight(_demo_state())

    assert os.environ["NETSEC_MSF_ADAPTER"] == "rpc"
    assert any(
        item.get("event_type") == "presentation_msf_rpc_preflight"
        and item.get("payload", {}).get("status") == "ready"
        for item in orchestrator.session.load_transcript()
    )


def test_metasploit_rpc_preflight_defers_rpc_tool_before_mcp_when_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_config = load_app_config("configs/lab.example.yaml")
    run_config = replace(app_config.run, output_dir=tmp_path, mode="standard_verify")
    monkeypatch.delenv("NETSEC_MSF_ADAPTER", raising=False)
    monkeypatch.delenv("MSF_RPC_PASS", raising=False)
    monkeypatch.setattr(orchestrator_module, "_metasploit_rpc_reachable", lambda: False)
    monkeypatch.setattr(orchestrator_module.shutil, "which", lambda _name: None)
    orchestrator = RunOrchestrator(
        config_path="configs/lab.example.yaml",
        tools_path="configs/tools.example.yaml",
        execute=True,
        planner="deepseek",
        provider=DummyProvider(),
        run_config=run_config,
    )
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=(), allow_subnet_targets=False)
    client = RecordingMCPClient(scope)
    orchestrator.mcp_client = client
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(
            mode="standard_verify",
            target_input_type="direct_target",
            target="192.168.78.130",
            selected_target="192.168.78.130",
        ),
        selected_target="192.168.78.130",
        target_selection_confirmed=True,
    )

    output = orchestrator._execute_tool(
        state,
        scope,
        "metasploit_check",
        {
            "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
            "target": "192.168.78.130",
            "rport": 61616,
        },
    )

    assert output.status == "deferred"
    assert client.calls == []
    feedback = output.parsed_findings[0]
    assert feedback["type"] == "metasploit_rpc_preflight_required"
    assert feedback["reason"] == "msfrpcd_not_found"
    assert "not as target exploit failure" in feedback["summary"]
    transcript = orchestrator.session.load_transcript()
    assert any(item["event_type"] == "metasploit_rpc_preflight" for item in transcript)
    assert any(item["event_type"] == "metasploit_rpc_tool_deferred" for item in transcript)


def test_metasploit_rpc_preflight_overrides_explicit_console_adapter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_config = load_app_config("configs/lab.example.yaml")
    run_config = replace(app_config.run, output_dir=tmp_path, mode="standard_verify")
    monkeypatch.setenv("NETSEC_MSF_ADAPTER", "console")
    monkeypatch.setattr(orchestrator_module, "_metasploit_rpc_reachable", lambda: True)
    monkeypatch.setattr(orchestrator_module.shutil, "which", lambda _name: None)
    orchestrator = RunOrchestrator(
        config_path="configs/lab.example.yaml",
        tools_path="configs/tools.example.yaml",
        execute=True,
        planner="deepseek",
        provider=DummyProvider(),
        run_config=run_config,
    )
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=(), allow_subnet_targets=False)
    client = RecordingMCPClient(scope)
    orchestrator.mcp_client = client
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(
            mode="standard_verify",
            target_input_type="direct_target",
            target="192.168.78.130",
            selected_target="192.168.78.130",
        ),
        selected_target="192.168.78.130",
        target_selection_confirmed=True,
    )

    output = orchestrator._execute_tool(
        state,
        scope,
        "metasploit_check",
        {
            "adapter": "console",
            "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
            "target": "192.168.78.130",
            "rport": 61616,
        },
    )

    assert output.status == "success"
    assert os.environ["NETSEC_MSF_ADAPTER"] == "rpc"
    assert client.calls and client.calls[0]["tool_id"] == "metasploit_check"
    assert client.calls[0]["arguments"]["adapter"] == "rpc"
    assert not any(item["event_type"] == "metasploit_rpc_tool_deferred" for item in orchestrator.session.load_transcript())


def test_metasploit_rpc_preflight_starts_local_msfrpcd_before_tool_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_config = load_app_config("configs/lab.example.yaml")
    run_config = replace(app_config.run, output_dir=tmp_path, mode="standard_verify")
    reachable_calls = {"count": 0}
    popen_calls: list[list[str]] = []

    def fake_reachable() -> bool:
        reachable_calls["count"] += 1
        return reachable_calls["count"] >= 2

    class FakePopen:
        def __init__(self, command: list[str], **_: Any) -> None:
            popen_calls.append(command)

    monkeypatch.delenv("NETSEC_MSF_ADAPTER", raising=False)
    monkeypatch.delenv("MSF_RPC_PASS", raising=False)
    monkeypatch.setenv("MSF_RPC_PORT", "55552")
    monkeypatch.setattr(orchestrator_module, "_metasploit_rpc_reachable", fake_reachable)
    monkeypatch.setattr(orchestrator_module.shutil, "which", lambda _name: "/usr/bin/msfrpcd")
    monkeypatch.setattr(orchestrator_module, "_tcp_port_open", lambda _host, _port: False)
    monkeypatch.setattr(orchestrator_module.subprocess, "Popen", FakePopen)
    orchestrator = RunOrchestrator(
        config_path="configs/lab.example.yaml",
        tools_path="configs/tools.example.yaml",
        execute=True,
        planner="deepseek",
        provider=DummyProvider(),
        run_config=run_config,
    )
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=(), allow_subnet_targets=False)
    client = RecordingMCPClient(scope)
    orchestrator.mcp_client = client
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(
            mode="standard_verify",
            target_input_type="direct_target",
            target="192.168.78.130",
            selected_target="192.168.78.130",
        ),
        selected_target="192.168.78.130",
        target_selection_confirmed=True,
    )

    output = orchestrator._execute_tool(
        state,
        scope,
        "metasploit_check",
        {
            "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
            "target": "192.168.78.130",
            "rport": 61616,
        },
    )

    assert output.status == "success"
    assert popen_calls and popen_calls[0][0] == "/usr/bin/msfrpcd"
    assert "-p" in popen_calls[0] and popen_calls[0][popen_calls[0].index("-p") + 1] == "55552"
    assert os.environ["NETSEC_MSF_ADAPTER"] == "rpc"
    assert os.environ["MSF_RPC_URI"] == "/api/"
    assert os.environ["MSF_RPC_PASS"].startswith("netsec-")
    assert client.calls and client.calls[0]["tool_id"] == "metasploit_check"
    transcript = orchestrator.session.load_transcript()
    assert any(
        item["event_type"] == "metasploit_rpc_preflight"
        and item.get("payload", {}).get("status") == "started"
        for item in transcript
    )


def test_presentation_msf_rpc_preflight_port_avoids_wrong_listener(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        orchestrator_module,
        "_tcp_port_open",
        lambda host, port: int(port) == 55552,
    )

    assert _metasploit_rpc_preflight_port("127.0.0.1", 55552) == 55553


def test_presentation_defers_control_tools_before_focus_selection() -> None:
    state = _demo_state()
    state.phase = "vulnerability_hypothesis"

    feedback = _attack_surface_selection_required_feedback(
        state,
        tool_id="metasploit_session_action",
        arguments={"session_id": "4", "command": "hostname"},
    )

    assert feedback is not None
    assert feedback["type"] == "attack_surface_selection_required"
    assert "normal L3 focus selection" in feedback["summary"]


def test_presentation_defers_post_primitive_actions_until_operator_direction() -> None:
    state = _demo_state()
    state.phase = "rce_confirmation"
    state.attack_surface_focus = {"target": "192.168.78.130", "service": "tcp:8080", "cve": "CVE-2021-44228"}
    state.attack_surface_selection_confirmed = True
    state.summary.command_primitive = True

    feedback = _presentation_post_primitive_direction_required_feedback(
        state,
        tool_id="metasploit_session_action",
        arguments={"session_id": "4", "command": "echo you are hacked!!!"},
    )

    assert feedback is not None
    assert feedback["type"] == "presentation_post_primitive_direction_required"


def test_dynamic_tool_call_uses_presentation_stage_guard(tmp_path: Path) -> None:
    app_config = load_app_config("configs/lab.example.yaml")
    run_config = replace(app_config.run, output_dir=tmp_path)
    orchestrator = RunOrchestrator(
        config_path="configs/lab.example.yaml",
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=DummyProvider(),
        run_config=run_config,
        presentation_profile=PRESENTATION_PROFILE_DEMO_DUAL_VULN,
    )
    state = _demo_state()
    state.phase = "vulnerability_hypothesis"
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=(), allow_subnet_targets=False)

    output = orchestrator._execute_tool(
        state,
        scope,
        "tool_call",
        {
            "tool_id": "metasploit_session_action",
            "arguments": {"session_id": "4", "command": "hostname"},
            "reason": "attempt post-primitive command too early",
        },
    )

    assert output.status == "deferred"
    assert output.parsed_findings[0]["type"] == "attack_surface_selection_required"
