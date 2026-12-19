from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent.core.models import Scope
from agent.core.executor import ToolExecutor
from agent.core.models import Decision, PolicyDecision, ToolCall
from agent.core.observer import observe_tool_output
from agent.core.run_state import RunIntent, RunState, ServiceFinding
from agent.core.tool_registry import ToolRegistry
from agent.core.skills import SkillRegistry
from agent.integrations.mcp import (
    call_registered_tool,
    mcp_bootstrap_tools,
    mcp_tools_to_deepseek_tools,
    mcp_prompt_content,
    mcp_prompt_descriptors,
    mcp_resource_content,
    mcp_runtime_resources,
    registry_to_mcp_tools,
)
from agent.integrations.tool_runtime_client import (
    NativeToolRuntimeClient,
    build_tool_runtime_client,
    tool_runtime_client_snapshot,
)
from agent.integrations.tool_runtime_manifest import HostToolRuntimeManifestConfig, build_host_tool_runtime_manifest
from agent.integrations.skills import export_run_skill
from agent.mcp_server import handle_request
from agent.reports.writer import write_run_reports
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore


def _write_config(tmp_path: Path, *, mode: str = "safe_mode") -> Path:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest:
run:
  mode: {mode}
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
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


def test_mcp_tool_descriptors_include_annotations() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")

    tools = registry_to_mcp_tools(registry, phase="service_enumeration")

    nmap = next(item for item in tools if item["name"] == "nmap_service_scan")
    assert nmap["inputSchema"]["type"] == "object"
    assert nmap["annotations"]["openWorldHint"] is False
    assert nmap["annotations"]["riskLevel"] == "medium"


def test_mcp_descriptors_convert_to_model_function_tools() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")

    mcp_tools = registry_to_mcp_tools(registry, phase="service_enumeration")
    model_tools = mcp_tools_to_deepseek_tools(mcp_tools)

    nmap = next(item for item in model_tools if item["function"]["name"] == "nmap_service_scan")
    assert nmap["type"] == "function"
    assert nmap["function"]["parameters"]["type"] == "object"


def test_mcp_dynamic_bootstrap_tools_and_detail() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")

    tools = registry_to_mcp_tools(registry, include_bootstrap=True, index_only=True)
    names = {item["name"] for item in tools}

    assert {"tool_search", "tool_detail", "resource_read", "prompt_get", "online_search", "tool_call"}.issubset(names)
    online_search = next(item for item in mcp_bootstrap_tools() if item["name"] == "online_search")
    assert online_search["annotations"]["openWorldHint"] is True
    assert online_search["annotations"]["readOnlyHint"] is True
    nmap = next(item for item in tools if item["name"] == "nmap_scan")
    assert nmap["inputSchema"]["required"] == ["reason"]
    from agent.integrations.mcp import search_registered_tools, tool_detail

    results = search_registered_tools(registry, query="nmap full tcp", limit=3)
    detail = tool_detail(registry, "nmap_scan")
    hidden_results = search_registered_tools(registry, query="activemq openwire command probe", limit=10)
    hidden_detail = tool_detail(registry, "activemq_openwire_command_probe")

    assert any(item["id"] == "nmap_scan" for item in results)
    assert all(item["id"] != "activemq_openwire_command_probe" for item in hidden_results)
    assert detail is not None
    assert "scan_profile" in detail["input_schema"]
    assert detail["parameter_schema"] == detail["mcp_descriptor"]["inputSchema"]
    assert detail["parameter_schema"]["additionalProperties"] is False
    assert detail["mcp_descriptor"]["inputSchema"]["type"] == "object"
    assert hidden_detail is not None
    assert hidden_detail["hidden"] is True
    assert "input_schema" not in hidden_detail


def test_mcp_tool_detail_rejects_retired_v2_tool_names() -> None:
    from agent.integrations.mcp import tool_detail

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")

    canonical_detail = tool_detail(registry, "amass_passive")

    assert tool_detail(registry, "v2_amass_passive") is None
    assert tool_detail(registry, "v2_subfinder_passive") is None
    assert canonical_detail is not None
    assert canonical_detail["id"] == "amass_passive"
    assert tool_detail(registry, "v2_totally_unknown_tool") is None


def test_mcp_call_registered_tool_rejects_retired_v2_tool_name(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        """
lab:
  name: test-lab
run:
  mode: safe_mode
  output_dir: REPLACE_OUTPUT
scope:
  allowed_hosts: [example.com]
  denied_hosts: []
  allow_subnet_targets: false
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""".replace("REPLACE_OUTPUT", (tmp_path / "runs").as_posix()),
        encoding="utf-8",
    )

    result = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="v2_amass_passive",
        arguments={"domain": "example.com", "reason": "legacy name resolution test"},
        execute=False,
    )

    assert result["isError"] is True
    assert "unknown" in json.dumps(result).lower()


def test_mcp_online_search_bootstrap_tool_returns_cited_direct_http_context(tmp_path: Path, monkeypatch) -> None:
    class _FakeSearchResponse:
        results = ({"result_id": "online-result-1"},)
        warnings = ()

        def model_dump(self, mode: str = "json") -> dict[str, object]:
            return {
                "schema_version": "netsec.knowledge_online_search/1",
                "provider": "direct_http",
                "query": "nuclei safe templates",
                "results": [
                    {
                        "result_id": "online-result-1",
                        "provider": "direct_http",
                        "query": "nuclei safe templates",
                        "rank": 1,
                        "title": "Nuclei templates",
                        "url": "https://example.test/nuclei",
                        "snippet": "safe templates",
                        "source_id": "web.direct_http.test",
                    }
                ],
                "warnings": [],
                "metrics": {"result_count": 1, "provider": "direct_http"},
            }

    class _FakeGateway:
        def search(self, request):
            assert request.query == "nuclei safe templates"
            assert request.persist_results is False
            return _FakeSearchResponse()

    monkeypatch.setattr("agent.integrations.mcp.KnowledgeOnlineSearchGateway", _FakeGateway)
    config = _write_config(tmp_path)

    result = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="online_search",
        arguments={"query": "nuclei safe templates", "reason": "need current template context"},
        execute=False,
    )

    assert result["isError"] is False
    output = result["structuredContent"]["output"]
    assert output["tool_id"] == "online_search"
    assert output["status"] == "success"
    stdout = json.loads(output["stdout"])
    assert stdout["type"] == "online_search_result"
    assert stdout["search"]["results"][0]["source_id"] == "web.direct_http.test"


def test_mcp_tool_detail_sees_backfilled_kali_bash_from_old_registry() -> None:
    from agent.integrations.mcp import tool_detail

    registry = ToolRegistry.from_serialized(
        [
            {
                "id": "nmap_service_scan",
                "binary": "nmap",
                "category": "service_enumeration",
                "phases": ["service_enumeration"],
                "risk_level": "medium",
                "timeout_seconds": 120,
                "input_schema": {"target": "ip"},
            }
        ]
    )

    detail = tool_detail(registry, "kali_bash_exec")

    assert detail is not None
    assert "command" in detail["input_schema"]
    assert "rce_confirmation" in detail["phases"]


def test_mcp_call_registered_tool_reuses_policy_and_executor(tmp_path: Path) -> None:
    config = _write_config(tmp_path)

    result = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="nmap_service_scan",
        arguments={"target": "192.168.78.130", "ports": ["80"], "reason": "test"},
        execute=False,
    )

    assert result["isError"] is False
    assert result["structuredContent"]["policy_decision"]["decision"] == "allow"
    assert result["structuredContent"]["output"]["status"] == "dry_run"


def test_mcp_bootstrap_tool_call_routes_to_registered_tool(tmp_path: Path) -> None:
    config = _write_config(tmp_path)

    result = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="tool_call",
        arguments={
            "tool_id": "nmap_service_scan",
            "arguments": {"target": "192.168.78.130", "ports": ["80"]},
            "reason": "dynamic tool call test",
        },
        execute=False,
    )

    assert result["isError"] is False
    assert result["structuredContent"]["output"]["status"] == "success"
    nested = result["structuredContent"]["nested_result"]["structuredContent"]
    assert nested["output"]["tool_id"] == "nmap_service_scan"
    assert nested["output"]["status"] == "dry_run"


def test_mcp_bootstrap_tool_call_blocks_hidden_operator_only_tool(tmp_path: Path) -> None:
    config = _write_config(tmp_path, mode="open_mode")

    result = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="tool_call",
        arguments={
            "tool_id": "activemq_openwire_command_probe",
            "arguments": {
                "rhost": "192.168.78.130",
                "lhost": "192.168.78.129",
                "script_path": "/tmp/amq46604_oob.py",
            },
            "reason": "dynamic ActiveMQ command primitive probe",
        },
        execute=False,
    )

    assert result["isError"] is True
    assert result["structuredContent"]["output"]["status"] == "failed"
    nested = result["structuredContent"]["nested_result"]["structuredContent"]
    assert nested["output"]["tool_id"] == "activemq_openwire_command_probe"
    assert nested["output"]["status"] == "blocked"
    assert nested["output"]["parsed_findings"][0]["type"] == "hidden_tool_call"


def test_mcp_unknown_tool_returns_structured_feedback(tmp_path: Path) -> None:
    config = _write_config(tmp_path)

    result = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="attack_path_manager",
        arguments={"reason": "inspect active paths"},
        execute=False,
    )

    assert result["isError"] is True
    assert result["structuredContent"]["policy_decision"]["decision"] == "block"
    output = result["structuredContent"]["output"]
    assert output["tool_id"] == "attack_path_manager"
    assert output["status"] == "invalid_arguments"
    finding = output["parsed_findings"][0]
    assert finding["type"] == "unknown_tool_call"
    assert finding["conceptual_context_id"] is True
    assert "not a callable tool" in finding["error"]


def test_mcp_bootstrap_tool_call_unknown_nested_tool_returns_nested_feedback(tmp_path: Path) -> None:
    config = _write_config(tmp_path)

    result = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="tool_call",
        arguments={
            "tool_id": "attack_path_manager",
            "arguments": {},
            "reason": "inspect active paths",
        },
        execute=False,
    )

    assert result["isError"] is True
    assert result["structuredContent"]["output"]["status"] == "failed"
    nested = result["structuredContent"]["nested_result"]["structuredContent"]
    assert nested["output"]["tool_id"] == "attack_path_manager"
    assert nested["output"]["status"] == "invalid_arguments"
    assert nested["output"]["parsed_findings"][0]["type"] == "unknown_tool_call"


def test_mcp_call_normalizes_model_argument_variants_before_policy_and_execution(tmp_path: Path) -> None:
    config = _write_config(tmp_path)

    gobuster = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="gobuster_content_discovery",
        arguments={"base_url": "http://192.168.78.130/", "reason": "content discovery"},
        execute=False,
    )
    nmap = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="nmap_scan",
        arguments={
            "target": "192.168.78.130",
            "profile": "vuln",
            "ports": "445",
            "scripts": "smb-vuln*",
            "reason": "SMB validation scripts",
        },
        execute=False,
        confirmed=True,
        mode="manual_review",
    )

    gobuster_output = gobuster["structuredContent"]["output"]
    nmap_output = nmap["structuredContent"]["output"]
    nmap_decision_args = nmap["structuredContent"]["policy_decision"]["arguments"]

    assert gobuster["isError"] is False
    assert gobuster_output["status"] == "dry_run"
    assert "http://192.168.78.130/" in gobuster_output["command"]
    assert "/usr/share/wordlists/dirb/common.txt" in gobuster_output["command"]
    assert nmap["isError"] is False
    assert nmap_decision_args["scan_profile"] == "targeted_scripts"
    assert any("smb-vuln-ms17-010" in item for item in nmap_output["command"])


def test_native_tool_runtime_client_lists_and_calls_tools(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    session = SessionStore(store.run_dir, store.run_id)

    client = NativeToolRuntimeClient(
        config_path=str(config),
        tools_path="configs/shared/tool-registry.yaml",
        registry=registry,
        store=store,
        session=session,
        scope=Scope(("192.168.78.130",), denied_hosts=("192.168.78.2",)),
        mode="safe_mode",
        require_human_gate_for=("rce", "crash"),
        execute=False,
        confirmed=False,
    )

    tools = client.list_model_tools(phase="service_enumeration")
    result = client.call_tool(
        tool_id="nmap_service_scan",
        arguments={"target": "192.168.78.130", "ports": ["80"], "reason": "client test"},
    )

    assert any(item["function"]["name"] == "nmap_service_scan" for item in tools)
    assert result.output.status == "dry_run"
    assert result.decision is not None
    assert result.decision.decision == Decision.ALLOW
    snapshot = tool_runtime_client_snapshot(client)
    assert snapshot["kind"] == "native_tool_runtime_client"
    assert snapshot["tool_runtime_model"] == "builtin_functions_plus_native_adapters"
    assert snapshot["transport"] == "native_in_process"
    transcript = session.load_transcript()
    assert any(entry["event_type"] == "tool_runtime_tools_list" for entry in transcript)
    assert any(entry["event_type"] == "tool_runtime_tool_call" for entry in transcript)


def test_host_tool_runtime_manifest_describes_native_boundary(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")

    manifest = build_host_tool_runtime_manifest(
        registry=registry,
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        config=HostToolRuntimeManifestConfig(phase="service_enumeration", mode="safe_mode", max_tools=64),
        client_snapshot={"kind": "native_tool_runtime_client"},
    ).as_dict()

    assert manifest["schema_version"] == "netsec.host_tool_runtime_manifest/1"
    assert manifest["runtime_model"] == "builtin_function_tools_plus_native_kali_adapters_with_optional_external_mcp_clients"
    assert "native Tool Runtime" in manifest["boundary_policy"]["external_mcp"] or "MCP" in manifest["boundary_policy"]["external_mcp"]
    assert any(item["tool_id"] == "tool_search" for item in manifest["bootstrap_tools"])
    assert any(item["tool_id"] == "nmap_service_scan" for item in manifest["registered_native_tools"])
    assert manifest["metrics"]["bootstrap_tool_count"] >= 5
    assert manifest["metrics"]["registered_native_tool_count"] >= 1


def test_tool_runtime_builder_defaults_to_first_party_native_client(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    session = SessionStore(store.run_dir, store.run_id)

    client = build_tool_runtime_client(
        client_mode="native",
        config_path=str(config),
        tools_path="configs/shared/tool-registry.yaml",
        registry=registry,
        store=store,
        session=session,
        scope=Scope(("192.168.78.130",), denied_hosts=("192.168.78.2",)),
        mode="safe_mode",
        require_human_gate_for=("rce", "crash"),
        execute=False,
        confirmed=False,
    )

    assert isinstance(client, NativeToolRuntimeClient)
    assert tool_runtime_client_snapshot(client)["tool_interface"] == "native_adapter"


def test_stdio_mcp_client_spawns_detached_subprocess(tmp_path: Path, monkeypatch) -> None:
    from agent.integrations import mcp_client

    captured: dict[str, Any] = {}

    class FakePipe:
        def write(self, *_args: Any, **_kwargs: Any) -> None:
            return None

        def flush(self) -> None:
            return None

        def close(self) -> None:
            return None

        def readline(self) -> str:
            return ""

    class FakeProcess:
        def __init__(self) -> None:
            self.stdin = FakePipe()
            self.stdout = FakePipe()
            self.stderr = FakePipe()

        def poll(self) -> int | None:
            return None

        def terminate(self) -> None:
            return None

    def fake_popen(*args: Any, **kwargs: Any) -> Any:
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(mcp_client.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(mcp_client, "_drain_stderr", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(mcp_client.StdioMCPToolClient, "_send_rpc", lambda self, method, params: {"result": {}})

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    session = SessionStore(store.run_dir, store.run_id)
    client = mcp_client.StdioMCPToolClient(
        config_path="configs/shared/runtime.defaults.yaml",
        tools_path="configs/shared/tool-registry.yaml",
        registry=registry,
        store=store,
        session=session,
        scope=Scope(("192.168.78.130",), denied_hosts=()),
        mode="open_mode",
        require_human_gate_for=(),
        execute=False,
        confirmed=True,
    )

    client._ensure_process()

    assert captured["kwargs"]["start_new_session"] is True


def test_mcp_server_handles_initialize_list_and_call(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")

    initialized = handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        registry=registry,
        config_path=str(config),
        tools_path="configs/shared/tool-registry.yaml",
    )
    listed = handle_request(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"phase": "service_enumeration"}},
        registry=registry,
        config_path=str(config),
        tools_path="configs/shared/tool-registry.yaml",
    )
    called = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "nmap_service_scan",
                "arguments": {"target": "192.168.78.130", "ports": ["80"], "reason": "test"},
            },
        },
        registry=registry,
        config_path=str(config),
        tools_path="configs/shared/tool-registry.yaml",
    )

    assert initialized["result"]["serverInfo"]["name"] == "netsec-agent"
    assert any(item["name"] == "nmap_service_scan" for item in listed["result"]["tools"])
    assert called["result"]["structuredContent"]["output"]["status"] == "dry_run"


def test_mcp_server_exposes_inventory_and_skill_resources(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")

    listed = handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "resources/list"},
        registry=registry,
        config_path=str(config),
        tools_path="configs/shared/tool-registry.yaml",
    )
    inventory = handle_request(
        {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "netsec://tool-inventory"}},
        registry=registry,
        config_path=str(config),
        tools_path="configs/shared/tool-registry.yaml",
    )

    assert any(item["uri"] == "netsec://tool-inventory" for item in listed["result"]["resources"])
    assert any(item["uri"] == "netsec://run-index" for item in listed["result"]["resources"])
    assert any(item["uri"] == "netsec://current-session" for item in listed["result"]["resources"])
    assert any(item["uri"] == "netsec://current-context" for item in listed["result"]["resources"])
    assert "known_tool_count" in inventory["result"]["contents"][0]["text"]


def test_mcp_prompts_expose_run_skill_and_metasploit_briefs(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    run_dir = tmp_path / "runs" / "run-1"
    run_dir.mkdir(parents=True)
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
    )
    write_run_reports(run_dir, state)
    session = SessionStore(run_dir, "run-1")
    session.record_start(config={"llm": {}}, intent=state.intent, scope=Scope(("192.168.78.130",)), tools=[], system_prompt="system")
    session.write_context_snapshot({"phase": "report", "step_index": 2, "llm_turn_count": 1, "context_budget": {"strategy": "test"}, "decision_context": {"kind": "test"}})

    prompts = mcp_prompt_descriptors(config_path=config, tools_path="configs/shared/tool-registry.yaml")
    assert {item["name"] for item in prompts} == {
        "netsec-run-brief",
        "netsec-skill-brief",
        "netsec-metasploit-brief",
        "netsec-knowledge-brief",
        "netsec-trace-brief",
        "netsec-tool-service-brief",
        "netsec-evidence-judge-brief",
    }

    run_brief = mcp_prompt_content("netsec-run-brief", config_path=config, tools_path="configs/shared/tool-registry.yaml")
    skill_brief = mcp_prompt_content("netsec-skill-brief", config_path=config, tools_path="configs/shared/tool-registry.yaml")
    msf_brief = mcp_prompt_content("netsec-metasploit-brief", config_path=config, tools_path="configs/shared/tool-registry.yaml")
    trace_brief = mcp_prompt_content("netsec-trace-brief", config_path=config, tools_path="configs/shared/tool-registry.yaml")
    tool_service_brief = mcp_prompt_content("netsec-tool-service-brief", config_path=config, tools_path="configs/shared/tool-registry.yaml")

    assert run_brief is not None and "latest_context" in run_brief["messages"][0]["content"]
    assert skill_brief is not None and "skills" in skill_brief["messages"][0]["content"]
    assert msf_brief is not None and "metasploit_state" in msf_brief["messages"][0]["content"]
    assert trace_brief is not None and "replay_summary" in trace_brief["messages"][0]["content"]
    assert tool_service_brief is not None and "registration_templates" in tool_service_brief["messages"][0]["content"]
    assert "Persistent Kali operator shell" in tool_service_brief["messages"][0]["content"]
    assert "before/after target proof" in tool_service_brief["messages"][0]["content"]
    assert "unreviewed target-testing commands through local_shell_command" not in tool_service_brief["messages"][0]["content"]


def test_mcp_runtime_resources_include_run_index_and_session_snapshot(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    run_dir = tmp_path / "runs" / "run-1"
    run_dir.mkdir(parents=True)
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
    )
    write_run_reports(run_dir, state)
    session = SessionStore(run_dir, "run-1")
    session.record_start(config={"llm": {}}, intent=state.intent, scope=Scope(("192.168.78.130",)), tools=[], system_prompt="system")
    session.write_checkpoint({"phase": "report", "step_index": 1, "pending_actions": [], "run_state": state.to_dict()})

    runtime = mcp_runtime_resources(config_path=config, tools_path="configs/shared/tool-registry.yaml")

    assert runtime["run_index"]["run_count"] >= 1
    assert runtime["latest_session"]["has_session"] is True
    assert any(item["uri"] == "netsec://run-index" for item in runtime["resources"])
    assert any(item["uri"] == "netsec://current-session" for item in runtime["resources"])


def test_mcp_resource_content_reads_runtime_views(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    run_dir = tmp_path / "runs" / "run-1"
    run_dir.mkdir(parents=True)
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
    )
    write_run_reports(run_dir, state)
    session = SessionStore(run_dir, "run-1")
    session.record_start(config={"llm": {}}, intent=state.intent, scope=Scope(("192.168.78.130",)), tools=[], system_prompt="system")
    session.write_checkpoint({"phase": "report", "step_index": 1, "pending_actions": [], "run_state": state.to_dict()})

    run_index = mcp_resource_content("netsec://run-index", config_path=config, tools_path="configs/shared/tool-registry.yaml")
    current_session = mcp_resource_content("netsec://current-session", config_path=config, tools_path="configs/shared/tool-registry.yaml")
    templates = mcp_resource_content("netsec://tool-registration-templates", config_path=config, tools_path="configs/shared/tool-registry.yaml")

    assert run_index is not None
    assert current_session is not None
    assert templates is not None
    assert "run-1" in run_index["text"]
    assert "session_index" in current_session["text"]
    assert "templates" in templates["text"]


def test_mcp_resource_read_structured_output_is_compact(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    run_dir = tmp_path / "runs" / "run-big"
    run_dir.mkdir(parents=True)
    state = RunState(
        run_id="run-big",
        intent=RunIntent(mode="open_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    session = SessionStore(run_dir, "run-big")
    session.record_start(config={"llm": {}}, intent=state.intent, scope=Scope(("192.168.78.130",)), tools=[], system_prompt="system")
    session.write_context_snapshot(
        {
            "phase": "rce_confirmation",
            "step_index": 42,
            "llm_turn_count": 21,
            "selected_target": "192.168.78.130",
            "decision_context": {
                "working_window": {
                    "attack_chain": {"success_levels": {"l3_validation": True}},
                    "attack_path_manager": {"paths": [{"id": f"path-{idx}"} for idx in range(25)]},
                }
            },
            "large_blob": "Y" * 200_000,
        }
    )

    result = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="resource_read",
        arguments={"uri": "netsec://current-context", "reason": "inspect compact current state"},
        execute=False,
    )

    output = result["structuredContent"]["output"]
    encoded = json.dumps(output, ensure_ascii=False)
    assert len(encoded) < 12_000
    assert "Y" * 1000 not in encoded
    assert output["stdout_chars"] > 200_000
    finding = output["parsed_findings"][0]
    assert finding["type"] == "resource_read_result"
    assert finding["uri"] == "netsec://current-context"
    assert finding["current_context"]["path_count"] == 25


def test_mcp_resource_read_supports_focused_artifact_slices(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    artifact = tmp_path / "runs" / "run-artifact" / "evidence" / "000001.httpx.stdout.txt"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(
        "\n".join(
            [
                "noise",
                "proof: Server header nginx password=secret-value",
                "tail marker",
            ]
        ),
        encoding="utf-8",
    )

    content = mcp_resource_content(
        str(artifact),
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        mode="grep",
        query="proof:",
        line_count=10,
    )
    result = call_registered_tool(
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        tool_id="resource_read",
        arguments={
            "uri": str(artifact),
            "mode": "grep",
            "query": "proof:",
            "reason": "inspect exact proof line without loading full artifact",
        },
        execute=False,
    )

    assert content is not None
    payload = json.loads(content["text"])
    assert payload["mode"] == "grep"
    assert payload["artifact_hash"].startswith("sha256:")
    assert "proof: Server header nginx" in payload["text"]
    assert "secret-value" not in payload["text"]
    assert result["structuredContent"]["output"]["status"] == "success"
    finding = result["structuredContent"]["output"]["parsed_findings"][0]
    assert finding["type"] == "resource_read_result"
    assert "proof: Server header nginx" in finding["text_preview"]


def test_mcp_resource_read_supports_netsec_artifacts_uri(tmp_path: Path, monkeypatch) -> None:
    config = _write_config(tmp_path)
    tools_path = str(Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml")
    artifact = tmp_path / "artifacts" / "runs" / "run-artifact" / "evidence" / "000001.tool-search.stdout.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(json.dumps({"tool_id": "httpx_probe", "status": "ok"}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    content = mcp_resource_content(
        "netsec://artifacts/runs/run-artifact/evidence/000001.tool-search.stdout.json",
        config_path=config,
        tools_path=tools_path,
        mode="head",
        line_count=10,
    )

    assert content is not None
    payload = json.loads(content["text"])
    assert payload["resolved_uri"] == str(artifact)
    assert payload["artifact_hash"].startswith("sha256:")


def test_mcp_resource_read_tolerates_duplicated_artifacts_prefix(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = _write_config(tmp_path)
    tools_path = str(Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml")
    artifact = tmp_path / "artifacts" / "runs" / "run-prefix" / "evidence" / "proof.txt"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("exact proof", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    content = mcp_resource_content(
        "netsec://artifacts/artifacts/runs/run-prefix/evidence/proof.txt",
        config_path=config,
        tools_path=tools_path,
    )

    assert content is not None
    assert json.loads(content["text"])["resolved_uri"] == str(artifact)


def test_mcp_resource_read_resolves_run_id_separator_variant(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = _write_config(tmp_path)
    tools_path = str(Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml")
    artifact = (
        tmp_path
        / "artifacts"
        / "runs"
        / "aw-host_pentest-123"
        / "evidence"
        / "proof.txt"
    )
    artifact.parent.mkdir(parents=True)
    artifact.write_text("exact proof", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    content = mcp_resource_content(
        "netsec://artifacts/runs/aw-host-pentest-123/evidence/proof.txt",
        config_path=config,
        tools_path=tools_path,
    )

    assert content is not None
    assert json.loads(content["text"])["resolved_uri"] == str(artifact)


def test_mcp_resource_read_supports_jsonpath_array_wildcards(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    artifact = tmp_path / "runs" / "run-artifact" / "evidence" / "000002.tool-search.stdout.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(
        json.dumps({"results": [{"tool_id": "subfinder"}, {"tool_id": "amass"}]}),
        encoding="utf-8",
    )

    content = mcp_resource_content(
        str(artifact),
        config_path=config,
        tools_path="configs/shared/tool-registry.yaml",
        mode="jsonpath",
        query="$.results[*].tool_id",
    )

    assert content is not None
    payload = json.loads(content["text"])
    assert payload["status"] == "ok"
    assert payload["json_value"] == ["subfinder", "amass"]


def test_export_run_skill_creates_reusable_package(tmp_path: Path) -> None:
    run_dir = tmp_path / "runs" / "run-1"
    run_dir.mkdir(parents=True)
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
        services=[
            ServiceFinding(
                host="192.168.78.130",
                port=8161,
                state="open",
                service="http",
                product="Jetty",
                version="ActiveMQ 5.18.2",
            )
        ],
    )
    state.summary.l1_discovery = True
    write_run_reports(run_dir, state)
    session = SessionStore(run_dir, "run-1")
    session.record_start(config={"llm": {}}, intent=state.intent, scope=Scope(("192.168.78.130",)), tools=[], system_prompt="system")
    session.write_recap({"kind": "structured_session_recap_v1", "headline": "test recap"}, phase="report", step_index=1)

    skill_dir = export_run_skill(run_dir=run_dir, run_id="run-1", output_dir=tmp_path / "skills", name="ActiveMQ Safe Recon")
    manifest = json.loads((skill_dir / "skill.json").read_text(encoding="utf-8"))

    assert (skill_dir / "SKILL.md").exists()
    assert (skill_dir / "skill.json").exists()
    assert (skill_dir / "run-summary.json").exists()
    assert manifest["name"] == skill_dir.name
    assert "ActiveMQ" in (skill_dir / "SKILL.md").read_text(encoding="utf-8")


def test_skill_search_and_load_are_model_visible_internal_tools(tmp_path: Path) -> None:
    run_dir = tmp_path / "runs" / "run-1"
    run_dir.mkdir(parents=True)
    state = RunState(
        run_id="run-1",
        intent=RunIntent(mode="safe_mode", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="report",
        services=[
            ServiceFinding(
                host="192.168.78.130",
                port=8161,
                state="open",
                service="http",
                product="Jetty",
                version="ActiveMQ 5.18.2",
            )
        ],
    )
    write_run_reports(run_dir, state)
    skills_root = tmp_path / "skills"
    skill_dir = skills_root / "pytest-active-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        """---
name: pytest-active-skill
description: Reuse an authorized ActiveMQ service assessment workflow.
allowed-tools:
  - nmap_service_scan
---
# ActiveMQ service assessment

Confirm the current target and fingerprint ActiveMQ before selecting validation tools.
""",
        encoding="utf-8",
    )

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    schemas = {item["function"]["name"]: item["function"]["parameters"] for item in registry.to_deepseek_tools(phase="vulnerability_hypothesis")}
    assert "skill_search" in schemas
    assert "skill_load" in schemas
    assert "skill_unload" in schemas
    assert "skill_suggest" in schemas
    assert "skill_chain" in schemas
    assert "query" in schemas["skill_search"]["required"]
    assert "name" in schemas["skill_load"]["required"]

    store = EvidenceStore(tmp_path / "evidence-run")
    executor = ToolExecutor(store, dry_run=False, skill_registry=SkillRegistry(root=skills_root))
    search_tool = registry.get("skill_search")
    search_output = executor.execute(
        search_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall("skill_search", {"query": "ActiveMQ", "max_results": 3})),
    )
    assert search_output.status == "success"
    assert search_output.parsed_findings[0]["type"] == "skill_search_result"

    load_tool = registry.get("skill_load")
    load_output = executor.execute(
        load_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall("skill_load", {"name": "pytest-active-skill"})),
    )
    target_state = RunState(run_id="run-2", intent=RunIntent(mode="safe_mode", target_input_type="direct_target"))
    observe_tool_output(target_state, load_output)

    assert load_output.status == "success"
    assert target_state.loaded_skills
    assert target_state.loaded_skills[0]["name"]

    suggest_output = executor.execute(
        registry.get("skill_suggest"),
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall("skill_suggest", {"query": "ActiveMQ", "findings": ["Jetty HTTP"], "max_results": 3}),
        ),
    )
    chain_output = executor.execute(
        registry.get("skill_chain"),
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall("skill_chain", {"names": ["pytest-active-skill"], "query": "http", "max_results": 3}),
        ),
    )
    unload_output = executor.execute(
        registry.get("skill_unload"),
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall("skill_unload", {"name": "pytest-active-skill"})),
    )
    observe_tool_output(target_state, unload_output)

    assert suggest_output.status == "success"
    assert suggest_output.parsed_findings[0]["type"] == "skill_suggest_result"
    assert chain_output.status == "success"
    assert chain_output.parsed_findings[0]["type"] == "skill_chain_result"
    assert target_state.loaded_skills == []
