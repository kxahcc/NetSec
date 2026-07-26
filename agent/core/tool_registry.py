from __future__ import annotations

from pathlib import Path
from typing import Any

from agent.core.config import load_yaml
from agent.core.models import ToolSpec


REQUIRED_FIELD_NAMES = {
    "binary",
    "target",
    "url",
    "urls_or_hosts",
    "url_template",
    "wordlist",
    "query",
    "module",
    "name",
    "script_ref",
    "scan_profile",
    "command",
    "commands",
    "path",
    "content",
    "session_id",
    "job_id",
    "run_action",
    "tool_id",
    "service",
    "rhost",
    "lhost",
}


BUILTIN_TOOL_FALLBACKS: tuple[dict[str, Any], ...] = (
    {
        "id": "kali_bash_exec",
        "binary": "internal",
        "category": "local_kali",
        "phases": [
            "target_confirmation",
            "port_discovery",
            "service_enumeration",
            "web_enumeration",
            "vulnerability_hypothesis",
            "validation",
            "rce_confirmation",
            "impact_validation",
            "report",
        ],
        "min_mode": "safe_recon",
        "risk_level": "medium",
        "timeout_seconds": 900,
        "requires_policy_decision": True,
        "notes": "Persistent Kali operator shell for setup, helper scripts, listeners, PoC iteration, and target proof.",
        "input_schema": {
            "command": "local_command_string",
            "session_id": "optional_string",
            "cwd": "optional_repo_relative_path",
            "env": "optional_string_map",
            "stdin": "optional_text",
            "timeout_seconds": "optional_integer",
            "background": "optional_boolean",
            "target": "optional_ip",
            "evidence_goal": "optional_text",
        },
        "output_parser": "kali_bash_parser",
        "policy": {
            "allow_any_binary": True,
            "allow_shell_command": True,
            "hard_block_dangerous_verbs": False,
            "secret_next_flags": ["-p", "--password", "--pass", "MSF_RPC_PASS", "DEEPSEEK_API_KEY"],
            "max_output_chars": 12000,
        },
    },
    {
        "id": "kali_bash_status",
        "binary": "internal",
        "category": "local_kali",
        "phases": [
            "target_confirmation",
            "port_discovery",
            "service_enumeration",
            "web_enumeration",
            "vulnerability_hypothesis",
            "validation",
            "rce_confirmation",
            "impact_validation",
            "report",
        ],
        "min_mode": "safe_recon",
        "risk_level": "low",
        "timeout_seconds": 30,
        "notes": "Inspect persistent Kali shell sessions and background jobs.",
        "input_schema": {"session_id": "optional_string", "job_id": "optional_string"},
        "output_parser": "kali_bash_parser",
    },
    {
        "id": "kali_bash_kill",
        "binary": "internal",
        "category": "local_kali",
        "phases": ["validation", "rce_confirmation", "impact_validation", "report"],
        "min_mode": "safe_recon",
        "risk_level": "medium",
        "timeout_seconds": 30,
        "requires_policy_decision": True,
        "notes": "Terminate a persisted Kali shell background job.",
        "input_schema": {"job_id": "string", "pid": "optional_integer", "session_id": "optional_string"},
        "output_parser": "kali_bash_parser",
    },
    {
        "id": "python_probe_runner",
        "binary": "python3",
        "category": "custom_probe",
        "phases": ["validation", "rce_confirmation", "impact_validation"],
        "visible_to_llm": True,
        "direct_execution_from_mode": "standard_verify",
        "risk_level": "high",
        "timeout_seconds": 300,
        "requires_review": True,
        "input_schema": {
            "script_ref": "checked_in_or_generated_artifact",
            "argv": "optional_string_list",
            "cwd": "optional_repo_relative_path",
        },
        "output_parser": "generic_command_summary",
    },
    {
        "id": "activemq_openwire_command_probe",
        "binary": "internal",
        "category": "custom_probe",
        "phases": ["validation", "rce_confirmation", "impact_validation"],
        "visible_to_llm": False,
        "direct_execution_from_mode": "rce_confirm",
        "risk_level": "critical",
        "timeout_seconds": 180,
        "requires_human_gate": True,
        "requires_policy_decision": True,
        "notes": (
            "Audited wrapper for an operator-reviewed ActiveMQ OpenWire CVE-2023-46604 command/OOB proof script. "
            "Use after evidence identifies a vulnerable ActiveMQ OpenWire service; output is parsed as blind command "
            "primitive and optional before/after impact evidence."
        ),
        "input_schema": {
            "rhost": "required_ip",
            "lhost": "required_ip",
            "rport": "optional_port",
            "http_port": "optional_port",
            "script_path": "optional_absolute_path",
            "cmd": "optional_windows_command_string",
            "wait_seconds": "optional_integer",
            "impact_check_ports": "optional_port_list",
            "impact_mode": "optional_enum_none_stop_service_custom",
        },
        "output_parser": "activemq_openwire_command_probe_parser",
        "policy": {
            "defaults": {
                "rport": 61616,
                "http_port": 8000,
                "script_path": "/tmp/amq46604_oob.py",
                "wait_seconds": 35,
                "impact_mode": "none",
            }
        },
    },
)


class ToolRegistry:
    def __init__(self, tools: list[ToolSpec]) -> None:
        self._tools = {tool.id: tool for tool in tools}

    @classmethod
    def from_file(cls, path: str | Path) -> "ToolRegistry":
        raw = load_yaml(path)
        tools = []
        for item in raw.get("tools", []):
            tools.append(_tool_from_mapping(item))
        registry = cls(tools)
        registry.ensure_builtin_tools()
        return registry

    @classmethod
    def from_serialized(cls, tools: list[dict[str, Any]]) -> "ToolRegistry":
        registry = cls([_tool_from_mapping(item) for item in tools])
        registry.ensure_builtin_tools()
        return registry

    def get(self, tool_id: str) -> ToolSpec:
        try:
            return self._tools[tool_id]
        except KeyError as exc:
            raise KeyError(f"Unknown tool_id: {tool_id}") from exc

    def has(self, tool_id: str) -> bool:
        return tool_id in self._tools

    def register(self, tool: ToolSpec, *, replace: bool = False) -> None:
        if tool.id in self._tools and not replace:
            raise ValueError(f"Tool already registered: {tool.id}")
        self._tools[tool.id] = tool

    def unregister(self, tool_id: str) -> ToolSpec:
        try:
            return self._tools.pop(tool_id)
        except KeyError as exc:
            raise KeyError(f"Unknown tool_id: {tool_id}") from exc

    def register_from_mapping(self, item: dict[str, Any], *, replace: bool = False) -> ToolSpec:
        tool = _tool_from_mapping(item)
        self.register(tool, replace=replace)
        return tool

    def ensure_builtin_tools(self) -> None:
        """Backfill critical internal tools when an older tools file is used.

        Kali test environments may keep a copied registry YAML across code
        upgrades. These internal tools are implemented in code and should remain
        available even if the external registry file predates them.
        """

        for item in BUILTIN_TOOL_FALLBACKS:
            tool_id = str(item["id"])
            if tool_id not in self._tools:
                self._tools[tool_id] = _tool_from_mapping(item)

    def serialized(self, *, include_hidden: bool = True) -> list[dict[str, Any]]:
        tools = self.list(include_hidden=include_hidden)
        return [
            {
                "id": tool.id,
                "binary": tool.binary,
                "category": tool.category,
                "phases": list(tool.phases),
                "risk_level": tool.risk_level,
                "timeout_seconds": tool.timeout_seconds,
                "input_schema": dict(tool.input_schema),
                "output_parser": tool.output_parser,
                "min_mode": tool.min_mode,
                "direct_execution_from_mode": tool.direct_execution_from_mode,
                "visible_to_llm": tool.visible_to_llm,
                "requires_human_gate": tool.requires_human_gate,
                "requires_policy_decision": tool.requires_policy_decision,
                "requires_adapter": tool.requires_adapter,
                "requires_review": tool.requires_review,
                "policy": dict(tool.policy),
                "notes": tool.notes,
                "retry_strategies": list(tool.retry_strategies),
            }
            for tool in tools
        ]

    def list(self, phase: str | None = None, include_hidden: bool = False) -> list[ToolSpec]:
        tools = list(self._tools.values())
        if phase:
            tools = [tool for tool in tools if phase in tool.phases]
        if not include_hidden:
            tools = [tool for tool in tools if tool.visible_to_llm]
        return sorted(tools, key=lambda tool: (tool.category, tool.id))

    def to_deepseek_tools(self, phase: str | None = None) -> list[dict[str, Any]]:
        schemas = []
        for tool in self.list(phase=phase):
            schemas.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool.id,
                        "description": _description(tool),
                        "parameters": _parameters_schema(tool),
                    },
                }
            )
        return schemas


def _tool_from_mapping(item: dict[str, Any]) -> ToolSpec:
    return ToolSpec(
        id=str(item["id"]),
        binary=str(item["binary"]),
        category=str(item.get("category", "general")),
        phases=tuple(str(v) for v in item.get("phases", [])),
        risk_level=str(item.get("risk_level", "medium")),
        timeout_seconds=int(item.get("timeout_seconds", 120)),
        input_schema=dict(item.get("input_schema", {})),
        output_parser=item.get("output_parser"),
        min_mode=item.get("min_mode"),
        direct_execution_from_mode=item.get("direct_execution_from_mode"),
        visible_to_llm=bool(item.get("visible_to_llm", True)),
        requires_human_gate=bool(item.get("requires_human_gate", False)),
        requires_policy_decision=bool(item.get("requires_policy_decision", False)),
        requires_adapter=bool(item.get("requires_adapter", False)),
        requires_review=bool(item.get("requires_review", False)),
        policy=dict(item.get("policy", {})),
        notes=item.get("notes"),
        retry_strategies=tuple(str(v) for v in item.get("retry_strategies", [])),
    )


def _description(tool: ToolSpec) -> str:
    mode_bits = []
    if tool.min_mode:
        mode_bits.append(f"min_mode={tool.min_mode}")
    if tool.direct_execution_from_mode:
        mode_bits.append(f"direct_from={tool.direct_execution_from_mode}")
    mode_text = f"; {'; '.join(mode_bits)}" if mode_bits else ""
    gate_text = "; human_gate" if tool.requires_human_gate else ""
    return f"{tool.category}; risk={tool.risk_level}{mode_text}{gate_text}."


def _parameters_schema(tool: ToolSpec) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "reason": {
            "type": "string",
            "description": "Why this tool is useful for the current attack-chain state.",
        }
    }
    required = ["reason"]
    for name, spec in tool.input_schema.items():
        properties[name] = {
            "type": _schema_type(name, spec),
            "description": f"Expected kind: {spec}",
        }
        if _is_required_field(name, spec, tool):
            required.append(name)
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": True,
    }


def _schema_type(name: str, spec: Any) -> str:
    text = str(spec)
    if name in {
        "headers",
        "options",
        "extra_options",
    }:
        return "object"
    if name in {
        "ports",
        "targets",
        "urls_or_hosts",
        "severity_allowlist",
        "tags",
        "scripts",
        "extra_args",
        "extra_safe_args",
        "commands",
        "argv",
    }:
        return "array"
    if name in {
        "wordlist",
        "hash_file",
        "script_ref",
        "url_template",
        "scan_profile",
        "tool_id",
        "binary",
        "desired_capability",
    }:
        return "string"
    if "integer" in text:
        return "integer"
    if "boolean" in text:
        return "boolean"
    if "map" in text or "dict" in text:
        return "object"
    if "list" in text or "ports" in text or "targets" in text or "headers" in text:
        return "array"
    return "string"


def _is_required_field(name: str, spec: Any, tool: ToolSpec) -> bool:
    text = str(spec).strip().lower()
    if "optional" in text:
        return False
    defaults = tool.policy.get("defaults") or {}
    if isinstance(defaults, dict) and name in defaults:
        return False
    if _is_adapter_repairable_field(tool.id, name):
        return False
    return text.startswith("required") or name in REQUIRED_FIELD_NAMES


def _is_adapter_repairable_field(tool_id: str, name: str) -> bool:
    repairable = {
        "nmap_scan": {"scan_profile"},
        "httpx_probe": {"urls_or_hosts"},
        "ffuf_content_discovery": {"url_template", "wordlist"},
        "gobuster_content_discovery": {"url", "wordlist", "mode", "threads"},
        "feroxbuster_content_discovery": {"url", "wordlist"},
        "nuclei_fingerprint": {"target", "severity_allowlist"},
        "nuclei_safe_templates": {"target", "severity_allowlist"},
        "curl_http_probe": {"url", "method"},
        "whatweb_fingerprint": {"url"},
        "nikto_web_scan": {"url"},
        "sqlmap_safe_probe": {"url", "level", "risk"},
        "wpscan_fingerprint": {"url"},
        "credential_candidate_query": {"target", "service", "include_defaults", "include_configured", "max_candidates"},
        "smbclient_enum": {"auth_mode", "username", "password_ref", "credential_id"},
        "enum4linux_ng": {"auth_mode", "username", "password_ref", "credential_id"},
        "netexec_protocol_enum": {"auth_mode", "username", "password_ref", "credential_id", "enumerate", "command"},
        "xfreerdp_connect_check": {"username", "password_ref", "credential_id"},
        "evil_winrm_connect_check": {"username", "password_ref", "credential_id"},
        "hydra_configured_credential_check": {"username", "password_ref", "credential_id"},
        "kali_bash_exec": {"session_id", "cwd", "env", "stdin", "timeout_seconds", "background", "target", "evidence_goal"},
        "kali_bash_status": {"session_id", "job_id"},
        "kali_bash_kill": {"pid", "session_id"},
        "activemq_openwire_command_probe": {
            "rport",
            "http_port",
            "script_path",
            "cmd",
            "wait_seconds",
            "impact_check_ports",
            "impact_mode",
        },
    }
    return name in repairable.get(tool_id, set())
