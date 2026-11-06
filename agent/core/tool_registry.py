from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from agent.core.config import load_yaml
from agent.core.models import ToolSpec
from agent.core.provider_tool_schema import provider_tool_definition


# Tool binaries that are implemented inside the agent/control-plane process and
# never require a host binary on PATH (bootstrap functions, governance,
# intelligence, web-traffic harness and browser-session adapters).
RESERVED_INTERNAL_BINARIES = frozenset({"internal", "netsec-control-plane", "netsec-web-traffic"})


def is_internal_binary(binary: str | None) -> bool:
    return str(binary or "") in RESERVED_INTERNAL_BINARIES


TOOL_REGISTRY_SCHEMA_VERSION = "netsec.tool_registry/2"
VALID_RISK_LEVELS = {"low", "medium", "high", "critical"}
LEGACY_TOOL_ID_ALIASES: dict[str, str] = {
    # v1-era capability ids that were advertised without an executor and are
    # still remembered by some models. Each maps to the current registry id.
    "v2_amass_passive": "amass_passive",
    "v2_subfinder": "subfinder_passive",
    "v2_httpx": "httpx_probe",
    "v2_httpx_probe": "httpx_probe",
    "v2_nmap_scan": "nmap_scan",
    "v2_nmap_service_scan": "nmap_service_scan",
    "v2_whatweb": "whatweb_fingerprint",
    "v2_curl": "curl_http_probe",
    "v2_curl_http_probe": "curl_http_probe",
    "v2_ffuf": "ffuf_content_discovery",
    "v2_gobuster": "gobuster_content_discovery",
    "v2_nikto": "nikto_web_scan",
    "v2_rustscan": "rustscan_fast_ports",
    "v2_masscan": "masscan_fast_ports",
    "v2_nuclei": "nuclei_fingerprint",
    "v2_sqlmap": "sqlmap_safe_probe",
    "v2_wpscan": "wpscan_fingerprint",
    "v2_metasploit": "metasploit_check",
    "v2_target_shell": "target_shell_command",
    "v2_local_shell": "local_shell_command",
    "v2_kali_bash": "kali_bash_exec",
    "v2_resource_read": "resource_read",
    "v2_tool_search": "tool_search",
    "v2_tool_detail": "tool_detail",
}
ENUM_ARGUMENT_VALUES: dict[str, tuple[str, ...]] = {
    "enum_check_run": ("check", "run"),
    "enum_dir_dns_vhost": ("dir", "dns", "vhost"),
    "enum_exploit_only": ("exploit",),
    "enum_get_head_options": ("GET", "HEAD", "OPTIONS"),
    "enum_get_head_options_post_put_patch_delete": ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"),
    "enum_host_discovery_top_ports_full_tcp_udp_light_service_version_safe_scripts_targeted_scripts": (
        "host_discovery",
        "top_ports",
        "full_tcp",
        "udp_light",
        "service_version",
        "safe_scripts",
        "targeted_scripts",
    ),
    "enum_info_interact_command": ("info", "interact", "command"),
    "enum_smb_winrm_rdp": ("smb", "winrm", "rdp"),
    "enum_ssh_smb_rdp_winrm_http": ("ssh", "smb", "rdp", "winrm", "http"),
    "enum_status_only": ("status",),
    "enum_mitm_forward_listen_reverse": ("mitm", "forward", "listen", "reverse"),
    "optional_enum_T0_T1_T2_T3_T4": ("T0", "T1", "T2", "T3", "T4"),
    "optional_enum_all_web_smb_ssh_rdp_winrm_mysql_mssql_postgres_redis_mongodb_ftp": (
        "all",
        "web",
        "smb",
        "ssh",
        "rdp",
        "winrm",
        "mysql",
        "mssql",
        "postgres",
        "redis",
        "mongodb",
        "ftp",
    ),
    "optional_enum_auto_always_never": ("auto", "always", "never"),
    "optional_enum_available_registered_all": ("available", "registered", "all"),
    "optional_enum_console_rpc": ("console", "rpc"),
    "optional_enum_http_https_web": ("http", "https", "web"),
    "optional_enum_none_stop_service_custom": ("none", "stop_service", "custom"),
    "optional_enum_safe": ("safe",),
    "optional_enum_shares_users_sessions": ("shares", "users", "sessions"),
    "optional_enum_smb_winrm_rdp_http_https_web": ("smb", "winrm", "rdp", "http", "https", "web"),
}
ARGUMENT_DESCRIPTIONS: dict[str, str] = {
    "reason": "Why this tool is useful for the current task state and evidence objective.",
    "target": "Authorized target host, IP, CIDR, URL, or service endpoint required by this adapter.",
    "targets": "Authorized targets covered by the current Scope snapshot.",
    "url": "Authorized absolute URL to inspect or validate.",
    "urls_or_hosts": "Authorized URLs or hosts supplied to the adapter through standard input.",
    "ports": "Explicit TCP or UDP ports to inspect. Omit only when the adapter defines a scoped default.",
    "command": "Command or command primitive proposed for the current evidence objective; Policy may escalate or gate it.",
    "extra_args": "Additional argv tokens supported by the underlying binary. They remain subject to dynamic policy review.",
    "password_ref": "Reference to a configured secret. Literal secret values should not be placed in tool calls.",
    "credential_id": "Credential candidate reference produced by the credential planning service.",
    "multipart_fields": "Object map of additional multipart form fields to string values.",
    "multipart_file": (
        "Object describing one file part. Use string fields name (or field), filename, "
        "content, and optional content_type; the file body must be inline content."
    ),
    "evidence_goal": "Concrete observation or state change that this call is expected to prove.",
    "query": "Search query derived from the current Agent task state.",
    "timeout_seconds": (
        "Optional seconds to wait for this call. Choose by task: quick probes short, "
        "full scans longer. The runtime clamps to the tool cap; very long work should "
        "use background execution plus status polling instead of blocking."
    ),
}

_TOOL_SEMANTIC_OVERRIDES: dict[str, dict[str, Any]] = {
    "curl_http_probe": {
        "capabilities": ("http.request", "http.response_compare"),
        "evidence_shapes": ("response_bound", "differential"),
    },
    "http_replay_workflow": {
        "capabilities": ("http.request", "http.replay", "http.response_compare"),
        "evidence_shapes": ("response_bound", "differential"),
    },
    "http_state_change_workflow": {
        "capabilities": ("http.request", "http.state_change", "http.response_compare"),
        "evidence_shapes": ("state_change_readback", "differential"),
        "mutates_target_state": True,
        "repeatable": False,
    },
    "web_login_form": {
        "capabilities": ("auth.login", "auth.session", "http.request"),
        "preconditions": ("operator_supplied_or_configured_credentials",),
        "evidence_shapes": ("credential_accepted", "response_bound"),
        "auth_requirement": "required",
    },
    "browser_verify": {
        "capabilities": ("browser.execute", "http.response_compare"),
        "preconditions": ("browser_runtime",),
        "evidence_shapes": ("browser_execution",),
        "auth_requirement": "optional",
    },
    "browser_challenge_solve": {
        # A challenge page is executed, but this adapter does not evaluate a
        # caller-supplied script.  Claiming browser.execute/browser_execution
        # made it rank as an XSS verifier and led r54 to send an unsupported
        # ``script`` argument.  browser_verify owns script execution evidence.
        "capabilities": ("browser.challenge", "browser.navigate"),
        "preconditions": ("browser_runtime",),
        "evidence_shapes": (),
    },
    "sqlmap_safe_probe": {
        "capabilities": ("http.request", "http.response_compare", "injection.probe"),
        "evidence_shapes": ("differential", "readback"),
    },
    "nuclei_safe_templates": {
        "capabilities": ("service.fingerprint", "vulnerability.template_scan"),
        "evidence_shapes": ("version_association", "response_bound"),
    },
    "payload_generate": {
        "capabilities": ("payload.generate",),
        "evidence_shapes": (),
        "repeatable": True,
    },
    "canary_create": {
        "capabilities": ("callback.create",),
        "evidence_shapes": (),
        "mutates_target_state": True,
        "repeatable": False,
    },
    "canary_observe": {
        "capabilities": ("callback.observe",),
        "preconditions": ("registered_canary",),
        "evidence_shapes": ("callback",),
    },
    "interaction_start": {
        "capabilities": ("callback.create",),
        "evidence_shapes": (),
    },
    "interaction_poll": {
        "capabilities": ("callback.observe",),
        "preconditions": ("registered_interaction",),
        "evidence_shapes": ("callback",),
    },
    "resource_read": {
        "capabilities": ("evidence.read", "artifact.read"),
        "preconditions": ("artifact_reference",),
        "evidence_shapes": ("readback",),
    },
    "tool_search": {
        "capabilities": ("tool.discover",),
        "evidence_shapes": (),
    },
    "tool_detail": {
        "capabilities": ("tool.inspect",),
        "evidence_shapes": (),
    },
    "skill_search": {
        "capabilities": ("skill.discover",),
        "evidence_shapes": (),
    },
    "skill_suggest": {
        "capabilities": ("skill.recommend",),
        "evidence_shapes": (),
    },
    "skill_chain": {
        "capabilities": ("skill.chain",),
        "evidence_shapes": (),
    },
    "skill_load": {
        "capabilities": ("skill.load",),
        "evidence_shapes": (),
    },
    "skill_unload": {
        "capabilities": ("skill.unload",),
        "evidence_shapes": (),
    },
    "knowledge_search": {
        "capabilities": ("knowledge.search",),
        "evidence_shapes": (),
    },
    "run_history_search": {
        "capabilities": ("history.search",),
        "evidence_shapes": (),
    },
    "agent_spawn": {
        "capabilities": ("agent.delegate",),
        "evidence_shapes": (),
    },
    "agent_wait": {
        "capabilities": ("agent.coordinate",),
        "evidence_shapes": (),
    },
    "agent_send_message": {
        "capabilities": ("agent.coordinate",),
        "evidence_shapes": (),
    },
    "agent_finish": {
        "capabilities": ("agent.coordinate",),
        "evidence_shapes": (),
    },
}

_TARGET_STATE_MUTATION_IDS = frozenset(
    {
        "http_state_change_workflow",
        "web_login_form",
        "canary_create",
        "file_write",
        "file_edit_patch",
        "target_shell_command",
        "kali_bash_exec",
        "python_probe_runner",
        "activemq_openwire_command_probe",
        "metasploit_execute",
        "poc_sandbox_run",
    }
)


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
        "min_mode": "safe_mode",
        "risk_level": "medium",
        "timeout_seconds": 900,
        "max_timeout_seconds": 3600,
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
        "min_mode": "safe_mode",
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
        "min_mode": "safe_mode",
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
        "direct_execution_from_mode": "manual_review",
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
        "direct_execution_from_mode": "manual_review",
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
        _validate_registry_document(raw, path=path)
        tools = []
        for item in raw.get("tools", []):
            tools.append(_tool_from_mapping(item))
        registry = cls(tools)
        registry.ensure_builtin_tools()
        registry.validate_compiled_schemas()
        return registry

    @classmethod
    def from_serialized(cls, tools: list[dict[str, Any]]) -> "ToolRegistry":
        registry = cls([_tool_from_mapping(item) for item in tools])
        registry.ensure_builtin_tools()
        registry.validate_compiled_schemas()
        return registry

    def validate_compiled_schemas(self) -> None:
        """Fail fast when a compiled tool schema would be rejected by strict
        providers (duplicate required entries or enum values)."""

        for tool in self._tools.values():
            schema = _parameters_schema(tool)
            invalid_required_paths = _invalid_required_paths(schema)
            if invalid_required_paths:
                raise ValueError(
                    f"Tool {tool.id!r} has invalid JSON Schema required fields at: "
                    f"{invalid_required_paths}"
                )
            required = schema.get("required") or []
            if len(required) != len(set(required)):
                duplicates = sorted({name for name in required if required.count(name) > 1})
                raise ValueError(f"Tool {tool.id!r} has duplicate required fields: {duplicates}")
            properties = schema.get("properties") or {}
            missing = [name for name in required if name not in properties]
            if missing:
                raise ValueError(f"Tool {tool.id!r} required fields missing from properties: {missing}")
            for name, prop in properties.items():
                enum_values = prop.get("enum") if isinstance(prop, dict) else None
                if isinstance(enum_values, list) and len(enum_values) != len(set(enum_values)):
                    raise ValueError(f"Tool {tool.id!r} field {name!r} has duplicate enum values")

    def get(self, tool_id: str) -> ToolSpec:
        try:
            return self._tools[tool_id]
        except KeyError as exc:
            raise KeyError(f"Unknown tool_id: {tool_id}") from exc

    def parameters_schema(self, tool_id: str) -> dict[str, Any]:
        """Return the provider-facing JSON Schema for one registered tool.

        Tool Gateway argument validation and model-facing tool descriptions must
        read this same compiled schema; a private copy would let the payload and
        the executor drift apart again.
        """

        return _parameters_schema(self.get(tool_id))

    def has(self, tool_id: str) -> bool:
        return tool_id in self._tools

    def resolve(self, tool_id: str) -> str:
        """Return the canonical registered id for a possibly legacy model name.

        The v1-era capability catalog exposed ids such as ``v2_amass_passive``
        that had no executor. Models that remember those names now cause
        tool_detail/tool_call failures. Resolution first consults the explicit
        alias table, then falls back to stripping a ``v2_`` prefix, so legacy
        names transparently map onto the current Tool Runtime registry while
        unknown ids are left untouched for the normal error path.
        """

        normalized = str(tool_id or "").strip().lower()
        if not normalized:
            return str(tool_id or "")
        if normalized in self._tools:
            return normalized
        alias = LEGACY_TOOL_ID_ALIASES.get(normalized)
        if alias and alias in self._tools:
            return alias
        if normalized.startswith("v2_"):
            stripped = normalized[3:]
            if stripped in self._tools:
                return stripped
        if normalized.startswith("legacy_"):
            stripped = normalized[7:]
            if stripped in self._tools:
                return stripped
        return normalized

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
        """Keep code-owned critical runtime adapters available in serialized graph state."""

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
                "parameter_schema": _parameters_schema(tool),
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
                "capabilities": list(tool.capabilities),
                "preconditions": list(tool.preconditions),
                "evidence_shapes": list(tool.evidence_shapes),
                "mutates_target_state": tool.mutates_target_state,
                "repeatable": tool.repeatable,
                "auth_requirement": tool.auth_requirement,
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
                provider_tool_definition(
                    tool_id=tool.id,
                    description=_description(tool),
                    parameters=_parameters_schema(tool),
                )
            )
        return schemas


def _tool_from_mapping(item: dict[str, Any]) -> ToolSpec:
    semantics = _infer_tool_semantics(item)
    return ToolSpec(
        id=str(item["id"]),
        binary=str(item["binary"]),
        category=str(item.get("category", "general")),
        phases=tuple(str(v) for v in item.get("phases", [])),
        risk_level=str(item.get("risk_level", "medium")),
        timeout_seconds=int(item.get("timeout_seconds", 120)),
        max_timeout_seconds=int(item.get("max_timeout_seconds") or 0) or None,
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
        capabilities=tuple(str(v) for v in item.get("capabilities", semantics["capabilities"])),
        preconditions=tuple(str(v) for v in item.get("preconditions", semantics["preconditions"])),
        evidence_shapes=tuple(str(v) for v in item.get("evidence_shapes", semantics["evidence_shapes"])),
        mutates_target_state=bool(
            item.get("mutates_target_state", semantics["mutates_target_state"])
        ),
        repeatable=bool(item.get("repeatable", semantics["repeatable"])),
        auth_requirement=str(item.get("auth_requirement", semantics["auth_requirement"])),
    )


def _infer_tool_semantics(item: dict[str, Any]) -> dict[str, Any]:
    tool_id = str(item.get("id") or "")
    category = str(item.get("category") or "general")
    input_schema = item.get("input_schema") if isinstance(item.get("input_schema"), dict) else {}
    output_parser = str(item.get("output_parser") or "")
    override = dict(_TOOL_SEMANTIC_OVERRIDES.get(tool_id, {}))
    capabilities = list(override.get("capabilities") or _default_capabilities(category))
    if tool_id not in override and category in {"web_enumeration", "web_validation"}:
        capabilities.extend(("http.request", "http.response_compare"))
    preconditions = list(override.get("preconditions") or ())
    if any(name in input_schema for name in ("target", "targets", "url", "urls_or_hosts")):
        preconditions.append("authorized_target")
    if any(name in input_schema for name in ("auth_mode", "credential_id", "password_ref")):
        preconditions.append("configured_credential")
    if any(name in input_schema for name in ("cookie", "cookie_jar", "session_id")):
        preconditions.append("authenticated_session")
    evidence_shapes = list(override.get("evidence_shapes") or _default_evidence_shapes(output_parser))
    mutates = bool(
        override.get("mutates_target_state")
        or tool_id in _TARGET_STATE_MUTATION_IDS
        or bool((item.get("policy") or {}).get("dynamic_risk"))
    )
    auth_requirement = str(override.get("auth_requirement") or "none")
    if auth_requirement == "none" and any(
        name in input_schema
        for name in ("auth_mode", "credential_id", "password_ref", "cookie", "cookie_jar")
    ):
        auth_requirement = "optional"
    return {
        "capabilities": tuple(dict.fromkeys(item for item in capabilities if item)),
        "preconditions": tuple(dict.fromkeys(item for item in preconditions if item)),
        "evidence_shapes": tuple(dict.fromkeys(item for item in evidence_shapes if item)),
        "mutates_target_state": mutates,
        "repeatable": bool(override.get("repeatable", not mutates)),
        "auth_requirement": auth_requirement,
    }


def _default_capabilities(category: str) -> tuple[str, ...]:
    category_map: dict[str, tuple[str, ...]] = {
        "discovery": ("network.discovery", "network.port_enumeration"),
        "target_discovery": ("network.discovery",),
        "service_enumeration": ("service.fingerprint",),
        "host_surface_enumeration": ("network.discovery", "service.fingerprint"),
        "web_enumeration": ("web.enumerate",),
        "web_validation": ("web.validate",),
        "web_analysis": ("web.analyze",),
        "browser": ("browser.execute",),
        "browser_session": ("browser.session",),
        "knowledge": ("knowledge.search",),
        "skill": ("skill.discover",),
        "agent_runtime": ("agent.coordinate",),
        "custom_probe": ("command.execute", "payload.execute"),
        "exploitation": ("exploit.execute",),
        "validation": ("vulnerability.validate",),
        "file": ("file.read", "file.write"),
        "local_kali": ("command.execute",),
    }
    return category_map.get(category, ("tool.execute",))


def _default_evidence_shapes(output_parser: str) -> tuple[str, ...]:
    parser = output_parser.lower()
    if "http" in parser or "response" in parser:
        return ("response_bound",)
    if "browser" in parser:
        return ("browser_execution",)
    if "callback" in parser or "canary" in parser:
        return ("callback",)
    if "port" in parser:
        return ("response_bound",)
    if "service" in parser or "version" in parser:
        return ("version_association",)
    return ()


def _description(tool: ToolSpec) -> str:
    contract_bits = [f"category={tool.category}", f"risk={tool.risk_level}"]
    if tool.capabilities:
        contract_bits.append(f"capabilities={','.join(tool.capabilities)}")
    if tool.evidence_shapes:
        contract_bits.append(f"evidence={','.join(tool.evidence_shapes)}")
    if tool.mutates_target_state:
        contract_bits.append("mutates_target_state")
    if tool.repeatable:
        contract_bits.append("repeatable")
    if tool.auth_requirement != "none":
        contract_bits.append(f"auth={tool.auth_requirement}")
    if tool.min_mode:
        contract_bits.append(f"minimum_mode={tool.min_mode}")
    if tool.direct_execution_from_mode:
        contract_bits.append(f"direct_execution_from={tool.direct_execution_from_mode}")
    if tool.requires_human_gate:
        contract_bits.append("human_gate")
    if tool.requires_policy_decision:
        contract_bits.append("policy_preflight")
    summary = " ".join(str(tool.notes or "").split())
    contract = "; ".join(contract_bits)
    return f"{summary} Execution contract: {contract}." if summary else f"Execution contract: {contract}."


def _parameters_schema(tool: ToolSpec) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "reason": {
            "type": "string",
            "description": "Why this tool is useful for the current attack-chain state.",
        },
        # The executor already honours a bounded per-call timeout for every
        # adapter, and the worker prompt tells the model it may set one.  Keep
        # that control argument in the common schema instead of making the
        # gateway reject it for tools whose command template does not happen to
        # spell the field again.
        "timeout_seconds": {
            "type": "integer",
            "minimum": 1,
            "maximum": 86400,
            "description": ARGUMENT_DESCRIPTIONS["timeout_seconds"],
        },
    }
    required = ["reason"]
    for name, spec in tool.input_schema.items():
        properties[name] = _argument_schema(name, spec)
        if _is_adapter_repairable_field(tool.id, name):
            properties[name]["x-context-injectable"] = True
        if name != "reason" and _is_required_field(name, spec, tool):
            required.append(name)
    # Guard against duplicate entries (e.g. a registry row that explicitly
    # declares reason: required_text while the audit-reason field is already
    # added above). Strict providers reject non-unique "required" elements.
    required = list(dict.fromkeys(required))
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def _invalid_required_paths(value: Any, *, path: str = "$") -> list[str]:
    """Find registry shorthand that leaked into provider-facing JSON Schema."""

    invalid: list[str] = []
    if isinstance(value, dict):
        if "required" in value:
            required = value["required"]
            if not (
                isinstance(required, list)
                and all(isinstance(item, str) and item for item in required)
            ):
                invalid.append(f"{path}.required")
        for key, child in value.items():
            invalid.extend(_invalid_required_paths(child, path=f"{path}.{key}"))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            invalid.extend(_invalid_required_paths(child, path=f"{path}[{index}]"))
    return invalid


def _argument_schema(name: str, spec: Any) -> dict[str, Any]:
    if isinstance(spec, dict):
        schema = dict(spec)
        # ``required: true`` is registry shorthand consumed by
        # ``_is_required_field``. It is not valid JSON Schema at a property
        # definition and strict providers reject the entire request. Nested
        # object schemas use the standard ``required: [field, ...]`` form,
        # which must remain intact.
        if isinstance(schema.get("required"), bool):
            schema.pop("required")
        schema.setdefault("description", ARGUMENT_DESCRIPTIONS.get(name, f"Argument {name} for this adapter."))
        return schema

    semantic_type = str(spec).strip()
    normalized = re.sub(r"^(optional|required)_", "", semantic_type)
    schema: dict[str, Any] = {
        "type": _semantic_json_type(name, normalized),
        "description": ARGUMENT_DESCRIPTIONS.get(name, _semantic_description(name, semantic_type)),
        "x-semantic-type": semantic_type,
    }
    enum_values = ENUM_ARGUMENT_VALUES.get(semantic_type) or ENUM_ARGUMENT_VALUES.get(normalized)
    if enum_values:
        schema["enum"] = list(enum_values)
    if schema["type"] == "array":
        schema["items"] = {"type": "integer" if "port_list" in normalized else "string"}
        schema["maxItems"] = 4096 if "port" in normalized else 256
    elif schema["type"] == "object":
        schema["additionalProperties"] = {"type": "string"}
    elif schema["type"] == "integer":
        if name in {"port", "rport", "lport", "http_port"} or normalized == "port":
            schema.update({"minimum": 1, "maximum": 65535})
        elif name in {"max_results", "max_entries", "max_candidates", "max_hops", "depth", "level", "risk"}:
            schema["minimum"] = 1
    if normalized in {"url", "url_or_host"} and name != "url_template":
        schema["format"] = "uri"
    if normalized == "sha256":
        schema["pattern"] = "^[0-9a-fA-F]{64}$"
    if any(token in normalized for token in ("secret", "password", "ntlm_hash", "sensitive")):
        schema["writeOnly"] = True
        schema["x-sensitive"] = True
    return schema


def _semantic_json_type(name: str, semantic_type: str) -> str:
    if (
        name in {"headers", "options", "extra_options", "filters", "env"}
        or "map" in semantic_type
        or "dict" in semantic_type
        or "object" in semantic_type
    ):
        return "object"
    if name in {
        "ports",
        "targets",
        "urls_or_hosts",
        "severity_allowlist",
        "tags",
        "scripts",
        "extra_args",
        "commands",
        "argv",
        "entity_ids",
        "entity_names",
        "relation_types",
        "query_variants",
        "impact_check_ports",
    }:
        return "array"
    if "list" in semantic_type or semantic_type in {"allowlisted_targets_only", "metasploit_console_command_list"}:
        return "array"
    if "integer" in semantic_type or semantic_type == "port":
        return "integer"
    if "boolean" in semantic_type:
        return "boolean"
    return "string"


def _semantic_description(name: str, semantic_type: str) -> str:
    normalized = semantic_type.removeprefix("optional_").removeprefix("required_")
    readable = normalized.replace("_", " ")
    prefix = "Optional" if semantic_type.startswith("optional_") else "Required or context-injected"
    return f"{prefix} {readable} value for {name}."


def _is_required_field(name: str, spec: Any, tool: ToolSpec) -> bool:
    if isinstance(spec, dict):
        return bool(spec.get("required", False))
    text = str(spec).strip().lower()
    if "optional" in text:
        return False
    defaults = tool.policy.get("defaults") or {}
    if isinstance(defaults, dict) and name in defaults:
        return False
    if _is_adapter_repairable_field(tool.id, name):
        return False
    return True


def _validate_registry_document(raw: dict[str, Any], *, path: str | Path) -> None:
    if raw.get("schema_version") != TOOL_REGISTRY_SCHEMA_VERSION:
        raise ValueError(f"Tool registry {path!s} must declare schema_version: {TOOL_REGISTRY_SCHEMA_VERSION}")
    tools = raw.get("tools")
    if not isinstance(tools, list) or not tools:
        raise ValueError(f"Tool registry {path!s} must contain a non-empty tools list")
    seen: set[str] = set()
    for index, item in enumerate(tools):
        if not isinstance(item, dict):
            raise ValueError(f"Tool registry entry {index} must be a mapping")
        tool_id = str(item.get("id") or "").strip()
        if not tool_id or not re.fullmatch(r"[a-z][a-z0-9_]*", tool_id):
            raise ValueError(f"Tool registry entry {index} has invalid id {tool_id!r}")
        if tool_id in seen:
            raise ValueError(f"Tool registry contains duplicate id {tool_id!r}")
        seen.add(tool_id)
        risk = str(item.get("risk_level") or "")
        if risk not in VALID_RISK_LEVELS:
            raise ValueError(f"Tool {tool_id!r} has unsupported risk_level {risk!r}")
        if not str(item.get("binary") or "").strip():
            raise ValueError(f"Tool {tool_id!r} must declare a binary or internal runtime")
        phases = item.get("phases")
        if not isinstance(phases, list) or not all(str(phase).strip() for phase in phases):
            raise ValueError(f"Tool {tool_id!r} must declare one or more phases")
        schema = item.get("input_schema")
        if not isinstance(schema, dict):
            raise ValueError(f"Tool {tool_id!r} input_schema must be a mapping")
        if any(str(value).endswith("_deprecated_alias") for value in schema.values()):
            raise ValueError(f"Tool {tool_id!r} contains a deprecated argument alias")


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
