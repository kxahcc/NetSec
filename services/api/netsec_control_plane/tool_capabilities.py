from __future__ import annotations

import hashlib
import os
import threading
import time
from pathlib import Path
from collections.abc import Iterable
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .credential_providers import tool_credential_verdict
from agent.core.common import dedupe_strings

from agent.core.tool_discovery import (
    clear_tool_discovery_cache,
    compact_tool_inventory,
    discover_known_tools,
    resolve_binary_path,
)
from agent.core.tool_registry import RESERVED_INTERNAL_BINARIES, ToolRegistry
from agent.integrations.mcp import mcp_bootstrap_tools, native_knowledge_tools


_CATALOG_CACHE: dict[str, tuple[float, AgentToolCapabilityCatalog]] = {}
_CATALOG_CACHE_LOCK = threading.Lock()
_CATALOG_CACHE_TTL_SECONDS = 10.0
_REGISTRY_SOURCE_CACHE: dict[tuple[str, int, int], ToolRegistry] = {}
_REGISTRY_SOURCE_CACHE_LOCK = threading.Lock()
_RUNTIME_YAML_CACHE: dict[tuple[str, int, int], Any] = {}
_RUNTIME_YAML_CACHE_LOCK = threading.Lock()
_RUNTIME_YAML_CACHE_MISSING = object()

# ``run.stable_tool_catalog`` (configs/runtime.defaults.yaml) is the ASM
# workstream's cache switch.  Providers bill a prompt as cached only for the
# byte prefix that matches a previous request, and the prefix includes the tool
# schemas.  The catalogue used to be *node*-scoped, so every node advance
# changed the tool bytes and forced a cold start (measured: cross-claim turn-1
# prompt-cache hits collapsed to ~13.7k).  With the switch on, the catalogue
# members become the role's phase *union* and the ordering is phase
# independent, so one run sends byte-identical tool schemas from the first node
# to the last.  Default off: behaviour is unchanged.
_RUNTIME_DEFAULTS_PATH = Path("configs/runtime.defaults.yaml")
_stable_catalog_cache: dict[tuple[str, float], bool] = {}
_stable_catalog_cache_lock = threading.RLock()


def stable_tool_catalog_enabled(path: str | Path = _RUNTIME_DEFAULTS_PATH) -> bool:
    """Read ``run.stable_tool_catalog`` from the runtime defaults (default off)."""

    config_path = Path(path)
    try:
        mtime = config_path.stat().st_mtime
    except OSError:
        return False
    cache_key = (str(config_path), mtime)
    with _stable_catalog_cache_lock:
        cached = _stable_catalog_cache.get(cache_key)
        if cached is not None:
            return cached
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        enabled = bool((raw.get("run") or {}).get("stable_tool_catalog", False))
    except (OSError, yaml.YAMLError):
        enabled = False
    with _stable_catalog_cache_lock:
        _stable_catalog_cache.clear()
        _stable_catalog_cache[cache_key] = enabled
    return enabled


AgentToolRole = Literal["supervisor", "web_asset_intelligence", "host_pentest"]
ToolRuntimeInterface = Literal["builtin_function", "native_adapter", "external_mcp_client"]
ToolRuntimeTransport = Literal[
    "in_process",
    "local_subprocess",
    "mcp_stdio",
    "mcp_http",
    "http_service",
    "none",
]
ToolExecutionOwner = Literal["control_plane", "host_runtime", "external_mcp_server", "operator"]

_PLATFORM_INVENTORY_CACHE_TTL_SECONDS = 5.0
_platform_inventory_cache_lock = threading.RLock()
_platform_inventory_cache: dict[tuple[object, ...], tuple[float, "PlatformToolInventoryResponse"]] = {}

# Core orchestration/skill/intelligence tools must always survive the catalog
# cap so the model can coordinate agents, load skills, use interactions and
# manage attack chains even when the registry grows beyond max_tools.
_DEFAULT_REQUIRED_CATALOG_IDS = frozenset(
    {
        "agent_view_graph",
        "agent_spawn",
        "agent_send_message",
        "agent_wait",
        "agent_finish",
        "agent_stop",
        "skill_search",
        "skill_load",
        "skill_unload",
        "skill_suggest",
        "cve_lookup",
        "interaction_start",
        "interaction_poll",
        "attack_chain_view",
        "attack_chain_advance",
        "attack_chain_rollback",
        "test_identity_read",
        "test_identity_register",
        # Reading this run's own recorded turns.  The prompt a worker sends is bounded by
        # cost and drops its oldest turns, so without this the model cannot see what it
        # already tried or which evidence ids it already produced.  It reads the platform's
        # own record (no target contact), and every role needs it.
        "run_history_search",
    }
)

# Role-scoped core toolset that must survive the catalog cap so the model
# sees the tools it actually needs for the current role up front instead of
# having to discover them behind tool_search.  The generic default set above
# is coordination/skill/intelligence; host and web validation add their
# scenario tools here (this is the root fix for "sqlmap/zap/ffuf/nuclei/
# browser/payload were never visible in the initial catalog").
_HOST_PENTEST_REQUIRED_CATALOG_IDS = frozenset(
    {
        "curl_http_probe",
        "httpx_probe",
        "whatweb_fingerprint",
        "kali_bash_exec",
        "kali_bash_status",
        "sqlmap_safe_probe",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "feroxbuster_content_discovery",
        "arjun_parameter_discovery",
        "wfuzz_parameter_fuzz",
        "nuclei_fingerprint",
        "nuclei_safe_templates",
        "zap_status",
        "zap_spider",
        "zap_active_scan",
        "zap_findings",
        "browser_verify",
        # the platform told the model to handle challenges
        # ("browser challenge handling") and the runtime repair line named
        # `browser_session_observe`, yet only *observe* was required -- the
        # Host agent could classify a challenge it had no way to record or
        # reuse.  Listing the whole session family keeps the capability and the
        # guidance in the same place.
        "browser_session_create",
        "browser_session_observe",
        "browser_session_list",
        "browser_session_mark_solved",
        "web_login_form",
        "payload_generate",
        "secret_scan_run",
        # §10 decision 1/4: the operator-approved credential paths have to be in
        # hand where the wall is handled -- the platform's generic default
        # candidate set, and the engagement's registered test identities.
        "credential_candidate_query",
        "test_identity_read",
        "hydra_configured_credential_check",
        "hydra_wordlist_brute",
        "knowledge_search",
        # The L4/L5 hint tells the model to prove control/impact with a unique canary and
        # names these tools ("需要唯一值时用 canary_create 注入…观测到后用 canary_observe
        # 记录").  The catalog caps at 64 rows for this role, so a tool that is only
        # phase-relevant loses its slot to the scanning core -- and an instruction naming a
        # tool the payload does not hold is advice the model cannot take (C.124).
        "canary_create",
        "canary_observe",
        "canary_list",
    }
)

_WEB_ASSET_REQUIRED_CATALOG_IDS = frozenset(
    {
        "curl_http_probe",
        "httpx_probe",
        # Stage 1 ASM channels: the M tier (mandatory fingerprint/ownership
        # channels) and the two lane-critical A-tier channels have to survive
        # the catalog cap, otherwise a node can plan an ASM step without
        # seeing a single ownership or port-discovery tool.
        "tlsx_probe",
        "cdncheck_probe",
        "dnsx_probe",
        "asnmap_lookup",
        "katana_crawl",
        "naabu_top_ports",
        "subfinder_passive",
        "urlfinder_extract",
        "whatweb_fingerprint",
        "kali_bash_exec",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "feroxbuster_content_discovery",
        "arjun_parameter_discovery",
        "wfuzz_parameter_fuzz",
        "nuclei_fingerprint",
        "nuclei_safe_templates",
        "browser_verify",
        # Stage 1 is where the durable session has to be *created* --
        # the deterministic crawler only binds a session that is already
        # recorded for the origin (`web_probe_session_binding`).  Without these
        # the ASM lane could not record a session even when the model solved the
        # login/challenge, so every login-walled endpoint stayed unprobed and the
        # run wrote `auth_session_unavailable` instead (58 inputs discovered, 6
        # probed).
        "browser_session_create",
        "browser_session_observe",
        "browser_session_list",
        "browser_session_mark_solved",
        "web_login_form",
        "payload_generate",
        "secret_scan_run",
        # §10 decision 1/4 (same reason as the Host role above).
        "credential_candidate_query",
        "test_identity_read",
        "knowledge_search",
    }
)

# Port/service enumeration phases must always advertise the scanners.  Without
# this the catalog cap (32/64/80) truncated the alphabetically-late nmap_* and
# rustscan/masscan/fscan rows for the supervisor role, so the model planned
# enumeration phases without seeing a single port scanner and fell back to
# http-only probing.
#: How many capability schemas a run keeps in the model payload for its whole life.
#: The registry holds ~140 callable adapters; sending every schema costs the prompt
#: tens of thousands of tokens before any real context and invites the model to pick
#: from a list instead of reasoning about the job.  The payload is a *starting kit*
#: (the discovery/read layer plus the lane's workhorses); everything else is one
#: ``tool_search`` away as an index row, with the schema fetched by ``tool_detail``
#: and execution through ``tool_call``.
#:
#: The kit has to contain the instruments the node's own guidance names.  Measured on
#: the first full acceptance run: the payload was ``tool_count=20`` -- the 12 built-in
#: discovery/knowledge tools plus this role's eight residents -- while
#: ``tool_selection_hints.specialized_tools`` told the model to route SQL injection to
#: ``sqlmap_safe_probe``, enumeration to ``ffuf_content_discovery``, versioned components
#: to ``nuclei_safe_templates`` and challenge walls to ``browser_verify``.  None of those
#: four was in the payload, so following the guidance cost a search, a detail and a call
#: (three turns of a bounded loop) and the run hand-rolled curl for every class instead.
#: An advice that names a tool the model does not hold is advice it cannot take.
RESIDENT_TOOL_CAP = 32

#: The lane's workhorses, per role.  These stay resident because they are what the
#: first move of a run almost always needs; everything else is discovered.  Every id
#: here must be registered -- a resident id nobody can execute would be a promise the
#: payload cannot keep (a guard test checks exactly that).
_RESIDENT_CORE_IDS: dict[str, tuple[str, ...]] = {
    "web_asset_intelligence": (
        "curl_http_probe",
        "httpx_probe",
        "nmap_scan",
        "katana_crawl",
        "whatweb_fingerprint",
        "tlsx_probe",
        # Stage 1 may finish without emitting the report contract, but only after
        # the model has recorded its own target priority. Keeping this in the
        # resident set makes that required action callable from the first turn;
        # discovering it after the run has already mapped the surface costs an
        # impossible contract-repair turn.
        "stage1_prioritisation",
        "skill_search",
        "skill_load",
    ),
    "host_pentest": (
        "curl_http_probe",
        "browser_session_create",
        "browser_session_observe",
        "web_login_form",
        "payload_generate",
        "cve_lookup",
        "skill_search",
        "skill_load",
        # The class workhorses.  ``tool_selection_hints.specialized_tools`` routes by
        # class to exactly these; keeping them out of the payload made the guidance
        # cost three turns (search, detail, call) that a bounded loop does not have.
        "sqlmap_safe_probe",
        "ffuf_content_discovery",
        "nuclei_safe_templates",
        "dalfox_xss_scan",
        "browser_verify",
        "browser_challenge_solve",
        # Blind classes are confirmed by a callback, not by a status code; the OOB
        # service is running for this host, so both halves of it are held.
        "interaction_start",
        "interaction_poll",
        # The two the same guidance names for flows a single curl cannot express: a
        # multi-step shell pipeline (CSRF token, cookie jar) and the replay workflow --
        # whose advice already warns that discovering its contract costs turns, which is
        # exactly the cost of not holding it.
        "kali_bash_exec",
        "http_replay_workflow",
    ),
    "supervisor": (
        "agent_spawn",
        "agent_wait",
        "agent_finish",
        "agent_view_graph",
        "action_register",
        "action_classify",
        "skill_search",
        "skill_load",
    ),
    "subagent": (
        "agent_finish",
        "agent_stop",
        "curl_http_probe",
        "local_file_read",
        "payload_generate",
        "cve_lookup",
        "skill_search",
        "skill_load",
    ),
}


#: Tools the harness instruction itself names, held by **every** role.
#:
#: The run-agent system prompt says to discover with ``skill_search``/``skill_suggest``/
#: ``skill_chain`` before ``skill_load`` and to unload optional bodies afterwards, and the
#: platform built ``run_history_search`` so a worker can read back the oldest turns that
#: prompt-cost compaction dropped.  Measured 2026-09-20 on the resident payload an ordinary
#: run agent actually gets: ``skill_suggest``, ``skill_chain``, ``skill_unload`` and
#: ``run_history_search`` were **not in it**, for all three roles, while the instruction
#: told the model to call them -- and r25/r26 called no skill tool at all.  That is the same
#: defect the resident workhorses were added for ("An advice that names a tool the model
#: does not hold is advice it cannot take"), so the named family lives here, once, instead
#: of in each role's tuple. The same contract applies to model-authored
#: delegation: a role told to use ``agent_spawn``/``agent_wait`` must hold the
#: complete spawn/send/wait/finish lifecycle in its starting payload.
_NAMED_HARNESS_TOOL_IDS: tuple[str, ...] = (
    "agent_spawn",
    "agent_send_message",
    "agent_wait",
    "agent_finish",
    "skill_suggest",
    "skill_chain",
    "skill_unload",
    "run_history_search",
)

# Knowledge's document metadata and citation verifier are useful long-tail
# operations, but they are not the first move of a bounded Host loop. Keeping
# them resident made a fully provisioned Kali payload exceed the 32-schema
# starting-kit cap; tool_search/tool_detail/tool_call preserve the capability.
_RESIDENT_LONG_TAIL_KNOWLEDGE_TOOL_IDS = frozenset(
    {
        "knowledge_get_document_metadata",
        "knowledge_verify_citation",
    }
)


def resident_core_tool_ids(agent_role: str) -> tuple[str, ...]:
    """The ids a role keeps in the payload (see :data:`_RESIDENT_CORE_IDS`)."""

    core = _RESIDENT_CORE_IDS.get(str(agent_role or "").strip(), _RESIDENT_CORE_IDS["subagent"])
    return tuple(dict.fromkeys((*core, *_NAMED_HARNESS_TOOL_IDS)))


_HOST_ENUMERATION_PHASE_TOOL_IDS = frozenset(
    {
        "nmap_scan",
        "nmap_service_scan",
        "nmap_host_discovery",
        "nmap_ping_sweep",
        "rustscan_fast_ports",
        "masscan_fast_ports",
        "fscan_intranet_enum",
    }
)

_HOST_ENUMERATION_PHASES = frozenset(
    {"target_confirmation", "port_discovery", "service_enumeration"}
)

# Local service integrations the control plane drives over an API instead of
# executing a binary (configs/runtime.defaults.yaml `integrations`).
#
# Their adapters are registered with ``binary: netsec-control-plane``, so the
# Kali-binary view could not see them at all: ZAP appeared as "zaproxy, no
# adapter, environment only" even though five ``zap_*`` adapters are callable,
# and Burp did not appear anywhere in the tool catalog.  Each entry below links
# the adapters to the service they actually call and gives the catalog a row
# that reflects the real configured state (ZAP ready, Burp disabled by
# default, ...).
_LOCAL_SERVICE_INTEGRATIONS: tuple[dict[str, Any], ...] = (
    {
        "integration_id": "zap",
        "label": "OWASP ZAP",
        "adapter_prefixes": ("zap_",),
        "binary_aliases": ("zaproxy", "zap"),
        "defaults_key": "zap",
        "category": "web_analysis",
        "risk_level": "medium",
        "purpose": "本地 ZAP 守护进程；控制面通过 ZAP REST 接口执行爬虫、主动扫描与结果读取。",
    },
    {
        "integration_id": "burp",
        "label": "Burp Suite",
        "adapter_prefixes": ("burp_",),
        "binary_aliases": (),
        "defaults_key": "burp",
        "category": "web_analysis",
        "risk_level": "medium",
        "purpose": "本地 Burp REST 接口；默认停用，启用并配置端点后才可调用。",
    },
    {
        "integration_id": "metasploit",
        "label": "Metasploit RPC",
        "adapter_prefixes": ("metasploit_", "msfrpcd_"),
        "binary_aliases": ("msfconsole", "msfrpcd"),
        "defaults_key": "metasploit",
        "category": "exploitation",
        "risk_level": "high",
        "purpose": "本地 Metasploit RPC 服务；控制面通过 JSON-RPC 调用模块、会话与工作区。",
    },
)


def _local_integration_state(integration: dict[str, Any]) -> tuple[bool, str, str]:
    """Return ``(enabled, address, purpose)`` for one local integration."""

    from .credential_providers import _local_tool_defaults

    config = (_local_tool_defaults() or {}).get(str(integration["defaults_key"])) or {}
    config = config if isinstance(config, dict) else {}
    enabled = bool(config.get("enabled", integration["integration_id"] != "burp"))
    address = str(config.get("base_url") or "")
    if not address and config.get("host"):
        port = str(config.get("port") or "")
        address = f"{config.get('host')}:{port}".rstrip(":")
    return enabled, address, str(integration.get("purpose") or "")


def _integration_adapters(
    integration: dict[str, Any],
    registry_tools: tuple[Any, ...],
) -> tuple[str, ...]:
    prefixes = tuple(str(prefix) for prefix in integration["adapter_prefixes"])
    return tuple(tool.id for tool in registry_tools if str(tool.id).startswith(prefixes))


def _dedupe_strings(values: Any) -> list[str]:
    return dedupe_strings(values, none_as_string=True)


def _display_path(value: str | os.PathLike[str]) -> str:
    return str(value).replace("\\", "/")


class AgentToolCapability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_id: str
    title: str
    source: Literal["builtin", "native_registry", "stage1_runner", "known_kali", "external_mcp"]
    tool_interface: ToolRuntimeInterface = "native_adapter"
    transport: ToolRuntimeTransport = "in_process"
    execution_owner: ToolExecutionOwner = "control_plane"
    binary: str
    category: str
    tool_group: str
    phases: tuple[str, ...] = Field(default_factory=tuple)
    risk_level: str
    availability: Literal["available", "missing", "internal", "unknown"]
    callable: bool
    visible_to_llm: bool = True
    resolved_path: str | None = None
    missing_reason: str | None = None
    repair_hint: str | None = None
    # External MCP tools carry their credential verdict so a listed capability
    # never silently pretends to be fully usable: "ready" (nothing missing),
    # "degraded" (works with reduced coverage/rate), "blocked" (a required key
    # is absent), "unknown" (the tool never named a provider).
    credential_mode: Literal["ready", "degraded", "blocked", "unknown"] = "unknown"
    missing_credentials: tuple[str, ...] = Field(default_factory=tuple)
    requires_human_gate: bool = False
    requires_policy_decision: bool = False
    requires_adapter: bool = False
    requires_review: bool = False
    capabilities: tuple[str, ...] = Field(default_factory=tuple)
    preconditions: tuple[str, ...] = Field(default_factory=tuple)
    evidence_shapes: tuple[str, ...] = Field(default_factory=tuple)
    mutates_target_state: bool = False
    repeatable: bool = True
    auth_requirement: Literal["none", "optional", "required"] = "none"
    input_keys: tuple[str, ...] = Field(default_factory=tuple)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_parser: str | None = None
    retry_strategies: tuple[str, ...] = Field(default_factory=tuple)
    notes: str = ""
    usage_hint: str = ""
    mcp_name: str | None = None
    external_mcp_server_id: str | None = None


class AgentToolGroupSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_group: str
    total: int
    callable: int
    available: int
    missing: int
    risk_levels: tuple[str, ...] = Field(default_factory=tuple)
    examples: tuple[str, ...] = Field(default_factory=tuple)


class AgentToolCatalogRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_role: Literal["auto", "supervisor", "web_asset_intelligence", "host_pentest"] = "auto"
    current_phase: str | None = None
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = None
    autonomy_mode_override: Literal[
        "bounded_exploration",
        "balanced_verification",
        "lab_expansive",
        "operator_gated",
    ] | None = None
    tools_path: str | None = None
    mcp_servers_path: str | None = None
    allowed_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    blocked_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    max_tools: int = Field(default=32, ge=1, le=300)
    include_hidden: bool = False
    include_unregistered: bool = True


class AgentExternalMCPServerStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: str
    enabled: bool = False
    transport: Literal["stdio", "http"] = "stdio"
    command: tuple[str, ...] = Field(default_factory=tuple)
    url: str | None = None
    risk_level: str = "low"
    availability: Literal["configured", "pending_approval", "disabled", "invalid"] = "disabled"
    prompt_hint: str = ""
    notes: str = ""
    approval_status: str = "pending"


class AgentExternalMCPToolSchemaStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: str
    tool_name: str
    title: str = ""
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    notes: str = ""


class AgentToolCapabilityCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_tool_catalog/1"] = "netsec.agent_tool_catalog/1"
    agent_role: AgentToolRole
    current_phase: str
    tools_path: str
    mcp_servers_path: str
    phase_filters: tuple[str, ...] = Field(default_factory=tuple)
    discovery_strategy: str
    tool_runtime_model: str
    bootstrap_tools: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    callable_tools: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    gated_tools: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    unavailable_tools: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    available_unregistered: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    external_mcp_servers: tuple[AgentExternalMCPServerStatus, ...] = Field(default_factory=tuple)
    external_mcp_tools: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    group_summaries: tuple[AgentToolGroupSummary, ...] = Field(default_factory=tuple)
    prompt_instructions: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)


class PlatformToolInventoryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_id: str
    title: str
    layer: Literal[
        "agent_builtin",
        "platform_service",
        "native_adapter",
        "kali_binary",
        "local_integration",
        "external_mcp",
    ]
    source: str
    category: str
    binary: str = "internal"
    availability: Literal["available", "missing", "internal", "disabled", "invalid", "unregistered", "unknown", "pending_approval"]
    enabled: bool = True
    registered: bool = True
    callable: bool = False
    visible_to_llm: bool = True
    resolved_path: str | None = None
    tool_ids: tuple[str, ...] = Field(default_factory=tuple)
    phases: tuple[str, ...] = Field(default_factory=tuple)
    risk_level: str = "low"
    notes: str = ""
    repair_hint: str | None = None
    external_mcp_server_id: str | None = None
    # Credential context for external MCP tools: the Agent catalog already
    # carries this, and the operator inventory must not contradict it.
    credential_mode: str = ""
    missing_credentials: tuple[str, ...] = Field(default_factory=tuple)


class PlatformToolInventoryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.platform_tool_inventory/1"] = "netsec.platform_tool_inventory/1"
    registry_path: str
    mcp_catalog_path: str
    mcp_runtime_store_path: str
    discovery_strategy: str
    items: tuple[PlatformToolInventoryItem, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)


def build_agent_tool_catalog(
    *,
    agent_role: AgentToolRole,
    current_phase: str,
    tools_path: str = "configs/tool-registry.yaml",
    mcp_servers_path: str = "configs/runtime.defaults.yaml",
    allowed_tool_groups: tuple[str, ...] = (),
    blocked_tool_groups: tuple[str, ...] = (),
    max_tools: int | None = None,
    include_hidden: bool = False,
    include_unregistered: bool = True,
    required_tool_ids: tuple[str, ...] = (),
    stable_tool_catalog: bool | None = None,
    resident_core: bool = False,
) -> AgentToolCapabilityCatalog:
    if stable_tool_catalog is None:
        stable_tool_catalog = stable_tool_catalog_enabled()
    cache_key_parts = [
        str(agent_role),
        str(current_phase),
        str(tools_path),
        str(mcp_servers_path),
        repr(tuple(allowed_tool_groups)),
        repr(tuple(blocked_tool_groups)),
        str(max_tools),
        str(include_hidden),
        str(include_unregistered),
        repr(tuple(required_tool_ids)),
        f"stable_tool_catalog={stable_tool_catalog}",
        f"resident_core={resident_core}",
    ]
    for path in (tools_path, mcp_servers_path):
        try:
            cache_key_parts.append(str(Path(path).stat().st_mtime_ns))
        except OSError:
            cache_key_parts.append("missing")
    cache_key = hashlib.sha256("\n".join(cache_key_parts).encode("utf-8")).hexdigest()
    with _CATALOG_CACHE_LOCK:
        cached = _CATALOG_CACHE.get(cache_key)
        if cached is not None and time.monotonic() - cached[0] <= _CATALOG_CACHE_TTL_SECONDS:
            return cached[1]
    warnings: list[str] = []
    if resident_core:
        # The starting kit: never more than the cap, whatever a caller asked for.
        max_tools = min(int(max_tools or RESIDENT_TOOL_CAP), RESIDENT_TOOL_CAP)
        # A resident payload is not a superset of anything -- capability is preserved
        # by the discovery layer, not by the payload -- so the phase union and the
        # node-scoped pinning do not apply.
        stable_tool_catalog = False
    if max_tools is None:
        # Host Stage nodes run Web and port-service branches in one loop and
        # need the full Web validation toolset (curl/nuclei/ffuf/sqlmap/ZAP/
        # browser/secret-scan/CVE) visible up front instead of behind a
        # discovery-only cap.
        max_tools = 64 if agent_role == "host_pentest" else 32
    registry = _load_registry(tools_path, warnings)
    phase_filters = _stable_phase_filters(agent_role) if stable_tool_catalog else _phase_filters(agent_role, current_phase)
    availability = _binary_availability(registry, include_hidden=True, warnings=warnings)
    bootstrap_tools = tuple(
        _bootstrap_capability(item)
        for item in (*mcp_bootstrap_tools(), *native_knowledge_tools())
    )
    if resident_core:
        bootstrap_tools = tuple(
            tool
            for tool in bootstrap_tools
            if tool.tool_id not in _RESIDENT_LONG_TAIL_KNOWLEDGE_TOOL_IDS
        )
    external_mcp_servers = _load_external_mcp_servers(mcp_servers_path, warnings)
    external_mcp_tool_schemas = _load_external_mcp_tool_schemas(mcp_servers_path, warnings)
    external_mcp_tools = _external_mcp_capabilities(
        external_mcp_servers,
        external_mcp_tool_schemas,
        allowed_tool_groups=allowed_tool_groups,
        blocked_tool_groups=blocked_tool_groups,
    )
    native_schema_by_id = {
        str((item.get("function") or {}).get("name") or ""): (
            (item.get("function") or {}).get("parameters") or {}
        )
        for item in registry.to_deepseek_tools()
        if isinstance(item, dict) and isinstance(item.get("function"), dict)
    }
    mcp_schema_by_id = {
        f"external_mcp:{schema.server_id}:{schema.tool_name}": schema.input_schema
        for schema in external_mcp_tool_schemas
    }

    def _enrich_schema(row: AgentToolCapability) -> AgentToolCapability:
        schema = native_schema_by_id.get(row.tool_id) or mcp_schema_by_id.get(row.tool_id)
        if not schema:
            return row
        return row.model_copy(update={"input_schema": dict(schema)})

    # The LLM-visible catalog must only contain tool ids that the Agent
    # Worker's Tool Runtime registry can actually execute.  The legacy
    # v2_* capability specs had no executor and were advertised to the model,
    # which caused tool_call/tool_detail failures for ids such as
    # v2_amass_passive.  Registry-backed adapters (httpx_probe, nmap_*,
    # nuclei_safe_templates, ...) are already exposed by _registry_capabilities.
    native_tools: tuple[AgentToolCapability, ...] = ()
    role_required = (
        _HOST_PENTEST_REQUIRED_CATALOG_IDS
        if agent_role == "host_pentest"
        else _WEB_ASSET_REQUIRED_CATALOG_IDS
        if agent_role == "web_asset_intelligence"
        else frozenset()
    )
    if resident_core:
        # The starting kit is exactly the role's core plus whatever the caller named
        # explicitly: no phase union, no role-wide "required" list.  Those lists exist
        # to survive the *slice* of a large payload; with a 20-slot payload the long
        # tail is reached through tool_search instead of by widening the payload.
        required = set(required_tool_ids or ()) | set(resident_core_tool_ids(agent_role))
    else:
        required = set(required_tool_ids or ()) | _DEFAULT_REQUIRED_CATALOG_IDS | role_required
    if current_phase in _HOST_ENUMERATION_PHASES and agent_role != "web_asset_intelligence":
        if not resident_core:
            required |= _HOST_ENUMERATION_PHASE_TOOL_IDS
    if agent_role == "web_asset_intelligence":
        # The bounded Stage 1 port/liveness lane must survive the catalog cap;
        # the deep-sweep intents stay blocked by PolicyEngine instead.
        if not resident_core:
            required |= _STAGE1_PORT_LANE_TOOL_IDS
        # Same for the surface-probing lane: without this the ready-made probes
        # lose the cap race to curl and the agent hand-rolls HTTP instead.
        if not resident_core and current_phase in {"web_surface_assessment", "web_surface_coverage"}:
            required |= _STAGE1_SURFACE_LANE_TOOL_IDS
    if stable_tool_catalog:
        # Stabilising must be a strict superset: the phase union enlarges the
        # candidate set, and the ``max_tools`` slice below then truncates a
        # *different* tail than any single node-scoped catalogue did (measured
        # at cap=32: ``api_contract_*`` / ``burp_status`` out, ``action_*`` in).
        # Pin every id a node-scoped catalogue could see so the stabilised
        # catalogue can never silently remove capability.
        required |= _stable_node_scoped_tool_ids(
            agent_role=agent_role,
            tools_path=tools_path,
            mcp_servers_path=mcp_servers_path,
            allowed_tool_groups=allowed_tool_groups,
            blocked_tool_groups=blocked_tool_groups,
            max_tools=max_tools,
            include_hidden=include_hidden,
            include_unregistered=include_unregistered,
        )
    registered_tools = _registry_capabilities(
        registry,
        agent_role=agent_role,
        phase_filters=phase_filters,
        availability=availability,
        allowed_tool_groups=allowed_tool_groups,
        blocked_tool_groups=blocked_tool_groups,
        include_hidden=include_hidden,
        required_tool_ids=frozenset(required),
    )
    registered_tools = tuple(_enrich_schema(tool) for tool in registered_tools)
    external_mcp_tools = tuple(_enrich_schema(tool) for tool in external_mcp_tools)
    unregistered = (
        _available_unregistered_capabilities(registry, max_unregistered=12)
        if include_unregistered
        else ()
    )
    all_target_tools = (*native_tools, *registered_tools)
    deduped_target_tools = _dedupe_capabilities(all_target_tools)

    def _prioritized(rows: Iterable[AgentToolCapability]) -> tuple[AgentToolCapability, ...]:
        # Role-scoped scenario tools (sqlmap/ffuf/zap/browser/payload/curl)
        # sort ahead of the generic coordination set so validation nodes see
        # them in the first catalog slots and summary/intent windows.
        return tuple(
            sorted(
                rows,
                key=lambda tool: (
                    tool.tool_id not in role_required,
                    tool.tool_id not in required,
                    tool.tool_id,
                ),
            )
        )

    if resident_core:
        # The payload carries the core and nothing else.  Everything the registry
        # holds is still *reachable*: ``tool_search`` searches the whole catalogue and
        # ``tool_call`` executes any registered id, so nothing is lost -- only moved
        # out of the prompt until it is needed.
        core_ids = set(required)
        callable_tools = _prioritized(
            tool for tool in deduped_target_tools if tool.callable and tool.tool_id in core_ids
        )
        gated_tools = ()
        unavailable_tools = ()
        available_unregistered = ()
    else:
        callable_tools = _prioritized(tool for tool in deduped_target_tools if tool.callable)[:max_tools]
    if not resident_core:
        gated_tools = _prioritized(
            tool
            for tool in deduped_target_tools
            if tool.availability != "missing"
            and tool.visible_to_llm
            and (tool.requires_human_gate or tool.requires_policy_decision or tool.requires_review)
        )[:max_tools]
        unavailable_tools = _prioritized(
            tool for tool in deduped_target_tools if not tool.callable and tool.availability == "missing"
        )[:max_tools]
        available_unregistered = _prioritized(
            tool for tool in unregistered if tool.callable or tool.availability == "available"
        )[:max_tools]
    # Required ids must survive their list cap (the prioritizer sorts them
    # first, but a large registry can still overflow the slice).  Re-append
    # any required row that was truncated so the model never loses core tools.
    callable_ids = {tool.tool_id for tool in callable_tools}
    missing_required_callable = tuple(
        tool
        for tool in deduped_target_tools
        if tool.tool_id in required and tool.callable and tool.tool_id not in callable_ids
    )
    if missing_required_callable:
        callable_tools = (*missing_required_callable, *callable_tools)
    gated_ids = {tool.tool_id for tool in gated_tools}
    missing_required_gated = tuple(
        tool
        for tool in deduped_target_tools
        if tool.tool_id in required
        and tool.availability != "missing"
        and tool.visible_to_llm
        and (tool.requires_human_gate or tool.requires_policy_decision or tool.requires_review)
        and tool.tool_id not in gated_ids
    )
    if missing_required_gated and not resident_core:
        gated_tools = (*missing_required_gated, *gated_tools)
    group_summaries = _group_summaries(
        _dedupe_capabilities(
            (
                *(deduped_target_tools if resident_core else ()),
                *callable_tools,
                *gated_tools,
                *unavailable_tools,
                *available_unregistered,
                *external_mcp_tools,
            )
        )
    )
    catalog = AgentToolCapabilityCatalog(
        agent_role=agent_role,
        current_phase=current_phase,
        tools_path=tools_path,
        mcp_servers_path=mcp_servers_path,
        phase_filters=phase_filters,
        discovery_strategy=(
            "The payload carries a bounded starting kit of registered native, Skill, Agent-coordination and "
            "approved MCP tools with full schemas; call them by name. Everything else in the registry is one "
            "tool_search away (an index row: id, one-line purpose, group, risk) and runs through tool_call with "
            "the exact schema from tool_detail. Built-in discovery tools (tool_search/tool_detail/resource_read/"
            "online_search/tool_call) are always present. Kali tools are platform-owned native adapters with "
            "policy/parser/evidence metadata; External MCP is an operator-approved connector layer, not the "
            "default way to wrap local Kali tools."
        )
        if resident_core
        else (
            "A phase-bounded set of registered native, Skill, Agent-coordination and approved MCP tools is exposed "
            "directly with full schemas; call them by name. Built-in discovery tools (tool_search/tool_detail/"
            "resource_read/online_search/tool_call) remain available for the long tail and for exact schema review. "
            "Kali tools are platform-owned native adapters with policy/parser/evidence metadata; External MCP is an "
            "operator-approved connector layer, not the default way to wrap local Kali tools."
        ),
        tool_runtime_model="builtin_function_tools_plus_native_kali_adapters_with_optional_external_mcp_clients",
        bootstrap_tools=bootstrap_tools,
        callable_tools=callable_tools,
        gated_tools=gated_tools,
        unavailable_tools=unavailable_tools,
        available_unregistered=available_unregistered,
        external_mcp_servers=external_mcp_servers,
        external_mcp_tools=_fair_external_mcp_slice(external_mcp_tools, max_tools=max_tools),
        group_summaries=group_summaries,
        prompt_instructions=_prompt_instructions(agent_role),
        warnings=tuple(_dedupe_strings(warnings)),
        metrics={
            "bootstrap_tool_count": len(bootstrap_tools),
            "callable_tool_count": len(callable_tools),
            "gated_tool_count": len(gated_tools),
            "unavailable_tool_count": len(unavailable_tools),
            "available_unregistered_count": len(available_unregistered),
            "external_mcp_server_count": len(external_mcp_servers),
            "enabled_external_mcp_server_count": sum(1 for server in external_mcp_servers if server.enabled),
            "external_mcp_tool_count": len(external_mcp_tools),
            "approved_external_mcp_tool_count": sum(1 for tool in external_mcp_tools if tool.callable),
            "group_count": len(group_summaries),
            # The reading that says the payload is a starting kit, not the catalogue.
            # Zero on the search path: that path deliberately offers everything, and
            # calling its size "resident" would make the two numbers mean two things.
            "resident_tool_count": (
                len(
                    {
                        *(str(item.tool_id) for item in bootstrap_tools),
                        *(str(item.tool_id) for item in callable_tools),
                    }
                )
                if resident_core
                else 0
            ),
            "registry_tool_count": len(deduped_target_tools),
        },
    )
    with _CATALOG_CACHE_LOCK:
        _CATALOG_CACHE[cache_key] = (time.monotonic(), catalog)
    return catalog


def build_platform_tool_inventory(
    *,
    tools_path: str = "configs/tool-registry.yaml",
    mcp_servers_path: str = "runtime/config/mcp-connectors.yaml",
    mcp_runtime_store_path: str | None = None,
    force_refresh: bool = False,
) -> PlatformToolInventoryResponse:
    cache_key = (
        _file_signature(tools_path),
        _file_signature(mcp_servers_path),
        mcp_runtime_store_path or mcp_servers_path,
        os.environ.get("PATH", ""),
    )
    now = time.monotonic()
    if force_refresh:
        clear_tool_discovery_cache()
        with _platform_inventory_cache_lock:
            _platform_inventory_cache.clear()
    else:
        with _platform_inventory_cache_lock:
            cached = _platform_inventory_cache.get(cache_key)
            if cached is not None and now - cached[0] <= _PLATFORM_INVENTORY_CACHE_TTL_SECONDS:
                return cached[1]

    inventory = _build_platform_tool_inventory(
        tools_path=tools_path,
        mcp_servers_path=mcp_servers_path,
        mcp_runtime_store_path=mcp_runtime_store_path,
    )
    with _platform_inventory_cache_lock:
        _platform_inventory_cache[cache_key] = (now, inventory)
    return inventory


def _build_platform_tool_inventory(
    *,
    tools_path: str,
    mcp_servers_path: str,
    mcp_runtime_store_path: str | None,
) -> PlatformToolInventoryResponse:
    """Build the operator-facing inventory without role or phase filtering."""

    warnings: list[str] = []
    registry = _load_registry(tools_path, warnings)
    known_inventory = discover_known_tools(registry, include_hidden=True)
    known_by_binary = {
        str(item.get("binary") or ""): item
        for item in known_inventory.get("tools", ())
        if isinstance(item, dict)
    }
    registry_tools = tuple(registry.list(include_hidden=True))
    adapter_binaries: dict[str, list[Any]] = {}
    for tool in registry_tools:
        if tool.binary not in RESERVED_INTERNAL_BINARIES:
            adapter_binaries.setdefault(tool.binary, []).append(tool)
    items: list[PlatformToolInventoryItem] = []
    bootstrap_names = {"tool_search", "tool_detail", "resource_read", "prompt_get", "online_search", "tool_call"}

    for descriptor in (*mcp_bootstrap_tools(), *native_knowledge_tools()):
        name = str(descriptor.get("name") or "")
        annotations = _dict(descriptor.get("annotations"))
        items.append(
            PlatformToolInventoryItem(
                item_id=name,
                title=str(descriptor.get("title") or _title(name)),
                layer="agent_builtin" if name in bootstrap_names else "platform_service",
                source="builtin",
                category="agent_runtime" if name in bootstrap_names else "knowledge",
                availability="internal",
                callable=True,
                tool_ids=(name,),
                phases=("all",),
                risk_level=str(annotations.get("riskLevel") or "low"),
                notes=str(descriptor.get("description") or ""),
            )
        )

    for tool in registry_tools:
        known = known_by_binary.get(tool.binary, {})
        resolved_path = (
            None
            if tool.binary in RESERVED_INTERNAL_BINARIES
            else str(known.get("path") or resolve_binary_path(tool.binary) or "") or None
        )
        availability = (
            "internal"
            if tool.binary in RESERVED_INTERNAL_BINARIES
            else ("available" if resolved_path else "missing")
        )
        platform_service = (
            tool.id.startswith(("knowledge_", "skill_", "tool_inventory_", "tool_registration_", "credential_"))
            or tool.category in {"knowledge", "skill", "tool_registry", "credential_context"}
        )
        items.append(
            PlatformToolInventoryItem(
                item_id=tool.id,
                title=_title(tool.id),
                layer="platform_service" if platform_service else "native_adapter",
                source="native_registry",
                category=tool.category,
                binary=tool.binary,
                availability=availability,  # type: ignore[arg-type]
                # `callable` means "the runtime can execute this tool", which is
                # purely an availability question.  `visible_to_llm` only decides
                # whether the tool ships in the direct function list; a tool that
                # is absent from that list is still reachable through
                # tool_search/tool_detail/tool_call, so it must not be reported
                # as unusable.
                callable=availability in {"available", "internal"},
                visible_to_llm=tool.visible_to_llm,
                resolved_path=resolved_path,
                tool_ids=(tool.id,),
                phases=tool.phases,
                risk_level=tool.risk_level,
                # `notes` is the field the model actually sees next to the
                # function (AgentToolCapability has no `description`; an earlier
                # attempt to add one was rejected by extra="forbid").  Prefer the
                # registry's own text, then the adapter fallback map -- measured:
                # the agent called curl_http_probe 45 times and httpx_probe twice
                # because these rows carried a developer note or nothing at all.
                notes=(
                    str(getattr(tool, "description", "") or "")
                    or str(tool.notes or "")
                    or _native_adapter_description(str(tool.id or ""), "")
                ),
                repair_hint=None if availability != "missing" else _install_hint(tool.binary),
            )
        )

    emitted_kali_binaries: set[str] = set()
    for known in known_inventory.get("tools", ()):
        if not isinstance(known, dict):
            continue
        binary = str(known.get("binary") or "")
        registered_ids = tuple(str(item) for item in known.get("registered_tool_ids", ()) if str(item))
        integration = next(
            (
                item
                for item in _LOCAL_SERVICE_INTEGRATIONS
                if binary in tuple(str(alias) for alias in item["binary_aliases"])
            ),
            None,
        )
        integration_address = ""
        if integration is not None:
            _integration_enabled, integration_address, _integration_purpose = _local_integration_state(integration)
            integration_ids = _integration_adapters(integration, registry_tools)
            if integration_ids and not registered_ids:
                # The adapters exist but talk to the service over its API, so
                # the binary row must inherit them: "environment only" would be
                # a lie about a callable integration.
                registered_ids = integration_ids
        available = bool(known.get("available"))
        if not registered_ids and not available:
            # Never surface optional helpers that are neither installed nor
            # referenced by a registered adapter: they are pure noise.
            continue
        emitted_kali_binaries.add(binary)
        items.append(
            PlatformToolInventoryItem(
                item_id=f"binary:{binary}",
                # Integrated services are titled by service name so searching
                # "Metasploit" / "ZAP" finds them (see the adapter-dependency
                # loop for the same rule).
                title=(
                    f"{str(integration['label'])}（{binary}）"
                    if integration is not None
                    else binary
                ),
                layer="kali_binary",
                source="path_discovery",
                category=str(known.get("category") or "unknown"),
                binary=binary,
                availability="available" if available else "missing",
                enabled=bool(registered_ids),
                registered=bool(registered_ids),
                callable=available and bool(registered_ids),
                visible_to_llm=bool(registered_ids),
                resolved_path=str(known.get("path") or "") or None,
                tool_ids=registered_ids,
                phases=tuple(str(item) for item in known.get("phases", ()) if str(item)),
                risk_level=str(known.get("risk_level") or "unknown"),
                notes=(
                    f"{str(known.get('notes') or '')} 控制面通过 {integration_address} 调用。".strip()
                    if integration_address
                    else str(known.get("notes") or "")
                ),
                repair_hint=None if available and registered_ids else (
                    "Add a reviewed registry adapter before direct Agent use." if available else _install_hint(binary)
                ),
            )
        )

    for binary in sorted(adapter_binaries):
        if binary in emitted_kali_binaries:
            continue
        tools = adapter_binaries[binary]
        resolved = resolve_binary_path(binary)
        risk_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        risk = max(tools, key=lambda tool: risk_rank.get(tool.risk_level, 0)).risk_level
        phases = tuple(dict.fromkeys(phase for tool in tools for phase in tool.phases))
        items.append(
            PlatformToolInventoryItem(
                item_id=f"binary:{binary}",
                # A binary that belongs to a local service integration is titled
                # with that service, so an operator searching for "Metasploit"
                # or "ZAP" finds the row instead of only seeing "msfconsole" /
                # "zaproxy" and concluding the tool is missing.
                title=(
                    f"{str(integration['label'])}（{binary}）"
                    if integration is not None
                    else binary
                ),
                layer="kali_binary",
                source="adapter_dependency",
                category=str(tools[0].category or "unknown"),
                binary=binary,
                availability="available" if resolved else "missing",
                enabled=True,
                registered=True,
                callable=bool(resolved),
                visible_to_llm=True,
                resolved_path=resolved or None,
                tool_ids=tuple(tool.id for tool in tools),
                phases=phases,
                risk_level=risk,
                notes="Binary required by registered native adapters.",
                repair_hint=None if resolved else _install_hint(binary),
            )
        )

    for integration in _LOCAL_SERVICE_INTEGRATIONS:
        # A service already represented by its own Kali binary rows (ZAP via
        # zaproxy, Metasploit via msfconsole/msfrpcd) must not be listed twice:
        # those rows carry the adapters and the address note.
        if any(str(alias) in emitted_kali_binaries for alias in integration["binary_aliases"]):
            continue
        enabled, address, purpose = _local_integration_state(integration)
        integration_ids = _integration_adapters(integration, registry_tools)
        items.append(
            PlatformToolInventoryItem(
                item_id=f"integration:{integration['integration_id']}",
                title=str(integration["label"]),
                layer="local_integration",
                source="runtime_integration",
                category=str(integration["category"]),
                binary=address or "internal",
                # A disabled local service is "disabled", not "missing": nothing
                # is broken and there is nothing to install.
                availability="available" if enabled else "disabled",
                enabled=enabled,
                registered=bool(integration_ids),
                callable=enabled and bool(integration_ids),
                visible_to_llm=enabled and bool(integration_ids),
                # The address is the row's "binary" (what the runtime talks to);
                # repeating it as resolved_path printed it twice in the table.
                resolved_path=None,
                tool_ids=integration_ids,
                phases=("web_enumeration", "validation"),
                risk_level=str(integration["risk_level"]),
                notes=purpose,
                repair_hint=(
                    None
                    if enabled and integration_ids
                    else "该本地服务默认停用：在运行时配置里启用并填好端点后可调用。"
                    if not enabled
                    else "该本地服务还没有受审核的适配器。"
                ),
            )
        )

    mcp_servers = _load_external_mcp_servers(mcp_servers_path, warnings)
    mcp_tools = _load_external_mcp_tool_schemas(mcp_servers_path, warnings)
    server_by_id = {server.server_id: server for server in mcp_servers}
    for server in mcp_servers:
        server_availability = (
            "invalid"
            if server.availability == "invalid"
            else "disabled"
            if not server.enabled
            else "pending_approval"
            if server.approval_status != "approved"
            else "available"
        )
        items.append(
            PlatformToolInventoryItem(
                item_id=f"mcp:{server.server_id}",
                title=server.server_id,
                layer="external_mcp",
                source="external_mcp_connector",
                category="connector",
                binary=server.transport,
                availability=server_availability,
                enabled=server.enabled,
                callable=False,
                visible_to_llm=server.enabled and server.approval_status == "approved",
                phases=("all",),
                risk_level=server.risk_level,
                notes=server.notes or server.prompt_hint,
                repair_hint=(
                    None
                    if server.availability == "configured"
                    else "Approve and enable the MCP server after reviewing its discovered tool catalog."
                ),
                external_mcp_server_id=server.server_id,
            )
        )
    for schema in mcp_tools:
        server = server_by_id.get(schema.server_id)
        callable_now = bool(
            server
            and server.enabled
            and server.availability == "configured"
            and server.approval_status == "approved"
        )
        # A keyed tool whose service has no key cannot actually run.  The Agent
        # catalog already says so (credential_mode=blocked + the missing key
        # name); the operator inventory used to show the same tool as
        # "available with server", i.e. green while it was not usable.  Ask the
        # same declaration/rules for the credential verdict so both views agree.
        credential_mode = ""
        missing_credentials: tuple[str, ...] = ()
        try:
            from .credential_providers import tool_credential_verdict
            from .mcp_secrets import configured_secret_names

            verdict = tool_credential_verdict(
                schema.server_id,
                schema.tool_name,
                schema.description or "",
                configured=tuple(configured_secret_names()),
            )
            credential_mode = verdict.mode
            missing_credentials = tuple(verdict.missing)
        except Exception:  # noqa: BLE001 - a verdict is context, never a blocker
            pass
        credential_blocked = credential_mode == "blocked"
        tool_availability = (
            "available"
            if callable_now
            else "invalid"
            if server and server.availability == "invalid"
            else "pending_approval"
            if server and server.enabled and server.approval_status != "approved"
            else "disabled"
        )
        items.append(
            PlatformToolInventoryItem(
                item_id=f"mcp-tool:{schema.server_id}:{schema.tool_name}",
                title=schema.title or schema.tool_name,
                layer="external_mcp",
                source="external_mcp_schema",
                category=schema.server_id,
                binary="mcp",
                availability=tool_availability,
                enabled=bool(server and server.enabled),
                # "blocked by a missing credential" is not the same as
                # "unavailable": the runtime can still call it, and the call is
                # what will fail with a clear dependency error.  Report it as
                # callable-with-a-caveat instead of hiding the capability.
                callable=callable_now,
                visible_to_llm=callable_now,
                tool_ids=(f"external_mcp:{schema.server_id}:{schema.tool_name}",),
                phases=("all",),
                risk_level=(server.risk_level if server else "low"),
                # The model-facing `description` is what the provider's tools
                # payload shows; `notes` is the developer-facing field.  Mapping
                # the registry description into `notes` only (as this did) left
                # every native adapter with an empty description in the function
                # schema -- measured on a URL-target run: the agent called
                # `curl_http_probe` 45 times and `httpx_probe` twice, because
                # nothing told it what the adapters do or when to use them.
                # NOTE: this constructor is the platform tool *inventory* row
                # (it has no `description` field); wiring the model-facing
                # description belongs on AgentToolCapability further up.  An
                # earlier attempt put `description=` here and made
                # `GET /system/status` raise ValidationError, which is why it is
                # reverted to the original single field.
                notes=schema.description or schema.notes,
                credential_mode=credential_mode or "ready",
                missing_credentials=missing_credentials,
                repair_hint=(
                    None
                    if callable_now and not credential_blocked
                    else (
                        "Configure the service credential ("
                        + ", ".join(missing_credentials)
                        + ") under Credentials & services before relying on this tool."
                        if credential_blocked
                        else "Approve and enable the parent MCP server; tools inherit that single server-level trust decision."
                    )
                ),
                external_mcp_server_id=schema.server_id,
            )
        )

    deduped = tuple({item.item_id: item for item in items}.values())
    kali_items = tuple(item for item in deduped if item.layer == "kali_binary")
    integration_items = tuple(item for item in deduped if item.layer == "local_integration")
    adapter_items = tuple(item for item in deduped if item.layer == "native_adapter")
    builtin_items = tuple(item for item in deduped if item.layer in {"agent_builtin", "platform_service"})
    external_items = tuple(item for item in deduped if item.layer == "external_mcp")
    return PlatformToolInventoryResponse(
        registry_path=_display_path(tools_path),
        mcp_catalog_path=_display_path(mcp_servers_path),
        mcp_runtime_store_path=_display_path(mcp_runtime_store_path or mcp_servers_path),
        discovery_strategy=(
            "Built-in Agent functions are code-owned. Native adapters come from the reviewed Tool Registry. "
            "Kali binaries are detected from PATH and known installation paths. External MCP tools are cataloged by probe "
            "and inherit the approval and enabled state of their parent MCP server."
        ),
        items=tuple(sorted(deduped, key=lambda item: (item.layer, item.category, item.title.lower()))),
        warnings=tuple(_dedupe_strings(warnings)),
        metrics={
            "builtin_total": len(builtin_items),
            "builtin_callable": sum(1 for item in builtin_items if item.callable),
            "adapter_total": len(adapter_items),
            "adapter_callable": sum(1 for item in adapter_items if item.callable),
            "kali_known": len(kali_items),
            "kali_detected": sum(1 for item in kali_items if item.availability == "available"),
            "kali_registered": sum(1 for item in kali_items if item.registered),
            "kali_callable": sum(1 for item in kali_items if item.callable),
            "system_integration_total": len(integration_items),
            "system_integration_enabled": sum(1 for item in integration_items if item.enabled),
            "system_integration_callable": sum(1 for item in integration_items if item.callable),
            "external_mcp_server_count": sum(1 for item in external_items if item.source == "external_mcp_connector"),
            "external_mcp_server_enabled": sum(1 for item in external_items if item.source == "external_mcp_connector" and item.enabled),
            "external_mcp_total": sum(1 for item in external_items if item.source == "external_mcp_schema"),
            "external_mcp_callable": sum(1 for item in external_items if item.source == "external_mcp_schema" and item.callable),
            "missing_dependency_count": sum(1 for item in adapter_items if item.availability == "missing"),
        },
    )


def _file_signature(path: str) -> tuple[str, int, int]:
    candidate = Path(path)
    try:
        stat = candidate.stat()
    except OSError:
        return (str(candidate), -1, -1)
    return (str(candidate.resolve()), stat.st_mtime_ns, stat.st_size)


def _load_registry(tools_path: str, warnings: list[str]) -> ToolRegistry:
    signature = _file_signature(tools_path)
    with _REGISTRY_SOURCE_CACHE_LOCK:
        cached = _REGISTRY_SOURCE_CACHE.get(signature)
    if cached is not None:
        return cached
    try:
        registry = ToolRegistry.from_file(tools_path)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        warnings.append(f"Tool registry {tools_path!r} could not be loaded: {exc}. Built-in fallback tools are still exposed.")
        registry = ToolRegistry([])
        registry.ensure_builtin_tools()
        return registry
    with _REGISTRY_SOURCE_CACHE_LOCK:
        _REGISTRY_SOURCE_CACHE[signature] = registry
    return registry


def _load_runtime_yaml_document(path: str, warnings: list[str]) -> dict[str, Any]:
    signature = _file_signature(path)
    with _RUNTIME_YAML_CACHE_LOCK:
        cached = _RUNTIME_YAML_CACHE.get(signature, _RUNTIME_YAML_CACHE_MISSING)
    if cached is not _RUNTIME_YAML_CACHE_MISSING:
        return cached if isinstance(cached, dict) else {}
    config_path = Path(path)
    if not config_path.exists():
        return {}
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        warnings.append(f"External MCP config {path!r} could not be loaded: {exc}.")
        return {}
    document = raw if isinstance(raw, dict) else {}
    with _RUNTIME_YAML_CACHE_LOCK:
        _RUNTIME_YAML_CACHE[signature] = document
    return document


def _load_external_mcp_servers(path: str, warnings: list[str]) -> tuple[AgentExternalMCPServerStatus, ...]:
    document = _external_mcp_document(_load_runtime_yaml_document(path, warnings))
    if not document:
        return ()
    servers = document.get("servers")
    if not isinstance(servers, list):
        warnings.append(f"External MCP server config {path!r} does not contain a servers list.")
        return ()
    statuses: list[AgentExternalMCPServerStatus] = []
    for item in servers:
        if not isinstance(item, dict):
            continue
        server_id = str(item.get("id") or item.get("server_id") or "").strip()
        if not server_id:
            warnings.append(f"External MCP server config {path!r} contains a server without id.")
            continue
        enabled = bool(item.get("enabled", False))
        transport = str(item.get("transport") or "stdio").strip().lower()
        if transport not in {"stdio", "http"}:
            statuses.append(
                AgentExternalMCPServerStatus(
                    server_id=server_id,
                    enabled=enabled,
                    transport="stdio",
                    availability="invalid",
                    notes=f"Invalid transport {transport!r}; expected stdio or http.",
                )
            )
            continue
        command = _string_tuple(item.get("command"))
        url = str(item.get("url") or "").strip() or None
        has_connector = (transport == "stdio" and bool(command)) or (transport == "http" and bool(url))
        approval_status = str(item.get("approval_status") or "pending")
        if not enabled:
            availability = "disabled"
        elif not has_connector:
            availability = "invalid"
        elif approval_status != "approved":
            availability = "pending_approval"
        else:
            availability = "configured"
        statuses.append(
            AgentExternalMCPServerStatus(
                server_id=server_id,
                enabled=enabled,
                transport=transport,  # type: ignore[arg-type]
                command=command,
                url=url,
                risk_level=str(item.get("risk_level") or "low"),
                availability=availability,  # type: ignore[arg-type]
                prompt_hint=str(item.get("prompt_hint") or ""),
                notes=str(item.get("notes") or ""),
                approval_status=approval_status,
            )
        )
    return tuple(statuses)


def _load_external_mcp_tool_schemas(path: str, warnings: list[str]) -> tuple[AgentExternalMCPToolSchemaStatus, ...]:
    document = _external_mcp_document(_load_runtime_yaml_document(path, warnings))
    if not document:
        return ()
    raw_tools = document.get("tools", document.get("tool_schemas", ()))
    if not raw_tools:
        return ()
    if not isinstance(raw_tools, list):
        warnings.append(f"External MCP tool schema config {path!r} does not contain a tools list.")
        return ()
    rows: list[AgentExternalMCPToolSchemaStatus] = []
    for item in raw_tools:
        if not isinstance(item, dict):
            continue
        server_id = str(item.get("server_id") or "").strip()
        tool_name = str(item.get("name") or item.get("tool_name") or "").strip()
        if not server_id or not tool_name:
            warnings.append(f"External MCP tool schema config {path!r} contains a tool without server_id/name.")
            continue
        try:
            rows.append(
                AgentExternalMCPToolSchemaStatus(
                    server_id=server_id,
                    tool_name=tool_name,
                    title=str(item.get("title") or tool_name),
                    description=str(item.get("description") or ""),
                    input_schema=_dict(item.get("input_schema")),
                    notes=str(item.get("notes") or ""),
                )
            )
        except ValueError as exc:
            warnings.append(f"Invalid external MCP tool schema row in {path!r}: {exc}.")
    return tuple(rows)


def _external_mcp_document(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    connectors = raw.get("connectors")
    if isinstance(connectors, dict) and isinstance(connectors.get("mcp"), dict):
        return dict(connectors["mcp"])
    return raw


def _mcp_server_of_tool_id(tool_id: str) -> str:
    """Return the server segment of ``external_mcp:<server>:<tool>``."""

    parts = str(tool_id or "").split(":", 2)
    return parts[1] if len(parts) == 3 and parts[0] == "external_mcp" else ""


def _fair_external_mcp_slice(
    rows: tuple[AgentToolCapability, ...], *, max_tools: int
) -> tuple[AgentToolCapability, ...]:
    """Keep every approved external MCP server visible in the agent catalog.

    A plain ``rows[:max_tools]`` slice cut the external list in configuration
    order, so with three approved connectors the last one (and part of the
    second) simply disappeared from the agent's catalog: configured, approved,
    probing fine, invisible to the model.  That is a capability deletion
    disguised as a size cap.

    Approved connectors are an operator decision, so the budget scales with the
    number of servers (bounded by a hard ceiling) and the slice is round-robin
    per server, which keeps a fair share even when the ceiling is reached.
    """

    if not rows:
        return ()
    by_server: dict[str, list[AgentToolCapability]] = {}
    for row in rows:
        by_server.setdefault(_mcp_server_of_tool_id(row.tool_id), []).append(row)
    if len(by_server) <= 1:
        return tuple(rows[: max(max_tools, 1)])
    ceiling = min(max(max_tools, 45 * len(by_server)), 240)
    if len(rows) <= ceiling:
        return tuple(rows)
    ordered: list[AgentToolCapability] = []
    index = 0
    while len(ordered) < ceiling and any(index < len(items) for items in by_server.values()):
        for items in by_server.values():
            if index < len(items) and len(ordered) < ceiling:
                ordered.append(items[index])
        index += 1
    return tuple(ordered)


def _external_mcp_capabilities(
    servers: tuple[AgentExternalMCPServerStatus, ...],
    tool_schemas: tuple[AgentExternalMCPToolSchemaStatus, ...],
    *,
    allowed_tool_groups: tuple[str, ...],
    blocked_tool_groups: tuple[str, ...],
) -> tuple[AgentToolCapability, ...]:
    rows: list[AgentToolCapability] = []
    allowed_group, restriction = _allowed_by_groups("external_mcp", allowed_tool_groups, blocked_tool_groups)
    servers_by_id = {server.server_id: server for server in servers}
    # Servers are trust/configuration objects and are already represented by
    # external_mcp_servers. Do not manufacture one non-callable pseudo-tool per
    # server: it makes the Agent catalog count disagree with the UI catalog and
    # can be mistaken for a broken MCP capability.
    for schema in tool_schemas:
        server = servers_by_id.get(schema.server_id)
        if server is None:
            rows.append(_external_mcp_tool_capability_from_schema(schema, server=None, allowed=False, reason="Parent MCP connector is missing."))
            continue
        # An MCP tool is available when *it* is: the connector is enabled, reachable and
        # approved.  The safety policy's ``external_mcp`` group used to be a fourth
        # condition, so a policy that did not name the group turned every connector tool
        # into "missing" -- the same inversion as the native tools.
        approved = (
            server.enabled
            and server.availability == "configured"
            and server.approval_status == "approved"
        )
        if allowed_group:
            reason = None if approved else _external_mcp_tool_missing_reason(server=server)
        else:
            reason = restriction or _external_mcp_tool_missing_reason(server=server)
        rows.append(_external_mcp_tool_capability_from_schema(schema, server=server, allowed=approved, reason=reason))
    return tuple(rows)


def _external_mcp_tool_capability_from_schema(
    schema: AgentExternalMCPToolSchemaStatus,
    *,
    server: AgentExternalMCPServerStatus | None,
    allowed: bool,
    reason: str | None,
) -> AgentToolCapability:
    transport: ToolRuntimeTransport = "mcp_stdio"
    if server is not None and server.transport == "http":
        transport = "mcp_http"
    input_schema = _dict(schema.input_schema)
    input_keys = tuple(_dict(input_schema.get("properties")).keys())
    # Credential verdict for this specific tool: a connector whose server is
    # approved can still have tools that need a token nobody configured.
    verdict = tool_credential_verdict(
        schema.server_id, schema.tool_name, schema.description or schema.notes or ""
    )
    missing_required = list(verdict.required) if verdict.mode == "blocked" else []
    missing_credentials = tuple(verdict.missing)
    credential_mode = verdict.mode if allowed else "unknown"
    credential_missing_reason: str | None = None
    if allowed and credential_mode == "blocked":
        credential_missing_reason = (
            "Missing required credential(s): "
            + ", ".join(name for name in missing_required if name)
        )
    return AgentToolCapability(
        tool_id=f"external_mcp:{schema.server_id}:{schema.tool_name}",
        title=schema.title or f"External MCP tool: {schema.tool_name}",
        source="external_mcp",
        tool_interface="external_mcp_client",
        transport=transport,
        execution_owner="external_mcp_server",
        binary="external",
        category="external_mcp_tool",
        tool_group="external_mcp",
        phases=("all",),
        risk_level=server.risk_level if server is not None else "low",
        availability="available" if allowed else ("missing" if server and server.enabled else "internal"),
        callable=allowed,
        visible_to_llm=allowed,
        missing_reason=(None if allowed else reason) if credential_missing_reason is None else credential_missing_reason,
        repair_hint=(
            (None if allowed else reason or "Approve and enable the parent MCP server before use.")
            if credential_missing_reason is None
            else "Save the missing credential in Settings > Governance & Automation > Secrets; it is mirrored to runtime/secrets/mcp-connectors.env for the connector."
        ),
        credential_mode=credential_mode if credential_mode in {"ready", "degraded", "blocked", "unknown"} else "unknown",
        missing_credentials=missing_credentials,
        requires_human_gate=bool(server and server.risk_level == "high"),
        requires_policy_decision=bool(server and server.risk_level in {"medium", "high"}),
        requires_adapter=not allowed,
        requires_review=not bool(server and server.approval_status == "approved"),
        capabilities=("external.integration", "tool.execute"),
        preconditions=("mcp_server_approved", "mcp_catalog_probed"),
        evidence_shapes=(),
        mutates_target_state=False,
        repeatable=True,
        auth_requirement="optional" if missing_credentials else "none",
        input_keys=input_keys,
        input_schema=dict(input_schema),
        output_parser="external_mcp_result_parser",
        retry_strategies=("refresh_mcp_tool_schema", "disable_external_connector", "switch_native_adapter"),
        notes=schema.notes or schema.description,
        usage_hint=(
            f"Tool discovered from approved MCP server {schema.server_id}; the complete server catalog is available to the Agent."
            if allowed
            else reason or "External MCP tool schema is present but its parent server is not approved for Agent use."
        ),
        external_mcp_server_id=schema.server_id,
    )


def _binary_availability(
    registry: ToolRegistry,
    *,
    include_hidden: bool,
    warnings: list[str],
) -> dict[str, dict[str, Any]]:
    try:
        inventory = discover_known_tools(registry, include_hidden=include_hidden)
    except OSError as exc:
        warnings.append(f"Kali tool discovery failed: {exc}.")
        inventory = {"tools": []}
    rows = {}
    for item in inventory.get("tools", []):
        if isinstance(item, dict):
            rows[str(item.get("binary") or "")] = item
    return rows


def _bootstrap_capability(item: dict[str, Any]) -> AgentToolCapability:
    name = str(item.get("name") or "")
    capabilities, preconditions, evidence_shapes, repeatable = _builtin_capability_contract(name)
    return AgentToolCapability(
        tool_id=name,
        title=str(item.get("title") or _title(name)),
        source="builtin",
        tool_interface="builtin_function",
        transport="in_process",
        execution_owner="control_plane",
        binary="internal",
        category="agent_runtime",
        tool_group="tool_orchestration",
        phases=("all",),
        risk_level=str(_dict(item.get("annotations")).get("riskLevel") or "low"),
        availability="internal",
        callable=True,
        capabilities=capabilities,
        preconditions=preconditions,
        evidence_shapes=evidence_shapes,
        mutates_target_state=False,
        repeatable=repeatable,
        auth_requirement="none",
        input_keys=tuple(_dict(_dict(item.get("inputSchema")).get("properties")).keys()),
        input_schema=_dict(item.get("inputSchema")),
        notes=str(item.get("description") or ""),
        usage_hint="Bootstrap only: discover/read/route capabilities before target-facing execution.",
        mcp_name=name,
    )


def _builtin_capability_contract(
    name: str,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], bool]:
    if name.startswith("skill_"):
        capability = "skill.discover" if name in {"skill_search", "skill_suggest"} else "skill.load"
        return (capability,), (), (), True
    if name.startswith("knowledge_"):
        return ("knowledge.search",), (), (), True
    if name in {"tool_search", "tool_detail"}:
        return ("tool.discover",), (), (), True
    if name == "resource_read":
        return ("evidence.read",), ("artifact_reference",), ("readback",), True
    if name.startswith("agent_"):
        return (
            "agent.coordinate",
        ), (), (), name not in {"agent_spawn", "agent_finish"}
    if name.startswith("interaction_") or name.startswith("canary_"):
        reading = name.endswith(("poll", "observe"))
        return (
            "callback.observe" if reading else "callback.create",
        ), (("registered_callback",) if reading else ()), (("callback",) if reading else ()), True
    if name == "run_history_search":
        return ("history.search",), (), (), True
    if name.startswith("web_login"):
        return (
            "auth.login",
        ), ("configured_credential",), ("credential_accepted",), False
    return ("tool.execute",), (), (), True


# Stage 1 (ASM) stage boundary, expressed over *intent* instead of tool
# identity.
#
# Hiding the whole nmap family was the wrong axis: httpx/tlsx only describe the
# Web surface and `dig` covers domains only, so an IP/CIDR scope produced almost
# no assets (measured: assets=4) while the port lane is structurally required
# for asset mapping.  What Stage 1 must not do is a full-range sweep or a
# scripted vulnerability probe -- those are Stage 2 Host intents, and they are
# blocked at execution time by PolicyEngine (``stage="asm"``, see
# agent/core/policy.py::ASM_ALLOWED_NMAP_PROFILES).  Only the whole-tool sweep
# presets stay hidden, because they have no bounded Stage 1 mode at all.
_STAGE1_HOST_TOOL_DENYLIST = frozenset(
    {
        "rustscan_fast_ports",
        "masscan_fast_ports",
        "fscan_intranet_enum",
    }
)

# Stage 1 must always *see* the bounded liveness/port channels it is allowed to
# use, otherwise the model plans asset mapping without any port tool.
_STAGE1_PORT_LANE_TOOL_IDS = frozenset(
    {
        "nmap_host_discovery",
        "nmap_ping_sweep",
        "nmap_service_scan",
        "nmap_scan",
        "naabu_top_ports",
    }
)

# The Web/ASM surface lane must always *see* the purpose-built surface probes.
# Measured on a URL-target acceptance run: the eager tool list for
# `web_surface_assessment` contained `curl_http_probe` but not `httpx_probe` or
# `katana_crawl` -- the registry declaration resolved correctly, they simply fell
# outside the ``max_tools`` slice (32 for this role), so the agent probed HTTP
# with curl 45 times and with httpx twice.  Pinning them as required keeps every
# one inside the cap, exactly like the Stage-1 port lane above.
_STAGE1_SURFACE_LANE_TOOL_IDS = frozenset(
    {
        "httpx_probe",
        "katana_crawl",
        "tlsx_probe",
        "cdncheck_probe",
        "whatweb_fingerprint",
        "wafw00f_probe",
        "nuclei_fingerprint",
        "nuclei_safe_templates",
        "ffuf_content_discovery",
        "subfinder_passive",
        "dnsx_probe",
        "curl_http_probe",
    }
)


def _registry_capabilities(
    registry: ToolRegistry,
    *,
    agent_role: AgentToolRole,
    phase_filters: tuple[str, ...],
    availability: dict[str, dict[str, Any]],
    allowed_tool_groups: tuple[str, ...],
    blocked_tool_groups: tuple[str, ...],
    include_hidden: bool,
    required_tool_ids: frozenset[str] = frozenset(),
) -> tuple[AgentToolCapability, ...]:
    rows: list[AgentToolCapability] = []
    for tool in registry.list(include_hidden=include_hidden):
        if agent_role == "web_asset_intelligence" and tool.id in _STAGE1_HOST_TOOL_DENYLIST:
            continue
        # Role-required scenario tools must stay visible in every node phase
        # (ffuf/gobuster are web_enumeration-phase yet validation nodes must
        # be able to enumerate paths/params on web channels).  Phase filters
        # only narrow the long tail, never the required core set.
        # Phase is an *ordering* input, never a filter.  This used to ``continue`` -- drop
        # the tool from every catalogue -- when its phase was not the current one, which is
        # how a configured tool became unreachable for the model that needed it off-phase,
        # and the model could not tell that from "this deployment does not have it".
        # Everything registered and runnable belongs in the catalogue; the prioritizer below
        # puts the role/phase-relevant rows first, ``max_tools`` cuts the tail, and
        # ``tool_search`` still reaches what the cap left out.
        phase_relevant = tool.id in required_tool_ids or _phase_matches(tool.phases, phase_filters)
        tool_group = _tool_group_for_registry_tool(tool.id, tool.category)
        availability_state, resolved_path = _availability(tool.binary, availability)
        allowed, restriction = _allowed_by_groups(tool_group, allowed_tool_groups, blocked_tool_groups)
        # ``callable`` answers "can this deployment run it", not "does this role's policy
        # mention its group".  The safety policy still travels with the row (as a note and a
        # ranking input) but it no longer decides availability: the model chooses the tool,
        # the platform enforces the *authorisation scope* at execution time, and the
        # operator's own RoE is what can narrow a mode.
        callable_now = tool.visible_to_llm and availability_state in {"available", "internal"}
        rows.append(
            AgentToolCapability(
                tool_id=tool.id,
                title=_title(tool.id),
                source="native_registry",
                tool_interface="native_adapter",
                transport="in_process",
                execution_owner="host_runtime",
                binary=tool.binary,
                category=tool.category,
                tool_group=tool_group,
                phases=tool.phases,
                risk_level=tool.risk_level,
                availability=availability_state,
                callable=callable_now,
                visible_to_llm=tool.visible_to_llm,
                resolved_path=resolved_path,
                missing_reason=None if availability_state != "missing" else f"binary {tool.binary!r} was not found on PATH",
                repair_hint=restriction or _install_hint(tool.binary),
                requires_human_gate=tool.requires_human_gate,
                # A tool this policy does not name is not *absent*: ``restriction``
                # already says which group the policy left out, and the row has to
                # carry it.  Taking the flag from the registry alone left such a tool
                # with callable=False, no gate flag and availability != missing -- so
                # it matched no bucket and vanished from every role's catalogue while
                # the worker prompt still told the model to call it.  Measured
                # 2026-09-19: 52 of 154 visible tools were in exactly that state.
                # Marking the policy decision is what puts the row in the gated bucket
                # (visible, not callable, with the reason) instead of dropping it.
                requires_policy_decision=tool.requires_policy_decision,
                requires_adapter=tool.requires_adapter,
                requires_review=tool.requires_review,
                capabilities=tool.capabilities,
                preconditions=tool.preconditions,
                evidence_shapes=tool.evidence_shapes,
                mutates_target_state=tool.mutates_target_state,
                repeatable=tool.repeatable,
                auth_requirement=(
                    tool.auth_requirement
                    if tool.auth_requirement in {"none", "optional", "required"}
                    else "optional"
                ),
                input_keys=tuple(sorted(tool.input_schema.keys())),
                output_parser=tool.output_parser,
                retry_strategies=tool.retry_strategies,
                notes=" ".join(
                    part
                    for part in (
                        tool.notes or "",
                        "" if phase_relevant else "This tool's usual phase is another one; it stays available.",
                        f"Safety-policy note: {restriction}" if restriction else "",
                    )
                    if part
                ).strip(),
                usage_hint=_registry_usage_hint(tool.id, tool_group),
                mcp_name=None,
            )
        )
    return tuple(rows)


def _available_unregistered_capabilities(registry: ToolRegistry, *, max_unregistered: int) -> tuple[AgentToolCapability, ...]:
    inventory = compact_tool_inventory(registry, max_unregistered=max_unregistered)
    rows: list[AgentToolCapability] = []
    for item in inventory.get("available_unregistered", []):
        if not isinstance(item, dict):
            continue
        binary = str(item.get("binary") or "")
        rows.append(
            AgentToolCapability(
                tool_id=f"unregistered:{binary}",
                title=f"Available unregistered: {binary}",
                source="known_kali",
                tool_interface="native_adapter",
                transport="local_subprocess",
                execution_owner="operator",
                binary=binary,
                category=str(item.get("category") or "unknown"),
                tool_group=_tool_group_for_registry_tool(binary, str(item.get("category") or "")),
                phases=tuple(str(phase) for phase in item.get("phases") or ()),
                risk_level=str(item.get("risk_level") or "unknown"),
                availability="available",
                callable=False,
                capabilities=("tool.execute",),
                preconditions=("registered_adapter", "authorized_target"),
                evidence_shapes=(),
                repeatable=True,
                resolved_path=str(item.get("path") or "") or None,
                repair_hint="Add a registry adapter, parser, and policy metadata before exposing this as a direct LLM-callable tool.",
                notes=str(item.get("notes") or ""),
                usage_hint="The LLM may reason about this installed capability, but should not call it directly except through approved shell/helper workflows.",
            )
        )
    for item in inventory.get("available_specialized_helpers", []):
        if not isinstance(item, dict):
            continue
        binary = str(item.get("binary") or "")
        rows.append(
            AgentToolCapability(
                tool_id=f"helper:{binary}",
                title=f"Specialized helper: {binary}",
                source="known_kali",
                tool_interface="native_adapter",
                transport="local_subprocess",
                execution_owner="operator",
                binary=binary,
                category=str(item.get("category") or "helper"),
                tool_group="custom_probe",
                phases=tuple(str(phase) for phase in item.get("phases") or ()),
                risk_level=str(item.get("risk_level") or "high"),
                availability="available",
                callable=False,
                capabilities=("tool.execute",),
                preconditions=("registered_adapter", "authorized_target"),
                evidence_shapes=(),
                repeatable=True,
                resolved_path=str(item.get("path") or "") or None,
                repair_hint="Use only through a registered shell/custom probe capability after scope, policy, and evidence preflight.",
                notes=str(item.get("notes") or ""),
                usage_hint=str(item.get("use_through") or ""),
            )
        )
    return tuple(_dedupe_capabilities(tuple(rows)))


def _phase_filters(agent_role: AgentToolRole, current_phase: str) -> tuple[str, ...]:
    if agent_role == "supervisor":
        # The main agent is the generalist judgement layer: it must see the
        # full safe Tool Runtime catalog (scope/mode/gates still apply at
        # execution) instead of a narrow per-phase subset, so a case can run
        # end-to-end in one loop instead of bouncing between blind workers.
        return ("*",)
    if agent_role == "web_asset_intelligence":
        if current_phase in {"asset_discovery", "scope_confirmation", "asset_review"}:
            return ("asset_discovery", "scope_confirmation", "target_confirmation", "web_enumeration")
        if current_phase in {"web_surface_assessment", "web_surface_coverage"}:
            return ("web_surface_assessment", "web_surface_coverage", "service_enumeration", "web_enumeration", "vulnerability_hypothesis", "validation")
        return ("web_surface_assessment", "web_enumeration", "service_enumeration", "vulnerability_hypothesis", "validation")
    if agent_role == "host_pentest":
        if current_phase in {"host_run_start", "host_pentest_running", "host_run_review"}:
            return (
                "target_confirmation",
                "port_discovery",
                "service_enumeration",
                "web_enumeration",
                "vulnerability_hypothesis",
                "validation",
                "rce_confirmation",
                "impact_validation",
                "report",
            )
        return ("target_confirmation", "service_enumeration", "vulnerability_hypothesis", "validation", "rce_confirmation")
    return ("report",)


def _phase_matches(tool_phases: tuple[str, ...], phase_filters: tuple[str, ...]) -> bool:
    if not tool_phases:
        return True
    if "*" in phase_filters:
        return True
    return bool(set(tool_phases) & set(phase_filters)) or "all" in tool_phases


# Every phase a role's nodes can report.  The stable catalogue is the union of
# the per-phase filters over this list, i.e. "everything this role can ever
# need during one run" -- the member set the provider prefix cache needs to see
# unchanged from the first node to the last.
_ROLE_PHASES: dict[str, tuple[str, ...]] = {
    "web_asset_intelligence": (
        "asset_discovery",
        "scope_confirmation",
        "asset_review",
        "web_surface_assessment",
        "web_surface_coverage",
    ),
    "host_pentest": (
        "host_run_start",
        "host_pentest_running",
        "host_run_review",
    ),
}


def _stable_node_scoped_tool_ids(
    *,
    agent_role: AgentToolRole,
    tools_path: str,
    mcp_servers_path: str,
    allowed_tool_groups: tuple[str, ...],
    blocked_tool_groups: tuple[str, ...],
    max_tools: int,
    include_hidden: bool,
    include_unregistered: bool,
) -> frozenset[str]:
    """Every tool id a node-scoped catalogue of this role can expose.

    See the caller: the stabilised catalogue must stay a strict superset of the
    node-scoped catalogues it replaces.
    """

    ids: set[str] = set()
    for phase in _ROLE_PHASES.get(agent_role, ()) or ("",):
        try:
            node_catalog = build_agent_tool_catalog(
                agent_role=agent_role,
                current_phase=phase,
                tools_path=tools_path,
                mcp_servers_path=mcp_servers_path,
                allowed_tool_groups=allowed_tool_groups,
                blocked_tool_groups=blocked_tool_groups,
                max_tools=max_tools,
                include_hidden=include_hidden,
                include_unregistered=include_unregistered,
                stable_tool_catalog=False,
            )
        except Exception:  # noqa: BLE001 - stabilising must never fail the build.
            continue
        ids.update(tool.tool_id for tool in node_catalog.callable_tools)
    return frozenset(ids)


def _stable_phase_filters(agent_role: AgentToolRole) -> tuple[str, ...]:
    """Return the role's phase union so the tool bytes stay run-stable."""

    if agent_role == "supervisor":
        return _phase_filters(agent_role, "")
    union: list[str] = []
    for phase in _ROLE_PHASES.get(agent_role, ()):
        for name in _phase_filters(agent_role, phase):
            if name not in union:
                union.append(name)
    return tuple(union) or _phase_filters(agent_role, "")


def _availability(binary: str, availability: dict[str, dict[str, Any]]) -> tuple[Literal["available", "missing", "internal", "unknown"], str | None]:
    if binary in RESERVED_INTERNAL_BINARIES:
        return "internal", None
    row = availability.get(binary)
    if row is not None:
        return ("available" if row.get("available") else "missing"), str(row.get("path") or "") or None
    resolved = resolve_binary_path(binary)
    if resolved:
        return "available", resolved
    return "missing", None


def _allowed_by_groups(
    tool_group: str,
    allowed_tool_groups: tuple[str, ...],
    blocked_tool_groups: tuple[str, ...],
) -> tuple[bool, str | None]:
    if tool_group in set(blocked_tool_groups):
        return False, f"Tool group {tool_group!r} is blocked by the current Agent safety policy."
    if allowed_tool_groups and tool_group not in set(allowed_tool_groups):
        return False, f"Tool group {tool_group!r} is outside the current Agent safety policy."
    return True, None


def _tool_group_for_registry_tool(tool_id: str, category: str) -> str:
    normalized = f"{tool_id} {category}".lower()
    rules = (
        (("searchsploit", "knowledge"), "knowledge_lookup"),
        (("nuclei", "check", "validation"), "safe_validation"),
        (("metasploit_session", "session"), "session_management"),
        (("metasploit", "exploit"), "poc_validation"),
        (("impact",), "impact_proposal"),
        (("nmap", "rustscan", "masscan", "fscan"), "service_recheck"),
        (("http", "curl", "whatweb", "web", "nikto", "ffuf", "gobuster", "ferox"), "web_surface_safe_probe"),
           # the credential *planner* is not a credential attack.
           # It returns bounded candidate references and never executes target
           # authentication (see its registry notes), yet matching the token
           # "credential" filed it under ``credential_attack`` -- a group Stage 1
           # is (correctly) not allowed to use -- so the ASM lane could not even
           # ask for the platform's generic candidate set while standing in front
           # of a login wall.  Planning is its own group; brute force stays
           # ``credential_attack``.
           (("credential_candidate_query", "credential_planning"), "credential_planning"),
        (("credential", "hydra"), "credential_attack"),
        (("local_kali", "bash", "shell", "custom_probe"), "custom_probe"),
        (("skill_memory", "skill_search", "skill_load", "skill_unload", "skill_suggest"), "skill_lookup"),
        # The skills family carries ``category: skill_memory``, which is *not* the name the
        # safety policy allows (``skill_lookup``).  Without this rule the group fell through
        # to the raw category, no policy allowed it, and all four skill tools were dropped
        # from every bucket -- while the worker prompt still says "you must call skill_load".
        # 139 skills were in the library and none of them was reachable by name.
        # Reading back what this run already did is a read of the platform's own record
        # (like a knowledge lookup), not a probe against the target.  Without a rule it
        # fell through to its category -- a group no role is allowed to use -- so the tool
        # was dropped from every bucket and the Agent could not see its own history.
        (("run_history", "execution_history"), "knowledge_lookup"),
    )
    for tokens, group in rules:
        if any(token in normalized for token in tokens):
            return group
    return category or "general"


def _registry_usage_hint(tool_id: str, tool_group: str) -> str:
    hints = {
        "poc_validation": "Inspect module details/options before execution; success claims require callback/readback/session evidence.",
        "session_management": "Use for session proof/readback; preserve exact session ids and command transcripts as evidence.",
        "safe_validation": "Use as evidence-gathering validation; do not upgrade banner/tool-attempt output to success without target-side proof.",
        "service_recheck": "Use to refresh concrete service facts before choosing exploit or validation paths.",
        "web_surface_safe_probe": "Use for HTTP/Web surface facts and candidate evidence before Host handoff.",
        "custom_probe": "Use after tool_detail/policy preflight; generated helpers must stay under artifacts and cite evidence goal.",
    }
    return hints.get(tool_group, "Use through the native Tool Runtime when it matches the current phase and safety policy.")


def _install_hint(binary: str) -> str | None:
    hints = {
        "subfinder": "Install ProjectDiscovery subfinder in Kali, then run subfinder -version.",
        "amass": "Install OWASP Amass, then run amass -version.",
        "pd-httpx": "Install ProjectDiscovery httpx and expose it as pd-httpx or adjust configs/tool-registry.yaml.",
        "tlsx": "Install ProjectDiscovery tlsx, then run tlsx -version.",
        "wafw00f": "Install wafw00f with apt or pipx, then run wafw00f --version.",
        "cdncheck": "Install ProjectDiscovery cdncheck, then run cdncheck -version.",
        "katana": "Install ProjectDiscovery katana, then run katana -version.",
        "asnmap": "Install ProjectDiscovery asnmap, then run asnmap -version.",
        "shuffledns": "Install ProjectDiscovery shuffledns (needs massdns), then run shuffledns -version.",
        "alterx": "Install ProjectDiscovery alterx, then run alterx -version.",
        "mapcidr": "Install ProjectDiscovery mapcidr, then run mapcidr -version.",
        "uncover": "Install ProjectDiscovery uncover and configure an engine API key.",
        "urlfinder": "Install ProjectDiscovery urlfinder, then run urlfinder -version.",
        "tldfinder": "Install ProjectDiscovery tldfinder, then run tldfinder -version.",
        "chaos": "Install ProjectDiscovery chaos and configure CHAOS_KEY.",
        "cloudlist": "Install ProjectDiscovery cloudlist and configure read-only cloud credentials.",
        "cvemap": "Install ProjectDiscovery cvemap, then run cvemap -version.",
        "vulnx": "Install vulnx, then run vulnx -version.",
        "interactsh-client": "Install ProjectDiscovery interactsh-client, then run interactsh-client -version.",
        "proxify": "Install ProjectDiscovery proxify, then run proxify -version.",
        "notify": "Install ProjectDiscovery notify and configure a provider.",
        "dalfox": "Install dalfox, then run dalfox version.",
        "nuclei": "Install ProjectDiscovery nuclei and templates, then run nuclei -version.",
        "naabu": "Install ProjectDiscovery naabu, then run naabu -version.",
        "nmap": "Install nmap from Kali apt, then run nmap --version.",
        "rustscan": "Install rustscan from Kali apt, Cargo, or a pinned upstream release, then run rustscan --version.",
        "fscan": "Install fscan from a reviewed upstream release or local Kali tools directory, ensure it is on PATH, then run fscan -h.",
        "masscan": "Install masscan from Kali apt and keep rates bounded by policy, then run masscan --version.",
        "msfconsole": "Install metasploit-framework and configure integrations.metasploit in configs/runtime.local.yaml.",
        "msfrpcd": "Install metasploit-framework and configure local msfrpcd RPC credentials.",
    }
    if binary in RESERVED_INTERNAL_BINARIES:
        return None
    return hints.get(binary, f"Install or configure {binary!r} on PATH, then rerun tool readiness.")


def _group_summaries(capabilities: tuple[AgentToolCapability, ...]) -> tuple[AgentToolGroupSummary, ...]:
    groups: dict[str, list[AgentToolCapability]] = {}
    for capability in capabilities:
        groups.setdefault(capability.tool_group, []).append(capability)
    summaries: list[AgentToolGroupSummary] = []
    for group, rows in sorted(groups.items()):
        summaries.append(
            AgentToolGroupSummary(
                tool_group=group,
                total=len(rows),
                callable=sum(1 for row in rows if row.callable),
                available=sum(1 for row in rows if row.availability in {"available", "internal"}),
                missing=sum(1 for row in rows if row.availability == "missing"),
                risk_levels=tuple(_dedupe_strings(row.risk_level for row in rows)),
                examples=tuple(row.tool_id for row in rows[:5]),
            )
        )
    return tuple(summaries)


def _prompt_instructions(agent_role: AgentToolRole) -> tuple[str, ...]:
    common = (
        # Awareness, not steering: measured on a URL-target acceptance run the agent called
        # `curl_http_probe` 45 times while `httpx_probe` ran twice, because the instruction
        # named only the exploitation specialists -- so the model never learned the probing
        # adapters exist.  Now the block is an *index*: what exists, one clause each, and the
        # one call that fetches the rest.  The payload carries only the starting kit, so this
        # text is how the model knows the long tail is there at all.
        "Your payload carries a starting kit of tools. The toolbox is much larger (100+ "
        "registered adapters) and every one of them is reachable: call tool_search with a "
        "capability description (e.g. \"parameter discovery\", \"TLS certificate\", \"SMB "
        "enumeration\", \"credential brute force\") to get index rows, then tool_detail for "
        "the exact arguments, then tool_call with that tool_id. Prefer a registered adapter "
        "over raw curl/kali_bash for the job it does.",
        "Registered groups you can search: http/httpx_probe, tlsx_probe, cdncheck_probe (HTTP, "
        "TLS, CDN/edge); dnsx_probe, subfinder_passive, shuffledns_bruteforce, asnmap_lookup, "
        "tldfinder_lookup, mapcidr_expand (DNS, subdomains, scope expansion); nmap_scan, "
        "nmap_service_scan, naabu_top_ports, masscan_fast_ports, rustscan_fast_ports, "
        "fping_sweep, arp_scan_discovery (ports and liveness); katana_crawl, urlfinder_extract, "
        "ffuf_content_discovery, gobuster_content_discovery, feroxbuster_content_discovery, "
        "dirsearch_content_discovery, arjun_parameter_discovery, wfuzz_parameter_fuzz (crawl, "
        "paths, parameters); whatweb_fingerprint, nuclei_fingerprint, nuclei_safe_templates, "
        "nikto_web_scan, wpscan_fingerprint, searchsploit_lookup, cvemap_lookup (fingerprint "
        "and known-vulnerability lookup); sqlmap_safe_probe, dalfox_xss_scan, jwt_tool_analyze, "  # lab-shape-ok: registered adapter id, not one target's knowledge
        "webshell_probe (injection and web checks); hydra_wordlist_brute, "
        "hydra_configured_credential_check, cewl_wordlist, hashcat_offline_audit, "
        "john_offline_audit (credentials); smbclient_enum, smbmap_share_enum, "
        "netexec_protocol_enum, enum4linux_ng, ssh_audit_scan, evil_winrm_connect_check, "
        "xfreerdp_connect_check (host services); metasploit_* (exploit modules and sessions); "
        "zap_*, burp_*, http_replay, http_intruder, proxy_request (interception and replay); "
        "browser_session_*, browser_verify, web_login_form, interaction_* (browser and "
        "out-of-band interaction); secret_scan_run, local_file_*, python_probe_runner, "
        "target_shell_command, kali_bash_* (local work and scripting).",
        "Do not repeat failed tool calls without changing target, parameters, tool, timeout, or evidence objective.",
        "When a call fails because the capability is missing or the wrong tool did the job, "
        "search for one that fits before falling back to a shell command.",
        "Missing tools should produce a repair/action candidate or local setup recommendation, not silent stopping.",
    )
    if agent_role == "web_asset_intelligence":
        return common + (
            "Stage 1 tools are non-destructive and candidate-producing; Host control/RCE belongs to Stage 2 handoff.",
            "Use Web/API/admin/login/exposure evidence to recommend target selection, not to claim Host compromise.",
        )
    if agent_role == "host_pentest":
        return common + (
            "Focus each turn on one subtask with 3-6 related specialist tools at once; use curl/kali_bash only as supplement or after a specialist tool failed with a clear reason.",
            "Refresh service facts before PoC selection; treat Metasploit/PoC attempts as attempted until target-side evidence proves success.",
            "Use sessions, readback, callbacks, or before/after state for Command Primitive/L4/L5 transitions.",
        )
    return common + ("Supervisor should route work and request confirmations; it should not execute target-facing tools directly.",)


def _dedupe_capabilities(capabilities: tuple[AgentToolCapability, ...]) -> tuple[AgentToolCapability, ...]:
    by_id: dict[str, AgentToolCapability] = {}
    for capability in capabilities:
        if capability.tool_id not in by_id:
            by_id[capability.tool_id] = capability
    return tuple(by_id.values())




_ADAPTER_DESCRIPTIONS: dict[str, str] = {
    "tlsx_probe": "TLS/certificate probe - certificate chains, SANs, expiry and protocol facts for allowlisted hosts.",
    "cdncheck_probe": "CDN/WAF/cloud-edge check - says whether a host sits behind a CDN/WAF and which provider before probing.",
    "subfinder_passive": "Passive subdomain discovery - finds subdomains from public sources without touching the target.",
    "dnsx_probe": "DNS resolution/records - A/AAAA/CNAME/MX/TXT for discovered hostnames; use instead of ad-hoc dig when structured records are needed.",
    "naabu_port_scan": "Port discovery - fast allowlisted port sweep to find services before fingerprinting them.",
    "katana_crawl": "Web crawler - follows links/JS/forms to enumerate reachable URLs and parameters on a Web surface.",
    "nuclei_fingerprint": "Template-based fingerprinting - identifies technologies and known exposures with safe templates.",
    "nuclei_safe_templates": "Safe template checks - non-destructive template validation of candidate exposures.",
    "wafw00f_probe": "WAF detection - identifies the web application firewall in front of a target.",
    "whatweb_fingerprint": "CMS/technology fingerprint - identifies products and versions from HTTP responses.",
    "ffuf_content_discovery": "Content/path discovery - finds hidden paths and parameters with a wordlist.",
}


def _native_adapter_description(tool_id: str, registry_description: str) -> str:
    """Model-facing description for a native adapter.

    Registry entries win; this map covers the adapters whose registry row carries
    only a developer note.  Measured on a URL-target acceptance run: the agent
    called `curl_http_probe` 45 times and `httpx_probe` twice, because the
    provider's tools payload showed bare function names for the adapters.
    """

    return str(registry_description or "").strip() or _ADAPTER_DESCRIPTIONS.get(str(tool_id or "").strip(), "")


def _string_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return tuple(part.strip() for part in value.split() if part.strip())
    if isinstance(value, (list, tuple, set)):
        return tuple(str(item).strip() for item in value if str(item).strip())
    return (str(value).strip(),) if str(value).strip() else ()




def _external_mcp_tool_missing_reason(
    *,
    server: AgentExternalMCPServerStatus,
) -> str:
    if not server.enabled:
        return "parent external MCP connector is disabled"
    if server.availability != "configured":
        return "parent external MCP connector is not valid/configured"
    if server.approval_status != "approved":
        return "parent external MCP server is not approved"
    return "external MCP tool is outside the current safety policy"


def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _title(tool_id: str) -> str:
    return " ".join(part.capitalize() for part in tool_id.replace("-", "_").split("_") if part)
