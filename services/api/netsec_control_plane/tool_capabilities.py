from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agent.core.tool_discovery import compact_tool_inventory, discover_known_tools
from agent.core.tool_registry import ToolRegistry
from agent.integrations.mcp import mcp_bootstrap_tools


AgentToolRole = Literal["supervisor", "web_asset_intelligence", "host_pentest"]


class AgentToolCapability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_id: str
    title: str
    source: Literal["mcp_bootstrap", "v1_registry", "v2_web_runner", "known_kali"]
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
    requires_human_gate: bool = False
    requires_policy_decision: bool = False
    requires_adapter: bool = False
    requires_review: bool = False
    input_keys: tuple[str, ...] = Field(default_factory=tuple)
    output_parser: str | None = None
    retry_strategies: tuple[str, ...] = Field(default_factory=tuple)
    notes: str = ""
    usage_hint: str = ""
    mcp_name: str | None = None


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
    allowed_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    blocked_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    max_tools: int = Field(default=32, ge=1, le=80)
    include_hidden: bool = False
    include_unregistered: bool = True


class AgentToolCapabilityCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_tool_catalog/1"] = "netsec.agent_tool_catalog/1"
    agent_role: AgentToolRole
    current_phase: str
    tools_path: str
    phase_filters: tuple[str, ...] = Field(default_factory=tuple)
    discovery_strategy: str
    bootstrap_tools: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    callable_tools: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    unavailable_tools: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    available_unregistered: tuple[AgentToolCapability, ...] = Field(default_factory=tuple)
    group_summaries: tuple[AgentToolGroupSummary, ...] = Field(default_factory=tuple)
    prompt_instructions: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)


def build_agent_tool_catalog(
    *,
    agent_role: AgentToolRole,
    current_phase: str,
    tools_path: str = "configs/tools.example.yaml",
    allowed_tool_groups: tuple[str, ...] = (),
    blocked_tool_groups: tuple[str, ...] = (),
    max_tools: int = 32,
    include_hidden: bool = False,
    include_unregistered: bool = True,
) -> AgentToolCapabilityCatalog:
    warnings: list[str] = []
    registry = _load_registry(tools_path, warnings)
    phase_filters = _phase_filters(agent_role, current_phase)
    availability = _binary_availability(registry, include_hidden=True, warnings=warnings)
    bootstrap_tools = tuple(_bootstrap_capability(item) for item in mcp_bootstrap_tools())
    native_tools = _native_v2_capabilities(
        agent_role=agent_role,
        current_phase=current_phase,
        phase_filters=phase_filters,
        availability=availability,
        allowed_tool_groups=allowed_tool_groups,
        blocked_tool_groups=blocked_tool_groups,
    )
    registered_tools = _registry_capabilities(
        registry,
        agent_role=agent_role,
        phase_filters=phase_filters,
        availability=availability,
        allowed_tool_groups=allowed_tool_groups,
        blocked_tool_groups=blocked_tool_groups,
        include_hidden=include_hidden,
    )
    unregistered = (
        _available_unregistered_capabilities(registry, max_unregistered=12)
        if include_unregistered
        else ()
    )
    all_target_tools = (*native_tools, *registered_tools)
    deduped_target_tools = _dedupe_capabilities(all_target_tools)
    callable_tools = tuple(tool for tool in deduped_target_tools if tool.callable)[:max_tools]
    unavailable_tools = tuple(tool for tool in deduped_target_tools if not tool.callable and tool.availability == "missing")[:max_tools]
    available_unregistered = tuple(tool for tool in unregistered if tool.callable or tool.availability == "available")[:max_tools]
    group_summaries = _group_summaries((*callable_tools, *unavailable_tools, *available_unregistered))
    return AgentToolCapabilityCatalog(
        agent_role=agent_role,
        current_phase=current_phase,
        tools_path=tools_path,
        phase_filters=phase_filters,
        discovery_strategy=(
            "Use MCP bootstrap tools first: search capabilities, inspect exact schemas, read resources/prompts, "
            "then call a registered tool through tool_call. Native V2 Web tools are planner/executor capabilities "
            "owned by the control plane; V1 registry tools are Host runtime MCP capabilities."
        ),
        bootstrap_tools=bootstrap_tools,
        callable_tools=callable_tools,
        unavailable_tools=unavailable_tools,
        available_unregistered=available_unregistered,
        group_summaries=group_summaries,
        prompt_instructions=_prompt_instructions(agent_role),
        warnings=tuple(_dedupe_strings(warnings)),
        metrics={
            "bootstrap_tool_count": len(bootstrap_tools),
            "callable_tool_count": len(callable_tools),
            "unavailable_tool_count": len(unavailable_tools),
            "available_unregistered_count": len(available_unregistered),
            "group_count": len(group_summaries),
        },
    )


def _load_registry(tools_path: str, warnings: list[str]) -> ToolRegistry:
    try:
        return ToolRegistry.from_file(tools_path)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        warnings.append(f"Tool registry {tools_path!r} could not be loaded: {exc}. Built-in fallback tools are still exposed.")
        registry = ToolRegistry([])
        registry.ensure_builtin_tools()
        return registry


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
    return AgentToolCapability(
        tool_id=name,
        title=str(item.get("title") or _title(name)),
        source="mcp_bootstrap",
        binary="internal",
        category="mcp_bootstrap",
        tool_group="tool_orchestration",
        phases=("all",),
        risk_level=str(_dict(item.get("annotations")).get("riskLevel") or "low"),
        availability="internal",
        callable=True,
        input_keys=tuple(_dict(_dict(item.get("inputSchema")).get("properties")).keys()),
        notes=str(item.get("description") or ""),
        usage_hint="Bootstrap only: discover/read/route capabilities before target-facing execution.",
        mcp_name=name,
    )


def _native_v2_capabilities(
    *,
    agent_role: AgentToolRole,
    current_phase: str,
    phase_filters: tuple[str, ...],
    availability: dict[str, dict[str, Any]],
    allowed_tool_groups: tuple[str, ...],
    blocked_tool_groups: tuple[str, ...],
) -> tuple[AgentToolCapability, ...]:
    if agent_role == "host_pentest":
        return ()
    specs = (
        _native_spec("v2_scope_seed", "Scope Seed Candidate Loader", "internal", "passive_osint", "low", ("asset_discovery", "scope_confirmation"), "Load authorized scope roots as candidate assets."),
        _native_spec("v2_subfinder_passive", "Subfinder Passive Discovery", "subfinder", "passive_osint", "low", ("asset_discovery",), "Enumerate subdomains passively through ProjectDiscovery subfinder."),
        _native_spec("v2_amass_passive", "Amass Passive Discovery", "amass", "passive_osint", "low", ("asset_discovery",), "Enumerate subdomains and OSINT relationships through OWASP Amass passive mode."),
        _native_spec("v2_httpx_probe", "HTTPX Web Liveness Probe", "httpx", "web_surface_safe_probe", "low", ("web_surface_assessment", "web_surface_coverage"), "Probe HTTP/HTTPS liveness, titles, headers, status, and technology signals."),
        _native_spec("v2_tlsx_probe", "TLSX Certificate Probe", "tlsx", "web_surface_safe_probe", "low", ("web_surface_assessment", "web_surface_coverage"), "Collect TLS and certificate names for asset relationship evidence."),
        _native_spec("v2_wafw00f_probe", "WAFW00F WAF Detection", "wafw00f", "web_surface_safe_probe", "low", ("web_surface_assessment", "web_surface_coverage"), "Identify likely WAF product without exploit attempts."),
        _native_spec("v2_cdncheck_probe", "CDNCheck Boundary Probe", "cdncheck", "dns_resolution", "low", ("web_surface_assessment", "web_surface_coverage"), "Identify CDN/cloud/shared-edge indicators for scope confirmation."),
        _native_spec("v2_katana_crawl", "Katana Safe Crawl", "katana", "web_surface_safe_probe", "medium", ("web_surface_assessment", "web_surface_coverage"), "Crawl approved Web assets to classify paths, APIs, admin, and login surfaces."),
        _native_spec("v2_nuclei_safe_templates", "Nuclei Safe Templates", "nuclei", "safe_validation", "medium", ("web_surface_assessment", "web_surface_coverage"), "Run safe nuclei profiles for exposure/misconfiguration/technology candidates only."),
        _native_spec("v2_naabu_port_probe", "Naabu Approved Port Probe", "naabu", "service_recheck", "medium", ("web_surface_assessment", "stage2_handoff"), "Probe approved assets for service hints when quota allows."),
        _native_spec("v2_nmap_service_probe", "Nmap Approved Service Probe", "nmap", "service_recheck", "medium", ("web_surface_assessment", "stage2_handoff"), "Confirm approved host/service facts before Host handoff."),
    )
    return tuple(
        _native_capability(
            spec,
            current_phase=current_phase,
            phase_filters=phase_filters,
            availability=availability,
            allowed_tool_groups=allowed_tool_groups,
            blocked_tool_groups=blocked_tool_groups,
        )
        for spec in specs
        if _phase_matches(spec["phases"], phase_filters)
    )


def _native_spec(
    tool_id: str,
    title: str,
    binary: str,
    tool_group: str,
    risk_level: str,
    phases: tuple[str, ...],
    notes: str,
) -> dict[str, Any]:
    return {
        "tool_id": tool_id,
        "title": title,
        "binary": binary,
        "tool_group": tool_group,
        "risk_level": risk_level,
        "phases": phases,
        "notes": notes,
    }


def _native_capability(
    spec: dict[str, Any],
    *,
    current_phase: str,
    phase_filters: tuple[str, ...],
    availability: dict[str, dict[str, Any]],
    allowed_tool_groups: tuple[str, ...],
    blocked_tool_groups: tuple[str, ...],
) -> AgentToolCapability:
    binary = str(spec["binary"])
    tool_group = str(spec["tool_group"])
    availability_state, resolved_path = _availability(binary, availability)
    allowed, restriction = _allowed_by_groups(tool_group, allowed_tool_groups, blocked_tool_groups)
    callable_now = allowed and availability_state in {"available", "internal"} and _phase_matches(tuple(spec["phases"]), phase_filters)
    return AgentToolCapability(
        tool_id=str(spec["tool_id"]),
        title=str(spec["title"]),
        source="v2_web_runner",
        binary=binary,
        category="web_asset_intelligence",
        tool_group=tool_group,
        phases=tuple(spec["phases"]),
        risk_level=str(spec["risk_level"]),
        availability=availability_state,
        callable=callable_now,
        resolved_path=resolved_path,
        missing_reason=None if availability_state != "missing" else f"binary {binary!r} was not found on PATH",
        repair_hint=restriction or _install_hint(binary),
        input_keys=("asset_ids", "profile"),
        output_parser="v2_web_surface_parser",
        retry_strategies=("reduce_batch_size", "disable_optional_tool", "increase_timeout", "switch_equivalent_probe"),
        notes=str(spec["notes"]),
        usage_hint=f"Use from current V2 phase {current_phase}; assets must be approved before active target-facing probes.",
        mcp_name=None,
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
) -> tuple[AgentToolCapability, ...]:
    if agent_role == "supervisor":
        return ()
    rows: list[AgentToolCapability] = []
    for tool in registry.list(include_hidden=include_hidden):
        if not _phase_matches(tool.phases, phase_filters):
            continue
        tool_group = _tool_group_for_registry_tool(tool.id, tool.category)
        availability_state, resolved_path = _availability(tool.binary, availability)
        allowed, restriction = _allowed_by_groups(tool_group, allowed_tool_groups, blocked_tool_groups)
        callable_now = allowed and tool.visible_to_llm and availability_state in {"available", "internal"}
        rows.append(
            AgentToolCapability(
                tool_id=tool.id,
                title=_title(tool.id),
                source="v1_registry",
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
                requires_policy_decision=tool.requires_policy_decision,
                requires_adapter=tool.requires_adapter,
                requires_review=tool.requires_review,
                input_keys=tuple(sorted(tool.input_schema.keys())),
                output_parser=tool.output_parser,
                retry_strategies=tool.retry_strategies,
                notes=tool.notes or "",
                usage_hint=_registry_usage_hint(tool.id, tool_group),
                mcp_name=tool.id,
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
                binary=binary,
                category=str(item.get("category") or "unknown"),
                tool_group=_tool_group_for_registry_tool(binary, str(item.get("category") or "")),
                phases=tuple(str(phase) for phase in item.get("phases") or ()),
                risk_level=str(item.get("risk_level") or "unknown"),
                availability="available",
                callable=False,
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
                binary=binary,
                category=str(item.get("category") or "helper"),
                tool_group="custom_probe",
                phases=tuple(str(phase) for phase in item.get("phases") or ()),
                risk_level=str(item.get("risk_level") or "high"),
                availability="available",
                callable=False,
                resolved_path=str(item.get("path") or "") or None,
                repair_hint="Use only through a registered shell/custom probe capability after scope, policy, and evidence preflight.",
                notes=str(item.get("notes") or ""),
                usage_hint=str(item.get("use_through") or ""),
            )
        )
    return tuple(_dedupe_capabilities(tuple(rows)))


def _phase_filters(agent_role: AgentToolRole, current_phase: str) -> tuple[str, ...]:
    if agent_role == "web_asset_intelligence":
        if current_phase in {"asset_discovery", "scope_confirmation", "asset_review"}:
            return ("asset_discovery", "scope_confirmation", "target_confirmation", "web_enumeration")
        if current_phase in {"web_surface_assessment", "web_surface_coverage"}:
            return ("web_surface_assessment", "web_surface_coverage", "service_enumeration", "web_enumeration", "vulnerability_hypothesis", "validation")
        return ("web_surface_assessment", "web_enumeration", "service_enumeration")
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
    return bool(set(tool_phases) & set(phase_filters)) or "all" in tool_phases


def _availability(binary: str, availability: dict[str, dict[str, Any]]) -> tuple[Literal["available", "missing", "internal", "unknown"], str | None]:
    if binary == "internal":
        return "internal", None
    row = availability.get(binary)
    if row is not None:
        return ("available" if row.get("available") else "missing"), str(row.get("path") or "") or None
    resolved = shutil.which(binary)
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
    if "searchsploit" in normalized or "knowledge" in normalized:
        return "knowledge_lookup"
    if "nuclei" in normalized or "check" in normalized or "validation" in normalized:
        return "safe_validation"
    if "metasploit_session" in normalized or "session" in normalized:
        return "session_management"
    if "metasploit" in normalized or "exploit" in normalized:
        return "poc_validation"
    if "impact" in normalized:
        return "impact_proposal"
    if "nmap" in normalized or "rustscan" in normalized or "masscan" in normalized:
        return "service_recheck"
    if any(item in normalized for item in ("http", "curl", "whatweb", "web", "nikto", "ffuf", "gobuster", "ferox")):
        return "web_surface_safe_probe"
    if "credential" in normalized or "hydra" in normalized:
        return "credential_attack"
    if "local_kali" in normalized or "bash" in normalized or "shell" in normalized or "custom_probe" in normalized:
        return "custom_probe"
    return category or "general"


def _registry_usage_hint(tool_id: str, tool_group: str) -> str:
    if tool_group == "poc_validation":
        return "Inspect module details/options before execution; success claims require callback/readback/session evidence."
    if tool_group == "session_management":
        return "Use for session proof/readback; preserve exact session ids and command transcripts as evidence."
    if tool_group == "safe_validation":
        return "Use as evidence-gathering validation; do not upgrade banner/tool-attempt output to success without target-side proof."
    if tool_group == "service_recheck":
        return "Use to refresh concrete service facts before choosing exploit or validation paths."
    if tool_group == "web_surface_safe_probe":
        return "Use for HTTP/Web surface facts and candidate evidence before Host handoff."
    if tool_group == "custom_probe":
        return "Use after tool_detail/policy preflight; generated helpers must stay under artifacts and cite evidence goal."
    return f"Use through MCP tool_call when it matches the current phase and safety policy."


def _install_hint(binary: str) -> str | None:
    hints = {
        "subfinder": "Install ProjectDiscovery subfinder in Kali, then run subfinder -version.",
        "amass": "Install OWASP Amass, then run amass -version.",
        "httpx": "Install ProjectDiscovery httpx; if it conflicts with Python httpx, configure pd-httpx in the registry.",
        "pd-httpx": "Install ProjectDiscovery httpx and expose it as pd-httpx or adjust configs/tools.example.yaml.",
        "tlsx": "Install ProjectDiscovery tlsx, then run tlsx -version.",
        "wafw00f": "Install wafw00f with apt or pipx, then run wafw00f --version.",
        "cdncheck": "Install ProjectDiscovery cdncheck, then run cdncheck -version.",
        "katana": "Install ProjectDiscovery katana, then run katana -version.",
        "nuclei": "Install ProjectDiscovery nuclei and templates, then run nuclei -version.",
        "naabu": "Install ProjectDiscovery naabu, then run naabu -version.",
        "nmap": "Install nmap from Kali apt, then run nmap --version.",
        "msfconsole": "Install metasploit-framework and configure integrations.metasploit in configs/lab.local.yaml.",
        "msfrpcd": "Install metasploit-framework and configure local msfrpcd RPC credentials.",
    }
    if binary == "internal":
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
        "Prefer MCP bootstrap discovery over memorized tool names: tool_search -> tool_detail -> tool_call.",
        "Do not repeat failed tool calls without changing target, parameters, tool, timeout, or evidence objective.",
        "Missing tools should produce a repair/action candidate or local setup recommendation, not silent stopping.",
    )
    if agent_role == "web_asset_intelligence":
        return common + (
            "Stage 1 tools are non-destructive and candidate-producing; Host control/RCE belongs to Stage 2 handoff.",
            "Use Web/API/admin/login/exposure evidence to recommend target selection, not to claim Host compromise.",
        )
    if agent_role == "host_pentest":
        return common + (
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


def _dedupe_strings(values: Any) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in values or ():
        text = str(raw).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _title(tool_id: str) -> str:
    return " ".join(part.capitalize() for part in tool_id.replace("-", "_").split("_") if part)
