from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from agent.core.tool_discovery import compact_tool_inventory, discover_known_tools
from agent.core.tool_registry import ToolRegistry
from agent.integrations.mcp import mcp_bootstrap_tools, native_knowledge_tools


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
    max_tools: int = Field(default=32, ge=1, le=80)
    include_hidden: bool = False
    include_unregistered: bool = True


class AgentExternalMCPServerStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: str
    enabled: bool = False
    transport: Literal["stdio", "http"] = "stdio"
    command: tuple[str, ...] = Field(default_factory=tuple)
    url: str | None = None
    allowed_agent_roles: tuple[AgentToolRole, ...] = Field(default_factory=tuple)
    phases: tuple[str, ...] = Field(default_factory=tuple)
    risk_level: str = "low"
    availability: Literal["configured", "disabled", "invalid"] = "disabled"
    prompt_hint: str = ""
    notes: str = ""
    expose_to_llm: bool = False
    require_schema_review: bool = True
    schema_review_status: str = "not_started"
    approved_tool_names: tuple[str, ...] = Field(default_factory=tuple)


class AgentExternalMCPToolSchemaStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_id: str
    tool_name: str
    title: str = ""
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    allowed_agent_roles: tuple[AgentToolRole, ...] = Field(default_factory=tuple)
    phases: tuple[str, ...] = Field(default_factory=tuple)
    risk_level: str = "low"
    review_status: str = "pending"
    expose_to_llm: bool = False
    requires_human_gate: bool = False
    requires_policy_decision: bool = False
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
    layer: Literal["agent_builtin", "platform_service", "native_adapter", "kali_binary", "external_mcp"]
    source: str
    category: str
    binary: str = "internal"
    availability: Literal["available", "missing", "internal", "disabled", "invalid", "unregistered", "unknown"]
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
    max_tools: int = 32,
    include_hidden: bool = False,
    include_unregistered: bool = True,
) -> AgentToolCapabilityCatalog:
    warnings: list[str] = []
    registry = _load_registry(tools_path, warnings)
    phase_filters = _phase_filters(agent_role, current_phase)
    availability = _binary_availability(registry, include_hidden=True, warnings=warnings)
    bootstrap_tools = tuple(
        _bootstrap_capability(item)
        for item in (*mcp_bootstrap_tools(), *native_knowledge_tools())
    )
    external_mcp_servers = _load_external_mcp_servers(mcp_servers_path, warnings)
    external_mcp_tool_schemas = _load_external_mcp_tool_schemas(mcp_servers_path, warnings)
    external_mcp_tools = _external_mcp_capabilities(
        external_mcp_servers,
        external_mcp_tool_schemas,
        agent_role=agent_role,
        phase_filters=phase_filters,
        allowed_tool_groups=allowed_tool_groups,
        blocked_tool_groups=blocked_tool_groups,
    )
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
    gated_tools = tuple(
        tool
        for tool in deduped_target_tools
        if tool.availability != "missing"
        and tool.visible_to_llm
        and (tool.requires_human_gate or tool.requires_policy_decision or tool.requires_review)
    )[:max_tools]
    unavailable_tools = tuple(tool for tool in deduped_target_tools if not tool.callable and tool.availability == "missing")[:max_tools]
    available_unregistered = tuple(tool for tool in unregistered if tool.callable or tool.availability == "available")[:max_tools]
    group_summaries = _group_summaries(
        _dedupe_capabilities((*callable_tools, *gated_tools, *unavailable_tools, *available_unregistered, *external_mcp_tools))
    )
    return AgentToolCapabilityCatalog(
        agent_role=agent_role,
        current_phase=current_phase,
        tools_path=tools_path,
        mcp_servers_path=mcp_servers_path,
        phase_filters=phase_filters,
        discovery_strategy=(
            "Expose a compact set of built-in function tools first: search capabilities, inspect exact schemas, "
            "read resources/prompts, then call a registered native adapter through tool_call. Kali tools are "
            "platform-owned native adapters with policy/parser/evidence metadata. External MCP is an optional "
            "client connector layer for operator-provided MCP servers, not the default way to wrap local Kali tools."
        ),
        tool_runtime_model="builtin_function_tools_plus_native_kali_adapters_with_optional_external_mcp_clients",
        bootstrap_tools=bootstrap_tools,
        callable_tools=callable_tools,
        gated_tools=gated_tools,
        unavailable_tools=unavailable_tools,
        available_unregistered=available_unregistered,
        external_mcp_servers=external_mcp_servers,
        external_mcp_tools=external_mcp_tools[:max_tools],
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
        },
    )


def build_platform_tool_inventory(
    *,
    tools_path: str = "configs/tool-registry.yaml",
    mcp_servers_path: str = "runtime/config/mcp-connectors.yaml",
    mcp_runtime_store_path: str | None = None,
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

    for tool in registry.list(include_hidden=True):
        known = known_by_binary.get(tool.binary, {})
        resolved_path = None if tool.binary == "internal" else str(known.get("path") or shutil.which(tool.binary) or "") or None
        availability = "internal" if tool.binary == "internal" else ("available" if resolved_path else "missing")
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
                callable=tool.visible_to_llm and availability in {"available", "internal"},
                visible_to_llm=tool.visible_to_llm,
                resolved_path=resolved_path,
                tool_ids=(tool.id,),
                phases=tool.phases,
                risk_level=tool.risk_level,
                notes=tool.notes or "",
                repair_hint=None if availability != "missing" else _install_hint(tool.binary),
            )
        )

    for known in known_inventory.get("tools", ()):
        if not isinstance(known, dict):
            continue
        binary = str(known.get("binary") or "")
        registered_ids = tuple(str(item) for item in known.get("registered_tool_ids", ()) if str(item))
        available = bool(known.get("available"))
        items.append(
            PlatformToolInventoryItem(
                item_id=f"binary:{binary}",
                title=binary,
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
                notes=str(known.get("notes") or ""),
                repair_hint=None if available and registered_ids else (
                    "Add a reviewed registry adapter before direct Agent use." if available else _install_hint(binary)
                ),
            )
        )

    mcp_servers = _load_external_mcp_servers(mcp_servers_path, warnings)
    mcp_tools = _load_external_mcp_tool_schemas(mcp_servers_path, warnings)
    server_by_id = {server.server_id: server for server in mcp_servers}
    for server in mcp_servers:
        items.append(
            PlatformToolInventoryItem(
                item_id=f"mcp:{server.server_id}",
                title=server.server_id,
                layer="external_mcp",
                source="external_mcp_connector",
                category="connector",
                binary=server.transport,
                availability=server.availability if server.availability in {"disabled", "invalid"} else "available",
                enabled=server.enabled,
                callable=False,
                visible_to_llm=server.expose_to_llm,
                phases=server.phases,
                risk_level=server.risk_level,
                notes=server.notes or server.prompt_hint,
            )
        )
    for schema in mcp_tools:
        server = server_by_id.get(schema.server_id)
        callable_now = bool(
            server
            and server.enabled
            and server.availability == "configured"
            and schema.review_status == "approved"
            and schema.expose_to_llm
        )
        items.append(
            PlatformToolInventoryItem(
                item_id=f"mcp-tool:{schema.server_id}:{schema.tool_name}",
                title=schema.title or schema.tool_name,
                layer="external_mcp",
                source="external_mcp_schema",
                category=schema.server_id,
                binary="mcp",
                availability="available" if callable_now else "disabled",
                enabled=bool(server and server.enabled),
                callable=callable_now,
                visible_to_llm=schema.expose_to_llm,
                tool_ids=(f"external_mcp:{schema.server_id}:{schema.tool_name}",),
                phases=schema.phases,
                risk_level=schema.risk_level,
                notes=schema.description or schema.notes,
                repair_hint=None if callable_now else "Enable the connector, review its schema, and expose the approved tool to the Agent.",
            )
        )

    deduped = tuple({item.item_id: item for item in items}.values())
    kali_items = tuple(item for item in deduped if item.layer == "kali_binary")
    adapter_items = tuple(item for item in deduped if item.layer == "native_adapter")
    builtin_items = tuple(item for item in deduped if item.layer in {"agent_builtin", "platform_service"})
    external_items = tuple(item for item in deduped if item.layer == "external_mcp")
    return PlatformToolInventoryResponse(
        registry_path=tools_path,
        mcp_catalog_path=mcp_servers_path,
        mcp_runtime_store_path=mcp_runtime_store_path or mcp_servers_path,
        discovery_strategy=(
            "Built-in Agent functions are code-owned. Native adapters come from the reviewed Tool Registry. "
            "Kali binaries are detected from PATH and known installation paths. External MCP tools become callable "
            "only after connector discovery and schema review."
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
            "external_mcp_total": len(external_items),
            "external_mcp_callable": sum(1 for item in external_items if item.callable),
            "missing_dependency_count": sum(1 for item in adapter_items if item.availability == "missing"),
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


def _load_external_mcp_servers(path: str, warnings: list[str]) -> tuple[AgentExternalMCPServerStatus, ...]:
    config_path = Path(path)
    if not config_path.exists():
        return ()
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        warnings.append(f"External MCP server config {path!r} could not be loaded: {exc}.")
        return ()
    document = _external_mcp_document(raw)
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
        availability = "configured" if enabled and has_connector else ("disabled" if not enabled else "invalid")
        statuses.append(
            AgentExternalMCPServerStatus(
                server_id=server_id,
                enabled=enabled,
                transport=transport,  # type: ignore[arg-type]
                command=command,
                url=url,
                allowed_agent_roles=_agent_role_tuple(item.get("allowed_agent_roles")),
                phases=_string_tuple(item.get("phases")),
                risk_level=str(item.get("risk_level") or "low"),
                availability=availability,  # type: ignore[arg-type]
                prompt_hint=str(item.get("prompt_hint") or ""),
                notes=str(item.get("notes") or ""),
                expose_to_llm=bool(item.get("expose_to_llm", False)),
                require_schema_review=bool(item.get("require_schema_review", True)),
                schema_review_status=str(item.get("schema_review_status") or "not_started"),
                approved_tool_names=_string_tuple(item.get("approved_tool_names")),
            )
        )
    return tuple(statuses)


def _load_external_mcp_tool_schemas(path: str, warnings: list[str]) -> tuple[AgentExternalMCPToolSchemaStatus, ...]:
    config_path = Path(path)
    if not config_path.exists():
        return ()
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        warnings.append(f"External MCP tool schema config {path!r} could not be loaded: {exc}.")
        return ()
    document = _external_mcp_document(raw)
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
                    allowed_agent_roles=_agent_role_tuple(item.get("allowed_agent_roles")),
                    phases=_string_tuple(item.get("phases")),
                    risk_level=str(item.get("risk_level") or "low"),
                    review_status=str(item.get("review_status") or "pending"),
                    expose_to_llm=bool(item.get("expose_to_llm", False)),
                    requires_human_gate=bool(item.get("requires_human_gate", False)),
                    requires_policy_decision=bool(item.get("requires_policy_decision", False)),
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


def _external_mcp_capabilities(
    servers: tuple[AgentExternalMCPServerStatus, ...],
    tool_schemas: tuple[AgentExternalMCPToolSchemaStatus, ...],
    *,
    agent_role: AgentToolRole,
    phase_filters: tuple[str, ...],
    allowed_tool_groups: tuple[str, ...],
    blocked_tool_groups: tuple[str, ...],
) -> tuple[AgentToolCapability, ...]:
    rows: list[AgentToolCapability] = []
    allowed_group, restriction = _allowed_by_groups("external_mcp", allowed_tool_groups, blocked_tool_groups)
    servers_by_id = {server.server_id: server for server in servers}
    for server in servers:
        role_allowed = not server.allowed_agent_roles or agent_role in server.allowed_agent_roles
        phase_allowed = not server.phases or _phase_matches(server.phases, phase_filters)
        configured = server.enabled and server.availability == "configured" and role_allowed and phase_allowed
        rows.append(
            AgentToolCapability(
                tool_id=f"external_mcp:{server.server_id}",
                title=f"External MCP client connector: {server.server_id}",
                source="external_mcp",
                tool_interface="external_mcp_client",
                transport="mcp_stdio" if server.transport == "stdio" else "mcp_http",
                execution_owner="external_mcp_server",
                binary="external",
                category="external_mcp",
                tool_group="external_mcp",
                phases=server.phases or ("all",),
                risk_level=server.risk_level,
                availability="unknown" if configured else ("missing" if server.enabled else "internal"),
                callable=False,
                visible_to_llm=False,
                missing_reason=None if configured else _external_mcp_missing_reason(server, role_allowed, phase_allowed),
                repair_hint=restriction
                or "Enable and validate this MCP connector, then import its concrete tool schemas before exposing them to the LLM.",
                requires_adapter=True,
                input_keys=("server_id", "tool_name", "arguments"),
                output_parser="external_mcp_result_parser",
                retry_strategies=("refresh_mcp_tool_list", "disable_external_connector", "switch_native_adapter"),
                notes=server.notes
                or "Optional user-provided MCP server. Local Kali tools should remain native NetSec adapters unless this is a genuinely external service.",
                usage_hint=server.prompt_hint
                or "External MCP tools are connector extensions; prefer built-in/native NetSec tools for Kali shell, files, search, and scanners.",
                external_mcp_server_id=server.server_id,
            )
        )
    for schema in tool_schemas:
        server = servers_by_id.get(schema.server_id)
        if server is None:
            rows.append(_external_mcp_tool_capability_from_schema(schema, server=None, allowed=False, reason="Parent MCP connector is missing."))
            continue
        connector_role_allowed = not server.allowed_agent_roles or agent_role in server.allowed_agent_roles
        connector_phase_allowed = not server.phases or _phase_matches(server.phases, phase_filters)
        schema_role_allowed = not schema.allowed_agent_roles or agent_role in schema.allowed_agent_roles
        schema_phase_allowed = not schema.phases or _phase_matches(schema.phases, phase_filters)
        connector_schema_allowed = not server.approved_tool_names or schema.tool_name in server.approved_tool_names
        approved = (
            server.enabled
            and server.availability == "configured"
            and server.expose_to_llm
            and server.schema_review_status == "approved"
            and schema.review_status == "approved"
            and schema.expose_to_llm
            and connector_schema_allowed
            and connector_role_allowed
            and connector_phase_allowed
            and schema_role_allowed
            and schema_phase_allowed
            and allowed_group
        )
        reason = restriction or _external_mcp_tool_missing_reason(
            server=server,
            schema=schema,
            connector_role_allowed=connector_role_allowed,
            connector_phase_allowed=connector_phase_allowed,
            schema_role_allowed=schema_role_allowed,
            schema_phase_allowed=schema_phase_allowed,
            connector_schema_allowed=connector_schema_allowed,
        )
        rows.append(_external_mcp_tool_capability_from_schema(schema, server=server, allowed=approved, reason=reason))
    if not allowed_group:
        return tuple(row.model_copy(update={"repair_hint": restriction, "availability": "missing"}) for row in rows)
    return tuple(rows)


def _external_mcp_tool_capability_from_schema(
    schema: AgentExternalMCPToolSchemaStatus,
    *,
    server: AgentExternalMCPServerStatus | None,
    allowed: bool,
    reason: str,
) -> AgentToolCapability:
    transport: ToolRuntimeTransport = "mcp_stdio"
    if server is not None and server.transport == "http":
        transport = "mcp_http"
    input_schema = _dict(schema.input_schema)
    input_keys = tuple(_dict(input_schema.get("properties")).keys())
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
        phases=schema.phases or (server.phases if server is not None else ()) or ("all",),
        risk_level=schema.risk_level,
        availability="unknown" if allowed else ("missing" if server and server.enabled else "internal"),
        callable=allowed,
        visible_to_llm=allowed,
        missing_reason=None if allowed else reason,
        repair_hint=reason or "Review and approve this external MCP tool schema before use.",
        requires_human_gate=schema.requires_human_gate,
        requires_policy_decision=schema.requires_policy_decision,
        requires_adapter=not allowed,
        requires_review=schema.review_status != "approved",
        input_keys=input_keys,
        output_parser="external_mcp_result_parser",
        retry_strategies=("refresh_mcp_tool_schema", "disable_external_connector", "switch_native_adapter"),
        notes=schema.notes or schema.description,
        usage_hint=(
            f"Approved external MCP tool from connector {schema.server_id}; call only inside the current role/phase envelope."
            if allowed
            else reason or "External MCP tool schema is present but not approved for Agent use."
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
        source="stage1_runner",
        tool_interface="native_adapter",
        transport="local_subprocess" if binary != "internal" else "in_process",
        execution_owner="control_plane",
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
                requires_policy_decision=tool.requires_policy_decision,
                requires_adapter=tool.requires_adapter,
                requires_review=tool.requires_review,
                input_keys=tuple(sorted(tool.input_schema.keys())),
                output_parser=tool.output_parser,
                retry_strategies=tool.retry_strategies,
                notes=tool.notes or "",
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
    if "nmap" in normalized or "rustscan" in normalized or "masscan" in normalized or "fscan" in normalized:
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
    return "Use through the native Tool Runtime when it matches the current phase and safety policy."


def _install_hint(binary: str) -> str | None:
    hints = {
        "subfinder": "Install ProjectDiscovery subfinder in Kali, then run subfinder -version.",
        "amass": "Install OWASP Amass, then run amass -version.",
        "httpx": "Install ProjectDiscovery httpx; if it conflicts with Python httpx, configure pd-httpx in the registry.",
        "pd-httpx": "Install ProjectDiscovery httpx and expose it as pd-httpx or adjust configs/tool-registry.yaml.",
        "tlsx": "Install ProjectDiscovery tlsx, then run tlsx -version.",
        "wafw00f": "Install wafw00f with apt or pipx, then run wafw00f --version.",
        "cdncheck": "Install ProjectDiscovery cdncheck, then run cdncheck -version.",
        "katana": "Install ProjectDiscovery katana, then run katana -version.",
        "nuclei": "Install ProjectDiscovery nuclei and templates, then run nuclei -version.",
        "naabu": "Install ProjectDiscovery naabu, then run naabu -version.",
        "nmap": "Install nmap from Kali apt, then run nmap --version.",
        "rustscan": "Install rustscan from Kali apt, Cargo, or a pinned upstream release, then run rustscan --version.",
        "fscan": "Install fscan from a reviewed upstream release or local Kali tools directory, ensure it is on PATH, then run fscan -h.",
        "masscan": "Install masscan from Kali apt and keep rates bounded by policy, then run masscan --version.",
        "msfconsole": "Install metasploit-framework and configure integrations.metasploit in configs/runtime.local.yaml.",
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
        "Prefer Tool Runtime discovery over memorized tool names: tool_search -> tool_detail -> tool_call.",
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


def _string_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return tuple(part.strip() for part in value.split() if part.strip())
    if isinstance(value, (list, tuple, set)):
        return tuple(str(item).strip() for item in value if str(item).strip())
    return (str(value).strip(),) if str(value).strip() else ()


def _agent_role_tuple(value: Any) -> tuple[AgentToolRole, ...]:
    roles: list[AgentToolRole] = []
    for item in _string_tuple(value):
        if item in {"supervisor", "web_asset_intelligence", "host_pentest"}:
            roles.append(item)  # type: ignore[arg-type]
    return tuple(roles)


def _external_mcp_missing_reason(
    server: AgentExternalMCPServerStatus,
    role_allowed: bool,
    phase_allowed: bool,
) -> str | None:
    if not server.enabled:
        return "external MCP server is configured but disabled"
    if server.availability == "invalid":
        if server.transport == "stdio" and not server.command:
            return "stdio MCP connector requires a command"
        if server.transport == "http" and not server.url:
            return "http MCP connector requires a url"
        return "external MCP connector configuration is invalid"
    if not role_allowed:
        return "external MCP connector is not allowed for this Agent role"
    if not phase_allowed:
        return "external MCP connector is not allowed for this phase"
    return None


def _external_mcp_tool_missing_reason(
    *,
    server: AgentExternalMCPServerStatus,
    schema: AgentExternalMCPToolSchemaStatus,
    connector_role_allowed: bool,
    connector_phase_allowed: bool,
    schema_role_allowed: bool,
    schema_phase_allowed: bool,
    connector_schema_allowed: bool,
) -> str:
    if not server.enabled:
        return "parent external MCP connector is disabled"
    if server.availability != "configured":
        return "parent external MCP connector is not valid/configured"
    if not server.expose_to_llm or server.schema_review_status != "approved":
        return "parent external MCP connector exposure gate is not approved"
    if schema.review_status != "approved":
        return "external MCP tool schema is not approved"
    if not schema.expose_to_llm:
        return "external MCP tool schema is not exposed to LLM"
    if not connector_schema_allowed:
        return "external MCP tool is not listed in the connector approved_tool_names allowlist"
    if not connector_role_allowed:
        return "parent external MCP connector is not allowed for this Agent role"
    if not connector_phase_allowed:
        return "parent external MCP connector is not allowed for this phase"
    if not schema_role_allowed:
        return "external MCP tool schema is not allowed for this Agent role"
    if not schema_phase_allowed:
        return "external MCP tool schema is not allowed for this phase"
    return "external MCP tool is outside the current safety policy"


def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _title(tool_id: str) -> str:
    return " ".join(part.capitalize() for part in tool_id.replace("-", "_").split("_") if part)
