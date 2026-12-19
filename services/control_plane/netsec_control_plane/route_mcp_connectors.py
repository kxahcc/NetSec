from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from typing import Any, Literal
from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
    RiskMode,
    normalize_risk_mode,
)
from .mcp_config import (
    MCPConnectorConfigResponse,
    MCPConnectorMutationResponse,
    MCPConnectorUpdate,
    MCPConnectorValidationCheck,
    MCPToolSchemaImportRequest,
)
from .mcp_probe import (
    DEFAULT_MCP_PROTOCOL_VERSION,
    MCPConnectorProbeRequest,
    MCPConnectorProbeResponse,
    MCPProbeRuntimeError,
    mark_persisted_discovered_tools,
)
from .mcp_tool_call import (
    _compact_json,
    _redact_mapping,
    MCPExternalToolCallRequest,
    MCPExternalToolCallResponse,
    MCPResourceListRequest,
    MCPResourceListResponse,
    MCPResourceReadRequest,
    MCPResourceReadResponse,
    build_external_mcp_tool_call_response,
)
from .tool_capabilities import (
    build_agent_tool_catalog,
)
from .app_helpers import (
    _build_agent_context_response,
    _external_mcp_call_requires_confirmation,
    _external_mcp_tool_call_event_payload,
    _external_mcp_tool_call_event_type,
    _mcp_resource_read_event_payload,
    _mcp_resource_read_event_type,
    _mcp_resources_list_event_payload,
    _mcp_resources_list_event_type,
    _normalize_external_mcp_tool_arguments,
)
from .app_models import (
    AgentContextRequest,
)




def register_mcp_connectors_routes(
    app: Any,
    *,
    _snapshot_config_before_change: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_prober: Any,
    active_mcp_connector_store: Any,
    active_mcp_external_tool_caller: Any,
    active_mcp_resource_caller: Any,
    active_model_config_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
) -> None:
    @app.get("/mcp-connectors", response_model=MCPConnectorConfigResponse)
    def list_mcp_connectors() -> MCPConnectorConfigResponse:
        return active_mcp_connector_store.response()
    @app.put("/mcp-connectors/{server_id}", response_model=MCPConnectorMutationResponse)
    def upsert_mcp_connector(
        server_id: str,
        request: MCPConnectorUpdate,
    ) -> MCPConnectorMutationResponse:
        _snapshot_config_before_change()
        try:
            return active_mcp_connector_store.upsert(server_id, request)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
    @app.delete("/mcp-connectors/{server_id}", response_model=MCPConnectorMutationResponse)
    def delete_mcp_connector(
        server_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        reason: str = Query(default="delete external MCP connector", max_length=800),
    ) -> MCPConnectorMutationResponse:
        try:
            return active_mcp_connector_store.delete(server_id, actor_id=actor_id, reason=reason)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
    @app.post("/mcp-connectors/{server_id}:probe", response_model=MCPConnectorProbeResponse)
    def probe_mcp_connector(
        server_id: str,
        request: MCPConnectorProbeRequest,
    ) -> MCPConnectorProbeResponse:
        try:
            connector = active_mcp_connector_store.get_connector_document(server_id)
            existing_tool_schemas = active_mcp_connector_store.list_tool_schema_documents(server_id)
            probe = active_mcp_connector_prober.probe(
                connector,
                request,
                existing_tool_schemas=existing_tool_schemas,
            )
            if probe.status != "ok" or not request.persist_discovered_tools:
                return probe

            persisted_catalog: list[tuple[str, MCPToolSchemaImportRequest]] = []
            imported_tool_names: list[str] = []
            for discovered in probe.discovered_tools:
                if discovered.import_status == "invalid":
                    continue
                persisted_catalog.append((
                    discovered.tool_name,
                    MCPToolSchemaImportRequest(
                        title=discovered.title or discovered.tool_name,
                        description=discovered.description,
                        input_schema=discovered.input_schema,
                        output_schema=discovered.output_schema,
                        notes=(
                            "Discovered by read-only MCP initialize/tools-list probe. "
                            f"Schema hash {discovered.schema_hash}. Trust inherits from the parent MCP server."
                        ),
                        actor_id=request.actor_id,
                        reason=request.reason,
                    ),
                ))
                if discovered.import_status in {"new", "existing_changed"}:
                    imported_tool_names.append(discovered.tool_name)
            connector_config = active_mcp_connector_store.replace_tool_catalog(
                server_id,
                tuple(persisted_catalog),
                actor_id=request.actor_id,
            )
            return mark_persisted_discovered_tools(
                probe,
                imported_tool_names,
                removed_tool_count=len(
                    {tool.tool_name for tool in existing_tool_schemas}
                    - {tool.tool_name for tool in connector_config.tool_schemas if tool.server_id == server_id}
                ),
                connector_config=connector_config,
            )
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
    @app.post(
        "/engagements/{engagement_id}/mcp-connectors/{server_id}/tools/{tool_name}:call",
        response_model=MCPExternalToolCallResponse,
    )
    def call_external_mcp_tool(
        engagement_id: str,
        server_id: str,
        tool_name: str,
        request: MCPExternalToolCallRequest,
    ) -> MCPExternalToolCallResponse:
        active_store.get_engagement(engagement_id)
        try:
            connector = active_mcp_connector_store.get_connector_document(server_id)
            tool_schema = next(
                (
                    item
                    for item in active_mcp_connector_store.list_tool_schema_documents(server_id)
                    if item.tool_name == tool_name
                ),
                None,
            )
            if tool_schema is None:
                raise ValueError(f"external MCP tool schema {server_id}/{tool_name} does not exist")
            agent_context = _build_agent_context_response(
                engagement_id,
                AgentContextRequest(
                    agent_role=request.agent_role,
                    asset_ids=request.target_asset_ids,
                    host_run_id=request.host_run_id,
                    explicit_goal=request.reason,
                    max_knowledge_hits=1,
                    include_untrusted_knowledge=True,
                    include_expired_knowledge=False,
                ),
                store=active_store,
                model_config_store=active_model_config_store,
                skill_registry=active_skill_registry,
                knowledge_registry=active_knowledge_registry,
                knowledge_sql_store=active_knowledge_sql_store,
                knowledge_embedding_provider=active_knowledge_embedding_provider,
                knowledge_catalog_store=active_knowledge_catalog_store,
                tools_path=active_settings.tools_path,
                mcp_servers_path=active_mcp_connector_store.catalog_path(),
            )
            current_phase = request.current_phase or agent_context.current_phase
            catalog = build_agent_tool_catalog(
                agent_role=request.agent_role,
                current_phase=current_phase,
                tools_path=active_settings.tools_path,
                mcp_servers_path=active_mcp_connector_store.catalog_path(),
                allowed_tool_groups=("external_mcp",),
                blocked_tool_groups=(),
                max_tools=300,
                include_hidden=False,
                include_unregistered=False,
            )
            tool_id = f"external_mcp:{connector.server_id}:{tool_schema.tool_name}"
            resolved_tool = next((item for item in catalog.external_mcp_tools if item.tool_id == tool_id), None)
            checks: list[MCPConnectorValidationCheck] = [
                MCPConnectorValidationCheck(
                    check_id="external_mcp_explicit_channel",
                    status="ok",
                    summary=(
                        "External MCP call uses the approved server channel, not the native Kali Tool Runtime."
                    ),
                    remediation="Use local native adapters for Kali shell/files/search/scanners; reserve MCP for external services.",
                )
            ]
            callable_allowed = bool(resolved_tool and resolved_tool.callable)
            request_risk_mode = normalize_risk_mode(request.risk_mode)
            if not callable_allowed:
                checks.append(
                    MCPConnectorValidationCheck(
                        check_id="external_mcp_catalog_gate",
                        status="blocked",
                        summary=(
                            resolved_tool.missing_reason
                            if resolved_tool and resolved_tool.missing_reason
                            else "External MCP tool is not callable because its parent server is not approved and enabled."
                        ),
                        remediation=(
                            resolved_tool.repair_hint
                            if resolved_tool and resolved_tool.repair_hint
                            else "Probe the MCP server, review its published catalog, then approve and enable the server."
                        ),
                    )
                )
                response = build_external_mcp_tool_call_response(
                    engagement_id=engagement_id,
                    connector=connector,
                    tool_schema=tool_schema,
                    request=request,
                    current_phase=current_phase,
                    callable_allowed=False,
                    resolved_tool=resolved_tool.model_dump(mode="json") if resolved_tool else None,
                    checks=tuple(checks),
                    blocked_decision="block",
                    blocked_error="external MCP tool failed catalog gate",
                )
            elif (
                not request.dry_run
                and _external_mcp_call_requires_confirmation(connector, tool_schema)
                and request_risk_mode is RiskMode.SAFE_MODE
            ):
                checks.append(
                    MCPConnectorValidationCheck(
                        check_id="external_mcp_risk_mode",
                        status="blocked",
                        summary="Current risk mode is safe_mode; this external MCP tool is high-risk or requires policy review.",
                        remediation="Switch the mission to manual_review for an ActionRequest gate or open_mode for autonomous scoped execution.",
                    )
                )
                response = build_external_mcp_tool_call_response(
                    engagement_id=engagement_id,
                    connector=connector,
                    tool_schema=tool_schema,
                    request=request,
                    current_phase=current_phase,
                    callable_allowed=True,
                    resolved_tool=resolved_tool.model_dump(mode="json"),
                    checks=tuple(checks),
                    blocked_decision="block",
                    blocked_error="external MCP tool is blocked by safe_mode",
                )
            elif (
                not request.dry_run
                and _external_mcp_call_requires_confirmation(connector, tool_schema)
                and request_risk_mode is RiskMode.MANUAL_REVIEW
                and not request.confirmed
            ):
                checks.append(
                    MCPConnectorValidationCheck(
                        check_id="external_mcp_human_gate",
                        status="blocked",
                        summary="External MCP tool requires an ActionRequest approval before tools/call.",
                        remediation="Set confirmed=true after reviewing connector, tool schema, arguments, and external side effects.",
                    )
                )
                response = build_external_mcp_tool_call_response(
                    engagement_id=engagement_id,
                    connector=connector,
                    tool_schema=tool_schema,
                    request=request,
                    current_phase=current_phase,
                    callable_allowed=True,
                    resolved_tool=resolved_tool.model_dump(mode="json"),
                    checks=tuple(checks),
                    blocked_decision="needs_user_gate",
                    blocked_error="external MCP tool requires confirmation",
                )
            elif request.dry_run:
                checks.append(
                    MCPConnectorValidationCheck(
                        check_id="external_mcp_dry_run",
                        status="ok",
                        summary="Dry-run completed; no external MCP tools/call was sent.",
                        remediation="Set dry_run=false only after reviewing arguments and external side effects.",
                    )
                )
                response = build_external_mcp_tool_call_response(
                    engagement_id=engagement_id,
                    connector=connector,
                    tool_schema=tool_schema,
                    request=request,
                    current_phase=current_phase,
                    callable_allowed=True,
                    resolved_tool=resolved_tool.model_dump(mode="json"),
                    checks=tuple(checks),
                )
            else:
                argument_error, normalized_arguments = _normalize_external_mcp_tool_arguments(
                    tool_schema, request.arguments
                )
                if argument_error:
                    checks.append(
                        MCPConnectorValidationCheck(
                            check_id="external_mcp_argument_contract",
                            status="blocked",
                            summary=argument_error,
                            remediation="Fix tool arguments before retrying; use the schema parameter names from the example.",
                        )
                    )
                    response = build_external_mcp_tool_call_response(
                        engagement_id=engagement_id,
                        connector=connector,
                        tool_schema=tool_schema,
                        request=request,
                        current_phase=current_phase,
                        callable_allowed=True,
                        resolved_tool=resolved_tool.model_dump(mode="json"),
                        checks=tuple(checks),
                        blocked_decision="block",
                        blocked_error=argument_error,
                    )
                else:
                    call_request = request.model_copy(update={"arguments": normalized_arguments})
                    transport_result = active_mcp_external_tool_caller.call(connector, tool_schema, call_request)
                    response = build_external_mcp_tool_call_response(
                        engagement_id=engagement_id,
                        connector=connector,
                        tool_schema=tool_schema,
                        request=call_request,
                        current_phase=current_phase,
                        callable_allowed=True,
                        resolved_tool=resolved_tool.model_dump(mode="json"),
                        checks=tuple(checks),
                        transport_result=transport_result,
                    )
            event = emit_control_plane_event(active_store,
                engagement_id,
                event_type=_external_mcp_tool_call_event_type(response),
                actor=request.actor_id,
                run_id=request.host_run_id,
                payload=_external_mcp_tool_call_event_payload(response, request),
            )
            return response.model_copy(update={"event": event.model_dump(mode="json")})
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
    def _list_external_mcp_resources_impl(
        engagement_id: str,
        server_id: str,
        request: MCPResourceListRequest,
        *,
        record_event: bool,
    ) -> MCPResourceListResponse:
        active_store.get_engagement(engagement_id)
        try:
            connector = active_mcp_connector_store.get_connector_document(server_id)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        connector_response = active_mcp_connector_store.response()
        status = next(
            (item for item in connector_response.connectors if item.server_id == server_id),
            None,
        )
        checks: list[MCPConnectorValidationCheck] = [
            MCPConnectorValidationCheck(
                check_id="external_mcp_explicit_channel",
                status="ok",
                summary="External MCP resource listing uses the approved server channel, not the native Kali Tool Runtime.",
                remediation="Use local native adapters for Kali shell/files/search/scanners; reserve MCP for external services.",
            )
        ]
        callable_allowed = bool(
            status is not None
            and status.availability == "configured"
            and status.approval_status == "approved"
        )
        if not callable_allowed:
            checks.append(
                MCPConnectorValidationCheck(
                    check_id="external_mcp_catalog_gate",
                    status="blocked",
                    summary=(
                        "MCP connector is not approved and enabled; its resources are not callable."
                        if status is None
                        else f"MCP connector availability is {status.availability} ({status.approval_status})."
                    ),
                    remediation="Probe the MCP server, review its published catalog, then approve and enable the server.",
                )
            )
            response = MCPResourceListResponse(
                engagement_id=engagement_id,
                server_id=server_id,
                status="blocked",
                decision="block",
                callable=False,
                dry_run=request.dry_run,
                checks=tuple(checks),
                error="MCP connector failed catalog gate",
                metrics={"check_count": len(checks), "blocked_count": 1, "warning_count": 0},
            )
        elif request.dry_run:
            checks.append(
                MCPConnectorValidationCheck(
                    check_id="external_mcp_dry_run",
                    status="ok",
                    summary="Dry-run completed; no external MCP resources/list was sent.",
                    remediation="Set dry_run=false only after reviewing connector approval and read-only semantics.",
                )
            )
            response = MCPResourceListResponse(
                engagement_id=engagement_id,
                server_id=server_id,
                status="dry_run",
                decision="dry_run",
                callable=True,
                dry_run=True,
                checks=tuple(checks),
                metrics={"check_count": len(checks), "blocked_count": 0, "warning_count": 0},
            )
        else:
            try:
                resources = active_mcp_resource_caller.list_resources(
                    connector,
                    timeout_seconds=request.timeout_seconds,
                    protocol_version=request.protocol_version,
                )
            except MCPProbeRuntimeError as exc:
                checks.append(
                    MCPConnectorValidationCheck(
                        check_id=exc.check_id,
                        status="warn",
                        summary=exc.summary,
                        remediation=exc.remediation,
                    )
                )
                response = MCPResourceListResponse(
                    engagement_id=engagement_id,
                    server_id=server_id,
                    status="failed",
                    decision="allow" if callable_allowed else "block",
                    callable=callable_allowed,
                    dry_run=False,
                    checks=tuple(checks),
                    error=exc.summary,
                    metrics={"check_count": len(checks), "blocked_count": 0, "warning_count": 1},
                )
            else:
                checks.append(
                    MCPConnectorValidationCheck(
                        check_id="external_mcp_resources_list",
                        status="ok",
                        summary=f"External MCP resources/list returned {len(resources)} resource(s).",
                        remediation="Use the returned resource URIs through resources:read or netsec://mcp resource_read.",
                    )
                )
                response = MCPResourceListResponse(
                    engagement_id=engagement_id,
                    server_id=server_id,
                    status="listed",
                    decision="allow",
                    callable=True,
                    dry_run=False,
                    resources=tuple(_redact_mapping(item) for item in resources[: request.max_resources]),
                    checks=tuple(checks),
                    metrics={
                        "check_count": len(checks),
                        "blocked_count": 0,
                        "warning_count": 0,
                        "resource_count": len(resources),
                        "returned_count": min(len(resources), request.max_resources),
                    },
                )
        event = None
        if record_event:
            event = emit_control_plane_event(active_store,
                engagement_id,
                event_type=_mcp_resources_list_event_type(response),
                actor=request.actor_id,
                run_id=request.host_run_id,
                payload=_mcp_resources_list_event_payload(response, request),
            )
        return response.model_copy(
            update={"event": event.model_dump(mode="json") if event else None}
        )

    @app.get(
        "/engagements/{engagement_id}/mcp-connectors/{server_id}/resources",
        response_model=MCPResourceListResponse,
    )
    def list_external_mcp_resources(
        engagement_id: str,
        server_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        timeout_seconds: float = Query(default=30.0, ge=1.0, le=120.0),
        protocol_version: str = Query(default=DEFAULT_MCP_PROTOCOL_VERSION, min_length=1, max_length=80),
        dry_run: bool = Query(default=True),
        max_resources: int = Query(default=200, ge=1, le=1000),
        agent_role: Literal["supervisor", "web_asset_intelligence", "host_pentest"] = "supervisor",
        current_phase: str | None = Query(default=None, max_length=160),
        reason: str = Query(default="operator requested MCP resource catalog", max_length=800),
    ) -> MCPResourceListResponse:
        return _list_external_mcp_resources_impl(
            engagement_id,
            server_id,
            MCPResourceListRequest(
                agent_role=agent_role,
                current_phase=current_phase,
                actor_id=actor_id,
                reason=reason,
                timeout_seconds=timeout_seconds,
                protocol_version=protocol_version,
                dry_run=dry_run,
                max_resources=max_resources,
            ),
            record_event=False,
        )

    @app.post(
        "/engagements/{engagement_id}/mcp-connectors/{server_id}/resources:list",
        response_model=MCPResourceListResponse,
    )
    def list_external_mcp_resources_for_audit(
        engagement_id: str,
        server_id: str,
        request: MCPResourceListRequest,
    ) -> MCPResourceListResponse:
        return _list_external_mcp_resources_impl(
            engagement_id,
            server_id,
            request,
            record_event=True,
        )
    @app.post(
        "/engagements/{engagement_id}/mcp-connectors/{server_id}/resources:read",
        response_model=MCPResourceReadResponse,
    )
    def read_external_mcp_resource(
        engagement_id: str,
        server_id: str,
        request: MCPResourceReadRequest,
    ) -> MCPResourceReadResponse:
        active_store.get_engagement(engagement_id)
        try:
            connector = active_mcp_connector_store.get_connector_document(server_id)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        connector_response = active_mcp_connector_store.response()
        status = next(
            (item for item in connector_response.connectors if item.server_id == server_id),
            None,
        )
        checks: list[MCPConnectorValidationCheck] = [
            MCPConnectorValidationCheck(
                check_id="external_mcp_explicit_channel",
                status="ok",
                summary="External MCP resource read uses the approved server channel, not the native Kali Tool Runtime.",
                remediation="Use local native adapters for Kali shell/files/search/scanners; reserve MCP for external services.",
            )
        ]
        callable_allowed = bool(
            status is not None
            and status.availability == "configured"
            and status.approval_status == "approved"
        )
        if not callable_allowed:
            checks.append(
                MCPConnectorValidationCheck(
                    check_id="external_mcp_catalog_gate",
                    status="blocked",
                    summary=(
                        "MCP connector is not approved and enabled; its resources are not callable."
                        if status is None
                        else f"MCP connector availability is {status.availability} ({status.approval_status})."
                    ),
                    remediation="Probe the MCP server, review its published catalog, then approve and enable the server.",
                )
            )
            response = MCPResourceReadResponse(
                engagement_id=engagement_id,
                server_id=server_id,
                resource_uri=request.resource_uri,
                status="blocked",
                decision="block",
                callable=False,
                dry_run=request.dry_run,
                checks=tuple(checks),
                error="MCP connector failed catalog gate",
                metrics={"check_count": len(checks), "blocked_count": 1, "warning_count": 0},
            )
        elif request.dry_run:
            checks.append(
                MCPConnectorValidationCheck(
                    check_id="external_mcp_dry_run",
                    status="ok",
                    summary="Dry-run completed; no external MCP resources/read was sent.",
                    remediation="Set dry_run=false only after reviewing connector approval and read-only semantics.",
                )
            )
            response = MCPResourceReadResponse(
                engagement_id=engagement_id,
                server_id=server_id,
                resource_uri=request.resource_uri,
                status="dry_run",
                decision="dry_run",
                callable=True,
                dry_run=True,
                checks=tuple(checks),
                metrics={"check_count": len(checks), "blocked_count": 0, "warning_count": 0},
            )
        else:
            try:
                result = active_mcp_resource_caller.read_resource(
                    connector,
                    request.resource_uri,
                    timeout_seconds=request.timeout_seconds,
                    protocol_version=request.protocol_version,
                    max_chars=request.max_chars,
                )
            except MCPProbeRuntimeError as exc:
                checks.append(
                    MCPConnectorValidationCheck(
                        check_id=exc.check_id,
                        status="warn",
                        summary=exc.summary,
                        remediation=exc.remediation,
                    )
                )
                response = MCPResourceReadResponse(
                    engagement_id=engagement_id,
                    server_id=server_id,
                    resource_uri=request.resource_uri,
                    status="failed",
                    decision="allow" if callable_allowed else "block",
                    callable=callable_allowed,
                    dry_run=False,
                    checks=tuple(checks),
                    error=exc.summary,
                    metrics={"check_count": len(checks), "blocked_count": 0, "warning_count": 1},
                )
            else:
                checks.append(
                    MCPConnectorValidationCheck(
                        check_id="external_mcp_resource_read",
                        status="ok",
                        summary=(
                            f"External MCP resources/read returned {result.get('resource_count', 1)} content row(s)."
                        ),
                        remediation="Inspect the returned content and bind any useful observation to evidence.",
                    )
                )
                redacted_result = _redact_mapping(result) if request.redact_response else result
                response_preview = _compact_json(redacted_result, limit=request.max_chars)
                response = MCPResourceReadResponse(
                    engagement_id=engagement_id,
                    server_id=server_id,
                    resource_uri=request.resource_uri,
                    status="read",
                    decision="allow",
                    callable=True,
                    dry_run=False,
                    result=redacted_result,
                    response_preview=response_preview,
                    checks=tuple(checks),
                    metrics={
                        "check_count": len(checks),
                        "blocked_count": 0,
                        "warning_count": 0,
                        "content_chars": len(str(redacted_result.get("content") or "")),
                        "truncated": bool(redacted_result.get("truncated")),
                    },
                )
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type=_mcp_resource_read_event_type(response),
            actor=request.actor_id,
            run_id=request.host_run_id,
            payload=_mcp_resource_read_event_payload(response, request),
        )
        return response.model_copy(update={"event": event.model_dump(mode="json")})
