"""Global external MCP connector configuration and read-only probe routes."""

from __future__ import annotations

from typing import Any

from fastapi import Query

from .control_plane_errors import ControlPlaneContractError
from .mcp_config import (
    MCPConnectorConfigResponse,
    MCPConnectorMutationResponse,
    MCPConnectorUpdate,
    MCPToolSchemaImportRequest,
)
from .mcp_probe import (
    MCPConnectorProbeRequest,
    MCPConnectorProbeResponse,
    mark_persisted_discovered_tools,
)


def register_mcp_connectors_routes(
    app: Any,
    *,
    _snapshot_config_before_change: Any,
    active_mcp_connector_prober: Any,
    active_mcp_connector_store: Any,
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
            raise ControlPlaneContractError(str(exc)) from exc

    @app.delete(
        "/mcp-connectors/{server_id}",
        response_model=MCPConnectorMutationResponse,
    )
    def delete_mcp_connector(
        server_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        reason: str = Query(default="delete external MCP connector", max_length=800),
    ) -> MCPConnectorMutationResponse:
        _snapshot_config_before_change()
        try:
            return active_mcp_connector_store.delete(
                server_id,
                actor_id=actor_id,
                reason=reason,
            )
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc

    @app.post(
        "/mcp-connectors/{server_id}:probe",
        response_model=MCPConnectorProbeResponse,
    )
    def probe_mcp_connector(
        server_id: str,
        request: MCPConnectorProbeRequest,
    ) -> MCPConnectorProbeResponse:
        try:
            connector = active_mcp_connector_store.get_connector_document(server_id)
            existing_tool_schemas = active_mcp_connector_store.list_tool_schema_documents(
                server_id
            )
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
                persisted_catalog.append(
                    (
                        discovered.tool_name,
                        MCPToolSchemaImportRequest(
                            title=discovered.title or discovered.tool_name,
                            description=discovered.description,
                            input_schema=discovered.input_schema,
                            output_schema=discovered.output_schema,
                            annotations=discovered.annotations,
                            notes=(
                                "Discovered by read-only MCP initialize/tools-list probe. "
                                f"Schema hash {discovered.schema_hash}. Trust inherits from the parent MCP server."
                            ),
                            actor_id=request.actor_id,
                            reason=request.reason,
                        ),
                    )
                )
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
                    - {
                        tool.tool_name
                        for tool in connector_config.tool_schemas
                        if tool.server_id == server_id
                    }
                ),
                connector_config=connector_config,
            )
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc
