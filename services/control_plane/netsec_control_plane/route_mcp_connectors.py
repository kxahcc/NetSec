"""Global external MCP connector configuration and read-only probe routes."""

from __future__ import annotations

from typing import Any

from fastapi import Query

from .control_plane_errors import ControlPlaneContractError
from .mcp_config import (
    MCPConnectorConfigResponse,
    MCPConnectorMutationResponse,
    MCPConnectorUpdate,
)
from .mcp_operations import probe_mcp_connector as run_mcp_connector_probe
from .mcp_probe import (
    MCPConnectorProbeRequest,
    MCPConnectorProbeResponse,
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
            return run_mcp_connector_probe(
                store=active_mcp_connector_store,
                prober=active_mcp_connector_prober,
                server_id=server_id,
                request=request,
            )
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc
