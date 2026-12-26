"""Reusable MCP connector operations shared by HTTP routes and the CLI."""

from __future__ import annotations

from typing import Any

from .mcp_config import MCPToolSchemaImportRequest
from .mcp_probe import (
    MCPConnectorProbeRequest,
    MCPConnectorProbeResponse,
    mark_persisted_discovered_tools,
)


def probe_mcp_connector(
    *,
    store: Any,
    prober: Any,
    server_id: str,
    request: MCPConnectorProbeRequest,
) -> MCPConnectorProbeResponse:
    connector = store.get_connector_document(server_id)
    existing_tool_schemas = store.list_tool_schema_documents(server_id)
    probe = prober.probe(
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
    connector_config = store.replace_tool_catalog(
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


__all__ = ["probe_mcp_connector"]
