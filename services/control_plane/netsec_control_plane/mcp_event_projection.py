"""MCP call and resource-event projections."""

from __future__ import annotations

from typing import Any

from .mcp_config import MCPConnectorDocument, MCPToolSchemaDocument
from .mcp_tool_call import (
    MCPExternalToolCallRequest,
    MCPExternalToolCallResponse,
    MCPResourceListRequest,
    MCPResourceListResponse,
    MCPResourceReadRequest,
    MCPResourceReadResponse,
)

def _external_mcp_call_requires_confirmation(
    connector: MCPConnectorDocument,
    _tool_schema: MCPToolSchemaDocument,
) -> bool:
    return connector.risk_level in {"medium", "high"}


def _external_mcp_tool_call_event_type(response: MCPExternalToolCallResponse) -> str:
    if response.status == "dry_run":
        return "external_mcp.tool_call_previewed"
    if response.status == "blocked":
        return "external_mcp.tool_call_blocked"
    if response.status == "failed":
        return "external_mcp.tool_call_failed"
    return "external_mcp.tool_call_completed"


def _external_mcp_tool_call_event_payload(
    response: MCPExternalToolCallResponse,
    request: MCPExternalToolCallRequest,
) -> dict[str, Any]:
    return {
        "schema_version": response.schema_version,
        "server_id": response.server_id,
        "tool_name": response.tool_name,
        "tool_id": response.tool_id,
        "status": response.status,
        "decision": response.decision,
        "callable": response.callable,
        "dry_run": response.dry_run,
        "confirmed": response.confirmed,
        "risk_mode": response.risk_mode.value
        if hasattr(response.risk_mode, "value")
        else str(response.risk_mode),
        "agent_role": response.agent_role,
        "current_phase": response.current_phase,
        "actor_id": request.actor_id,
        "reason": request.reason,
        "target_asset_ids": list(request.target_asset_ids),
        "host_run_id": request.host_run_id,
        "evidence_refs": list(request.evidence_refs),
        "argument_keys": sorted(str(key) for key in response.arguments.keys()),
        "arguments": response.arguments,
        "checks": [
            {
                "check_id": check.check_id,
                "status": check.status,
                "summary": check.summary,
                "remediation": check.remediation,
            }
            for check in response.checks[:8]
        ],
        "response_preview": response.response_preview[:2000],
        "error": response.error,
        "metrics": response.metrics,
    }


def _mcp_resources_list_event_type(response: MCPResourceListResponse) -> str:
    if response.status == "dry_run":
        return "agent_runtime.mcp_resources_previewed"
    if response.status == "blocked":
        return "agent_runtime.mcp_resources_blocked"
    if response.status == "failed":
        return "agent_runtime.mcp_resources_failed"
    return "agent_runtime.mcp_resources_listed"


def _mcp_resources_list_event_payload(
    response: MCPResourceListResponse,
    request: MCPResourceListRequest,
) -> dict[str, Any]:
    return {
        "schema_version": response.schema_version,
        "server_id": response.server_id,
        "status": response.status,
        "decision": response.decision,
        "callable": response.callable,
        "dry_run": response.dry_run,
        "actor_id": request.actor_id,
        "reason": request.reason,
        "agent_role": request.agent_role,
        "current_phase": request.current_phase,
        "target_asset_ids": list(request.target_asset_ids),
        "host_run_id": request.host_run_id,
        "resource_count": len(response.resources),
        "resource_uris": [
            str(item.get("uri") or "") for item in response.resources[:40]
        ],
        "checks": [
            {
                "check_id": check.check_id,
                "status": check.status,
                "summary": check.summary,
                "remediation": check.remediation,
            }
            for check in response.checks[:8]
        ],
        "error": response.error,
        "metrics": response.metrics,
    }


def _mcp_resource_read_event_type(response: MCPResourceReadResponse) -> str:
    if response.status == "dry_run":
        return "agent_runtime.mcp_resource_previewed"
    if response.status == "blocked":
        return "agent_runtime.mcp_resource_blocked"
    if response.status == "failed":
        return "agent_runtime.mcp_resource_failed"
    return "agent_runtime.mcp_resource_read"


def _mcp_resource_read_event_payload(
    response: MCPResourceReadResponse,
    request: MCPResourceReadRequest,
) -> dict[str, Any]:
    return {
        "schema_version": response.schema_version,
        "server_id": response.server_id,
        "resource_uri": response.resource_uri,
        "status": response.status,
        "decision": response.decision,
        "callable": response.callable,
        "dry_run": response.dry_run,
        "actor_id": request.actor_id,
        "reason": request.reason,
        "agent_role": request.agent_role,
        "current_phase": request.current_phase,
        "target_asset_ids": list(request.target_asset_ids),
        "host_run_id": request.host_run_id,
        "result_keys": sorted(str(key) for key in response.result.keys()),
        "response_preview": response.response_preview[:2000],
        "checks": [
            {
                "check_id": check.check_id,
                "status": check.status,
                "summary": check.summary,
                "remediation": check.remediation,
            }
            for check in response.checks[:8]
        ],
        "error": response.error,
        "metrics": response.metrics,
    }
