from __future__ import annotations

import json
import queue
import subprocess
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator
from netsec_v2_contracts import RiskMode

from .mcp_config import MCPConnectorDocument, MCPConnectorValidationCheck, MCPToolSchemaDocument
from .mcp_probe import (
    DEFAULT_MCP_PROTOCOL_VERSION,
    MCPProbeRuntimeError,
    _initialize_params,
    _jsonrpc_notification,
    _jsonrpc_request,
    _post_jsonrpc_exchange,
    _resolve_stdio_command,
    _send_stdio_message,
    _start_line_reader,
    _terminate_process,
    _wait_jsonrpc_result,
)

MCP_EXTERNAL_TOOL_CALL_SCHEMA_VERSION = "netsec.external_mcp_tool_call/1"
MCP_RESOURCE_LIST_SCHEMA_VERSION = "netsec.mcp_resources_list/1"
MCP_RESOURCE_READ_SCHEMA_VERSION = "netsec.mcp_resource_read/1"

ExternalMCPToolCallStatus = Literal["dry_run", "called", "blocked", "failed"]
ExternalMCPToolCallDecision = Literal["allow", "needs_user_gate", "block", "dry_run"]
MCPResourceListStatus = Literal["dry_run", "listed", "blocked", "failed"]
MCPResourceReadStatus = Literal["dry_run", "read", "blocked", "failed"]


class MCPExternalToolCallRequest(BaseModel):
    """Operator/Agent request to call an approved external MCP tool.

    This is deliberately separate from native Kali Tool Runtime execution.
    External MCP calls are allowed only after the parent server approval gate
    and remain auditable engagement events.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_role: Literal["supervisor", "web_asset_intelligence", "host_pentest"] = "supervisor"
    current_phase: str | None = Field(default=None, max_length=160)
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = Field(default=None, max_length=180)
    arguments: dict[str, Any] = Field(default_factory=dict)
    dry_run: bool = True
    confirmed: bool = False
    risk_mode: RiskMode = RiskMode.MANUAL_REVIEW
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="operator requested external MCP tool call", max_length=800)
    timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)
    protocol_version: str = Field(default=DEFAULT_MCP_PROTOCOL_VERSION, min_length=1, max_length=80)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    redact_response: bool = True
    max_response_chars: int = Field(default=4000, ge=400, le=20000)

    @field_validator("target_asset_ids", "evidence_refs", mode="before")
    @classmethod
    def _coerce_tuple(cls, value: object) -> tuple[str, ...]:
        if value in (None, ""):
            return ()
        if isinstance(value, str):
            return (value.strip(),) if value.strip() else ()
        if isinstance(value, (list, tuple, set)):
            return tuple(str(item).strip() for item in value if str(item).strip())
        raise ValueError("expected a string list")

    @field_validator("arguments", mode="before")
    @classmethod
    def _coerce_arguments(cls, value: object) -> dict[str, Any]:
        if value in (None, ""):
            return {}
        if isinstance(value, dict):
            return dict(value)
        raise ValueError("arguments must be a JSON object")


class MCPExternalToolTransportResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["called", "failed"]
    result: dict[str, Any] = Field(default_factory=dict)
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)
    error: str = ""
    duration_ms: int = 0


class MCPExternalToolCallResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.external_mcp_tool_call/1"] = MCP_EXTERNAL_TOOL_CALL_SCHEMA_VERSION
    engagement_id: str
    server_id: str
    tool_name: str
    tool_id: str
    status: ExternalMCPToolCallStatus
    decision: ExternalMCPToolCallDecision
    callable: bool = False
    dry_run: bool = True
    confirmed: bool = False
    risk_mode: RiskMode = RiskMode.MANUAL_REVIEW
    agent_role: Literal["supervisor", "web_asset_intelligence", "host_pentest"] = "supervisor"
    current_phase: str = ""
    arguments: dict[str, Any] = Field(default_factory=dict)
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)
    resolved_tool: dict[str, Any] | None = None
    result: dict[str, Any] = Field(default_factory=dict)
    response_preview: str = ""
    event: dict[str, Any] | None = None
    error: str = ""
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)


class MCPResourceListRequest(BaseModel):
    """Operator/Agent request to list approved MCP server resources."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_role: Literal["supervisor", "web_asset_intelligence", "host_pentest"] = "supervisor"
    current_phase: str | None = Field(default=None, max_length=160)
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = Field(default=None, max_length=180)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="operator requested MCP resource catalog", max_length=800)
    timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)
    protocol_version: str = Field(default=DEFAULT_MCP_PROTOCOL_VERSION, min_length=1, max_length=80)
    dry_run: bool = True
    max_resources: int = Field(default=200, ge=1, le=1000)

    @field_validator("target_asset_ids", mode="before")
    @classmethod
    def _coerce_asset_ids(cls, value: object) -> tuple[str, ...]:
        if value in (None, ""):
            return ()
        if isinstance(value, str):
            return (value.strip(),) if value.strip() else ()
        if isinstance(value, (list, tuple, set)):
            return tuple(str(item).strip() for item in value if str(item).strip())
        raise ValueError("expected a string list")


class MCPResourceReadRequest(BaseModel):
    """Operator/Agent request to read one approved MCP resource."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_role: Literal["supervisor", "web_asset_intelligence", "host_pentest"] = "supervisor"
    current_phase: str | None = Field(default=None, max_length=160)
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = Field(default=None, max_length=180)
    resource_uri: str = Field(min_length=1, max_length=2000)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="operator requested MCP resource read", max_length=800)
    timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)
    protocol_version: str = Field(default=DEFAULT_MCP_PROTOCOL_VERSION, min_length=1, max_length=80)
    dry_run: bool = True
    max_chars: int = Field(default=4000, ge=400, le=20000)
    redact_response: bool = True

    @field_validator("target_asset_ids", mode="before")
    @classmethod
    def _coerce_asset_ids(cls, value: object) -> tuple[str, ...]:
        if value in (None, ""):
            return ()
        if isinstance(value, str):
            return (value.strip(),) if value.strip() else ()
        if isinstance(value, (list, tuple, set)):
            return tuple(str(item).strip() for item in value if str(item).strip())
        raise ValueError("expected a string list")


class MCPResourceListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.mcp_resources_list/1"] = MCP_RESOURCE_LIST_SCHEMA_VERSION
    engagement_id: str
    server_id: str
    status: MCPResourceListStatus
    decision: Literal["allow", "block", "dry_run"]
    callable: bool = False
    dry_run: bool = True
    resources: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)
    error: str = ""
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)
    event: dict[str, Any] | None = None


class MCPResourceReadResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.mcp_resource_read/1"] = MCP_RESOURCE_READ_SCHEMA_VERSION
    engagement_id: str
    server_id: str
    resource_uri: str
    status: MCPResourceReadStatus
    decision: Literal["allow", "block", "dry_run"]
    callable: bool = False
    dry_run: bool = True
    result: dict[str, Any] = Field(default_factory=dict)
    response_preview: str = ""
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)
    error: str = ""
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)
    event: dict[str, Any] | None = None


class MCPExternalToolCaller(Protocol):
    def call(
        self,
        connector: MCPConnectorDocument,
        tool_schema: MCPToolSchemaDocument,
        request: MCPExternalToolCallRequest,
    ) -> MCPExternalToolTransportResult:
        ...


class MCPResourceCaller(Protocol):
    """MCP resources/list + resources/read for approved connectors (G34)."""

    def list_resources(
        self,
        connector: MCPConnectorDocument,
        *,
        timeout_seconds: float,
        protocol_version: str,
    ) -> tuple[dict[str, Any], ...]:
        ...

    def read_resource(
        self,
        connector: MCPConnectorDocument,
        resource_uri: str,
        *,
        timeout_seconds: float,
        protocol_version: str,
        max_chars: int,
    ) -> dict[str, Any]:
        ...


class DefaultMCPExternalToolCaller:
    """Real external MCP tools/call transport for approved connector tools."""

    def call(
        self,
        connector: MCPConnectorDocument,
        tool_schema: MCPToolSchemaDocument,
        request: MCPExternalToolCallRequest,
    ) -> MCPExternalToolTransportResult:
        import time

        started = time.monotonic()
        try:
            if connector.transport == "stdio":
                result = _call_stdio_tool(connector, tool_schema, request)
            else:
                result = _call_http_tool(connector, tool_schema, request)
            is_error = bool(result.get("isError", False))
            return MCPExternalToolTransportResult(
                status="failed" if is_error else "called",
                result=result,
                checks=(
                    MCPConnectorValidationCheck(
                        check_id="external_mcp_tools_call",
                        status="warn" if is_error else "ok",
                        summary=(
                            "External MCP tool returned isError=true."
                            if is_error
                            else "External MCP tool call completed through approved connector."
                        ),
                        remediation="Inspect external MCP result and retry only with changed arguments or after connector repair.",
                    ),
                ),
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        except MCPProbeRuntimeError as exc:
            return MCPExternalToolTransportResult(
                status="failed",
                error=exc.summary,
                checks=(
                    MCPConnectorValidationCheck(
                        check_id=exc.check_id,
                        status="blocked" if exc.blocked else "warn",
                        summary=exc.summary,
                        remediation=exc.remediation,
                    ),
                ),
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        except Exception as exc:
            return MCPExternalToolTransportResult(
                status="failed",
                error=str(exc),
                checks=(
                    MCPConnectorValidationCheck(
                        check_id="external_mcp_call_exception",
                        status="blocked",
                        summary=f"External MCP tool call failed: {exc}",
                        remediation="Verify connector transport, server health, tool name, and reviewed input schema.",
                    ),
                ),
                duration_ms=int((time.monotonic() - started) * 1000),
            )


class DefaultMCPResourceCaller:
    """resources/list + resources/read transport for approved connectors."""

    def list_resources(
        self,
        connector: MCPConnectorDocument,
        *,
        timeout_seconds: float,
        protocol_version: str,
    ) -> tuple[dict[str, Any], ...]:
        request = MCPExternalToolCallRequest(
            actor_id="agent_worker",
            timeout_seconds=timeout_seconds,
            protocol_version=protocol_version,
        )
        result = (
            _call_stdio_jsonrpc(connector, request, "resources/list", {})
            if connector.transport == "stdio"
            else _call_http_jsonrpc(connector, request, "resources/list", {})
        )
        resources = result.get("resources") if isinstance(result, dict) else None
        return tuple(item for item in (resources or ()) if isinstance(item, dict))

    def read_resource(
        self,
        connector: MCPConnectorDocument,
        resource_uri: str,
        *,
        timeout_seconds: float,
        protocol_version: str,
        max_chars: int,
    ) -> dict[str, Any]:
        request = MCPExternalToolCallRequest(
            actor_id="agent_worker",
            timeout_seconds=timeout_seconds,
            protocol_version=protocol_version,
        )
        result = (
            _call_stdio_jsonrpc(connector, request, "resources/read", {"uri": resource_uri})
            if connector.transport == "stdio"
            else _call_http_jsonrpc(connector, request, "resources/read", {"uri": resource_uri})
        )
        rows = [item for item in (result.get("contents") or ()) if isinstance(item, dict)]
        text = ""
        mime_type = "text/plain"
        for row in rows[:1]:
            text = str(row.get("text") or row.get("blob") or "")
            mime_type = str(row.get("mimeType") or "text/plain")
        return {
            "uri": resource_uri,
            "mime_type": mime_type,
            "content": text[:max_chars],
            "truncated": len(text) > max_chars,
            "resource_count": len(rows),
        }


def _call_stdio_jsonrpc(
    connector: MCPConnectorDocument,
    request: MCPExternalToolCallRequest,
    method: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Run one JSON-RPC method over a stdio MCP server (shared with tools)."""

    if not connector.command:
        raise MCPProbeRuntimeError(
            "stdio MCP connector has no command configured.",
            check_id="stdio_command",
            remediation="Set a reviewed stdio command before calling this external MCP connector.",
            blocked=True,
        )
    stderr_lines: queue.Queue[str] = queue.Queue()
    stdout_lines: queue.Queue[str] = queue.Queue()
    process: subprocess.Popen[str] | None = None
    request_id = f"netsec-{method.replace('/', '-')}"
    try:
        process = subprocess.Popen(
            _resolve_stdio_command(connector.command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert process.stdout is not None
        assert process.stderr is not None
        _start_line_reader(process.stdout, stdout_lines)
        _start_line_reader(process.stderr, stderr_lines)
        _send_stdio_message(
            process,
            _jsonrpc_request(f"{request_id}-init", "initialize", _initialize_params(request)),
        )
        _wait_jsonrpc_result(stdout_lines, f"{request_id}-init", timeout_seconds=request.timeout_seconds)
        _send_stdio_message(process, _jsonrpc_notification("notifications/initialized", {}))
        _send_stdio_message(process, _jsonrpc_request(request_id, method, params))
        return _wait_jsonrpc_result(stdout_lines, request_id, timeout_seconds=request.timeout_seconds)
    except FileNotFoundError as exc:
        raise MCPProbeRuntimeError(
            f"stdio MCP command could not be started: {exc}",
            check_id="stdio_launch",
            remediation="Install the external MCP server command or adjust the connector command.",
            blocked=True,
        ) from exc
    finally:
        if process is not None:
            _terminate_process(process)


def _call_http_jsonrpc(
    connector: MCPConnectorDocument,
    request: MCPExternalToolCallRequest,
    method: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Run one JSON-RPC method over an HTTP MCP server (shared with tools)."""

    if not connector.url:
        raise MCPProbeRuntimeError(
            "http MCP connector has no URL configured.",
            check_id="http_url",
            remediation="Set a reviewed MCP HTTP URL before calling this external MCP connector.",
            blocked=True,
        )
    request_id = f"netsec-{method.replace('/', '-')}"
    init = _post_jsonrpc_exchange(
        connector.url,
        _jsonrpc_request(f"{request_id}-init", "initialize", _initialize_params(request)),
        timeout_seconds=request.timeout_seconds,
        protocol_version=request.protocol_version,
    )
    accepted = str(init.result.get("protocolVersion") or request.protocol_version)
    _post_jsonrpc_exchange(
        connector.url,
        _jsonrpc_notification("notifications/initialized", {}),
        timeout_seconds=request.timeout_seconds,
        protocol_version=accepted,
        session_id=init.session_id,
        allow_empty=True,
    )
    return _post_jsonrpc_exchange(
        connector.url,
        _jsonrpc_request(request_id, method, params),
        timeout_seconds=request.timeout_seconds,
        protocol_version=accepted,
        session_id=init.session_id,
    ).result


def build_external_mcp_tool_call_response(
    *,
    engagement_id: str,
    connector: MCPConnectorDocument,
    tool_schema: MCPToolSchemaDocument,
    request: MCPExternalToolCallRequest,
    current_phase: str,
    callable_allowed: bool,
    resolved_tool: dict[str, Any] | None,
    checks: tuple[MCPConnectorValidationCheck, ...],
    transport_result: MCPExternalToolTransportResult | None = None,
    blocked_decision: ExternalMCPToolCallDecision | None = None,
    blocked_error: str = "",
) -> MCPExternalToolCallResponse:
    tool_id = f"external_mcp:{connector.server_id}:{tool_schema.tool_name}"
    combined_checks = list(checks)
    if transport_result is not None:
        combined_checks.extend(transport_result.checks)
    result = transport_result.result if transport_result is not None else {}
    redacted_result = _redact_mapping(result) if request.redact_response else result
    response_preview = _compact_json(redacted_result, limit=request.max_response_chars)
    if blocked_decision:
        status: ExternalMCPToolCallStatus = "blocked"
        decision = blocked_decision
    elif request.dry_run:
        status = "dry_run"
        decision = "dry_run"
    elif transport_result is not None and transport_result.status == "called":
        status = "called"
        decision = "allow"
    else:
        status = "failed"
        decision = "allow" if callable_allowed else "block"
    error = blocked_error or (transport_result.error if transport_result is not None else "")
    return MCPExternalToolCallResponse(
        engagement_id=engagement_id,
        server_id=connector.server_id,
        tool_name=tool_schema.tool_name,
        tool_id=tool_id,
        status=status,
        decision=decision,
        callable=callable_allowed,
        dry_run=request.dry_run,
        confirmed=request.confirmed,
        risk_mode=request.risk_mode,
        agent_role=request.agent_role,
        current_phase=current_phase,
        arguments=_redact_mapping(request.arguments),
        checks=tuple(combined_checks),
        resolved_tool=resolved_tool,
        result=redacted_result,
        response_preview=response_preview,
        error=error,
        metrics={
            "check_count": len(combined_checks),
            "blocked_count": sum(1 for check in combined_checks if check.status == "blocked"),
            "warning_count": sum(1 for check in combined_checks if check.status == "warn"),
            "result_key_count": len(result),
            "duration_ms": transport_result.duration_ms if transport_result is not None else 0,
            "requires_human_gate": connector.risk_level == "high",
            "requires_policy_decision": connector.risk_level in {"medium", "high"},
        },
    )


def _call_stdio_tool(
    connector: MCPConnectorDocument,
    tool_schema: MCPToolSchemaDocument,
    request: MCPExternalToolCallRequest,
) -> dict[str, Any]:
    return _call_stdio_jsonrpc(
        connector,
        request,
        "tools/call",
        {"name": tool_schema.tool_name, "arguments": dict(request.arguments)},
    )


def _call_http_tool(
    connector: MCPConnectorDocument,
    tool_schema: MCPToolSchemaDocument,
    request: MCPExternalToolCallRequest,
) -> dict[str, Any]:
    return _call_http_jsonrpc(
        connector,
        request,
        "tools/call",
        {"name": tool_schema.tool_name, "arguments": dict(request.arguments)},
    )


def _redact_mapping(value: Any) -> Any:
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if _is_secret_key(key_text):
                redacted[key_text] = "***REDACTED***"
            else:
                redacted[key_text] = _redact_mapping(item)
        return redacted
    if isinstance(value, list):
        return [_redact_mapping(item) for item in value]
    return value


def _is_secret_key(key: str) -> bool:
    normalized = key.lower()
    return any(token in normalized for token in ("pass", "password", "secret", "token", "api_key", "apikey", "authorization", "cookie"))


def _compact_json(value: Any, *, limit: int) -> str:
    text = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 18)].rstrip() + "\n...[truncated]"
