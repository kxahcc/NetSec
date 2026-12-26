"""Transport used by Runtime V3 when calling approved external MCP tools."""

from __future__ import annotations

import queue
import subprocess
from collections.abc import Mapping
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .mcp_config import (
    MCPConnectorDocument,
    MCPConnectorValidationCheck,
    MCPToolSchemaDocument,
)
from .credential_providers import tool_credential_verdict
from .mcp_secrets import mcp_process_environment
from .mcp_probe import (
    DEFAULT_MCP_PROTOCOL_VERSION,
    MCPProbeRuntimeError,
    MCP_STDIO_QUEUE_LIMIT,
    _initialize_params,
    _jsonrpc_notification,
    _jsonrpc_request,
    _post_jsonrpc_exchange,
    _resolve_stdio_command,
    _send_stdio_message,
    _start_stdio_process,
    _start_line_reader,
    _terminate_process,
    _wait_jsonrpc_result,
)


class MCPExternalToolCallRequest(BaseModel):
    """One model-selected call to an already-approved external MCP tool."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_role: str = Field(default="main_agent", min_length=1, max_length=120)
    project_id: str = Field(default="", max_length=240)
    arguments: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)
    protocol_version: str = Field(
        default=DEFAULT_MCP_PROTOCOL_VERSION,
        min_length=1,
        max_length=80,
    )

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

    status: str
    result: dict[str, Any] = Field(default_factory=dict)
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)
    error: str = ""
    duration_ms: int = 0


class MCPExternalToolCaller(Protocol):
    def call(
        self,
        connector: MCPConnectorDocument,
        tool_schema: MCPToolSchemaDocument,
        request: MCPExternalToolCallRequest,
    ) -> MCPExternalToolTransportResult: ...


class DefaultMCPExternalToolCaller:
    """Call an approved connector over stdio or HTTP JSON-RPC."""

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
                        remediation=(
                            "Inspect the external MCP result and retry only with changed "
                            "arguments or after connector repair."
                        ),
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
        except Exception as exc:  # noqa: BLE001 - transport error must become observation
            return MCPExternalToolTransportResult(
                status="failed",
                error=str(exc),
                checks=(
                    MCPConnectorValidationCheck(
                        check_id="external_mcp_call_exception",
                        status="blocked",
                        summary=f"External MCP tool call failed: {exc}",
                        remediation=(
                            "Verify connector transport, server health, tool name, "
                            "and reviewed input schema."
                        ),
                    ),
                ),
                duration_ms=int((time.monotonic() - started) * 1000),
            )


def _call_stdio_jsonrpc(
    connector: MCPConnectorDocument,
    request: MCPExternalToolCallRequest,
    method: str,
    params: dict[str, Any],
    *,
    env: Mapping[str, str],
) -> dict[str, Any]:
    if not connector.command:
        raise MCPProbeRuntimeError(
            "stdio MCP connector has no command configured.",
            check_id="stdio_command",
            remediation="Set a reviewed stdio command before calling this MCP connector.",
            blocked=True,
        )
    stdout_lines: queue.Queue[str] = queue.Queue(maxsize=MCP_STDIO_QUEUE_LIMIT)
    stderr_lines: queue.Queue[str] = queue.Queue(maxsize=MCP_STDIO_QUEUE_LIMIT)
    process: subprocess.Popen[str] | None = None
    request_id = f"netsec-{method.replace('/', '-')}"
    try:
        process = _start_stdio_process(
            _resolve_stdio_command(connector.command),
            env=env,
        )
        assert process.stdout is not None
        assert process.stderr is not None
        _start_line_reader(process.stdout, stdout_lines)
        _start_line_reader(
            process.stderr,
            stderr_lines,
            drop_when_full=True,
        )
        _send_stdio_message(
            process,
            _jsonrpc_request(
                f"{request_id}-init",
                "initialize",
                _initialize_params(request),
            ),
        )
        _wait_jsonrpc_result(
            stdout_lines,
            f"{request_id}-init",
            timeout_seconds=request.timeout_seconds,
        )
        _send_stdio_message(
            process,
            _jsonrpc_notification("notifications/initialized", {}),
        )
        _send_stdio_message(process, _jsonrpc_request(request_id, method, params))
        return _wait_jsonrpc_result(
            stdout_lines,
            request_id,
            timeout_seconds=request.timeout_seconds,
        )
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
    if not connector.url:
        raise MCPProbeRuntimeError(
            "http MCP connector has no URL configured.",
            check_id="http_url",
            remediation="Set a reviewed MCP HTTP URL before calling this MCP connector.",
            blocked=True,
        )
    request_id = f"netsec-{method.replace('/', '-')}"
    init = _post_jsonrpc_exchange(
        connector.url,
        _jsonrpc_request(
            f"{request_id}-init",
            "initialize",
            _initialize_params(request),
        ),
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


def _call_stdio_tool(
    connector: MCPConnectorDocument,
    tool_schema: MCPToolSchemaDocument,
    request: MCPExternalToolCallRequest,
) -> dict[str, Any]:
    verdict = tool_credential_verdict(
        connector.server_id,
        tool_schema.tool_name,
        tool_schema.description or "",
        configured=(),
    )
    extra_names = tuple(
        dict.fromkeys(
            (
                *connector.credential_env,
                *verdict.required,
                *verdict.optional,
            )
        )
    )
    return _call_stdio_jsonrpc(
        connector,
        request,
        "tools/call",
        {"name": tool_schema.tool_name, "arguments": dict(request.arguments)},
        env=mcp_process_environment(
            connector.server_id,
            extra_names=extra_names,
        ),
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
