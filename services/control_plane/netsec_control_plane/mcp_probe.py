from __future__ import annotations

import hashlib
import json
import os
import queue
import signal
import shutil
import subprocess
import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from urllib import error as urllib_error
from urllib import request as urllib_request

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agent import __version__ as MCP_CLIENT_VERSION

from .mcp_config import (
    MCPConnectorConfigResponse,
    MCPConnectorDocument,
    MCPConnectorValidationCheck,
    MCPToolSchemaDocument,
    normalize_mcp_tool_annotations,
)
from .mcp_secrets import mcp_process_environment
from .mcp_probe_errors import MCPProbeRuntimeError
from .mcp_tool_discovery import (
    collect_http_tools as _collect_http_tools,
    collect_stdio_tools as _collect_stdio_tools,
    extract_tools_result as _extract_tools_result,
)

MCP_PROBE_SCHEMA_VERSION = "netsec.mcp_connector_probe/2"
DEFAULT_MCP_PROTOCOL_VERSION = "2025-11-25"
MCP_HTTP_RESPONSE_LIMIT_BYTES = 8 * 1024 * 1024
MCP_STDIO_LINE_LIMIT_CHARS = 2 * 1024 * 1024
MCP_STDIO_QUEUE_LIMIT = 256
MCP_STDIO_MAX_SKIPPED_LINES = 2_048
MCP_STDIO_LINE_LIMIT_SENTINEL = "__NETSEC_MCP_STDIO_LINE_LIMIT__"

MCPProbeStatus = Literal["ok", "blocked", "failed"]
MCPProbeImportStatus = Literal[
    "new",
    "existing_same_hash",
    "existing_changed",
    "invalid",
    "catalog_updated",
    "catalog_unchanged",
]


class MCPConnectorProbeRequest(BaseModel):
    """Read-only external MCP connector probe request.

    The probe deliberately supports only initialize + tools/list. It never calls
    discovered tools and never changes the parent server approval decision.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    discover_tools: bool = True
    persist_discovered_tools: bool = True
    protocol_version: str = Field(default=DEFAULT_MCP_PROTOCOL_VERSION, min_length=1, max_length=80)
    reason: str = Field(default="read-only external MCP connector probe", max_length=800)


class MCPDiscoveredToolSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str
    tool_name: str
    title: str = ""
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)
    schema_hash: str
    import_status: MCPProbeImportStatus
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)

    @field_validator("input_schema", "output_schema", mode="before")
    @classmethod
    def _coerce_schema_object(cls, value: object) -> dict[str, Any]:
        if value in (None, ""):
            return {}
        if isinstance(value, dict):
            return dict(value)
        return {"type": "object", "properties": {}, "x-netsec-invalid-original": repr(value)[:500]}


class MCPConnectorProbeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.mcp_connector_probe/2"] = MCP_PROBE_SCHEMA_VERSION
    server_id: str
    transport: Literal["stdio", "http"]
    status: MCPProbeStatus
    initialized: bool = False
    discover_tools: bool = True
    tool_count: int = 0
    persisted_tool_count: int = 0
    protocol_version_sent: str = DEFAULT_MCP_PROTOCOL_VERSION
    protocol_version_accepted: str = ""
    server_info: dict[str, Any] = Field(default_factory=dict)
    discovered_tools: tuple[MCPDiscoveredToolSchema, ...] = Field(default_factory=tuple)
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)
    duration_ms: int = 0
    error: str = ""
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)
    connector_config: MCPConnectorConfigResponse | None = None


class MCPConnectorProber(Protocol):
    def probe(
        self,
        connector: MCPConnectorDocument,
        request: MCPConnectorProbeRequest,
        *,
        existing_tool_schemas: tuple[MCPToolSchemaDocument, ...] = (),
    ) -> MCPConnectorProbeResponse:
        ...


class DefaultMCPConnectorProber:
    """Read-only MCP connector prober for operator-provided external servers."""

    def probe(
        self,
        connector: MCPConnectorDocument,
        request: MCPConnectorProbeRequest,
        *,
        existing_tool_schemas: tuple[MCPToolSchemaDocument, ...] = (),
    ) -> MCPConnectorProbeResponse:
        started = time.monotonic()
        checks = list(_static_probe_checks(connector, request))
        if any(check.status == "blocked" for check in checks):
            return _probe_response(
                connector,
                request,
                started=started,
                status="blocked",
                checks=checks,
                error="Connector transport configuration is incomplete.",
            )

        try:
            initialized, initialize_result, tools_result = _run_read_only_probe(connector, request)
        except MCPProbeRuntimeError as exc:
            checks.append(
                MCPConnectorValidationCheck(
                    check_id=exc.check_id,
                    status="blocked" if exc.blocked else "warn",
                    summary=exc.summary,
                    remediation=exc.remediation,
                )
            )
            return _probe_response(
                connector,
                request,
                started=started,
                status="blocked" if exc.blocked else "failed",
                initialized=exc.initialized,
                checks=checks,
                error=exc.summary,
            )

        protocol_accepted = str(initialize_result.get("protocolVersion") or "")
        server_info = initialize_result.get("serverInfo") if isinstance(initialize_result.get("serverInfo"), dict) else {}
        raw_tools = _extract_tools_result(tools_result) if request.discover_tools else ()
        discovered = _normalize_discovered_tools(
            server_id=connector.server_id,
            raw_tools=raw_tools,
            existing_tool_schemas=existing_tool_schemas,
        )
        invalid_count = sum(1 for tool in discovered if tool.import_status == "invalid")
        checks.append(
            MCPConnectorValidationCheck(
                check_id="read_only_probe",
                status="ok",
                summary="Probe completed with initialize/tools-list only; no tools/call was sent.",
                remediation="Review the complete catalog before approving and enabling the parent MCP server.",
            )
        )
        if invalid_count:
            checks.append(
                MCPConnectorValidationCheck(
                    check_id="discovered_schema_validation",
                    status="warn",
                    summary=f"{invalid_count} discovered tool schema(s) are invalid and were excluded from the catalog.",
                    remediation="Inspect invalid tool names or non-object input schemas before approving the MCP server.",
                    detail=str(invalid_count),
                )
            )
        return _probe_response(
            connector,
            request,
            started=started,
            status="ok",
            initialized=initialized,
            protocol_version_accepted=protocol_accepted,
            server_info=server_info,
            discovered_tools=discovered,
            checks=checks,
        )


@dataclass(frozen=True)
class _JsonRpcExchange:
    initialized: bool
    initialize_result: dict[str, Any]
    tools_result: dict[str, Any]


@dataclass(frozen=True)
class _HttpJsonRpcResult:
    result: dict[str, Any]
    session_id: str = ""


def mark_persisted_discovered_tools(
    response: MCPConnectorProbeResponse,
    imported_tool_names: Iterable[str],
    *,
    removed_tool_count: int = 0,
    connector_config: MCPConnectorConfigResponse,
) -> MCPConnectorProbeResponse:
    imported = set(imported_tool_names)
    changed_count = len(imported) + max(0, removed_tool_count)
    tools: list[MCPDiscoveredToolSchema] = []
    for tool in response.discovered_tools:
        if tool.tool_name in imported and tool.import_status in {"new", "existing_changed"}:
            tools.append(tool.model_copy(update={"import_status": "catalog_updated"}))
        elif tool.import_status == "existing_same_hash":
            tools.append(tool.model_copy(update={"import_status": "catalog_unchanged"}))
        else:
            tools.append(tool)
    return response.model_copy(
        update={
            "discovered_tools": tuple(tools),
            "persisted_tool_count": changed_count,
            "connector_config": connector_config,
            "metrics": {
                **response.metrics,
                "persisted_tool_count": changed_count,
                "removed_tool_count": max(0, removed_tool_count),
                "server_approval_status": next(
                    (
                        connector.approval_status
                        for connector in connector_config.connectors
                        if connector.server_id == response.server_id
                    ),
                    "pending",
                ),
            },
        }
    )


def _static_probe_checks(
    connector: MCPConnectorDocument,
    request: MCPConnectorProbeRequest,
) -> tuple[MCPConnectorValidationCheck, ...]:
    checks: list[MCPConnectorValidationCheck] = [
        MCPConnectorValidationCheck(
            check_id="read_only_scope",
            status="ok",
            summary="Probe scope is restricted to initialize and tools/list.",
            remediation="Review and approve the MCP server as one trust boundary before allowing Agent tools/call.",
        )
    ]
    if connector.transport == "stdio":
        checks.append(
            MCPConnectorValidationCheck(
                check_id="stdio_command",
                status="ok" if connector.command else "blocked",
                summary=(
                    f"stdio command starts with {connector.command[0]!r}."
                    if connector.command
                    else "stdio connector has no command configured."
                ),
                remediation="Set a command array before probing this stdio MCP connector.",
                detail=connector.command[0] if connector.command else "",
            )
        )
    else:
        valid_url = bool(connector.url and connector.url.startswith(("http://", "https://")))
        checks.append(
            MCPConnectorValidationCheck(
                check_id="http_url",
                status="ok" if valid_url else "blocked",
                summary=f"http connector URL is {connector.url}." if connector.url else "http connector has no URL configured.",
                remediation="Set an http:// or https:// MCP endpoint before probing.",
                detail=connector.url or "",
            )
        )
    checks.append(
        MCPConnectorValidationCheck(
            check_id="tool_catalog_persistence",
            status="ok",
            summary=(
                "Discovered tools will be shown only; no catalog update requested."
                if not request.persist_discovered_tools
                else "Discovered valid tools will refresh the server catalog and inherit its approval state."
            ),
            remediation="Review and approve the MCP server as one trust boundary before enabling it for Agent use.",
        )
    )
    return tuple(checks)


def _run_read_only_probe(
    connector: MCPConnectorDocument,
    request: MCPConnectorProbeRequest,
) -> tuple[bool, dict[str, Any], dict[str, Any]]:
    if connector.transport == "stdio":
        exchange = _probe_stdio_connector(connector, request)
    else:
        exchange = _probe_http_connector(connector, request)
    return exchange.initialized, exchange.initialize_result, exchange.tools_result


def _probe_stdio_connector(
    connector: MCPConnectorDocument,
    request: MCPConnectorProbeRequest,
) -> _JsonRpcExchange:
    assert connector.command
    stderr_lines: queue.Queue[str] = queue.Queue(maxsize=MCP_STDIO_QUEUE_LIMIT)
    stdout_lines: queue.Queue[str] = queue.Queue(maxsize=MCP_STDIO_QUEUE_LIMIT)
    process: subprocess.Popen[str] | None = None
    try:
        process = _start_stdio_process(
            _resolve_stdio_command(connector.command),
            env=mcp_process_environment(
                connector.server_id,
                extra_names=connector.credential_env,
            ),
        )
        assert process.stdout is not None
        assert process.stderr is not None
        assert process.stdin is not None
        _start_line_reader(process.stdout, stdout_lines)
        _start_line_reader(
            process.stderr,
            stderr_lines,
            drop_when_full=True,
        )

        init_id = "netsec-probe-initialize"
        _send_stdio_message(process, _jsonrpc_request(init_id, "initialize", _initialize_params(request)))
        initialize_result = _wait_jsonrpc_result(stdout_lines, init_id, timeout_seconds=request.timeout_seconds)
        _send_stdio_message(process, _jsonrpc_notification("notifications/initialized", {}))
        tools_result: dict[str, Any] = {}
        if request.discover_tools:
            tools_result = _collect_stdio_tools(
                process,
                stdout_lines,
                timeout_seconds=request.timeout_seconds,
                send_message=_send_stdio_message,
                jsonrpc_request=_jsonrpc_request,
                wait_result=_wait_jsonrpc_result,
            )
        return _JsonRpcExchange(initialized=True, initialize_result=initialize_result, tools_result=tools_result)
    except FileNotFoundError as exc:
        raise MCPProbeRuntimeError(
            f"stdio MCP command could not be started: {exc}",
            check_id="stdio_launch",
            remediation="Install the MCP server command or adjust the connector command array.",
            blocked=True,
        ) from exc
    except subprocess.SubprocessError as exc:
        raise MCPProbeRuntimeError(
            f"stdio MCP process failed: {exc}",
            check_id="stdio_process",
            remediation="Run the command manually on Kali and verify it speaks MCP over stdio.",
        ) from exc
    except MCPProbeRuntimeError:
        raise
    except Exception as exc:
        stderr_preview = _drain_queue_preview(stderr_lines)
        suffix = f" stderr: {stderr_preview}" if stderr_preview else ""
        raise MCPProbeRuntimeError(
            f"stdio MCP probe failed: {exc}{suffix}",
            check_id="stdio_probe",
            remediation="Check the external MCP server logs and retry with a longer timeout if it is slow to initialize.",
        ) from exc
    finally:
        if process is not None:
            _terminate_process(process)


def _probe_http_connector(
    connector: MCPConnectorDocument,
    request: MCPConnectorProbeRequest,
) -> _JsonRpcExchange:
    assert connector.url
    try:
        init_id = "netsec-probe-initialize"
        initialize_exchange = _post_jsonrpc_exchange(
            connector.url,
            _jsonrpc_request(init_id, "initialize", _initialize_params(request)),
            timeout_seconds=request.timeout_seconds,
            protocol_version=request.protocol_version,
        )
        initialize_result = initialize_exchange.result
        accepted = str(initialize_result.get("protocolVersion") or request.protocol_version)
        _post_jsonrpc_exchange(
            connector.url,
            _jsonrpc_notification("notifications/initialized", {}),
            timeout_seconds=request.timeout_seconds,
            protocol_version=accepted,
            session_id=initialize_exchange.session_id,
            allow_empty=True,
        )
        tools_result: dict[str, Any] = {}
        if request.discover_tools:
            tools_result = _collect_http_tools(
                url=connector.url,
                protocol_version=accepted,
                session_id=initialize_exchange.session_id,
                timeout_seconds=request.timeout_seconds,
                post_exchange=_post_jsonrpc_exchange,
                jsonrpc_request=_jsonrpc_request,
            )
        return _JsonRpcExchange(initialized=True, initialize_result=initialize_result, tools_result=tools_result)
    except MCPProbeRuntimeError:
        raise
    except (urllib_error.URLError, TimeoutError) as exc:
        raise MCPProbeRuntimeError(
            f"http MCP endpoint is not reachable: {exc}",
            check_id="http_transport",
            remediation="Verify the MCP HTTP endpoint URL, local binding and authentication/proxy settings.",
        ) from exc
    except Exception as exc:
        raise MCPProbeRuntimeError(
            f"http MCP probe failed: {exc}",
            check_id="http_probe",
            remediation="Verify that the endpoint accepts MCP JSON-RPC initialize and tools/list requests.",
        ) from exc


def _initialize_params(request: MCPConnectorProbeRequest) -> dict[str, Any]:
    return {
        "protocolVersion": request.protocol_version,
        "capabilities": {
            "roots": {"listChanged": False},
            "sampling": {},
        },
        "clientInfo": {
            "name": "netsec-agent-v3-control-plane",
            "version": MCP_CLIENT_VERSION,
        },
    }


def _jsonrpc_request(message_id: str, method: str, params: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "method": method, "params": params}


def _jsonrpc_notification(method: str, params: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "method": method, "params": params}


def _post_jsonrpc_exchange(
    url: str,
    payload: dict[str, Any],
    *,
    timeout_seconds: float,
    protocol_version: str,
    session_id: str = "",
    allow_empty: bool = False,
) -> _HttpJsonRpcResult:
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": protocol_version,
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    req = urllib_request.Request(
        url,
        data=body,
        method="POST",
        headers=headers,
    )
    try:
        with urllib_request.urlopen(req, timeout=timeout_seconds) as response:
            raw = response.read(MCP_HTTP_RESPONSE_LIMIT_BYTES + 1)
            if len(raw) > MCP_HTTP_RESPONSE_LIMIT_BYTES:
                raise MCPProbeRuntimeError(
                    "HTTP MCP response exceeded the bounded response limit.",
                    check_id="http_response_limit",
                    remediation="Reduce the response size or paginate the MCP operation.",
                    blocked=True,
                )
            text = raw.decode("utf-8", errors="replace")
            response_session_id = response.headers.get("Mcp-Session-Id", "") or response.headers.get("mcp-session-id", "")
    except urllib_error.HTTPError as exc:
        raw = exc.read(MCP_HTTP_RESPONSE_LIMIT_BYTES + 1)
        if len(raw) > MCP_HTTP_RESPONSE_LIMIT_BYTES:
            raw = raw[:MCP_HTTP_RESPONSE_LIMIT_BYTES]
        text = raw.decode("utf-8", errors="replace")
        raise MCPProbeRuntimeError(
            f"http MCP endpoint returned HTTP {exc.code}: {text[:300]}",
            check_id="http_status",
            remediation="Verify the endpoint path and whether the MCP server requires authentication.",
            blocked=exc.code in {401, 403, 404},
        ) from exc
    if not text.strip():
        if allow_empty:
            return _HttpJsonRpcResult(result={}, session_id=session_id)
        raise MCPProbeRuntimeError(
            "http MCP endpoint returned an empty response.",
            check_id="http_empty_response",
            remediation="Verify that the server supports JSON-RPC HTTP or configure a compatible transport adapter.",
        )
    parsed = _parse_json_or_sse(text)
    if "error" in parsed:
        raise MCPProbeRuntimeError(
            f"MCP JSON-RPC error for {payload.get('method')}: {parsed['error']}",
            check_id="jsonrpc_error",
            remediation="Inspect the external MCP server error and connector protocol version.",
        )
    result = parsed.get("result", parsed)
    if not isinstance(result, dict):
        raise MCPProbeRuntimeError(
            f"MCP JSON-RPC result for {payload.get('method')} was not an object.",
            check_id="jsonrpc_result_shape",
            remediation="Use an MCP server that returns object results for initialize and tools/list.",
        )
    return _HttpJsonRpcResult(result=result, session_id=response_session_id or session_id)


def _parse_json_or_sse(text: str) -> dict[str, Any]:
    stripped = text.strip()
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        data_lines = []
        for line in stripped.splitlines():
            if line.startswith("data:"):
                data_lines.append(line.removeprefix("data:").strip())
        if not data_lines:
            raise
        parsed = json.loads("\n".join(data_lines))
    if not isinstance(parsed, dict):
        raise MCPProbeRuntimeError(
            "MCP response was not a JSON object.",
            check_id="json_response_shape",
            remediation="Verify that the connector URL points to an MCP JSON-RPC endpoint.",
        )
    return parsed


def _send_stdio_message(process: subprocess.Popen[str], payload: dict[str, Any]) -> None:
    if process.stdin is None:
        raise MCPProbeRuntimeError(
            "stdio MCP process stdin is not available.",
            check_id="stdio_pipe",
            remediation="Retry the probe or use an HTTP MCP connector.",
        )
    process.stdin.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    process.stdin.flush()


def _start_stdio_process(
    command: list[str],
    *,
    env: Mapping[str, str],
) -> subprocess.Popen[str]:
    creationflags = (
        subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    )
    return subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        env=dict(env),
        start_new_session=os.name != "nt",
        creationflags=creationflags,
    )


def _resolve_stdio_command(command: tuple[str, ...]) -> list[str]:
    """Resolve the executable without invoking a shell.

    Windows commonly exposes npm launchers as ``npx.CMD``. Passing the bare
    ``npx`` token to ``CreateProcess`` fails even though it is on PATH, while
    ``shutil.which`` returns the directly executable launcher. Linux/Kali uses
    the same path without special cases.
    """

    if not command:
        return []
    executable = shutil.which(command[0]) or command[0]
    return [executable, *command[1:]]


def _start_line_reader(
    stream: Any,
    destination: queue.Queue[str],
    *,
    drop_when_full: bool = False,
) -> None:
    def emit(line: str) -> None:
        if drop_when_full:
            try:
                destination.put_nowait(line)
            except queue.Full:
                return
            return
        destination.put(line)

    def read_lines() -> None:
        try:
            while True:
                line = stream.readline(MCP_STDIO_LINE_LIMIT_CHARS + 1)
                if not line:
                    break
                text = str(line)
                if len(text) > MCP_STDIO_LINE_LIMIT_CHARS:
                    emit(MCP_STDIO_LINE_LIMIT_SENTINEL)
                    return
                emit(text.rstrip("\r\n"))
        finally:
            try:
                stream.close()
            except Exception:  # noqa: BLE001 - best-effort stream close while draining.
                pass

    thread = threading.Thread(target=read_lines, daemon=True)
    thread.start()


def _wait_jsonrpc_result(
    lines: queue.Queue[str],
    message_id: str,
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    skipped = 0
    while time.monotonic() < deadline:
        try:
            line = lines.get(timeout=max(0.05, min(0.5, deadline - time.monotonic())))
        except queue.Empty:
            continue
        if not line.strip():
            continue
        if line == MCP_STDIO_LINE_LIMIT_SENTINEL:
            raise MCPProbeRuntimeError(
                "MCP stdio message exceeded the bounded line limit.",
                check_id="stdio_output_limit",
                remediation="Reduce the MCP response size or paginate the operation.",
                blocked=True,
            )
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            if skipped > MCP_STDIO_MAX_SKIPPED_LINES:
                raise MCPProbeRuntimeError(
                    "MCP stdio produced too many non-response lines before the expected result.",
                    check_id="stdio_output_limit",
                    remediation="Inspect the MCP server logs and reduce unsolicited output.",
                    blocked=True,
                )
            continue
        if not isinstance(payload, dict) or payload.get("id") != message_id:
            continue
        if "error" in payload:
            raise MCPProbeRuntimeError(
                f"MCP JSON-RPC error for {message_id}: {payload['error']}",
                check_id="jsonrpc_error",
                remediation="Inspect the external MCP server error and connector protocol version.",
            )
        result = payload.get("result", {})
        if not isinstance(result, dict):
            raise MCPProbeRuntimeError(
                f"MCP JSON-RPC result for {message_id} was not an object.",
                check_id="jsonrpc_result_shape",
                remediation="Use an MCP server that returns object results for initialize and tools/list.",
            )
        return result
    detail = f"; skipped {skipped} non-JSON line(s)" if skipped else ""
    raise MCPProbeRuntimeError(
        f"Timed out waiting for MCP JSON-RPC response id={message_id}{detail}.",
        check_id="stdio_timeout",
        remediation="Increase timeout, verify the command starts an MCP server, and check stderr/logs.",
    )


def _terminate_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                check=False,
            )
        else:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        process.wait(timeout=2.0)
    except Exception:
        try:
            if os.name == "nt":
                process.kill()
            else:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        except Exception:  # noqa: BLE001 - best-effort kill after probe timeout.
            pass
    finally:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is None:
                continue
            try:
                stream.close()
            except Exception:  # noqa: BLE001 - best-effort descriptor cleanup.
                pass


def _drain_queue_preview(lines: queue.Queue[str], *, limit: int = 4) -> str:
    preview: list[str] = []
    while len(preview) < limit:
        try:
            preview.append(lines.get_nowait())
        except queue.Empty:
            break
    return " | ".join(item[:200] for item in preview if item)


def _normalize_discovered_tools(
    *,
    server_id: str,
    raw_tools: tuple[dict[str, Any], ...],
    existing_tool_schemas: tuple[MCPToolSchemaDocument, ...],
) -> tuple[MCPDiscoveredToolSchema, ...]:
    existing_hashes = {
        tool.tool_name: _schema_hash(
            server_id,
            tool.tool_name,
            tool.input_schema,
            tool.output_schema,
            tool.annotations,
        )
        for tool in existing_tool_schemas
    }
    normalized: list[MCPDiscoveredToolSchema] = []
    seen: set[str] = set()
    for index, raw_tool in enumerate(raw_tools):
        raw_name = str(raw_tool.get("name") or raw_tool.get("tool_name") or f"unnamed_tool_{index + 1}").strip()
        tool_name = raw_name or f"unnamed_tool_{index + 1}"
        title = str(raw_tool.get("title") or tool_name)
        description = str(raw_tool.get("description") or "")
        input_schema = raw_tool.get("inputSchema", raw_tool.get("input_schema", {}))
        output_schema = raw_tool.get("outputSchema", raw_tool.get("output_schema", {}))
        annotations = normalize_mcp_tool_annotations(raw_tool.get("annotations"))
        if not isinstance(input_schema, dict):
            input_schema = {"type": "object", "properties": {}, "x-netsec-invalid-original": repr(input_schema)[:500]}
        if not isinstance(output_schema, dict):
            output_schema = {}
        checks = list(_discovered_tool_checks(tool_name, input_schema, duplicate=tool_name in seen))
        schema_hash = _schema_hash(
            server_id,
            tool_name,
            input_schema,
            output_schema,
            annotations,
        )
        if any(check.status == "blocked" for check in checks):
            import_status: MCPProbeImportStatus = "invalid"
        elif tool_name in existing_hashes:
            import_status = "existing_same_hash" if existing_hashes[tool_name] == schema_hash else "existing_changed"
        else:
            import_status = "new"
        normalized.append(
            MCPDiscoveredToolSchema(
                server_id=server_id,
                tool_name=tool_name,
                title=title,
                description=description,
                input_schema=input_schema,
                output_schema=output_schema,
                annotations=annotations,
                schema_hash=schema_hash,
                import_status=import_status,
                checks=tuple(checks),
            )
        )
        seen.add(tool_name)
    return tuple(sorted(normalized, key=lambda item: (item.import_status, item.tool_name)))


def _discovered_tool_checks(
    tool_name: str,
    input_schema: dict[str, Any],
    *,
    duplicate: bool,
) -> tuple[MCPConnectorValidationCheck, ...]:
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-/")
    name_ok = bool(tool_name) and not any(char not in allowed for char in tool_name)
    input_ok = not input_schema or input_schema.get("type") in {None, "object"}
    checks = [
        MCPConnectorValidationCheck(
            check_id="tool_name",
            status="ok" if name_ok and not duplicate else "blocked",
            summary=(
                f"Tool name {tool_name!r} is valid and unique."
                if name_ok and not duplicate
                else f"Tool name {tool_name!r} is invalid or duplicated."
            ),
            remediation="Rename or ignore invalid/duplicate tools before import.",
            detail=tool_name,
        ),
        MCPConnectorValidationCheck(
            check_id="input_schema_object",
            status="ok" if input_ok else "blocked",
            summary=(
                "Input schema is object-compatible."
                if input_ok
                else "Input schema is not object-compatible."
            ),
            remediation="Only object-compatible schemas can become LLM-visible function-call tools.",
            detail=tool_name,
        ),
    ]
    return tuple(checks)


def _schema_hash(
    server_id: str,
    tool_name: str,
    input_schema: dict[str, Any],
    output_schema: dict[str, Any],
    annotations: dict[str, Any] | None = None,
) -> str:
    payload = {
        "server_id": server_id,
        "tool_name": tool_name,
        "input_schema": input_schema,
        "output_schema": output_schema,
        "annotations": normalize_mcp_tool_annotations(annotations),
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _probe_response(
    connector: MCPConnectorDocument,
    request: MCPConnectorProbeRequest,
    *,
    started: float,
    status: MCPProbeStatus,
    initialized: bool = False,
    protocol_version_accepted: str = "",
    server_info: dict[str, Any] | None = None,
    discovered_tools: tuple[MCPDiscoveredToolSchema, ...] = (),
    checks: list[MCPConnectorValidationCheck] | tuple[MCPConnectorValidationCheck, ...] = (),
    error: str = "",
) -> MCPConnectorProbeResponse:
    duration_ms = int((time.monotonic() - started) * 1000)
    blocked_count = sum(1 for check in checks if check.status == "blocked")
    warning_count = sum(1 for check in checks if check.status == "warn")
    return MCPConnectorProbeResponse(
        server_id=connector.server_id,
        transport=connector.transport,
        status=status,
        initialized=initialized,
        discover_tools=request.discover_tools,
        tool_count=len(discovered_tools),
        protocol_version_sent=request.protocol_version,
        protocol_version_accepted=protocol_version_accepted,
        server_info=server_info or {},
        discovered_tools=discovered_tools,
        checks=tuple(checks),
        duration_ms=duration_ms,
        error=error,
        metrics={
            "check_count": len(checks),
            "blocked_count": blocked_count,
            "warning_count": warning_count,
            "new_tool_count": sum(1 for tool in discovered_tools if tool.import_status == "new"),
            "changed_tool_count": sum(1 for tool in discovered_tools if tool.import_status == "existing_changed"),
            "same_tool_count": sum(1 for tool in discovered_tools if tool.import_status == "existing_same_hash"),
            "invalid_tool_count": sum(1 for tool in discovered_tools if tool.import_status == "invalid"),
            "catalog_persistence_requested": request.persist_discovered_tools,
        },
    )
