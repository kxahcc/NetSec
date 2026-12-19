from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
from typing import Any

from agent.integrations.mcp import (
    call_registered_tool,
    mcp_bootstrap_tools,
    mcp_resource_content,
    mcp_resource_descriptors,
    mcp_prompt_content,
    mcp_prompt_descriptors,
    mcp_runtime_resources,
    mcp_server_capabilities,
    registry_to_mcp_tools,
)
from agent.core.config import apply_runtime_environment, load_app_config
from agent.core.models import Scope
from agent.core.tool_registry import ToolRegistry
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore


DEFAULT_CONFIG = "configs/shared/runtime.defaults.yaml"
DEFAULT_TOOLS = "configs/shared/tool-registry.yaml"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NetSec Agent MCP tool service")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--tools", default=DEFAULT_TOOLS)
    parser.add_argument("--execute", action="store_true", help="Execute approved tool calls instead of dry-run")
    parser.add_argument("--confirmed", action="store_true", help="Treat human gates as confirmed")
    parser.add_argument("--transport", choices=["stdio", "http"], default="stdio", help="Serve MCP JSON-RPC over stdio or HTTP POST")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host")
    parser.add_argument("--port", type=int, default=8765, help="HTTP bind port")
    args = parser.parse_args(argv)
    registry = ToolRegistry.from_file(args.tools)
    if args.transport == "http":
        return serve_http(
            registry=registry,
            config_path=args.config,
            tools_path=args.tools,
            execute=args.execute,
            confirmed=args.confirmed,
            host=args.host,
            port=args.port,
        )

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
            response = handle_request(
                request,
                registry=registry,
                config_path=args.config,
                tools_path=args.tools,
                execute=args.execute,
                confirmed=args.confirmed,
            )
        except Exception as exc:  # noqa: BLE001 - JSON-RPC server must return structured errors.
            response = _error_response(_request_id_from_line(line), code=-32603, message=str(exc))
        sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


def serve_http(
    *,
    registry: ToolRegistry,
    config_path: str,
    tools_path: str,
    execute: bool,
    confirmed: bool,
    host: str,
    port: int,
) -> int:
    class Handler(BaseHTTPRequestHandler):
        server_version = "NetSecAgentMCP/0.1"

        def do_POST(self) -> None:  # noqa: N802 - stdlib HTTP handler API
            try:
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                request = json.loads(raw)
                if not isinstance(request, dict):
                    raise ValueError("JSON-RPC request must be an object.")
                response = handle_request(
                    request,
                    registry=registry,
                    config_path=config_path,
                    tools_path=tools_path,
                    execute=execute,
                    confirmed=confirmed,
                )
                self._write_json(response or {"jsonrpc": "2.0", "id": request.get("id"), "result": {}})
            except Exception as exc:  # noqa: BLE001 - JSON-RPC server must return structured errors.
                self._write_json(_error_response(None, code=-32603, message=str(exc)), status=500)

        def do_GET(self) -> None:  # noqa: N802 - stdlib HTTP handler API
            self._write_json({"ok": True, "service": "netsec-agent-mcp"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
            return

        def _write_json(self, payload: dict[str, Any], *, status: int = 200) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"NetSec Agent MCP HTTP server listening on http://{host}:{port}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 130
    finally:
        server.server_close()
    return 0


def handle_request(
    request: dict[str, Any],
    *,
    registry: ToolRegistry,
    config_path: str,
    tools_path: str,
    execute: bool = False,
    confirmed: bool = False,
) -> dict[str, Any] | None:
    request_id = request.get("id")
    method = str(request.get("method") or "")
    params = request.get("params") if isinstance(request.get("params"), dict) else {}

    if method == "initialize":
        return _result_response(request_id, mcp_server_capabilities())
    if method == "ping":
        return _result_response(request_id, {})
    if method == "notifications/initialized":
        return None
    if method == "notifications/cancelled":
        return None
    if method == "tools/list":
        phase = params.get("phase")
        if params.get("bootstrap_only"):
            return _result_response(request_id, {"tools": mcp_bootstrap_tools()})
        return _result_response(
            request_id,
            {
                "tools": registry_to_mcp_tools(
                    registry,
                    phase=phase,
                    include_bootstrap=bool(params.get("include_bootstrap", True)),
                    index_only=bool(params.get("index_only", True)),
                )
            },
        )
    if method == "resources/list":
        return _result_response(
            request_id,
            {
                "resources": mcp_resource_descriptors(config_path=config_path, tools_path=tools_path),
            },
        )
    if method == "resources/read":
        uri = str(params.get("uri") or "")
        content = mcp_resource_content(uri, config_path=config_path, tools_path=tools_path)
        if content is None:
            return _error_response(request_id, code=-32602, message=f"Unknown resource uri: {uri}")
        return _result_response(request_id, {"contents": [content]})
    if method == "resources/runtime":
        return _result_response(request_id, mcp_runtime_resources(config_path=config_path, tools_path=tools_path))
    if method == "prompts/list":
        return _result_response(request_id, {"prompts": mcp_prompt_descriptors(config_path=config_path, tools_path=tools_path)})
    if method == "prompts/get":
        name = str(params.get("name") or "")
        if not name:
            return _error_response(request_id, code=-32602, message="Missing prompt name")
        content = mcp_prompt_content(name, config_path=config_path, tools_path=tools_path)
        if content is None:
            return _error_response(request_id, code=-32602, message=f"Unknown prompt name: {name}")
        return _result_response(request_id, content)
    if method == "tools/call":
        name = str(params.get("name") or "")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not name:
            return _error_response(request_id, code=-32602, message="Missing tool name")
        config = load_app_config(config_path)
        apply_runtime_environment(config)
        run_id = str(params.get("run_id") or "").strip() or None
        store = EvidenceStore(config.run.output_dir, run_id=run_id)
        session = SessionStore(store.run_dir, store.run_id)
        scope = _scope_from_params(params) or config.scope
        gate_values = params.get("require_human_gate_for")
        require_human_gate_for = (
            tuple(str(item) for item in gate_values)
            if isinstance(gate_values, list)
            else config.run.require_human_gate_for
        )
        result = call_registered_tool(
            config_path=config_path,
            tools_path=tools_path,
            tool_id=name,
            arguments=arguments,
            execute=execute,
            confirmed=bool(params.get("confirmed", confirmed)),
            registry=registry,
            store=store,
            session_store=session,
            scope=scope,
            mode=str(params.get("mode") or config.run.mode),
            require_human_gate_for=require_human_gate_for,
        )
        return _result_response(request_id, result)
    return _error_response(request_id, code=-32601, message=f"Unsupported method: {method}")


def _result_response(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error_response(request_id: Any, *, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _request_id_from_line(line: str) -> Any:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError:
        return None
    if isinstance(payload, dict):
        return payload.get("id")
    return None


def _scope_from_params(params: dict[str, Any]) -> Scope | None:
    raw_scope = params.get("scope")
    if not isinstance(raw_scope, dict):
        return None
    allowed = raw_scope.get("allowed_hosts")
    denied = raw_scope.get("denied_hosts")
    return Scope(
        allowed_hosts=tuple(str(item) for item in allowed) if isinstance(allowed, list) else (),
        denied_hosts=tuple(str(item) for item in denied) if isinstance(denied, list) else (),
        allowed_endpoints=(
            tuple(str(item) for item in raw_scope.get("allowed_endpoints"))
            if isinstance(raw_scope.get("allowed_endpoints"), list)
            else ()
        ),
        allow_subnet_targets=bool(raw_scope.get("allow_subnet_targets", False)),
        max_hosts_per_run=int(raw_scope.get("max_hosts_per_run") or 1),
    )


if __name__ == "__main__":
    raise SystemExit(main())
