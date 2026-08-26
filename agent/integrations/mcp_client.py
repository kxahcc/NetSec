from __future__ import annotations

from dataclasses import asdict
import json
import queue
import subprocess
import sys
import threading
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

from agent.core.models import Scope
from agent.core.tool_registry import ToolRegistry
from agent.integrations.mcp import (
    BOOTSTRAP_TOOL_ID_ORDER,
    call_registered_tool,
    mcp_prompt_content,
    mcp_resource_content,
    mcp_tools_to_deepseek_tools,
    native_tool_runtime_model_tools,
    registry_to_mcp_tools,
)
from agent.integrations.tool_runtime_result import ToolRuntimeCallResult, result_from_payload
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore


MCPToolCallResult = ToolRuntimeCallResult


class InProcessMCPToolClient:
    kind = "native_tool_runtime_client"

    def __init__(
        self,
        *,
        config_path: str,
        tools_path: str,
        registry: ToolRegistry,
        store: EvidenceStore,
        session: SessionStore,
        scope: Scope,
        mode: str,
        require_human_gate_for: tuple[str, ...],
        execute: bool,
        confirmed: bool,
    ) -> None:
        self.config_path = config_path
        self.tools_path = tools_path
        self.registry = registry
        self.store = store
        self.session = session
        self.scope = scope
        self.mode = mode
        self.require_human_gate_for = require_human_gate_for
        self.execute = execute
        self.confirmed = confirmed

    def list_mcp_tools(self, *, phase: str | None = None) -> list[dict[str, Any]]:
        tools = registry_to_mcp_tools(self.registry, phase=phase)
        if not tools and phase:
            tools = registry_to_mcp_tools(self.registry, phase=None)
        self.session.record_event(
            "tool_runtime_tools_list",
            {
                "phase": phase,
                "tool_count": len(tools),
                "tool_ids": [str(tool.get("name") or "") for tool in tools],
                "schema_strategy": "native_registry_index",
            },
        )
        return tools

    def list_model_tools(self, *, phase: str | None = None, dynamic_bootstrap: bool = False) -> list[dict[str, Any]]:
        if dynamic_bootstrap:
            bootstrap_tool_ids = list(BOOTSTRAP_TOOL_ID_ORDER)
            self.session.record_event(
                "tool_runtime_tools_list",
                {
                    "phase": phase,
                    "tool_count": len(bootstrap_tool_ids),
                    "tool_ids": bootstrap_tool_ids,
                    "schema_strategy": "native_bootstrap_dynamic",
                },
            )
            return native_tool_runtime_model_tools()
        return mcp_tools_to_deepseek_tools(self.list_mcp_tools(phase=phase))

    def call_tool(self, *, tool_id: str, arguments: dict[str, Any], confirmed: bool | None = None) -> MCPToolCallResult:
        result = call_registered_tool(
            config_path=self.config_path,
            tools_path=self.tools_path,
            tool_id=tool_id,
            arguments=dict(arguments),
            execute=self.execute,
            confirmed=self.confirmed if confirmed is None else confirmed,
            registry=self.registry,
            store=self.store,
            session_store=self.session,
            scope=self.scope,
            mode=self.mode,
            require_human_gate_for=self.require_human_gate_for,
        )
        return _result_from_payload(
            result,
            tool_id=tool_id,
            store=None,
            session=self.session,
            registry=self.registry,
            event_type="tool_runtime_tool_call",
            method_label="native/tool_call",
        )

    def read_resource(self, uri: str) -> dict[str, Any] | None:
        content = mcp_resource_content(
            uri,
            config_path=self.config_path,
            tools_path=self.tools_path,
            registry=self.registry,
        )
        self.session.record_event("tool_runtime_resource_read", {"uri": uri, "found": content is not None})
        return content

    def get_prompt(self, name: str) -> dict[str, Any] | None:
        content = mcp_prompt_content(
            name,
            config_path=self.config_path,
            tools_path=self.tools_path,
            registry=self.registry,
        )
        self.session.record_event("tool_runtime_prompt_get", {"name": name, "found": content is not None})
        return content

    def snapshot(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "transport": "native_in_process",
            "tool_runtime_model": "builtin_functions_plus_native_adapters",
            "config_path": self.config_path,
            "tools_path": self.tools_path,
            "mode": self.mode,
            "execute": self.execute,
            "confirmed": self.confirmed,
            "scope": asdict(self.scope),
        }

    def close(self) -> None:
        return


class StdioMCPToolClient:
    kind = "stdio_mcp_tool_client"

    def __init__(
        self,
        *,
        config_path: str,
        tools_path: str,
        registry: ToolRegistry,
        store: EvidenceStore,
        session: SessionStore,
        scope: Scope,
        mode: str,
        require_human_gate_for: tuple[str, ...],
        execute: bool,
        confirmed: bool,
        command: tuple[str, ...] = (),
    ) -> None:
        self.config_path = config_path
        self.tools_path = tools_path
        self.registry = registry
        self.store = store
        self.session = session
        self.scope = scope
        self.mode = mode
        self.require_human_gate_for = require_human_gate_for
        self.execute = execute
        self.confirmed = confirmed
        self.command = tuple(command)
        self._process: subprocess.Popen[str] | None = None
        self._lock = threading.RLock()
        self._stderr_tail: queue.Queue[str] = queue.Queue(maxsize=40)
        self._request_id = 0

    def list_mcp_tools(self, *, phase: str | None = None) -> list[dict[str, Any]]:
        result = self._rpc(
            "tools/list",
            {
                "phase": phase,
                "include_bootstrap": False,
                "index_only": False,
            },
        )
        tools = result.get("tools") if isinstance(result.get("tools"), list) else []
        self.session.record_event(
            "mcp_tools_list",
            {
                "phase": phase,
                "tool_count": len(tools),
                "tool_ids": [str(tool.get("name") or "") for tool in tools if isinstance(tool, dict)],
                "schema_strategy": "mcp_stdio",
            },
        )
        return [dict(tool) for tool in tools if isinstance(tool, dict)]

    def list_model_tools(self, *, phase: str | None = None, dynamic_bootstrap: bool = False) -> list[dict[str, Any]]:
        if dynamic_bootstrap:
            result = self._rpc("tools/list", {"bootstrap_only": True, "phase": phase})
            tools = result.get("tools") if isinstance(result.get("tools"), list) else []
            self.session.record_event(
                "mcp_tools_list",
                {
                    "phase": phase,
                    "tool_count": len(tools),
                    "tool_ids": [str(tool.get("name") or "") for tool in tools if isinstance(tool, dict)],
                    "schema_strategy": "mcp_bootstrap_dynamic",
                },
            )
            return mcp_tools_to_deepseek_tools([dict(tool) for tool in tools if isinstance(tool, dict)]) or native_tool_runtime_model_tools()
        return mcp_tools_to_deepseek_tools(self.list_mcp_tools(phase=phase))

    def call_tool(self, *, tool_id: str, arguments: dict[str, Any], confirmed: bool | None = None) -> MCPToolCallResult:
        result = self._rpc(
            "tools/call",
            {
                "name": tool_id,
                "arguments": dict(arguments),
                "run_id": self.store.run_id,
                "confirmed": self.confirmed if confirmed is None else confirmed,
                "mode": self.mode,
                "require_human_gate_for": list(self.require_human_gate_for),
                "scope": asdict(self.scope),
            },
        )
        return _result_from_payload(
            result,
            tool_id=tool_id,
            store=None,
            session=self.session,
            registry=self.registry,
        )

    def read_resource(self, uri: str) -> dict[str, Any] | None:
        result = self._rpc("resources/read", {"uri": uri})
        contents = result.get("contents") if isinstance(result.get("contents"), list) else []
        content = contents[0] if contents else None
        self.session.record_event("mcp_resources_read", {"uri": uri, "found": isinstance(content, dict)})
        return dict(content) if isinstance(content, dict) else None

    def get_prompt(self, name: str) -> dict[str, Any] | None:
        result = self._rpc("prompts/get", {"name": name})
        self.session.record_event("mcp_prompts_get", {"name": name, "found": isinstance(result, dict)})
        return dict(result) if isinstance(result, dict) else None

    def snapshot(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "transport": "stdio",
            "config_path": self.config_path,
            "tools_path": self.tools_path,
            "mode": self.mode,
            "execute": self.execute,
            "confirmed": self.confirmed,
            "command": list(self._server_command()),
            "scope": asdict(self.scope),
        }

    def close(self) -> None:
        process = self._process
        self._process = None
        if process is None:
            return
        try:
            if process.stdin is not None:
                process.stdin.close()
        except Exception:  # noqa: BLE001 - best-effort process cleanup on close.
            pass
        try:
            process.terminate()
        except Exception:  # noqa: BLE001 - best-effort process cleanup on close.
            pass

    def __del__(self) -> None:  # pragma: no cover - defensive process cleanup
        self.close()

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            process = self._ensure_process()
            if process.stdin is None or process.stdout is None:
                raise RuntimeError("stdio MCP process has no stdin/stdout pipes.")
            self._request_id += 1
            request_id = self._request_id
            process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}, ensure_ascii=False) + "\n")
            process.stdin.flush()
            while True:
                line = process.stdout.readline()
                if not line:
                    raise RuntimeError(f"stdio MCP server stopped during {method}. {_stderr_tail(self._stderr_tail)}")
                try:
                    response = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(response, dict) or response.get("id") != request_id:
                    continue
                if isinstance(response.get("error"), dict):
                    raise RuntimeError(str(response["error"].get("message") or response["error"]))
                result = response.get("result")
                return dict(result) if isinstance(result, dict) else {}

    def _ensure_process(self) -> subprocess.Popen[str]:
        if self._process is not None and self._process.poll() is None:
            return self._process
        command = self._server_command()
        self._process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=True,
        )
        if self._process.stderr is not None:
            threading.Thread(target=_drain_stderr, args=(self._process.stderr, self._stderr_tail), daemon=True).start()
        self._send_rpc("initialize", {})
        return self._process

    def _send_rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        process = self._process
        if process is None or process.stdin is None or process.stdout is None:
            raise RuntimeError("stdio MCP process has no stdin/stdout pipes.")
        self._request_id += 1
        request_id = self._request_id
        process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}, ensure_ascii=False) + "\n")
        process.stdin.flush()
        while True:
            line = process.stdout.readline()
            if not line:
                raise RuntimeError(f"stdio MCP server stopped during {method}. {_stderr_tail(self._stderr_tail)}")
            try:
                response = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(response, dict) or response.get("id") != request_id:
                continue
            if isinstance(response.get("error"), dict):
                raise RuntimeError(str(response["error"].get("message") or response["error"]))
            result = response.get("result")
            return dict(result) if isinstance(result, dict) else {}

    def _server_command(self) -> list[str]:
        command = list(self.command) if self.command else [sys.executable, "-m", "agent.mcp_server"]
        command.extend(["--config", self.config_path, "--tools", self.tools_path])
        if self.execute:
            command.append("--execute")
        if self.confirmed:
            command.append("--confirmed")
        return command


class RemoteHTTPMCPToolClient(StdioMCPToolClient):
    kind = "remote_http_mcp_tool_client"

    def __init__(
        self,
        *,
        config_path: str,
        tools_path: str,
        registry: ToolRegistry,
        store: EvidenceStore,
        session: SessionStore,
        scope: Scope,
        mode: str,
        require_human_gate_for: tuple[str, ...],
        execute: bool,
        confirmed: bool,
        url: str,
    ) -> None:
        self.url = url
        super().__init__(
            config_path=config_path,
            tools_path=tools_path,
            registry=registry,
            store=store,
            session=session,
            scope=scope,
            mode=mode,
            require_human_gate_for=require_human_gate_for,
            execute=execute,
            confirmed=confirmed,
            command=(),
        )

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._request_id += 1
            request_id = self._request_id
            payload = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
            request = urllib_request.Request(
                self.url,
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            try:
                with urllib_request.urlopen(request, timeout=120) as response:
                    body = response.read().decode("utf-8", errors="replace")
            except urllib_error.URLError as exc:
                raise RuntimeError(f"remote MCP request failed for {method}: {exc}") from exc
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"remote MCP response for {method} is not JSON: {body[:200]}") from exc
            if not isinstance(parsed, dict):
                raise RuntimeError(f"remote MCP response for {method} is not an object.")
            if isinstance(parsed.get("error"), dict):
                raise RuntimeError(str(parsed["error"].get("message") or parsed["error"]))
            result = parsed.get("result")
            return dict(result) if isinstance(result, dict) else {}

    def _ensure_process(self) -> subprocess.Popen[str]:
        raise RuntimeError("remote_http MCP client does not use a local subprocess.")

    def _server_command(self) -> list[str]:
        return []

    def close(self) -> None:
        return

    def snapshot(self) -> dict[str, Any]:
        payload = super().snapshot()
        payload.update({"kind": self.kind, "transport": "remote_http", "url": self.url, "command": []})
        return payload


def build_mcp_tool_client(
    *,
    client_mode: str,
    config_path: str,
    tools_path: str,
    registry: ToolRegistry,
    store: EvidenceStore,
    session: SessionStore,
    scope: Scope,
    mode: str,
    require_human_gate_for: tuple[str, ...],
    execute: bool,
    confirmed: bool,
    stdio_command: tuple[str, ...] = (),
    remote_url: str | None = None,
) -> InProcessMCPToolClient | StdioMCPToolClient | RemoteHTTPMCPToolClient:
    normalized = str(client_mode or "native").strip().lower()
    if normalized in {"mcp_stdio", "stdio"}:
        return StdioMCPToolClient(
            config_path=config_path,
            tools_path=tools_path,
            registry=registry,
            store=store,
            session=session,
            scope=scope,
            mode=mode,
            require_human_gate_for=require_human_gate_for,
            execute=execute,
            confirmed=confirmed,
            command=stdio_command,
        )
    if normalized in {"mcp_http", "remote_http"}:
        if not remote_url:
            raise ValueError("run.mcp_remote_url is required when run.tool_client_mode is mcp_http.")
        return RemoteHTTPMCPToolClient(
            config_path=config_path,
            tools_path=tools_path,
            registry=registry,
            store=store,
            session=session,
            scope=scope,
            mode=mode,
            require_human_gate_for=require_human_gate_for,
            execute=execute,
            confirmed=confirmed,
            url=remote_url,
        )
    if normalized not in {"native", "in_process"}:
        raise ValueError("run.tool_client_mode must be one of: native, mcp_stdio, mcp_http")
    return InProcessMCPToolClient(
        config_path=config_path,
        tools_path=tools_path,
        registry=registry,
        store=store,
        session=session,
        scope=scope,
        mode=mode,
        require_human_gate_for=require_human_gate_for,
        execute=execute,
        confirmed=confirmed,
    )


def mcp_client_snapshot(client: Any) -> dict[str, Any]:
    if hasattr(client, "snapshot"):
        snapshot = client.snapshot()
        if isinstance(snapshot, dict):
            return snapshot
    return {"kind": str(type(client).__name__)}


def _result_from_payload(
    result: dict[str, Any],
    *,
    tool_id: str,
    store: EvidenceStore | None,
    session: SessionStore,
    registry: ToolRegistry,
    event_type: str = "mcp_tools_call",
    method_label: str = "tools/call",
) -> MCPToolCallResult:
    return result_from_payload(
        result,
        tool_id=tool_id,
        store=store,
        session=session,
        registry=registry,
        event_type=event_type,
        method_label=method_label,
    )


def _drain_stderr(pipe: Any, tail: queue.Queue[str]) -> None:
    for line in pipe:
        stripped = str(line).rstrip("\r\n")
        if not stripped:
            continue
        if tail.full():
            try:
                tail.get_nowait()
            except queue.Empty:
                pass
        tail.put(stripped)


def _stderr_tail(tail: queue.Queue[str]) -> str:
    items = list(tail.queue)
    return " ".join(items[-8:])
