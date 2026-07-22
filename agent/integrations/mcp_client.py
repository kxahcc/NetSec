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

from agent.core.models import Decision, PolicyDecision, Scope, ToolOutput
from agent.core.tool_registry import ToolRegistry
from agent.integrations.mcp import (
    call_registered_tool,
    mcp_bootstrap_model_tools,
    mcp_prompt_content,
    mcp_resource_content,
    mcp_tools_to_deepseek_tools,
    registry_to_mcp_tools,
)
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore


class ToolRuntimeCallResult:
    def __init__(
        self,
        *,
        raw: dict[str, Any],
        output: ToolOutput,
        decision: PolicyDecision | None,
        tool: dict[str, Any],
    ) -> None:
        self.raw = raw
        self.output = output
        self.decision = decision
        self.tool = tool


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
            self.session.record_event(
                "tool_runtime_tools_list",
                {
                    "phase": phase,
                    "tool_count": 5,
                    "tool_ids": ["tool_search", "tool_detail", "resource_read", "prompt_get", "tool_call"],
                    "schema_strategy": "native_bootstrap_dynamic",
                },
            )
            return mcp_bootstrap_model_tools()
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


NativeToolRuntimeClient = InProcessMCPToolClient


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
            return mcp_tools_to_deepseek_tools([dict(tool) for tool in tools if isinstance(tool, dict)]) or mcp_bootstrap_model_tools()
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
        except Exception:
            pass
        try:
            process.terminate()
        except Exception:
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


build_tool_runtime_client = build_mcp_tool_client
tool_runtime_client_snapshot = mcp_client_snapshot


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
    structured = result.get("structuredContent") if isinstance(result.get("structuredContent"), dict) else {}
    output = _tool_output_from_structured(structured.get("output"))
    decision = _policy_decision_from_structured(structured.get("policy_decision"), tool_id=tool_id)
    tool = structured.get("tool") if isinstance(structured.get("tool"), dict) else {}
    if store is not None:
        if decision is not None:
            store.record_policy_decision(decision)
        store.record_tool_output(output)
    _sync_registered_tools(output, registry=registry, session=session, store=store)
    session.record_event(
        event_type,
        {
            "tool_id": tool_id,
            "is_error": bool(result.get("isError")),
            "decision": decision.decision.value if decision else "",
            "status": output.status,
            "risk_level": str(tool.get("risk_level") or ""),
            "requires_human_gate": bool(tool.get("requires_human_gate", False)),
            "method": method_label,
        },
    )
    return ToolRuntimeCallResult(raw=result, output=output, decision=decision, tool=tool)


def _tool_output_from_structured(value: Any) -> ToolOutput:
    if not isinstance(value, dict):
        raise ValueError("Tool Runtime call result did not include structured output.")
    return ToolOutput(
        tool_id=str(value.get("tool_id") or ""),
        command=tuple(str(item) for item in value.get("command") or ()),
        status=str(value.get("status") or "failed"),
        returncode=value.get("returncode") if isinstance(value.get("returncode"), int) else None,
        stdout=str(value.get("stdout") or ""),
        stderr=str(value.get("stderr") or ""),
        started_at=str(value.get("started_at") or ""),
        ended_at=str(value.get("ended_at") or ""),
        artifact_paths=tuple(str(item) for item in value.get("artifact_paths") or ()),
        parsed_findings=tuple(dict(item) for item in value.get("parsed_findings") or () if isinstance(item, dict)),
        summary=str(value.get("summary") or ""),
        request_arguments=dict(value.get("request_arguments") or {}) if isinstance(value.get("request_arguments"), dict) else {},
    )


def _policy_decision_from_structured(value: Any, *, tool_id: str) -> PolicyDecision | None:
    if not isinstance(value, dict):
        return None
    try:
        decision = Decision(str(value.get("decision") or "block"))
    except ValueError:
        decision = Decision.BLOCK
    return PolicyDecision(
        decision=decision,
        reasons=tuple(str(item) for item in value.get("reasons") or ()),
        tool_call=_tool_call_from_policy_payload(value, tool_id=tool_id),
        modified_arguments=dict(value.get("arguments") or {}) if decision == Decision.MODIFY else None,
    )


def _tool_call_from_policy_payload(value: dict[str, Any], *, tool_id: str):
    from agent.core.models import ToolCall

    return ToolCall(
        tool_id=tool_id,
        arguments=dict(value.get("arguments") or {}),
        reason=str((value.get("arguments") or {}).get("reason") or "tool_runtime tool call"),
    )


def _sync_registered_tools(
    output: ToolOutput,
    *,
    registry: ToolRegistry,
    session: SessionStore,
    store: EvidenceStore | None,
) -> None:
    for finding in output.parsed_findings:
        if not isinstance(finding, dict) or finding.get("type") != "tool_registration_result":
            continue
        spec = finding.get("tool_spec")
        if not isinstance(spec, dict) or not finding.get("enabled"):
            continue
        tool_id = str(spec.get("id") or "")
        if not tool_id or registry.has(tool_id):
            continue
        registered = registry.register_from_mapping(spec)
        session.write_snapshot("tools.json", registry.list(include_hidden=True))
        session.record_event(
            "tool_runtime_tool_registration_enabled",
            {
                "tool_id": registered.id,
                "binary": registered.binary,
                "category": registered.category,
                "risk_level": registered.risk_level,
            },
        )
        if store is not None:
            store.record_event(
                "tool_runtime_tool_registration_enabled",
                {
                    "tool_id": registered.id,
                    "binary": registered.binary,
                    "category": registered.category,
                    "risk_level": registered.risk_level,
                },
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
