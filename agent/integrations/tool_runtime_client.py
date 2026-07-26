from __future__ import annotations

from dataclasses import asdict
from typing import Any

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
from agent.integrations.mcp_client import (
    RemoteHTTPMCPToolClient,
    StdioMCPToolClient,
)
from agent.integrations.tool_runtime_result import ToolRuntimeCallResult, result_from_payload
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore


class NativeToolRuntimeClient:
    """First-party Host Agent Tool Runtime client.

    This is the normal V2 Host execution path. Local Kali helpers, shell/file
    adapters, registered scanners, parser-backed commands, Knowledge resources
    and prompt snippets are exposed to the model as platform/native function
    tools. MCP stdio/http clients remain available only as explicit external
    bridge modes selected by configuration.
    """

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

    def list_runtime_tools(self, *, phase: str | None = None) -> list[dict[str, Any]]:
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
                "tool_runtime_model": "builtin_functions_plus_native_adapters",
            },
        )
        return tools

    def list_mcp_tools(self, *, phase: str | None = None) -> list[dict[str, Any]]:
        """Compatibility shim for older callers; native code should use list_runtime_tools."""

        return self.list_runtime_tools(phase=phase)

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
                    "tool_runtime_model": "builtin_functions_plus_native_adapters",
                },
            )
            return native_tool_runtime_model_tools()
        return mcp_tools_to_deepseek_tools(self.list_runtime_tools(phase=phase))

    def call_tool(
        self,
        *,
        tool_id: str,
        arguments: dict[str, Any],
        confirmed: bool | None = None,
    ) -> ToolRuntimeCallResult:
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
        return result_from_payload(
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
        self.session.record_event(
            "tool_runtime_resource_read",
            {
                "uri": uri,
                "found": content is not None,
                "tool_runtime_model": "builtin_functions_plus_native_adapters",
            },
        )
        return content

    def get_prompt(self, name: str) -> dict[str, Any] | None:
        content = mcp_prompt_content(
            name,
            config_path=self.config_path,
            tools_path=self.tools_path,
            registry=self.registry,
        )
        self.session.record_event(
            "tool_runtime_prompt_get",
            {
                "name": name,
                "found": content is not None,
                "tool_runtime_model": "builtin_functions_plus_native_adapters",
            },
        )
        return content

    def snapshot(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "transport": "native_in_process",
            "tool_runtime_model": "builtin_functions_plus_native_adapters",
            "execution_owner": "host_runtime",
            "tool_interface": "native_adapter",
            "config_path": self.config_path,
            "tools_path": self.tools_path,
            "mode": self.mode,
            "execute": self.execute,
            "confirmed": self.confirmed,
            "scope": asdict(self.scope),
        }

    def close(self) -> None:
        return


ToolRuntimeClient = NativeToolRuntimeClient | StdioMCPToolClient | RemoteHTTPMCPToolClient


def build_tool_runtime_client(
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
) -> ToolRuntimeClient:
    normalized = str(client_mode or "native").strip().lower()
    if normalized in {"native", "in_process"}:
        return NativeToolRuntimeClient(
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
    raise ValueError("run.tool_client_mode must be one of: native, mcp_stdio, mcp_http")


def tool_runtime_client_snapshot(client: Any) -> dict[str, Any]:
    if hasattr(client, "snapshot"):
        snapshot = client.snapshot()
        if isinstance(snapshot, dict):
            return snapshot
    return {"kind": str(type(client).__name__)}
