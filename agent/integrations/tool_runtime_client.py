from __future__ import annotations

from typing import Any

from agent.integrations.mcp_client import (
    NativeToolRuntimeClient,
    RemoteHTTPMCPToolClient,
    StdioMCPToolClient,
    ToolRuntimeCallResult,
    build_tool_runtime_client as _build_tool_runtime_client,
    tool_runtime_client_snapshot as _tool_runtime_client_snapshot,
)


ToolRuntimeClient = NativeToolRuntimeClient | StdioMCPToolClient | RemoteHTTPMCPToolClient


def build_tool_runtime_client(*args: Any, **kwargs: Any) -> ToolRuntimeClient:
    """Build the Host Agent's V2 tool client.

    Normal V2 Host runs use the native Tool Runtime client. The stdio/http MCP
    variants are retained as explicit bridge diagnostics or externally hosted
    connector channels, not as the default way to wrap local Kali tools.
    """

    return _build_tool_runtime_client(*args, **kwargs)


def tool_runtime_client_snapshot(client: Any) -> dict[str, Any]:
    return _tool_runtime_client_snapshot(client)
