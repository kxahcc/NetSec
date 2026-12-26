"""Bounded MCP tools/list pagination over stdio and HTTP transports."""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable
from queue import Queue
from typing import Any

from .mcp_probe_errors import MCPProbeRuntimeError


MAX_PAGES = 50
MAX_TOOLS = 5_000


def extract_tools_result(tools_result: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    raw_tools = tools_result.get("tools", ())
    if not isinstance(raw_tools, list):
        raise MCPProbeRuntimeError(
            "MCP tools/list result did not contain a tools array.",
            check_id="tools_list_shape",
            remediation="Verify the external MCP server implements tools/list.",
        )
    return tuple(item for item in raw_tools if isinstance(item, dict))


def page_cursor(page: dict[str, Any], seen_cursors: set[str]) -> str:
    raw = page.get("nextCursor")
    if raw in (None, ""):
        return ""
    if not isinstance(raw, str) or len(raw) > 4096 or "\x00" in raw:
        raise MCPProbeRuntimeError(
            "MCP tools/list returned an invalid nextCursor.",
            check_id="tools_list_pagination",
            remediation="Return an opaque string cursor or omit nextCursor on the final page.",
            blocked=True,
        )
    if raw in seen_cursors:
        raise MCPProbeRuntimeError(
            "MCP tools/list repeated a pagination cursor.",
            check_id="tools_list_pagination",
            remediation="Fix the MCP server pagination so each page advances or terminates.",
            blocked=True,
        )
    seen_cursors.add(raw)
    return raw


def page_limit_error(*, pages: int) -> MCPProbeRuntimeError:
    return MCPProbeRuntimeError(
        f"MCP tool discovery exceeded {MAX_TOOLS} tools or {MAX_PAGES} pages (stopped after {pages}).",
        check_id="tools_list_pagination",
        remediation="Review the server catalog pagination and reduce or split the exposed tool set.",
        blocked=True,
    )


def collect_stdio_tools(
    process: subprocess.Popen[str],
    stdout_lines: Queue[str],
    *,
    timeout_seconds: float,
    send_message: Callable[[subprocess.Popen[str], dict[str, Any]], None],
    jsonrpc_request: Callable[[str, str, dict[str, Any]], dict[str, Any]],
    wait_result: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    started = time.monotonic()
    tools: list[dict[str, Any]] = []
    seen_cursors: set[str] = set()
    cursor = ""
    for page_index in range(MAX_PAGES):
        remaining = timeout_seconds - (time.monotonic() - started)
        if remaining <= 0:
            raise MCPProbeRuntimeError(
                "Timed out while paginating MCP tools/list.",
                check_id="stdio_timeout",
                remediation="Increase timeout or reduce the number of MCP tool catalog pages.",
            )
        request_id = "netsec-probe-tools-list" if page_index == 0 else f"netsec-probe-tools-list-{page_index + 1}"
        send_message(process, jsonrpc_request(request_id, "tools/list", {"cursor": cursor} if cursor else {}))
        page = wait_result(stdout_lines, request_id, timeout_seconds=remaining)
        tools.extend(extract_tools_result(page))
        if len(tools) > MAX_TOOLS:
            raise page_limit_error(pages=page_index + 1)
        cursor = page_cursor(page, seen_cursors)
        if not cursor:
            return {"tools": tools}
    raise page_limit_error(pages=MAX_PAGES)


def collect_http_tools(
    *,
    url: str,
    protocol_version: str,
    session_id: str,
    timeout_seconds: float,
    post_exchange: Callable[..., Any],
    jsonrpc_request: Callable[[str, str, dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    started = time.monotonic()
    tools: list[dict[str, Any]] = []
    seen_cursors: set[str] = set()
    cursor = ""
    for page_index in range(MAX_PAGES):
        remaining = timeout_seconds - (time.monotonic() - started)
        if remaining <= 0:
            raise MCPProbeRuntimeError(
                "Timed out while paginating MCP tools/list.",
                check_id="http_transport",
                remediation="Increase timeout or reduce the number of MCP tool catalog pages.",
            )
        request_id = "netsec-probe-tools-list" if page_index == 0 else f"netsec-probe-tools-list-{page_index + 1}"
        page = post_exchange(
            url,
            jsonrpc_request(request_id, "tools/list", {"cursor": cursor} if cursor else {}),
            timeout_seconds=remaining,
            protocol_version=protocol_version,
            session_id=session_id,
        ).result
        tools.extend(extract_tools_result(page))
        if len(tools) > MAX_TOOLS:
            raise page_limit_error(pages=page_index + 1)
        cursor = page_cursor(page, seen_cursors)
        if not cursor:
            return {"tools": tools}
    raise page_limit_error(pages=MAX_PAGES)


__all__ = ["collect_http_tools", "collect_stdio_tools", "extract_tools_result"]
