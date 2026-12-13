"""Shared bounded agent-context text and MCP-catalog projections."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def _compact_event_text(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"


def _external_mcp_server_index(mcp_servers_path: str) -> str:
    """Compact index of approved+enabled MCP servers and their tool names.

    The model needs meta-awareness of external capabilities without paying
    for 117 tool schemas in every call: the index tells it which servers
    exist and what they offer, and tool_search/direct calls fetch the exact
    tool when needed. Falls back to 'none' on any config problem so context
    assembly never breaks.
    """
    try:
        from .mcp_config import LocalMCPConnectorConfigStore

        path = Path(mcp_servers_path)
        store = LocalMCPConnectorConfigStore(config_path=path)
        doc, _source, _warnings = store.get_document_with_source()
        if not doc.connectors and path.name != "mcp-connectors.yaml":
            # The supplied path is the committed defaults document, whose
            # servers live under connectors.mcp; route it through the
            # defaults reader so the same list-of-rows model is produced.
            store = LocalMCPConnectorConfigStore(defaults_path=path)
            doc, _source, _warnings = store.get_document_with_source()
        approved_enabled = {
            connector.server_id
            for connector in doc.connectors
            if connector.enabled
            and str(connector.approval_status or "").lower() == "approved"
        }
        lines: list[str] = []
        for server_id in sorted(approved_enabled):
            tools = [
                str(
                    getattr(schema, "tool_name", None)
                    or getattr(schema, "name", None)
                    or ""
                )
                for schema in doc.tool_schemas
                if schema.server_id == server_id
            ]
            tools = [name for name in tools if name][:8]
            hint = next(
                (
                    str(connector.notes or connector.prompt_hint or "")
                    for connector in doc.connectors
                    if connector.server_id == server_id
                ),
                "",
            )
            lines.append(f"{server_id} ({hint}) tools={tools}")
        return "; ".join(lines) if lines else "none"
    except Exception:  # noqa: BLE001 - best-effort capability index.
        return "none"
