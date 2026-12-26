"""Bounded MCP tool annotation normalization."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


_BOOLEAN_KEYS = (
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
)


def normalize_mcp_tool_annotations(value: object) -> dict[str, Any]:
    """Keep only bounded MCP tool hints and fail closed on malformed values."""

    if not isinstance(value, Mapping):
        return {}
    normalized: dict[str, Any] = {}
    title = value.get("title")
    if isinstance(title, str) and title.strip():
        normalized["title"] = title.strip()[:240]
    for key in _BOOLEAN_KEYS:
        hint = value.get(key)
        if isinstance(hint, bool):
            normalized[key] = hint
    return normalized


__all__ = ["normalize_mcp_tool_annotations"]
