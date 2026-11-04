from __future__ import annotations

from typing import Any

from langchain_core.utils.function_calling import convert_to_openai_tool

from agent.core.tool_call import provider_tool_function_name


def provider_tool_definition(
    *,
    tool_id: str,
    description: str,
    parameters: dict[str, Any] | None,
) -> dict[str, Any]:
    """Build the one canonical provider-facing tool definition.

    Registry tools, Tool Runtime catalog rows and external MCP descriptors all
    carry a name, description and JSON Schema.  LangChain owns the conversion
    into provider function-call shape so those paths cannot drift into separate
    hand-written adapters.
    """

    schema = dict(parameters or {})
    schema.setdefault("type", "object")
    schema.setdefault("properties", {})
    return convert_to_openai_tool(
        {
            "name": provider_tool_function_name(tool_id),
            "description": str(description or ""),
            "parameters": schema,
        }
    )


def provider_tool_definitions(rows: list[dict[str, Any]] | tuple[dict[str, Any], ...]) -> list[dict[str, Any]]:
    """Convert catalog rows without changing ordering or dropping empty tools."""

    converted: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        tool_id = str(row.get("name") or row.get("tool_id") or "").strip()
        if not tool_id:
            continue
        parameters = row.get("inputSchema")
        if not isinstance(parameters, dict):
            parameters = row.get("parameters") if isinstance(row.get("parameters"), dict) else {}
        converted.append(
            provider_tool_definition(
                tool_id=tool_id,
                description=str(row.get("description") or row.get("notes") or ""),
                parameters=parameters,
            )
        )
    return converted
