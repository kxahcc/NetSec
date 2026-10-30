from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "agent"))

from agent.core.tool_call import (  # noqa: E402
    internal_tool_id_from_function_name,
    normalize_dynamic_tool_call_arguments,
    provider_tool_function_name,
    tool_call_function_name,
)
from agent.integrations.mcp import mcp_tools_to_deepseek_tools  # noqa: E402
from agent.core.tool_registry import ToolRegistry  # noqa: E402


def test_external_mcp_ids_are_encoded_reversibly_for_strict_providers() -> None:
    internal_id = "external_mcp:cve:attackerkb_assess"
    provider_name = provider_tool_function_name(internal_id)

    assert provider_name == "external_mcp__cve__attackerkb_5fassess"
    assert re.fullmatch(r"[a-zA-Z0-9_-]+", provider_name)
    assert internal_tool_id_from_function_name(provider_name) == internal_id
    assert tool_call_function_name(
        {"function": {"name": provider_name}}
    ) == internal_id


def test_external_mcp_name_round_trips_punctuation_and_underscores() -> None:
    internal_id = "external_mcp:ext-ticketing:ticket.create__review"

    provider_name = provider_tool_function_name(internal_id)

    assert provider_name == "external_mcp__ext-ticketing__ticket_2ecreate_5f_5freview"
    assert internal_tool_id_from_function_name(provider_name) == internal_id


def test_dynamic_tool_call_wrapper_decodes_provider_safe_mcp_name() -> None:
    internal_id = "external_mcp:cve:cve_by_product"
    provider_name = provider_tool_function_name(internal_id)

    nested_id, arguments, _reason = normalize_dynamic_tool_call_arguments(
        {
            "tool_id": provider_name,
            "arguments": {"keyword": "Damn Vulnerable Web Application"},
        }
    )

    assert nested_id == internal_id
    assert arguments == {"keyword": "Damn Vulnerable Web Application"}


def test_long_external_mcp_name_uses_a_bounded_reversible_alias() -> None:
    internal_id = "external_mcp:" + ("server-" * 8) + ":" + ("ticket.create-" * 8)

    provider_name = provider_tool_function_name(internal_id)

    assert len(provider_name) <= 64
    assert re.fullmatch(r"[a-zA-Z0-9_-]+", provider_name)
    assert provider_name == provider_tool_function_name(internal_id)
    assert internal_tool_id_from_function_name(provider_name) == internal_id


def test_invalid_native_name_uses_a_reversible_provider_name() -> None:
    internal_id = "plugin:scan/run"

    provider_name = provider_tool_function_name(internal_id)

    assert provider_name == "native__plugin_3ascan_2frun"
    assert internal_tool_id_from_function_name(provider_name) == internal_id


def test_native_tool_names_are_unchanged() -> None:
    assert provider_tool_function_name("curl_http_probe") == "curl_http_probe"
    assert (
        internal_tool_id_from_function_name("curl_http_probe")
        == "curl_http_probe"
    )


def test_converted_tool_schema_uses_the_provider_safe_name() -> None:
    converted = mcp_tools_to_deepseek_tools(
        [
            {
                "name": "external_mcp:cve:circl_cve",
                "description": "CIRCL CVE lookup",
                "inputSchema": {"type": "object", "properties": {}},
            }
        ]
    )

    name = converted[0]["function"]["name"]
    assert name == "external_mcp__cve__circl_5fcve"
    assert re.fullmatch(r"[a-zA-Z0-9_-]+", name)


@pytest.mark.parametrize(
    "tool_id",
    [
        "curl_http_probe",
        "plugin:scan/run",
        "external_mcp:ext-ticketing:ticket.create",
    ],
)
def test_registry_publication_uses_provider_safe_names(tool_id: str) -> None:
    registry = ToolRegistry.from_serialized(
        [
            {
                "id": tool_id,
                "binary": "internal",
                "category": "test",
                "phases": ["validation"],
                "risk_level": "low",
                "input_schema": {},
            }
        ]
    )

    schemas = {
        internal_tool_id_from_function_name(item["function"]["name"]): item["function"]
        for item in registry.to_deepseek_tools()
    }
    function_name = schemas[tool_id]["name"]

    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", function_name)
    assert internal_tool_id_from_function_name(function_name) == tool_id
