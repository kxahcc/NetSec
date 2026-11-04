from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from agent.core.provider_tool_schema import provider_tool_definition, provider_tool_definitions  # noqa: E402
from agent.core.tool_call import provider_tool_function_name  # noqa: E402


def test_provider_tool_definition_uses_langchain_function_shape() -> None:
    schema = {
        "type": "object",
        "properties": {"url": {"type": "string"}},
        "required": ["url"],
    }

    result = provider_tool_definition(
        tool_id="curl_http_probe",
        description="Probe one URL.",
        parameters=schema,
    )

    assert result["type"] == "function"
    assert result["function"]["name"] == "curl_http_probe"
    assert result["function"]["description"] == "Probe one URL."
    assert result["function"]["parameters"] == schema


def test_catalog_rows_without_schema_still_publish_a_valid_object_schema() -> None:
    result = provider_tool_definitions(
        [
            {
                "name": "custom.read",
                "description": "Read a custom resource.",
                "input_keys": ["uri"],
            }
        ]
    )

    assert result[0]["function"]["name"] == provider_tool_function_name("custom.read")
    assert result[0]["function"]["parameters"] == {
        "type": "object",
        "properties": {},
    }
