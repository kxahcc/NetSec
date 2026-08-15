"""Agent framework execution packet tests (tool intents)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_agent_framework.agent_execution import _tool_intents  # noqa: E402


def test_validation_node_requires_specialized_tools() -> None:
    context_plan = {
        "tool_preflight": {
            "native_callable_tool_ids": (
                "curl_http_probe",
                "sqlmap_safe_probe",
                "ffuf_content_discovery",
                "nuclei_safe_templates",
                "zap_active_scan",
                "browser_verify",
                "payload_generate",
                "secret_scan_run",
                "kali_bash_exec",
            ),
            "gated_tool_ids": (),
        }
    }
    intents = _tool_intents(
        node_id="web_access_validation",
        context_plan_summary=context_plan,
        framework_summary={},
        tool_catalog={"callable_tools": []},
        resource_refs=[],
    )
    by_id = {item.tool_id: item for item in intents}
    for tool_id in (
        "curl_http_probe",
        "sqlmap_safe_probe",
        "ffuf_content_discovery",
        "nuclei_safe_templates",
        "zap_active_scan",
        "browser_verify",
        "payload_generate",
        "secret_scan_run",
    ):
        assert tool_id in by_id, f"{tool_id} missing from intents"
        assert by_id[tool_id].required is True, f"{tool_id} should be required at validation nodes"


def test_validation_node_does_not_require_tools_outside_validation_set() -> None:
    context_plan = {"tool_preflight": {"native_callable_tool_ids": ("nmap_scan",), "gated_tool_ids": ()}}
    intents = _tool_intents(
        node_id="web_access_validation",
        context_plan_summary=context_plan,
        framework_summary={},
        tool_catalog={"callable_tools": []},
        resource_refs=[],
    )
    by_id = {item.tool_id: item for item in intents}
    assert by_id["nmap_scan"].required is False
