from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_legacy_v2_runtime.host_target_loop import HostTargetLoopState  # noqa: E402
from netsec_agent_framework.tool_gateway import ToolGatewayResult  # noqa: E402
from netsec_legacy_v2_runtime.host_target_composition import (  # noqa: E402
    build_control_plane_tool_adapter,
    build_host_target_prompt_assembler,
)
from netsec_legacy_v2_runtime.runner_tool_mixins import _tool_index_row  # noqa: E402
from netsec_control_plane.tool_capabilities import (  # noqa: E402
    _builtin_capability_contract,
    build_agent_tool_catalog,
)


REGISTRY = ToolRegistry.from_file(str(ROOT / "configs" / "shared" / "tool-registry.yaml"))


def test_registry_tools_declare_capability_evidence_and_mutation_contracts() -> None:
    curl = REGISTRY.get("curl_http_probe")
    state_change = REGISTRY.get("http_state_change_workflow")
    canary = REGISTRY.get("canary_observe")

    assert {"http.request", "http.response_compare"}.issubset(curl.capabilities)
    assert {"response_bound", "differential"}.issubset(curl.evidence_shapes)
    assert curl.mutates_target_state is False
    assert curl.repeatable is True
    assert state_change.mutates_target_state is True
    assert state_change.repeatable is False
    assert "state_change_readback" in state_change.evidence_shapes
    assert state_change.input_schema["headers"] == "optional_string_map"
    assert {"required": ["assert_status"]} in state_change.input_schema["change"][
        "anyOf"
    ]
    assert "headers" not in state_change.input_schema["readback"]
    assert state_change.input_schema["effect_probe"]["properties"]["tool_id"][
        "enum"
    ] == ["browser_verify", "interaction_poll"]
    assert canary.capabilities == ("callback.observe",)
    assert canary.evidence_shapes == ("callback",)
    assert canary.preconditions == ("registered_canary",)


def test_model_facing_tool_description_exposes_selection_contract() -> None:
    tool = next(
        item
        for item in REGISTRY.to_deepseek_tools()
        if item["function"]["name"] == "curl_http_probe"
    )
    description = tool["function"]["description"]

    assert "capabilities=http.request,http.response_compare" in description
    assert "evidence=response_bound,differential" in description
    assert "repeatable" in description


def test_http_intruder_provider_schema_accepts_payload_array_and_valid_control() -> None:
    schema = REGISTRY.parameters_schema("http_intruder")
    properties = schema["properties"]

    assert properties["payloads"]["type"] == "array"
    assert properties["payloads"]["items"]["type"] == "string"
    assert properties["known_valid_payload"]["type"] == "string"


def test_catalog_rows_carry_structured_capability_contracts() -> None:
    catalog = build_agent_tool_catalog(
        agent_role="host_pentest",
        current_phase="l3_safe_validation",
        tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
        mcp_servers_path=str(ROOT / "runtime" / "config" / "mcp-connectors.yaml"),
    )
    rows = {
        item.tool_id: item
        for item in (*catalog.bootstrap_tools, *catalog.callable_tools, *catalog.gated_tools)
    }

    curl = rows["curl_http_probe"]
    assert "http.request" in curl.capabilities
    assert "response_bound" in curl.evidence_shapes
    assert "authorized_target" in curl.preconditions
    skill = rows["skill_search"]
    assert skill.capabilities == ("skill.discover",)
    assert skill.evidence_shapes == ()

    assembler = build_host_target_prompt_assembler(catalog)
    prompt = assembler(
        HostTargetLoopState(
            engagement_id="eng-capability",
            host_run_id="host-capability",
            target="http://target.test/",
        )
    )
    tools = {
        item["function"]["name"]: item["function"]
        for item in prompt.tools
    }
    assert "curl_http_probe" in tools
    assert "skill_search" in tools
    assert "knowledge_search" in tools
    assert "capabilities=http.request,http.response_compare" in tools[
        "curl_http_probe"
    ]["description"]
    assert prompt.segment_metrics["tool_count"] == len(prompt.tools)


def test_search_index_and_builtin_contracts_expose_equipment_semantics() -> None:
    row = _tool_index_row(
        {
            "tool_id": "browser_verify",
            "capabilities": ["browser.execute"],
            "preconditions": ["browser_runtime"],
            "evidence_shapes": ["browser_execution"],
            "mutates_target_state": False,
            "repeatable": True,
            "auth_requirement": "optional",
            "input_schema": {
                "type": "object",
                "properties": {
                    "reason": {"type": "string"},
                    "url": {"type": "string"},
                    "script": {"type": "string"},
                },
                "required": ["reason", "url"],
            },
        }
    )

    assert row["capabilities"] == ["browser.execute"]
    assert row["preconditions"] == ["browser_runtime"]
    assert row["evidence_shapes"] == ["browser_execution"]
    assert row["auth_requirement"] == "optional"
    assert row["required_arguments"] == ["reason", "url"]
    assert row["argument_keys"] == ["reason", "url", "script"]
    assert row["execute_with"] == "tool_call"
    assert _builtin_capability_contract("skill_search")[0] == ("skill.discover",)
    assert _builtin_capability_contract("knowledge_search")[0] == ("knowledge.search",)
    assert _builtin_capability_contract("interaction_poll")[0] == ("callback.observe",)
    assert _builtin_capability_contract("interaction_poll")[2] == ("callback",)


def test_challenge_solver_does_not_advertise_script_execution_evidence() -> None:
    challenge = REGISTRY.get("browser_challenge_solve")
    verifier = REGISTRY.get("browser_verify")

    assert "browser.execute" not in challenge.capabilities
    assert "browser_execution" not in challenge.evidence_shapes
    assert "browser.execute" in verifier.capabilities
    assert "browser_execution" in verifier.evidence_shapes


def test_registry_mutation_contract_controls_tool_reuse() -> None:
    executions: list[str] = []

    class Gateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            executions.append(tool_id)
            evidence_id = f"ev-{len(executions)}"
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                artifact_refs={"workflow_stdout": f"/tmp/{evidence_id}.json"},
                evidence_refs=(evidence_id,),
                request_arguments=dict(arguments),
                envelope={"envelope_id": f"toolenv-{len(executions)}"},
                evidence_records=(
                    {
                        "evidence_id": evidence_id,
                        "artifact_uri": f"/tmp/{evidence_id}.json",
                        "artifact_hash": "sha256:abc",
                    },
                ),
            )

    adapter = build_control_plane_tool_adapter(Gateway(), registry=REGISTRY)
    state = HostTargetLoopState(
        engagement_id="eng-capability",
        host_run_id="host-capability",
        target="http://target.test/",
    )
    curl_call = {
        "call_id": "curl-1",
        "tool_id": "curl_http_probe",
            "arguments": {
                "url": "http://target.test/",
                "reason": "Read the current target response.",
            },
    }
    first_curl = adapter((curl_call,), state)[0]
    reused_curl = adapter(
        ({**curl_call, "call_id": "curl-2"},),
        state.model_copy(update={"recent_results": [first_curl]}),
    )[0]
    assert reused_curl["status"] == "reused_prior_result"

    state_change_call = {
        "call_id": "state-1",
        "tool_id": "http_state_change_workflow",
        "arguments": {
            "reason": "state change",
                "change": {
                    "url": "http://target.test/change",
                    "assert_contains": "changed",
                },
                "rollback": {
                    "url": "http://target.test/rollback",
                    "assert_contains": "restored",
                },
                "readback": {
                    "url": "http://target.test/change",
                    "assert_contains": "restored",
                },
        },
    }
    first_change = adapter((state_change_call,), state)[0]
    second_change = adapter(
        ({**state_change_call, "call_id": "state-2"},),
        state.model_copy(update={"recent_results": [first_change]}),
    )[0]

    assert second_change["status"] == "reused_prior_result"
    assert second_change["reused_from_call_id"] == "state-1"
    assert second_change["observation_control"]["suppressed_duplicate_mutation"] is True
    assert executions == [
        "curl_http_probe",
        "http_state_change_workflow",
    ]
