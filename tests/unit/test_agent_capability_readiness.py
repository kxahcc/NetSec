"""Capability-readiness assertions for the multi-agent collaboration layer.

These tests prove the system not only ships the coordination primitives but
actually exposes them to the LLM and activates parallel execution by default.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.agent_execution import _rank_native_tools_for_worker  # noqa: E402
from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_legacy_v2_runtime.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig  # noqa: E402
from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    AGENT_GRAPH_TOOL_IDS,
    ATTACK_CHAIN_TOOL_IDS,
    INTERACTION_TOOL_IDS,
    _channel_verdict_minimum_effort_problems,
    _direct_model_tools,
    _initial_messages,
)
from netsec_control_plane.context_planner import _required_tool_ids  # noqa: E402
from netsec_control_plane.server import ServerSettings  # noqa: E402
from netsec_control_plane.tool_capabilities import build_agent_tool_catalog  # noqa: E402


AGENT_TOOLS = {
    "agent_view_graph",
    "agent_spawn",
    "agent_send_message",
    "agent_wait",
    "agent_finish",
    "agent_stop",
}
INTERACTION_TOOLS = {"interaction_start", "interaction_poll"}
ATTACK_CHAIN_TOOLS = {"attack_chain_view", "attack_chain_advance"}


def test_supervisor_tool_catalog_exposes_all_coordination_tools() -> None:
    catalog = build_agent_tool_catalog(
        agent_role="supervisor",
        current_phase="web_enumeration",
        max_tools=64,
    )
    exposed = {tool.tool_id for tool in catalog.callable_tools}
    assert AGENT_TOOLS <= exposed


def test_registry_constant_matches_tool_contracts() -> None:
    assert AGENT_TOOLS <= AGENT_GRAPH_TOOL_IDS
    assert INTERACTION_TOOLS <= INTERACTION_TOOL_IDS
    assert ATTACK_CHAIN_TOOLS <= ATTACK_CHAIN_TOOL_IDS


def test_interaction_tools_are_exposed_to_validation_workers() -> None:
    catalog = build_agent_tool_catalog(
        agent_role="web_asset_intelligence",
        current_phase="validation",
        max_tools=64,
    )
    exposed = {tool.tool_id for tool in catalog.callable_tools}
    assert INTERACTION_TOOLS <= exposed


def test_attack_chain_tools_are_exposed_to_supervisor() -> None:
    catalog = build_agent_tool_catalog(
        agent_role="supervisor",
        current_phase="validation",
        max_tools=64,
    )
    exposed = {tool.tool_id for tool in catalog.callable_tools}
    assert ATTACK_CHAIN_TOOLS <= exposed


def test_parallel_worker_execution_is_wired_and_enabled_by_default() -> None:
    settings = ServerSettings()
    assert settings.agent_worker_max_parallel_tasks_per_engagement >= 4
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane.test",
            max_parallel_tasks_per_engagement=settings.agent_worker_max_parallel_tasks_per_engagement,
        )
    )
    assert daemon.config.max_parallel_tasks_per_engagement >= 4
    assert daemon.snapshot()["max_parallel_tasks_per_engagement"] >= 4


def test_supervisor_prompt_actively_guides_parallel_decomposition() -> None:
    messages = _initial_messages(
        envelope={"system_prompt": "test", "node_phase": "web_enumeration"},
        task={"task_id": "task.supervisor", "worker_kind": "supervisor", "metadata": {}},
    )
    user_payload = {
        key: value
        for message in messages
        if message["role"] == "user"
        for key, value in json.loads(message["content"]).items()
    }
    assert "multi_agent_strategy" in user_payload
    assert "agent_spawn" in user_payload["multi_agent_strategy"]
    assert "agent_wait" in user_payload["multi_agent_strategy"]
    # execution_policy is role-independent policy, so it leads the system
    # message rather than the per-task payload.
    assert "agent_coordination" in messages[0]["content"]


def test_regular_worker_keeps_coordination_tools_but_no_master_strategy() -> None:
    messages = _initial_messages(
        envelope={"system_prompt": "test", "node_phase": "web_enumeration"},
        task={"task_id": "task.web", "worker_kind": "web_surface", "metadata": {}},
    )
    user_payload = json.loads(messages[2]["content"])
    assert "multi_agent_strategy" not in user_payload
    # execution_policy is role-independent policy, so it leads the system
    # message rather than the per-task payload.
    assert "agent_coordination" in messages[0]["content"]


def test_supervisor_tool_ranking_prioritizes_coordination_tools() -> None:
    tool_ids = [
        "tool_search",
        "tool_detail",
        "resource_read",
        "tool_call",
        "agent_view_graph",
        "agent_spawn",
        "agent_wait",
        "agent_finish",
        "agent_send_message",
        "agent_stop",
        "httpx_probe",
        "knowledge_search",
        "skill_search",
    ]
    ranked = _rank_native_tools_for_worker(tool_ids, worker_kind="supervisor")
    coordination_prefix = ranked[:6]
    assert set(coordination_prefix) == {
        "agent_view_graph",
        "agent_spawn",
        "agent_wait",
        "agent_finish",
        "agent_send_message",
        "agent_stop",
    }
    assert ranked.index("agent_spawn") < ranked.index("tool_search")


def test_agent_tool_catalog_carries_full_input_schemas() -> None:
    catalog = build_agent_tool_catalog(
        agent_role="web_asset_intelligence",
        current_phase="web_surface_assessment",
        tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
        mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
    )
    by_id = {
        tool.tool_id: tool
        for tool in (*catalog.callable_tools, *catalog.external_mcp_tools, *catalog.gated_tools)
    }
    for tool_id in ("agent_spawn", "agent_wait", "agent_finish", "skill_search", "skill_load", "cve_lookup"):
        row = by_id.get(tool_id)
        assert row is not None, f"{tool_id} must be present in the Agent catalog"
        assert row.input_schema, f"{tool_id} must carry a full input schema"
        assert row.input_schema.get("properties") or row.input_schema.get("type")


def test_direct_model_tools_expose_agent_skill_and_native_tools_with_schemas() -> None:
    catalog = build_agent_tool_catalog(
        agent_role="supervisor",
        current_phase="web_surface_assessment",
        tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
        mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
    )
    envelope = {
        "agent_role": "supervisor",
        "node_phase": "web_surface_assessment",
        "tool_catalog": catalog.model_dump(mode="json"),
    }
    registry = ToolRegistry.from_file(str(ROOT / "configs" / "shared" / "tool-registry.yaml"))
    tools = _direct_model_tools(envelope=envelope, registry=registry, cap=20)
    names = [str((item.get("function") or {}).get("name") or "") for item in tools]
    # G1 contract: the direct set stays bounded, and role/harness required
    # tools bypass the cap (supervisor cap=20, hard bound = cap + 32).
    assert len(names) <= 52
    harness_required = {
        "agent_spawn",
        "agent_wait",
        "agent_finish",
        "agent_view_graph",
        "agent_send_message",
        "agent_stop",
        "skill_search",
        "skill_load",
        "cve_lookup",
    }
    assert harness_required.issubset(set(names)), "harness/required tools must bypass the direct-tool cap"
    assert len(set(names)) == len(names)
    for item in tools:
        function = item.get("function") or {}
        assert function.get("parameters"), f"{function.get('name')} must carry a JSON schema"


def test_host_pentest_catalog_exposes_web_validation_toolset_up_front() -> None:
    required_tool_ids = _required_tool_ids("host_pentest", "host_pentest_running")
    catalog = build_agent_tool_catalog(
        agent_role="host_pentest",
        current_phase="host_pentest_running",
        tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
        mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
        required_tool_ids=required_tool_ids,
        max_tools=64,
    )
    ids = {tool.tool_id for tool in (*catalog.callable_tools, *catalog.gated_tools, *catalog.unavailable_tools)}
    for tool_id in (
        "curl_http_probe",
        "nuclei_safe_templates",
        "ffuf_content_discovery",
        "sqlmap_safe_probe",
        "zap_active_scan",
        "browser_verify",
        "secret_scan_run",
        "api_contract_plan",
        "cve_lookup",
        "test_identity_read",
        "hydra_wordlist_brute",
    ):
        assert tool_id in ids, f"{tool_id} must be present in the host_pentest catalog"
    callable_ids = {tool.tool_id for tool in catalog.callable_tools}
    for tool_id in ("curl_http_probe", "api_contract_plan", "cve_lookup", "test_identity_read", "secret_scan_run"):
        assert tool_id in callable_ids, f"{tool_id} must survive the cap when available"
        # 64 is the per-node cap.  The stabilised catalogue (run.stable_tool_catalog,
        # on by default) is the *union* of the node-scoped catalogues for the role,
        # because the provider caches the tool schemas: a node-scoped catalogue
        # cold-starts the prompt cache on every node change.  Being a union, it may
        # exceed the per-node cap by the handful of tools only some phases expose --
        # dropping those to hit 64 exactly would reintroduce the capability loss the
        # union exists to prevent.  Required ids are the only allowed overflow.
        assert len(catalog.callable_tools) <= 64 + len(set(required_tool_ids))


def test_channel_verdict_minimum_effort_enforcement() -> None:
    assert _channel_verdict_minimum_effort_problems(
        [
            {
                "channel_finding_id": "candidate:1",
                "verdict": "refuted",
                "evidence_ref": "ev:1",
                "attempted_alternatives": ["curl_http_probe then ffuf_content_discovery"],
            }
        ]
    ) == ()
    assert _channel_verdict_minimum_effort_problems(
        [{"channel_finding_id": "candidate:1", "verdict": "refuted", "reason": "404"}]
    )
    assert _channel_verdict_minimum_effort_problems(
        [{"channel_finding_id": "candidate:2", "verdict": "unresolved", "reason": "ambiguous"}]
    )
    assert _channel_verdict_minimum_effort_problems(
        [{"channel_finding_id": "candidate:3", "verdict": "confirmed", "evidence_ref": "ev:3"}]
    ) == ()
    assert _channel_verdict_minimum_effort_problems(
        [{"channel_finding_id": "candidate:4", "verdict": "confirmed", "reason": "response looked interesting"}]
    )
