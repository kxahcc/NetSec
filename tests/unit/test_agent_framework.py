from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "host-agent"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework import NetSecAgentGlobalState, build_netsec_v2_graph_spec, build_netsec_v2_migration_plan, detect_agent_framework_stack  # noqa: E402
from netsec_agent_framework import AgentGraphRunRequest, run_netsec_v2_graph  # noqa: E402
from netsec_agent_framework.langgraph_backend import (  # noqa: E402
    AgentFrameworkDependencyError,
    compile_netsec_v2_langgraph,
    global_state_to_langgraph_state,
)
from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402


def test_framework_stack_status_and_graph_spec_are_explicit() -> None:
    status = detect_agent_framework_stack()
    graph = build_netsec_v2_graph_spec()
    plan = build_netsec_v2_migration_plan()

    assert status.schema_version == "netsec.agent_framework_status/1"
    assert {item.name for item in status.components} >= {"langchain", "langchain_core", "langgraph"}
    assert graph.framework_target == "langgraph_state_graph"
    assert graph.entrypoint == "operator_intake"
    assert any(node.node_id == "host_pentest" and node.owns_attack_tools for node in graph.nodes)
    assert "Host Pentest is a Stage 2 node" in " ".join(graph.invariants)
    assert "global_state" in graph.long_task_capabilities
    assert "checkpoint_resume" in graph.long_task_capabilities
    assert "human_in_the_loop_interrupts" in graph.long_task_capabilities
    assert graph.checkpoint_policy["persistence_backend"] == "langgraph_checkpointer_plus_netsec_session_store"
    assert {item["lane_id"] for item in graph.state_lanes} >= {"scope_and_policy", "tool_runtime", "evidence_and_artifacts"}
    assert {item["gate_type"] for item in graph.human_interrupts} >= {"scope_confirmation", "target_selection", "high_risk_action"}
    assert "V1 Host Agent" in plan.host_stage_policy
    assert any("Host Pentest L1/L2/L3" in item for item in plan.migrate_to_langgraph)
    assert any("Tool Runtime bootstrap tools" in item for item in plan.migrate_to_langchain)


def test_global_state_maps_to_langgraph_state_without_losing_agent_controls() -> None:
    state = NetSecAgentGlobalState(
        engagement_id="eng-1",
        graph_thread_id="thread-1",
        branch_id="main",
        current_node="host_pentest",
        current_phase="l3_validation",
        approved_asset_ids=("asset-1",),
        host_run_ids=("host-run-1",),
        evidence_refs=("ev-1",),
        knowledge_refs=("knowledge:web:1",),
        skill_refs=("skill:web-safe-recon",),
        tool_manifest_hashes=("abc123",),
        pending_interrupt_ids=("approve_high_risk_host_action",),
        repair_actions=("repair_runtime_environment",),
        context_cache_key="ctx-1",
    )

    graph_state = global_state_to_langgraph_state(state)

    assert graph_state["engagement_id"] == "eng-1"
    assert graph_state["current_node"] == "host_pentest"
    assert graph_state["host_run_ids"] == ["host-run-1"]
    assert graph_state["pending_interrupt_ids"] == ["approve_high_risk_host_action"]
    assert graph_state["tool_manifest_hashes"] == ["abc123"]


def test_graph_runtime_interrupts_and_checkpoints_long_task_state() -> None:
    response = run_netsec_v2_graph(
        AgentGraphRunRequest(
            initial_state=NetSecAgentGlobalState(
                engagement_id="eng-1",
                operator_intent="test example.com",
                candidate_asset_ids=("asset-candidate-1",),
            ),
        )
    )

    assert response.schema_version == "netsec.agent_graph_run/1"
    assert response.status == "interrupted"
    assert response.final_state.current_node == "scope_confirmation"
    assert response.pending_interrupts
    assert {item.gate_type for item in response.pending_interrupts} >= {"scope_confirmation", "asset_approval"}
    assert response.checkpoints
    assert response.final_state.graph_thread_id


def test_graph_runtime_can_reach_host_stage_and_report_when_state_is_confirmed() -> None:
    response = run_netsec_v2_graph(
        AgentGraphRunRequest(
            initial_state=NetSecAgentGlobalState(
                engagement_id="eng-1",
                operator_intent="continue approved target",
                scope_snapshot_id="scope-1",
                approved_asset_ids=("asset-1",),
                web_assessment_id="assessment-1",
                selected_target_ids=("asset-1",),
                host_run_ids=("host-run-1",),
                evidence_refs=("ev-1",),
            ),
        )
    )

    assert response.status == "completed"
    assert response.final_state.current_node == "report_recovery"
    assert response.final_state.current_phase == "reporting"
    assert [item.node_id for item in response.node_runs] == [
        "operator_intake",
        "scope_confirmation",
        "web_asset_discovery",
        "web_surface_assessment",
        "target_selection",
        "host_pentest",
        "evidence_judge",
        "skill_distiller",
        "report_recovery",
    ]


def test_langgraph_compile_reports_missing_dependency_or_compiles() -> None:
    try:
        graph = compile_netsec_v2_langgraph()
    except AgentFrameworkDependencyError as exc:
        assert "LangGraph is not installed" in str(exc)
        return
    result = graph.invoke({"engagement_id": "eng-1", "scope_snapshot_id": "scope-1", "web_assessment_id": "assess-1"})
    assert "visited_nodes" in result


def test_control_plane_exposes_agent_framework_overview() -> None:
    client = TestClient(
            create_app(
                store=InMemoryControlPlaneStore(),
                settings=ServerSettings(host="127.0.0.1", port=8000),
            )
    )

    response = client.get("/agent-framework")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"]["schema_version"] == "netsec.agent_framework_status/1"
    assert payload["graph"]["framework_target"] == "langgraph_state_graph"
    assert payload["migration_plan"]["current_phase"] == "adapter_alpha"

    graph_response = client.post(
        "/agent-framework/graph:dry-run",
        json={
            "initial_state": {
                "engagement_id": "eng-1",
                "operator_intent": "test example.com",
                "candidate_asset_ids": ["asset-candidate-1"],
            }
        },
    )
    assert graph_response.status_code == 200
    graph_payload = graph_response.json()
    assert graph_payload["status"] == "interrupted"
    assert graph_payload["pending_interrupts"][0]["node_id"] == "scope_confirmation"
