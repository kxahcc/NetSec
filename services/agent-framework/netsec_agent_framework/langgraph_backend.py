from __future__ import annotations

from collections.abc import Callable
from typing import Any, NotRequired, TypedDict

from .graph_spec import build_netsec_v2_graph_spec
from .state import NetSecAgentGlobalState


class AgentFrameworkDependencyError(RuntimeError):
    """Raised when LangGraph execution is requested before dependencies are installed."""


class NetSecV2GraphState(TypedDict, total=False):
    engagement_id: str
    operator_intent: str
    scope_snapshot_id: str
    approved_asset_ids: list[str]
    web_assessment_id: str
    selected_target_ids: list[str]
    host_run_ids: list[str]
    evidence_refs: list[str]
    skill_refs: list[str]
    knowledge_refs: list[str]
    blockers: list[str]
    next_action: str
    current_node: str
    visited_nodes: NotRequired[list[str]]
    pending_interrupt_ids: NotRequired[list[str]]
    repair_actions: NotRequired[list[str]]
    context_cache_key: NotRequired[str]
    tool_manifest_hashes: NotRequired[list[str]]


NodeHandler = Callable[[NetSecV2GraphState], dict[str, Any]]


def compile_netsec_v2_langgraph(
    *,
    node_handlers: dict[str, NodeHandler] | None = None,
    checkpointer: Any | None = None,
) -> Any:
    """Compile the canonical NetSec V2 graph as a LangGraph StateGraph.

    The default handlers are safe no-op state annotators. Production code should
    inject handlers that call Control Plane services, Web Asset workers, Host
    runtime, Evidence Judge and Skill Distiller. This keeps the graph backend
    mature without giving the framework ownership of NetSec safety semantics.
    """

    try:
        from langgraph.graph import END, StateGraph
    except ImportError as exc:  # pragma: no cover - exercised when optional deps absent
        raise AgentFrameworkDependencyError(
            "LangGraph is not installed. Install requirements.txt before enabling graph-backed Agent execution."
        ) from exc

    spec = build_netsec_v2_graph_spec()
    handlers = node_handlers or {}
    graph = StateGraph(NetSecV2GraphState)
    for node in spec.nodes:
        graph.add_node(node.node_id, handlers.get(node.node_id, _default_node_handler(node.node_id)))
    graph.set_entry_point(spec.entrypoint)
    graph.add_edge("operator_intake", "scope_confirmation")
    graph.add_conditional_edges(
        "scope_confirmation",
        _route_after_scope,
        {
            "web_asset_discovery": "web_asset_discovery",
            "report_recovery": "report_recovery",
        },
    )
    graph.add_edge("web_asset_discovery", "web_surface_assessment")
    graph.add_conditional_edges(
        "web_surface_assessment",
        _route_after_web_assessment,
        {
            "target_selection": "target_selection",
            "report_recovery": "report_recovery",
        },
    )
    graph.add_conditional_edges(
        "target_selection",
        _route_after_target_selection,
        {
            "host_pentest": "host_pentest",
            "report_recovery": "report_recovery",
        },
    )
    graph.add_edge("host_pentest", "evidence_judge")
    graph.add_conditional_edges(
        "evidence_judge",
        _route_after_evidence_judge,
        {
            "host_pentest": "host_pentest",
            "skill_distiller": "skill_distiller",
            "report_recovery": "report_recovery",
        },
    )
    graph.add_edge("skill_distiller", "report_recovery")
    graph.add_edge("report_recovery", END)
    if checkpointer is not None:
        return graph.compile(checkpointer=checkpointer)
    return graph.compile()


def global_state_to_langgraph_state(state: NetSecAgentGlobalState) -> NetSecV2GraphState:
    return {
        "engagement_id": state.engagement_id,
        "operator_intent": state.operator_intent,
        "scope_snapshot_id": state.scope_snapshot_id,
        "approved_asset_ids": list(state.approved_asset_ids),
        "web_assessment_id": state.web_assessment_id,
        "selected_target_ids": list(state.selected_target_ids),
        "host_run_ids": list(state.host_run_ids),
        "evidence_refs": list(state.evidence_refs),
        "skill_refs": list(state.skill_refs),
        "knowledge_refs": list(state.knowledge_refs),
        "blockers": list(state.blockers),
        "next_action": state.next_action,
        "current_node": state.current_node,
        "pending_interrupt_ids": list(state.pending_interrupt_ids),
        "repair_actions": list(state.repair_actions),
        "context_cache_key": state.context_cache_key,
        "tool_manifest_hashes": list(state.tool_manifest_hashes),
    }


def _default_node_handler(node_id: str) -> NodeHandler:
    def handler(state: NetSecV2GraphState) -> dict[str, Any]:
        visited = [*state.get("visited_nodes", []), node_id]
        return {
            "current_node": node_id,
            "visited_nodes": visited,
            "next_action": f"{node_id} completed by placeholder LangGraph adapter; attach NetSec service handler.",
        }

    return handler


def _route_after_scope(state: NetSecV2GraphState) -> str:
    if state.get("blockers"):
        return "report_recovery"
    return "web_asset_discovery" if state.get("scope_snapshot_id") else "report_recovery"


def _route_after_web_assessment(state: NetSecV2GraphState) -> str:
    if state.get("blockers"):
        return "report_recovery"
    return "target_selection" if state.get("web_assessment_id") else "report_recovery"


def _route_after_target_selection(state: NetSecV2GraphState) -> str:
    return "host_pentest" if state.get("host_run_ids") else "report_recovery"


def _route_after_evidence_judge(state: NetSecV2GraphState) -> str:
    blockers = state.get("blockers") or []
    if any("repair_host" in blocker for blocker in blockers):
        return "host_pentest"
    if state.get("evidence_refs"):
        return "skill_distiller"
    return "report_recovery"
