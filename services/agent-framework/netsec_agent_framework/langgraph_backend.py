from __future__ import annotations

from collections.abc import Callable
from typing import Any, NotRequired, TypedDict

from .graph_semantics import build_node_patch
from .graph_spec import build_netsec_v2_graph_spec
from .models import AgentGraphNode
from .state import NetSecAgentGlobalState


class AgentFrameworkDependencyError(RuntimeError):
    """Raised when LangGraph execution is requested before dependencies are installed."""


class NetSecV2GraphState(TypedDict, total=False):
    schema_version: str
    engagement_id: str
    mission_id: str
    conversation_id: str
    graph_run_id: str
    parent_mission_id: str
    graph_thread_id: str
    branch_id: str
    parent_branch_id: str
    current_node: str
    current_phase: str
    autonomy_mode: str
    operator_intent: str
    scope_snapshot_id: str
    candidate_asset_ids: list[str]
    approved_asset_ids: list[str]
    web_assessment_id: str
    selected_target_ids: list[str]
    host_run_ids: list[str]
    active_worker_ids: list[str]
    evidence_refs: list[str]
    skill_refs: list[str]
    loaded_skill_names: list[str]
    knowledge_refs: list[str]
    blockers: list[str]
    next_action: str
    visited_nodes: NotRequired[list[str]]
    pending_interrupt_ids: NotRequired[list[str]]
    repair_actions: NotRequired[list[str]]
    context_cache_key: NotRequired[str]
    tool_manifest_hashes: NotRequired[list[str]]
    conversation_memory_refs: NotRequired[list[str]]
    metrics: NotRequired[dict[str, int | float | str | bool]]
    metadata: NotRequired[dict[str, Any]]


NodeHandler = Callable[[NetSecV2GraphState], dict[str, Any]]


def compile_netsec_v2_langgraph(
    *,
    node_handlers: dict[str, NodeHandler] | None = None,
    checkpointer: Any | None = None,
    entrypoint: str | None = None,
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
    graph.set_entry_point(entrypoint or spec.entrypoint)
    graph.add_edge("operator_intake", "scope_confirmation")
    graph.add_conditional_edges(
        "scope_confirmation",
        _route_after_scope,
        {
            "web_asset_discovery": "web_asset_discovery",
            "target_selection": "target_selection",
            "report_recovery": "report_recovery",
        },
    )
    graph.add_conditional_edges(
        "web_asset_discovery",
        _route_after_discovery,
        {
            "asset_review": "asset_review",
            "target_selection": "target_selection",
            "wait_for_workers": END,
        },
    )
    graph.add_edge("asset_review", "web_surface_assessment")
    graph.add_conditional_edges(
        "web_surface_assessment",
        _route_after_web_assessment,
        {
            "stage1_summary": "stage1_summary",
            "wait_for_workers": END,
        },
    )
    graph.add_conditional_edges(
        "stage1_summary",
        _route_after_stage1_summary,
        {
            "target_selection": "target_selection",
            "report_recovery": "report_recovery",
            "wait_for_workers": END,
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
        "schema_version": state.schema_version,
        "engagement_id": state.engagement_id,
        "mission_id": state.mission_id,
        "conversation_id": state.conversation_id,
        "graph_run_id": state.graph_run_id,
        "parent_mission_id": state.parent_mission_id,
        "graph_thread_id": state.graph_thread_id,
        "branch_id": state.branch_id,
        "parent_branch_id": state.parent_branch_id,
        "current_node": state.current_node,
        "current_phase": state.current_phase,
        "autonomy_mode": state.autonomy_mode,
        "operator_intent": state.operator_intent,
        "scope_snapshot_id": state.scope_snapshot_id,
        "candidate_asset_ids": list(state.candidate_asset_ids),
        "approved_asset_ids": list(state.approved_asset_ids),
        "web_assessment_id": state.web_assessment_id,
        "selected_target_ids": list(state.selected_target_ids),
        "host_run_ids": list(state.host_run_ids),
        "active_worker_ids": list(state.active_worker_ids),
        "evidence_refs": list(state.evidence_refs),
        "skill_refs": list(state.skill_refs),
        "loaded_skill_names": list(state.loaded_skill_names),
        "knowledge_refs": list(state.knowledge_refs),
        "blockers": list(state.blockers),
        "next_action": state.next_action,
        "pending_interrupt_ids": list(state.pending_interrupt_ids),
        "repair_actions": list(state.repair_actions),
        "context_cache_key": state.context_cache_key,
        "tool_manifest_hashes": list(state.tool_manifest_hashes),
        "conversation_memory_refs": list(state.conversation_memory_refs),
        "metrics": dict(state.metrics),
        "metadata": dict(state.metadata),
    }


def langgraph_state_to_global_state(
    graph_state: NetSecV2GraphState,
    *,
    base_state: NetSecAgentGlobalState,
) -> NetSecAgentGlobalState:
    """Merge a LangGraph state snapshot back into the canonical NetSec state."""

    updates: dict[str, Any] = {}
    for field in (
        "engagement_id",
        "mission_id",
        "conversation_id",
        "graph_run_id",
        "parent_mission_id",
        "graph_thread_id",
        "branch_id",
        "parent_branch_id",
        "current_node",
        "current_phase",
        "autonomy_mode",
        "operator_intent",
        "scope_snapshot_id",
        "web_assessment_id",
        "context_cache_key",
        "next_action",
    ):
        if field in graph_state:
            updates[field] = graph_state.get(field) or ""
    for field in (
        "candidate_asset_ids",
        "approved_asset_ids",
        "selected_target_ids",
        "host_run_ids",
        "active_worker_ids",
        "pending_interrupt_ids",
        "evidence_refs",
        "knowledge_refs",
        "skill_refs",
        "loaded_skill_names",
        "tool_manifest_hashes",
        "conversation_memory_refs",
        "blockers",
        "repair_actions",
    ):
        if field in graph_state:
            updates[field] = tuple(str(item) for item in (graph_state.get(field) or []))
    if "metrics" in graph_state:
        updates["metrics"] = dict(graph_state.get("metrics") or {})
    metadata = dict(base_state.metadata)
    metadata.update(dict(graph_state.get("metadata") or {}))
    if "visited_nodes" in graph_state:
        metadata["langgraph_visited_nodes"] = list(graph_state.get("visited_nodes") or [])
    updates["metadata"] = metadata
    return base_state.model_copy(update=updates)


def build_netsec_dry_run_node_handlers() -> dict[str, NodeHandler]:
    """Build LangGraph handlers that preserve NetSec's dry-run transition semantics.

    These are framework-native handlers, not production scanner actions. They
    let the Control Plane execute the compiled graph, emit per-node updates and
    validate HITL/checkpoint behavior while individual Web/Host services are
    wired into the same node contracts.
    """

    spec = build_netsec_v2_graph_spec()
    return {node.node_id: _dry_run_node_handler(node) for node in spec.nodes}


def _dry_run_node_handler(node: AgentGraphNode) -> NodeHandler:
    node_id = node.node_id

    def handler(state: NetSecV2GraphState) -> dict[str, Any]:
        global_state = langgraph_state_to_global_state(state, base_state=NetSecAgentGlobalState())
        patch = _graph_patch(build_node_patch(node, global_state))
        visited = [*state.get("visited_nodes", []), node_id]
        patch["visited_nodes"] = visited
        return patch

    return handler


def _default_node_handler(node_id: str) -> NodeHandler:
    def handler(state: NetSecV2GraphState) -> dict[str, Any]:
        visited = [*state.get("visited_nodes", []), node_id]
        return {
            "current_node": node_id,
            "visited_nodes": visited,
            "next_action": f"{node_id} completed by placeholder LangGraph adapter; attach NetSec service handler.",
        }

    return handler


def _graph_patch(patch: dict[str, Any]) -> dict[str, Any]:
    converted: dict[str, Any] = {}
    for key, value in patch.items():
        if isinstance(value, tuple):
            converted[key] = list(value)
        elif isinstance(value, dict):
            converted[key] = dict(value)
        else:
            converted[key] = value
    return converted


def _route_after_scope(state: NetSecV2GraphState) -> str:
    if state.get("blockers"):
        return "report_recovery"
    if not state.get("scope_snapshot_id"):
        return "report_recovery"
    if _supervisor_prefers_direct_host(state) and _has_target_selection_basis(state):
        return "target_selection"
    return "web_asset_discovery"


def _route_after_discovery(state: NetSecV2GraphState) -> str:
    if _supervisor_prefers_direct_host(state) and _has_target_selection_basis(state):
        return "target_selection"
    if _service_handler_pending(state, "web_asset_discovery"):
        return "wait_for_workers"
    return "asset_review"


def _route_after_web_assessment(state: NetSecV2GraphState) -> str:
    if _service_handler_pending(state, "web_surface_assessment"):
        return "wait_for_workers"
    return "stage1_summary"


def _route_after_stage1_summary(state: NetSecV2GraphState) -> str:
    if _service_handler_pending(state, "stage1_summary"):
        return "wait_for_workers"
    metrics = state.get("metrics") if isinstance(state.get("metrics"), dict) else {}
    completion = str(metrics.get("stage1_completion_status") or "").strip()
    if completion == "handoff_ready" or (not completion and _has_target_selection_basis(state)):
        return "target_selection"
    return "report_recovery"


def _route_after_target_selection(state: NetSecV2GraphState) -> str:
    return "host_pentest" if state.get("host_run_ids") else "report_recovery"


def _route_after_evidence_judge(state: NetSecV2GraphState) -> str:
    blockers = state.get("blockers") or []
    if any("repair_host" in blocker for blocker in blockers):
        return "host_pentest"
    if state.get("evidence_refs"):
        return "skill_distiller"
    return "report_recovery"


def _supervisor_prefers_direct_host(state: NetSecV2GraphState) -> bool:
    return _metadata_start_phase(state) == "host_pentest_direct_review"


def _metadata_start_phase(state: NetSecV2GraphState) -> str:
    metadata = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
    route = metadata.get("operator_intake_route") if isinstance(metadata, dict) else None
    if isinstance(route, dict):
        value = str(route.get("recommended_start_phase") or "").strip()
        if value:
            return value
    return str(metadata.get("operator_intake_start_phase") or metadata.get("start_phase_hint") or "").strip()


def _has_target_selection_basis(state: NetSecV2GraphState) -> bool:
    if state.get("web_assessment_id") or state.get("selected_target_ids") or state.get("host_run_ids"):
        return True
    metadata = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
    ready_ids = metadata.get("stage2_ready_asset_ids") if isinstance(metadata, dict) else None
    if isinstance(ready_ids, (list, tuple, set)) and any(str(item).strip() for item in ready_ids):
        return True
    return False


def _service_handler_pending(state: NetSecV2GraphState, node_id: str) -> bool:
    metadata = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
    records = metadata.get("service_handler_results") if isinstance(metadata, dict) else None
    latest = records[-1] if isinstance(records, list) and records and isinstance(records[-1], dict) else {}
    audit_payload = latest.get("audit_payload") if isinstance(latest.get("audit_payload"), dict) else {}
    return (
        str(metadata.get("last_service_handler_node") or "") == node_id
        # A failed/blocked Worker generation is terminal for the individual
        # tasks, but it is not a successful graph transition.  Keep the graph
        # on this node so retry/repair can replace the failed generation before
        # asset review or Stage 1 summary is allowed to advance.
        and str(metadata.get("last_service_handler_status") or "")
        in {"deferred", "failed", "blocked"}
        and str(audit_payload.get("handler_mode") or "") == "production_plan"
    )
