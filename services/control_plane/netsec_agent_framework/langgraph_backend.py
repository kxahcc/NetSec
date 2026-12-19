from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any, NotRequired, TypedDict

from .graph_semantics import (
    GraphRoutingError,
    build_node_patch,
    graph_router_for,
)
from .graph_spec import canonical_graph_spec
from .models import AgentGraphNode
from .state import NetSecAgentGlobalState


class AgentFrameworkDependencyError(RuntimeError):
    """Raised when LangGraph execution is requested before dependencies are installed."""


def _add_spec_routed_edges(graph: Any, spec: Any, router: Any, *, end_sentinel: Any) -> None:
    """Compile every branch the spec declares, evaluated by the graph's router.

    The alternative shape -- a table of route functions keyed by node name inside
    the compiler -- is how a spec ends up describing branches that never reach the
    running graph: the compiler only knows the names it was told about.  Here the
    spec supplies both the branches and their targets, and the router only says
    which declared condition holds.
    """

    sources: list[str] = []
    for edge in spec.edges:
        if edge.framework_target not in {"langgraph_conditional_edge", "langgraph_send"}:
            continue
        if edge.source not in sources:
            sources.append(edge.source)

    for source in sources:
        mapping: dict[str, Any] = {}
        for edge in spec.edges:
            if edge.source != source:
                continue
            if edge.framework_target not in {"langgraph_conditional_edge", "langgraph_send"}:
                continue
            for target in tuple(edge.fanout_targets) or (edge.target,):
                key = "END" if target == "END" else target
                mapping[key] = end_sentinel if target == "END" else target

        def route(state: Any, *, _source: str = source) -> str:
            target = router(_source, state)
            return "END" if target in {"", "END"} else target

        graph.add_conditional_edges(source, route, mapping)


def _last_write_wins(left: Any, right: Any) -> Any:
    """Reducer for scalar keys under concurrent branches."""
    return right


def _dedupe_merge(left: Any, right: Any) -> list:
    """Reducer that concatenates and dedupes ordered list keys."""
    merged: list = []
    seen: set = set()
    for item in (*list(left or ()), *list(right or ())):
        key = repr(sorted(item.items())) if isinstance(item, dict) else item
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def _dict_merge(left: Any, right: Any) -> dict:
    """Reducer for metadata dictionaries."""
    return {**(left or {}), **(right or {})}


class NetSecV2GraphState(TypedDict, total=False):
    schema_version: Annotated[str, _last_write_wins]
    engagement_id: Annotated[str, _last_write_wins]
    mission_id: Annotated[str, _last_write_wins]
    conversation_id: Annotated[str, _last_write_wins]
    graph_run_id: Annotated[str, _last_write_wins]
    parent_mission_id: Annotated[str, _last_write_wins]
    graph_thread_id: Annotated[str, _last_write_wins]
    branch_id: Annotated[str, _last_write_wins]
    parent_branch_id: Annotated[str, _last_write_wins]
    current_node: Annotated[str, _last_write_wins]
    current_phase: Annotated[str, _last_write_wins]
    autonomy_mode: Annotated[str, _last_write_wins]
    operator_intent: Annotated[str, _last_write_wins]
    scope_snapshot_id: Annotated[str, _last_write_wins]
    candidate_asset_ids: Annotated[list[str], _dedupe_merge]
    approved_asset_ids: Annotated[list[str], _dedupe_merge]
    web_assessment_id: Annotated[str, _last_write_wins]
    selected_target_ids: Annotated[list[str], _dedupe_merge]
    host_run_ids: Annotated[list[str], _dedupe_merge]
    active_worker_ids: Annotated[list[str], _dedupe_merge]
    evidence_refs: Annotated[list[str], _dedupe_merge]
    skill_refs: Annotated[list[str], _dedupe_merge]
    loaded_skill_names: Annotated[list[str], _dedupe_merge]
    knowledge_refs: Annotated[list[str], _dedupe_merge]
    blockers: Annotated[list[str], _dedupe_merge]
    next_action: Annotated[str, _last_write_wins]
    model_routing_enabled: NotRequired[Annotated[bool, _last_write_wins]]
    model_next_proposal: NotRequired[Annotated[str, _last_write_wins]]
    visited_nodes: NotRequired[Annotated[list[str], _dedupe_merge]]
    pending_interrupt_ids: NotRequired[Annotated[list[str], _dedupe_merge]]
    repair_actions: NotRequired[Annotated[list[str], _dedupe_merge]]
    context_cache_key: NotRequired[Annotated[str, _last_write_wins]]
    tool_manifest_hashes: NotRequired[Annotated[list[str], _dedupe_merge]]
    conversation_memory_refs: NotRequired[Annotated[list[str], _dedupe_merge]]
    metrics: NotRequired[Annotated[dict[str, int | float | str | bool], _dict_merge]]
    metadata: NotRequired[Annotated[dict[str, Any], _dict_merge]]
    # The obligation graph's own state: which obligations exist, which batch the
    # supervisor chose, which one is being proved, and what a verdict is missing.
    # A graph may only route on state its runtime actually carries.
    selected_obligation_ids: NotRequired[Annotated[list[str], _last_write_wins]]
    obligation_missing: NotRequired[Annotated[list[str], _dedupe_merge]]


NodeHandler = Callable[[NetSecV2GraphState], dict[str, Any]]


def compile_netsec_v2_langgraph(
    *,
    node_handlers: dict[str, NodeHandler] | None = None,
    checkpointer: Any | None = None,
    entrypoint: str | None = None,
    spec: Any | None = None,
) -> Any:
    """Compile the canonical NetSec V2 graph as a LangGraph StateGraph.

    The default handlers are safe no-op state annotators. Production code should
    inject handlers that call Control Plane services, Web Asset workers, Host
    runtime, Evidence Judge and Skill Distiller. This keeps the graph backend
    mature without giving the framework ownership of NetSec safety semantics.

    ``spec`` defaults to the canonical product graph; a custom spec is accepted
    for validation/minimal-fan-out tests without altering production behavior.
    """

    try:
        from langgraph.graph import END, StateGraph
        from langgraph.types import Send
    except ImportError as exc:  # pragma: no cover - exercised when optional deps absent
        raise AgentFrameworkDependencyError(
            "LangGraph is not installed. Install requirements.txt before enabling graph-backed Agent execution."
        ) from exc

    spec = spec or canonical_graph_spec()
    handlers = node_handlers or {}
    graph = StateGraph(NetSecV2GraphState)
    for node in spec.nodes:
        graph.add_node(node.node_id, handlers.get(node.node_id, _default_node_handler(node.node_id)))
    graph.set_entry_point(entrypoint or spec.entrypoint)


    for edge in spec.edges:
        if edge.framework_target == "langgraph_edge":
            graph.add_edge(edge.source, END if edge.target == "END" else edge.target)

    spec_node_ids = {node.node_id for node in spec.nodes}
    router = graph_router_for(spec)
    if router is not None:
        # A graph that brings its own edge semantics: every branch it declares is
        # compiled from the spec, evaluated by the graph's router.  Nothing is skipped,
        # and the compiled branches are the spec's branches.
        _add_spec_routed_edges(graph, spec, router, end_sentinel=END)
    else:
        # No router: a fan-out is still compilable ("hand this node to each of these
        # targets"), but a conditional branch is not -- which condition holds is the
        # graph's own vocabulary, and a compiler that guessed would compile branches
        # nobody takes.  The table of route functions that used to answer here was
        # deleted with the methodology graph it served (C63, 2026-09-18).
        _add_declared_send_edges(graph, spec, end_sentinel=END, send_factory=Send)
        unroutable = sorted(
            {
                f"{edge.source}->{edge.condition or 'END'}"
                for edge in spec.edges
                if edge.framework_target == "langgraph_conditional_edge"
                and edge.source in spec_node_ids
            }
        )
        if unroutable:
            raise GraphRoutingError(
                f"graph {spec.graph_id!r} declares conditional edges nothing can evaluate: "
                + ", ".join(unroutable)
                + "; give the graph a router (see graph_semantics.graph_router_for)"
            )
    if checkpointer is not None:
        return graph.compile(checkpointer=checkpointer)
    return graph.compile()


def _add_declared_send_edges(
    graph: Any, spec: Any, *, end_sentinel: Any, send_factory: Any
) -> None:
    """Compile the spec's declared fan-out edges: one Send per target, no router needed."""

    targets_by_source: dict[str, tuple[str, ...]] = {}
    for edge in spec.edges:
        if edge.framework_target != "langgraph_send":
            continue
        targets = tuple(
            end_sentinel if target == "END" else target for target in edge.fanout_targets
        )
        existing = targets_by_source.get(edge.source)
        targets_by_source[edge.source] = tuple(
            dict.fromkeys((*(existing or ()), *targets))
        )

    def _send_route(targets: tuple[str, ...]):
        def route(_state: Any) -> list[Any]:
            return [send_factory(target, {}) for target in targets]

        return route

    for source, targets in targets_by_source.items():
        graph.add_conditional_edges(source, _send_route(targets), {})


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
        "model_routing_enabled": bool(state.metadata.get("model_routing_enabled", False)),
        "model_next_proposal": str(state.metadata.get("model_next_proposal") or ""),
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
    if "model_routing_enabled" in graph_state:
        metadata["model_routing_enabled"] = bool(graph_state.get("model_routing_enabled"))
    if "model_next_proposal" in graph_state:
        metadata["model_next_proposal"] = str(graph_state.get("model_next_proposal") or "")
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

    spec = canonical_graph_spec()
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
