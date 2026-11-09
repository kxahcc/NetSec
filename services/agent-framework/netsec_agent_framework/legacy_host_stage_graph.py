"""Read-only legacy Host stage graph retained for historical run projections."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any, Literal, NotRequired, TypedDict

from pydantic import BaseModel, ConfigDict, Field

from .graph_spec import canonical_graph_spec
from .graph_semantics import resolve_model_route
from .langgraph_backend import AgentFrameworkDependencyError
from .models import AgentGraphEdge, AgentGraphNode, AgentGraphSpec


HostStageStatus = Literal["running", "waiting_user", "repairing", "completed", "blocked"]

def _last_write_wins(left: Any, right: Any) -> Any:
    """LangGraph reducer for scalar phase/status keys under concurrent branches."""
    return right


def _dedupe_merge(left: Any, right: Any) -> list:
    """LangGraph reducer that concatenates and dedupes ordered ref lists.

    The Host stage patch already emits the full merged list (existing + new);
    applying a plain operator.add would double the existing entries. Deduping
    makes the reducer idempotent for both sequential and fan-out supersteps.
    """
    merged: list = []
    seen: set = set()
    for item in (*list(left or ()), *list(right or ())):
        if isinstance(item, dict):
            try:
                key = repr(sorted(item.items()))
            except Exception:
                key = repr(item)
        else:
            key = item
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def _dict_merge(left: Any, right: Any) -> dict:
    """LangGraph reducer for metadata dictionaries."""
    return {**(left or {}), **(right or {})}



class HostPentestStageState(BaseModel):
    """Canonical Host Pentest subgraph state for the V2 Host Agent.

    This contract keeps L1/L2/L3, PoC strategy, command primitive, L4/L5,
    evidence judging, reflection and checkpoint recovery inside the same
    LangGraph/Tool Runtime execution model used by the Web Asset stage.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.host_pentest_stage_state/1"] = "netsec.host_pentest_stage_state/1"
    engagement_id: str = ""
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""
    parent_mission_id: str = ""
    host_run_id: str = ""
    handoff_id: str = ""
    target_asset_id: str = ""
    target: str = ""
    phase: str = "host_context_bootstrap"
    status: HostStageStatus = "running"
    risk_mode: str = "safe_mode"
    autonomy_mode: str = "bounded_exploration"
    # Stage 1 handed-off web attack channels (candidate_findings with
    # channel_type/url/param/method). These are mandatory inputs for L2: every
    # channel must receive a validation work order before the node can close.
    attack_channels: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    # Web-led proof-loop lanes: existence refs prove a channel is reachable and
    # responsive (L2'), access refs prove authorization/sensitive-data or
    # injection conditions (L3'). They converge into the shared evidence judge
    # and, when validated, feed server-side escalation (PoC -> L4 -> L5).
    web_existence_refs: tuple[str, ...] = Field(default_factory=tuple)
    web_access_refs: tuple[str, ...] = Field(default_factory=tuple)
    credential_accepted_refs: tuple[str, ...] = Field(default_factory=tuple)
    authenticated_surface_refs: tuple[str, ...] = Field(default_factory=tuple)
    service_finding_refs: tuple[str, ...] = Field(default_factory=tuple)
    hypothesis_refs: tuple[str, ...] = Field(default_factory=tuple)
    work_order_refs: tuple[str, ...] = Field(default_factory=tuple)
    attack_path_refs: tuple[str, ...] = Field(default_factory=tuple)
    l3_candidate_refs: tuple[str, ...] = Field(default_factory=tuple)
    poc_strategy_refs: tuple[str, ...] = Field(default_factory=tuple)
    command_primitive_refs: tuple[str, ...] = Field(default_factory=tuple)
    l4_control_refs: tuple[str, ...] = Field(default_factory=tuple)
    l5_impact_refs: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    checkpoint_refs: tuple[str, ...] = Field(default_factory=tuple)
    resume_plan_refs: tuple[str, ...] = Field(default_factory=tuple)
    failure_attribution_refs: tuple[str, ...] = Field(default_factory=tuple)
    tool_result_envelope_refs: tuple[str, ...] = Field(default_factory=tuple)
    tool_result_resource_refs: tuple[str, ...] = Field(default_factory=tuple)
    knowledge_refs: tuple[str, ...] = Field(default_factory=tuple)
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    loaded_skill_names: tuple[str, ...] = Field(default_factory=tuple)
    tool_manifest_hashes: tuple[str, ...] = Field(default_factory=tuple)
    pending_gate_ids: tuple[str, ...] = Field(default_factory=tuple)
    repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    terminal_markers: tuple[str, ...] = Field(default_factory=tuple)
    next_action: str = ""
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class HostPentestLangGraphState(TypedDict, total=False):
    engagement_id: str
    mission_id: str
    conversation_id: str
    graph_run_id: str
    parent_mission_id: str
    host_run_id: str
    handoff_id: str
    target_asset_id: str
    target: str
    phase: Annotated[str, _last_write_wins]
    status: Annotated[str, _last_write_wins]
    risk_mode: Annotated[str, _last_write_wins]
    autonomy_mode: Annotated[str, _last_write_wins]
    attack_channels: Annotated[list[dict[str, Any]], _dedupe_merge]
    web_existence_refs: Annotated[list[str], _dedupe_merge]
    web_access_refs: Annotated[list[str], _dedupe_merge]
    credential_accepted_refs: Annotated[list[str], _dedupe_merge]
    authenticated_surface_refs: Annotated[list[str], _dedupe_merge]
    service_finding_refs: Annotated[list[str], _dedupe_merge]
    hypothesis_refs: Annotated[list[str], _dedupe_merge]
    work_order_refs: Annotated[list[str], _dedupe_merge]
    attack_path_refs: Annotated[list[str], _dedupe_merge]
    l3_candidate_refs: Annotated[list[str], _dedupe_merge]
    poc_strategy_refs: Annotated[list[str], _dedupe_merge]
    command_primitive_refs: Annotated[list[str], _dedupe_merge]
    l4_control_refs: Annotated[list[str], _dedupe_merge]
    l5_impact_refs: Annotated[list[str], _dedupe_merge]
    evidence_refs: Annotated[list[str], _dedupe_merge]
    checkpoint_refs: Annotated[list[str], _dedupe_merge]
    resume_plan_refs: Annotated[list[str], _dedupe_merge]
    failure_attribution_refs: Annotated[list[str], _dedupe_merge]
    tool_result_envelope_refs: Annotated[list[str], _dedupe_merge]
    tool_result_resource_refs: Annotated[list[str], _dedupe_merge]
    knowledge_refs: Annotated[list[str], _dedupe_merge]
    skill_refs: Annotated[list[str], _dedupe_merge]
    loaded_skill_names: Annotated[list[str], _dedupe_merge]
    tool_manifest_hashes: Annotated[list[str], _dedupe_merge]
    pending_gate_ids: Annotated[list[str], _dedupe_merge]
    repair_actions: Annotated[list[str], _dedupe_merge]
    blockers: Annotated[list[str], _last_write_wins]
    terminal_markers: Annotated[list[str], _dedupe_merge]
    next_action: Annotated[str, _last_write_wins]
    model_routing_enabled: NotRequired[Annotated[bool, _last_write_wins]]
    model_next_proposal: NotRequired[Annotated[str, _last_write_wins]]
    visited_nodes: NotRequired[Annotated[list[str], _dedupe_merge]]
    metadata: NotRequired[Annotated[dict[str, Any], _dict_merge]]


HostNodeHandler = Callable[[HostPentestLangGraphState], dict[str, Any]]


_HOST_GRAPH_METADATA_KEYS = frozenset({
    "requires_web_channel_review",
    "resume_prepared",
    "approved_gate_consumed",
    "requires_poc_strategy",
    "requires_command_primitive",
    "requires_l4",
    "requires_l5",
})


def _host_graph_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Project only graph-routing control facts into LangGraph state."""
    return {
        key: value
        for key, value in (metadata or {}).items()
        if key in _HOST_GRAPH_METADATA_KEYS
        and isinstance(value, (str, int, float, bool))
    }


def build_host_pentest_graph_spec() -> AgentGraphSpec:
    from .graph_consistency import ensure_graph_spec_valid

    return ensure_graph_spec_valid(AgentGraphSpec(
        graph_id="netsec-v2-host-pentest-stage-graph",
        title="NetSec V2 Host Pentest L1-L5 Agent Subgraph",
        entrypoint="host_context_bootstrap",
        terminal_nodes=("host_report_recovery",),
        state_contract={
            "host_run_id": "Isolated Host Pentest run created from PentestHandoff.",
            "handoff_id": "Versioned V2 handoff that binds scope, target, evidence and selected Skills.",
            "target_asset_id": "Approved asset being tested in this isolated Host run.",
            "attack_channels": "Stage 1 handed-off web attack channels (candidate_findings) with channel_type/url/param/method; mandatory input for Web-led validation lanes.",
            "web_existence_refs": "Web-led L2 existence proof refs: channel reachable, responsive and worth validating.",
            "web_access_refs": "Web-led L3 access/authorization/sensitive-data or injection validation proof refs.",
            "service_finding_refs": "L1 port/service findings and parser-backed observations.",
            "hypothesis_refs": "L2 vulnerability hypotheses tied to service/TTP state.",
            "work_order_refs": "AttackWorkOrder refs that prevent skipped service lifecycle stages.",
            "attack_path_refs": "Active or paused attack path branches with retry/repair budgets.",
            "l3_candidate_refs": "Non-destructive L3 validation candidates that remain distinct from L2 hypotheses and final proof.",
            "poc_strategy_refs": "Selected PoC, mature tool, Metasploit or helper strategy refs.",
            "command_primitive_refs": "Verified command primitive evidence refs, not attempted execution.",
            "l4_control_refs": "Feedback-control validation refs when enabled by risk mode/operator.",
            "l5_impact_refs": "Impact proof refs when enabled by risk mode/operator.",
            "evidence_refs": "Strictly levelled evidence refs shared with the platform Evidence Judge.",
            "checkpoint_refs": "Concrete Host session/checkpoint ids or paths available for resume/fork.",
            "resume_plan_refs": "Operator-visible resume/fork plans generated from failure attribution and checkpoints.",
            "failure_attribution_refs": "Failure-analysis records that explain blocked/deferred proof-loop progress.",
            "tool_result_envelope_refs": "Compact, lifecycle-aware observation envelopes for recent tool executions.",
            "tool_result_resource_refs": "Deferred artifact/resource URIs that the LLM can read with focused head/tail/range/grep/jsonpath requests.",
            "knowledge_refs": "Cited Knowledge/RAG refs loaded for this Host run.",
            "skill_refs": "Approved Skills loaded or draft Skills generated for this Host run.",
            "tool_manifest_hashes": "Native Tool Runtime manifests visible to the LLM and recovery UI.",
            "pending_gate_ids": "Human-in-the-Loop decisions required before high-risk transitions.",
            "repair_actions": "Failure-attribution repair steps chosen before retrying a node.",
        },
        nodes=_host_nodes(),
        edges=_host_edges(),
        invariants=(
            "Host Pentest starts only from an approved V2 PentestHandoff.",
            "Every Host run owns its isolated evidence namespace, checkpoint namespace and model budget.",
            "Web-led Host runs bind every handed-off attack channel into a validation work order before port-only reasoning; direct-IP runs skip straight to L1 service recheck.",
            "Service observations, hypotheses, PoC attempts, command primitives, L4 and L5 are separate evidence levels.",
            "ATT&CK/TTP and AttackWorkOrder state drive progression instead of free-form exploit wandering.",
            "High-risk exploit/control/impact actions are explicit graph gates and can fork before execution.",
            "Framework routing may retry or repair, but ScopeGuard, PolicyEngine, Human Gate and EvidenceStore remain first-party authorities.",
        ),
        long_task_capabilities=(
            "host_stage_subgraph",
            "web_attack_channel_review",
            "web_existence_validation",
            "web_access_validation",
            "l1_l2_l3_command_primitive_l4_l5_state",
            "attack_work_order_lifecycle",
            "ttp_branching",
            "proof_loop_repair_retry",
            "host_checkpoint_resume",
            "human_high_risk_gate",
            "tool_manifest_context",
            "tool_result_envelope_context",
            "deferred_resource_read_context",
            "skill_and_knowledge_loaded_context",
        ),
        state_lanes=canonical_graph_spec().state_lanes,
        human_interrupts=(
            {
                "interrupt_id": "host_high_risk_action",
                "node_id": "host_high_risk_gate",
                "gate_type": "high_risk_action",
                "required": True,
                "decision_options": ("approve_once", "modify", "reject", "fork_before_action"),
                "state_refs": ("host_run_id", "poc_strategy_refs", "evidence_refs", "tool_manifest_hashes"),
                "reason": "Exploit, command primitive, L4 and L5 actions must be operator-visible before execution.",
            },
            {
                "interrupt_id": "host_resume_or_fork",
                "node_id": "host_checkpoint_resume",
                "gate_type": "resume_or_fork",
                "required": False,
                "decision_options": ("continue", "retry_node", "fork_from_checkpoint", "stop"),
                "state_refs": ("host_run_id", "checkpoint_refs", "resume_plan_refs", "repair_actions", "blockers", "evidence_refs"),
                "reason": "Long Host runs can resume or branch from checkpoints after failures or alternative TTP choices.",
            },
        ),
        checkpoint_policy=canonical_graph_spec().checkpoint_policy,
        metadata={
            "orchestration_framework": "LangGraph",
            "host_runtime_boundary": "V2 shared LangGraph Agent Worker, Tool Runtime, Evidence Judge and checkpoint store",
            "legacy_boundary": "none",
            "state_schema": "netsec.host_pentest_stage_state/1",
            # AS-11: the names this subgraph's nodes read but no node writes, with
            # the layer each one arrives from.  The host subgraph starts from the
            # Stage-1 handoff and from the control plane's own records; declaring that
            # is what lets the state contract be checked instead of assumed.
            "external_state_inputs": {
                "handoff_id": "handoff",
                "target_asset_id": "handoff",
                "host_run_id": "runtime",
                "risk_mode": "runtime",
                "attack_channels": "handoff",
                # The handoff binds the selected Skills and the knowledge refs the
                # Host lanes build on; no host node *produces* them.
                "skill_refs": "handoff",
                "knowledge_refs": "handoff",
                "checkpoint_refs": "runtime",
                "tool_manifest_hashes": "runtime",
            },
        },
    ))


def compile_host_pentest_langgraph(
    *,
    node_handlers: dict[str, HostNodeHandler] | None = None,
    checkpointer: Any | None = None,
    entrypoint: str | None = None,
) -> Any:
    try:
        from langgraph.graph import END, StateGraph
    except ImportError as exc:  # pragma: no cover - exercised when optional deps absent
        raise AgentFrameworkDependencyError(
            "LangGraph is not installed. Install requirements.txt before enabling Host Pentest graph execution."
        ) from exc

    spec = build_host_pentest_graph_spec()
    handlers = node_handlers or {}
    graph = StateGraph(HostPentestLangGraphState)
    for node in spec.nodes:
        graph.add_node(node.node_id, handlers.get(node.node_id, _default_host_handler(node.node_id)))
    graph.set_entry_point(entrypoint or spec.entrypoint)

    conditional_routes = _HOST_ROUTE_FUNCTIONS

    for edge in spec.edges:
        if edge.framework_target == "langgraph_edge":
            graph.add_edge(edge.source, END if edge.target == "END" else edge.target)

    for source, route_fn in conditional_routes.items():
        mapping = {
            edge.condition: (END if edge.target == "END" else edge.target)
            for edge in spec.edges
            if edge.source == source and edge.framework_target == "langgraph_conditional_edge"
        }
        graph.add_conditional_edges(source, route_fn, mapping)
    if checkpointer is not None:
        return graph.compile(checkpointer=checkpointer)
    return graph.compile()


def host_stage_state_to_langgraph_state(state: HostPentestStageState) -> HostPentestLangGraphState:
    return {
        "engagement_id": state.engagement_id,
        "mission_id": state.mission_id,
        "conversation_id": state.conversation_id,
        "graph_run_id": state.graph_run_id,
        "parent_mission_id": state.parent_mission_id,
        "host_run_id": state.host_run_id,
        "handoff_id": state.handoff_id,
        "target_asset_id": state.target_asset_id,
        "target": state.target,
        "phase": state.phase,
        "status": state.status,
        "risk_mode": state.risk_mode,
        "autonomy_mode": state.autonomy_mode,
        "attack_channels": [dict(item) for item in state.attack_channels],
        "web_existence_refs": list(state.web_existence_refs),
        "web_access_refs": list(state.web_access_refs),
        "service_finding_refs": list(state.service_finding_refs),
        "hypothesis_refs": list(state.hypothesis_refs),
        "work_order_refs": list(state.work_order_refs),
        "attack_path_refs": list(state.attack_path_refs),
        "l3_candidate_refs": list(state.l3_candidate_refs),
        "poc_strategy_refs": list(state.poc_strategy_refs),
        "command_primitive_refs": list(state.command_primitive_refs),
        "l4_control_refs": list(state.l4_control_refs),
        "l5_impact_refs": list(state.l5_impact_refs),
        "evidence_refs": list(state.evidence_refs),
        "checkpoint_refs": list(state.checkpoint_refs),
        "resume_plan_refs": list(state.resume_plan_refs),
        "failure_attribution_refs": list(state.failure_attribution_refs),
        "tool_result_envelope_refs": list(state.tool_result_envelope_refs),
        "tool_result_resource_refs": list(state.tool_result_resource_refs),
        "knowledge_refs": list(state.knowledge_refs),
        "skill_refs": list(state.skill_refs),
        "loaded_skill_names": list(state.loaded_skill_names),
        "tool_manifest_hashes": list(state.tool_manifest_hashes),
        "pending_gate_ids": list(state.pending_gate_ids),
        "repair_actions": list(state.repair_actions),
        "blockers": list(state.blockers),
        "terminal_markers": list(state.terminal_markers),
        "next_action": state.next_action,
        "metadata": _host_graph_metadata(state.metadata),
    }


_WAITING_FOR_HOST_STATE = "waiting_for_host_state"
_WAITING_STATUSES = {"deferred", "waiting_worker"}
_WAITING_CONDITIONAL_SOURCES = (
    "host_context_bootstrap",
    "web_attack_channel_review",
    "web_existence_validation",
    "web_access_validation",
    "l1_service_recheck",
    "l2_hypothesis_generation",
    "l3_safe_validation",
    "poc_strategy_selection",
    "host_high_risk_gate",
    "command_primitive_verification",
    "l4_control_validation",
    "l5_impact_validation",
    "host_evidence_judge",
    "host_repair_reflection",
    "host_checkpoint_resume",
)


def _waiting_route(
    state: HostPentestLangGraphState,
    *,
    repair_actions_are_terminal: bool = False,
) -> str | None:
    """Keep non-terminal worker states from advancing through a normal edge.

    ``waiting_worker``/``deferred`` mean the node has not produced a final
    routing fact yet.  A durable terminal marker always wins; explicit repair
    actions only win for the reflection router that owns them. ``waiting_user``
    is intentionally not routed here because existing gate predicates preserve
    the human-in-the-loop semantics.
    """
    status = str(state.get("status") or "").strip()
    if status not in _WAITING_STATUSES:
        return None
    if state.get("terminal_markers"):
        return None
    if repair_actions_are_terminal and state.get("repair_actions"):
        return None
    return _WAITING_FOR_HOST_STATE


def _host_nodes() -> tuple[AgentGraphNode, ...]:
    return (
        AgentGraphNode(
            node_id="host_context_bootstrap",
            title="Host context, Skill and tool manifest bootstrap",
            kind="supervisor",
            agent_role="host_pentest",
            state_reads=("handoff_id", "knowledge_refs", "skill_refs", "tool_manifest_hashes"),
            state_writes=("loaded_skill_names", "work_order_refs", "tool_result_envelope_refs", "tool_result_resource_refs", "next_action"),
            netsec_service="netsec_control_plane.agent_context",
        ),
        AgentGraphNode(
            node_id="l1_service_recheck",
            title="L1 port and service recheck",
            kind="host_stage_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("target_asset_id", "tool_manifest_hashes", "work_order_refs"),
            state_writes=("service_finding_refs", "evidence_refs", "tool_result_envelope_refs", "work_order_refs", "next_action"),
            netsec_service="agent.core.work_orders",
        ),
        AgentGraphNode(
            node_id="web_attack_channel_review",
            title="Web attack channel review and work-order binding",
            kind="host_stage_worker",
            agent_role="host_pentest",
            state_reads=("attack_channels", "work_order_refs", "tool_manifest_hashes"),
            state_writes=("work_order_refs", "evidence_refs", "tool_result_envelope_refs", "next_action"),
            netsec_service="agent.core.work_orders",
        ),
        AgentGraphNode(
            node_id="web_existence_validation",
            title="Web channel existence validation (nuclei-safe/ffuf/endpoint checks)",
            kind="host_stage_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("attack_channels", "work_order_refs", "tool_manifest_hashes"),
            state_writes=("web_existence_refs", "evidence_refs", "tool_result_envelope_refs", "next_action"),
            netsec_service="agent.core.tool_output_analyst",
        ),
        AgentGraphNode(
            node_id="web_access_validation",
            title="Web access-control and sensitive-data validation (IDOR/auth/injection)",
            kind="host_stage_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("web_existence_refs", "work_order_refs", "tool_manifest_hashes"),
            state_writes=(
                "web_access_refs",
                "credential_accepted_refs",
                "authenticated_surface_refs",
                "l3_candidate_refs",
                "evidence_refs",
                "repair_actions",
                "next_action",
            ),
            netsec_service="agent.core.tool_output_analyst",
        ),
        AgentGraphNode(
            node_id="l2_hypothesis_generation",
            title="L2 vulnerability hypothesis and TTP planning",
            kind="host_stage_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("service_finding_refs", "tool_result_envelope_refs", "knowledge_refs", "skill_refs"),
            state_writes=("hypothesis_refs", "attack_path_refs", "work_order_refs", "next_action"),
            netsec_service="agent.core.attack_paths",
        ),
        AgentGraphNode(
            node_id="l3_safe_validation",
            title="L3 safe validation and evidence calibration",
            kind="host_stage_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("hypothesis_refs", "work_order_refs", "attack_channels", "tool_manifest_hashes", "tool_result_envelope_refs"),
            state_writes=("l3_candidate_refs", "evidence_refs", "repair_actions", "next_action"),
            netsec_service="agent.core.tool_output_analyst",
        ),
        AgentGraphNode(
            node_id="poc_strategy_selection",
            title="PoC, Metasploit and helper strategy selection",
            kind="host_stage_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("hypothesis_refs", "l3_candidate_refs", "evidence_refs", "knowledge_refs", "skill_refs"),
            state_writes=("poc_strategy_refs", "pending_gate_ids", "next_action"),
            netsec_service="agent.core.proposal_guard",
        ),
        AgentGraphNode(
            node_id="host_high_risk_gate",
            title="High-risk action Human Gate",
            kind="human_gate",
            agent_role="host_pentest",
            state_reads=("poc_strategy_refs", "evidence_refs", "tool_manifest_hashes"),
            state_writes=("pending_gate_ids", "blockers", "next_action"),
            netsec_service="agent.core.policy",
        ),
        AgentGraphNode(
            node_id="command_primitive_verification",
            title="Command Primitive verification",
            kind="host_stage_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("poc_strategy_refs", "pending_gate_ids"),
            state_writes=("command_primitive_refs", "evidence_refs", "repair_actions", "next_action"),
            netsec_service="agent.core.observer",
        ),
        AgentGraphNode(
            node_id="l4_control_validation",
            title="L4 feedback-control validation",
            kind="host_stage_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("command_primitive_refs", "risk_mode"),
            state_writes=("l4_control_refs", "evidence_refs", "next_action"),
            netsec_service="agent.core.critic",
        ),
        AgentGraphNode(
            node_id="l5_impact_validation",
            title="L5 impact validation",
            kind="host_stage_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("command_primitive_refs", "l4_control_refs", "risk_mode"),
            state_writes=("l5_impact_refs", "evidence_refs", "next_action"),
            netsec_service="agent.core.observer",
        ),
        AgentGraphNode(
            node_id="host_evidence_judge",
            title="Host evidence judge and repair router",
            kind="evidence_worker",
            agent_role="evidence_judge",
            state_reads=("l3_candidate_refs", "evidence_refs", "tool_result_envelope_refs", "command_primitive_refs", "l4_control_refs", "l5_impact_refs", "checkpoint_refs"),
            state_writes=("blockers", "repair_actions", "failure_attribution_refs", "next_action"),
            netsec_service="agent.core.flow_judge",
        ),
        AgentGraphNode(
            node_id="host_repair_reflection",
            title="Host repair reflection and retry planner",
            kind="host_stage_worker",
            agent_role="host_pentest",
            state_reads=("blockers", "repair_actions", "failure_attribution_refs", "tool_result_envelope_refs", "checkpoint_refs", "evidence_refs"),
            state_writes=("repair_actions", "resume_plan_refs", "blockers", "next_action"),
            netsec_service="agent.core.reflection",
        ),
        AgentGraphNode(
            node_id="host_checkpoint_resume",
            title="Host checkpoint resume and fork preparation",
            kind="human_gate",
            agent_role="host_pentest",
            state_reads=("host_run_id", "checkpoint_refs", "resume_plan_refs", "repair_actions", "evidence_refs"),
            state_writes=("pending_gate_ids", "resume_plan_refs", "blockers", "next_action"),
            netsec_service="netsec_control_plane.host_scheduler",
        ),
        AgentGraphNode(
            node_id="host_report_recovery",
            title="Host report, recovery and Skill distillation signal",
            kind="report_worker",
            agent_role="host_pentest",
            state_reads=("evidence_refs", "repair_actions", "blockers", "checkpoint_refs", "resume_plan_refs", "failure_attribution_refs"),
            state_writes=("status", "next_action"),
            netsec_service="netsec_control_plane.recovery",
        ),
    )


def _host_edges() -> tuple[AgentGraphEdge, ...]:
    waiting_edges = tuple(
        AgentGraphEdge(
            source=source,
            target="END",
            framework_target="langgraph_conditional_edge",
            condition=_WAITING_FOR_HOST_STATE,
        )
        for source in _WAITING_CONDITIONAL_SOURCES
    )
    return (
        AgentGraphEdge(source="host_context_bootstrap", target="web_attack_channel_review", framework_target="langgraph_conditional_edge", condition="web_attack_channels_present"),
        AgentGraphEdge(source="host_context_bootstrap", target="l1_service_recheck", framework_target="langgraph_conditional_edge", condition="no_web_attack_channels"),
        AgentGraphEdge(source="web_attack_channel_review", target="web_existence_validation", framework_target="langgraph_conditional_edge", condition="work_orders_ready"),
        AgentGraphEdge(source="web_attack_channel_review", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="no_work_orders"),
        AgentGraphEdge(source="web_existence_validation", target="web_access_validation", framework_target="langgraph_conditional_edge", condition="existence_refs_ready"),
        AgentGraphEdge(source="web_existence_validation", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="no_existence_refs"),
        AgentGraphEdge(source="web_access_validation", target="l3_safe_validation", framework_target="langgraph_conditional_edge", condition="candidate_validated"),
        AgentGraphEdge(source="web_access_validation", target="l2_hypothesis_generation", framework_target="langgraph_conditional_edge", condition="authenticated_surface_ready"),
        AgentGraphEdge(source="web_access_validation", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="no_validated_candidate"),
        AgentGraphEdge(source="l1_service_recheck", target="l2_hypothesis_generation", framework_target="langgraph_conditional_edge", condition="service_findings_ready"),
        AgentGraphEdge(source="l1_service_recheck", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="service_findings_missing"),
        AgentGraphEdge(source="l2_hypothesis_generation", target="l3_safe_validation", framework_target="langgraph_conditional_edge", condition="hypotheses_ready"),
        AgentGraphEdge(source="l2_hypothesis_generation", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="l2_repair_needed"),
        AgentGraphEdge(source="l2_hypothesis_generation", target="host_report_recovery", framework_target="langgraph_conditional_edge", condition="blocked_no_hypotheses"),
        AgentGraphEdge(source="l3_safe_validation", target="poc_strategy_selection", framework_target="langgraph_conditional_edge", condition="l3_candidate_ready"),
        AgentGraphEdge(source="l3_safe_validation", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="l3_deep_proof_not_required"),
        AgentGraphEdge(source="l3_safe_validation", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="no_l3_candidate_or_repair_needed"),
        AgentGraphEdge(source="poc_strategy_selection", target="host_high_risk_gate", framework_target="langgraph_conditional_edge", condition="poc_strategy_ready"),
        AgentGraphEdge(source="poc_strategy_selection", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="poc_evidence_only_terminal"),
        AgentGraphEdge(source="poc_strategy_selection", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="poc_strategy_missing"),
        AgentGraphEdge(source="host_high_risk_gate", target="command_primitive_verification", framework_target="langgraph_conditional_edge", condition="operator_approved"),
        AgentGraphEdge(source="host_high_risk_gate", target="host_report_recovery", framework_target="langgraph_conditional_edge", condition="operator_rejected_or_paused"),
        AgentGraphEdge(source="command_primitive_verification", target="l4_control_validation", framework_target="langgraph_conditional_edge", condition="command_primitive_verified_and_l4_enabled"),
        AgentGraphEdge(source="command_primitive_verification", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="command_primitive_evidence_only_terminal"),
        AgentGraphEdge(source="command_primitive_verification", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="command_primitive_missing_or_l4_disabled"),
        AgentGraphEdge(source="l4_control_validation", target="l5_impact_validation", framework_target="langgraph_conditional_edge", condition="l4_verified_and_l5_enabled"),
        AgentGraphEdge(source="l4_control_validation", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="l4_evidence_only_terminal"),
        AgentGraphEdge(source="l4_control_validation", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="l4_missing_or_l5_disabled"),
        AgentGraphEdge(source="l5_impact_validation", target="host_evidence_judge", framework_target="langgraph_conditional_edge", condition="l5_terminal"),
        AgentGraphEdge(source="host_evidence_judge", target="web_attack_channel_review", framework_target="langgraph_conditional_edge", condition="repair_web_review"),
        AgentGraphEdge(source="host_evidence_judge", target="web_existence_validation", framework_target="langgraph_conditional_edge", condition="repair_web_existence"),
        AgentGraphEdge(source="host_evidence_judge", target="web_access_validation", framework_target="langgraph_conditional_edge", condition="repair_web_access"),
        AgentGraphEdge(source="host_evidence_judge", target="l1_service_recheck", framework_target="langgraph_conditional_edge", condition="repair_discovery"),
        AgentGraphEdge(source="host_evidence_judge", target="l2_hypothesis_generation", framework_target="langgraph_conditional_edge", condition="repair_hypothesis"),
        AgentGraphEdge(source="host_evidence_judge", target="l3_safe_validation", framework_target="langgraph_conditional_edge", condition="repair_validation"),
        AgentGraphEdge(source="host_evidence_judge", target="poc_strategy_selection", framework_target="langgraph_conditional_edge", condition="repair_poc"),
        AgentGraphEdge(source="host_evidence_judge", target="command_primitive_verification", framework_target="langgraph_conditional_edge", condition="repair_command_primitive"),
        AgentGraphEdge(source="host_evidence_judge", target="l4_control_validation", framework_target="langgraph_conditional_edge", condition="repair_l4_control"),
        AgentGraphEdge(source="host_evidence_judge", target="l5_impact_validation", framework_target="langgraph_conditional_edge", condition="repair_l5_impact"),
        AgentGraphEdge(source="host_evidence_judge", target="host_repair_reflection", framework_target="langgraph_conditional_edge", condition="reflection_or_repair_plan_required"),
        AgentGraphEdge(source="host_evidence_judge", target="host_checkpoint_resume", framework_target="langgraph_conditional_edge", condition="checkpoint_resume_required"),
        AgentGraphEdge(source="host_repair_reflection", target="web_attack_channel_review", framework_target="langgraph_conditional_edge", condition="repair_web_review"),
        AgentGraphEdge(source="host_repair_reflection", target="web_existence_validation", framework_target="langgraph_conditional_edge", condition="repair_web_existence"),
        AgentGraphEdge(source="host_repair_reflection", target="web_access_validation", framework_target="langgraph_conditional_edge", condition="repair_web_access"),
        AgentGraphEdge(source="host_repair_reflection", target="l1_service_recheck", framework_target="langgraph_conditional_edge", condition="repair_discovery"),
        AgentGraphEdge(source="host_repair_reflection", target="l2_hypothesis_generation", framework_target="langgraph_conditional_edge", condition="repair_hypothesis"),
        AgentGraphEdge(source="host_repair_reflection", target="l3_safe_validation", framework_target="langgraph_conditional_edge", condition="repair_validation"),
        AgentGraphEdge(source="host_repair_reflection", target="poc_strategy_selection", framework_target="langgraph_conditional_edge", condition="repair_poc"),
        AgentGraphEdge(source="host_repair_reflection", target="command_primitive_verification", framework_target="langgraph_conditional_edge", condition="repair_command_primitive"),
        AgentGraphEdge(source="host_repair_reflection", target="l4_control_validation", framework_target="langgraph_conditional_edge", condition="repair_l4_control"),
        AgentGraphEdge(source="host_repair_reflection", target="l5_impact_validation", framework_target="langgraph_conditional_edge", condition="repair_l5_impact"),
        AgentGraphEdge(source="host_repair_reflection", target="host_checkpoint_resume", framework_target="langgraph_conditional_edge", condition="resume_or_fork_from_checkpoint"),
        AgentGraphEdge(source="host_repair_reflection", target="host_report_recovery", framework_target="langgraph_conditional_edge", condition="repair_blocked_or_operator_review"),
        AgentGraphEdge(source="host_checkpoint_resume", target="host_context_bootstrap", framework_target="langgraph_conditional_edge", condition="resume_prepared"),
        AgentGraphEdge(source="host_checkpoint_resume", target="host_report_recovery", framework_target="langgraph_conditional_edge", condition="resume_waiting_or_unavailable"),
        AgentGraphEdge(source="host_evidence_judge", target="host_report_recovery", framework_target="langgraph_conditional_edge", condition="evidence_accepted_or_blocked"),
        AgentGraphEdge(source="host_report_recovery", target="END"),
        *waiting_edges,
    )


def _default_host_handler(node_id: str) -> HostNodeHandler:
    def handler(state: HostPentestLangGraphState) -> dict[str, Any]:
        visited = [*state.get("visited_nodes", []), node_id]
        return {
            "phase": node_id,
            "visited_nodes": visited,
            "next_action": f"{node_id} completed by Host Pentest LangGraph node; continue through the shared Agent Worker and Evidence Judge loop.",
        }

    return handler


_ROUTE_EVIDENCE_KEYS: dict[str, tuple[str, ...]] = {
    # Evidence-grounded migration predicates (V2-D E1). Each condition maps to
    # the state keys whose non-empty refs ground the routing decision.
    "web_attack_channels_present": ("attack_channels",),
    "work_orders_ready": ("work_order_refs",),
    "existence_refs_ready": ("web_existence_refs",),
    "candidate_validated": ("web_access_refs",),
    "hypotheses_ready": ("hypothesis_refs",),
    "l3_candidate_ready": ("l3_candidate_refs",),
    "command_primitive_verified_and_l4_enabled": ("command_primitive_refs",),
    "l4_verified_and_l5_enabled": ("l4_control_refs",),
}


def route_predicate_evidence(
    state: HostPentestLangGraphState,
    condition: str,
) -> tuple[bool, tuple[str, ...]]:
    """Return ``(matched, grounding_evidence)`` for a route condition.

    The route decision is evidence-grounded: ``matched`` is true only when at
    least one backing evidence key is non-empty, and the returned refs are the
    target-bound evidence that justifies the route (enumerable, auditable and
    unit-testable). Unknown conditions return ``(False, ())``.
    """
    keys = _ROUTE_EVIDENCE_KEYS.get(str(condition or "").strip(), ())
    evidence = tuple(
        str(ref)
        for key in keys
        for ref in (state.get(key) or ())
        if str(ref)
    )
    return (bool(evidence), evidence)


def _maybe_model_route(
    state: HostPentestLangGraphState,
    deterministic_next: str,
    legal_next: tuple[str, ...],
) -> str:
    """Semi-autonomous routing gate (V2-D A1), default off.

    When ``model_routing_enabled`` is set, a model proposal is validated against
    the legal conditions and falls back to the deterministic route; otherwise the
    deterministic route is returned unchanged.
    """
    if not state.get("model_routing_enabled"):
        return deterministic_next
    accepted, _reason = resolve_model_route(
        model_routing_enabled=True,
        deterministic_next=deterministic_next,
        legal_next=legal_next,
        model_proposal=str(state.get("model_next_proposal") or ""),
    )
    return accepted


def _maybe_model_route_guarded(
    state: HostPentestLangGraphState,
    deterministic_next: str,
    legal_next: tuple[str, ...],
    *,
    non_overridable: tuple[str, ...] = (),
) -> str:
    """Semi-autonomous routing with a one-way safety guard.

    ``non_overridable`` lists legal transitions that the model must not select
    unless the deterministic route already selected them.  The model may
    redirect work (for example choose which repair runs); it may never waive a
    decision the platform derived from durable facts (a required repair, an
    operator decision or an operator rejection).  Without the guard, an
    aggressive proposal could terminate a run that still owes required
    validation work, or promote a high-risk action an operator already refused.
    """
    if deterministic_next in non_overridable:
        return _maybe_model_route(state, deterministic_next, legal_next)
    narrowed = tuple(item for item in legal_next if item not in non_overridable)
    if not narrowed:
        return deterministic_next
    return _maybe_model_route(state, deterministic_next, narrowed)


def _route_after_bootstrap(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    if state.get("attack_channels"):
        return "web_attack_channels_present"
    # No handed-off channels: take the deterministic Host-led path
    # (L1 service recheck -> L2 hypothesis generation -> L3 validation).
    #
    # An earlier revision parked a Web/domain target here on the theory that
    # "Stage 1 or the repair path" would later hand off channels.  That could
    # never happen: no node is released while the graph ends at bootstrap, so
    # the persistent run agent stayed claimable and the Agent Worker replayed
    # the same bootstrap node forever, and the repair path (host_evidence_judge
    # -> host_repair_reflection) is only reachable *after* the graph walks
    # forward.  An empty hand-off is a coverage fact to record, not a reason to
    # stall: L2 already carries an explicit no-channel contract that derives
    # hypotheses and work orders from the observed surface, and those work
    # orders become attack channels on the L3 path.
    return "no_web_attack_channels"


def _route_after_web_channel_review(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    # Measured on eng_phase1e_final_20261025: the model reviewed 8 attack
    # channels, said "start_validation_nodes" as its next action, but did not
    # emit the ``work_order_refs`` field in its structured output.  The router
    # read that as "no work orders" and sent the run to the evidence judge,
    # which then had nothing to judge — zero vulnerability tests ran.

    # If the handoff carried attack channels, validation runs regardless of
    # whether the review's structured output spelled the work_order_refs field.
    # The judge is for runs with nothing to test, not for runs whose reviewer
    # used a different spelling.
    if state.get("attack_channels"):
        return "work_orders_ready"
    return "work_orders_ready" if state.get("work_order_refs") else "no_work_orders"


def _route_after_web_existence(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    # Same lesson as the channel-review router: the handoff's attack channels
    # are the work order; a missing ref field in the model's output spelling
    # must not send the run to the judge before it tested anything.
    if state.get("attack_channels"):
        return "existence_refs_ready"
    return "existence_refs_ready" if state.get("web_existence_refs") else "no_existence_refs"


def _route_after_web_access(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    # Successful authentication changes the surface being tested. The node must
    # enumerate that authenticated surface and send the newly discovered modules
    # through hypothesis/L3 planning; going straight to PoC would prove only the
    # pre-auth observations and silently skip SQLi/XSS/upload/LFI classes.
    if state.get("credential_accepted_refs"):
        return "authenticated_surface_ready" if state.get("authenticated_surface_refs") else "no_validated_candidate"
    # Same lesson: the disposal lane's channels are the candidate; a missing
    # ref field in the output spelling must not short-circuit to the judge.
    if state.get("attack_channels"):
        return "candidate_validated"
    return "candidate_validated" if state.get("web_access_refs") else "no_validated_candidate"


def _route_after_l1(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    # L1 service recheck is a proof-producing node, not a pass-through. Without
    # service_finding_refs there is no valid service-led basis for L2; route to
    # the shared evidence/repair judge instead of silently continuing.
    return "service_findings_ready" if state.get("service_finding_refs") else "service_findings_missing"


def _route_after_l2(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    # A completed L2 contract is defined by its durable products. Historical
    # repair markers can remain in the event-sourced state after the model has
    # repaired the contract; they are diagnostics, not a reason to skip L3.
    if state.get("hypothesis_refs") and state.get("work_order_refs"):
        return "hypotheses_ready"
    if state.get("blockers"):
        return "l2_repair_needed"
    return "hypotheses_ready" if state.get("hypothesis_refs") else "blocked_no_hypotheses"


def _proof_lane_flag(state: HostPentestLangGraphState, key: str, *, default: bool = True) -> bool:
    metadata = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
    value = metadata.get(key, state.get(key, default))
    return default if value is None else bool(value)


def _route_after_l3(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    # L3 completion is scoped to this node's output refs. ``evidence_refs`` is
    # cumulative and may already be non-empty from web_access_validation, so it
    # must not be used as the L3 proof gate.
    if not state.get("l3_candidate_refs"):
        return "no_l3_candidate_or_repair_needed"
    if not _proof_lane_flag(state, "requires_poc_strategy"):
        return "l3_deep_proof_not_required"
    return "l3_candidate_ready"


def _route_after_poc(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    if not state.get("poc_strategy_refs"):
        return "poc_strategy_missing"
    if not _proof_lane_flag(state, "requires_command_primitive"):
        return "poc_evidence_only_terminal"
    return "poc_strategy_ready"


def _route_after_high_risk_gate(state: HostPentestLangGraphState) -> str:
    gates = set(state.get("pending_gate_ids") or [])
    blockers = set((state.get("blockers") or []) + (state.get("terminal_markers") or []))
    deterministic = "operator_rejected_or_paused" if ("host_high_risk_action" in gates or "high_risk_action_rejected" in blockers) else "operator_approved"
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    # A high-risk gate is an authorization, not a judgement call: the model may
    # add caution, but it must never overrule a recorded operator rejection.
    return _maybe_model_route_guarded(
        state,
        deterministic,
        ("operator_rejected_or_paused", "operator_approved"),
        non_overridable=model_route_non_overridable("host_high_risk_gate"),
    )


def _route_after_command_primitive(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    risk_mode = str(state.get("risk_mode") or "")
    if not state.get("command_primitive_refs") or risk_mode not in {"manual_review", "open_mode"}:
        return "command_primitive_missing_or_l4_disabled"
    if not _proof_lane_flag(state, "requires_l4"):
        return "command_primitive_evidence_only_terminal"
    return "command_primitive_verified_and_l4_enabled"


def _route_after_l4(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    risk_mode = str(state.get("risk_mode") or "")
    if not state.get("l4_control_refs") or risk_mode not in {"manual_review", "open_mode"}:
        return "l4_missing_or_l5_disabled"
    if not _proof_lane_flag(state, "requires_l5"):
        return "l4_evidence_only_terminal"
    return "l4_verified_and_l5_enabled"


def _route_after_l5(state: HostPentestLangGraphState) -> str:
    # L5 always converges on Host Evidence Judge; the conditional edge exists to
    # honor waiting/deferred state instead of using an unconditional direct edge.
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    return "l5_terminal"


_REPAIR_ROUTE_RULES = (
    (("repair_web_review", "web_attack_channel", "web_channel_review"), "repair_web_review"),
    (("repair_web_existence", "web_existence"), "repair_web_existence"),
    (("repair_web_access", "web_access"), "repair_web_access"),
    (("repair_l1", "service_recheck"), "repair_discovery"),
    (("repair_l2", "hypothesis"), "repair_hypothesis"),
    (("repair_l3", "safe_validation", "repair_validation"), "repair_validation"),
    (("repair_poc", "poc_strategy"), "repair_poc"),
    (("repair_command", "command_primitive"), "repair_command_primitive"),
    (("repair_l4", "l4_control", "feedback_control"), "repair_l4_control"),
    (("repair_l5", "l5_impact", "impact_validation"), "repair_l5_impact"),
)


def _first_repair_route(values: tuple[str, ...], *, checkpoint_destination: str, fallback: str) -> str:
    if any(any(token in value for token in ("checkpoint", "resume", "fork")) for value in values):
        return checkpoint_destination
    for tokens, destination in _REPAIR_ROUTE_RULES:
        if any(any(token in value for token in tokens) for value in values):
            return destination
    return fallback


def _owed_proof_route(state: HostPentestLangGraphState) -> str:
    """The repair destination for the first proof stage this run still owes.

    The web-led lane has a fixed order: channel review -> existence validation
    -> access validation -> L3.  A handed-off channel whose existence proof was
    never produced has *not* been adjudicated, so the judge owes that stage and
    must route back to the node that produces it.  This is the fact that an
    empty blocker list cannot express on its own.

    Only stages whose inputs already exist are owed, so a run with no handed-off
    channels is unaffected, and the platform's bounded repair budget
    (``repair_budget_exhausted``) still wins when the stage cannot be made to
    produce anything -- a run that genuinely cannot validate downgrades with a
    recorded reason instead of looping.
    """

    if not (state.get("attack_channels") or state.get("work_order_refs")):
        return ""
    metadata = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
    visited_nodes = {
        str(node).strip()
        for node in (metadata.get("host_stage_visited_nodes") or state.get("visited_nodes") or ())
        if str(node).strip()
    }
    if not state.get("web_existence_refs") and "web_existence_validation" not in visited_nodes:
        return "repair_web_existence"
    if not state.get("web_access_refs") and "web_access_validation" not in visited_nodes:
        return "repair_web_access"
    if not state.get("l3_candidate_refs") and "l3_safe_validation" not in visited_nodes:
        return "repair_validation"
    return ""


_EVIDENCE_LEGAL_NEXT = (
    "evidence_accepted_or_blocked",
    "checkpoint_resume_required",
    "reflection_or_repair_plan_required",
    *tuple(destination for _, destination in _REPAIR_ROUTE_RULES),
)


def _route_after_host_evidence(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    # B4 escape hatch: once the judge repair budget is exhausted, the judge is
    # a terminal pass-through to report/recovery. Blockers are accumulated
    # append-only from events, so the B4 emit uses a dedicated marker blocker
    # that the route recognizes as terminal (metadata did not propagate).
    blockers = tuple(str(item) for item in state.get("blockers") or [])
    terminal_markers = tuple(str(item) for item in state.get("terminal_markers") or [])
    # A judge pass may only accept a *finished* proof chain.  Measured on the
    # 2026-09-16 r12 acceptance run: `web_existence_validation` completed while
    # owing six repair actions and producing no existence refs, the judge saw an
    # empty blocker list, and the graph walked straight to
    # `host_report_recovery` -- the run then reported "succeeded" with seven
    # handed-off channels that no validation node had ever touched.  "No
    # blockers recorded" is not the same fact as "no work is outstanding": the
    # missing refs of a handed-off channel are owed work, and the judge is the
    # node that has to send it back before report/recovery may be entered.
    owed_route = _owed_proof_route(state)
    if owed_route:
        return owed_route
    if terminal_markers:
        return "evidence_accepted_or_blocked"
    if not blockers:
        deterministic = "evidence_accepted_or_blocked"
    else:
        deterministic = _first_repair_route(
            blockers,
            checkpoint_destination="checkpoint_resume_required",
            fallback="evidence_accepted_or_blocked",
        )
        terminal_budget_escape = any(
            token in blockers
            for token in (
                "repair_budget_exhausted",
                "coverage_unresolved_after_repair_budget",
                "host_stage_node_model_call_budget_exhausted",
                "host_stage_node_uncached_token_budget_exhausted",
                "node_budget_exhausted",
            )
        )
        if terminal_budget_escape:
            deterministic = "evidence_accepted_or_blocked"
        elif (
            deterministic == "evidence_accepted_or_blocked"
            and (state.get("failure_attribution_refs") or blockers)
        ):
            deterministic = "reflection_or_repair_plan_required"
    # The model owns *which* repair runs (repair targeting is the part that
    # decides whether the proof loop recovers), but it cannot waive a repair the
    # deterministic judge already requires: accepting evidence while a repair is
    # owed is how a run would silently drop coverage.
    return _maybe_model_route_guarded(
        state,
        deterministic,
        _EVIDENCE_LEGAL_NEXT,
        non_overridable=model_route_non_overridable("host_evidence_judge"),
    )


_REPAIR_REFLECTION_LEGAL_NEXT = (
    "resume_or_fork_from_checkpoint",
    "repair_blocked_or_operator_review",
    *tuple(destination for _, destination in _REPAIR_ROUTE_RULES),
)


def _route_after_repair_reflection(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state, repair_actions_are_terminal=True)
    if waiting:
        return waiting
    repair_actions = tuple(str(item) for item in state.get("repair_actions") or [])
    deterministic = _first_repair_route(
        repair_actions,
        checkpoint_destination="resume_or_fork_from_checkpoint",
        fallback="repair_blocked_or_operator_review",
    )
    return _maybe_model_route(state, deterministic, _REPAIR_REFLECTION_LEGAL_NEXT)


# The Host nodes where the model may propose the next proof-loop transition, the
# exact legal values it may propose, and the one-way guard that applies.
#
# This table is the single source of truth for the model-visible routing
# contract (``model_route_options`` / ``model_route_guidance`` are rendered into
# the node execution envelope) and must stay consistent with the conditional
# edges declared in ``_host_edges``: a proposal outside the legal set is
# rejected and the deterministic route wins.
_MODEL_ROUTE_OPTION_TABLE: dict[str, tuple[tuple[str, ...], tuple[str, ...], str]] = {
    "host_high_risk_gate": (
        ("operator_rejected_or_paused", "operator_approved"),
        ("operator_approved",),
        (
            "Optional. Propose operator_rejected_or_paused when the target-bound evidence does not yet "
            "justify the high-risk action, or operator_approved when it does. You may add caution, but you "
            "can never overrule an operator decision or rejection: operator_approved is ignored whenever the "
            "platform already recorded a pending high-risk gate or an operator rejection."
        ),
    ),
    "host_evidence_judge": (
        _EVIDENCE_LEGAL_NEXT,
        ("evidence_accepted_or_blocked",),
        (
            "Optional. Propose the next transition after judging evidence. Propose a repair_* destination "
            "when a channel still needs work (repair_* targets the node with the gap), "
            "reflection_or_repair_plan_required when the cause is not yet attributed, "
            "checkpoint_resume_required when only a checkpoint resume can move the run, or "
            "evidence_accepted_or_blocked when every channel is settled. You may redirect which repair runs, "
            "but you can never waive one: evidence_accepted_or_blocked is ignored while the platform still "
            "owes a required repair."
        ),
    ),
    "host_repair_reflection": (
        _REPAIR_REFLECTION_LEGAL_NEXT,
        (),
        (
            "Optional. Propose the repair destination that actually addresses the attributed cause "
            "(repair_* for the node with the gap, resume_or_fork_from_checkpoint for a checkpoint-backed "
            "retry, repair_blocked_or_operator_review when only an operator decision can unblock the run). "
            "Choose a destination that is different from the repair action that already failed, unless the "
            "new evidence changes its premises."
        ),
    ),
}


def model_route_options(node_id: str) -> tuple[str, ...]:
    """Return the legal next-transition values the Host model may propose."""
    entry = _MODEL_ROUTE_OPTION_TABLE.get(str(node_id or "").strip())
    return entry[0] if entry else ()


def model_route_non_overridable(node_id: str) -> tuple[str, ...]:
    """Return transitions the model may select only when the deterministic route agrees."""
    entry = _MODEL_ROUTE_OPTION_TABLE.get(str(node_id or "").strip())
    return entry[1] if entry else ()


def model_route_guidance(node_id: str) -> str:
    """Return the model-facing explanation of the routing contract for a node."""
    entry = _MODEL_ROUTE_OPTION_TABLE.get(str(node_id or "").strip())
    return entry[2] if entry else ""


def _route_after_checkpoint_resume(state: HostPentestLangGraphState) -> str:
    waiting = _waiting_route(state)
    if waiting:
        return waiting
    blockers = tuple(str(item) for item in (state.get("blockers") or []) + (state.get("terminal_markers") or []))
    metadata = state.get("metadata") or {}
    resume_prepared = bool(metadata.get("resume_prepared") or metadata.get("approved_gate_consumed"))
    resume_refs = tuple(str(item) for item in state.get("resume_plan_refs") or [])
    if resume_refs and not resume_prepared and not any("resume_unavailable" in item or "operator" in item for item in blockers):
        return "resume_prepared"
    return "resume_waiting_or_unavailable"


_HOST_ROUTE_FUNCTIONS: dict[str, Any] = {
    "host_context_bootstrap": _route_after_bootstrap,
    "web_attack_channel_review": _route_after_web_channel_review,
    "web_existence_validation": _route_after_web_existence,
    "web_access_validation": _route_after_web_access,
    "l1_service_recheck": _route_after_l1,
    "l2_hypothesis_generation": _route_after_l2,
    "l3_safe_validation": _route_after_l3,
    "poc_strategy_selection": _route_after_poc,
    "host_high_risk_gate": _route_after_high_risk_gate,
    "command_primitive_verification": _route_after_command_primitive,
    "l4_control_validation": _route_after_l4,
    "l5_impact_validation": _route_after_l5,
    "host_evidence_judge": _route_after_host_evidence,
    "host_repair_reflection": _route_after_repair_reflection,
    "host_checkpoint_resume": _route_after_checkpoint_resume,
}


def host_stage_successor_node(node_id: str, state: HostPentestLangGraphState) -> str:
    """Deterministic successor of a completed Host node ("" when it waits or ends).

    The graph is driven by conditional edges whose condition names are produced by
    these route functions.  A caller that needs to *resume after* a node (rather
    than re-enter it) can ask here instead of replaying the node or walking the
    whole graph from its entry point.
    """

    route_fn = _HOST_ROUTE_FUNCTIONS.get(str(node_id or "").strip())
    if route_fn is None:
        return ""
    condition = str(route_fn(state) or "").strip()
    if not condition:
        return ""
    for edge in _host_edges():
        if (
            edge.source == node_id
            and edge.framework_target == "langgraph_conditional_edge"
            and edge.condition == condition
        ):
            return "" if edge.target == "END" else edge.target
    return ""
