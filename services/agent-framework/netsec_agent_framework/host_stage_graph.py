from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal, NotRequired, TypedDict

from pydantic import BaseModel, ConfigDict, Field

from .graph_spec import build_netsec_v2_graph_spec
from .langgraph_backend import AgentFrameworkDependencyError
from .models import AgentGraphEdge, AgentGraphNode, AgentGraphSpec


HostStageStatus = Literal["running", "waiting_user", "repairing", "completed", "blocked"]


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
    phase: str
    status: str
    risk_mode: str
    autonomy_mode: str
    attack_channels: list[dict[str, Any]]
    web_existence_refs: list[str]
    web_access_refs: list[str]
    service_finding_refs: list[str]
    hypothesis_refs: list[str]
    work_order_refs: list[str]
    attack_path_refs: list[str]
    l3_candidate_refs: list[str]
    poc_strategy_refs: list[str]
    command_primitive_refs: list[str]
    l4_control_refs: list[str]
    l5_impact_refs: list[str]
    evidence_refs: list[str]
    checkpoint_refs: list[str]
    resume_plan_refs: list[str]
    failure_attribution_refs: list[str]
    tool_result_envelope_refs: list[str]
    tool_result_resource_refs: list[str]
    knowledge_refs: list[str]
    skill_refs: list[str]
    loaded_skill_names: list[str]
    tool_manifest_hashes: list[str]
    pending_gate_ids: list[str]
    repair_actions: list[str]
    blockers: list[str]
    next_action: str
    visited_nodes: NotRequired[list[str]]
    metadata: NotRequired[dict[str, Any]]


HostNodeHandler = Callable[[HostPentestLangGraphState], dict[str, Any]]


def build_host_pentest_graph_spec() -> AgentGraphSpec:
    return AgentGraphSpec(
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
        state_lanes=build_netsec_v2_graph_spec().state_lanes,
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
        checkpoint_policy=build_netsec_v2_graph_spec().checkpoint_policy,
        metadata={
            "orchestration_framework": "LangGraph",
            "host_runtime_boundary": "V2 shared LangGraph Agent Worker, Tool Runtime, Evidence Judge and checkpoint store",
            "legacy_boundary": "none",
            "state_schema": "netsec.host_pentest_stage_state/1",
        },
    )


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

    handlers = node_handlers or {}
    graph = StateGraph(HostPentestLangGraphState)
    for node in _host_nodes():
        graph.add_node(node.node_id, handlers.get(node.node_id, _default_host_handler(node.node_id)))
    graph.set_entry_point(entrypoint or "host_context_bootstrap")
    graph.add_conditional_edges(
        "host_context_bootstrap",
        _route_after_bootstrap,
        {
            "web_attack_channel_review": "web_attack_channel_review",
            "l1_service_recheck": "l1_service_recheck",
        },
    )
    graph.add_conditional_edges(
        "web_attack_channel_review",
        _route_after_web_channel_review,
        {
            "web_existence_validation": "web_existence_validation",
            "l1_service_recheck": "l1_service_recheck",
        },
    )
    graph.add_conditional_edges(
        "web_existence_validation",
        _route_after_web_existence,
        {
            "web_access_validation": "web_access_validation",
            "host_evidence_judge": "host_evidence_judge",
        },
    )
    graph.add_conditional_edges(
        "web_access_validation",
        _route_after_web_access,
        {
            "poc_strategy_selection": "poc_strategy_selection",
            "host_evidence_judge": "host_evidence_judge",
        },
    )
    graph.add_edge("l1_service_recheck", "l2_hypothesis_generation")
    graph.add_conditional_edges(
        "l2_hypothesis_generation",
        _route_after_l2,
        {"l3_safe_validation": "l3_safe_validation", "host_report_recovery": "host_report_recovery"},
    )
    graph.add_conditional_edges(
        "l3_safe_validation",
        _route_after_l3,
        {"poc_strategy_selection": "poc_strategy_selection", "host_evidence_judge": "host_evidence_judge"},
    )
    graph.add_edge("poc_strategy_selection", "host_high_risk_gate")
    graph.add_conditional_edges(
        "host_high_risk_gate",
        _route_after_high_risk_gate,
        {"command_primitive_verification": "command_primitive_verification", "host_report_recovery": "host_report_recovery"},
    )
    graph.add_conditional_edges(
        "command_primitive_verification",
        _route_after_command_primitive,
        {"l4_control_validation": "l4_control_validation", "host_evidence_judge": "host_evidence_judge"},
    )
    graph.add_conditional_edges(
        "l4_control_validation",
        _route_after_l4,
        {"l5_impact_validation": "l5_impact_validation", "host_evidence_judge": "host_evidence_judge"},
    )
    graph.add_edge("l5_impact_validation", "host_evidence_judge")
    graph.add_conditional_edges(
        "host_evidence_judge",
        _route_after_host_evidence,
        {
            "web_attack_channel_review": "web_attack_channel_review",
            "web_existence_validation": "web_existence_validation",
            "web_access_validation": "web_access_validation",
            "l1_service_recheck": "l1_service_recheck",
            "l2_hypothesis_generation": "l2_hypothesis_generation",
            "l3_safe_validation": "l3_safe_validation",
            "poc_strategy_selection": "poc_strategy_selection",
            "command_primitive_verification": "command_primitive_verification",
            "l4_control_validation": "l4_control_validation",
            "l5_impact_validation": "l5_impact_validation",
            "host_repair_reflection": "host_repair_reflection",
            "host_checkpoint_resume": "host_checkpoint_resume",
            "host_report_recovery": "host_report_recovery",
        },
    )
    graph.add_conditional_edges(
        "host_repair_reflection",
        _route_after_repair_reflection,
        {
            "web_attack_channel_review": "web_attack_channel_review",
            "web_existence_validation": "web_existence_validation",
            "web_access_validation": "web_access_validation",
            "l1_service_recheck": "l1_service_recheck",
            "l2_hypothesis_generation": "l2_hypothesis_generation",
            "l3_safe_validation": "l3_safe_validation",
            "poc_strategy_selection": "poc_strategy_selection",
            "command_primitive_verification": "command_primitive_verification",
            "l4_control_validation": "l4_control_validation",
            "l5_impact_validation": "l5_impact_validation",
            "host_checkpoint_resume": "host_checkpoint_resume",
            "host_report_recovery": "host_report_recovery",
        },
    )
    graph.add_conditional_edges(
        "host_checkpoint_resume",
        _route_after_checkpoint_resume,
        {"host_context_bootstrap": "host_context_bootstrap", "host_report_recovery": "host_report_recovery"},
    )
    graph.add_edge("host_report_recovery", END)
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
        "next_action": state.next_action,
        "metadata": dict(state.metadata),
    }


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
            state_writes=("web_access_refs", "l3_candidate_refs", "evidence_refs", "repair_actions", "next_action"),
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
    return (
        AgentGraphEdge(source="host_context_bootstrap", target="web_attack_channel_review", condition="web_attack_channels_present"),
        AgentGraphEdge(source="host_context_bootstrap", target="l1_service_recheck", condition="no_web_attack_channels"),
        AgentGraphEdge(source="web_attack_channel_review", target="web_existence_validation", condition="work_orders_ready"),
        AgentGraphEdge(source="web_attack_channel_review", target="l1_service_recheck", condition="no_work_orders"),
        AgentGraphEdge(source="web_existence_validation", target="web_access_validation", condition="existence_refs_ready"),
        AgentGraphEdge(source="web_existence_validation", target="host_evidence_judge", condition="no_existence_refs"),
        AgentGraphEdge(source="web_access_validation", target="poc_strategy_selection", condition="candidate_validated"),
        AgentGraphEdge(source="web_access_validation", target="host_evidence_judge", condition="no_validated_candidate"),
        AgentGraphEdge(source="l1_service_recheck", target="l2_hypothesis_generation"),
        AgentGraphEdge(source="l2_hypothesis_generation", target="l3_safe_validation", condition="hypotheses_ready"),
        AgentGraphEdge(source="l3_safe_validation", target="poc_strategy_selection", condition="l3_candidate_ready"),
        AgentGraphEdge(source="l3_safe_validation", target="host_evidence_judge", condition="no_l3_candidate_or_repair_needed"),
        AgentGraphEdge(source="poc_strategy_selection", target="host_high_risk_gate", gate="host_high_risk_action"),
        AgentGraphEdge(source="host_high_risk_gate", target="command_primitive_verification", condition="operator_approved"),
        AgentGraphEdge(source="host_high_risk_gate", target="host_report_recovery", condition="operator_rejected_or_paused"),
        AgentGraphEdge(source="command_primitive_verification", target="l4_control_validation", condition="command_primitive_verified_and_l4_enabled"),
        AgentGraphEdge(source="command_primitive_verification", target="host_evidence_judge", condition="command_primitive_missing_or_l4_disabled"),
        AgentGraphEdge(source="l4_control_validation", target="l5_impact_validation", condition="l4_verified_and_l5_enabled"),
        AgentGraphEdge(source="l4_control_validation", target="host_evidence_judge", condition="l4_missing_or_l5_disabled"),
        AgentGraphEdge(source="l5_impact_validation", target="host_evidence_judge"),
        AgentGraphEdge(source="host_evidence_judge", target="web_attack_channel_review", condition="repair_web_review"),
        AgentGraphEdge(source="host_evidence_judge", target="web_existence_validation", condition="repair_web_existence"),
        AgentGraphEdge(source="host_evidence_judge", target="web_access_validation", condition="repair_web_access"),
        AgentGraphEdge(source="host_evidence_judge", target="l1_service_recheck", condition="repair_discovery"),
        AgentGraphEdge(source="host_evidence_judge", target="l2_hypothesis_generation", condition="repair_hypothesis"),
        AgentGraphEdge(source="host_evidence_judge", target="l3_safe_validation", condition="repair_validation"),
        AgentGraphEdge(source="host_evidence_judge", target="poc_strategy_selection", condition="repair_poc"),
        AgentGraphEdge(source="host_evidence_judge", target="command_primitive_verification", condition="repair_command_primitive"),
        AgentGraphEdge(source="host_evidence_judge", target="l4_control_validation", condition="repair_l4_control"),
        AgentGraphEdge(source="host_evidence_judge", target="l5_impact_validation", condition="repair_l5_impact"),
        AgentGraphEdge(source="host_evidence_judge", target="host_repair_reflection", condition="reflection_or_repair_plan_required"),
        AgentGraphEdge(source="host_evidence_judge", target="host_checkpoint_resume", condition="checkpoint_resume_required"),
        AgentGraphEdge(source="host_repair_reflection", target="web_attack_channel_review", condition="repair_web_review"),
        AgentGraphEdge(source="host_repair_reflection", target="web_existence_validation", condition="repair_web_existence"),
        AgentGraphEdge(source="host_repair_reflection", target="web_access_validation", condition="repair_web_access"),
        AgentGraphEdge(source="host_repair_reflection", target="l1_service_recheck", condition="repair_discovery"),
        AgentGraphEdge(source="host_repair_reflection", target="l2_hypothesis_generation", condition="repair_hypothesis"),
        AgentGraphEdge(source="host_repair_reflection", target="l3_safe_validation", condition="repair_validation"),
        AgentGraphEdge(source="host_repair_reflection", target="poc_strategy_selection", condition="repair_poc"),
        AgentGraphEdge(source="host_repair_reflection", target="command_primitive_verification", condition="repair_command_primitive"),
        AgentGraphEdge(source="host_repair_reflection", target="l4_control_validation", condition="repair_l4_control"),
        AgentGraphEdge(source="host_repair_reflection", target="l5_impact_validation", condition="repair_l5_impact"),
        AgentGraphEdge(source="host_repair_reflection", target="host_checkpoint_resume", condition="resume_or_fork_from_checkpoint"),
        AgentGraphEdge(source="host_repair_reflection", target="host_report_recovery", condition="repair_blocked_or_operator_review"),
        AgentGraphEdge(source="host_checkpoint_resume", target="host_context_bootstrap", condition="resume_prepared"),
        AgentGraphEdge(source="host_checkpoint_resume", target="host_report_recovery", condition="resume_waiting_or_unavailable"),
        AgentGraphEdge(source="host_evidence_judge", target="host_report_recovery", condition="evidence_accepted_or_blocked"),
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


def _route_after_bootstrap(state: HostPentestLangGraphState) -> str:
    if state.get("attack_channels"):
        return "web_attack_channel_review"
    return "l1_service_recheck"


def _route_after_web_channel_review(state: HostPentestLangGraphState) -> str:
    if state.get("work_order_refs") or state.get("attack_channels"):
        return "web_existence_validation"
    return "l1_service_recheck"


def _route_after_web_existence(state: HostPentestLangGraphState) -> str:
    if state.get("web_existence_refs") or state.get("work_order_refs"):
        return "web_access_validation"
    return "host_evidence_judge"


def _route_after_web_access(state: HostPentestLangGraphState) -> str:
    if state.get("l3_candidate_refs") or state.get("web_access_refs") or state.get("evidence_refs"):
        return "poc_strategy_selection"
    return "host_evidence_judge"


def _route_after_l2(state: HostPentestLangGraphState) -> str:
    if state.get("blockers") and not state.get("hypothesis_refs"):
        return "host_report_recovery"
    return "l3_safe_validation"


def _route_after_l3(state: HostPentestLangGraphState) -> str:
    if state.get("l3_candidate_refs") or state.get("poc_strategy_refs") or state.get("evidence_refs"):
        return "poc_strategy_selection"
    return "host_evidence_judge"


def _route_after_high_risk_gate(state: HostPentestLangGraphState) -> str:
    gates = set(state.get("pending_gate_ids") or [])
    blockers = set(state.get("blockers") or [])
    if "host_high_risk_action" in gates or "high_risk_action_rejected" in blockers:
        return "host_report_recovery"
    return "command_primitive_verification"


def _route_after_command_primitive(state: HostPentestLangGraphState) -> str:
    risk_mode = str(state.get("risk_mode") or "")
    if state.get("command_primitive_refs") and risk_mode in {"manual_review", "open_mode"}:
        return "l4_control_validation"
    return "host_evidence_judge"


def _route_after_l4(state: HostPentestLangGraphState) -> str:
    risk_mode = str(state.get("risk_mode") or "")
    if state.get("l4_control_refs") and risk_mode in {"manual_review", "open_mode"}:
        return "l5_impact_validation"
    return "host_evidence_judge"


def _route_after_host_evidence(state: HostPentestLangGraphState) -> str:
    repair_actions = tuple(str(item) for item in state.get("repair_actions") or [])
    blockers = tuple(str(item) for item in state.get("blockers") or [])
    # Only unresolved blockers or judge-authored failure attribution should
    # send the run back into repair. Historical repair notes accumulated from
    # earlier nodes are advisory; treating them as pending repairs made the
    # run loop judge -> repair reflection forever instead of reaching report.
    if not blockers:
        return "host_report_recovery"
    if any("checkpoint" in item or "resume" in item or "fork" in item for item in blockers):
        return "host_checkpoint_resume"
    if any("repair_web_review" in item or "web_attack_channel" in item or "web_channel_review" in item for item in blockers):
        return "web_attack_channel_review"
    if any("repair_web_existence" in item or "web_existence" in item for item in blockers):
        return "web_existence_validation"
    if any("repair_web_access" in item or "web_access" in item for item in blockers):
        return "web_access_validation"
    if any("repair_l1" in item or "service_recheck" in item for item in blockers):
        return "l1_service_recheck"
    if any("repair_l2" in item or "hypothesis" in item for item in blockers):
        return "l2_hypothesis_generation"
    if any("repair_l3" in item or "safe_validation" in item for item in blockers):
        return "l3_safe_validation"
    if any("repair_poc" in item or "poc_strategy" in item for item in blockers):
        return "poc_strategy_selection"
    if any("repair_command" in item or "command_primitive" in item for item in blockers):
        return "command_primitive_verification"
    if any("repair_l4" in item or "l4_control" in item or "feedback_control" in item for item in blockers):
        return "l4_control_validation"
    if any("repair_l5" in item or "l5_impact" in item or "impact_validation" in item for item in blockers):
        return "l5_impact_validation"
    if state.get("failure_attribution_refs"):
        return "host_repair_reflection"
    return "host_report_recovery"


def _route_after_repair_reflection(state: HostPentestLangGraphState) -> str:
    repair_actions = tuple(str(item) for item in state.get("repair_actions") or [])
    if any("checkpoint" in item or "resume" in item or "fork" in item for item in repair_actions):
        return "host_checkpoint_resume"
    if any("repair_web_review" in item or "web_attack_channel" in item or "web_channel_review" in item for item in repair_actions):
        return "web_attack_channel_review"
    if any("repair_web_existence" in item or "web_existence" in item for item in repair_actions):
        return "web_existence_validation"
    if any("repair_web_access" in item or "web_access" in item for item in repair_actions):
        return "web_access_validation"
    if any("repair_l1" in item or "service_recheck" in item for item in repair_actions):
        return "l1_service_recheck"
    if any("repair_l2" in item or "hypothesis" in item for item in repair_actions):
        return "l2_hypothesis_generation"
    if any("repair_l3" in item or "safe_validation" in item for item in repair_actions):
        return "l3_safe_validation"
    if any("repair_poc" in item or "poc_strategy" in item for item in repair_actions):
        return "poc_strategy_selection"
    if any("repair_command" in item or "command_primitive" in item for item in repair_actions):
        return "command_primitive_verification"
    if any("repair_l4" in item or "l4_control" in item or "feedback_control" in item for item in repair_actions):
        return "l4_control_validation"
    if any("repair_l5" in item or "l5_impact" in item or "impact_validation" in item for item in repair_actions):
        return "l5_impact_validation"
    return "host_report_recovery"


def _route_after_checkpoint_resume(state: HostPentestLangGraphState) -> str:
    blockers = tuple(str(item) for item in state.get("blockers") or [])
    metadata = state.get("metadata") or {}
    resume_prepared = bool(metadata.get("resume_prepared") or metadata.get("approved_gate_consumed"))
    resume_refs = tuple(str(item) for item in state.get("resume_plan_refs") or [])
    if resume_refs and not resume_prepared and not any("resume_unavailable" in item or "operator" in item for item in blockers):
        return "host_context_bootstrap"
    return "host_report_recovery"
