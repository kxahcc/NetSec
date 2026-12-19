from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AgentFrameworkCheckpointPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_checkpoint_policy/1"] = "netsec.agent_checkpoint_policy/1"
    enabled: bool = True
    checkpoint_scopes: tuple[Literal["graph", "subgraph", "host_run", "human_gate"], ...] = (
        "graph",
        "subgraph",
        "host_run",
        "human_gate",
    )
    resume_modes: tuple[Literal["continue", "retry_node", "fork_from_checkpoint", "operator_edit_state"], ...] = (
        "continue",
        "retry_node",
        "fork_from_checkpoint",
        "operator_edit_state",
    )
    persistence_backend: Literal["langgraph_checkpointer_plus_netsec_session_store"] = "langgraph_checkpointer_plus_netsec_session_store"
    notes: tuple[str, ...] = (
        "LangGraph checkpointers own graph execution snapshots.",
        "NetSec SessionStore/EvidenceStore remain source of audit, evidence and Host run artifacts.",
    )


class AgentFrameworkHumanInterrupt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interrupt_id: str
    node_id: str
    gate_type: Literal[
        "scope_confirmation",
        "quota_adjustment",
        "asset_approval",
        "target_selection",
        "high_risk_action",
        "evidence_claim_review",
        "skill_publication",
        "resume_or_fork",
    ]
    required: bool = True
    decision_options: tuple[str, ...]
    state_refs: tuple[str, ...] = Field(default_factory=tuple)
    reason: str


class AgentFrameworkStateLane(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lane_id: str
    title: str
    priority: Literal["pinned", "hot", "retrieved", "deferred"]
    owner: Literal["control_plane", "langgraph", "langchain", "host_runtime", "operator"]
    reducer: Literal["replace", "append_unique", "merge_by_id", "max_priority"] = "replace"
    description: str


class NetSecAgentGlobalState(BaseModel):
    """Canonical long-task graph state contract for NetSec V2.

    LangGraph owns state transitions and checkpointing. NetSec-owned services
    own validation, persistence, evidence, policy, Tool Runtime, Knowledge and
    Skill semantics behind this state contract.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_global_state/1"] = "netsec.agent_global_state/1"
    engagement_id: str = ""
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""
    parent_mission_id: str = ""
    graph_thread_id: str = ""
    branch_id: str = ""
    parent_branch_id: str = ""
    #: Empty means "no cursor": the runtime starts at the active graph's entrypoint.
    #: The default used to be the 16-node methodology graph's first node, so every fresh
    #: run carried a cursor naming a node the graph did not have -- which the runtime
    #: reported as a *substitution* on every start (measured 2026-09-18, while moving the
    #: gates onto the live roles).
    current_node: str = ""
    current_phase: str = ""
    autonomy_mode: str = "bounded_exploration"
    operator_intent: str = ""
    scope_snapshot_id: str = ""
    candidate_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    approved_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    web_assessment_id: str = ""
    selected_target_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    active_worker_ids: tuple[str, ...] = Field(default_factory=tuple)
    pending_interrupt_ids: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    knowledge_refs: tuple[str, ...] = Field(default_factory=tuple)
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    loaded_skill_names: tuple[str, ...] = Field(default_factory=tuple)
    tool_manifest_hashes: tuple[str, ...] = Field(default_factory=tuple)
    conversation_memory_refs: tuple[str, ...] = Field(default_factory=tuple)
    context_cache_key: str = ""
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    next_action: str = ""
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = Field(default_factory=dict)


def default_state_lanes() -> tuple[AgentFrameworkStateLane, ...]:
    return (
        AgentFrameworkStateLane(
            lane_id="scope_and_policy",
            title="Scope, policy and human decisions",
            priority="pinned",
            owner="control_plane",
            reducer="merge_by_id",
            description="Immutable scope snapshot, approvals, quotas, risk mode and human gate decisions.",
        ),
        AgentFrameworkStateLane(
            lane_id="working_memory",
            title="Short-term graph working memory",
            priority="hot",
            owner="langgraph",
            reducer="replace",
            description="Current node, phase, branch, active workers, blockers and next action.",
        ),
        AgentFrameworkStateLane(
            lane_id="conversation_memory",
            title="Conversation and operator memory",
            priority="hot",
            owner="control_plane",
            reducer="append_unique",
            description="Event-derived conversation memory with annotations, retention priority and deferred refs.",
        ),
        AgentFrameworkStateLane(
            lane_id="retrieved_context",
            title="Knowledge and Skill retrieval context",
            priority="retrieved",
            owner="langchain",
            reducer="append_unique",
            description="Cited Knowledge Documents, approved Skills, draft Skills and framework retriever outputs.",
        ),
        AgentFrameworkStateLane(
            lane_id="tool_runtime",
            title="Tool Runtime and external connector state",
            priority="pinned",
            owner="host_runtime",
            reducer="merge_by_id",
            description="Native Tool Runtime manifests, tool preflight, external MCP connector review and tool budget state.",
        ),
        AgentFrameworkStateLane(
            lane_id="evidence_and_artifacts",
            title="Evidence, sessions and artifacts",
            priority="pinned",
            owner="control_plane",
            reducer="append_unique",
            description="Evidence refs, Host session/checkpoint refs, artifacts, reports and conformance facts.",
        ),
    )


def default_human_interrupts() -> tuple[AgentFrameworkHumanInterrupt, ...]:
    return (
        AgentFrameworkHumanInterrupt(
            interrupt_id="confirm_scope",
            node_id="scope_confirmation",
            gate_type="scope_confirmation",
            decision_options=("approve_scope", "edit_scope", "cancel"),
            state_refs=("scope_snapshot_id", "candidate_asset_ids"),
            reason="Operator must confirm authorized scope before active probing.",
        ),
        AgentFrameworkHumanInterrupt(
            interrupt_id="approve_assets",
            node_id="asset_review",
            gate_type="asset_approval",
            decision_options=("approve_assets", "reject_assets", "adjust_quota", "pause"),
            state_refs=("candidate_asset_ids", "approved_asset_ids"),
            reason="Candidate assets require explicit approval before active Web probing.",
        ),
        AgentFrameworkHumanInterrupt(
            interrupt_id="select_stage2_targets",
            node_id="target_selection",
            gate_type="target_selection",
            decision_options=("prepare_host_runs", "return_to_web_assessment", "pause"),
            state_refs=("web_assessment_id", "selected_target_ids"),
            reason="Host Pentest Stage 2 starts only after operator target selection.",
        ),
        AgentFrameworkHumanInterrupt(
            interrupt_id="approve_high_risk_host_action",
            node_id="host_pentest",
            gate_type="high_risk_action",
            decision_options=("approve_once", "modify", "reject", "fork_before_action"),
            state_refs=("host_run_ids", "tool_manifest_hashes", "evidence_refs"),
            reason="High-risk Host actions require explicit approval only when the active risk mode is manual_review.",
        ),
        AgentFrameworkHumanInterrupt(
            interrupt_id="publish_skill",
            node_id="skill_distiller",
            gate_type="skill_publication",
            decision_options=("approve_skill", "reject_skill", "edit_skill", "deprecate_duplicate"),
            state_refs=("skill_refs", "evidence_refs"),
            reason="Distilled Skills require human review before cross-run reuse.",
        ),
    )


def default_checkpoint_policy() -> AgentFrameworkCheckpointPolicy:
    return AgentFrameworkCheckpointPolicy()
