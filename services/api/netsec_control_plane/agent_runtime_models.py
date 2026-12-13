from __future__ import annotations

from __future__ import annotations






import time


from collections.abc import Mapping


from datetime import datetime, timedelta, timezone


from typing import Any, Literal




from pydantic import BaseModel, ConfigDict, Field, model_validator


from netsec_v2_contracts import AgentEvent






_RETIRED_HOST_STAGE_METADATA_KEYS = frozenset(
    {
        "host_stage_node",
        "host_stage_run_agent",
        "host_stage_node_model_call_count",
        "host_stage_node_uncached_tokens",
        "host_stage_node_lease_counts",
    }
)


_RETIRED_HOST_STAGE_SOURCES = frozenset({"host_stage_langgraph_materializer"})


def _reject_retired_host_stage_metadata(metadata: Mapping[str, Any]) -> None:
    present = sorted(_RETIRED_HOST_STAGE_METADATA_KEYS.intersection(metadata))
    source = str(metadata.get("source") or "").strip()
    if source in _RETIRED_HOST_STAGE_SOURCES:
        present.append("source=host_stage_langgraph_materializer")
    if present:
        raise ValueError(
            "retired Host-stage metadata is not accepted; use target_agent_task, "
            f"target_phase and host_target_loop instead: {', '.join(present)}"
        )


_PROCESS_STARTED_AT = datetime.now(timezone.utc)


_PROCESS_STARTED_MONOTONIC = time.monotonic()


def _current_utc_time() -> datetime:
    """Return a wall clock bounded by this process's monotonic elapsed time.

    A host clock jump must not make every live lease look expired. Comparing
    wall-clock elapsed time with monotonic elapsed time detects both forward and
    backward jumps; when they disagree, use the process-local elapsed time so
    runtime decisions stay stable until the operator restarts the service.
    """

    now = datetime.now(timezone.utc)
    wall_elapsed = (now - _PROCESS_STARTED_AT).total_seconds()
    monotonic_elapsed = time.monotonic() - _PROCESS_STARTED_MONOTONIC
    if abs(wall_elapsed - monotonic_elapsed) > 60:
        return _PROCESS_STARTED_AT + timedelta(seconds=max(0.0, monotonic_elapsed))
    return now


AgentRuntimeRole = Literal[
    "supervisor",
    "web_asset_intelligence",
    "host_pentest",
    "knowledge",
    "skill_distiller",
    "skill_reviewer",
    "evidence_judge",
    "report_writer",
    "subagent",
]


AgentRuntimeTaskStatus = Literal[
    "planned",
    "ready",
    "running",
    "waiting_user",
    "waiting_agent",
    "blocked",
    "deferred",
    "completed",
    "failed",
    "cancelled",
]


AgentRuntimeSessionStatus = Literal[
    "planned",
    "active",
    "paused",
    "completed",
    "budget_exhausted",
    "failed",
    "cancelled",
]


AgentRuntimeWorkerKind = Literal[
    "supervisor",
    "passive_recon",
    "dns_ownership",
    "web_surface",
    "technology_waf",
    "attack_correlator",
    "safe_validation",
    "host_handoff",
    "host_pentest",
    "knowledge_retriever",
    "skill_loader",
    "skill_distiller",
    "skill_reviewer",
    "evidence_judge",
    "report_writer",
    "subagent",
]


class AgentRuntimeContextSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    section_id: str
    title: str
    source: str
    priority: Literal["pinned", "hot", "retrieved", "deferred"]
    estimated_tokens: int = Field(default=0, ge=0)
    retained: bool = True
    reason: str = ""
    refs: tuple[str, ...] = Field(default_factory=tuple)


class AgentRuntimeContextWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_context_window/1"] = "netsec.agent_context_window/1"
    strategy: str
    max_context_tokens: int = Field(default=32000, ge=1)
    estimated_input_tokens: int = Field(default=0, ge=0)
    retained_tokens: int = Field(default=0, ge=0)
    compressed_tokens: int = Field(default=0, ge=0)
    raw_item_count: int = Field(default=0, ge=0)
    retained_item_count: int = Field(default=0, ge=0)
    compressed_item_count: int = Field(default=0, ge=0)
    overflow_state: Literal["ok", "watch", "compress", "blocked"] = "ok"
    pinned_refs: tuple[str, ...] = Field(default_factory=tuple)
    sections: tuple[AgentRuntimeContextSection, ...] = Field(default_factory=tuple)
    compression_notes: tuple[str, ...] = Field(default_factory=tuple)
    deferred_resource_hints: tuple[str, ...] = Field(default_factory=tuple)


class AgentRuntimeSession(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    engagement_id: str
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""
    parent_mission_id: str = ""
    agent_role: AgentRuntimeRole
    status: AgentRuntimeSessionStatus = "planned"
    session_kind: Literal["recon", "target", "support", "maintenance"] = "support"
    operator_visible: bool = True
    root_task_id: str
    host_run_id: str | None = None
    model_route: str = ""
    context_fingerprint: str = ""
    context_window: AgentRuntimeContextWindow
    conversation_turn_count: int = Field(default=0, ge=0)
    event_count: int = Field(default=0, ge=0)
    checkpoint_refs: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    budget: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: _current_utc_time())
    updated_at: datetime = Field(default_factory=lambda: _current_utc_time())


class AgentRuntimeWorkerDescriptor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    worker_id: str
    worker_kind: AgentRuntimeWorkerKind
    agent_role: AgentRuntimeRole
    status: AgentRuntimeTaskStatus
    owns_tools: bool = False
    owns_attack_tools: bool = False
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = None
    input_contract: str
    output_contract: str
    next_action: str = ""
    notes: tuple[str, ...] = Field(default_factory=tuple)


class AgentRuntimeTaskLease(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lease_id: str
    task_id: str
    worker_id: str
    holder_id: str
    status: Literal["active", "released", "expired"] = "active"
    acquired_at: datetime = Field(default_factory=lambda: _current_utc_time())
    heartbeat_at: datetime = Field(default_factory=lambda: _current_utc_time())
    expires_at: datetime
    heartbeat_count: int = Field(default=0, ge=0)
    release_reason: str = ""


class AgentRuntimeTask(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str
    engagement_id: str
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""
    parent_mission_id: str = ""
    agent_role: AgentRuntimeRole
    title: str
    objective: str
    status: AgentRuntimeTaskStatus
    execution_class: Literal["product", "support", "maintenance", "derived"] = "product"
    operator_visible: bool = True
    phase: str
    worker_kind: AgentRuntimeWorkerKind
    parent_task_id: str | None = None
    child_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    depends_on_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = None
    runtime_v3_run_id: str = ""
    context_fingerprint: str = ""
    session_id: str = ""
    priority: int = Field(default=50, ge=0, le=100)
    attempt: int = Field(default=1, ge=1)
    branch_id: str = ""
    source_task_id: str | None = None
    lease: AgentRuntimeTaskLease | None = None
    next_action: str = ""
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    #: True only when the platform is genuinely waiting for a human: a task in
    #: ``waiting_user``, or one blocked on a declared human gate.  A blocked task
    #: that the platform can retry itself is not operator work.
    needs_operator: bool = False
    #: What the operator is expected to do, when ``needs_operator`` is true.
    operator_action: str = ""
    created_at: datetime = Field(default_factory=lambda: _current_utc_time())
    updated_at: datetime = Field(default_factory=lambda: _current_utc_time())
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentRuntimeContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_runtime_context/1"] = "netsec.agent_runtime_context/1"
    engagement_id: str
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""
    agent_role: AgentRuntimeRole
    current_phase: str
    session_id: str
    current_task_id: str
    parent_task_id: str | None = None
    worker_kind: AgentRuntimeWorkerKind
    context_fingerprint: str = ""
    context_window: AgentRuntimeContextWindow
    worker_plan: tuple[AgentRuntimeWorkerDescriptor, ...] = Field(default_factory=tuple)
    task_refs: tuple[str, ...] = Field(default_factory=tuple)
    session_refs: tuple[str, ...] = Field(default_factory=tuple)
    orchestration_policy: tuple[str, ...] = Field(default_factory=tuple)


class AgentRuntimeSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_runtime_snapshot/1"] = "netsec.agent_runtime_snapshot/1"
    engagement_id: str
    generated_at: datetime = Field(default_factory=lambda: _current_utc_time())
    current_phase: str
    current_task_id: str
    sessions: tuple[AgentRuntimeSession, ...] = Field(default_factory=tuple)
    archived_session_ids: tuple[str, ...] = Field(default_factory=tuple)
    tasks: tuple[AgentRuntimeTask, ...] = Field(default_factory=tuple)
    workers: tuple[AgentRuntimeWorkerDescriptor, ...] = Field(default_factory=tuple)
    context_window: AgentRuntimeContextWindow
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    recommended_actions: tuple[str, ...] = Field(default_factory=tuple)


class AgentRuntimeTaskCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_role: AgentRuntimeRole
    status: AgentRuntimeTaskStatus = "ready"
    mission_id: str = Field(default="", max_length=160)
    conversation_id: str = Field(default="", max_length=180)
    graph_run_id: str = Field(default="", max_length=180)
    parent_mission_id: str = Field(default="", max_length=160)
    title: str = Field(min_length=1, max_length=180)
    objective: str = Field(min_length=1, max_length=4000)
    phase: str | None = None
    worker_kind: AgentRuntimeWorkerKind | None = None
    parent_task_id: str | None = Field(default=None, max_length=160)
    depends_on_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = Field(default=None, max_length=180)
    runtime_v3_run_id: str = Field(default="", max_length=180)
    context_fingerprint: str = Field(default="", max_length=160)
    priority: int = Field(default=50, ge=0, le=100)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)
    enable_knowledge: bool = True

    @model_validator(mode="after")
    def _validate_metadata_contract(self) -> "AgentRuntimeTaskCreateRequest":
        _reject_retired_host_stage_metadata(self.metadata)
        return self


class AgentRuntimeTaskUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AgentRuntimeTaskStatus | None = None
    summary: str = Field(default="", max_length=1200)
    next_action: str = Field(default="", max_length=1200)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    # Explicitly distinguish "leave blockers untouched" (False) from "clear
    # all blockers" (True).  The default tuple already means "not provided",
    # so an empty tuple cannot be used to clear.
    clear_blockers: bool = False
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    runtime_v3_run_id: str | None = Field(default=None, max_length=180)
    context_fingerprint: str = Field(default="", max_length=160)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_metadata_contract(self) -> "AgentRuntimeTaskUpdateRequest":
        _reject_retired_host_stage_metadata(self.metadata)
        return self


class AgentRuntimeTaskLeaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(default="", max_length=180)
    holder_id: str = Field(default="operator", min_length=1, max_length=120)
    ttl_seconds: int = Field(default=1800, ge=30, le=86400)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    note: str = Field(default="", max_length=600)


class AgentRuntimeTaskHeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lease_id: str = Field(min_length=1, max_length=180)
    holder_id: str = Field(default="", max_length=120)
    ttl_seconds: int = Field(default=1800, ge=30, le=86400)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    message: str = Field(default="", max_length=600)


class AgentRuntimeTaskClaimRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_role: AgentRuntimeRole | None = None
    worker_kind: AgentRuntimeWorkerKind | None = None
    execution_owner: Literal["agent_worker", "maintenance_dispatcher"] = "agent_worker"
    worker_id: str = Field(default="", max_length=180)
    holder_id: str = Field(default="operator", min_length=1, max_length=120)
    ttl_seconds: int = Field(default=1800, ge=30, le=86400)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = Field(default=None, max_length=180)
    include_planned: bool = True
    include_waiting_user: bool = False
    note: str = Field(default="claim next runtime task", max_length=600)


class AgentRuntimeTaskClaimResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    claimed: bool
    task: AgentRuntimeTask | None = None
    event: AgentEvent | None = None
    skipped_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = ""
    snapshot: AgentRuntimeSnapshot


class AgentRuntimeSchedulerTickRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="runtime_scheduler", min_length=1, max_length=120)
    ensure_plan_materialized: bool = True
    # Single-scheduler contract: production task claiming is owned by
    # claim-next (the embedded Agent Worker).  scheduler-tick is a
    # maintenance/observability surface and must not sign leases unless an
    # explicit maintenance dispatcher opts in with allow_claims=True.
    allow_claims: bool = False
    include_supervisor: bool = False
    include_completed: bool = False
    include_planned: bool = True
    include_waiting_user: bool = False
    agent_roles: tuple[AgentRuntimeRole, ...] = Field(default_factory=tuple)
    worker_kinds: tuple[AgentRuntimeWorkerKind, ...] = Field(default_factory=tuple)
    execution_owner: Literal["agent_worker", "maintenance_dispatcher"] = "agent_worker"
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = Field(default=None, max_length=180)
    max_claims: int = Field(default=4, ge=1, le=64)
    max_active_leases: int = Field(default=8, ge=1, le=256)
    per_role_limit: dict[AgentRuntimeRole, int] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=1800, ge=30, le=86400)
    holder_prefix: str = Field(default="worker", min_length=1, max_length=80)
    worker_id_prefix: str = Field(default="worker", min_length=1, max_length=80)
    reason: str = Field(default="scheduler tick", max_length=800)


class AgentRuntimeSchedulerAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str
    agent_role: AgentRuntimeRole
    worker_kind: AgentRuntimeWorkerKind
    holder_id: str
    worker_id: str
    lease_id: str
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = None


class AgentRuntimeSchedulerTickResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    tick_id: str
    materialized_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    claimed_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    skipped_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    assignments: tuple[AgentRuntimeSchedulerAssignment, ...] = Field(default_factory=tuple)
    events: tuple[AgentEvent, ...] = Field(default_factory=tuple)
    reason: str = ""
    snapshot: AgentRuntimeSnapshot


class AgentRuntimeTaskReleaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lease_id: str = Field(default="", max_length=180)
    status: AgentRuntimeTaskStatus = "ready"
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="", max_length=800)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentRuntimeTaskCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="operator cancelled runtime task", max_length=800)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentRuntimeWorkerReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lease_id: str = Field(default="", max_length=180)
    worker_id: str = Field(default="", max_length=180)
    holder_id: str = Field(default="", max_length=120)
    status: AgentRuntimeTaskStatus = "completed"
    summary: str = Field(min_length=1, max_length=2000)
    next_action: str = Field(default="", max_length=1200)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    release_lease: bool = True
    actor_id: str = Field(default="worker", min_length=1, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_metadata_contract(self) -> "AgentRuntimeWorkerReportRequest":
        _reject_retired_host_stage_metadata(self.metadata)
        return self


class AgentRuntimeWorkerReportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    report_id: str
    task: AgentRuntimeTask
    events: tuple[AgentEvent, ...] = Field(default_factory=tuple)
    snapshot: AgentRuntimeSnapshot


class AgentRuntimeTaskRetryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    branch_mode: Literal["retry", "resume", "fork"] = "retry"
    status: AgentRuntimeTaskStatus = "ready"
    title: str = Field(default="", max_length=180)
    objective: str = Field(default="", max_length=4000)
    next_action: str = Field(default="", max_length=1200)
    reason: str = Field(default="", max_length=800)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentRuntimeLeaseSweepRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="lease expired without heartbeat", max_length=800)
    task_ids: tuple[str, ...] = Field(default_factory=tuple)


class AgentRuntimeLeaseSweepResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    expired_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    snapshot: AgentRuntimeSnapshot


class AgentRuntimePlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    include_supervisor: bool = True
    include_completed: bool = False
    worker_kinds: tuple[AgentRuntimeWorkerKind, ...] = Field(default_factory=tuple)
    max_tasks: int = Field(default=12, ge=1, le=64)
    reason: str = Field(default="materialize current runtime worker plan", max_length=800)


class AgentRuntimePlanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    plan_id: str
    created_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    skipped_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    events: tuple[AgentEvent, ...] = Field(default_factory=tuple)
    snapshot: AgentRuntimeSnapshot


class AgentRuntimeMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    task: AgentRuntimeTask
    event: AgentEvent
    snapshot: AgentRuntimeSnapshot


