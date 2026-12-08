from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from netsec_v2_contracts import AgentEvent, resource_read_rule

from .agent_task_contract import (
    TARGET_PHASE_MODEL_CALLS_KEY,
    TARGET_PHASE_UNCACHED_TOKENS_KEY,
    is_retired_execution_task,
    is_target_agent_task,
    phase_lease_counts,
    phase_lease_counts_key,
    target_task_phase,
)
from .mission_identity import graph_run_id_for, mission_id_for, runtime_conversation_id, stage1_mission_id


_MISSING = object()
_RUN_AGENT_USAGE_METADATA_KEYS = (
    "run_cumulative_llm_tokens",
    "run_cumulative_tool_calls",
    TARGET_PHASE_MODEL_CALLS_KEY,
    TARGET_PHASE_UNCACHED_TOKENS_KEY,
    "last_model_call_at",
    "tool_schema_hash",
)

#: A Host node should not need a long chain of fresh leases to finish.  This cap
#: is deliberately generous for legitimate retries, but stops a broken contract
#: from rebuilding a 20k-token context dozens of times on the same node.
MAX_TARGET_PHASE_LEASES = 12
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

#: The step a derived task reports when the flow has no recommendation of its own.  It is a code
#: the console phrases, not a platform-written sentence (ledger C.150 domain D1); the model gets
#: a stable identifier, and the operator gets words in the language they picked.
DEFAULT_TASK_NEXT_ACTION = "continue_current_phase"

#: The next step of a task branched off another one, by branch mode -- again a code, because the
#: console says "分叉出来" in the operator's language and never prints the source task id.
_BRANCH_NEXT_ACTIONS = {
    "retry": "retried_from_source_task",
    "resume": "resumed_from_source_task",
    "fork": "forked_from_source_task",
}

#: When this control-plane process started.  A runtime lease last heartbeated
#: before this instant cannot belong to an Agent Worker that is still alive here:
#: the embedded workers are re-created with the process.
_PROCESS_STARTED_AT = datetime.now(timezone.utc)
_DEFER_RAW_CONTEXT_NEXT_ACTION = "defer_raw_context_to_resource_read"
_REVIEW_HOST_HANDOFF_NEXT_ACTION = "review_host_handoff_before_start"
_CREATE_RETRY_BRANCH_NEXT_ACTION = "create_retry_branch_for_expired_work"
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


def as_utc_datetime(value: datetime) -> datetime:
    """Normalize SQLite's offset-naive datetimes before comparing them."""

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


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


# Context identity is semantic, not presentation.  Section titles, source
# labels, explanations, and token estimates may change without changing what
# the model is actually looking at; only identity, lane, retention, and refs
# participate in the fingerprint.
_CONTEXT_FINGERPRINT_SECTION_FIELDS = (
    "section_id",
    "priority",
    "retained",
    "refs",
)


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


#: How recent a model call or graph advance has to be for the engagement to read as running.
_ACTIVITY_RUNNING_WINDOW_SECONDS = 300.0


def _agent_activity_reading(events: tuple[AgentEvent, ...]) -> tuple[str, str]:
    """``(activity, reason)`` -- whether this engagement is working, from its own events.

    The board's rows answer "is a *task* claimed"; this answers "is the run doing anything",
    which is the question the console's status line is really asking.  A stage whose work runs
    inside the graph has no claimed task while it works, so the two readings disagree exactly
    when it matters (measured 2026-09-21).
    """

    newest_model: float = 0.0
    newest_advance: float = 0.0
    for event in events or ():
        event_type = str(getattr(event, "event_type", "") or "")
        if event_type == "agent_runtime.model_call_completed":
            newest_model = max(newest_model, _event_epoch(event))
        elif event_type in {"agent_framework.graph_run", "agent_runtime.service_handler_executed"}:
            newest_advance = max(newest_advance, _event_epoch(event))
    now = _current_utc_time().timestamp()
    if newest_model and now - newest_model <= _ACTIVITY_RUNNING_WINDOW_SECONDS:
        return "running", "model_call_recent"
    if newest_advance and now - newest_advance <= _ACTIVITY_RUNNING_WINDOW_SECONDS:
        return "running", "graph_advance_recent"
    if newest_model or newest_advance:
        return "waiting", "no_recent_activity"
    return "waiting", "no_activity_recorded"


def _terminal_activity_for_status(status: str) -> tuple[str, str] | None:
    return {
        "succeeded": ("completed", "all_runs_terminal"),
        "completed": ("completed", "all_runs_terminal"),
        "paused": ("paused", "latest_run_paused_without_active_work"),
        "budget_exhausted": ("blocked", "terminal_run_without_active_work"),
        "cancelled": ("cancelled", "terminal_run_without_active_work"),
        "failed": ("failed", "terminal_run_without_active_work"),
    }.get(str(status or "").strip().lower())


def _event_epoch(event: Any) -> float:
    created = getattr(event, "created_at", None)
    if isinstance(created, datetime):
        return created.timestamp()
    try:
        return datetime.fromisoformat(str(created or "").replace("Z", "+00:00")).timestamp()
    except Exception:  # noqa: BLE001 - an unreadable timestamp contributes nothing
        return 0.0


def build_agent_runtime_snapshot(
    *,
    engagement: Any,
    assets: tuple[Any, ...],
    assessment: Any | None,
    host_runs: tuple[Any, ...],
    events: tuple[AgentEvent, ...],
    flow_state: Any,
    role_profiles: tuple[Any, ...] = (),
    latest_context: MappingLike | None = None,
    lightweight: bool = False,
    prebuilt_explicit_tasks: tuple[AgentRuntimeTask, ...] | None = None,
) -> AgentRuntimeSnapshot:
    engagement_id = str(getattr(engagement, "engagement_id", ""))
    flow = _dump(flow_state)
    current_phase = str(flow.get("current_phase") or "unknown")
    activity, activity_reason = _agent_activity_reading(events)
    if lightweight:
        # List/board views only need tasks, sessions and metrics.  Skipping
        # the full context-window assembly (which walks every asset/event)
        # keeps mission lists and the runtime board responsive; detail views
        # can still request the full snapshot.
        context_window = AgentRuntimeContextWindow(
            schema_version="netsec.agent_context_window/1",
            strategy="lightweight",
            max_context_tokens=1,
            estimated_input_tokens=0,
            retained_tokens=0,
            compressed_tokens=0,
            raw_item_count=0,
            retained_item_count=0,
            compressed_item_count=0,
            overflow_state="ok",
            pinned_refs=(),
            sections=(),
        )
    else:
        context_window = build_agent_runtime_context_window(
            engagement_id=engagement_id,
            agent_role="supervisor",
            current_phase=current_phase,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            role_profile=_role_profile(role_profiles, "supervisor"),
            latest_context=latest_context,
        )
    workers = _default_workers(
        engagement_id=engagement_id,
        current_phase=current_phase,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
    )
    derived_tasks = _derived_tasks(
        engagement_id=engagement_id,
        current_phase=current_phase,
        workers=workers,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        flow=flow,
        context_window=context_window,
    )
    if prebuilt_explicit_tasks is not None:
        # G28: the caller supplied an incrementally maintained projection;
        # do not replay the event history to rebuild explicit tasks.  Derived
        # projection tasks are still refreshed from the event stream because
        # scheduler events (e.g. host_handoff cancel) deliberately patch their
        # status; the full explicit replay is what we avoid here.
        explicit_tasks = prebuilt_explicit_tasks
        tasks = (*_apply_task_runtime_events(derived_tasks, events=events), *explicit_tasks)
    else:
        explicit_tasks = _explicit_tasks_from_events(
            engagement_id=engagement_id,
            events=events,
            current_phase=current_phase,
            context_window=context_window,
        )
        tasks = _apply_task_runtime_events((*derived_tasks, *explicit_tasks), events=events)
    tasks = _reconcile_run_agent_usage_from_tool_loop_events(tasks, events=events)
    tasks = _reconcile_terminal_task_leases(tasks)
    tasks = _expire_stale_task_leases(tasks, now=_current_utc_time())
    tasks = _link_child_tasks(tasks)
    # ``needs_operator`` is a *projection*, computed once here from the same task
    # facts the gate and the console read.  The frontend used to infer "this card
    # is waiting for me" from the event timeline, which is how a run with no
    # human gate at all could still show stacked approval cards (review 08 §4.1:
    # the console renders the platform's state, it does not derive it).
    tasks = _annotate_operator_attention(tasks)
    tasks = tuple(_annotate_task_lifecycle(task) for task in tasks)
    tasks = _reconcile_projection_lanes(
        tasks,
        engagement_terminal=_host_runs_all_terminal(host_runs),
    )
    all_sessions = _sessions_from_tasks(
        engagement_id=engagement_id,
        tasks=tasks,
        host_runs=host_runs,
        events=events,
        role_profiles=role_profiles,
        context_window=context_window,
    )
    # Operator sessions are Recon and target work only. Support and maintenance
    # tasks remain in the audit ledger, but they are not a third product lane
    # and cannot steal the Agent view.
    sessions = tuple(
        session for session in all_sessions if session.operator_visible
    ) or all_sessions
    archived_session_ids = _archived_session_ids(events)
    current_task_id = _current_task_id(tasks, current_phase)
    active_task_count = sum(
        1
        for task in tasks
        if task.status in {"ready", "running", "waiting_user", "waiting_agent"}
        and not _task_is_projection_only(task)
    )
    active_lease_count = sum(
        1
        for task in tasks
        if task.lease is not None and task.lease.status == "active"
    )
    report_writer_pending_count = _report_writer_pending_count(tasks)
    report_writer_blocked_count = _report_writer_blocked_count(tasks)
    if active_task_count == 0 and active_lease_count == 0:
        # A recent model call is evidence that work *was* running, not proof
        # that it still is.  Once every task and lease is terminal, the stale
        # five-minute activity window made a finished or failed run continue to
        # display "running" beside "0 active tasks".
        latest_run_status = _latest_host_run_status(host_runs)
        terminal_activity = _terminal_activity_for_status(str(latest_run_status or ""))
        if terminal_activity is not None:
            activity, activity_reason = terminal_activity
        elif not host_runs:
            activity = "idle"
            activity_reason = "no_active_work"
    lifecycle_violations = _runtime_lifecycle_violations(
        tasks=tasks,
        sessions=sessions,
        current_task_id=current_task_id,
    )
    warnings = tuple(
        dict.fromkeys(
            (
                *_runtime_warnings(
                    tasks=tasks,
                    workers=workers,
                    context_window=context_window,
                    flow=flow,
                ),
                *lifecycle_violations,
            )
        )
    )
    recommended_actions = _runtime_recommended_actions(
        tasks=tasks,
        workers=workers,
        context_window=context_window,
        flow=flow,
    )
    return AgentRuntimeSnapshot(
        engagement_id=engagement_id,
        current_phase=current_phase,
        current_task_id=current_task_id,
        sessions=sessions,
        archived_session_ids=archived_session_ids,
        tasks=tasks,
        workers=workers,
        context_window=context_window,
        metrics={
            "task_count": len(tasks),
            # Projection rows are supervisor-plan read models with no executor;
            # counting them as "active" made a finished engagement read as if
            # work were outstanding (r9: "3 ready tasks, 0 leases").
            "active_task_count": active_task_count,
            "report_writer_pending_count": report_writer_pending_count,
            "report_pending": report_writer_pending_count > 0,
            "report_writer_blocked_count": report_writer_blocked_count,
            "session_count": len(sessions),
            "total_session_count": len(all_sessions),
            "support_session_count": sum(
                1 for session in all_sessions if session.session_kind == "support"
            ),
            "maintenance_session_count": sum(
                1 for session in all_sessions if session.session_kind == "maintenance"
            ),
            "archived_session_count": len(archived_session_ids),
            "worker_count": len(workers),
            "host_run_count": len(host_runs),
            "active_lease_count": active_lease_count,
            "expired_lease_count": sum(1 for task in tasks if task.lease is not None and task.lease.status == "expired"),
            "lifecycle_violation_count": len(lifecycle_violations),
            "branched_task_count": sum(1 for task in tasks if task.source_task_id or task.branch_id),
            "context_estimated_input_tokens": context_window.estimated_input_tokens,
            "context_overflow_state": context_window.overflow_state,
            # Whether *anything* is working on this engagement right now.  The task board
            # cannot answer that: a stage whose work runs inside the graph (the obligation
            # roles, the Host lane's run agent) can be busy while every claimable-looking row
            # is a projection -- measured 2026-09-21, a console read "task is ready, no agent
            # is running" while the graph was proving obligations every 30 seconds.
            "agent_activity": activity,
            "agent_activity_reason": activity_reason,
        },
        warnings=warnings,
        recommended_actions=recommended_actions,
    )


def build_agent_runtime_context_from_payload(
    payload: dict[str, Any],
    *,
    events: tuple[AgentEvent, ...] = (),
) -> AgentRuntimeContext:
    agent_role = _agent_role(str(payload.get("agent_role") or "supervisor"))
    engagement_id = str(payload.get("engagement_id") or "")
    current_phase = str(payload.get("current_phase") or "unknown")
    target_asset_ids = tuple(str(item) for item in payload.get("target_asset_ids") or ())
    host_run = _dict(payload.get("host_run"))
    host_run_id = str(host_run.get("run_id") or "") or None
    role_profile = _dict(payload.get("model_provider"))
    target_assets = tuple(payload.get("target_assets") or ())
    assessment = payload.get("web_assessment")
    host_runs = tuple([host_run] if host_run else ())
    context_window = build_agent_runtime_context_window(
        engagement_id=engagement_id,
        agent_role=agent_role,
        current_phase=current_phase,
        assets=target_assets,
        assessment=assessment,
        host_runs=host_runs,
        events=events,
        role_profile=role_profile,
        latest_context=payload,
    )
    worker_kind = _worker_kind_for_role(agent_role, current_phase=current_phase)
    task_id = _task_id("runtime", agent_role, current_phase, host_run_id or ",".join(target_asset_ids) or engagement_id)
    session_id = _session_id(engagement_id, agent_role, host_run_id)
    worker_plan = _context_worker_plan(
        engagement_id=engagement_id,
        agent_role=agent_role,
        current_phase=current_phase,
        target_asset_ids=target_asset_ids,
        host_run_id=host_run_id,
    )
    mission_id = mission_id_for(engagement_id, host_run_id=host_run_id)
    return AgentRuntimeContext(
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=session_id,
        graph_run_id=graph_run_id_for(session_id),
        agent_role=agent_role,
        current_phase=current_phase,
        session_id=session_id,
        current_task_id=task_id,
        parent_task_id=_task_id("derived", "supervisor", "root", engagement_id)
        if agent_role != "supervisor"
        else None,
        worker_kind=worker_kind,
        context_window=context_window,
        worker_plan=worker_plan,
        task_refs=tuple(worker.worker_id for worker in worker_plan),
        session_refs=tuple(_session_id(engagement_id, worker.agent_role, host_run_id) for worker in worker_plan),
        orchestration_policy=(
            "Supervisor owns task routing, user interruption points, and resource budgets.",
            "Workers return bounded structured facts, candidates, repair actions, and evidence refs.",
            "Agent-to-Agent exchange uses task ids, session ids, handoff schema, and evidence refs; raw unlimited context is deferred.",
            "Context is compressed by pinned/hot/retrieved/deferred sections before each LLM turn.",
        ),
    )


def task_from_create_request(
    *,
    engagement_id: str,
    current_phase: str,
    request: AgentRuntimeTaskCreateRequest,
) -> AgentRuntimeTask:
    role = _agent_role(request.agent_role)
    worker_kind = request.worker_kind or _worker_kind_for_role(role, current_phase=request.phase or current_phase)
    # Deterministic identity for one logical task (O1/U7 family, found by the
    # flaky rematerialization test): the id used to end with ``uuid4()[:8]``, so
    # re-materializing the same lane produced a *different* id.  The set of
    # tasks then grew on every pass ("the graph re-created work for a partially
    # updated asset set"), the console could not tell a restatement from a new
    # unit of work, and the re-materialization guard could not recognise its own
    # task.  Identity is what the task *is* -- role, worker kind, title, phase,
    # the assets it covers and the run it belongs to -- never a random suffix;
    # the digest keeps distinct logical units distinct.
    task_id = _task_id(
        "operator",
        role,
        worker_kind,
        request.title,
        _stable_identity_digest(
            role,
            worker_kind,
            request.title,
            request.phase or current_phase,
            request.host_run_id or "",
            *sorted(request.target_asset_ids),
        ),
    )
    session_id = request.conversation_id or _session_id(engagement_id, role, request.host_run_id)
    mission_id = request.mission_id or mission_id_for(engagement_id, host_run_id=request.host_run_id)
    return AgentRuntimeTask(
        task_id=task_id,
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=session_id,
        graph_run_id=request.graph_run_id or graph_run_id_for(session_id),
        parent_mission_id=request.parent_mission_id or (stage1_mission_id(engagement_id) if request.host_run_id else ""),
        agent_role=role,
        title=request.title,
        objective=request.objective,
        # Honor the explicit requested status.  Operator/agent-work paths pass
        # ``ready`` so the embedded Worker can claim tasks; graph/materializer
        # and queue paths keep the historical ``planned`` default.
        status=request.status if "status" in request.model_fields_set else "planned",
        phase=request.phase or current_phase,
        worker_kind=worker_kind,
        parent_task_id=request.parent_task_id,
        depends_on_task_ids=request.depends_on_task_ids,
        target_asset_ids=request.target_asset_ids,
        host_run_id=request.host_run_id,
        context_fingerprint=request.context_fingerprint,
        session_id=session_id,
        priority=request.priority,
        # A task's next step is a code the console phrases, not a sentence: the model gets a
        # stable identifier to reason about and the operator gets words in their own language.
        next_action="await_dependencies_and_budget",
        metadata={
            "execution_owner": "agent_worker",
            **(
                {"knowledge_enabled": request.enable_knowledge}
                if "enable_knowledge" in request.model_fields_set
                else {}
            ),
            **request.metadata,
        },
    )


def task_with_lease(
    task: AgentRuntimeTask,
    request: AgentRuntimeTaskLeaseRequest,
    *,
    now: datetime | None = None,
) -> AgentRuntimeTask:
    timestamp = as_utc_datetime(now or _current_utc_time())
    if task.status in {"completed", "failed", "cancelled"}:
        return task
    worker_id = request.worker_id.strip() or task.worker_kind
    lease = AgentRuntimeTaskLease(
        lease_id=_task_id("lease", task.task_id, request.holder_id, uuid4().hex[:8]),
        task_id=task.task_id,
        worker_id=worker_id,
        holder_id=request.holder_id,
        status="active",
        acquired_at=timestamp,
        heartbeat_at=timestamp,
        expires_at=timestamp + timedelta(seconds=request.ttl_seconds),
    )
    metadata = {
        **task.metadata,
        "lease_id": lease.lease_id,
        "lease_holder_id": lease.holder_id,
        "lease_worker_id": lease.worker_id,
        "lease_status": lease.status,
        "lease_note": request.note,
    }
    if is_target_agent_task(task):
        node_id = target_task_phase(task)
        if node_id:
            lease_counts = phase_lease_counts(task)
            lease_counts[node_id] = int(lease_counts.get(node_id) or 0) + 1
            metadata[phase_lease_counts_key(task)] = lease_counts
    return task.model_copy(
        update={
            "status": task.status,
            "lease": lease,
            "updated_at": timestamp,
            "metadata": metadata,
        }
    )


def task_with_heartbeat(
    task: AgentRuntimeTask,
    request: AgentRuntimeTaskHeartbeatRequest,
    *,
    now: datetime | None = None,
) -> AgentRuntimeTask:
    timestamp = now or _current_utc_time()
    lease = task.lease
    if lease is None:
        lease = AgentRuntimeTaskLease(
            lease_id=request.lease_id,
            task_id=task.task_id,
            worker_id=str(task.metadata.get("lease_worker_id") or task.worker_kind),
            holder_id=request.holder_id or str(task.metadata.get("lease_holder_id") or request.actor_id),
            status="active",
            acquired_at=timestamp,
            heartbeat_at=timestamp,
            expires_at=timestamp + timedelta(seconds=request.ttl_seconds),
        )
    else:
        lease = lease.model_copy(
            update={
                "status": "active",
                "holder_id": request.holder_id or lease.holder_id,
                "heartbeat_at": timestamp,
                "expires_at": timestamp + timedelta(seconds=request.ttl_seconds),
                "heartbeat_count": lease.heartbeat_count + 1,
            }
        )
    return task.model_copy(
        update={
            "lease": lease,
            "updated_at": timestamp,
            "metadata": {
                **task.metadata,
                "lease_id": lease.lease_id,
                "lease_holder_id": lease.holder_id,
                "lease_status": lease.status,
                "last_heartbeat_message": request.message,
                "last_heartbeat_at": timestamp.isoformat(),
            },
        }
    )


def task_with_release(
    task: AgentRuntimeTask,
    request: AgentRuntimeTaskReleaseRequest,
    *,
    now: datetime | None = None,
) -> AgentRuntimeTask:
    timestamp = now or _current_utc_time()
    lease = task.lease
    if lease is not None:
        lease = lease.model_copy(
            update={
                "status": "released",
                "heartbeat_at": timestamp,
                "release_reason": request.reason,
            }
        )
    return task.model_copy(
        update={
            "status": request.status,
            "lease": lease,
            "updated_at": timestamp,
            "metadata": {
                **task.metadata,
                **request.metadata,
                "lease_status": "released",
                "lease_release_reason": request.reason,
                "lease_released_at": timestamp.isoformat(),
            },
        }
    )


def live_automatic_retry_for(
    tasks: Iterable[AgentRuntimeTask],
    *,
    source_task_id: str,
    branch_mode: str,
) -> AgentRuntimeTask | None:
    """The live automatic retry already mined for this source, if any.

    An automatic retry is a *branch*: it gets a fresh task id.  The watchdog that
    retries an undriven closure task therefore re-mints on every poll (the new task
    is itself undriven), which is how r21 ended up with 162 ``retry.report_writer.*``
    tasks an hour after the run finished.  Automatic retries are idempotent per
    ``(source task, branch mode)``; operator retries still branch.
    """

    tasks = tuple(tasks or ())
    by_id = {str(getattr(task, "task_id", "") or ""): task for task in tasks}
    source = str(source_task_id or "")
    # The watchdog retries the undriven task it *found*, which may itself be an
    # automatic retry: without collapsing to the root subject, every generation
    # looks like a new source and the chain keeps forking (measured r21: 168
    # ``retry.report_writer.*`` tasks, each one's source being the previous retry).
    root = automatic_retry_root(by_id.get(source), by_id)
    mode = str(branch_mode or "")
    for task in tasks:
        metadata = getattr(task, "metadata", None)
        metadata = metadata if isinstance(metadata, Mapping) else {}
        if str(metadata.get("branch_mode") or "") != mode:
            continue
        if str(getattr(task, "status", "") or "") in {"completed", "failed", "cancelled"}:
            continue
        if automatic_retry_root(task, by_id) != root:
            continue
        return task
    return None


def automatic_retry_root(
    task: AgentRuntimeTask | None,
    tasks_by_id: Mapping[str, AgentRuntimeTask],
) -> str:
    """The subject an automatic retry chain belongs to.

    Walks ``source_task_id`` while the parent is itself an automatic retry, so
    "retry of a retry of X" is still X.  A task that is not an automatic retry is
    its own root.
    """

    seen: set[str] = set()
    current = task
    while current is not None:
        task_id = str(getattr(current, "task_id", "") or "")
        if not task_id or task_id in seen:
            return task_id
        seen.add(task_id)
        metadata = getattr(current, "metadata", None)
        metadata = metadata if isinstance(metadata, Mapping) else {}
        parent_id = str(getattr(current, "source_task_id", "") or "")
        # Follow any retry branch (automatic or operator-made): a retry of a retry
        # is still the same subject.  ``fork``/``resume`` branches are subjects of
        # their own and stop the walk.
        is_retry_branch = bool(metadata.get("automatic_retry")) or str(
            metadata.get("branch_mode") or ""
        ) == "retry"
        if not is_retry_branch or not parent_id:
            return task_id
        current = tasks_by_id.get(parent_id)
        if current is None:
            # The parent is not in this snapshot (older generation): the parent id
            # is the best root this view can name, and it is stable.
            return parent_id
    return ""


def task_from_retry_request(
    source: AgentRuntimeTask,
    request: AgentRuntimeTaskRetryRequest,
    *,
    engagement_id: str,
) -> AgentRuntimeTask:
    branch_id = _task_id("branch", request.branch_mode, source.task_id, uuid4().hex[:8])
    title_prefix = {"retry": "Retry", "resume": "Resume", "fork": "Fork"}[request.branch_mode]
    source_session_id = source.session_id or _session_id(engagement_id, source.agent_role, source.host_run_id)
    session_id = (
        _fork_session_id(
            source_session_id,
            engagement_id=engagement_id,
            role=source.agent_role,
            host_run_id=source.host_run_id,
            branch_id=branch_id,
        )
        if request.branch_mode == "fork"
        else source_session_id
    )
    branch_timestamp = _current_utc_time()
    return source.model_copy(
        update={
            "task_id": _task_id(request.branch_mode, source.agent_role, source.worker_kind, uuid4().hex[:10]),
            "engagement_id": engagement_id,
            "title": request.title.strip() or f"{title_prefix}: {source.title}",
            "objective": request.objective.strip() or source.objective,
            "status": request.status,
            "parent_task_id": source.parent_task_id,
            "child_task_ids": (),
            "attempt": source.attempt + 1,
            "branch_id": branch_id,
            "source_task_id": source.task_id,
            "session_id": session_id,
            "conversation_id": session_id,
            "graph_run_id": graph_run_id_for(session_id, branch_id),
            "lease": None,
            "next_action": request.next_action.strip()
            # The branch mode is the code; the source task id stays out of the operator's copy.
            or _BRANCH_NEXT_ACTIONS[request.branch_mode],
            "blockers": (),
            "created_at": branch_timestamp,
            "updated_at": branch_timestamp,
            "metadata": {
                **source.metadata,
                **request.metadata,
                "branch_mode": request.branch_mode,
                "branch_id": branch_id,
                "source_task_id": source.task_id,
                "source_session_id": source_session_id,
                "branch_reason": request.reason,
            },
        }
    )


def task_created_ids_from_events(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    task_ids: list[str] = []
    for event in events:
        if event.event_type != "agent_runtime.task_created":
            continue
        task_payload = _dict(event.payload.get("task"))
        task_id = str(task_payload.get("task_id") or "").strip()
        if task_id:
            task_ids.append(task_id)
    return tuple(dict.fromkeys(task_ids))


def materializable_tasks_from_snapshot(
    snapshot: AgentRuntimeSnapshot,
    request: AgentRuntimePlanRequest,
    *,
    existing_task_ids: tuple[str, ...] = (),
    plan_id: str | None = None,
    evidence_refs: tuple[str, ...] = (),
) -> tuple[tuple[AgentRuntimeTask, ...], tuple[str, ...]]:
    existing = set(existing_task_ids)
    worker_filter = set(request.worker_kinds)
    selected: list[AgentRuntimeTask] = []
    skipped: list[str] = []
    resolved_plan_id = plan_id or _task_id("runtime_plan", snapshot.engagement_id, snapshot.current_phase, uuid4().hex[:8])
    for task in snapshot.tasks:
        if _task_is_projection_only(task):
            # Projection-only tasks are the flow's planned board, not
            # executable records.  The authoritative LangGraph production
            # handler is the only creator of real runtime tasks; a plan or
            # scheduler tick must never promote a projection into a claimable
            # task (that was the historical dual-track bug that made the board
            # show phantom runnable work).
            skipped.append(task.task_id)
            continue
        if len(selected) >= request.max_tasks:
            skipped.append(task.task_id)
            continue
        if task.task_id in existing:
            skipped.append(task.task_id)
            continue
        if not request.include_supervisor and task.worker_kind == "supervisor":
            skipped.append(task.task_id)
            continue
        if worker_filter and task.worker_kind not in worker_filter:
            skipped.append(task.task_id)
            continue
        if not request.include_completed and task.status == "completed":
            skipped.append(task.task_id)
            continue
        selected.append(
            task.model_copy(
                update={
                    "metadata": {
                        **task.metadata,
                        **(
                            {"input_evidence_refs": list(evidence_refs)}
                            if task.worker_kind == "evidence_judge"
                            else {}
                        ),
                        "materialized_from_snapshot": True,
                        "runtime_plan_id": resolved_plan_id,
                        "runtime_plan_reason": request.reason,
                    }
                }
            )
        )
    return tuple(selected), tuple(dict.fromkeys(skipped))


def claimable_task_from_snapshot(
    snapshot: AgentRuntimeSnapshot,
    request: AgentRuntimeTaskClaimRequest,
    *,
    terminal_host_run_ids: frozenset[str] | set[str] = frozenset(),
    unstarted_host_run_ids: frozenset[str] | set[str] = frozenset(),
) -> tuple[AgentRuntimeTask | None, tuple[str, ...], str]:
    allowed_statuses: set[str] = {"ready"}
    if request.include_planned:
        allowed_statuses.add("planned")
    if request.include_waiting_user:
        allowed_statuses.add("waiting_user")
    requested_assets = set(request.target_asset_ids)
    paused_session_ids = {session.session_id for session in snapshot.sessions if session.status == "paused"}
    # An archived session is one the operator put away.  Its work must not be claimed while it
    # is archived: the pool would otherwise start a turn for a conversation the console no
    # longer shows.  Only ``paused`` was checked before, so archiving a *running* session left
    # its tasks claimable (measured 2026-09-19: archiving a forked branch left
    # ``fork.supervisor.supervisor.e39ff737f1`` ``ready`` with no lease; it happened to be
    # paused too, which is why the gap had not shown -- see C.75).
    archived_session_ids = {str(item) for item in (snapshot.archived_session_ids or ())}
    task_by_id = {task.task_id: task for task in snapshot.tasks}
    skipped: list[str] = []
    for task in sorted(snapshot.tasks, key=lambda item: (-item.priority, item.created_at, item.task_id)):
        if is_retired_execution_task(task):
            skipped.append(task.task_id)
            continue
        if task.session_id in paused_session_ids or task.session_id in archived_session_ids:
            skipped.append(task.task_id)
            continue
        if _task_is_projection_only(task):
            skipped.append(task.task_id)
            continue
        if task.host_run_id and task.host_run_id in terminal_host_run_ids:
            skipped.append(task.task_id)
            continue
        if task.host_run_id and task.host_run_id in unstarted_host_run_ids:
            # ``prepare-resume`` materializes the graph for inspection, but it
            # must not become execution.  Only the explicit ``:start`` mutation
            # may flip this set membership.
            skipped.append(task.task_id)
            continue
        if task.status not in allowed_statuses and not (
            task.status == "waiting_agent" and _task_has_pending_agent_messages(task)
        ):
            # A parked parent wakes automatically when a child/peer message
            # lands in its inbox.  Without pending messages it stays parked and
            # consumes no model turns.
            skipped.append(task.task_id)
            continue
        if task.status == "ready" and bool(task.metadata.get("contract_retries_exhausted")):
            # The bounded repair lane already spent its attempts.  A ready row
            # must not turn that terminal repair state into another claim.
            skipped.append(task.task_id)
            continue
        if (
            is_target_agent_task(task)
            and int(
                phase_lease_counts(task).get(target_task_phase(task))
                or 0
            ) >= MAX_TARGET_PHASE_LEASES
        ):
            skipped.append(task.task_id)
            continue
        if task.blockers:
            # ``ready`` means the graph has released the task; it does not
            # override an unresolved policy, runtime-start or evidence
            # blocker.  Keeping this invariant at the lease boundary prevents
            # a stale/materialization race from bypassing a Human Gate.
            auto_retry_eligible = (
                task.status == "ready"
                and not bool(task.metadata.get("contract_retries_exhausted"))
                and (
                    str(task.metadata.get("auto_continue_reason") or "").lower()
                    in {"web_output_contract_retry", "structured_output_contract_retry"}
                    or bool(task.metadata.get("contract_retry_summary"))
                    or str(task.metadata.get("web_output_contract_rejected") or "").lower() == "true"
                )
            )
            if not auto_retry_eligible:
                skipped.append(task.task_id)
                continue
        if _task_has_unresolved_langgraph_gate(task):
            skipped.append(task.task_id)
            continue
        if not _task_dependencies_satisfied(task, task_by_id):
            skipped.append(task.task_id)
            continue
        if task.lease is not None and task.lease.status == "active":
            skipped.append(task.task_id)
            continue
        if _task_execution_owner(task) != request.execution_owner:
            skipped.append(task.task_id)
            continue
        if request.agent_role is not None and task.agent_role != request.agent_role:
            skipped.append(task.task_id)
            continue
        if request.worker_kind is not None and task.worker_kind != request.worker_kind:
            skipped.append(task.task_id)
            continue
        if request.host_run_id is not None and task.host_run_id != request.host_run_id:
            skipped.append(task.task_id)
            continue
        if requested_assets and not requested_assets.intersection(set(task.target_asset_ids)):
            skipped.append(task.task_id)
            continue
        return task, tuple(dict.fromkeys(skipped)), "claimed highest-priority matching runtime task"
    return None, tuple(dict.fromkeys(skipped)), "no ready runtime task matched the claim criteria"


def claimable_task_for_scheduler_tick(
    snapshot: AgentRuntimeSnapshot,
    request: AgentRuntimeSchedulerTickRequest,
) -> tuple[AgentRuntimeTask | None, tuple[str, ...], str]:
    active_lease_count = sum(1 for task in snapshot.tasks if task.lease is not None and task.lease.status == "active")
    if active_lease_count >= request.max_active_leases:
        return None, (), f"active lease limit reached: {active_lease_count}/{request.max_active_leases}"
    allowed_statuses: set[str] = {"ready"}
    if request.include_planned:
        allowed_statuses.add("planned")
    if request.include_waiting_user:
        allowed_statuses.add("waiting_user")
    allowed_roles = set(request.agent_roles)
    allowed_kinds = set(request.worker_kinds)
    requested_assets = set(request.target_asset_ids)
    paused_session_ids = {session.session_id for session in snapshot.sessions if session.status == "paused"}
    task_by_id = {task.task_id: task for task in snapshot.tasks}
    active_by_role: dict[str, int] = {}
    for task in snapshot.tasks:
        if task.lease is not None and task.lease.status == "active":
            active_by_role[task.agent_role] = active_by_role.get(task.agent_role, 0) + 1
    skipped: list[str] = []
    for task in sorted(snapshot.tasks, key=lambda item: (-item.priority, item.created_at, item.task_id)):
        if is_retired_execution_task(task):
            skipped.append(task.task_id)
            continue
        if task.session_id in paused_session_ids:
            skipped.append(task.task_id)
            continue
        if _task_is_projection_only(task):
            skipped.append(task.task_id)
            continue
        if task.status not in allowed_statuses and not (
            task.status == "waiting_agent" and _task_has_pending_agent_messages(task)
        ):
            skipped.append(task.task_id)
            continue
        if task.status == "ready" and bool(task.metadata.get("contract_retries_exhausted")):
            skipped.append(task.task_id)
            continue
        if (
            is_target_agent_task(task)
            and int(
                phase_lease_counts(task).get(target_task_phase(task))
                or 0
            ) >= MAX_TARGET_PHASE_LEASES
        ):
            skipped.append(task.task_id)
            continue
        if task.blockers:
            auto_retry_eligible = (
                task.status == "ready"
                and not bool(task.metadata.get("contract_retries_exhausted"))
                and (
                    str(task.metadata.get("auto_continue_reason") or "").lower()
                    in {"web_output_contract_retry", "structured_output_contract_retry"}
                    or bool(task.metadata.get("contract_retry_summary"))
                    or str(task.metadata.get("web_output_contract_rejected") or "").lower() == "true"
                )
            )
            if not auto_retry_eligible:
                skipped.append(task.task_id)
                continue
        if _task_has_unresolved_langgraph_gate(task):
            skipped.append(task.task_id)
            continue
        if not _task_dependencies_satisfied(task, task_by_id):
            skipped.append(task.task_id)
            continue
        if task.lease is not None and task.lease.status == "active":
            skipped.append(task.task_id)
            continue
        if _task_execution_owner(task) != request.execution_owner:
            skipped.append(task.task_id)
            continue
        if task.worker_kind == "supervisor" and not request.include_supervisor:
            skipped.append(task.task_id)
            continue
        if allowed_roles and task.agent_role not in allowed_roles:
            skipped.append(task.task_id)
            continue
        if allowed_kinds and task.worker_kind not in allowed_kinds:
            skipped.append(task.task_id)
            continue
        if request.host_run_id is not None and task.host_run_id != request.host_run_id:
            skipped.append(task.task_id)
            continue
        if requested_assets and not requested_assets.intersection(set(task.target_asset_ids)):
            skipped.append(task.task_id)
            continue
        role_limit = request.per_role_limit.get(task.agent_role)
        if role_limit is not None and active_by_role.get(task.agent_role, 0) >= role_limit:
            skipped.append(task.task_id)
            continue
        return task, tuple(dict.fromkeys(skipped)), "scheduler selected highest-priority matching runtime task"
    return None, tuple(dict.fromkeys(skipped)), "no claimable runtime task matched scheduler policy"


def _task_dependencies_satisfied(
    task: AgentRuntimeTask,
    task_by_id: dict[str, AgentRuntimeTask],
) -> bool:
    """Only expose a task after every prerequisite completed on this lineage.

    A retry keeps its source task deferred for auditability.  Treat a completed
    retry successor as completion of that same logical prerequisite, while a
    fork remains an independent lineage and must not unblock the source path.
    """

    for dependency_id in task.depends_on_task_ids:
        if not _task_or_retry_successor_completed(dependency_id, task_by_id, visited=set()):
            return False
    return True


def _task_or_retry_successor_completed(
    task_id: str,
    task_by_id: dict[str, AgentRuntimeTask],
    *,
    visited: set[str],
) -> bool:
    if task_id in visited:
        return False
    visited.add(task_id)
    dependency = task_by_id.get(task_id)
    if dependency is None:
        return False
    # Derived projections are read-model records (supervisor root, host
    # coordinator), not real work items: they must never act as unsatisfied
    # prerequisites, or a control-plane restart would deadlock every ready
    # task that depends on them.
    if str(dependency.metadata.get("source") or "").strip() == "derived_projection":
        return True
    if dependency.status == "completed":
        return True
    retry_successors = (
        candidate
        for candidate in task_by_id.values()
        if candidate.source_task_id == task_id
        and str(candidate.metadata.get("branch_mode") or "").strip().lower()
        in {"retry", "resume"}
    )
    return any(
        _task_or_retry_successor_completed(candidate.task_id, task_by_id, visited=visited.copy())
        for candidate in retry_successors
    )


def _task_has_unresolved_langgraph_gate(task: AgentRuntimeTask) -> bool:
    gate_owned = bool(task.metadata.get("langgraph_gate_owned")) or bool(
        task.metadata.get("langgraph_gate_required")
    )
    # The persistent run agent's gate state is driven by the materializer
    # sync (waiting_user while a gate is pending, ready after approval), so a
    # node-name heuristic must not re-block it here.
    if not gate_owned:
        return False
    return not bool(
        task.metadata.get("approved_gate_consumed")
        or task.metadata.get("langgraph_gate_resolved")
    )


def _task_execution_owner(task: AgentRuntimeTask) -> str:
    """Resolve one authoritative executor for every runtime task.

    Older/manual task payloads without explicit metadata belong to the Agent
    Worker. Maintenance dispatch can only lease tasks deliberately marked for
    that owner, while projection-only tasks have no executor at all.
    """

    owner = str(task.metadata.get("execution_owner") or "agent_worker").strip().lower()
    return owner if owner in {"agent_worker", "maintenance_dispatcher", "projection_only"} else "agent_worker"


def _task_has_pending_agent_messages(task: AgentRuntimeTask) -> bool:
    """Return whether a parked ``waiting_agent`` task can be woken by a message."""

    return (
        str(task.metadata.get("agent_wait_state") or "").strip() == "parked"
        and int(task.metadata.get("agent_pending_messages") or 0) > 0
    )


def _is_derived_plan_projection(task: AgentRuntimeTask) -> bool:
    """True only for supervisor-plan read models (``derived_projection``).

    Host stage node rows are ``projection_only`` too, but they mirror a node the
    LangGraph actually executed: their terminal status is real work, and the
    closure lanes must be able to match against them.
    """

    return str(task.metadata.get("source") or "").strip().lower() == "derived_projection"


def _task_is_projection_only(task: AgentRuntimeTask) -> bool:
    return (
        str(task.metadata.get("source") or "").strip().lower() == "derived_projection"
        or _task_execution_owner(task) == "projection_only"
    )


def _task_is_control_plane_direct(task: AgentRuntimeTask) -> bool:
    """A direct in-process task is not a stale unleased worker claim."""

    return str(task.metadata.get("execution_owner") or "").strip().lower() == (
        "control_plane_direct"
    )


def _report_writer_pending_count(tasks: Iterable[AgentRuntimeTask]) -> int:
    """Count report-writing work that still has a live executor."""

    return sum(
        1
        for task in tasks
        if str(task.worker_kind or "") == "report_writer"
        and task.status in {
            "planned",
            "ready",
            "running",
            "waiting_user",
            "waiting_agent",
            "deferred",
            "blocked",
        }
        and not _task_is_projection_only(task)
    )


def _report_writer_blocked_count(tasks: Iterable[AgentRuntimeTask]) -> int:
    return sum(
        1
        for task in tasks
        if str(task.worker_kind or "") == "report_writer"
        and task.status in {"deferred", "blocked"}
        and not _task_is_projection_only(task)
    )


# Project-level support lanes that exist only as supervisor-plan read models.
# They are declared as ``(worker_kind, agent_role)`` so a projection row can be
# reconciled against the real lane that actually ran them: the Knowledge lane
# executes as ``knowledge/knowledge_retriever``, the Skill lane as
# ``skill_distiller/skill_loader`` and the Evidence Judge as an
# ``evidence_judge``-roled Host stage node.  Nothing claims the projection rows
# themselves, so a "ready" badge on one of them is a status no executor can
# ever clear.
_PROJECTION_SUPPORT_LANES: frozenset[tuple[str, str]] = frozenset(
    {
        ("knowledge_retriever", "knowledge"),
        ("skill_loader", "skill_distiller"),
        ("evidence_judge", "evidence_judge"),
    }
)

_PENDING_TASK_STATUSES: frozenset[str] = frozenset(
    {"planned", "ready", "running", "waiting_user", "waiting_agent", "deferred", "blocked"}
)

_TERMINAL_TASK_STATUSES: frozenset[str] = frozenset({"completed", "failed", "cancelled"})


def _host_runs_all_terminal(host_runs: tuple[Any, ...]) -> bool:
    """True when every Host run reached a terminal state (empty set is False)."""

    if not host_runs:
        return False
    for run in host_runs:
        status = getattr(run, "status", None)
        value = status if isinstance(status, str) else str(getattr(status, "value", None) or "")
        if value not in {"succeeded", "budget_exhausted", "failed", "cancelled"}:
            return False
    return True


def _latest_host_run(host_runs: tuple[Any, ...]) -> Any | None:
    if not host_runs:
        return None
    return max(
        host_runs,
        key=lambda run: (
            str(getattr(run, "created_at", "") or ""),
            str(getattr(run, "updated_at", "") or ""),
            str(getattr(run, "run_id", "") or ""),
        ),
    )


def _latest_host_run_status(host_runs: tuple[Any, ...]) -> str:
    latest = _latest_host_run(host_runs)
    if latest is None:
        return ""
    status = getattr(latest, "status", None)
    return str(getattr(status, "value", status) or "").lower()


def _superseded_active_host_run_ids(host_runs: tuple[Any, ...]) -> frozenset[str]:
    latest = _latest_host_run(host_runs)
    latest_id = str(getattr(latest, "run_id", "") or "") if latest is not None else ""
    superseded: set[str] = set()
    for run in host_runs:
        run_id = str(getattr(run, "run_id", "") or "")
        status = getattr(run, "status", None)
        value = str(getattr(status, "value", status) or "").lower()
        if run_id and run_id != latest_id and value in {"prepared", "queued", "running"}:
            superseded.add(run_id)
    return frozenset(superseded)


def _reconcile_projection_lanes(
    tasks: tuple[AgentRuntimeTask, ...],
    *,
    engagement_terminal: bool,
) -> tuple[AgentRuntimeTask, ...]:
    """Stop supervisor-plan read models from advertising work nobody can claim.

    ``task.knowledge.retriever...`` / ``task.skill.loader...`` /
    ``task.evidence.judge...`` are derived projections (``execution_owner ==
    projection_only``): the worker daemon and every dispatcher deliberately skip
    them, because the real work runs as graph lanes.  Their hard-coded
    ``status="ready"`` therefore survived forever, and a finished run read as
    "3 ready post-run lanes, 0 leases, no executor" on the runtime board (that
    is exactly how the r9 acceptance run looked).  Two truthful states exist:

    * a real lane with the same worker kind (or the same dedicated role) is
      terminal -> the projection mirrors that status and records
      ``satisfied_by`` so the board shows the lane that actually ran;
    * the engagement is over and no real lane ever ran -> the route did not use
      a standalone lane, so the pending projection is cancelled as "not used on
      this route" instead of remaining executable-looking work.
    """

    real_by_kind: dict[str, AgentRuntimeTask] = {}
    real_by_role: dict[str, AgentRuntimeTask] = {}
    for task in tasks:
        # Only the supervisor *plan* read model is excluded here.  Host stage
        # node rows are also flagged ``projection_only`` (they mirror LangGraph
        # node executions), but they are real completed work -- excluding them
        # made the Evidence Judge lane look unused on a run where
        # ``host_evidence_judge`` had completed.
        if _is_derived_plan_projection(task):
            continue
        # A failed/cancelled lane is terminal but did not satisfy the planned
        # capability. Only a successful completion can be the counterpart for a
        # projection row; otherwise task order can make a stale failed ancestor
        # mask the successful resume branch that followed it.
        if str(task.status or "") != "completed":
            continue
        kind = str(task.worker_kind or "")
        role = str(task.agent_role or "")
        if kind and kind not in real_by_kind:
            real_by_kind[kind] = task
        if role and role not in real_by_role:
            real_by_role[role] = task
    reconciled: list[AgentRuntimeTask] = []
    for task in tasks:
        if (
            not _is_derived_plan_projection(task)
            or str(task.status or "")
            not in {*_PENDING_TASK_STATUSES, "failed"}
        ):
            reconciled.append(task)
            continue
        lane_kind, lane_role = str(task.worker_kind or ""), str(task.agent_role or "")
        counterpart = real_by_kind.get(lane_kind) or real_by_role.get(lane_role)
        if counterpart is not None:
            reconciled.append(
                task.model_copy(
                    update={
                        "status": counterpart.status,
                        "metadata": {
                            **task.metadata,
                            "satisfied_by": counterpart.task_id,
                            "satisfaction": "real_lane",
                        },
                    }
                )
            )
            continue
        if engagement_terminal:
            reconciled.append(
                task.model_copy(
                    update={
                        "status": "cancelled",
                        "metadata": {
                            **task.metadata,
                            "route_excluded": True,
                            "projection_superseded": "engagement_completed",
                        },
                    }
                )
            )
            continue
        reconciled.append(task)
    return tuple(reconciled)


MappingLike = dict[str, Any]


def context_overflow_state(
    *, retained_tokens: int, max_context_tokens: int
) -> Literal["ok", "watch", "compress", "blocked"]:
    """Single definition of the context-pressure thresholds.

    Two call sites need it: the window builder and the per-session re-scoping
    below.  Keeping one function means a session can be re-scoped to its own
    role ceiling without silently disagreeing with the builder about what
    "compress" means.
    """

    ratio = retained_tokens / max_context_tokens if max_context_tokens else 0
    if ratio >= 1.0:
        return "blocked"
    if ratio >= 0.8:
        return "compress"
    if ratio >= 0.6:
        return "watch"
    return "ok"


def role_scoped_context_window(
    window: AgentRuntimeContextWindow, role_profile: Any
) -> AgentRuntimeContextWindow:
    """Re-report a shared window under the role's own ceiling.

    The snapshot builds one window and hands the same object to every session,
    so each role displayed the supervisor's ceiling (and, before the role
    profile object was read properly, the 32000 historical default).  Only the
    ceiling and the derived overflow state are role-specific; the assembled
    sections stay shared, which is why this is a copy and not a rebuild.
    """

    max_context_tokens = _int(_field(role_profile, "max_context_tokens"), default=0)
    if max_context_tokens <= 0 or max_context_tokens == window.max_context_tokens:
        return window
    return window.model_copy(
        update={
            "max_context_tokens": max_context_tokens,
            "overflow_state": context_overflow_state(
                retained_tokens=window.retained_tokens,
                max_context_tokens=max_context_tokens,
            ),
        }
    )


def build_agent_runtime_context_window(
    *,
    engagement_id: str,
    agent_role: AgentRuntimeRole,
    current_phase: str,
    assets: tuple[Any, ...],
    assessment: Any | None,
    host_runs: tuple[Any, ...],
    events: tuple[AgentEvent, ...],
    role_profile: Any | None,
    latest_context: MappingLike | None = None,
) -> AgentRuntimeContextWindow:
    role = _dict(role_profile)
    # The caller may hand this a role *status object* (supervisor path) rather
    # than a plain dict: ``_dict()`` returns ``{}`` for it, which silently made
    # every role report the 32000 historical default while the same response's
    # ``budget`` block showed the real effective value (65536/98304/117964) --
    # one payload, two different context ceilings, and the overflow ratio
    # (retained/max) computed against the wrong denominator.  Read the attribute
    # first, then fall back to the mapping form.
    max_context_tokens = _int(
        _field(role_profile, "max_context_tokens") or role.get("max_context_tokens"),
        default=32000,
    )
    if max_context_tokens <= 0:
        max_context_tokens = 32000
    latest = _dict(latest_context)
    safety = _dict(latest.get("safety_policy"))
    guidance = _dict(latest.get("guidance_policy"))
    tool_catalog = _dict(latest.get("tool_catalog"))
    context_plan = _dict(latest.get("context_plan"))
    context_cache = _dict(latest.get("context_cache"))
    framework_assembly = _dict(latest.get("framework_context_assembly"))
    tool_result_envelopes = _tool_result_envelope_summaries(latest.get("tool_result_envelopes"), events=events)
    sections = (
        _section(
            "scope_policy",
            "Scope snapshot and risk mode",
            "ScopePolicySnapshot",
            "pinned",
            _dump(getattr(getattr(latest.get("scope_snapshot"), "model_dump", None), "__call__", lambda **_: latest.get("scope_snapshot"))())
            or _dict(latest.get("scope_snapshot")),
            refs=_strings((_dict(latest.get("scope_snapshot")).get("snapshot_id"), engagement_id), limit=2),
            reason="Authorization and scope cannot be compressed away.",
        ),
        _section(
            "task_instruction",
            "Operator task instruction (goal / objectives / credentials / lab profile)",
            "TaskInstruction",
            "pinned",
            _dict(latest.get("task_instruction")),
            refs=_strings((str(_dict(latest.get("task_instruction")).get("lab_profile_ref") or ""), engagement_id), limit=2),
            reason="Operator task instruction is static and must never be compressed away.",
        ),
        _section(
            "target_assets",
            "Approved targets and selected assets",
            "AgentContext.target_assets",
            "pinned",
            tuple(_dump(asset) for asset in assets),
            refs=_asset_ids(assets),
            reason="Target identity and approval binding must stay visible.",
        ),
        _section(
            "evidence_policy",
            "Evidence and transition requirements",
            "Guidance/Safety Policy",
            "pinned",
            {
                "hard_boundaries": guidance.get("hard_boundaries"),
                "transition_evidence": guidance.get("transition_evidence"),
                "evidence_requirements": safety.get("evidence_requirements"),
            },
            refs=_strings(safety.get("human_gate_points"), limit=8),
            reason="Evidence discipline controls state advancement.",
        ),
        _section(
            "recent_events",
            "Conversation and event tail",
            "engagement event stream",
            "hot",
            [_event_summary(event) for event in events[-12:]],
            refs=tuple(event.event_id for event in events[-6:]),
            reason="Recent operator and tool events steer the next turn.",
        ),
        _section(
            "web_surface",
            "Web surface and candidate findings",
            "WebAssessment",
            "hot",
            _web_assessment_payload(assessment),
            refs=_web_assessment_refs(assessment),
            reason="Stage 1 surface facts guide Web/Host next actions.",
        ),
        _section(
            "host_runs",
            "Host run state and recovery anchors",
            "HostRunRecord",
            "hot",
            [_host_run_summary(run) for run in host_runs],
            refs=tuple(str(_field(run, "run_id")) for run in host_runs if _field(run, "run_id")),
            reason="Each Host run has isolated state, budget, checkpoint, and evidence sync.",
        ),
        _section(
            "knowledge_skill",
            "Retrieved Knowledge and selected Skills",
            "Knowledge/Skill Gateway",
            "retrieved",
            {
                "knowledge_hits": latest.get("knowledge_hits"),
                "skill_catalog_total": len(latest.get("available_skill_catalog") or ()),
                "forced_skill_names": [item.get("name") for item in (latest.get("forced_skill_contents") or ())],
            },
            refs=tuple(
                _strings(
                    [
                        *(_knowledge_source_ids(latest.get("knowledge_hits"))),
                        *(_skill_names(latest.get("forced_skill_contents"))),
                    ],
                    limit=16,
                )
            ),
            reason="RAG/Skill context is curated and citation-bound.",
        ),
        _section(
            "context_plan",
            "Context retrieval, tool preflight and LLM contract",
            "AgentContextPlan",
            "pinned",
            {
                "planner_strategy": context_plan.get("planner_strategy"),
                "query_focus": context_plan.get("query_focus"),
                "retrieval_lanes": [
                    {
                        "lane": lane.get("lane"),
                        "status": lane.get("status"),
                        "selected_refs": lane.get("selected_refs"),
                        "next_action": lane.get("next_action"),
                    }
                    for lane in _list(context_plan.get("retrieval_lanes"))[:6]
                    if isinstance(lane, dict)
                ],
                "tool_preflight": {
                    "missing_required_tool_ids": _dict(context_plan.get("tool_preflight")).get("missing_required_tool_ids"),
                    "gated_tool_ids": _dict(context_plan.get("tool_preflight")).get("gated_tool_ids"),
                    "native_callable_tool_ids": _dict(context_plan.get("tool_preflight")).get("native_callable_tool_ids"),
                    "external_mcp_tool_ids": _dict(context_plan.get("tool_preflight")).get("external_mcp_tool_ids"),
                },
                "llm_contract": {
                    "must_do": _dict(context_plan.get("llm_contract")).get("must_do"),
                    "may_do": _dict(context_plan.get("llm_contract")).get("may_do"),
                    "must_not_do": _dict(context_plan.get("llm_contract")).get("must_not_do"),
                    "tool_call_policy": _dict(context_plan.get("llm_contract")).get("tool_call_policy"),
                },
                "recommended_actions": context_plan.get("recommended_actions"),
            },
            refs=tuple(
                _strings(
                    [
                        *(_list(_dict(context_plan.get("tool_preflight")).get("missing_required_tool_ids"))),
                        *(_list(_dict(context_plan.get("tool_preflight")).get("gated_tool_ids"))),
                    ],
                    limit=16,
                )
            )
            or tuple(str(item) for item in _list(context_plan.get("query_focus"))[:8] if item),
            reason="The action envelope prevents both over-tight prompts and unbounded state drift.",
        ),
        _section(
            "framework_context_assembly",
            "LangChain/LCEL model-facing context assembly",
            "AgentContextAssemblyOutput",
            "pinned",
            _framework_context_assembly_payload(framework_assembly),
            refs=_framework_context_assembly_refs(framework_assembly),
            retained=bool(framework_assembly),
            reason=(
                "This is the canonical framework-assembled prompt/tool/RAG envelope consumed by workers and Host bridge."
                if framework_assembly
                else "Framework context assembly is unavailable; fall back to context_plan and runtime sections."
            ),
        ),
        _section(
            "tool_result_envelopes",
            "Recent tool result envelopes",
            "ToolResultEnvelope event stream",
            "hot",
            {
                "envelopes": tool_result_envelopes,
                "policy": (
                    "LLM consumes compact result envelopes first; raw stdout/stderr stays deferred behind artifact/resource hints. "
                    "Freshness and superseded markers prevent stale scans from silently driving new actions."
                ),
            },
            refs=_strings(
                [
                    *[str(item.get("envelope_id")) for item in tool_result_envelopes if item.get("envelope_id")],
                    *[
                        str(ref)
                        for item in tool_result_envelopes
                        for ref in _tool_result_resource_refs(item)
                    ],
                ],
                limit=24,
            ),
            retained=bool(tool_result_envelopes),
            reason="Tool output is carried as compact lifecycle-aware facts with resource hints, not raw logs.",
        ),
        _section(
            "conversation_memory",
            "Conversation memory and cache hints",
            "ConversationMemorySnapshot",
            "retrieved",
            {
                "cache": _dict(_dict(latest.get("conversation_memory")).get("cache")),
                "metrics": _dict(_dict(latest.get("conversation_memory")).get("metrics")),
                "segments": [
                    {
                        "title": segment.get("title"),
                        "priority": segment.get("priority"),
                        "item_count": len(_list(segment.get("item_ids"))),
                    }
                    for segment in _list(_dict(latest.get("conversation_memory")).get("segments"))[:8]
                    if isinstance(segment, dict)
                ],
                "retained_memory": [
                    {
                        "event_type": item.get("event_type"),
                        "priority": item.get("priority"),
                        "summary": item.get("summary"),
                    }
                    for item in _list(_dict(latest.get("conversation_memory")).get("retained_items"))[:8]
                    if isinstance(item, dict)
                ],
            },
            refs=tuple(
                str(item.get("memory_id"))
                for item in _list(_dict(latest.get("conversation_memory")).get("retained_items"))[:12]
                if isinstance(item, dict) and item.get("memory_id")
            ),
            reason="Event-sourced memory keeps operator decisions, run state, and prompt-cache invalidation explicit.",
        ),
        _section(
            "tool_catalog",
            "Phase-scoped tool catalog",
            "AgentToolCapabilityCatalog",
            "retrieved",
            {
                "callable_tools": [tool.get("tool_id") for tool in _list(tool_catalog.get("callable_tools"))[:16] if isinstance(tool, dict)],
                "gated_tools": [tool.get("tool_id") for tool in _list(tool_catalog.get("gated_tools"))[:16] if isinstance(tool, dict)],
                "unavailable_tools": [tool.get("tool_id") for tool in _list(tool_catalog.get("unavailable_tools"))[:12] if isinstance(tool, dict)],
                "group_summaries": tool_catalog.get("group_summaries"),
                "prompt_instructions": tool_catalog.get("prompt_instructions"),
            },
            refs=tuple(
                str(tool.get("tool_id"))
                for tool in _list(tool_catalog.get("callable_tools"))[:12]
                if isinstance(tool, dict) and tool.get("tool_id")
            ),
            reason="Tool discovery and schema loading should be explicit instead of memorized.",
        ),
        _section(
            "deferred_raw_context",
            "Deferred raw artifacts and long state",
            "resource_read/tool_detail/knowledge_get_chunk/knowledge_get_section",
            "deferred",
            {
                "full_events": len(events),
                "full_tool_schemas": "tool_detail",
                "raw_evidence": "Evidence Explorer / artifact_uri",
                "checkpoints": "Host recovery APIs",
                "context_cache": context_cache,
            },
            refs=_strings(
                [
                    "netsec://current-context",
                    "netsec://current-session",
                    "tool_detail",
                    "knowledge_get_chunk",
                    "knowledge_get_section",
                ],
                limit=8,
            ),
            retained=False,
            reason="Large raw data stays fetchable on demand to protect model context budget.",
        ),
    )
    raw_tokens = sum(section.estimated_tokens for section in sections)
    retained_tokens = sum(section.estimated_tokens for section in sections if section.retained)
    compressed_tokens = max(0, raw_tokens - retained_tokens)
    overflow_state = context_overflow_state(
        retained_tokens=retained_tokens, max_context_tokens=max_context_tokens
    )
    return AgentRuntimeContextWindow(
        strategy="pinned_hot_retrieved_deferred_window",
        max_context_tokens=max_context_tokens,
        estimated_input_tokens=raw_tokens,
        retained_tokens=retained_tokens,
        compressed_tokens=compressed_tokens,
        raw_item_count=_raw_item_count(sections),
        retained_item_count=sum(1 for section in sections if section.retained),
        compressed_item_count=sum(1 for section in sections if not section.retained),
        overflow_state=overflow_state,
        pinned_refs=tuple(ref for section in sections if section.priority == "pinned" for ref in section.refs),
        sections=sections,
        compression_notes=(
            "Pinned scope/target/evidence policy is always retained.",
            "Recent events, Web surface, Host run state, Knowledge/Skills and tool catalog are capped before LLM injection.",
            "Raw artifacts, full event logs, full tool schemas and long knowledge chunks are deferred behind resource/tool loaders.",
        ),
        deferred_resource_hints=(
            "Use resource_read(netsec://current-context) for full state.",
            "Use resource_read(artifact_uri, mode=head|tail|range|grep|jsonpath) for exact ToolResultEnvelope artifacts.",
            "Use tool_detail before unfamiliar or schema-sensitive tool_call execution.",
            "Use Evidence Explorer artifact_uri/hash for raw proof instead of pasting large output into the prompt.",
            "Use Knowledge citations/source ids instead of uncited web snippets.",
            # the keys in this payload are not resource addresses; only
            # netsec://<route> is, and a deferred object brings its own URI.
            resource_read_rule(),
        ),
    )


def _tool_result_envelope_summaries(value: Any, *, events: tuple[AgentEvent, ...]) -> tuple[dict[str, Any], ...]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in _list(value):
        row = _tool_result_envelope_summary(raw)
        envelope_id = str(row.get("envelope_id") or "")
        if not envelope_id or envelope_id in seen:
            continue
        seen.add(envelope_id)
        rows.append(row)
        if len(rows) >= 16:
            return tuple(rows)
    for event in reversed(events):
        payload = event.payload if isinstance(event.payload, dict) else {}
        raw_envelopes = payload.get("tool_result_envelopes")
        if not isinstance(raw_envelopes, list):
            metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            raw_envelopes = metadata.get("tool_result_envelope_summaries")
        for raw in _list(raw_envelopes):
            row = _tool_result_envelope_summary(raw)
            envelope_id = str(row.get("envelope_id") or "")
            if not envelope_id or envelope_id in seen:
                continue
            seen.add(envelope_id)
            rows.append(row)
            if len(rows) >= 16:
                return tuple(rows)
    return tuple(rows)


def _tool_result_envelope_summary(value: Any) -> dict[str, Any]:
    row = _dict(value)
    if not row:
        return {}
    artifacts = _list(row.get("artifact_refs"))
    hints = _list(row.get("resource_hints"))
    target = _dict(row.get("target_binding"))
    return {
        "schema_version": "netsec.tool_result_envelope_summary/1",
        "envelope_id": str(row.get("envelope_id") or ""),
        "run_id": str(row.get("run_id") or ""),
        "tool_id": str(row.get("tool_id") or ""),
        "tool_family": str(row.get("tool_family") or ""),
        "status": str(row.get("status") or ""),
        "freshness": str(row.get("freshness") or ""),
        "superseded_by": str(row.get("superseded_by") or ""),
        "failure_class": str(row.get("failure_class") or ""),
        "evidence_level": str(row.get("evidence_level") or ""),
        "target": {
            "asset_id": str(target.get("asset_id") or ""),
            "domain": str(target.get("domain") or ""),
            "ip": str(target.get("ip") or ""),
            "url": str(target.get("url") or ""),
            "port": target.get("port"),
            "service": str(target.get("service") or ""),
        },
        "artifact_refs": [
            {
                "artifact_uri": str(_dict(item).get("artifact_uri") or item),
                "artifact_hash": str(_dict(item).get("artifact_hash") or ""),
                "byte_count": _dict(item).get("byte_count"),
            }
            for item in artifacts[:6]
        ],
        "resource_hints": [
            {
                "uri": str(_dict(item).get("uri") or item),
                "read_modes": _strings(_dict(item).get("read_modes"), limit=6),
            }
            for item in hints[:6]
        ],
        "summary": _clip(row.get("summary"), 420),
    }


def _tool_result_resource_refs(value: Any) -> tuple[str, ...]:
    row = _dict(value)
    refs: list[str] = []
    for hint in _list(row.get("resource_hints"))[:8]:
        hint_row = _dict(hint)
        uri = str(hint_row.get("uri") or hint or "").strip()
        if uri:
            refs.append(uri)
    for artifact in _list(row.get("artifact_refs"))[:8]:
        artifact_row = _dict(artifact)
        uri = str(artifact_row.get("artifact_uri") or artifact or "").strip()
        if uri:
            refs.append(uri)
    return tuple(dict.fromkeys(refs))


def _default_workers(
    *,
    engagement_id: str,
    current_phase: str,
    assets: tuple[Any, ...],
    assessment: Any | None,
    host_runs: tuple[Any, ...],
    ) -> tuple[AgentRuntimeWorkerDescriptor, ...]:
    approved_assets = tuple(asset for asset in assets if _asset_status(asset) == "approved")
    approved_ids = tuple(str(_field(asset, "asset_id")) for asset in approved_assets if _field(asset, "asset_id"))
    candidate_ids = tuple(asset_id for asset_id, status in _asset_status_pairs(assets) if status == "candidate")
    assessed_ids = tuple(str(item) for item in _field(assessment, "asset_ids", ()) or ())
    direct_host_ids = tuple(
        str(_field(asset, "asset_id"))
        for asset in approved_assets
        if _asset_type(asset) in {"ip", "service"} and _field(asset, "asset_id")
    )
    web_candidate_ids = tuple(
        str(_field(asset, "asset_id"))
        for asset in approved_assets
        if _asset_type(asset) not in {"ip", "service"} and _field(asset, "asset_id")
    )
    assessed_set = set(assessed_ids)
    web_missing_ids = tuple(asset_id for asset_id in web_candidate_ids if asset_id not in assessed_set)
    web_ready = bool(web_missing_ids)
    host_ready_ids = tuple(dict.fromkeys((*direct_host_ids, *(asset_id for asset_id in web_candidate_ids if asset_id in assessed_set))))
    superseded_host_run_ids = _superseded_active_host_run_ids(host_runs)
    return (
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("worker", "supervisor", "root", engagement_id),
            worker_kind="supervisor",
            agent_role="supervisor",
            status="running",
            owns_tools=False,
            owns_attack_tools=False,
            input_contract="Operator intent + FlowState + RuntimeSnapshot",
            output_contract="AgentRuntimeTask routing + user confirmation requests",
            next_action="route_engagement_through_stages",
        ),
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("worker", "web", "passive", engagement_id),
            worker_kind="passive_recon",
            agent_role="web_asset_intelligence",
            status=(
                "ready"
                if current_phase in {"asset_discovery", "passive_discovery"} or not assets
                else "completed"
            ),
            owns_tools=True,
            owns_attack_tools=False,
            target_asset_ids=candidate_ids,
            input_contract="Domain/CIDR/ASN roots + ScopePolicySnapshot",
            output_contract="candidate Asset records + source references + boundary hints",
            next_action="run_passive_discovery_or_ingest_candidates",
        ),
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("worker", "web", "dns_ownership", engagement_id),
            worker_kind="dns_ownership",
            agent_role="web_asset_intelligence",
            status=(
                "waiting_user"
                if candidate_ids and current_phase == "asset_review"
                else (
                    "ready"
                    if candidate_ids and current_phase in {"asset_discovery", "passive_discovery"}
                    else ("completed" if approved_ids else "planned")
                )
            ),
            owns_tools=True,
            owns_attack_tools=False,
            target_asset_ids=(*candidate_ids, *approved_ids),
            input_contract="candidate assets + DNS/cert/CDN/WAF/cloud signals",
            output_contract="ownership confidence + scope confirmation cards",
            next_action="review_ownership_before_active_probes",
        ),
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("worker", "web", "surface", engagement_id),
            worker_kind="web_surface",
            agent_role="web_asset_intelligence",
            status="ready" if web_ready else ("completed" if assessed_ids else "planned"),
            owns_tools=True,
            owns_attack_tools=False,
            target_asset_ids=web_missing_ids or web_candidate_ids,
            input_contract="approved assets + quotas + tool catalog",
            output_contract="WebSurface + service observations + evidence refs",
            next_action="probe_unmeasured_assets",
        ),
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("worker", "web", "safe_validation", engagement_id),
            worker_kind="safe_validation",
            agent_role="web_asset_intelligence",
            status="ready" if assessed_ids else "planned",
            owns_tools=True,
            owns_attack_tools=False,
            target_asset_ids=assessed_ids,
            input_contract="WebSurface + technology/WAF context + safe template policy",
            output_contract="candidate findings capped at Stage 1/L3-pre evidence",
            next_action="keep_web_findings_as_candidates",
        ),
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("worker", "host", "handoff", engagement_id),
            worker_kind="host_handoff",
            agent_role="host_pentest",
            status="ready" if host_ready_ids and not host_runs else ("completed" if host_runs else "planned"),
            owns_tools=False,
            owns_attack_tools=False,
            target_asset_ids=host_ready_ids,
            input_contract="approved Stage2-ready assets + model/tool/runtime profile",
            output_contract="PentestHandoff preview + isolated HostRunRecord preparation",
            next_action="preview_handoff_and_prepare_host_runs",
        ),
        *(
            AgentRuntimeWorkerDescriptor(
                worker_id=_task_id("worker", "host", _field(run, "run_id"), engagement_id),
                worker_kind="host_pentest",
                agent_role="host_pentest",
                status=_host_worker_status(
                    run,
                    superseded=str(_field(run, "run_id") or "") in superseded_host_run_ids,
                ),
                owns_tools=True,
                owns_attack_tools=True,
                target_asset_ids=tuple(_handoff_asset_ids(run)),
                host_run_id=str(_field(run, "run_id") or ""),
                input_contract="PentestHandoff + V2 Agent Context + Tool Runtime profile",
                output_contract="Host evidence sync + LangGraph checkpoint + Command Primitive/L4/L5 proof events",
                next_action=_host_worker_next_action(run),
            )
            for run in host_runs
        ),
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("worker", "knowledge", "retriever", engagement_id),
            worker_kind="knowledge_retriever",
            agent_role="knowledge",
            status="ready",
            owns_tools=False,
            owns_attack_tools=False,
            input_contract="query metadata + scope-safe online/knowledge policy",
            output_contract="cited KnowledgeSearchHit records",
            next_action="retrieve_cited_knowledge",
        ),
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("worker", "skill", "loader", engagement_id),
            worker_kind="skill_loader",
            agent_role="skill_distiller",
            status="ready",
            owns_tools=False,
            owns_attack_tools=False,
            input_contract="technology/service/vulnerability context + success level",
            output_contract="approved Skill recommendations or reviewed draft",
            next_action="recommend_skills_and_distill",
        ),
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("worker", "evidence", "judge", engagement_id),
            worker_kind="evidence_judge",
            agent_role="evidence_judge",
            status="ready" if assessment or host_runs else "planned",
            owns_tools=False,
            owns_attack_tools=False,
            input_contract="evidence refs + raw artifact pointers + claimed level",
            output_contract="stage/confidence judgement + report-ready evidence binding",
            next_action="keep_claim_levels_distinct",
        ),
    )


def _derive_supervisor_root_status(host_runs: tuple[Any, ...]) -> str:
    """Derive the read-model supervisor root status from real Host-run state.

    The derived supervisor root is a UI projection, not an executable task, so
    no ``agent_runtime.task_updated`` event ever rewrites its status. Pinning
    it to ``running`` made finished engagements keep a stale running badge in
    the task center and session detail. It should project completed once every
    Host run has reached a terminal state.
    """
    if not host_runs:
        return "running"
    status = _latest_host_run_status(host_runs)
    if status in {"prepared", "queued"}:
        # Preparation materializes the visible mission/task board but is not an
        # execution request. Projecting the derived supervisor as running made
        # the task center say "executing" while the project correctly remained
        # not started.
        return "planned"
    terminal_statuses = {"succeeded", "completed", "budget_exhausted", "failed", "cancelled"}
    if status not in terminal_statuses:
        return "running"
    if status in {"failed", "budget_exhausted"}:
        return "failed"
    if status == "cancelled":
        return "cancelled"
    return "completed"


def _derived_tasks(
    *,
    engagement_id: str,
    current_phase: str,
    workers: tuple[AgentRuntimeWorkerDescriptor, ...],
    assets: tuple[Any, ...],
    assessment: Any | None,
    host_runs: tuple[Any, ...],
    flow: dict[str, Any],
    context_window: AgentRuntimeContextWindow,
) -> tuple[AgentRuntimeTask, ...]:
    root_id = _task_id("derived", "supervisor", "root", engagement_id)
    root_session_id = _session_id(engagement_id, "supervisor", None)
    root_mission_id = stage1_mission_id(engagement_id)
    tasks: list[AgentRuntimeTask] = [
        AgentRuntimeTask(
            task_id=root_id,
            engagement_id=engagement_id,
            mission_id=root_mission_id,
            conversation_id=root_session_id,
            graph_run_id=graph_run_id_for(root_session_id),
            agent_role="supervisor",
            title="Supervisor runtime orchestration",
            objective="Track the two-stage engagement, route worker tasks, maintain user decision points, and keep context bounded.",
            status=_derive_supervisor_root_status(host_runs),
            phase=current_phase,
            worker_kind="supervisor",
            session_id=root_session_id,
            context_fingerprint=_context_hash(context_window),
            priority=100,
            next_action=str((flow.get("recommended_actions") or [DEFAULT_TASK_NEXT_ACTION])[0]),
            metadata={"source": "derived_projection", "execution_owner": "projection_only"},
        )
    ]
    for worker in workers:
        if worker.worker_kind == "supervisor":
            continue
        task_id = worker.worker_id.replace("worker.", "task.")
        session_id = _session_id(engagement_id, worker.agent_role, worker.host_run_id)
        mission_id = mission_id_for(engagement_id, host_run_id=worker.host_run_id)
        tasks.append(
            AgentRuntimeTask(
                task_id=task_id,
                engagement_id=engagement_id,
                mission_id=mission_id,
                conversation_id=session_id,
                graph_run_id=graph_run_id_for(session_id),
                parent_mission_id=root_mission_id if worker.host_run_id else "",
                agent_role=worker.agent_role,
                title=_title(worker.worker_kind),
                objective=worker.next_action or worker.output_contract,
                status=worker.status,
                phase=current_phase,
                worker_kind=worker.worker_kind,
                parent_task_id=root_id,
                target_asset_ids=worker.target_asset_ids,
                host_run_id=worker.host_run_id,
                context_fingerprint=_context_hash(context_window),
                session_id=session_id,
                priority=_worker_priority(worker.worker_kind, status=worker.status),
                next_action=worker.next_action,
                blockers=tuple(flow.get("blockers") or ()) if worker.worker_kind == "supervisor" else (),
                metadata={
                    "source": "derived_projection",
                    "execution_owner": "projection_only",
                    "input_contract": worker.input_contract,
                    "output_contract": worker.output_contract,
                    "owns_attack_tools": worker.owns_attack_tools,
                    "asset_count": len(assets),
                    "assessment_present": bool(assessment),
                    "host_run_count": len(host_runs),
                },
            )
        )
    return tuple(tasks)


def _explicit_tasks_from_events(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
    current_phase: str,
    context_window: AgentRuntimeContextWindow,
) -> tuple[AgentRuntimeTask, ...]:
    by_id: dict[str, AgentRuntimeTask] = {}
    for event in events:
        if event.event_type == "agent_runtime.task_created":
            task = _task_from_event_payload(engagement_id, event.payload.get("task"), current_phase, context_window)
            if task is not None:
                by_id[task.task_id] = task
    return tuple(sorted(by_id.values(), key=lambda task: (task.priority * -1, task.created_at, task.task_id)))


def _reconcile_run_agent_usage_from_tool_loop_events(
    tasks: tuple[AgentRuntimeTask, ...],
    *,
    events: tuple[AgentEvent, ...],
) -> tuple[AgentRuntimeTask, ...]:
    """Recover durable run-agent usage from the latest tool-loop event.

    A no-usage segment boundary used to replace task metadata without the
    cumulative counters.  Future reports seed those fields, but historical
    checkpoints still contain the bad projection.  Tool-loop events retain the
    last provider-reported totals, so replaying them after task updates makes
    the snapshot self-healing without inventing new accounting.
    """

    by_id = {task.task_id: task for task in tasks}
    for event in events:
        if event.event_type != "agent_runtime.tool_loop_turn_recorded":
            continue
        payload = _dict(event.payload)
        task_id = str(payload.get("task_id") or "")
        task = by_id.get(task_id)
        if task is None:
            continue
        task_metadata = task.metadata if isinstance(task.metadata, dict) else {}
        persistent_run_agent = bool(
            is_target_agent_task(task)
            or task_metadata.get("asm_depth_run_agent")
            or str(task_metadata.get("source") or "").strip().lower()
            == "agent_framework_service_handler"
        )
        if not persistent_run_agent:
            continue
        event_metadata = _dict(payload.get("metadata"))
        usage_update = {
            key: event_metadata[key]
            for key in _RUN_AGENT_USAGE_METADATA_KEYS
            if event_metadata.get(key) is not None
        }
        if not usage_update:
            continue
        by_id[task_id] = task.model_copy(
            update={"metadata": {**task_metadata, **usage_update}}
        )
    return tuple(by_id.values())


def _apply_task_runtime_events(
    tasks: tuple[AgentRuntimeTask, ...],
    *,
    events: tuple[AgentEvent, ...],
) -> tuple[AgentRuntimeTask, ...]:
    by_id = {task.task_id: task for task in tasks}
    for event in events:
        event_type = event.event_type
        if not event_type.startswith("agent_runtime.task_"):
            continue
        task_id = str(event.payload.get("task_id") or "")
        current = by_id.get(task_id)
        if current is None:
            continue
        if event_type == "agent_runtime.task_updated":
            update = _dict(event.payload.get("update"))
            lease_value = update.get("lease", _MISSING)
            # 2.4: concurrent writers (e.g. two subagents finishing to the same
            # parent) must merge instead of replacing shared inbox/evidence
            # state.  Callers send *append* markers; the projection applies
            # them additively against the latest materialized task, so a stale
            # snapshot can never silently drop a concurrent message/ref.
            metadata_update = dict(_dict(update.get("metadata")))
            inbox_append = metadata_update.pop("agent_inbox_append", _MISSING)
            inbox_ids_append = metadata_update.pop("agent_inbox_message_ids_append", _MISSING)
            child_evidence_append = metadata_update.pop("agent_child_evidence_append", _MISSING)
            merged_metadata = {**current.metadata, **metadata_update, "last_summary": update.get("summary") or ""}
            if inbox_append is not _MISSING:
                existing_inbox = list(current.metadata.get("agent_inbox_messages") or ())
                seen: set[str] = set(existing_inbox)
                appended = [
                    str(item)
                    for item in inbox_append
                    if str(item) not in seen and not seen.add(str(item))
                ]
                merged_metadata["agent_inbox_messages"] = [*existing_inbox, *appended]
            if inbox_ids_append is not _MISSING:
                existing_ids = list(current.metadata.get("agent_inbox_message_ids") or ())
                seen_ids: set[str] = set(existing_ids)
                appended_ids = [
                    str(item)
                    for item in inbox_ids_append
                    if str(item) not in seen_ids and not seen_ids.add(str(item))
                ]
                merged_metadata["agent_inbox_message_ids"] = [*existing_ids, *appended_ids]
            if child_evidence_append is not _MISSING and isinstance(child_evidence_append, dict):
                child_evidence = dict(current.metadata.get("agent_child_evidence_refs") or {})
                for child_id, refs in child_evidence_append.items():
                    child_id = str(child_id or "")
                    if not child_id:
                        continue
                    existing_refs = list(child_evidence.get(child_id) or ())
                    seen_refs: set[str] = set(existing_refs)
                    appended_refs = [
                        str(item)
                        for item in (refs or ())
                        if str(item) not in seen_refs and not seen_refs.add(str(item))
                    ]
                    if appended_refs:
                        child_evidence[child_id] = [*existing_refs, *appended_refs]
                merged_metadata["agent_child_evidence_refs"] = child_evidence
            requested_status = str(update.get("status") or "")
            authoritative_rearm = (
                str(event.payload.get("authority") or "")
                in {
                    "host_target_loop_materializer",
                    "control_plane_host_stage_sync",
                }
                and is_target_agent_task(current)
            )
            status = (
                current.status
                if (
                    current.status in _TERMINAL_TASK_STATUSES
                    and requested_status
                    and requested_status != current.status
                    and not authoritative_rearm
                )
                else (update.get("status") or current.status)
            )
            by_id[task_id] = current.model_copy(
                update={
                    "status": status,
                    "next_action": update.get("next_action") or current.next_action,
                    # An explicit empty collection is a meaningful state
                    # transition: approvals clear blockers and a fresh
                    # evidence projection may clear superseded refs.  Using
                    # truthiness here kept stale Human Gates visible forever.
                    "blockers": (
                        tuple(update.get("blockers") or ())
                        if "blockers" in update
                        else current.blockers
                    ),
                    "evidence_refs": (
                        tuple(update.get("evidence_refs") or ())
                        if "evidence_refs" in update
                        else current.evidence_refs
                    ),
                    "context_fingerprint": update.get("context_fingerprint") or current.context_fingerprint,
                    "lease": _lease_from_payload(lease_value) if lease_value is not _MISSING else current.lease,
                    "updated_at": event.created_at,
                    "metadata": merged_metadata,
                }
            )
        elif event_type == "agent_runtime.task_leased":
            lease = _lease_from_payload(event.payload.get("lease"))
            if lease is None:
                continue
            by_id[task_id] = current.model_copy(
                update={
                    "status": (
                        current.status
                        if current.status in {"completed", "failed", "cancelled"}
                        else "running"
                    ),
                    "lease": lease,
                    "updated_at": event.created_at,
                    "metadata": {
                        **current.metadata,
                        "lease_id": lease.lease_id,
                        "lease_holder_id": lease.holder_id,
                        "lease_worker_id": lease.worker_id,
                        "lease_status": lease.status,
                        "lease_note": str(event.payload.get("note") or ""),
                    },
                }
            )
        elif event_type == "agent_runtime.task_heartbeat":
            lease = _lease_from_payload(event.payload.get("lease"))
            if lease is None:
                continue
            heartbeat_status = current.status
            if (
                lease.status == "active"
                and current.status not in _TERMINAL_TASK_STATUSES
                and current.status in {"ready", "deferred"}
            ):
                # A restart sweep can mark a still-live worker's task ready just
                # before its next heartbeat.  Keeping status=ready with an active
                # lease made the task invisible to both execution and claiming.
                heartbeat_status = "running"
            by_id[task_id] = current.model_copy(
                update={
                    "status": heartbeat_status,
                    "lease": lease,
                    "updated_at": event.created_at,
                    "metadata": {
                        **current.metadata,
                        "lease_id": lease.lease_id,
                        "lease_holder_id": lease.holder_id,
                        "lease_status": lease.status,
                        "last_heartbeat_message": str(event.payload.get("message") or ""),
                        "last_heartbeat_at": lease.heartbeat_at.isoformat(),
                    },
                }
            )
        elif event_type == "agent_runtime.task_released":
            lease = _lease_from_payload(event.payload.get("lease"))
            status = event.payload.get("status") or current.status
            if current.status in _TERMINAL_TASK_STATUSES and status != current.status:
                status = current.status
            by_id[task_id] = current.model_copy(
                update={
                    "status": status,
                    "lease": lease,
                    "updated_at": event.created_at,
                    "metadata": {
                        **current.metadata,
                        **_dict(event.payload.get("metadata")),
                        "lease_status": "released",
                        "lease_release_reason": str(event.payload.get("reason") or ""),
                        "lease_released_at": event.created_at.isoformat(),
                    },
                }
            )
    completed_report_times = tuple(
        task.updated_at
        for task in by_id.values()
        if str(task.worker_kind or "") == "report_writer"
        and (
            str(task.status or "") == "completed"
            or bool((task.metadata or {}).get("report_writer_completed"))
        )
    )
    completed_report_times = (
        *completed_report_times,
        *(
            event.created_at
            for event in events
            if str(event.event_type or "") == "agent_runtime.report_writer_completed"
        ),
    )
    if completed_report_times:
        latest_completion = max(completed_report_times)
        for task_id, task in tuple(by_id.items()):
            if (
                str(task.worker_kind or "") == "report_writer"
                and str(task.status or "") not in {"completed", "failed", "cancelled"}
                and task.updated_at <= latest_completion
            ):
                by_id[task_id] = task.model_copy(
                    update={
                        "status": "completed",
                        "next_action": "report_writer_completed_superseded_by_newer_success",
                        "blockers": (),
                        "metadata": {
                            **(task.metadata or {}),
                            "report_writer_completed": True,
                            "report_writer_status": "completed",
                            "retryable": False,
                            "projection_closure": "newer_report_writer_succeeded",
                        },
                    }
                )
    return tuple(sorted(by_id.values(), key=lambda task: (-task.priority, task.created_at, task.task_id)))


def build_runtime_explicit_tasks(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
    current_phase: str,
    context_window: AgentRuntimeContextWindow,
    base_tasks: tuple[AgentRuntimeTask, ...] = (),
) -> tuple[AgentRuntimeTask, ...]:
    """G28: build explicit runtime tasks from events, incrementally when possible.

    ``base_tasks`` is a previously materialized projection; only events not
    yet reflected are applied, so snapshot rebuilds stop replaying the whole
    event history once the projection is warm.  New ``task_created`` events
    are materialized first, then every event in ``events`` is applied through
    the same single-path state machine used by the full projection (no
    behavior drift).
    """
    by_id = {task.task_id: task for task in base_tasks}
    for event in events:
        if str(event.event_type or "") == "agent_runtime.task_created":
            task = _task_from_event_payload(
                engagement_id,
                event.payload.get("task") if isinstance(event.payload, dict) else None,
                current_phase,
                context_window,
            )
            if task is not None and task.task_id not in by_id:
                by_id[task.task_id] = task
    existing = tuple(by_id.values())
    return _apply_task_runtime_events(existing, events=events)


def _lightweight_context_window() -> AgentRuntimeContextWindow:
    """The smallest valid context window: the projection only needs the shape."""

    return AgentRuntimeContextWindow(
        schema_version="netsec.agent_context_window/1",
        strategy="lightweight",
        max_context_tokens=1,
        estimated_input_tokens=0,
        retained_tokens=0,
        compressed_tokens=0,
        raw_item_count=0,
        retained_item_count=0,
        compressed_item_count=0,
        overflow_state="ok",
        pinned_refs=(),
        sections=(),
    )


def run_owned_tasks(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
    host_run_id: str,
) -> tuple[AgentRuntimeTask, ...]:
    """Explicit tasks owned by one Host run, including terminal rows.

    Terminal closure needs this broader view because a task can reach
    ``failed`` while its lease is still active.  ``open_tasks_for_run`` is the
    workboard reading (non-terminal work only); lease cleanup must use the full
    ownership view or the final run can report zero active tasks and one active
    lease.
    """

    if not host_run_id:
        return ()
    tasks = build_runtime_explicit_tasks(
        engagement_id=engagement_id,
        events=events,
        current_phase="host_pentest",
        context_window=_lightweight_context_window(),
    )
    return tuple(
        task
        for task in tasks
        if str(getattr(task, "host_run_id", "") or "") == host_run_id
        and not _task_is_projection_only(task)
    )


def open_tasks_for_run(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
    host_run_id: str,
) -> tuple[AgentRuntimeTask, ...]:
    """Tasks owned by one Host run that are still open (F66, invariant I-A).

    r21 (2026-09-16) closed the run at 14:46 and kept minting
    ``retry.report_writer.*`` tasks until 02:33 the next day -- 178 of them.
    Two rules were missing; this helper serves the first one: *a run may not
    read as finished while work it owns is open.*

    The projection is the same state machine the runtime board uses
    (:func:`build_runtime_explicit_tasks`), so the scheduler's closure check
    cannot drift from what the operator sees.  Projection-only rows (derived
    supervisor/plan rows) are not work and are excluded.

    Note (r22 evidence): graph-materialised Host stage node tasks can still sit
    ``planned``/``ready`` while LangGraph drives them, so callers must decide
    *which* open tasks block a terminal transition; the helper reports them all
    and lets the caller classify.
    """

    return tuple(
        task
        for task in run_owned_tasks(
            engagement_id=engagement_id,
            events=events,
            host_run_id=host_run_id,
        )
        if str(getattr(task, "status", "") or "") not in _TERMINAL_TASK_STATUSES
    )


_SETTLED_NOTES_PREFIX = "Settled automatically"
#: How long a fresh process waits before judging leases against its own start, so
#: an out-of-process Agent Worker has time to heartbeat past the boot instant.
_WORKER_BOOT_GRACE_SECONDS = 60.0
_LEASE_CLOCK_SKEW_SECONDS = 300.0
# A non-projection task with no lease has no possible executor. A short grace
# covers the atomic status/lease update boundary without leaving the task
# invisible for the old five-minute window.
_UNLEASED_TASK_STALE_AFTER_SECONDS = 30.0


def engagement_is_settled(events: tuple[AgentEvent, ...]) -> bool:
    """True while the newest worker-pool policy is the automatic settle.

    The daemon settles a finished engagement by disabling the pool with the
    note "Settled automatically ...".  From that moment nothing may create
    unbound work again until an explicit action re-enables the pool (or
    resumes a session).  r21 is why: the settle stood, and the board still grew
    to 169 open tasks because every write path ignored it.

    Only the newest ``worker_pool_configured`` payload counts, so re-enabling
    the pool clears the state with no extra bookkeeping.
    """

    latest: dict[str, Any] | None = None
    for event in events:
        if str(event.event_type or "") != "agent_runtime.worker_pool_configured":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        policy = payload.get("policy") if isinstance(payload.get("policy"), dict) else {}
        latest = dict(policy)
    if not latest:
        return False
    if bool(latest.get("enabled")):
        return False
    return str(latest.get("notes") or "").startswith(_SETTLED_NOTES_PREFIX)


def _expire_stale_task_leases(
    tasks: tuple[AgentRuntimeTask, ...],
    *,
    now: datetime,
) -> tuple[AgentRuntimeTask, ...]:
    now = as_utc_datetime(now)
    expired: list[AgentRuntimeTask] = []
    for task in tasks:
        lease = task.lease
        if lease is None or lease.status != "active":
            expired.append(task)
            continue
        if as_utc_datetime(lease.heartbeat_at) > now + timedelta(
            seconds=_LEASE_CLOCK_SKEW_SECONDS
        ):
            # A backward wall-clock step makes a live worker's heartbeat look
            # far in the future. Treating that as an expired lease reaps the
            # worker's own task while it is still running.
            expired.append(task)
            continue
        # ``expires_at`` is the lease contract.  A heartbeat-age heuristic
        # killed live Host sessions after five minutes even though their lease
        # was valid for thirty; r32's Judge then completed against a released
        # lease and the Host task entered a retry storm.  Long model calls and
        # multi-minute proof loops are legitimate, so only the agreed expiry
        # (or the process-restart rule in the sweeper) may release the lease.
        if as_utc_datetime(lease.expires_at) > now:
            expired.append(task)
            continue
        stale_reason = "lease expired without heartbeat"
        expired_lease = lease.model_copy(update={"status": "expired", "release_reason": stale_reason})
        expired.append(
            task.model_copy(
                update={
                    "status": "ready" if task.status == "running" else task.status,
                    "lease": expired_lease,
                    "metadata": {
                        **task.metadata,
                        "lease_status": "expired",
                        "lease_release_reason": stale_reason,
                    },
                }
            )
        )
    return tuple(expired)


def _reconcile_terminal_task_leases(
    tasks: tuple[AgentRuntimeTask, ...],
) -> tuple[AgentRuntimeTask, ...]:
    """A terminal task cannot retain an active execution lease in the read model."""

    reconciled: list[AgentRuntimeTask] = []
    for task in tasks:
        lease = task.lease
        if (
            str(task.status or "") in _TERMINAL_TASK_STATUSES
            and lease is not None
            and str(lease.status or "") == "active"
        ):
            reason = "task reached a terminal state"
            lease = lease.model_copy(
                update={
                    "status": "released",
                    "release_reason": reason,
                }
            )
            task = task.model_copy(
                update={
                    "lease": lease,
                    "metadata": {
                        **(task.metadata or {}),
                        "lease_status": "released",
                        "lease_release_reason": reason,
                    },
                }
            )
        reconciled.append(task)
    return tuple(reconciled)


def sweep_expired_task_leases(
    *,
    engagement_id: str,
    snapshot: AgentRuntimeSnapshot,
    actor_id: str,
    reason: str = "lease expired without heartbeat",
    task_ids: tuple[str, ...] = (),
    now: datetime | None = None,
) -> tuple[tuple[str, ...], tuple[AgentEvent, ...]]:
    timestamp = now or _current_utc_time()
    target_ids = {task_id for task_id in task_ids if task_id.strip()}
    # A lease a previous incarnation of this process left behind.  Every embedded
    # Agent Worker is re-created with the control plane, so a lease last
    # heartbeated before this process started cannot belong to a worker that is
    # still alive in it.  Without this rule a restart froze the run for the whole
    # heartbeat-stale window before the sweep would even look at it (measured
    # live: five minutes parked on the fifth acceptance run).
    #
    # The grace matters for a real out-of-process Agent Worker: it keeps
    # heartbeating through a control-plane restart, and it needs a few beats to
    # move its lease past the boot instant before this rule may judge it.
    boot_is_settled = (
        timestamp - _PROCESS_STARTED_AT
    ).total_seconds() >= _WORKER_BOOT_GRACE_SECONDS

    def _lease_outlived_its_worker(task: AgentRuntimeTask) -> bool:
        lease = task.lease
        if lease is None:
            return False
        if lease.status == "expired":
            return True
        heartbeat_at = as_utc_datetime(lease.heartbeat_at)
        if heartbeat_at > timestamp + timedelta(seconds=_LEASE_CLOCK_SKEW_SECONDS):
            return False
        return (
            boot_is_settled
            and lease.status == "active"
            and heartbeat_at < _PROCESS_STARTED_AT
        )

    expired_tasks = [
        task
        for task in snapshot.tasks
        if _lease_outlived_its_worker(task) and (not target_ids or task.task_id in target_ids)
    ]
    # A projection can mark a lease expired while the durable facts say it is
    # still live. Releasing that lease kills an in-flight model call, so the
    # sweep re-checks the two facts that define staleness before acting.
    expired_tasks = [
        task
        for task in expired_tasks
        if task.lease is None
        or as_utc_datetime(task.lease.expires_at) <= timestamp
        or (
            boot_is_settled
            and as_utc_datetime(task.lease.heartbeat_at) < _PROCESS_STARTED_AT
        )
    ]
    # A task that claims to be running/claimed but carries no lease at all is
    # a zombie: the worker that set it never attached a durable lease (or the
    # lease was lost), so reap cannot see it and the daemon never reclaims it.
    # Release it back to ready once it has been stale long enough that no
    # live worker can still be making progress on it.
    stale_unleased = [
        task
        for task in snapshot.tasks
        if task.lease is None
        and task.status in {"running", "claimed", "leased", "waiting_agent"}
        and not _task_is_projection_only(task)
        and not _task_is_control_plane_direct(task)
        and (
            timestamp - as_utc_datetime(task.updated_at or task.created_at)
        ).total_seconds()
        > _UNLEASED_TASK_STALE_AFTER_SECONDS
        and (not target_ids or task.task_id in target_ids)
    ]
    expired_task_ids: list[str] = []
    events: list[AgentEvent] = []
    for task in (*expired_tasks, *stale_unleased):
        expired_task_ids.append(task.task_id)
        task_reason = reason
        if (
            task.lease is not None
            and task.lease.status == "active"
            and as_utc_datetime(task.lease.heartbeat_at) < _PROCESS_STARTED_AT
        ):
            task_reason = "lease predates the control-plane process; its embedded worker was restarted"
        released_task = task_with_release(
            task,
            AgentRuntimeTaskReleaseRequest(
                lease_id=task.lease.lease_id if task.lease else "",
                status="ready" if task.status in {"running", "waiting_user", "blocked"} else task.status,
                actor_id=actor_id,
                reason=task_reason,
                metadata={
                    "reaped_by_scheduler": True,
                    "expired_at": timestamp.isoformat(),
                },
            ),
            now=timestamp,
        )
        events.append(
            AgentEvent(
                event_id=_task_id("event", "agent_runtime", "lease_reaped", task.task_id, timestamp.isoformat(), uuid4().hex[:8]),
                engagement_id=engagement_id,
                event_type="agent_runtime.task_released",
                actor=actor_id,
                run_id=task.host_run_id,
                payload={
                    "task_id": task.task_id,
                    "status": released_task.status,
                    "lease": released_task.lease.model_dump(mode="json") if released_task.lease else None,
                    "reason": task_reason,
                    "metadata": {
                        "reaped_by_scheduler": True,
                        "expired_at": timestamp.isoformat(),
                    },
                },
                created_at=timestamp,
            )
        )
    return tuple(expired_task_ids), tuple(events)


def _lease_from_payload(value: Any) -> AgentRuntimeTaskLease | None:
    try:
        return AgentRuntimeTaskLease.model_validate(value)
    except Exception:
        return None


def _task_from_event_payload(
    engagement_id: str,
    value: Any,
    current_phase: str,
    context_window: AgentRuntimeContextWindow,
) -> AgentRuntimeTask | None:
    try:
        task = AgentRuntimeTask.model_validate(value)
    except Exception:
        return None
    if task.engagement_id != engagement_id:
        return None
    if not task.context_fingerprint:
        task = task.model_copy(update={"context_fingerprint": _context_hash(context_window)})
    if not task.phase:
        task = task.model_copy(update={"phase": current_phase})
    return task


def _sessions_from_tasks(
    *,
    engagement_id: str,
    tasks: tuple[AgentRuntimeTask, ...],
    host_runs: tuple[Any, ...],
    events: tuple[AgentEvent, ...],
    role_profiles: tuple[Any, ...],
    context_window: AgentRuntimeContextWindow,
) -> tuple[AgentRuntimeSession, ...]:
    by_session: dict[str, list[AgentRuntimeTask]] = {}
    for task in tasks:
        by_session.setdefault(task.session_id or _session_id(engagement_id, task.agent_role, task.host_run_id), []).append(task)
    sessions: list[AgentRuntimeSession] = []
    pool_paused = _engagement_worker_pool_paused(events)
    for session_id, session_tasks in sorted(by_session.items()):
        root_task = sorted(session_tasks, key=lambda task: (task.parent_task_id is not None, -task.priority, task.created_at))[0]
        conversation_id = root_task.conversation_id or session_id
        mission_id = root_task.mission_id or mission_id_for(
            engagement_id,
            host_run_id=root_task.host_run_id,
        )
        graph_run_id = root_task.graph_run_id or graph_run_id_for(
            root_task.conversation_id or session_id,
            root_task.branch_id,
        )
        session_events = tuple(
            event
            for event in events
            if event.conversation_id == conversation_id
            or event.graph_run_id == graph_run_id
            or (
                event.mission_id == mission_id
                and event.conversation_id is None
                and event.graph_run_id is None
            )
            or (
                root_task.host_run_id
                and event.run_id == root_task.host_run_id
                and event.conversation_id is None
                and event.graph_run_id is None
            )
            or (
                not event.conversation_id
                and not event.mission_id
                and not event.graph_run_id
                and str(event.payload.get("session_id") or "") == session_id
            )
        )
        evidence_refs = _evidence_refs_from_events(session_events)
        checkpoint_refs = _checkpoint_refs_from_events(session_events)
        role_profile = _role_profile(role_profiles, root_task.agent_role)
        session_context_window = role_scoped_context_window(context_window, role_profile)
        retry_superseded_task_ids = {
            task.source_task_id
            for task in session_tasks
            if task.source_task_id
            and str(task.metadata.get("branch_mode") or "").strip().lower() == "retry"
        }
        effective_tasks = tuple(task for task in session_tasks if task.task_id not in retry_superseded_task_ids)
        statuses = {task.status for task in (effective_tasks or session_tasks)}
        session_paused = _session_is_explicitly_paused(events, session_id)
        host_run = next((r for r in host_runs if str(r.run_id) == str(root_task.host_run_id)), None) if root_task.host_run_id else None
        host_run_status = (
            str(getattr(getattr(host_run, "status", None), "value", "")) if host_run is not None else ""
        )
        host_run_paused = host_run_status == "paused"
        # Terminal state wins over any pause intent.  A session whose tasks are
        # all finished must never be projected as "paused" just because an
        # operator pause (or a budget-gate pool pause) was the latest control
        # event: completed baselines were showing up as paused in the task
        # centre and the conversation view long after their Host run
        # succeeded.
        terminal_statuses = {"completed", "cancelled"}
        terminal_tasks = bool(statuses) and statuses <= terminal_statuses
        # "Planned" leftover tasks are never-claimed materialisations; they are
        # not work in flight, so they must not keep a finished session looking
        # pausable.  Anything genuinely actionable (running/ready/deferred/
        # blocked/waiting_*) still falls through to the pause projection.
        settled = bool(statuses) and statuses <= {"completed", "cancelled", "planned"}
        # Once the engagement has a successful Host run, leftover *ready* lane
        # materialisations are historical noise: the daemon never claims them
        # again (the project is structurally finished), so they must not keep a
        # finished baseline projected as paused.  A task that is actually
        # running still wins, and engagements whose Host run never succeeded
        # are unaffected.
        engagement_completed = any(
            str(getattr(getattr(run, "status", None), "value", "")) == "succeeded"
            for run in host_runs
        )
        if host_run_status == "cancelled":
            status: AgentRuntimeSessionStatus = "cancelled"
        elif host_run_status == "budget_exhausted":
            status = "budget_exhausted"
        elif host_run_status == "failed" or (
            statuses and statuses <= (terminal_statuses | {"failed"}) and "failed" in statuses
        ):
            status = "failed"
        elif (
            host_run_status in {"succeeded", "completed"}
            or terminal_tasks
            or settled
            or (
                engagement_completed
                and "running" not in statuses
                and "failed" not in statuses
            )
        ):
            status = "completed"
        elif session_paused or host_run_paused or pool_paused:
            status = "paused"
        elif "running" in statuses or "ready" in statuses:
            status = "active"
        elif "waiting_user" in statuses or "waiting_agent" in statuses:
            status = "paused"
        elif "deferred" in statuses or "blocked" in statuses:
            # deferred/blocked are transient auto-resolvable worker states,
            # not an operator pause; keep the session "active" so the mission
            # does not flicker to "paused" while workers are still advancing.
            status = "active"
        else:
            status = "planned"
        session_created_at = _session_began_at(
            session_events=session_events, session_tasks=session_tasks
        )
        session_updated_at = max(
            [task.updated_at for task in session_tasks] + [session_created_at]
        )
        sessions.append(
            AgentRuntimeSession(
                session_id=session_id,
                engagement_id=engagement_id,
                mission_id=mission_id,
                conversation_id=conversation_id,
                graph_run_id=graph_run_id,
                parent_mission_id=root_task.parent_mission_id,
                agent_role=root_task.agent_role,
                status=status,
                session_kind=_session_kind_for_task(root_task),
                operator_visible=_session_kind_for_task(root_task)
                in {"recon", "target"},
                root_task_id=root_task.task_id,
                host_run_id=root_task.host_run_id,
                model_route=_model_route(role_profile),
                context_fingerprint=root_task.context_fingerprint
                or _context_hash(session_context_window),
                context_window=session_context_window,
                conversation_turn_count=sum(1 for event in session_events if _is_conversation_event(event)),
                event_count=len(session_events),
                checkpoint_refs=checkpoint_refs,
                evidence_refs=evidence_refs,
                budget=_budget(role_profile),
                created_at=session_created_at,
                updated_at=session_updated_at,
            )
        )
    return tuple(sessions)


def _session_began_at(
    *,
    session_events: tuple[AgentEvent, ...],
    session_tasks: tuple[AgentRuntimeTask, ...],
) -> datetime:
    """When this lane began, read from what was recorded.

    ``min(task.created_at)`` is not that reading.  A lane's root task can be
    *derived* at read time (``derived.supervisor.root…``), so the earliest stamp
    the session could see was the instant somebody looked.  Measured on the fifth
    acceptance run: the supervisor lane reported "created 15:53" while its first
    recorded event was 11:51 — four hours earlier, and later than the Host
    session it precedes, so the two stages were ordered backwards wherever the
    console sorts by creation time.

    The lane's own events are the recorded facts, so they decide; a task only
    answers when the lane recorded none.
    """

    stamps = [event.created_at for event in session_events if event.created_at]
    if not stamps:
        stamps = [task.created_at for task in session_tasks if task.created_at]
    if not stamps:
        return _current_utc_time()
    return min(stamps)


def _session_is_explicitly_paused(events: tuple[AgentEvent, ...], session_id: str) -> bool:
    """Return the durable operator pause intent for one runtime session.

    A running tool is allowed to finish safely, but the scheduler must not
    claim another task until a later session_continued event clears the pause.
    """

    controls = tuple(
        event
        for event in events
        if event.event_type in {"agent_runtime.session_paused", "agent_runtime.session_continued"}
        and str(event.payload.get("session_id") or "") == session_id
    )
    if not controls:
        return False
    # Control events are state transitions in an append-only ledger.  Mixed
    # UTC/local timestamps must not make an older pause win over a newer resume.
    latest = controls[-1]
    return latest.event_type == "agent_runtime.session_paused"


def _engagement_worker_pool_paused(events: tuple[AgentEvent, ...]) -> bool:
    """Return whether the engagement worker pool is currently paused.

    A budget-gate pause writes ``agent_runtime.worker_pool_configured`` with
    ``policy.paused=true`` but does not emit a per-session pause event, so the
    session projection must consult the pool policy directly.  Otherwise the
    Supervisor/Stage1 sessions stay ``active`` (their tasks remain ready/running)
    while the daemon refuses to claim them, and the UI shows "ready, waiting to
    start" for a paused engagement.
    """
    controls = tuple(
        event for event in events if event.event_type == "agent_runtime.worker_pool_configured"
    )
    if not controls:
        return False
    # Ledger order is authoritative for worker-pool policy; a bad legacy
    # timestamp must not resurrect an old pause after a newer resume.
    latest = controls[-1]
    policy = latest.payload.get("policy") if isinstance(latest.payload, dict) else {}
    return bool(policy.get("paused"))


def _archived_session_ids(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    archived: dict[str, bool] = {}
    for event in events:
        if event.event_type in {"agent_runtime.session_archived", "conversation.archived"}:
            session_id = str(event.payload.get("session_id") or "").strip() or str(event.conversation_id or "").strip()
            if session_id:
                archived[session_id] = True
        elif event.event_type in {"agent_runtime.session_restored", "conversation.restored"}:
            session_id = str(event.payload.get("session_id") or "").strip() or str(event.conversation_id or "").strip()
            if session_id:
                archived[session_id] = False
    return tuple(sorted(session_id for session_id, value in archived.items() if value))


def _link_child_tasks(tasks: tuple[AgentRuntimeTask, ...]) -> tuple[AgentRuntimeTask, ...]:
    """Fill each task's ``child_task_ids`` from its ``parent_task_id``."""

    child_ids: dict[str, list[str]] = {}
    for task in tasks:
        if task.parent_task_id:
            child_ids.setdefault(task.parent_task_id, []).append(task.task_id)
    if not child_ids:
        return tuple(sorted(tasks, key=lambda item: (-item.priority, item.created_at, item.task_id)))
    return tuple(
        (
            task
            if task.task_id not in child_ids
            else task.model_copy(update={"child_task_ids": tuple(sorted(child_ids[task.task_id]))})
        )
        for task in sorted(tasks, key=lambda item: (-item.priority, item.created_at, item.task_id))
    )


def _annotate_operator_attention(
    tasks: tuple[AgentRuntimeTask, ...],
) -> tuple[AgentRuntimeTask, ...]:
    """Mark the tasks the platform is genuinely waiting on a human for.

    Only two shapes qualify:

    * ``waiting_user`` -- the platform parked the work for a decision;
    * a task whose blockers or metadata name a human gate it cannot open itself.

    A ``blocked`` task the platform can retry (a failed probe, a missing
    capability) is *not* operator work: the daemon retries it, and showing a card
    for it is how the console ended up with stacked approval cards on runs that
    had no human gate at all.
    """

    updated: list[AgentRuntimeTask] = []
    for task in tasks:
        metadata = task.metadata if isinstance(task.metadata, dict) else {}
        gate_owned = bool(metadata.get("langgraph_gate_required")) or bool(
            metadata.get("requires_human_gate")
        )
        blocked_on_gate = task.status == "blocked" and (
            gate_owned
            or any("gate" in str(item).lower() or "approval" in str(item).lower() for item in task.blockers)
        )
        waiting = task.status == "waiting_user"
        needs_operator = bool(waiting or blocked_on_gate)
        action = ""
        if needs_operator:
            action = (
                str(task.next_action or "").strip()
                or (str(task.blockers[0]) if task.blockers else "")
                or "Review this gate in the console and approve or reject it."
            )
        if task.needs_operator == needs_operator and task.operator_action == action:
            updated.append(task)
            continue
        updated.append(
            task.model_copy(update={"needs_operator": needs_operator, "operator_action": action})
        )
    return tuple(updated)


def _context_worker_plan(
    *,
    engagement_id: str,
    agent_role: AgentRuntimeRole,
    current_phase: str,
    target_asset_ids: tuple[str, ...],
    host_run_id: str | None,
) -> tuple[AgentRuntimeWorkerDescriptor, ...]:
    if agent_role == "web_asset_intelligence":
        return (
            AgentRuntimeWorkerDescriptor(
                worker_id=_task_id("context_worker", "web", "surface", engagement_id),
                worker_kind="web_surface",
                agent_role="web_asset_intelligence",
                status="ready",
                owns_tools=True,
                owns_attack_tools=False,
                target_asset_ids=target_asset_ids,
                input_contract="approved assets + context pack + safe probe profile",
                output_contract="WebSurface + CandidateFinding + EvidenceReference",
                next_action="probe_web_surface_safely",
            ),
            AgentRuntimeWorkerDescriptor(
                worker_id=_task_id("context_worker", "web", "validation", engagement_id),
                worker_kind="safe_validation",
                agent_role="web_asset_intelligence",
                status="planned",
                owns_tools=True,
                owns_attack_tools=False,
                target_asset_ids=target_asset_ids,
                input_contract="WebSurface + technology/WAF hints + safe templates",
                output_contract="candidate Web findings only",
                next_action="use_safe_templates_and_hand_off",
            ),
        )
    if agent_role == "host_pentest":
        return (
            AgentRuntimeWorkerDescriptor(
                worker_id=_task_id("context_worker", "host", host_run_id or "pending", engagement_id),
                worker_kind="host_pentest",
                agent_role="host_pentest",
                status="ready",
                owns_tools=True,
                owns_attack_tools=True,
                target_asset_ids=target_asset_ids,
                host_run_id=host_run_id,
                input_contract="PentestHandoff + V2 context + native Tool Runtime catalog",
                output_contract="Unified Host checkpoint/evidence sync + proof-layer transitions",
                next_action="continue_evidence_driven_proof_loop",
            ),
        )
    return (
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id("context_worker", "supervisor", current_phase, engagement_id),
            worker_kind="supervisor",
            agent_role="supervisor",
            status="running",
            owns_tools=False,
            owns_attack_tools=False,
            target_asset_ids=target_asset_ids,
            input_contract="operator goal + flow state + runtime board",
            output_contract="task routing + user confirmations + handoff decisions",
            next_action="route_next_phase_ask_at_gates",
        ),
    )


def _runtime_warnings(
    *,
    tasks: tuple[AgentRuntimeTask, ...],
    workers: tuple[AgentRuntimeWorkerDescriptor, ...],
    context_window: AgentRuntimeContextWindow,
    flow: dict[str, Any],
) -> tuple[str, ...]:
    warnings: list[str] = []
    if context_window.overflow_state in {"compress", "blocked"}:
        warnings.append(f"context window is {context_window.overflow_state}; defer raw artifacts and load details on demand")
    if any(task.status == "blocked" for task in tasks):
        warnings.append("one or more Agent runtime tasks are blocked")
    if any(task.lease is not None and task.lease.status == "expired" for task in tasks):
        warnings.append("one or more Agent runtime leases expired; review retry/resume before assuming a worker is still progressing")
    if any(worker.owns_attack_tools and worker.status == "running" for worker in workers):
        warnings.append("an attack-tool owning worker is running; keep high-risk target-facing actions serial")
    warnings.extend(str(item) for item in flow.get("blockers") or ())
    return tuple(_dedupe(warnings))


def _runtime_lifecycle_violations(
    *,
    tasks: tuple[AgentRuntimeTask, ...],
    sessions: tuple[AgentRuntimeSession, ...],
    current_task_id: str,
) -> tuple[str, ...]:
    """Expose cross-projection contradictions before they become UI bugs."""

    violations: list[str] = []
    by_id = {task.task_id: task for task in tasks}
    current = by_id.get(current_task_id)
    if current is not None and not current.operator_visible:
        violations.append("current_task_is_not_operator_visible")
    if any(
        session.session_kind == "maintenance" and session.operator_visible
        for session in sessions
    ):
        violations.append("maintenance_session_is_operator_visible")
    if any(
        task.execution_class == "maintenance" and task.operator_visible
        for task in tasks
    ):
        violations.append("maintenance_task_is_operator_visible")
    has_target = any(
        task.host_run_id and task.agent_role == "host_pentest" for task in tasks
    )
    stale_recon_active = any(
        task.agent_role == "web_asset_intelligence"
        and task.status in {"running", "ready", "waiting_user", "waiting_agent"}
        for task in tasks
    )
    if has_target and stale_recon_active:
        violations.append("recon_task_active_after_target_handoff")
    active_by_lane: dict[str, list[str]] = {}
    for task in tasks:
        if (
            not task.operator_visible
            or task.execution_class != "product"
            or task.status not in {"running", "ready", "waiting_user", "waiting_agent"}
        ):
            continue
        lane = task.host_run_id or task.session_id or task.task_id
        active_by_lane.setdefault(lane, []).append(task.task_id)
    if any(len(ids) > 1 for ids in active_by_lane.values()):
        violations.append("multiple_active_product_tasks_in_one_lane")
    return tuple(violations)


def _runtime_recommended_actions(
    *,
    tasks: tuple[AgentRuntimeTask, ...],
    workers: tuple[AgentRuntimeWorkerDescriptor, ...],
    context_window: AgentRuntimeContextWindow,
    flow: dict[str, Any],
) -> tuple[str, ...]:
    actions = [
        *(str(item) for item in flow.get("recommended_actions") or ()),
        *(task.next_action for task in tasks if task.status in {"ready", "waiting_user", "blocked"} and task.next_action),
    ]
    if context_window.overflow_state in {"watch", "compress", "blocked"}:
        actions.append(_DEFER_RAW_CONTEXT_NEXT_ACTION)
    if any(worker.worker_kind == "host_pentest" and worker.status == "ready" for worker in workers):
        actions.append(_REVIEW_HOST_HANDOFF_NEXT_ACTION)
    if any(task.lease is not None and task.lease.status == "expired" for task in tasks):
        actions.append(_CREATE_RETRY_BRANCH_NEXT_ACTION)
    return tuple(_dedupe(actions)[:12])


def _current_task_id(tasks: tuple[AgentRuntimeTask, ...], current_phase: str) -> str:
    public_tasks = tuple(task for task in tasks if task.operator_visible) or tasks
    # Once a target session exists, Stage 1 is historical.  A stale ready Recon
    # projection must never become the current task after handoff, even when the
    # target session is terminal or budget-exhausted.
    target_tasks = tuple(
        task
        for task in public_tasks
        if task.host_run_id and task.agent_role == "host_pentest"
    )
    if target_tasks:
        active_targets = [
            task
            for task in target_tasks
            if task.status in {"running", "ready", "waiting_user", "waiting_agent"}
        ]
        if active_targets:
            return sorted(
                active_targets,
                key=lambda task: (-task.priority, task.created_at, task.task_id),
            )[0].task_id
        return sorted(
            target_tasks,
            key=lambda task: (task.updated_at, task.created_at, task.task_id),
            reverse=True,
        )[0].task_id
    active = [
        task
        for task in public_tasks
        if task.status in {"running", "ready", "waiting_user", "waiting_agent"}
    ]
    if active:
        return sorted(active, key=lambda task: (-task.priority, task.created_at, task.task_id))[0].task_id
    product = tuple(
        task
        for task in public_tasks
        if str((task.metadata or {}).get("source") or "") != "derived_projection"
    ) or public_tasks
    return product[0].task_id if product else _task_id("derived", "supervisor", current_phase, "none")


_PRODUCT_AGENT_ROLES = frozenset(
    {"supervisor", "web_asset_intelligence", "host_pentest"}
)
_PRODUCT_WORKER_KINDS = frozenset(
    {
        "supervisor",
        "passive_recon",
        "dns_ownership",
        "web_surface",
        "technology_waf",
        "attack_correlator",
        "safe_validation",
        "host_handoff",
        "host_pentest",
    }
)


def _annotate_task_lifecycle(task: AgentRuntimeTask) -> AgentRuntimeTask:
    metadata = task.metadata if isinstance(task.metadata, Mapping) else {}
    if (
        str(metadata.get("source") or "") == "derived_projection"
        or str(task.task_id or "").startswith(("derived.", "projection."))
    ):
        execution_class = "derived"
    elif (
        str(task.worker_kind or "") == "report_writer"
        or bool(metadata.get("report_writer"))
    ):
        execution_class = "maintenance"
    elif (
        str(task.agent_role or "") in _PRODUCT_AGENT_ROLES
        or str(task.worker_kind or "") in _PRODUCT_WORKER_KINDS
    ):
        execution_class = "product"
    else:
        execution_class = "support"
    visible = execution_class in {"product", "support"} and str(
        task.agent_role or ""
    ) not in {"report_writer", "subagent"}
    return task.model_copy(
        update={
            "execution_class": execution_class,
            "operator_visible": visible,
        }
    )


def _session_kind_for_task(
    task: AgentRuntimeTask,
) -> Literal["recon", "target", "support", "maintenance"]:
    if task.execution_class == "maintenance":
        return "maintenance"
    if task.host_run_id and task.agent_role == "host_pentest":
        return "target"
    if task.agent_role == "supervisor" and not task.host_run_id:
        # The Stage-1 supervisor *is* the Recon lane. Treating it as a support
        # session hid the product conversation whenever no delegated Recon
        # worker had been materialized yet, leaving the control plane unable to
        # fork or continue the very graph checkpoint it had just created.
        return "recon"
    if task.agent_role == "web_asset_intelligence" or task.worker_kind in {
        "passive_recon",
        "dns_ownership",
        "web_surface",
        "technology_waf",
        "attack_correlator",
        "safe_validation",
    }:
        return "recon"
    return "support"


def _section(
    section_id: str,
    title: str,
    source: str,
    priority: Literal["pinned", "hot", "retrieved", "deferred"],
    payload: Any,
    *,
    refs: tuple[str, ...] = (),
    retained: bool = True,
    reason: str = "",
) -> AgentRuntimeContextSection:
    estimated = _estimate_tokens(payload)
    return AgentRuntimeContextSection(
        section_id=section_id,
        title=title,
        source=source,
        priority=priority,
        estimated_tokens=estimated,
        retained=retained,
        reason=reason,
        refs=tuple(_dedupe(refs)),
    )


def _raw_item_count(sections: tuple[AgentRuntimeContextSection, ...]) -> int:
    return len(sections)


def _estimate_tokens(value: Any) -> int:
    text = json.dumps(_safe_json(value), ensure_ascii=False, sort_keys=True, default=str)
    return max(1, len(text) // 4)


def _safe_json(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(key): _safe_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_json(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _dump(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return dict(value)
    return {}


def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return list(value)
    if isinstance(value, tuple):
        return list(value)
    return []


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


def _asset_ids(assets: tuple[Any, ...]) -> tuple[str, ...]:
    return tuple(str(_field(asset, "asset_id")) for asset in assets if _field(asset, "asset_id"))


def _asset_status_pairs(assets: tuple[Any, ...]) -> tuple[tuple[str, str], ...]:
    rows: list[tuple[str, str]] = []
    for asset in assets:
        asset_id = str(_field(asset, "asset_id") or "")
        status = _field(asset, "status")
        status_value = str(getattr(status, "value", status) or "")
        if asset_id:
            rows.append((asset_id, status_value))
    return tuple(rows)


def _asset_status(asset: Any) -> str:
    status = _field(asset, "status")
    return str(getattr(status, "value", status) or "")


def _asset_type(asset: Any) -> str:
    asset_type = _field(asset, "asset_type")
    return str(getattr(asset_type, "value", asset_type) or "")


def _web_assessment_payload(assessment: Any | None) -> dict[str, Any]:
    if assessment is None:
        return {}
    surface = _field(assessment, "web_surface", {})
    return {
        "asset_ids": tuple(_field(assessment, "asset_ids", ()) or ()),
        "url_count": len(_field(surface, "urls", ()) or ()),
        "observed_path_count": len(_field(surface, "observed_paths", ()) or ()),
        "api_endpoint_count": len(_field(surface, "api_endpoints", ()) or ()),
        "admin_count": len(_field(surface, "admin_interfaces", ()) or ()),
        "login_count": len(_field(surface, "login_interfaces", ()) or ()),
        "technology_count": len(_field(surface, "technologies", ()) or ()),
        "candidate_finding_count": len(_field(assessment, "candidate_findings", ()) or ()),
        "evidence_ref_count": len(_field(assessment, "evidence_refs", ()) or ()),
    }


def _web_assessment_refs(assessment: Any | None) -> tuple[str, ...]:
    if assessment is None:
        return ()
    refs: list[str] = []
    refs.extend(str(item) for item in _field(assessment, "asset_ids", ()) or () if item)
    for evidence in _field(assessment, "evidence_refs", ()) or ():
        evidence_id = _field(evidence, "evidence_id")
        if evidence_id:
            refs.append(str(evidence_id))
    return tuple(_dedupe(refs))


def _framework_context_assembly_payload(assembly: dict[str, Any]) -> dict[str, Any]:
    if not assembly:
        return {}
    tool_contract = _dict(assembly.get("tool_contract"))
    compression = _dict(assembly.get("compression_policy"))
    sections = _dict(assembly.get("context_sections"))
    return {
        "assembly_fingerprint": assembly.get("context_fingerprint"),
        "agent_role": assembly.get("agent_role"),
        "current_phase": assembly.get("current_phase"),
        "objective": _clip(assembly.get("objective"), 360),
        "system_prompt_preview": _clip(assembly.get("system_prompt"), 700),
        "task_prompt_preview": _clip(assembly.get("task_prompt"), 900),
        "context_section_keys": tuple(sections.keys())[:12],
        "tool_contract": {
            "bootstrap_tool_ids": _strings(tool_contract.get("bootstrap_tool_ids"), limit=12),
            "native_callable_tool_ids": _strings(tool_contract.get("native_callable_tool_ids"), limit=24),
            "external_mcp_tool_ids": _strings(tool_contract.get("external_mcp_tool_ids"), limit=12),
            "missing_required_tool_ids": _strings(tool_contract.get("missing_required_tool_ids"), limit=12),
            "gated_tool_ids": _strings(tool_contract.get("gated_tool_ids"), limit=12),
            "tool_call_policy": _clip(tool_contract.get("tool_call_policy"), 500),
        },
        "retrieval": {
            "document_count": len(_list(assembly.get("retrieval_documents"))),
            "citation_count": len(_list(assembly.get("citations"))),
            "citation_refs": _framework_context_assembly_refs(assembly),
        },
        "compression": {
            "strategy": compression.get("strategy"),
            "pinned_budget_hint": compression.get("pinned_budget_hint"),
            "hot_budget_hint": compression.get("hot_budget_hint"),
            "retrieved_budget_hint": compression.get("retrieved_budget_hint"),
            "deferred_policy": _clip(compression.get("deferred_policy"), 360),
            "cache_keys": _strings(compression.get("cache_keys"), limit=12),
        },
        "warnings": _strings(assembly.get("warnings"), limit=12),
    }


def _framework_context_assembly_refs(assembly: dict[str, Any]) -> tuple[str, ...]:
    refs: list[str] = []
    if not assembly:
        return ()
    if assembly.get("context_fingerprint"):
        refs.append(str(assembly.get("context_fingerprint")))
    for citation in _list(assembly.get("citations"))[:12]:
        item = _dict(citation)
        ref = str(item.get("source_id") or item.get("url") or item.get("title") or item.get("chunk_id") or "")
        if ref:
            refs.append(ref)
    for document in _list(assembly.get("retrieval_documents"))[:12]:
        item = _dict(document)
        metadata = _dict(item.get("metadata"))
        ref = str(item.get("source_id") or metadata.get("source_id") or item.get("chunk_id") or metadata.get("chunk_id") or "")
        if ref:
            refs.append(ref)
    return tuple(_dedupe(refs)[:16])


def _host_run_summary(run: Any) -> dict[str, Any]:
    handoff = _field(run, "handoff", {})
    target = _field(handoff, "target", {})
    return {
        "run_id": _field(run, "run_id"),
        "status": str(getattr(_field(run, "status"), "value", _field(run, "status", "")) or ""),
        "execution_requested": bool(_field(run, "execution_requested", False)),
        "target": _safe_json(target),
        "process_id": _field(run, "process_id"),
        "exit_code": _field(run, "exit_code"),
        "last_message": _field(run, "last_message"),
    }


def _handoff_asset_ids(run: Any) -> tuple[str, ...]:
    handoff = _field(run, "handoff", {})
    target = _field(handoff, "target", {})
    asset_id = str(_field(target, "asset_id") or "")
    return (asset_id,) if asset_id else ()


def _host_worker_status(
    run: Any,
    *,
    superseded: bool = False,
) -> AgentRuntimeTaskStatus:
    if superseded:
        return "cancelled"
    status = str(getattr(_field(run, "status"), "value", _field(run, "status", "")) or "")
    if status == "prepared":
        return "ready"
    if status == "running":
        return "running"
    if status == "succeeded":
        return "completed"
    if status in {"failed", "cancelled"}:
        return "deferred"
    return "planned"


def _host_worker_next_action(run: Any) -> str:
    """The next step for a Host-run-backed task, as a code the console phrases.

    The run id travels after a colon -- the same shape the flow's blockers already use
    (`snapshot_check_failed:reason`) -- so the console can name the run itself instead of the
    platform narrating it in English (ledger C.150 domain D1).
    """

    status = str(getattr(_field(run, "status"), "value", _field(run, "status", "")) or "")
    run_id = str(_field(run, "run_id") or "")
    if status == "prepared":
        return f"keep_scheduled_host_mission:{run_id}"
    if status == "running":
        return f"monitor_host_run:{run_id}"
    if status == "succeeded":
        return f"sync_host_run_evidence:{run_id}"
    if status in {"failed", "cancelled"}:
        return f"inspect_host_run_recovery:{run_id}"
    return f"prepare_host_run:{run_id}"


def _role_profile(role_profiles: tuple[Any, ...], role: str) -> Any | None:
    for profile in role_profiles:
        if str(_field(profile, "role") or "") == role:
            return profile
    return None


def _budget(role_profile: Any | None) -> dict[str, Any]:
    profile = _dump(role_profile)
    return {
        "max_context_tokens": profile.get("max_context_tokens"),
        "max_output_tokens": profile.get("max_output_tokens"),
        "per_run_token_budget": profile.get("per_run_token_budget"),
        "max_tool_calls": profile.get("max_tool_calls"),
        "selected_route": profile.get("selected_route"),
    }


def _model_route(role_profile: Any | None) -> str:
    profile = _dump(role_profile)
    provider = str(profile.get("provider") or "unknown")
    model = str(profile.get("model") or "unknown")
    route = str(profile.get("selected_route") or "primary")
    return f"{provider}/{model}:{route}"


def _event_summary(event: AgentEvent) -> dict[str, Any]:
    payload = event.payload if isinstance(event.payload, dict) else {}
    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "actor": event.actor,
        "run_id": event.run_id,
        "summary": _clip(
            payload.get("summary")
            or payload.get("message")
            or payload.get("reason")
            or payload.get("status")
            or payload.get("action_type")
            or event.event_type,
            260,
        ),
        "created_at": event.created_at.isoformat(),
    }


def _evidence_refs_from_events(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    refs: list[str] = []

    def _collect(value: Any) -> None:
        if isinstance(value, dict):
            evidence_id = value.get("evidence_id")
            if evidence_id:
                refs.append(str(evidence_id))
            for nested in value.values():
                _collect(nested)
            return
        if isinstance(value, (list, tuple)):
            for nested in value:
                _collect(nested)

    for event in events:
        for evidence in event.evidence_refs:
            refs.append(evidence.evidence_id)
        payload = event.payload if isinstance(event.payload, dict) else {}
        # Host target loops keep their proof records in nested tool-result and
        # judge envelopes rather than a top-level evidence_refs list.  Counting
        # only the top-level field left a completed Host run showing the 15
        # reconnaissance refs instead of its full 38 evidence records.
        _collect(payload)
        payload_refs = payload.get("evidence_refs") or ()
        for item in payload_refs or ():
            if isinstance(item, dict) and item.get("evidence_id"):
                refs.append(str(item["evidence_id"]))
            elif isinstance(item, str):
                refs.append(item)
    return tuple(_dedupe(refs)[:64])


def _checkpoint_refs_from_events(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    refs: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        for key in ("checkpoint_path", "latest_checkpoint", "checkpoint"):
            value = payload.get(key)
            if value:
                refs.append(str(value))
    return tuple(_dedupe(refs)[:32])


def _is_conversation_event(event: AgentEvent) -> bool:
    return event.event_type.startswith("operator.") or event.event_type in {
        "operator_intake.planned",
        "operator_intake.committed",
        "llm_turn",
        "agent_message",
        "tool_feedback",
    }


def _knowledge_source_ids(value: Any) -> tuple[str, ...]:
    rows: list[str] = []
    for item in _list(value):
        hit = _dict(item)
        source = _dict(hit.get("source"))
        source_id = str(source.get("source_id") or hit.get("source_id") or "")
        if source_id:
            rows.append(source_id)
    return tuple(_dedupe(rows))


def _skill_names(value: Any) -> tuple[str, ...]:
    rows: list[str] = []
    for item in _list(value):
        rec = _dict(item)
        skill = _dict(rec.get("skill"))
        name = str(skill.get("name") or rec.get("name") or "")
        if name:
            rows.append(name)
    return tuple(_dedupe(rows))


def _strings(value: Any, *, limit: int) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = []
    return tuple(_dedupe(_clip(item, 220) for item in items if str(item).strip())[:limit])


def _int(value: Any, *, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _agent_role(value: str) -> AgentRuntimeRole:
    if value == "subagent":
        return "subagent"
    if value in {"web_asset_intelligence", "host_pentest", "knowledge", "skill_distiller", "skill_reviewer", "evidence_judge"}:
        return value  # type: ignore[return-value]
    return "supervisor"


def _worker_kind_for_role(role: AgentRuntimeRole, *, current_phase: str) -> AgentRuntimeWorkerKind:
    if role == "web_asset_intelligence":
        if current_phase in {"asset_discovery", "scope_confirmation", "asset_review"}:
            return "passive_recon"
        return "web_surface"
    role_kinds: dict[str, AgentRuntimeWorkerKind] = {
        "subagent": "subagent",
        "host_pentest": "host_pentest",
        "knowledge": "knowledge_retriever",
        "skill_distiller": "skill_distiller",
        "skill_reviewer": "skill_reviewer",
        "evidence_judge": "evidence_judge",
    }
    return role_kinds.get(role, "supervisor")


def _worker_priority(worker_kind: AgentRuntimeWorkerKind, *, status: AgentRuntimeTaskStatus) -> int:
    base = {
        "supervisor": 100,
        "dns_ownership": 92,
        "web_surface": 88,
        "safe_validation": 82,
        "host_pentest": 86,
        "passive_recon": 78,
        "evidence_judge": 76,
        "knowledge_retriever": 72,
        "skill_loader": 70,
        "skill_distiller": 68,
        "skill_reviewer": 67,
        "technology_waf": 66,
    }.get(worker_kind, 50)
    if status in {"ready", "running", "waiting_user", "waiting_agent"}:
        return base
    if status in {"completed", "cancelled"}:
        return max(10, base - 45)
    return max(20, base - 25)


def _task_id(*parts: Any) -> str:
    raw = ".".join(_safe_part(str(part)) for part in parts if str(part or "").strip())
    if len(raw) <= 150:
        return raw
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]
    return f"{raw[:139]}.{digest}"


def _stable_identity_digest(*parts: Any) -> str:
    """Short digest over a task's *identity*, stable across materializations."""

    payload = "\u0000".join(str(part or "") for part in parts)
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()[:8]


def _session_id(engagement_id: str, role: str, host_run_id: str | None) -> str:
    return runtime_conversation_id(engagement_id, role, host_run_id)


def _fork_session_id(
    source_session_id: str,
    *,
    engagement_id: str,
    role: str,
    host_run_id: str | None,
    branch_id: str,
) -> str:
    """Fork identity without compounding the parent's complete history."""

    suffix = f":fork:{str(branch_id or '')[-16:]}"
    source = str(source_session_id or "").strip()
    if source and len(source) + len(suffix) <= 180:
        return source + suffix
    # The complete parent session remains in metadata. Repeating it in every
    # descendant ID made the second fork exceed the 180-character contract.
    core = (
        f"session.{_safe_part(str(engagement_id or ''))[:60]}."
        f"{_safe_part(str(role or 'agent'))[:20]}."
        f"{_safe_part(str(host_run_id or 'branch'))[:64]}"
    )
    allowed = 180 - len(suffix)
    if len(core) > allowed:
        digest = hashlib.sha1(core.encode("utf-8")).hexdigest()[:10]
        core = f"{core[: allowed - len(digest) - 1]}.{digest}"
    return core + suffix


def _safe_part(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "_" for char in value.strip())
    return cleaned[:80] or "x"


def _context_hash(window: AgentRuntimeContextWindow) -> str:
    """Hash the explicit context-identity whitelist, never presentation fields."""

    encoded = json.dumps(
        {
            "schema_version": window.schema_version,
            "strategy": window.strategy,
            "sections": [
                {
                    field: (
                        list(section.refs)
                        if field == "refs"
                        else getattr(section, field)
                    )
                    for field in _CONTEXT_FINGERPRINT_SECTION_FIELDS
                }
                for section in window.sections
            ],
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"


def _dedupe(values: Any) -> list[str]:
    seen: set[str] = set()
    rows: list[str] = []
    for value in values or ():
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        rows.append(text)
    return rows


def _title(value: str) -> str:
    return " ".join(part.capitalize() for part in str(value).replace("-", "_").split("_") if part)
