from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, model_validator

from .base import V3Model, utc_now


TASK_SOLVING_SCHEMA_VERSION = "netsec.runtime_v3_task_solving/1"
TASK_BOARD_EVENT_SCHEMA_VERSION = "netsec.runtime_v3_task_board_event/1"
TASK_BOARD_METRICS_SCHEMA_VERSION = "netsec.runtime_v3_task_board_metrics/1"


class TaskGoalStatus(StrEnum):
    ACTIVE = "active"
    ACHIEVED = "achieved"
    ABANDONED = "abandoned"


class TaskFactTrustLevel(StrEnum):
    OBSERVED_FACT = "ObservedFact"
    DERIVED_FACT = "DerivedFact"
    HYPOTHESIS = "Hypothesis"
    NEGATIVE_FACT = "NegativeFact"
    FINDING = "Finding"


class TaskIntentStatus(StrEnum):
    PROPOSED = "proposed"
    BLOCKED = "blocked"
    LEASED = "leased"
    RUNNING = "running"
    YIELDED = "yielded"
    NEGATIVE = "negative"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TaskEffectClass(StrEnum):
    READ_ONLY = "read_only"
    MUTATING = "mutating"
    UNKNOWN = "unknown"

    @property
    def effective(self) -> TaskEffectClass:
        return TaskEffectClass.MUTATING if self is TaskEffectClass.UNKNOWN else self


class TaskLeaseStatus(StrEnum):
    ACTIVE = "active"
    RELEASED = "released"
    EXPIRED = "expired"
    REVOKED = "revoked"


class TaskReservationStatus(StrEnum):
    NONE = "none"
    ACTIVE = "active"
    UNRECONCILED = "unreconciled"
    RELEASED = "released"


class TaskHintKind(StrEnum):
    HINT = "hint"
    STEER = "steer"


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _bounded_canonical_size(value: object, *, limit: int) -> None:
    if len(_canonical_json(value).encode("utf-8")) > limit:
        raise ValueError(f"normalized value exceeds {limit} bytes")


class TaskSolvingConfig(V3Model):
    schema_version: Literal[TASK_SOLVING_SCHEMA_VERSION] = TASK_SOLVING_SCHEMA_VERSION
    enabled: bool = False
    lease_ttl_seconds: int = Field(default=300, ge=1, le=86400)
    lease_heartbeat_seconds: int = Field(default=30, ge=1, le=86400)
    max_attempts_per_intent: int = Field(default=2, ge=1, le=5)
    max_workers_per_task: int = Field(default=2, ge=1, le=4)
    max_read_concurrency_per_target: int = Field(default=2, ge=1, le=8)
    max_mutating_concurrency_per_target: Literal[1] = 1
    max_total_workers: int = Field(default=8, ge=1, le=64)
    campaign_max_parallel: int | None = Field(default=None, ge=1, le=32)
    max_planner_rounds: int = Field(default=6, ge=1, le=64)
    max_intents_per_plan: int = Field(default=4, ge=1, le=12)
    max_worker_steps: int = Field(default=32, ge=1, le=256)
    max_intent_wall_seconds: int = Field(default=600, ge=1, le=86400)
    worker_projection_max_facts: int = Field(default=8, ge=1, le=32)
    worker_projection_max_hints: int = Field(default=4, ge=1, le=16)
    worker_projection_max_traces: int = Field(default=3, ge=0, le=12)
    auxiliary_budget_ratio: float = Field(default=0.15, ge=0.0, le=0.25)
    max_single_intent_budget_ratio: float = Field(default=0.35, ge=0.0, le=1.0)
    single_worker_budget_threshold_ratio: float = Field(
        default=0.30,
        ge=0.0,
        le=1.0,
    )
    quiet_mode: bool = True

    @model_validator(mode="after")
    def validate_bounds(self) -> TaskSolvingConfig:
        if self.lease_heartbeat_seconds >= self.lease_ttl_seconds:
            raise ValueError(
                "lease_heartbeat_seconds must be lower than lease_ttl_seconds"
            )
        if self.auxiliary_budget_ratio > 0.25:
            raise ValueError("auxiliary planner budget hard cap is 0.25")
        return self

    @property
    def effective_max_total_workers(self) -> int:
        campaign_bound = (
            min(8, self.campaign_max_parallel * 2)
            if self.campaign_max_parallel is not None
            else self.max_total_workers
        )
        return min(self.max_total_workers, campaign_bound)


def parse_task_solving_config(value: Any) -> TaskSolvingConfig:
    if isinstance(value, TaskSolvingConfig):
        return value
    if not isinstance(value, dict):
        raise ValueError("task_solving configuration must be an object")
    return TaskSolvingConfig.model_validate(value)


class TaskBudget(V3Model):
    cost_usd: float = Field(default=0.0, ge=0.0)
    total_tokens: int = Field(default=0, ge=0)
    uncached_tokens: int = Field(default=0, ge=0)
    tool_calls: int = Field(default=0, ge=0)
    wall_seconds: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def validate_finite_budget(self) -> TaskBudget:
        if not math.isfinite(self.cost_usd):
            raise ValueError("cost_usd must be finite")
        if self.uncached_tokens > self.total_tokens:
            raise ValueError("uncached_tokens cannot exceed total_tokens")
        return self

    @property
    def is_zero(self) -> bool:
        return not any(
            (
                self.cost_usd,
                self.total_tokens,
                self.uncached_tokens,
                self.tool_calls,
                self.wall_seconds,
            )
        )

    def exceeds_limit(self, limit: TaskBudget) -> bool:
        checks = (
            (self.cost_usd, limit.cost_usd),
            (self.total_tokens, limit.total_tokens),
            (self.uncached_tokens, limit.uncached_tokens),
            (self.tool_calls, limit.tool_calls),
            (self.wall_seconds, limit.wall_seconds),
        )
        return any(
            limit_value > 0 and actual > limit_value for actual, limit_value in checks
        )


class TaskConstraint(V3Model):
    constraint_id: str = Field(min_length=1, max_length=160)
    kind: str = Field(min_length=1, max_length=80)
    statement: str = Field(min_length=1, max_length=1000)
    immutable: bool = True


class TaskGoal(V3Model):
    run_id: str = Field(min_length=1, max_length=240)
    goal_id: str = Field(min_length=1, max_length=160)
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1, max_length=4000)
    scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    acceptance_conditions: tuple[str, ...] = Field(default_factory=tuple)
    constraints: tuple[TaskConstraint, ...] = Field(default_factory=tuple)
    constraints_locked: bool = False
    status: TaskGoalStatus = TaskGoalStatus.ACTIVE
    row_version: int = Field(default=1, ge=0)
    created_sequence: int = Field(default=0, ge=0)
    updated_sequence: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


def task_fact_fingerprint(
    *,
    run_id: str,
    target: str,
    target_generation: int,
    kind: str,
    normalized_value: dict[str, Any],
    observation_id: str,
    evidence_ids: tuple[str, ...],
) -> str:
    encoded = _canonical_json(
        {
            "run_id": run_id,
            "target": target,
            "target_generation": target_generation,
            "kind": kind,
            "value": normalized_value,
            "observation_id": observation_id,
            "evidence_ids": sorted(evidence_ids),
        }
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class TaskFact(V3Model):
    run_id: str = Field(min_length=1, max_length=240)
    fact_id: str = Field(min_length=1, max_length=160)
    intent_id: str = Field(default="", max_length=160)
    trust_level: TaskFactTrustLevel
    kind: str = Field(min_length=1, max_length=120)
    summary: str = Field(default="", max_length=4000)
    normalized_value: dict[str, Any] = Field(default_factory=dict)
    target: str = Field(default="", max_length=4000)
    target_generation: int = Field(default=1, ge=1)
    observation_id: str = Field(default="", max_length=240)
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    source_capability: str = Field(default="", max_length=160)
    rule_id: str = Field(default="", max_length=160)
    rule_version: str = Field(default="", max_length=40)
    derived_from_fact_ids: tuple[str, ...] = Field(default_factory=tuple)
    authority_record_id: str = Field(default="", max_length=240)
    reopen_conditions: tuple[str, ...] = Field(default_factory=tuple)
    fingerprint: str = Field(default="", max_length=64)
    stale: bool = False
    row_version: int = Field(default=1, ge=0)
    created_sequence: int = Field(default=0, ge=0)
    updated_sequence: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="before")
    @classmethod
    def populate_fingerprint(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        normalized_value = value.get("normalized_value") or {}
        evidence_ids = tuple(value.get("evidence_ids") or ())
        expected = task_fact_fingerprint(
            run_id=str(value.get("run_id") or ""),
            target=str(value.get("target") or ""),
            target_generation=int(value.get("target_generation") or 1),
            kind=str(value.get("kind") or ""),
            normalized_value=dict(normalized_value),
            observation_id=str(value.get("observation_id") or ""),
            evidence_ids=evidence_ids,
        )
        supplied = str(value.get("fingerprint") or "")
        if supplied and supplied != expected:
            raise ValueError("fact fingerprint does not match normalized content")
        return {**value, "fingerprint": expected}

    @model_validator(mode="after")
    def validate_fact(self) -> TaskFact:
        _bounded_canonical_size(self.normalized_value, limit=16384)
        if self.trust_level is TaskFactTrustLevel.OBSERVED_FACT:
            if not self.observation_id or not self.source_capability:
                raise ValueError(
                    "ObservedFact requires observation_id and source_capability"
                )
            if not self.evidence_ids:
                raise ValueError("ObservedFact requires evidence_ids")
        elif self.trust_level is TaskFactTrustLevel.DERIVED_FACT:
            if not self.rule_id or not self.rule_version:
                raise ValueError("DerivedFact requires rule_id and rule_version")
            if not self.derived_from_fact_ids:
                raise ValueError("DerivedFact requires derived_from_fact_ids")
        elif self.trust_level is TaskFactTrustLevel.NEGATIVE_FACT:
            if not self.evidence_ids:
                raise ValueError("NegativeFact requires evidence_ids")
            if not self.reopen_conditions:
                raise ValueError("NegativeFact requires reopen_conditions")
        elif self.trust_level is TaskFactTrustLevel.FINDING:
            if not self.authority_record_id or not self.evidence_ids:
                raise ValueError(
                    "Finding reference requires authority_record_id and evidence_ids"
                )
        return self

    @property
    def unlocks_deterministic_chain(self) -> bool:
        return (
            self.trust_level
            in {
                TaskFactTrustLevel.OBSERVED_FACT,
                TaskFactTrustLevel.DERIVED_FACT,
            }
            and not self.stale
        )


class TaskIntent(V3Model):
    run_id: str = Field(min_length=1, max_length=240)
    intent_id: str = Field(min_length=1, max_length=160)
    goal_id: str = Field(min_length=1, max_length=160)
    title: str = Field(min_length=1, max_length=300)
    hypothesis: str = Field(min_length=1, max_length=4000)
    target: str = Field(default="", max_length=4000)
    target_generation: int = Field(default=1, ge=1)
    effect_class: TaskEffectClass = TaskEffectClass.UNKNOWN
    prerequisites: tuple[str, ...] = Field(default_factory=tuple)
    depends_on_intent_ids: tuple[str, ...] = Field(default_factory=tuple)
    requested_budget: TaskBudget = Field(default_factory=TaskBudget)
    priority: int = 0
    status: TaskIntentStatus = TaskIntentStatus.PROPOSED
    blocked_reason: str = Field(default="", max_length=240)
    attempts: int = Field(default=0, ge=0)
    fencing_token: int = Field(default=0, ge=0)
    current_lease_id: str = Field(default="", max_length=160)
    reserved_budget: TaskBudget = Field(default_factory=TaskBudget)
    reconciled_usage: TaskBudget = Field(default_factory=TaskBudget)
    row_version: int = Field(default=1, ge=0)
    created_sequence: int = Field(default=0, ge=0)
    updated_sequence: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @property
    def effective_effect_class(self) -> TaskEffectClass:
        return self.effect_class.effective

    @property
    def is_terminal(self) -> bool:
        return self.status in {
            TaskIntentStatus.YIELDED,
            TaskIntentStatus.NEGATIVE,
            TaskIntentStatus.FAILED,
            TaskIntentStatus.CANCELLED,
        }


class TaskIntentEdge(V3Model):
    run_id: str = Field(min_length=1, max_length=240)
    intent_id: str = Field(min_length=1, max_length=160)
    depends_on_intent_id: str = Field(min_length=1, max_length=160)
    dependency_kind: Literal["requires"] = "requires"
    row_version: int = Field(default=1, ge=0)
    created_sequence: int = Field(default=0, ge=0)
    updated_sequence: int = Field(default=0, ge=0)


class TaskHint(V3Model):
    run_id: str = Field(min_length=1, max_length=240)
    hint_id: str = Field(min_length=1, max_length=160)
    source: str = Field(min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=4000)
    scope: Literal["run", "intent", "target"] = "run"
    intent_id: str = Field(default="", max_length=160)
    target_generation: int = Field(default=1, ge=1)
    kind: TaskHintKind = TaskHintKind.HINT
    consumes_budget: bool = False
    drained_at: datetime | None = None
    row_version: int = Field(default=1, ge=0)
    created_sequence: int = Field(default=0, ge=0)
    updated_sequence: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=utc_now)


class TaskLease(V3Model):
    run_id: str = Field(min_length=1, max_length=240)
    lease_id: str = Field(min_length=1, max_length=160)
    intent_id: str = Field(min_length=1, max_length=160)
    worker_instance_id: str = Field(min_length=1, max_length=160)
    attempt: int = Field(ge=1)
    fencing_token: int = Field(ge=1)
    effect_class: TaskEffectClass = TaskEffectClass.UNKNOWN
    target: str = Field(default="", max_length=4000)
    target_generation: int = Field(default=1, ge=1)
    status: TaskLeaseStatus = TaskLeaseStatus.ACTIVE
    acquired_at: datetime = Field(default_factory=utc_now)
    heartbeat_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime
    reserved_budget: TaskBudget = Field(default_factory=TaskBudget)
    reconciled_usage: TaskBudget = Field(default_factory=TaskBudget)
    reservation_status: TaskReservationStatus = TaskReservationStatus.NONE
    row_version: int = Field(default=1, ge=0)
    created_sequence: int = Field(default=0, ge=0)
    updated_sequence: int = Field(default=0, ge=0)

    @property
    def effective_effect_class(self) -> TaskEffectClass:
        return self.effect_class.effective

    @property
    def is_active(self) -> bool:
        return self.status is TaskLeaseStatus.ACTIVE


class TaskWorkerTrace(V3Model):
    run_id: str = Field(min_length=1, max_length=240)
    trace_id: str = Field(min_length=1, max_length=160)
    intent_id: str = Field(min_length=1, max_length=160)
    worker_instance_id: str = Field(min_length=1, max_length=160)
    lease_id: str = Field(min_length=1, max_length=160)
    fencing_token: int = Field(ge=1)
    target_generation: int = Field(default=1, ge=1)
    summary: str = Field(min_length=1, max_length=4000)
    trace_sha256: str = Field(min_length=64, max_length=64)
    tool_calls: int = Field(default=0, ge=0)
    model_calls: int = Field(default=0, ge=0)
    usage: TaskBudget = Field(default_factory=TaskBudget)
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    unresolved_questions: tuple[str, ...] = Field(default_factory=tuple)
    row_version: int = Field(default=1, ge=0)
    created_sequence: int = Field(default=0, ge=0)
    updated_sequence: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_trace_hash(self) -> TaskWorkerTrace:
        try:
            int(self.trace_sha256, 16)
        except ValueError as exc:
            raise ValueError("trace_sha256 must be hexadecimal") from exc
        return self


class TaskBoardSnapshot(V3Model):
    run_id: str = Field(min_length=1, max_length=240)
    task_solving_enabled: bool = False
    target_generations: dict[str, int] = Field(default_factory=dict)
    goals: tuple[TaskGoal, ...] = Field(default_factory=tuple)
    facts: tuple[TaskFact, ...] = Field(default_factory=tuple)
    intents: tuple[TaskIntent, ...] = Field(default_factory=tuple)
    edges: tuple[TaskIntentEdge, ...] = Field(default_factory=tuple)
    hints: tuple[TaskHint, ...] = Field(default_factory=tuple)
    leases: tuple[TaskLease, ...] = Field(default_factory=tuple)
    worker_traces: tuple[TaskWorkerTrace, ...] = Field(default_factory=tuple)


class TaskBoardMetrics(V3Model):
    schema_version: Literal[TASK_BOARD_METRICS_SCHEMA_VERSION] = (
        TASK_BOARD_METRICS_SCHEMA_VERSION
    )
    run_id: str = Field(min_length=1, max_length=240)
    task_solving_enabled: bool = False
    goal_count: int = Field(default=0, ge=0)
    fact_count: int = Field(default=0, ge=0)
    facts_by_trust: dict[str, int] = Field(default_factory=dict)
    intent_count: int = Field(default=0, ge=0)
    intents_by_status: dict[str, int] = Field(default_factory=dict)
    active_lease_count: int = Field(default=0, ge=0)
    expired_lease_count: int = Field(default=0, ge=0)
    revoked_lease_count: int = Field(default=0, ge=0)
    unreconciled_reservation_count: int = Field(default=0, ge=0)
    reserved_cost_usd: float = Field(default=0.0, ge=0.0)
    reserved_total_tokens: int = Field(default=0, ge=0)
    reserved_uncached_tokens: int = Field(default=0, ge=0)
    reserved_tool_calls: int = Field(default=0, ge=0)
    pending_hint_count: int = Field(default=0, ge=0)
    worker_trace_count: int = Field(default=0, ge=0)


class TaskBoardApplyResult(V3Model):
    mutation_id: str = Field(min_length=1, max_length=160)
    already_applied: bool = False
    events: tuple[Any, ...] = Field(default_factory=tuple)


class TaskLeaseWriteback(V3Model):
    intent_id: str = Field(min_length=1, max_length=160)
    lease_id: str = Field(min_length=1, max_length=160)
    worker_instance_id: str = Field(min_length=1, max_length=160)
    fencing_token: int = Field(ge=1)
    target_generation: int = Field(ge=1)


class CreateTaskGoal(V3Model):
    goal_id: str = Field(min_length=1, max_length=160)
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1, max_length=4000)
    scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    acceptance_conditions: tuple[str, ...] = Field(default_factory=tuple)


class SetTaskConstraints(V3Model):
    goal_id: str = Field(min_length=1, max_length=160)
    constraints: tuple[TaskConstraint, ...] = Field(min_length=1)


class AddTaskHint(V3Model):
    hint_id: str = Field(min_length=1, max_length=160)
    source: str = Field(min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=4000)
    scope: Literal["run", "intent", "target"] = "run"
    intent_id: str = Field(default="", max_length=160)
    target_generation: int = Field(default=1, ge=1)
    consumes_budget: bool = False


class QueueTaskSteer(V3Model):
    hint_id: str = Field(min_length=1, max_length=160)
    source: str = Field(min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=4000)
    scope: Literal["run", "intent", "target"] = "run"
    intent_id: str = Field(default="", max_length=160)
    target_generation: int = Field(default=1, ge=1)


class RecordTaskFact(V3Model):
    fact_id: str = Field(min_length=1, max_length=160)
    intent_id: str = Field(default="", max_length=160)
    trust_level: TaskFactTrustLevel
    kind: str = Field(min_length=1, max_length=120)
    summary: str = Field(default="", max_length=4000)
    normalized_value: dict[str, Any] = Field(default_factory=dict)
    target: str = Field(default="", max_length=4000)
    target_generation: int = Field(default=1, ge=1)
    observation_id: str = Field(default="", max_length=240)
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    source_capability: str = Field(default="", max_length=160)
    rule_id: str = Field(default="", max_length=160)
    rule_version: str = Field(default="", max_length=40)
    derived_from_fact_ids: tuple[str, ...] = Field(default_factory=tuple)
    authority_record_id: str = Field(default="", max_length=240)
    reopen_conditions: tuple[str, ...] = Field(default_factory=tuple)
    writeback: TaskLeaseWriteback | None = None


class ProposeTaskIntent(V3Model):
    intent_id: str = Field(min_length=1, max_length=160)
    goal_id: str = Field(min_length=1, max_length=160)
    title: str = Field(min_length=1, max_length=300)
    hypothesis: str = Field(min_length=1, max_length=4000)
    target: str = Field(default="", max_length=4000)
    target_generation: int = Field(default=1, ge=1)
    effect_class: TaskEffectClass = TaskEffectClass.UNKNOWN
    prerequisites: tuple[str, ...] = Field(default_factory=tuple)
    depends_on_intent_ids: tuple[str, ...] = Field(default_factory=tuple)
    requested_budget: TaskBudget = Field(default_factory=TaskBudget)
    priority: int = 0


class LeaseTaskIntent(V3Model):
    intent_id: str = Field(min_length=1, max_length=160)
    worker_instance_id: str = Field(min_length=1, max_length=160)
    ttl_seconds: int | None = Field(default=None, ge=1, le=86400)
    budget_grant: TaskBudget | None = None
    operator_budget_extension: bool = False


class RecordTaskWorkerTrace(V3Model):
    trace_id: str = Field(min_length=1, max_length=160)
    writeback: TaskLeaseWriteback
    summary: str = Field(min_length=1, max_length=4000)
    trace_sha256: str = Field(min_length=64, max_length=64)
    tool_calls: int = Field(default=0, ge=0)
    model_calls: int = Field(default=0, ge=0)
    usage: TaskBudget = Field(default_factory=TaskBudget)
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    unresolved_questions: tuple[str, ...] = Field(default_factory=tuple)


class YieldTaskIntent(V3Model):
    writeback: TaskLeaseWriteback
    summary: str = Field(min_length=1, max_length=4000)
    reconciled_usage: TaskBudget | None = None
    unresolved_questions: tuple[str, ...] = Field(default_factory=tuple)


class NegativeTaskIntent(V3Model):
    writeback: TaskLeaseWriteback
    summary: str = Field(min_length=1, max_length=4000)
    reconciled_usage: TaskBudget | None = None
    unresolved_questions: tuple[str, ...] = Field(default_factory=tuple)


class FailTaskIntent(V3Model):
    writeback: TaskLeaseWriteback
    summary: str = Field(min_length=1, max_length=4000)
    reconciled_usage: TaskBudget | None = None
    unresolved_questions: tuple[str, ...] = Field(default_factory=tuple)


class CancelTaskIntent(V3Model):
    intent_id: str = Field(min_length=1, max_length=160)
    reason: str = Field(min_length=1, max_length=1000)
    reconciled_usage_by_lease: dict[str, TaskBudget] = Field(default_factory=dict)


class RevokeTaskLease(V3Model):
    lease_id: str = Field(min_length=1, max_length=160)
    reason: str = Field(min_length=1, max_length=1000)
    reconciled_usage: TaskBudget | None = None


class ReconcileTaskLeaseBudget(V3Model):
    lease_id: str = Field(min_length=1, max_length=160)
    reconciled_usage: TaskBudget


class ExpireTaskLeases(V3Model):
    recovery_id: str = Field(min_length=1, max_length=160)
    force: bool = False
    reconciled_usage_by_lease: dict[str, TaskBudget] = Field(default_factory=dict)


class ReconcileTargetGeneration(V3Model):
    target: str = Field(max_length=4000)
    reconciled_usage_by_lease: dict[str, TaskBudget] = Field(default_factory=dict)


TaskBoardCommand = (
    CreateTaskGoal
    | SetTaskConstraints
    | AddTaskHint
    | QueueTaskSteer
    | RecordTaskFact
    | ProposeTaskIntent
    | LeaseTaskIntent
    | RecordTaskWorkerTrace
    | YieldTaskIntent
    | NegativeTaskIntent
    | FailTaskIntent
    | CancelTaskIntent
    | RevokeTaskLease
    | ReconcileTaskLeaseBudget
    | ExpireTaskLeases
    | ReconcileTargetGeneration
)


__all__ = [
    "TASK_SOLVING_SCHEMA_VERSION",
    "TASK_BOARD_EVENT_SCHEMA_VERSION",
    "TASK_BOARD_METRICS_SCHEMA_VERSION",
    "TaskSolvingConfig",
    "parse_task_solving_config",
    "TaskBudget",
    "TaskGoalStatus",
    "TaskFactTrustLevel",
    "TaskIntentStatus",
    "TaskEffectClass",
    "TaskLeaseStatus",
    "TaskReservationStatus",
    "TaskHintKind",
    "TaskConstraint",
    "TaskGoal",
    "TaskFact",
    "TaskIntent",
    "TaskIntentEdge",
    "TaskHint",
    "TaskLease",
    "TaskWorkerTrace",
    "TaskBoardSnapshot",
    "TaskBoardMetrics",
    "TaskBoardApplyResult",
    "TaskLeaseWriteback",
    "CreateTaskGoal",
    "SetTaskConstraints",
    "AddTaskHint",
    "QueueTaskSteer",
    "RecordTaskFact",
    "ProposeTaskIntent",
    "LeaseTaskIntent",
    "RecordTaskWorkerTrace",
    "YieldTaskIntent",
    "NegativeTaskIntent",
    "FailTaskIntent",
    "CancelTaskIntent",
    "RevokeTaskLease",
    "ReconcileTaskLeaseBudget",
    "ExpireTaskLeases",
    "ReconcileTargetGeneration",
    "TaskBoardCommand",
    "task_fact_fingerprint",
]
