from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from netsec_runtime_v3_contracts import (
    EvaluatorFeedback,
    Observation,
    RunStatus,
    TaskBudget,
    TaskEffectClass,
    TaskIntent,
    TaskLease,
    TerminationReason,
)


@dataclass(frozen=True)
class PlannedTaskIntent:
    intent_id: str
    title: str
    hypothesis: str
    effect_class: TaskEffectClass
    priority: int
    depends_on_intent_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class LeasedTaskIntent:
    intent: TaskIntent
    lease: TaskLease
    grant: TaskBudget
    worker_instance_id: str
    max_steps: int


@dataclass(frozen=True)
class WorkerExecutionResult:
    leased: LeasedTaskIntent
    status: RunStatus
    reason: TerminationReason
    step: int
    observations: tuple[Observation, ...]
    answer: str = ""
    error: str = ""
    usage: TaskBudget = field(default_factory=TaskBudget)
    elapsed_wall_seconds: int = 0
    latest_evaluator: EvaluatorFeedback | None = None


@dataclass(frozen=True)
class TaskSolvingOutcome:
    status: RunStatus
    reason: TerminationReason
    step: int
    observations: tuple[Observation, ...] = ()
    answer: str = ""
    latest_evaluator: EvaluatorFeedback | None = None


@dataclass(frozen=True)
class TaskWorkerProjection:
    guidance: tuple[str, ...] = ()
    verified_facts: tuple[str, ...] = ()
    open_requirements: tuple[str, ...] = ()
    artifact_pointers: tuple[dict[str, Any], ...] = field(default_factory=tuple)


__all__ = [
    "PlannedTaskIntent",
    "LeasedTaskIntent",
    "WorkerExecutionResult",
    "TaskSolvingOutcome",
    "TaskWorkerProjection",
]
