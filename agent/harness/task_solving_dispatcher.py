from __future__ import annotations

import hashlib
from dataclasses import dataclass

from netsec_runtime_v3_contracts import (
    LeaseTaskIntent,
    TaskBoardSnapshot,
    TaskEffectClass,
    TaskIntent,
    TaskIntentStatus,
    TaskLease,
)

from agent.harness.task_solving_budget import TaskSolvingBudget
from agent.harness.task_solving_models import LeasedTaskIntent
from agent.runtime.task_board_errors import (
    TaskBudgetConflict,
    TaskLeaseConflict,
)


@dataclass(frozen=True)
class DispatchOutcome:
    leased: tuple[LeasedTaskIntent, ...] = ()
    failures: tuple[str, ...] = ()
    budget_denied: bool = False


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class TaskDispatcher:
    """Deterministic fair dispatcher with single-worker fast path."""

    def __init__(
        self,
        *,
        board,
        budget: TaskSolvingBudget,
        config,
        run_id: str,
    ) -> None:
        self.board = board
        self.budget = budget
        self.config = config
        self.run_id = run_id

    @staticmethod
    def ready_intents(snapshot: TaskBoardSnapshot) -> tuple[TaskIntent, ...]:
        return tuple(
            sorted(
                (
                    intent
                    for intent in snapshot.intents
                    if intent.status is TaskIntentStatus.PROPOSED
                ),
                key=lambda intent: (
                    -intent.priority,
                    intent.created_sequence,
                    intent.intent_id,
                ),
            )
        )

    def _single_worker_fast_path(
        self,
        ready: tuple[TaskIntent, ...],
    ) -> bool:
        read_ready = [
            intent
            for intent in ready
            if intent.effective_effect_class is TaskEffectClass.READ_ONLY
        ]
        if len(read_ready) < 2:
            return True
        return self.budget.below_single_worker_threshold()

    def _candidates(
        self,
        ready: tuple[TaskIntent, ...],
        *,
        remaining_steps: int,
    ) -> tuple[TaskIntent, ...]:
        if not ready or remaining_steps <= 0:
            return ()
        concurrency = min(
            self.config.max_workers_per_task,
            self.config.effective_max_total_workers,
            remaining_steps,
            len(ready),
        )
        if self._single_worker_fast_path(ready):
            concurrency = 1
        first = ready[0]
        if first.effective_effect_class is not TaskEffectClass.READ_ONLY:
            return (first,)
        selected: list[TaskIntent] = []
        for intent in ready:
            if intent.effective_effect_class is not TaskEffectClass.READ_ONLY:
                break
            selected.append(intent)
            if len(selected) >= concurrency:
                break
        return tuple(selected)

    def _worker_instance_id(self, intent: TaskIntent) -> str:
        digest = _sha256(f"{self.run_id}|{intent.intent_id}|{intent.attempts + 1}")[:24]
        return f"ts-worker-{digest}"

    def dispatch(
        self,
        snapshot: TaskBoardSnapshot,
        *,
        remaining_steps: int,
    ) -> DispatchOutcome:
        ready = self.ready_intents(snapshot)
        candidates = self._candidates(
            ready,
            remaining_steps=remaining_steps,
        )
        if not candidates:
            return DispatchOutcome()
        leased: list[LeasedTaskIntent] = []
        failures: list[str] = []
        budget_denied = False
        remaining_ready = len(ready)
        for intent in candidates:
            grant = self.budget.grant_for_intent(
                intent,
                remaining_count=max(1, remaining_ready),
            )
            worker_instance_id = self._worker_instance_id(intent)
            try:
                result = self.board.apply(
                    self.run_id,
                    LeaseTaskIntent(
                        intent_id=intent.intent_id,
                        worker_instance_id=worker_instance_id,
                        ttl_seconds=self.config.lease_ttl_seconds,
                        budget_grant=grant,
                    ),
                    actor="dispatcher",
                )
            except (TaskLeaseConflict, TaskBudgetConflict) as exc:
                failures.append(f"{intent.intent_id}: {exc}")
                if isinstance(exc, TaskBudgetConflict):
                    budget_denied = True
                    remaining_ready = max(1, remaining_ready - 1)
                    continue
                continue
            lease = TaskLease.model_validate(result.events[-1].payload["lease"])
            leased_intent = TaskIntent.model_validate(
                result.events[-1].payload["intent"]
            )
            self.budget.register_worker(
                worker_instance_id,
                lease.reserved_budget,
            )
            per_worker_steps = max(
                1,
                min(
                    self.config.max_worker_steps,
                    remaining_steps // max(1, len(candidates)),
                ),
            )
            leased.append(
                LeasedTaskIntent(
                    intent=leased_intent,
                    lease=lease,
                    grant=lease.reserved_budget,
                    worker_instance_id=worker_instance_id,
                    max_steps=per_worker_steps,
                )
            )
            remaining_ready = max(1, remaining_ready - 1)
        return DispatchOutcome(
            leased=tuple(leased),
            failures=tuple(failures),
            budget_denied=budget_denied,
        )


__all__ = ["DispatchOutcome", "TaskDispatcher"]
