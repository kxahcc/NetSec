from __future__ import annotations

from agent.runtime.event_store import EventStoreError


class TaskSolvingError(EventStoreError):
    pass


class TaskSolvingDisabled(TaskSolvingError):
    pass


class TaskSolvingValidationError(TaskSolvingError):
    pass


class TaskBoardConflict(TaskSolvingError):
    pass


class TaskLeaseConflict(TaskSolvingError):
    pass


class TaskBudgetConflict(TaskSolvingError):
    pass


class StaleTargetGeneration(TaskBoardConflict):
    def __init__(
        self,
        message: str,
        *,
        expected_generation: int,
        actual_generation: int,
    ) -> None:
        self.expected_generation = expected_generation
        self.actual_generation = actual_generation
        super().__init__(message)


__all__ = [
    "TaskSolvingError",
    "TaskSolvingDisabled",
    "TaskSolvingValidationError",
    "TaskBoardConflict",
    "TaskLeaseConflict",
    "TaskBudgetConflict",
    "StaleTargetGeneration",
]
