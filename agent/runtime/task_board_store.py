from __future__ import annotations

import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from netsec_runtime_v3_contracts import (
    AddTaskHint,
    CancelTaskIntent,
    CreateTaskGoal,
    ExpireTaskLeases,
    FailTaskIntent,
    LeaseTaskIntent,
    NegativeTaskIntent,
    ProposeTaskIntent,
    QueueTaskSteer,
    ReconcileTargetGeneration,
    ReconcileTaskLeaseBudget,
    RecordTaskFact,
    RecordTaskWorkerTrace,
    RevokeTaskLease,
    RunEvent,
    SetTaskConstraints,
    TaskBoardApplyResult,
    TaskBoardCommand,
    TaskLease,
    TaskLeaseWriteback,
    TaskSolvingConfig,
    TaskSpec,
    YieldTaskIntent,
)

from agent.runtime.event_store import (
    RuntimeV3SQLiteStore,
)
from agent.runtime.task_board_authoring import TaskBoardAuthoringMixin
from agent.runtime.task_board_context import TaskBoardContextMixin
from agent.runtime.task_board_errors import (
    StaleTargetGeneration,
    TaskBoardConflict,
    TaskBudgetConflict,
    TaskLeaseConflict,
    TaskSolvingDisabled,
    TaskSolvingError,
    TaskSolvingValidationError,
)
from agent.runtime.task_board_read import TaskBoardReadMixin
from agent.runtime.task_board_recovery import TaskBoardRecoveryMixin
from agent.runtime.task_board_rows import (
    upsert_lease,
)


class TaskBoardStore(
    TaskBoardContextMixin,
    TaskBoardAuthoringMixin,
    TaskBoardRecoveryMixin,
    TaskBoardReadMixin,
):
    """Transactional TaskBoard projection over the Runtime V3 event store."""

    def __init__(
        self,
        event_store: RuntimeV3SQLiteStore,
        *,
        budget_ledger: Any | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.event_store = event_store
        self.budget_ledger = budget_ledger
        self._clock = clock

    def apply(
        self,
        run_id: str,
        command: TaskBoardCommand,
        *,
        actor: str = "platform",
        correlation_id: str = "",
    ) -> TaskBoardApplyResult:
        del correlation_id
        request_sha = self._request_sha(run_id, command)
        new_reservations: list[str] = []
        releases: list[str] = []
        try:
            with self.event_store.transaction() as connection:
                task = self._task_row(connection, run_id)
                config = self._configured(task, required=True)
                assert config is not None
                idempotency_key = self._idempotency_key(
                    connection,
                    run_id,
                    command,
                    request_sha,
                )
                mutation_id = self._mutation_id(idempotency_key)
                existing = self._existing_mutation_event(
                    connection,
                    run_id,
                    idempotency_key,
                )
                if existing is None and isinstance(command, LeaseTaskIntent):
                    existing = self._existing_lease_request(
                        connection,
                        run_id,
                        request_sha,
                    )
                if existing is not None:
                    return self._existing_result(
                        connection,
                        existing,
                        request_sha=request_sha,
                        mutation_id=mutation_id,
                    )
                self._require_non_terminal(connection, run_id)
                events = self._dispatch(
                    connection,
                    run_id=run_id,
                    task=task,
                    config=config,
                    command=command,
                    actor=actor,
                    request_sha=request_sha,
                    mutation_id=mutation_id,
                    idempotency_key=idempotency_key,
                    new_reservations=new_reservations,
                    releases=releases,
                )
            self._release_reservations(releases)
            return TaskBoardApplyResult(
                mutation_id=mutation_id,
                already_applied=False,
                events=tuple(events),
            )
        except Exception:
            self._release_reservations(new_reservations)
            raise

    def _release_reservations(self, lease_ids: list[str]) -> None:
        if self.budget_ledger is None:
            return
        release = getattr(self.budget_ledger, "release_budget_reservation", None)
        if not callable(release):
            return
        for lease_id in lease_ids:
            try:
                release(lease_id)
            except Exception:
                # Reservations are conservative; a failed cleanup cannot undo a
                # committed TaskBoard outcome or mask the original failure.
                continue

    def _dispatch(
        self,
        connection: sqlite3.Connection,
        *,
        run_id: str,
        task: TaskSpec,
        config: TaskSolvingConfig,
        command: TaskBoardCommand,
        actor: str,
        request_sha: str,
        mutation_id: str,
        idempotency_key: str,
        new_reservations: list[str],
        releases: list[str],
    ) -> tuple[RunEvent, ...]:
        if isinstance(command, CreateTaskGoal):
            return self._apply_create_goal(
                connection,
                run_id=run_id,
                task=task,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
            )
        if isinstance(command, SetTaskConstraints):
            return self._apply_set_constraints(
                connection,
                run_id=run_id,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
            )
        if isinstance(command, (AddTaskHint, QueueTaskSteer)):
            return self._apply_hint(
                connection,
                run_id=run_id,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
            )
        if isinstance(command, RecordTaskFact):
            return self._apply_fact(
                connection,
                run_id=run_id,
                task=task,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
            )
        if isinstance(command, ProposeTaskIntent):
            return self._apply_propose_intent(
                connection,
                run_id=run_id,
                task=task,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
            )
        if isinstance(command, LeaseTaskIntent):
            return self._apply_lease_intent(
                connection,
                run_id=run_id,
                task=task,
                config=config,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
                new_reservations=new_reservations,
            )
        if isinstance(command, RecordTaskWorkerTrace):
            return self._apply_worker_trace(
                connection,
                run_id=run_id,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
            )
        if isinstance(
            command,
            (YieldTaskIntent, NegativeTaskIntent, FailTaskIntent),
        ):
            return self._apply_intent_outcome(
                connection,
                run_id=run_id,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
                releases=releases,
            )
        if isinstance(command, CancelTaskIntent):
            return self._apply_cancel_intent(
                connection,
                run_id=run_id,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
                releases=releases,
            )
        if isinstance(command, RevokeTaskLease):
            return self._apply_revoke_lease(
                connection,
                run_id=run_id,
                task=task,
                config=config,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
                releases=releases,
            )
        if isinstance(command, ReconcileTaskLeaseBudget):
            return self._apply_reconcile_lease_budget(
                connection,
                run_id=run_id,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
                releases=releases,
            )
        if isinstance(command, ExpireTaskLeases):
            return self._apply_expire_leases(
                connection,
                run_id=run_id,
                task=task,
                config=config,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
                releases=releases,
            )
        if isinstance(command, ReconcileTargetGeneration):
            return self._apply_reconcile_target(
                connection,
                run_id=run_id,
                task=task,
                config=config,
                command=command,
                actor=actor,
                request_sha=request_sha,
                mutation_id=mutation_id,
                idempotency_key=idempotency_key,
                releases=releases,
            )
        raise TaskSolvingValidationError(
            f"unsupported TaskBoard command: {type(command).__name__}"
        )

    def heartbeat(
        self,
        run_id: str,
        writeback: TaskLeaseWriteback,
        *,
        ttl_seconds: int | None = None,
    ) -> TaskLease:
        with self.event_store.transaction() as connection:
            task = self._task_row(connection, run_id)
            config = self._configured(task, required=True)
            assert config is not None
            lease, intent = self._validate_lease_writeback(
                connection,
                run_id=run_id,
                writeback=writeback,
                task=task,
            )
            del intent
            now = self._now()
            ttl = ttl_seconds or config.lease_ttl_seconds
            sequence_row = connection.execute(
                """
                SELECT COALESCE(MAX(sequence), 0) AS sequence
                FROM runtime_v3_events WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()
            sequence = int(sequence_row["sequence"])
            updated = lease.model_copy(
                update={
                    "heartbeat_at": now,
                    "expires_at": now + timedelta(seconds=ttl),
                    "row_version": lease.row_version + 1,
                    "updated_sequence": sequence,
                }
            )
            upsert_lease(connection, updated, event_sequence=sequence)
            return updated


__all__ = [
    "TaskSolvingError",
    "TaskSolvingDisabled",
    "TaskSolvingValidationError",
    "TaskBoardConflict",
    "TaskLeaseConflict",
    "TaskBudgetConflict",
    "StaleTargetGeneration",
    "TaskBoardStore",
]
