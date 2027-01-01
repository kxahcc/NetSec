from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from netsec_runtime_v3_contracts import (
    TASK_BOARD_EVENT_SCHEMA_VERSION,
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
    RunEventType,
    SetTaskConstraints,
    TaskBoardApplyResult,
    TaskBoardCommand,
    TaskFact,
    TaskGoal,
    TaskIntent,
    TaskLease,
    TaskSolvingConfig,
    TaskSpec,
    YieldTaskIntent,
    parse_task_solving_config,
)
from pydantic import ValidationError

from agent.runtime.event_store import (
    EventStoreError,
    IdempotencyConflict,
)
from agent.runtime.task_board_errors import (
    StaleTargetGeneration,
    TaskBoardConflict,
    TaskLeaseConflict,
    TaskSolvingDisabled,
    TaskSolvingValidationError,
)
from agent.runtime.task_board_helpers import (
    TERMINAL_RUN_STATUSES,
    _canonical_json,
    _sha256,
)
from agent.runtime.task_board_projection import project_task_board_event
from agent.runtime.task_board_rows import (
    row_to_fact,
    row_to_goal,
    row_to_intent,
    row_to_lease,
)


class TaskBoardContextMixin:
    def _now(self) -> datetime:
        value = self._clock() if self._clock is not None else datetime.now(timezone.utc)
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @staticmethod
    def _request_sha(run_id: str, command: TaskBoardCommand) -> str:
        command_type = type(command).__name__
        payload = {
            "run_id": run_id,
            "command_type": command_type,
            "command": command.model_dump(mode="json"),
        }
        return _sha256(_canonical_json(payload))

    @staticmethod
    def _mutation_id(idempotency_key: str) -> str:
        return _sha256(idempotency_key)[:32]

    @staticmethod
    def _task_row(connection: sqlite3.Connection, run_id: str) -> TaskSpec:
        row = connection.execute(
            "SELECT task_json FROM runtime_v3_runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise EventStoreError(f"unknown run: {run_id}")
        return TaskSpec.model_validate_json(row["task_json"])

    @staticmethod
    def _run_status(connection: sqlite3.Connection, run_id: str) -> str:
        row = connection.execute(
            "SELECT status FROM runtime_v3_runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise EventStoreError(f"unknown run: {run_id}")
        return str(row["status"])

    def _require_non_terminal(
        self,
        connection: sqlite3.Connection,
        run_id: str,
    ) -> None:
        status = self._run_status(connection, run_id)
        if status in TERMINAL_RUN_STATUSES:
            raise TaskBoardConflict(f"run {run_id} is terminal: {status}")

    @staticmethod
    def _configured(task: TaskSpec, *, required: bool) -> TaskSolvingConfig | None:
        raw = task.metadata.get("task_solving")
        if raw is None:
            if required:
                raise TaskSolvingDisabled("task_solving is disabled for this run")
            return None
        try:
            config = parse_task_solving_config(raw)
        except (ValidationError, ValueError) as exc:
            raise TaskSolvingValidationError(str(exc)) from exc
        if required and not config.enabled:
            raise TaskSolvingDisabled("task_solving is disabled for this run")
        return config

    @staticmethod
    def _known_targets(task: TaskSpec) -> tuple[str, ...]:
        values: list[str] = []

        def add(raw: object) -> None:
            if isinstance(raw, str):
                value = raw.strip()
                if value and value not in values:
                    values.append(value)

        add(task.target)
        for item in task.resource_scope_targets:
            add(item)
        scope_targets = task.metadata.get("scope_targets")
        if isinstance(scope_targets, (list, tuple)):
            for item in scope_targets:
                add(item)
        handle = task.metadata.get("target_lifecycle_handle")
        if isinstance(handle, Mapping):
            add(handle.get("target"))
        return tuple(values)

    @staticmethod
    def _target_from_event(payload: Mapping[str, Any]) -> tuple[str, int]:
        target = ""
        generation = 1
        handle = payload.get("handle")
        if isinstance(handle, Mapping):
            target = str(handle.get("target") or handle.get("endpoint") or "")
            raw_generation = handle.get("generation")
            if raw_generation is not None:
                try:
                    generation = max(1, int(raw_generation))
                except (TypeError, ValueError):
                    generation = 1
            nested = handle.get("target_lifecycle")
            if isinstance(nested, Mapping):
                target = target or str(
                    nested.get("target") or nested.get("endpoint") or ""
                )
                if nested.get("generation") is not None:
                    try:
                        generation = max(1, int(nested["generation"]))
                    except (TypeError, ValueError):
                        pass
        nested = payload.get("target_lifecycle")
        if isinstance(nested, Mapping):
            target = target or str(nested.get("target") or nested.get("endpoint") or "")
            if nested.get("generation") is not None:
                try:
                    generation = max(1, int(nested["generation"]))
                except (TypeError, ValueError):
                    pass
        target = target or str(payload.get("target") or "")
        if payload.get("generation") is not None:
            try:
                generation = max(generation, int(payload["generation"]))
            except (TypeError, ValueError):
                pass
        return target.strip(), generation

    def _target_generations(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        task: TaskSpec,
    ) -> dict[str, int]:
        known = self._known_targets(task)
        generations = {target: 1 for target in known}
        if not generations:
            generations[""] = 1
        handle = task.metadata.get("target_lifecycle_handle")
        if isinstance(handle, Mapping):
            target = str(handle.get("target") or task.target or "").strip()
            try:
                generation = max(1, int(handle.get("generation") or 1))
            except (TypeError, ValueError):
                generation = 1
            if target:
                generations[target] = max(generations.get(target, 1), generation)
        rows = connection.execute(
            """
            SELECT event_type, payload_json
            FROM runtime_v3_events
            WHERE run_id = ? AND event_type IN (?, ?)
            ORDER BY sequence
            """,
            (
                run_id,
                RunEventType.TARGET_PROVISIONED.value,
                RunEventType.TARGET_DISPOSED.value,
            ),
        ).fetchall()
        for row in rows:
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, Mapping):
                continue
            target, generation = self._target_from_event(payload)
            if not target and len(known) == 1:
                target = known[0]
            if target:
                generations[target] = max(generations.get(target, 1), generation)
        return generations

    def current_target_generation(self, run_id: str, target: str) -> int:
        with self.event_store._lock, self.event_store._connection() as connection:
            task = self._task_row(connection, run_id)
            generations = self._target_generations(connection, run_id, task)
        key = target.strip()
        if not key:
            return 1
        return int(generations.get(key, 1))

    def _validate_scope_targets(
        self,
        task: TaskSpec,
        targets: tuple[str, ...],
    ) -> None:
        known = set(self._known_targets(task))
        for raw in targets:
            target = str(raw).strip()
            if target and target not in known:
                raise TaskBoardConflict(
                    f"target is outside the Run's frozen scope: {target}"
                )

    def _current_generation(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        task: TaskSpec,
        target: str,
    ) -> int:
        key = target.strip()
        if not key:
            return 1
        generations = self._target_generations(connection, run_id, task)
        return int(generations.get(key, 1))

    def _assert_target_generation(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        task: TaskSpec,
        *,
        target: str,
        target_generation: int,
    ) -> None:
        if target and target.strip() not in set(self._known_targets(task)):
            raise TaskBoardConflict(
                f"target is outside the Run's frozen scope: {target}"
            )
        actual = self._current_generation(connection, run_id, task, target)
        if target_generation != actual:
            raise StaleTargetGeneration(
                f"target generation mismatch for {target or '<run>'}: "
                f"expected {actual}, received {target_generation}",
                expected_generation=target_generation,
                actual_generation=actual,
            )

    def _project_event(
        self,
        connection: sqlite3.Connection,
        event: RunEvent,
    ) -> None:
        try:
            project_task_board_event(connection, event)
        except (ValidationError, ValueError, sqlite3.IntegrityError) as exc:
            raise TaskSolvingValidationError(str(exc)) from exc

    def _append_event(
        self,
        connection: sqlite3.Connection,
        *,
        run_id: str,
        event_type: RunEventType,
        payload: Mapping[str, object],
        actor: str,
        correlation_id: str,
        idempotency_key: str,
        request_sha: str,
    ) -> RunEvent:
        event_payload = {
            "schema_version": TASK_BOARD_EVENT_SCHEMA_VERSION,
            "request_sha256": request_sha,
            **payload,
        }
        event = self.event_store.append_task_board_event_in_transaction(
            connection,
            run_id,
            event_type,
            event_payload,
            actor=actor,
            correlation_id=correlation_id,
            idempotency_key=idempotency_key,
        )
        self._project_event(connection, event)
        return event

    def _load_goal(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        goal_id: str,
    ) -> TaskGoal | None:
        row = connection.execute(
            """
            SELECT * FROM runtime_v3_task_goals
            WHERE run_id = ? AND goal_id = ?
            """,
            (run_id, goal_id),
        ).fetchone()
        return row_to_goal(row) if row is not None else None

    def _load_fact(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        fact_id: str,
    ) -> TaskFact | None:
        row = connection.execute(
            """
            SELECT * FROM runtime_v3_task_facts
            WHERE run_id = ? AND fact_id = ?
            """,
            (run_id, fact_id),
        ).fetchone()
        return row_to_fact(row) if row is not None else None

    def _load_intent(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        intent_id: str,
    ) -> TaskIntent | None:
        row = connection.execute(
            """
            SELECT * FROM runtime_v3_task_intents
            WHERE run_id = ? AND intent_id = ?
            """,
            (run_id, intent_id),
        ).fetchone()
        return row_to_intent(row) if row is not None else None

    def _load_lease(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        lease_id: str,
    ) -> TaskLease | None:
        row = connection.execute(
            """
            SELECT * FROM runtime_v3_task_leases
            WHERE run_id = ? AND lease_id = ?
            """,
            (run_id, lease_id),
        ).fetchone()
        return row_to_lease(row) if row is not None else None

    def _active_run_lease_owner(
        self,
        connection: sqlite3.Connection,
        run_id: str,
    ) -> str:
        row = connection.execute(
            """
            SELECT owner_id, revision, expires_at
            FROM runtime_v3_run_leases
            WHERE run_id = ?
            """,
            (run_id,),
        ).fetchone()
        if row is None:
            raise TaskLeaseConflict("intent acquisition requires an active Run lease")
        expires_at = datetime.fromisoformat(row["expires_at"])
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= self._now():
            raise TaskLeaseConflict("the active Run lease has expired")
        return str(row["owner_id"])

    def _idempotency_key(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        command: TaskBoardCommand,
        request_sha: str,
    ) -> str:
        if isinstance(command, CreateTaskGoal):
            return f"task-goal:{run_id}:{command.goal_id}"
        if isinstance(command, SetTaskConstraints):
            return f"task-constraint:{run_id}:{command.goal_id}"
        if isinstance(command, AddTaskHint):
            return f"task-hint:{run_id}:{command.hint_id}"
        if isinstance(command, QueueTaskSteer):
            return f"task-steer:{run_id}:{command.hint_id}"
        if isinstance(command, RecordTaskFact):
            return f"task-fact:{run_id}:{command.fact_id}"
        if isinstance(command, ProposeTaskIntent):
            content_sha = _sha256(
                _canonical_json(
                    command.model_dump(
                        mode="json",
                        exclude={"intent_id"},
                    )
                )
            )
            return f"task-intent:{run_id}:{command.intent_id}:{content_sha}"
        if isinstance(command, LeaseTaskIntent):
            intent = self._load_intent(connection, run_id, command.intent_id)
            attempt = 1 if intent is None else intent.attempts + 1
            return (
                f"task-lease:{command.intent_id}:{attempt}:{command.worker_instance_id}"
            )
        if isinstance(command, RecordTaskWorkerTrace):
            return (
                f"task-trace:{command.writeback.intent_id}:"
                f"{command.writeback.worker_instance_id}:{command.trace_sha256}"
            )
        if isinstance(command, YieldTaskIntent):
            return f"task-intent-yielded:{run_id}:{command.writeback.lease_id}"
        if isinstance(command, NegativeTaskIntent):
            return f"task-intent-negative:{run_id}:{command.writeback.lease_id}"
        if isinstance(command, FailTaskIntent):
            return f"task-intent-failed:{run_id}:{command.writeback.lease_id}"
        if isinstance(command, CancelTaskIntent):
            return (
                f"task-intent-cancelled:{run_id}:{command.intent_id}:{request_sha[:16]}"
            )
        if isinstance(command, RevokeTaskLease):
            return f"task-lease-revoked:{run_id}:{command.lease_id}:{request_sha[:16]}"
        if isinstance(command, ReconcileTaskLeaseBudget):
            return f"task-lease-reconciled:{run_id}:{command.lease_id}"
        if isinstance(command, ExpireTaskLeases):
            return f"task-lease-recovery:{run_id}:{command.recovery_id}"
        if isinstance(command, ReconcileTargetGeneration):
            task = self._task_row(connection, run_id)
            generation = self._current_generation(
                connection,
                run_id,
                task,
                command.target,
            )
            return f"task-target-reconciled:{run_id}:{command.target}:{generation}"
        raise TaskSolvingValidationError(
            f"unsupported TaskBoard command: {type(command).__name__}"
        )

    def _existing_mutation_event(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        idempotency_key: str,
    ) -> RunEvent | None:
        return self.event_store.task_board_event_by_idempotency_in_transaction(
            connection,
            run_id,
            idempotency_key,
        )

    def _existing_result(
        self,
        connection: sqlite3.Connection,
        primary: RunEvent,
        *,
        request_sha: str,
        mutation_id: str,
    ) -> TaskBoardApplyResult:
        payload_sha = str(primary.payload.get("request_sha256") or "")
        if payload_sha != request_sha:
            raise IdempotencyConflict(
                f"idempotency key reused with different request: "
                f"{primary.idempotency_key}"
            )
        events = self.event_store.task_board_events_by_correlation_in_transaction(
            connection,
            primary.run_id,
            primary.correlation_id or mutation_id,
        )
        ordered = (primary,) + tuple(
            event for event in events if event.event_id != primary.event_id
        )
        return TaskBoardApplyResult(
            mutation_id=mutation_id,
            already_applied=True,
            events=ordered,
        )

    def _existing_lease_request(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        request_sha: str,
    ) -> RunEvent | None:
        rows = connection.execute(
            """
            SELECT * FROM runtime_v3_events
            WHERE run_id = ? AND event_type = ?
            ORDER BY sequence
            """,
            (
                run_id,
                RunEventType.TASK_INTENT_LEASED.value,
            ),
        ).fetchall()
        for row in rows:
            event = self.event_store._verify_task_board_event_row(row)
            if str(event.payload.get("request_sha256") or "") == request_sha:
                return event
        return None
