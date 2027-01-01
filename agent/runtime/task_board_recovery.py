from __future__ import annotations

import sqlite3
from datetime import datetime

from netsec_runtime_v3_contracts import (
    NegativeTaskIntent,
    RunEventType,
    TaskBudget,
    TaskIntent,
    TaskIntentStatus,
    TaskLease,
    TaskLeaseStatus,
    TaskReservationStatus,
    TaskSolvingConfig,
    YieldTaskIntent,
)

from agent.runtime.task_board_errors import (
    TaskBoardConflict,
    TaskBudgetConflict,
    TaskLeaseConflict,
    TaskSolvingValidationError,
)
from agent.runtime.task_board_helpers import (
    _budget_add,
    _redacted_text,
)
from agent.runtime.task_board_rows import (
    row_to_edge,
    row_to_intent,
)


class TaskBoardRecoveryMixin:
    def _unblock_dependents(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        *,
        completed_intent: TaskIntent,
        now: datetime,
    ) -> list[TaskIntent]:
        edges = [
            row_to_edge(row)
            for row in connection.execute(
                """
                SELECT * FROM runtime_v3_task_intent_edges
                WHERE run_id = ? AND depends_on_intent_id = ?
                ORDER BY intent_id
                """,
                (run_id, completed_intent.intent_id),
            ).fetchall()
        ]
        unblocked: list[TaskIntent] = []
        for edge in edges:
            dependent = self._load_intent(connection, run_id, edge.intent_id)
            if dependent is None or dependent.status is not TaskIntentStatus.BLOCKED:
                continue
            dependency_ids = [
                item.depends_on_intent_id
                for item in (
                    row_to_edge(row)
                    for row in connection.execute(
                        """
                        SELECT * FROM runtime_v3_task_intent_edges
                        WHERE run_id = ? AND intent_id = ?
                        """,
                        (run_id, dependent.intent_id),
                    ).fetchall()
                )
            ]
            dependency_states: list[TaskIntent | None] = []
            for dependency_id in dependency_ids:
                if dependency_id == completed_intent.intent_id:
                    dependency_states.append(completed_intent)
                else:
                    dependency_states.append(
                        self._load_intent(connection, run_id, dependency_id)
                    )
            if dependency_states and all(
                item is not None and item.status is TaskIntentStatus.YIELDED
                for item in dependency_states
            ):
                unblocked.append(
                    dependent.model_copy(
                        update={
                            "status": TaskIntentStatus.PROPOSED,
                            "blocked_reason": "",
                            "row_version": dependent.row_version + 1,
                            "updated_at": now,
                        }
                    )
                )
        return unblocked

    def _apply_intent_outcome(
        self,
        connection,
        *,
        run_id,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
        releases,
    ):
        task = self._task_row(connection, run_id)
        lease, intent = self._validate_lease_writeback(
            connection,
            run_id=run_id,
            writeback=command.writeback,
            task=task,
        )
        has_reservation = lease.reservation_status is TaskReservationStatus.ACTIVE
        if has_reservation and command.reconciled_usage is None:
            raise TaskSolvingValidationError(
                "reserved leases require reconciled usage before a terminal outcome"
            )
        reconciled = command.reconciled_usage or TaskBudget()
        now = self._now()
        if isinstance(command, YieldTaskIntent):
            status = TaskIntentStatus.YIELDED
            event_type = RunEventType.TASK_INTENT_YIELDED
        elif isinstance(command, NegativeTaskIntent):
            status = TaskIntentStatus.NEGATIVE
            event_type = RunEventType.TASK_INTENT_NEGATIVE
        else:
            status = TaskIntentStatus.FAILED
            event_type = RunEventType.TASK_INTENT_FAILED
        updated_lease = lease.model_copy(
            update={
                "status": TaskLeaseStatus.RELEASED,
                "reconciled_usage": reconciled,
                "reservation_status": (
                    TaskReservationStatus.RELEASED
                    if has_reservation
                    else TaskReservationStatus.NONE
                ),
                "row_version": lease.row_version + 1,
            }
        )
        updated_intent = intent.model_copy(
            update={
                "status": status,
                "blocked_reason": "",
                "current_lease_id": "",
                "reconciled_usage": reconciled,
                "row_version": intent.row_version + 1,
                "updated_at": now,
            }
        )
        if has_reservation:
            releases.append(lease.lease_id)
        unblocked = (
            self._unblock_dependents(
                connection,
                run_id,
                completed_intent=updated_intent,
                now=now,
            )
            if status is TaskIntentStatus.YIELDED
            else []
        )
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=event_type,
            payload={
                "intent": updated_intent.model_dump(mode="json"),
                "lease": updated_lease.model_dump(mode="json"),
                "summary": _redacted_text(command.summary),
                "unresolved_questions": [
                    _redacted_text(item) for item in command.unresolved_questions
                ],
                "unblocked_intents": [
                    item.model_dump(mode="json") for item in unblocked
                ],
            },
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)

    @staticmethod
    def _revoked_lease(
        lease: TaskLease,
        *,
        status: TaskLeaseStatus,
        reconciled: TaskBudget | None,
    ) -> TaskLease:
        reservation_status = lease.reservation_status
        if (
            reconciled is not None
            and reservation_status is TaskReservationStatus.ACTIVE
        ):
            reservation_status = TaskReservationStatus.RELEASED
        elif reservation_status is TaskReservationStatus.ACTIVE:
            reservation_status = TaskReservationStatus.UNRECONCILED
        return lease.model_copy(
            update={
                "status": status,
                "reconciled_usage": reconciled or lease.reconciled_usage,
                "reservation_status": reservation_status,
                "row_version": lease.row_version + 1,
            }
        )

    def _next_intent_after_release(
        self,
        intent: TaskIntent,
        *,
        config: TaskSolvingConfig,
        target_is_stale: bool,
        now: datetime,
    ) -> TaskIntent:
        if target_is_stale:
            status = TaskIntentStatus.BLOCKED
            reason = "target_generation_changed"
        elif intent.attempts < config.max_attempts_per_intent:
            status = TaskIntentStatus.PROPOSED
            reason = ""
        else:
            status = TaskIntentStatus.FAILED
            reason = "lease_released_attempts_exhausted"
        return intent.model_copy(
            update={
                "status": status,
                "blocked_reason": reason,
                "current_lease_id": "",
                "row_version": intent.row_version + 1,
                "updated_at": now,
            }
        )

    def _apply_cancel_intent(
        self,
        connection,
        *,
        run_id,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
        releases,
    ):
        if actor not in {"operator", "dispatcher", "platform"}:
            raise TaskBoardConflict("this actor cannot cancel a TaskBoard intent")
        intent = self._load_intent(connection, run_id, command.intent_id)
        if intent is None:
            raise TaskBoardConflict(f"unknown intent: {command.intent_id}")
        if intent.is_terminal:
            raise TaskBoardConflict(f"intent is already terminal: {intent.intent_id}")
        active_leases = [
            lease
            for lease in self._active_leases(connection, run_id)
            if lease.intent_id == intent.intent_id
        ]
        revoked: list[TaskLease] = []
        reconciled_total = TaskBudget()
        for lease in active_leases:
            reconciled = command.reconciled_usage_by_lease.get(lease.lease_id)
            if (
                lease.reservation_status is TaskReservationStatus.ACTIVE
                and reconciled is None
            ):
                raise TaskSolvingValidationError(
                    "cancel requires reconciled usage for reserved leases"
                )
            if reconciled is not None:
                reconciled_total = _budget_add(reconciled_total, reconciled)
                if lease.reservation_status is TaskReservationStatus.ACTIVE:
                    releases.append(lease.lease_id)
            revoked.append(
                self._revoked_lease(
                    lease,
                    status=TaskLeaseStatus.REVOKED,
                    reconciled=reconciled,
                )
            )
        now = self._now()
        updated_intent = intent.model_copy(
            update={
                "status": TaskIntentStatus.CANCELLED,
                "blocked_reason": _redacted_text(command.reason),
                "current_lease_id": "",
                "reconciled_usage": reconciled_total,
                "row_version": intent.row_version + 1,
                "updated_at": now,
            }
        )
        events = [
            self._append_event(
                connection,
                run_id=run_id,
                event_type=RunEventType.TASK_INTENT_CANCELLED,
                payload={
                    "intent": updated_intent.model_dump(mode="json"),
                    "reason": _redacted_text(command.reason),
                },
                actor=actor,
                correlation_id=mutation_id,
                idempotency_key=idempotency_key,
                request_sha=request_sha,
            )
        ]
        for lease in revoked:
            events.append(
                self._append_event(
                    connection,
                    run_id=run_id,
                    event_type=RunEventType.TASK_LEASE_REVOKED,
                    payload={
                        "lease": lease.model_dump(mode="json"),
                        "intent": updated_intent.model_dump(mode="json"),
                        "reason": _redacted_text(command.reason),
                    },
                    actor=actor,
                    correlation_id=mutation_id,
                    idempotency_key=(
                        f"task-lease-revoked:{run_id}:{lease.lease_id}:"
                        f"cancel:{mutation_id}"
                    ),
                    request_sha=request_sha,
                )
            )
        return tuple(events)

    def _apply_revoke_lease(
        self,
        connection,
        *,
        run_id,
        task,
        config,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
        releases,
    ):
        if actor not in {"operator", "platform"}:
            raise TaskBoardConflict("only operator or platform may revoke a lease")
        lease = self._load_lease(connection, run_id, command.lease_id)
        if lease is None:
            raise TaskLeaseConflict(f"unknown lease: {command.lease_id}")
        if lease.status is not TaskLeaseStatus.ACTIVE:
            raise TaskLeaseConflict(
                f"only an active lease can be revoked: {lease.status.value}"
            )
        if (
            lease.reservation_status is TaskReservationStatus.ACTIVE
            and command.reconciled_usage is None
        ):
            raise TaskSolvingValidationError(
                "reserved lease requires reconciled usage before revocation"
            )
        intent = self._load_intent(connection, run_id, lease.intent_id)
        if intent is None:
            raise TaskLeaseConflict(f"unknown intent for lease: {lease.intent_id}")
        if lease.reservation_status is TaskReservationStatus.ACTIVE:
            releases.append(lease.lease_id)
        revoked = self._revoked_lease(
            lease,
            status=TaskLeaseStatus.REVOKED,
            reconciled=command.reconciled_usage,
        )
        current_generation = self._current_generation(
            connection,
            run_id,
            task,
            lease.target,
        )
        updated_intent = self._next_intent_after_release(
            intent,
            config=config,
            target_is_stale=lease.target_generation != current_generation,
            now=self._now(),
        )
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=RunEventType.TASK_LEASE_REVOKED,
            payload={
                "lease": revoked.model_dump(mode="json"),
                "intent": updated_intent.model_dump(mode="json"),
                "reason": _redacted_text(command.reason),
            },
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)

    def _apply_reconcile_lease_budget(
        self,
        connection,
        *,
        run_id,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
        releases,
    ):
        if actor not in {"platform", "operator"}:
            raise TaskBudgetConflict(
                "only platform or operator may reconcile an orphaned reservation"
            )
        lease = self._load_lease(connection, run_id, command.lease_id)
        if lease is None:
            raise TaskLeaseConflict(f"unknown lease: {command.lease_id}")
        if lease.reservation_status is not TaskReservationStatus.UNRECONCILED:
            raise TaskBudgetConflict(
                "lease reservation is not waiting for reconciliation"
            )
        updated = lease.model_copy(
            update={
                "reconciled_usage": command.reconciled_usage,
                "reservation_status": TaskReservationStatus.RELEASED,
                "row_version": lease.row_version + 1,
            }
        )
        releases.append(lease.lease_id)
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=RunEventType.TASK_LEASE_RECONCILED,
            payload={"lease": updated.model_dump(mode="json")},
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)

    def _apply_expire_leases(
        self,
        connection,
        *,
        run_id,
        task,
        config,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
        releases,
    ):
        if actor not in {"dispatcher", "operator", "platform"}:
            raise TaskBoardConflict("this actor cannot recover TaskBoard leases")
        now = self._now()
        candidates = [
            lease
            for lease in self._active_leases(connection, run_id)
            if command.force or lease.expires_at <= now
        ]
        primary = self._append_event(
            connection,
            run_id=run_id,
            event_type=RunEventType.TASK_LEASE_RECOVERY,
            payload={
                "recovery_id": command.recovery_id,
                "force": command.force,
                "expired_lease_ids": [lease.lease_id for lease in candidates],
            },
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        events = [primary]
        for lease in candidates:
            intent = self._load_intent(connection, run_id, lease.intent_id)
            if intent is None:
                raise TaskLeaseConflict(f"unknown intent for lease: {lease.intent_id}")
            reconciled = command.reconciled_usage_by_lease.get(lease.lease_id)
            if (
                lease.reservation_status is TaskReservationStatus.ACTIVE
                and reconciled is not None
            ):
                releases.append(lease.lease_id)
            expired = self._revoked_lease(
                lease,
                status=TaskLeaseStatus.EXPIRED,
                reconciled=reconciled,
            )
            current_generation = self._current_generation(
                connection,
                run_id,
                task,
                lease.target,
            )
            updated_intent = self._next_intent_after_release(
                intent,
                config=config,
                target_is_stale=(lease.target_generation != current_generation),
                now=now,
            )
            events.append(
                self._append_event(
                    connection,
                    run_id=run_id,
                    event_type=RunEventType.TASK_LEASE_EXPIRED,
                    payload={
                        "lease": expired.model_dump(mode="json"),
                        "intent": updated_intent.model_dump(mode="json"),
                        "reason": (
                            "process restart recovery"
                            if command.force
                            else "lease ttl expired"
                        ),
                    },
                    actor=actor,
                    correlation_id=mutation_id,
                    idempotency_key=(
                        f"task-lease-expired:{run_id}:{lease.lease_id}:"
                        f"{lease.fencing_token}"
                    ),
                    request_sha=request_sha,
                )
            )
        return tuple(events)

    def _apply_reconcile_target(
        self,
        connection,
        *,
        run_id,
        task,
        config,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
        releases,
    ):
        if actor not in {"dispatcher", "operator", "platform"}:
            raise TaskBoardConflict("this actor cannot reconcile a target generation")
        target = command.target.strip()
        if target and target not in set(self._known_targets(task)):
            raise TaskBoardConflict(
                f"target is outside the Run's frozen scope: {target}"
            )
        current_generation = self._current_generation(
            connection,
            run_id,
            task,
            target,
        )
        stale_rows = connection.execute(
            """
            SELECT fact_id FROM runtime_v3_task_facts
            WHERE run_id = ? AND target = ? AND target_generation <> ?
              AND stale = 0
            ORDER BY created_sequence, fact_id
            """,
            (run_id, target, current_generation),
        ).fetchall()
        stale_fact_ids = tuple(str(row["fact_id"]) for row in stale_rows)
        active_on_target = [
            lease
            for lease in self._active_leases(connection, run_id)
            if lease.target == target and lease.target_generation != current_generation
        ]
        now = self._now()
        blocked_intents: dict[str, TaskIntent] = {}
        intent_rows = connection.execute(
            """
            SELECT * FROM runtime_v3_task_intents
            WHERE run_id = ? AND target = ? AND target_generation <> ?
            ORDER BY created_sequence, intent_id
            """,
            (run_id, target, current_generation),
        ).fetchall()
        for row in intent_rows:
            intent = row_to_intent(row)
            if not intent.is_terminal:
                blocked_intents[intent.intent_id] = intent.model_copy(
                    update={
                        "status": TaskIntentStatus.BLOCKED,
                        "blocked_reason": "target_generation_changed",
                        "row_version": intent.row_version + 1,
                        "updated_at": now,
                    }
                )
        for lease in active_on_target:
            intent = self._load_intent(connection, run_id, lease.intent_id)
            if intent is None:
                continue
            blocked_intents[intent.intent_id] = intent.model_copy(
                update={
                    "status": TaskIntentStatus.BLOCKED,
                    "blocked_reason": "target_generation_changed",
                    "current_lease_id": "",
                    "row_version": intent.row_version + 1,
                    "updated_at": now,
                }
            )
        primary = self._append_event(
            connection,
            run_id=run_id,
            event_type=RunEventType.TASK_TARGET_RECONCILED,
            payload={
                "target": target,
                "target_generation": current_generation,
                "stale_fact_ids": list(stale_fact_ids),
                "blocked_intents": [
                    intent.model_dump(mode="json")
                    for intent in blocked_intents.values()
                ],
            },
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        events = [primary]
        for lease in active_on_target:
            reconciled = command.reconciled_usage_by_lease.get(lease.lease_id)
            if (
                lease.reservation_status is TaskReservationStatus.ACTIVE
                and reconciled is not None
            ):
                releases.append(lease.lease_id)
            revoked = self._revoked_lease(
                lease,
                status=TaskLeaseStatus.REVOKED,
                reconciled=reconciled,
            )
            updated_intent = blocked_intents.get(lease.intent_id)
            events.append(
                self._append_event(
                    connection,
                    run_id=run_id,
                    event_type=RunEventType.TASK_LEASE_REVOKED,
                    payload={
                        "lease": revoked.model_dump(mode="json"),
                        "intent": (
                            updated_intent.model_dump(mode="json")
                            if updated_intent is not None
                            else None
                        ),
                        "reason": "target_generation_changed",
                    },
                    actor=actor,
                    correlation_id=mutation_id,
                    idempotency_key=(
                        f"task-lease-revoked:{run_id}:{lease.lease_id}:"
                        f"target-generation:{current_generation}"
                    ),
                    request_sha=request_sha,
                )
            )
        return tuple(events)
