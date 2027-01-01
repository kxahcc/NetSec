from __future__ import annotations

from netsec_runtime_v3_contracts import (
    TaskBoardMetrics,
    TaskBoardSnapshot,
    TaskFactTrustLevel,
    TaskIntentStatus,
    TaskLeaseStatus,
    TaskReservationStatus,
)

from agent.runtime.task_board_rows import (
    row_to_edge,
    row_to_fact,
    row_to_goal,
    row_to_hint,
    row_to_intent,
    row_to_lease,
    row_to_trace,
)


class TaskBoardReadMixin:
    def task_intent(self, run_id: str, intent_id: str):
        with self.event_store._lock, self.event_store._connection() as connection:
            row = connection.execute(
                """
                SELECT * FROM runtime_v3_task_intents
                WHERE run_id = ? AND intent_id = ?
                """,
                (run_id, intent_id),
            ).fetchone()
        return row_to_intent(row) if row is not None else None

    def task_lease(self, run_id: str, lease_id: str):
        with self.event_store._lock, self.event_store._connection() as connection:
            row = connection.execute(
                """
                SELECT * FROM runtime_v3_task_leases
                WHERE run_id = ? AND lease_id = ?
                """,
                (run_id, lease_id),
            ).fetchone()
        return row_to_lease(row) if row is not None else None

    def snapshot(self, run_id: str) -> TaskBoardSnapshot:
        with self.event_store._lock, self.event_store._connection() as connection:
            connection.execute("BEGIN")
            try:
                task = self._task_row(connection, run_id)
                config = self._configured(task, required=False)
                enabled = bool(config and config.enabled)
                generations = self._target_generations(
                    connection,
                    run_id,
                    task,
                )
                if not enabled:
                    connection.commit()
                    return TaskBoardSnapshot(
                        run_id=run_id,
                        task_solving_enabled=False,
                        target_generations=generations,
                    )
                goals = tuple(
                    row_to_goal(row)
                    for row in connection.execute(
                        """
                        SELECT * FROM runtime_v3_task_goals
                        WHERE run_id = ?
                        ORDER BY created_sequence, goal_id
                        """,
                        (run_id,),
                    ).fetchall()
                )
                facts = tuple(
                    row_to_fact(row)
                    for row in connection.execute(
                        """
                        SELECT * FROM runtime_v3_task_facts
                        WHERE run_id = ?
                        ORDER BY created_sequence, fact_id
                        """,
                        (run_id,),
                    ).fetchall()
                )
                intents = tuple(
                    row_to_intent(row)
                    for row in connection.execute(
                        """
                        SELECT * FROM runtime_v3_task_intents
                        WHERE run_id = ?
                        ORDER BY created_sequence, intent_id
                        """,
                        (run_id,),
                    ).fetchall()
                )
                edges = tuple(
                    row_to_edge(row)
                    for row in connection.execute(
                        """
                        SELECT * FROM runtime_v3_task_intent_edges
                        WHERE run_id = ?
                        ORDER BY created_sequence, intent_id,
                                 depends_on_intent_id
                        """,
                        (run_id,),
                    ).fetchall()
                )
                hints = tuple(
                    row_to_hint(row)
                    for row in connection.execute(
                        """
                        SELECT * FROM runtime_v3_task_hints
                        WHERE run_id = ?
                        ORDER BY created_sequence, hint_id
                        """,
                        (run_id,),
                    ).fetchall()
                )
                leases = tuple(
                    row_to_lease(row)
                    for row in connection.execute(
                        """
                        SELECT * FROM runtime_v3_task_leases
                        WHERE run_id = ?
                        ORDER BY created_sequence, lease_id
                        """,
                        (run_id,),
                    ).fetchall()
                )
                traces = tuple(
                    row_to_trace(row)
                    for row in connection.execute(
                        """
                        SELECT * FROM runtime_v3_task_worker_traces
                        WHERE run_id = ?
                        ORDER BY created_sequence, trace_id
                        """,
                        (run_id,),
                    ).fetchall()
                )
                connection.commit()
                return TaskBoardSnapshot(
                    run_id=run_id,
                    task_solving_enabled=True,
                    target_generations=generations,
                    goals=goals,
                    facts=facts,
                    intents=intents,
                    edges=edges,
                    hints=hints,
                    leases=leases,
                    worker_traces=traces,
                )
            except Exception:
                connection.rollback()
                raise

    def metrics(self, run_id: str) -> TaskBoardMetrics:
        snapshot = self.snapshot(run_id)
        facts_by_trust = {
            level.value: sum(fact.trust_level is level for fact in snapshot.facts)
            for level in TaskFactTrustLevel
        }
        intents_by_status = {
            status.value: sum(intent.status is status for intent in snapshot.intents)
            for status in TaskIntentStatus
        }
        reserved_cost = 0.0
        reserved_total_tokens = 0
        reserved_uncached_tokens = 0
        reserved_tool_calls = 0
        for lease in snapshot.leases:
            if lease.reservation_status not in {
                TaskReservationStatus.ACTIVE,
                TaskReservationStatus.UNRECONCILED,
            }:
                continue
            budget = lease.reserved_budget
            reserved_cost += budget.cost_usd
            reserved_total_tokens += budget.total_tokens
            reserved_uncached_tokens += budget.uncached_tokens
            reserved_tool_calls += budget.tool_calls
        return TaskBoardMetrics(
            run_id=run_id,
            task_solving_enabled=snapshot.task_solving_enabled,
            goal_count=len(snapshot.goals),
            fact_count=len(snapshot.facts),
            facts_by_trust=facts_by_trust,
            intent_count=len(snapshot.intents),
            intents_by_status=intents_by_status,
            active_lease_count=sum(
                lease.status is TaskLeaseStatus.ACTIVE for lease in snapshot.leases
            ),
            expired_lease_count=sum(
                lease.status is TaskLeaseStatus.EXPIRED for lease in snapshot.leases
            ),
            revoked_lease_count=sum(
                lease.status is TaskLeaseStatus.REVOKED for lease in snapshot.leases
            ),
            unreconciled_reservation_count=sum(
                lease.reservation_status is TaskReservationStatus.UNRECONCILED
                for lease in snapshot.leases
            ),
            reserved_cost_usd=round(reserved_cost, 9),
            reserved_total_tokens=reserved_total_tokens,
            reserved_uncached_tokens=reserved_uncached_tokens,
            reserved_tool_calls=reserved_tool_calls,
            pending_hint_count=sum(hint.drained_at is None for hint in snapshot.hints),
            worker_trace_count=len(snapshot.worker_traces),
        )

    def rebuild(self, run_id: str) -> TaskBoardSnapshot:
        with self.event_store.transaction() as connection:
            task = self._task_row(connection, run_id)
            config = self._configured(task, required=False)
            if config and config.enabled:
                for table in (
                    "runtime_v3_task_worker_traces",
                    "runtime_v3_task_leases",
                    "runtime_v3_task_hints",
                    "runtime_v3_task_intent_edges",
                    "runtime_v3_task_intents",
                    "runtime_v3_task_facts",
                    "runtime_v3_task_goals",
                ):
                    connection.execute(
                        f"DELETE FROM {table} WHERE run_id = ?",
                        (run_id,),
                    )
                events = self.event_store.events_in_transaction(
                    connection,
                    run_id,
                )
                for event in events:
                    if not event.event_type.value.startswith("task."):
                        continue
                    self._project_event(connection, event)
        return self.snapshot(run_id)
