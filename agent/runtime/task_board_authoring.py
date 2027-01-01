from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from datetime import timedelta

from netsec_runtime_v3_contracts import (
    LeaseTaskIntent,
    QueueTaskSteer,
    RunEventType,
    RunStatus,
    TaskBudget,
    TaskEffectClass,
    TaskFact,
    TaskFactTrustLevel,
    TaskGoal,
    TaskGoalStatus,
    TaskHint,
    TaskHintKind,
    TaskIntent,
    TaskIntentEdge,
    TaskIntentStatus,
    TaskLease,
    TaskLeaseStatus,
    TaskLeaseWriteback,
    TaskReservationStatus,
    TaskSolvingConfig,
    TaskSpec,
    TaskWorkerTrace,
)
from pydantic import ValidationError

from agent.kernel.execution_budget import ExecutionBudgetReservationError
from agent.runtime.task_board_errors import (
    TaskBoardConflict,
    TaskBudgetConflict,
    TaskLeaseConflict,
    TaskSolvingValidationError,
)
from agent.runtime.task_board_helpers import (
    _budget_zero,
    _redacted_mapping,
    _redacted_text,
    _sha256,
)
from agent.runtime.task_board_rows import (
    row_to_edge,
    row_to_lease,
)


class TaskBoardAuthoringMixin:
    def _apply_create_goal(
        self,
        connection,
        *,
        run_id,
        task,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
    ):
        if actor not in {"planner", "operator", "platform"}:
            raise TaskBoardConflict("this actor cannot create a TaskBoard goal")
        self._validate_scope_targets(task, command.scope_targets)
        now = self._now()
        goal = TaskGoal(
            run_id=run_id,
            goal_id=command.goal_id,
            title=_redacted_text(command.title),
            description=_redacted_text(command.description),
            scope_targets=command.scope_targets,
            acceptance_conditions=command.acceptance_conditions,
            status=TaskGoalStatus.ACTIVE,
            row_version=1,
            created_at=now,
            updated_at=now,
        )
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=RunEventType.TASK_GOAL_CREATED,
            payload={"goal": goal.model_dump(mode="json")},
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)

    def _apply_set_constraints(
        self,
        connection,
        *,
        run_id,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
    ):
        if actor not in {"operator", "platform"}:
            raise TaskBoardConflict("only operator or platform may set constraints")
        goal = self._load_goal(connection, run_id, command.goal_id)
        if goal is None:
            raise TaskBoardConflict(f"unknown goal: {command.goal_id}")
        if goal.constraints_locked and goal.constraints != command.constraints:
            raise TaskBoardConflict("TaskBoard constraints are immutable once set")
        now = self._now()
        updated = goal.model_copy(
            update={
                "constraints": command.constraints,
                "constraints_locked": True,
                "row_version": goal.row_version + 1,
                "updated_at": now,
            }
        )
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=RunEventType.TASK_CONSTRAINT_SET,
            payload={"goal": updated.model_dump(mode="json")},
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)

    def _apply_hint(
        self,
        connection,
        *,
        run_id,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
    ):
        if actor not in {"operator", "planner", "platform"}:
            raise TaskBoardConflict("this actor cannot add TaskBoard guidance")
        now = self._now()
        kind = (
            TaskHintKind.STEER
            if isinstance(command, QueueTaskSteer)
            else TaskHintKind.HINT
        )
        hint = TaskHint(
            run_id=run_id,
            hint_id=command.hint_id,
            source=_redacted_text(command.source),
            message=_redacted_text(command.message),
            scope=command.scope,
            intent_id=command.intent_id,
            target_generation=command.target_generation,
            kind=kind,
            consumes_budget=bool(getattr(command, "consumes_budget", False)),
            created_at=now,
        )
        event_type = (
            RunEventType.TASK_STEER_QUEUED
            if kind is TaskHintKind.STEER
            else RunEventType.TASK_HINT_ADDED
        )
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=event_type,
            payload={"hint": hint.model_dump(mode="json")},
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)

    def _validate_finding_reference(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        finding_id: str,
    ) -> bool:
        rows = connection.execute(
            """
            SELECT event_type, payload_json
            FROM runtime_v3_events
            WHERE run_id = ? AND event_type IN (?, ?)
            ORDER BY sequence DESC
            """,
            (
                run_id,
                RunEventType.VERDICT_RECORDED.value,
                RunEventType.OFFICIAL_RESULT_RECORDED.value,
            ),
        ).fetchall()
        for row in rows:
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, Mapping):
                continue
            verdict = payload.get("verdict")
            if isinstance(verdict, Mapping):
                if (
                    str(verdict.get("status") or "") == "accepted"
                    and str(verdict.get("canonical_finding_id") or "") == finding_id
                ):
                    return True
            finding = payload.get("finding")
            if isinstance(finding, Mapping):
                candidate = str(
                    finding.get("finding_id")
                    or finding.get("canonical_finding_id")
                    or ""
                )
                if candidate == finding_id:
                    return True
        return False

    def _validate_lease_writeback(
        self,
        connection: sqlite3.Connection,
        *,
        run_id: str,
        writeback: TaskLeaseWriteback,
        task: TaskSpec,
    ) -> tuple[TaskLease, TaskIntent]:
        self._require_non_terminal(connection, run_id)
        lease = self._load_lease(connection, run_id, writeback.lease_id)
        if lease is None:
            raise TaskLeaseConflict(f"unknown lease: {writeback.lease_id}")
        intent = self._load_intent(connection, run_id, writeback.intent_id)
        if intent is None:
            raise TaskLeaseConflict(f"unknown intent: {writeback.intent_id}")
        if (
            lease.intent_id != writeback.intent_id
            or lease.worker_instance_id != writeback.worker_instance_id
            or lease.fencing_token != writeback.fencing_token
            or intent.current_lease_id != lease.lease_id
        ):
            raise TaskLeaseConflict("lease identity or fencing token is stale")
        if lease.status is not TaskLeaseStatus.ACTIVE:
            raise TaskLeaseConflict(f"lease is not active: {lease.status.value}")
        if intent.status not in {
            TaskIntentStatus.LEASED,
            TaskIntentStatus.RUNNING,
        }:
            raise TaskLeaseConflict("intent does not hold an active lease")
        if self._now() > lease.expires_at:
            raise TaskLeaseConflict("lease has expired")
        current_generation = self._current_generation(
            connection,
            run_id,
            task,
            lease.target,
        )
        if (
            writeback.target_generation != lease.target_generation
            or lease.target_generation != current_generation
        ):
            raise TaskLeaseConflict("lease target generation is stale")
        return lease, intent

    def _apply_fact(
        self,
        connection,
        *,
        run_id,
        task,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
    ):
        self._assert_target_generation(
            connection,
            run_id,
            task,
            target=command.target,
            target_generation=command.target_generation,
        )
        if command.intent_id:
            if command.writeback is None:
                raise TaskBoardConflict(
                    "worker fact writeback requires a lease writeback guard"
                )
            if command.writeback.intent_id != command.intent_id:
                raise TaskBoardConflict("fact writeback intent does not match guard")
            self._validate_lease_writeback(
                connection,
                run_id=run_id,
                writeback=command.writeback,
                task=task,
            )
        elif command.writeback is not None:
            raise TaskBoardConflict("lease writeback cannot omit intent_id")

        if command.trust_level is TaskFactTrustLevel.DERIVED_FACT:
            for parent_id in command.derived_from_fact_ids:
                parent = self._load_fact(connection, run_id, parent_id)
                if parent is None:
                    raise TaskBoardConflict(f"unknown parent fact: {parent_id}")
                if not parent.unlocks_deterministic_chain:
                    raise TaskBoardConflict(
                        "derived facts require observed or derived parent facts"
                    )
                if (
                    parent.target != command.target
                    or parent.target_generation != command.target_generation
                ):
                    raise TaskBoardConflict(
                        "derived facts require current-generation parent facts"
                    )
        if (
            command.trust_level is TaskFactTrustLevel.NEGATIVE_FACT
            and not command.target
        ):
            raise TaskBoardConflict("negative facts require a target binding")
        if command.trust_level is TaskFactTrustLevel.FINDING:
            if not self._validate_finding_reference(
                connection,
                run_id,
                command.authority_record_id,
            ):
                raise TaskBoardConflict(
                    "finding reference is not backed by an accepted verdict "
                    "or official result"
                )
        now = self._now()
        try:
            fact = TaskFact(
                run_id=run_id,
                fact_id=command.fact_id,
                intent_id=command.intent_id,
                trust_level=command.trust_level,
                kind=command.kind,
                summary=_redacted_text(command.summary),
                normalized_value=_redacted_mapping(command.normalized_value),
                target=command.target,
                target_generation=command.target_generation,
                observation_id=command.observation_id,
                evidence_ids=command.evidence_ids,
                artifact_refs=command.artifact_refs,
                source_capability=command.source_capability,
                rule_id=command.rule_id,
                rule_version=command.rule_version,
                derived_from_fact_ids=command.derived_from_fact_ids,
                authority_record_id=command.authority_record_id,
                reopen_conditions=command.reopen_conditions,
                row_version=1,
                created_at=now,
                updated_at=now,
            )
        except ValidationError as exc:
            raise TaskSolvingValidationError(str(exc)) from exc
        event_type = {
            TaskFactTrustLevel.OBSERVED_FACT: RunEventType.TASK_FACT_OBSERVED,
            TaskFactTrustLevel.DERIVED_FACT: RunEventType.TASK_FACT_DERIVED,
            TaskFactTrustLevel.HYPOTHESIS: RunEventType.TASK_FACT_HYPOTHESIS,
            TaskFactTrustLevel.NEGATIVE_FACT: RunEventType.TASK_FACT_NEGATIVE,
            TaskFactTrustLevel.FINDING: (RunEventType.TASK_FACT_FINDING_REFERENCE),
        }[command.trust_level]
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=event_type,
            payload={"fact": fact.model_dump(mode="json")},
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)

    @staticmethod
    def _dependency_cycle(
        existing: list[TaskIntentEdge],
        new_edges: list[TaskIntentEdge],
    ) -> bool:
        adjacency: dict[str, set[str]] = {}
        for edge in [*existing, *new_edges]:
            adjacency.setdefault(edge.intent_id, set()).add(edge.depends_on_intent_id)
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(node: str) -> bool:
            if node in visiting:
                return True
            if node in visited:
                return False
            visiting.add(node)
            for child in adjacency.get(node, ()):
                if visit(child):
                    return True
            visiting.remove(node)
            visited.add(node)
            return False

        return any(visit(node) for node in tuple(adjacency))

    def _apply_propose_intent(
        self,
        connection,
        *,
        run_id,
        task,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
    ):
        goal = self._load_goal(connection, run_id, command.goal_id)
        if goal is None or goal.status is not TaskGoalStatus.ACTIVE:
            raise TaskBoardConflict(f"unknown or inactive goal: {command.goal_id}")
        if actor not in {"planner", "platform", "operator"}:
            raise TaskBoardConflict("only Planner or platform may propose intents")
        self._assert_target_generation(
            connection,
            run_id,
            task,
            target=command.target,
            target_generation=command.target_generation,
        )
        if command.intent_id in command.depends_on_intent_ids:
            raise TaskBoardConflict("an intent cannot depend on itself")
        dependency_rows = []
        for dependency_id in command.depends_on_intent_ids:
            dependency = self._load_intent(connection, run_id, dependency_id)
            if dependency is None:
                dependency_rows.append((dependency_id, None))
            else:
                dependency_rows.append((dependency_id, dependency))
        existing_edges = [
            row_to_edge(row)
            for row in connection.execute(
                "SELECT * FROM runtime_v3_task_intent_edges WHERE run_id = ?",
                (run_id,),
            ).fetchall()
        ]
        edges = [
            TaskIntentEdge(
                run_id=run_id,
                intent_id=command.intent_id,
                depends_on_intent_id=dependency_id,
            )
            for dependency_id in command.depends_on_intent_ids
        ]
        if self._dependency_cycle(existing_edges, edges):
            raise TaskBoardConflict("intent dependency cycle is not allowed")
        missing = [
            dependency_id
            for dependency_id, dependency in dependency_rows
            if dependency is None
        ]
        pending = [
            dependency_id
            for dependency_id, dependency in dependency_rows
            if dependency is not None
            and dependency.status is not TaskIntentStatus.YIELDED
        ]
        blocked_reason = ""
        status = TaskIntentStatus.PROPOSED
        if missing:
            status = TaskIntentStatus.BLOCKED
            blocked_reason = f"missing_dependency:{missing[0]}"
        elif pending:
            status = TaskIntentStatus.BLOCKED
            blocked_reason = f"dependency_pending:{pending[0]}"
        now = self._now()
        intent = TaskIntent(
            run_id=run_id,
            intent_id=command.intent_id,
            goal_id=command.goal_id,
            title=_redacted_text(command.title),
            hypothesis=_redacted_text(command.hypothesis),
            target=command.target,
            target_generation=command.target_generation,
            effect_class=command.effect_class,
            prerequisites=command.prerequisites,
            depends_on_intent_ids=command.depends_on_intent_ids,
            requested_budget=command.requested_budget,
            priority=command.priority,
            status=status,
            blocked_reason=blocked_reason,
            created_at=now,
            updated_at=now,
        )
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=RunEventType.TASK_INTENT_PROPOSED,
            payload={
                "intent": intent.model_dump(mode="json"),
                "edges": [edge.model_dump(mode="json") for edge in edges],
            },
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)

    def _active_leases(
        self,
        connection: sqlite3.Connection,
        run_id: str,
    ) -> list[TaskLease]:
        rows = connection.execute(
            """
            SELECT * FROM runtime_v3_task_leases
            WHERE run_id = ? AND status = 'active'
            ORDER BY created_sequence, lease_id
            """,
            (run_id,),
        ).fetchall()
        return [row_to_lease(row) for row in rows]

    def _assert_concurrency_safe(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        *,
        config: TaskSolvingConfig,
        intent: TaskIntent,
    ) -> None:
        active = self._active_leases(connection, run_id)
        worker_limit = min(
            config.max_workers_per_task,
            config.effective_max_total_workers,
        )
        if len(active) >= worker_limit:
            raise TaskLeaseConflict("TaskBoard worker concurrency limit reached")
        same_target = [
            lease
            for lease in active
            if lease.target == intent.target
            and lease.target_generation == intent.target_generation
        ]
        requested = intent.effective_effect_class
        if requested is TaskEffectClass.READ_ONLY:
            if any(
                lease.effective_effect_class is not TaskEffectClass.READ_ONLY
                for lease in same_target
            ):
                raise TaskLeaseConflict(
                    "read-only intent cannot overlap a mutating or unknown target lease"
                )
            read_count = sum(
                lease.effective_effect_class is TaskEffectClass.READ_ONLY
                for lease in same_target
            )
            if read_count >= config.max_read_concurrency_per_target:
                raise TaskLeaseConflict("target read concurrency limit reached")
        else:
            if same_target:
                raise TaskLeaseConflict(
                    "mutating or unknown intent requires exclusive target access"
                )

    def _reserve_budget(
        self,
        *,
        run_id: str,
        config: TaskSolvingConfig,
        command: LeaseTaskIntent,
        intent: TaskIntent,
        lease_id: str,
        actor: str,
        new_reservations: list[str],
    ) -> tuple[TaskBudget, TaskReservationStatus]:
        grant = command.budget_grant or intent.requested_budget
        if grant.exceeds_limit(intent.requested_budget):
            raise TaskBudgetConflict(
                "intent budget grant exceeds the intent's requested budget"
            )
        if command.operator_budget_extension and actor != "operator":
            raise TaskBudgetConflict(
                "only an operator may extend the single-intent budget ratio"
            )
        ledger_reserved = not _budget_zero(grant)
        if ledger_reserved and self.budget_ledger is None:
            raise TaskBudgetConflict(
                "budget grant requires the authoritative ExecutionBudgetLedger"
            )
        if ledger_reserved:
            effective = (
                self.budget_ledger.effective_limits(command.worker_instance_id)
                if hasattr(self.budget_ledger, "effective_limits")
                else None
            )
            if effective is not None and not (
                command.operator_budget_extension and actor == "operator"
            ):
                ratio = config.max_single_intent_budget_ratio
                checks = (
                    (grant.cost_usd, effective.max_cost_usd),
                    (grant.total_tokens, effective.max_total_tokens),
                    (grant.uncached_tokens, effective.max_uncached_tokens),
                    (grant.tool_calls, effective.max_tool_calls),
                )
                for actual, limit in checks:
                    if (
                        isinstance(limit, (int, float))
                        and limit > 0
                        and actual > float(limit) * ratio
                    ):
                        raise TaskBudgetConflict(
                            "single-intent budget exceeds the configured task ratio"
                        )
            try:
                self.budget_ledger.reserve_budget(
                    lease_id,
                    command.worker_instance_id,
                    max_cost_usd=grant.cost_usd,
                    max_total_tokens=grant.total_tokens,
                    max_uncached_tokens=grant.uncached_tokens,
                    max_tool_calls=grant.tool_calls,
                )
            except (
                ExecutionBudgetReservationError,
                ValueError,
                TypeError,
            ) as exc:
                raise TaskBudgetConflict(str(exc)) from exc
            new_reservations.append(lease_id)
        return grant, (
            TaskReservationStatus.ACTIVE
            if ledger_reserved
            else TaskReservationStatus.NONE
        )

    def _apply_lease_intent(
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
        new_reservations,
    ):
        if actor not in {"dispatcher", "platform"}:
            raise TaskBoardConflict("only the Dispatcher may acquire an intent lease")
        intent = self._load_intent(connection, run_id, command.intent_id)
        if intent is None:
            raise TaskBoardConflict(f"unknown intent: {command.intent_id}")
        if intent.status is not TaskIntentStatus.PROPOSED:
            raise TaskLeaseConflict(f"intent is not leaseable: {intent.status.value}")
        if self._run_status(connection, run_id) != RunStatus.RUNNING.value:
            raise TaskLeaseConflict("intent acquisition requires a running Run")
        self._active_run_lease_owner(connection, run_id)
        self._assert_target_generation(
            connection,
            run_id,
            task,
            target=intent.target,
            target_generation=intent.target_generation,
        )
        if intent.attempts >= config.max_attempts_per_intent:
            raise TaskLeaseConflict("intent maximum attempts exhausted")
        self._assert_concurrency_safe(
            connection,
            run_id,
            config=config,
            intent=intent,
        )
        now = self._now()
        attempt = intent.attempts + 1
        fencing_token = intent.fencing_token + 1
        lease_id = "lease-" + _sha256(idempotency_key)[:24]
        grant, reservation_status = self._reserve_budget(
            run_id=run_id,
            config=config,
            command=command,
            intent=intent,
            lease_id=lease_id,
            actor=actor,
            new_reservations=new_reservations,
        )
        ttl = command.ttl_seconds or config.lease_ttl_seconds
        lease = TaskLease(
            run_id=run_id,
            lease_id=lease_id,
            intent_id=intent.intent_id,
            worker_instance_id=command.worker_instance_id,
            attempt=attempt,
            fencing_token=fencing_token,
            effect_class=intent.effect_class,
            target=intent.target,
            target_generation=intent.target_generation,
            status=TaskLeaseStatus.ACTIVE,
            acquired_at=now,
            heartbeat_at=now,
            expires_at=now + timedelta(seconds=ttl),
            reserved_budget=grant,
            reconciled_usage=TaskBudget(),
            reservation_status=reservation_status,
            row_version=1,
        )
        updated_intent = intent.model_copy(
            update={
                "status": TaskIntentStatus.LEASED,
                "blocked_reason": "",
                "attempts": attempt,
                "fencing_token": fencing_token,
                "current_lease_id": lease_id,
                "reserved_budget": grant,
                "reconciled_usage": TaskBudget(),
                "row_version": intent.row_version + 1,
                "updated_at": now,
            }
        )
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=RunEventType.TASK_INTENT_LEASED,
            payload={
                "intent": updated_intent.model_dump(mode="json"),
                "lease": lease.model_dump(mode="json"),
            },
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)

    def _apply_worker_trace(
        self,
        connection,
        *,
        run_id,
        command,
        actor,
        request_sha,
        mutation_id,
        idempotency_key,
    ):
        task = self._task_row(connection, run_id)
        lease, intent = self._validate_lease_writeback(
            connection,
            run_id=run_id,
            writeback=command.writeback,
            task=task,
        )
        existing = connection.execute(
            """
            SELECT 1 FROM runtime_v3_task_worker_traces
            WHERE run_id = ? AND trace_id = ?
            """,
            (run_id, command.trace_id),
        ).fetchone()
        if existing is not None:
            raise TaskBoardConflict(
                f"trace_id is already bound to different content: {command.trace_id}"
            )
        now = self._now()
        trace = TaskWorkerTrace(
            run_id=run_id,
            trace_id=command.trace_id,
            intent_id=lease.intent_id,
            worker_instance_id=lease.worker_instance_id,
            lease_id=lease.lease_id,
            fencing_token=lease.fencing_token,
            target_generation=lease.target_generation,
            summary=_redacted_text(command.summary),
            trace_sha256=command.trace_sha256,
            tool_calls=command.tool_calls,
            model_calls=command.model_calls,
            usage=command.usage,
            evidence_ids=command.evidence_ids,
            artifact_refs=command.artifact_refs,
            unresolved_questions=tuple(
                _redacted_text(item) for item in command.unresolved_questions
            ),
            created_at=now,
        )
        updated_intent = intent.model_copy(
            update={
                "status": TaskIntentStatus.RUNNING,
                "row_version": intent.row_version + 1,
                "updated_at": now,
            }
        )
        event = self._append_event(
            connection,
            run_id=run_id,
            event_type=RunEventType.TASK_WORKER_TRACE_RECORDED,
            payload={
                "trace": trace.model_dump(mode="json"),
                "intent": updated_intent.model_dump(mode="json"),
            },
            actor=actor,
            correlation_id=mutation_id,
            idempotency_key=idempotency_key,
            request_sha=request_sha,
        )
        return (event,)
