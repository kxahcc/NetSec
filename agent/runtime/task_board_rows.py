from __future__ import annotations

import json
import sqlite3
from typing import Any

from netsec_runtime_v3_contracts import (
    TaskFact,
    TaskGoal,
    TaskHint,
    TaskIntent,
    TaskIntentEdge,
    TaskLease,
    TaskWorkerTrace,
)


def _dumps(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _loads(value: str | None) -> Any:
    return json.loads(value) if value else None


def row_to_goal(row: sqlite3.Row) -> TaskGoal:
    return TaskGoal(
        run_id=row["run_id"],
        goal_id=row["goal_id"],
        title=row["title"],
        description=row["description"],
        scope_targets=tuple(_loads(row["scope_targets_json"]) or ()),
        acceptance_conditions=tuple(_loads(row["acceptance_conditions_json"]) or ()),
        constraints=tuple(_loads(row["constraints_json"]) or ()),
        constraints_locked=bool(row["constraints_locked"]),
        status=row["status"],
        row_version=int(row["row_version"]),
        created_sequence=int(row["created_sequence"]),
        updated_sequence=int(row["updated_sequence"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def upsert_goal(
    connection: sqlite3.Connection,
    goal: TaskGoal,
    *,
    event_sequence: int,
) -> None:
    connection.execute(
        """
        INSERT INTO runtime_v3_task_goals
            (run_id, goal_id, title, description, scope_targets_json,
             acceptance_conditions_json, constraints_json, constraints_locked,
             status, row_version, created_sequence, updated_sequence,
             created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id, goal_id) DO UPDATE SET
            title = excluded.title,
            description = excluded.description,
            scope_targets_json = excluded.scope_targets_json,
            acceptance_conditions_json = excluded.acceptance_conditions_json,
            constraints_json = excluded.constraints_json,
            constraints_locked = excluded.constraints_locked,
            status = excluded.status,
            row_version = excluded.row_version,
            updated_sequence = excluded.updated_sequence,
            updated_at = excluded.updated_at
        """,
        (
            goal.run_id,
            goal.goal_id,
            goal.title,
            goal.description,
            _dumps(list(goal.scope_targets)),
            _dumps(list(goal.acceptance_conditions)),
            _dumps([item.model_dump(mode="json") for item in goal.constraints]),
            int(goal.constraints_locked),
            goal.status.value,
            goal.row_version,
            event_sequence,
            event_sequence,
            goal.created_at.isoformat(),
            goal.updated_at.isoformat(),
        ),
    )


def row_to_fact(row: sqlite3.Row) -> TaskFact:
    return TaskFact(
        run_id=row["run_id"],
        fact_id=row["fact_id"],
        intent_id=row["intent_id"],
        trust_level=row["trust_level"],
        kind=row["kind"],
        summary=row["summary"],
        normalized_value=dict(_loads(row["normalized_value_json"]) or {}),
        target=row["target"],
        target_generation=int(row["target_generation"]),
        observation_id=row["observation_id"],
        evidence_ids=tuple(_loads(row["evidence_ids_json"]) or ()),
        artifact_refs=tuple(_loads(row["artifact_refs_json"]) or ()),
        source_capability=row["source_capability"],
        rule_id=row["rule_id"],
        rule_version=row["rule_version"],
        derived_from_fact_ids=tuple(_loads(row["derived_from_fact_ids_json"]) or ()),
        authority_record_id=row["authority_record_id"],
        reopen_conditions=tuple(_loads(row["reopen_conditions_json"]) or ()),
        fingerprint=row["fingerprint"],
        stale=bool(row["stale"]),
        row_version=int(row["row_version"]),
        created_sequence=int(row["created_sequence"]),
        updated_sequence=int(row["updated_sequence"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def insert_fact(
    connection: sqlite3.Connection,
    fact: TaskFact,
    *,
    event_sequence: int,
) -> None:
    connection.execute(
        """
        INSERT INTO runtime_v3_task_facts
            (run_id, fact_id, intent_id, trust_level, kind, summary,
             normalized_value_json, target, target_generation, observation_id,
             evidence_ids_json, artifact_refs_json, source_capability,
             rule_id, rule_version, derived_from_fact_ids_json,
             authority_record_id, reopen_conditions_json, fingerprint,
             stale, row_version, created_sequence, updated_sequence,
             created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?)
        """,
        (
            fact.run_id,
            fact.fact_id,
            fact.intent_id,
            fact.trust_level.value,
            fact.kind,
            fact.summary,
            _dumps(fact.normalized_value),
            fact.target,
            fact.target_generation,
            fact.observation_id,
            _dumps(list(fact.evidence_ids)),
            _dumps(list(fact.artifact_refs)),
            fact.source_capability,
            fact.rule_id,
            fact.rule_version,
            _dumps(list(fact.derived_from_fact_ids)),
            fact.authority_record_id,
            _dumps(list(fact.reopen_conditions)),
            fact.fingerprint,
            int(fact.stale),
            fact.row_version,
            event_sequence,
            event_sequence,
            fact.created_at.isoformat(),
            fact.updated_at.isoformat(),
        ),
    )


def mark_facts_stale(
    connection: sqlite3.Connection,
    run_id: str,
    fact_ids: tuple[str, ...],
    *,
    event_sequence: int,
    updated_at: str,
) -> None:
    for fact_id in fact_ids:
        connection.execute(
            """
            UPDATE runtime_v3_task_facts
            SET stale = 1,
                row_version = row_version + 1,
                updated_sequence = ?,
                updated_at = ?
            WHERE run_id = ? AND fact_id = ? AND stale = 0
            """,
            (event_sequence, updated_at, run_id, fact_id),
        )


def row_to_intent(row: sqlite3.Row) -> TaskIntent:
    return TaskIntent(
        run_id=row["run_id"],
        intent_id=row["intent_id"],
        goal_id=row["goal_id"],
        title=row["title"],
        hypothesis=row["hypothesis"],
        target=row["target"],
        target_generation=int(row["target_generation"]),
        effect_class=row["effect_class"],
        prerequisites=tuple(_loads(row["prerequisites_json"]) or ()),
        requested_budget=_loads(row["requested_budget_json"]) or {},
        priority=int(row["priority"]),
        status=row["status"],
        blocked_reason=row["blocked_reason"],
        attempts=int(row["attempts"]),
        fencing_token=int(row["fencing_token"]),
        current_lease_id=row["current_lease_id"],
        reserved_budget=_loads(row["reserved_budget_json"]) or {},
        reconciled_usage=_loads(row["reconciled_usage_json"]) or {},
        row_version=int(row["row_version"]),
        created_sequence=int(row["created_sequence"]),
        updated_sequence=int(row["updated_sequence"]),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def upsert_intent(
    connection: sqlite3.Connection,
    intent: TaskIntent,
    *,
    event_sequence: int,
) -> None:
    connection.execute(
        """
        INSERT INTO runtime_v3_task_intents
            (run_id, intent_id, goal_id, title, hypothesis, target,
             target_generation, effect_class, prerequisites_json,
             requested_budget_json, priority, status, blocked_reason,
             attempts, fencing_token, current_lease_id, reserved_budget_json,
             reconciled_usage_json, row_version, created_sequence,
             updated_sequence, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?)
        ON CONFLICT(run_id, intent_id) DO UPDATE SET
            goal_id = excluded.goal_id,
            title = excluded.title,
            hypothesis = excluded.hypothesis,
            target = excluded.target,
            target_generation = excluded.target_generation,
            effect_class = excluded.effect_class,
            prerequisites_json = excluded.prerequisites_json,
            requested_budget_json = excluded.requested_budget_json,
            priority = excluded.priority,
            status = excluded.status,
            blocked_reason = excluded.blocked_reason,
            attempts = excluded.attempts,
            fencing_token = excluded.fencing_token,
            current_lease_id = excluded.current_lease_id,
            reserved_budget_json = excluded.reserved_budget_json,
            reconciled_usage_json = excluded.reconciled_usage_json,
            row_version = excluded.row_version,
            updated_sequence = excluded.updated_sequence,
            updated_at = excluded.updated_at
        """,
        (
            intent.run_id,
            intent.intent_id,
            intent.goal_id,
            intent.title,
            intent.hypothesis,
            intent.target,
            intent.target_generation,
            intent.effect_class.value,
            _dumps(list(intent.prerequisites)),
            _dumps(intent.requested_budget.model_dump(mode="json")),
            intent.priority,
            intent.status.value,
            intent.blocked_reason,
            intent.attempts,
            intent.fencing_token,
            intent.current_lease_id,
            _dumps(intent.reserved_budget.model_dump(mode="json")),
            _dumps(intent.reconciled_usage.model_dump(mode="json")),
            intent.row_version,
            event_sequence,
            event_sequence,
            intent.created_at.isoformat(),
            intent.updated_at.isoformat(),
        ),
    )


def row_to_edge(row: sqlite3.Row) -> TaskIntentEdge:
    return TaskIntentEdge(
        run_id=row["run_id"],
        intent_id=row["intent_id"],
        depends_on_intent_id=row["depends_on_intent_id"],
        dependency_kind=row["dependency_kind"],
        row_version=int(row["row_version"]),
        created_sequence=int(row["created_sequence"]),
        updated_sequence=int(row["updated_sequence"]),
    )


def upsert_edge(
    connection: sqlite3.Connection,
    edge: TaskIntentEdge,
    *,
    event_sequence: int,
) -> None:
    connection.execute(
        """
        INSERT INTO runtime_v3_task_intent_edges
            (run_id, intent_id, depends_on_intent_id, dependency_kind,
             row_version, created_sequence, updated_sequence)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id, intent_id, depends_on_intent_id) DO UPDATE SET
            dependency_kind = excluded.dependency_kind,
            row_version = excluded.row_version,
            updated_sequence = excluded.updated_sequence
        """,
        (
            edge.run_id,
            edge.intent_id,
            edge.depends_on_intent_id,
            edge.dependency_kind,
            edge.row_version,
            event_sequence,
            event_sequence,
        ),
    )


def row_to_hint(row: sqlite3.Row) -> TaskHint:
    return TaskHint(
        run_id=row["run_id"],
        hint_id=row["hint_id"],
        source=row["source"],
        message=row["message"],
        scope=row["scope"],
        intent_id=row["intent_id"],
        target_generation=int(row["target_generation"]),
        kind=row["kind"],
        consumes_budget=bool(row["consumes_budget"]),
        drained_at=row["drained_at"],
        row_version=int(row["row_version"]),
        created_sequence=int(row["created_sequence"]),
        updated_sequence=int(row["updated_sequence"]),
        created_at=row["created_at"],
    )


def upsert_hint(
    connection: sqlite3.Connection,
    hint: TaskHint,
    *,
    event_sequence: int,
) -> None:
    connection.execute(
        """
        INSERT INTO runtime_v3_task_hints
            (run_id, hint_id, source, message, scope, intent_id,
             target_generation, kind, consumes_budget, drained_at,
             row_version, created_sequence, updated_sequence, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id, hint_id) DO UPDATE SET
            source = excluded.source,
            message = excluded.message,
            scope = excluded.scope,
            intent_id = excluded.intent_id,
            target_generation = excluded.target_generation,
            kind = excluded.kind,
            consumes_budget = excluded.consumes_budget,
            drained_at = excluded.drained_at,
            row_version = excluded.row_version,
            updated_sequence = excluded.updated_sequence
        """,
        (
            hint.run_id,
            hint.hint_id,
            hint.source,
            hint.message,
            hint.scope,
            hint.intent_id,
            hint.target_generation,
            hint.kind.value,
            int(hint.consumes_budget),
            hint.drained_at.isoformat() if hint.drained_at else None,
            hint.row_version,
            event_sequence,
            event_sequence,
            hint.created_at.isoformat(),
        ),
    )


def row_to_lease(row: sqlite3.Row) -> TaskLease:
    return TaskLease(
        run_id=row["run_id"],
        lease_id=row["lease_id"],
        intent_id=row["intent_id"],
        worker_instance_id=row["worker_instance_id"],
        attempt=int(row["attempt"]),
        fencing_token=int(row["fencing_token"]),
        effect_class=row["effect_class"],
        target=row["target"],
        target_generation=int(row["target_generation"]),
        status=row["status"],
        acquired_at=row["acquired_at"],
        heartbeat_at=row["heartbeat_at"],
        expires_at=row["expires_at"],
        reserved_budget=_loads(row["reserved_budget_json"]) or {},
        reconciled_usage=_loads(row["reconciled_usage_json"]) or {},
        reservation_status=row["reservation_status"],
        row_version=int(row["row_version"]),
        created_sequence=int(row["created_sequence"]),
        updated_sequence=int(row["updated_sequence"]),
    )


def upsert_lease(
    connection: sqlite3.Connection,
    lease: TaskLease,
    *,
    event_sequence: int,
) -> None:
    connection.execute(
        """
        INSERT INTO runtime_v3_task_leases
            (run_id, lease_id, intent_id, worker_instance_id, attempt,
             fencing_token, effect_class, target, target_generation, status,
             acquired_at, heartbeat_at, expires_at, reserved_budget_json,
             reconciled_usage_json, reservation_status, row_version,
             created_sequence, updated_sequence)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id, lease_id) DO UPDATE SET
            status = excluded.status,
            heartbeat_at = excluded.heartbeat_at,
            expires_at = excluded.expires_at,
            reserved_budget_json = excluded.reserved_budget_json,
            reconciled_usage_json = excluded.reconciled_usage_json,
            reservation_status = excluded.reservation_status,
            row_version = excluded.row_version,
            updated_sequence = excluded.updated_sequence
        """,
        (
            lease.run_id,
            lease.lease_id,
            lease.intent_id,
            lease.worker_instance_id,
            lease.attempt,
            lease.fencing_token,
            lease.effect_class.value,
            lease.target,
            lease.target_generation,
            lease.status.value,
            lease.acquired_at.isoformat(),
            lease.heartbeat_at.isoformat(),
            lease.expires_at.isoformat(),
            _dumps(lease.reserved_budget.model_dump(mode="json")),
            _dumps(lease.reconciled_usage.model_dump(mode="json")),
            lease.reservation_status.value,
            lease.row_version,
            event_sequence,
            event_sequence,
        ),
    )


def row_to_trace(row: sqlite3.Row) -> TaskWorkerTrace:
    return TaskWorkerTrace(
        run_id=row["run_id"],
        trace_id=row["trace_id"],
        intent_id=row["intent_id"],
        worker_instance_id=row["worker_instance_id"],
        lease_id=row["lease_id"],
        fencing_token=int(row["fencing_token"]),
        target_generation=int(row["target_generation"]),
        summary=row["summary"],
        trace_sha256=row["trace_sha256"],
        tool_calls=int(row["tool_calls"]),
        model_calls=int(row["model_calls"]),
        usage=_loads(row["usage_json"]) or {},
        evidence_ids=tuple(_loads(row["evidence_ids_json"]) or ()),
        artifact_refs=tuple(_loads(row["artifact_refs_json"]) or ()),
        unresolved_questions=tuple(_loads(row["unresolved_questions_json"]) or ()),
        row_version=int(row["row_version"]),
        created_sequence=int(row["created_sequence"]),
        updated_sequence=int(row["updated_sequence"]),
        created_at=row["created_at"],
    )


def upsert_trace(
    connection: sqlite3.Connection,
    trace: TaskWorkerTrace,
    *,
    event_sequence: int,
) -> None:
    connection.execute(
        """
        INSERT INTO runtime_v3_task_worker_traces
            (run_id, trace_id, intent_id, worker_instance_id, lease_id,
             fencing_token, target_generation, summary, trace_sha256,
             tool_calls, model_calls, usage_json, evidence_ids_json,
             artifact_refs_json, unresolved_questions_json, row_version,
             created_sequence, updated_sequence, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id, trace_id) DO UPDATE SET
            summary = excluded.summary,
            tool_calls = excluded.tool_calls,
            model_calls = excluded.model_calls,
            usage_json = excluded.usage_json,
            evidence_ids_json = excluded.evidence_ids_json,
            artifact_refs_json = excluded.artifact_refs_json,
            unresolved_questions_json = excluded.unresolved_questions_json,
            row_version = excluded.row_version,
            updated_sequence = excluded.updated_sequence
        """,
        (
            trace.run_id,
            trace.trace_id,
            trace.intent_id,
            trace.worker_instance_id,
            trace.lease_id,
            trace.fencing_token,
            trace.target_generation,
            trace.summary,
            trace.trace_sha256,
            trace.tool_calls,
            trace.model_calls,
            _dumps(trace.usage.model_dump(mode="json")),
            _dumps(list(trace.evidence_ids)),
            _dumps(list(trace.artifact_refs)),
            _dumps(list(trace.unresolved_questions)),
            trace.row_version,
            event_sequence,
            event_sequence,
            trace.created_at.isoformat(),
        ),
    )


__all__ = [
    "row_to_goal",
    "upsert_goal",
    "row_to_fact",
    "insert_fact",
    "mark_facts_stale",
    "row_to_intent",
    "upsert_intent",
    "row_to_edge",
    "upsert_edge",
    "row_to_hint",
    "upsert_hint",
    "row_to_lease",
    "upsert_lease",
    "row_to_trace",
    "upsert_trace",
]
