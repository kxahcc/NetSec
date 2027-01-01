from __future__ import annotations

import sqlite3

from netsec_runtime_v3_contracts import (
    RunEvent,
    RunEventType,
    TaskFact,
    TaskGoal,
    TaskHint,
    TaskIntent,
    TaskIntentEdge,
    TaskLease,
    TaskWorkerTrace,
)

from agent.runtime.task_board_rows import (
    insert_fact,
    mark_facts_stale,
    upsert_edge,
    upsert_goal,
    upsert_hint,
    upsert_intent,
    upsert_lease,
    upsert_trace,
)


def _model(payload: dict[str, object], key: str, model_type):
    raw = payload.get(key)
    if not isinstance(raw, dict):
        raise ValueError(f"TaskBoard event is missing {key}")
    return model_type.model_validate(raw)


def project_task_board_event(
    connection: sqlite3.Connection,
    event: RunEvent,
) -> None:
    """Project one durable TaskBoard event into normalized SQLite rows."""

    event_type = event.event_type
    payload = event.payload
    sequence = event.sequence

    if event_type is RunEventType.TASK_GOAL_CREATED:
        upsert_goal(
            connection,
            _model(payload, "goal", TaskGoal),
            event_sequence=sequence,
        )
    elif event_type is RunEventType.TASK_CONSTRAINT_SET:
        upsert_goal(
            connection,
            _model(payload, "goal", TaskGoal),
            event_sequence=sequence,
        )
    elif event_type in {
        RunEventType.TASK_HINT_ADDED,
        RunEventType.TASK_STEER_QUEUED,
    }:
        upsert_hint(
            connection,
            _model(payload, "hint", TaskHint),
            event_sequence=sequence,
        )
    elif event_type in {
        RunEventType.TASK_FACT_OBSERVED,
        RunEventType.TASK_FACT_DERIVED,
        RunEventType.TASK_FACT_HYPOTHESIS,
        RunEventType.TASK_FACT_NEGATIVE,
        RunEventType.TASK_FACT_FINDING_REFERENCE,
    }:
        insert_fact(
            connection,
            _model(payload, "fact", TaskFact),
            event_sequence=sequence,
        )
    elif event_type is RunEventType.TASK_INTENT_PROPOSED:
        upsert_intent(
            connection,
            _model(payload, "intent", TaskIntent),
            event_sequence=sequence,
        )
        for raw_edge in payload.get("edges") or ():
            upsert_edge(
                connection,
                TaskIntentEdge.model_validate(raw_edge),
                event_sequence=sequence,
            )
    elif event_type is RunEventType.TASK_INTENT_LEASED:
        upsert_intent(
            connection,
            _model(payload, "intent", TaskIntent),
            event_sequence=sequence,
        )
        upsert_lease(
            connection,
            _model(payload, "lease", TaskLease),
            event_sequence=sequence,
        )
    elif event_type is RunEventType.TASK_WORKER_TRACE_RECORDED:
        upsert_trace(
            connection,
            _model(payload, "trace", TaskWorkerTrace),
            event_sequence=sequence,
        )
        raw_intent = payload.get("intent")
        if isinstance(raw_intent, dict):
            upsert_intent(
                connection,
                TaskIntent.model_validate(raw_intent),
                event_sequence=sequence,
            )
    elif event_type in {
        RunEventType.TASK_INTENT_YIELDED,
        RunEventType.TASK_INTENT_NEGATIVE,
        RunEventType.TASK_INTENT_FAILED,
    }:
        upsert_intent(
            connection,
            _model(payload, "intent", TaskIntent),
            event_sequence=sequence,
        )
        raw_lease = payload.get("lease")
        if isinstance(raw_lease, dict):
            upsert_lease(
                connection,
                TaskLease.model_validate(raw_lease),
                event_sequence=sequence,
            )
        for raw_dependent in payload.get("unblocked_intents") or ():
            upsert_intent(
                connection,
                TaskIntent.model_validate(raw_dependent),
                event_sequence=sequence,
            )
    elif event_type is RunEventType.TASK_INTENT_CANCELLED:
        upsert_intent(
            connection,
            _model(payload, "intent", TaskIntent),
            event_sequence=sequence,
        )
    elif event_type in {
        RunEventType.TASK_LEASE_EXPIRED,
        RunEventType.TASK_LEASE_REVOKED,
        RunEventType.TASK_LEASE_RECONCILED,
    }:
        upsert_lease(
            connection,
            _model(payload, "lease", TaskLease),
            event_sequence=sequence,
        )
        raw_intent = payload.get("intent")
        if isinstance(raw_intent, dict):
            upsert_intent(
                connection,
                TaskIntent.model_validate(raw_intent),
                event_sequence=sequence,
            )
    elif event_type is RunEventType.TASK_TARGET_RECONCILED:
        mark_facts_stale(
            connection,
            event.run_id,
            tuple(str(item) for item in payload.get("stale_fact_ids") or ()),
            event_sequence=sequence,
            updated_at=event.occurred_at.isoformat(),
        )
        for raw_intent in payload.get("blocked_intents") or ():
            upsert_intent(
                connection,
                TaskIntent.model_validate(raw_intent),
                event_sequence=sequence,
            )
    elif event_type is RunEventType.TASK_LEASE_RECOVERY:
        return
    else:
        raise ValueError(f"unsupported TaskBoard event type: {event_type.value}")


__all__ = ["project_task_board_event"]
