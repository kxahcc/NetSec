from __future__ import annotations

import hashlib
import uuid
from typing import Any

from netsec_runtime_v3_contracts import (
    CancelTaskIntent,
    QueueTaskSteer,
    TaskLeaseStatus,
    TaskReservationStatus,
)

from agent.runtime import TaskBoardStore
from agent.runtime.task_board_errors import (
    TaskBoardConflict,
    TaskSolvingDisabled,
)


TASK_BOARD_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_task_board_view/1"


def _safe_json(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {key: _safe_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_json(item) for item in value]
    return value


def _worker_slots(snapshot) -> dict[str, int]:
    ids: list[str] = []
    for lease in sorted(
        snapshot.leases,
        key=lambda item: (item.created_sequence, item.lease_id),
    ):
        if lease.worker_instance_id not in ids:
            ids.append(lease.worker_instance_id)
    for trace in sorted(
        snapshot.worker_traces,
        key=lambda item: (item.created_sequence, item.trace_id),
    ):
        if trace.worker_instance_id not in ids:
            ids.append(trace.worker_instance_id)
    return {worker_id: index + 1 for index, worker_id in enumerate(ids)}


def task_board_view(store: Any, run_id: str) -> dict[str, Any]:
    task = store.task(run_id)
    if not task.task_solving_enabled:
        return {
            "schema_version": TASK_BOARD_VIEW_SCHEMA_VERSION,
            "run_id": run_id,
            "enabled": False,
        }
    board = TaskBoardStore(store)
    snapshot = board.snapshot(run_id)
    metrics = board.metrics(run_id)
    worker_slots = _worker_slots(snapshot)
    intents_by_id = {intent.intent_id: intent for intent in snapshot.intents}

    goals = [
        {
            "title": goal.title,
            "description": goal.description,
            "status": goal.status.value,
            "scope_targets": list(goal.scope_targets),
            "acceptance_conditions": list(goal.acceptance_conditions),
            "constraints": [
                {
                    "kind": constraint.kind,
                    "statement": constraint.statement,
                    "immutable": constraint.immutable,
                }
                for constraint in goal.constraints
            ],
        }
        for goal in snapshot.goals
    ]
    facts = [
        {
            "trust_level": fact.trust_level.value,
            "kind": fact.kind,
            "summary": fact.summary,
            "target": fact.target,
            "target_generation": fact.target_generation,
            "stale": fact.stale,
            "evidence_count": len(fact.evidence_ids),
            "artifact_count": len(fact.artifact_refs),
            "created_at": fact.created_at.isoformat(),
        }
        for fact in snapshot.facts
    ]
    intents = []
    for intent in snapshot.intents:
        lease = next(
            (
                item
                for item in snapshot.leases
                if item.lease_id == intent.current_lease_id
            ),
            None,
        )
        intents.append(
            {
                "intent_id": intent.intent_id,
                "title": intent.title,
                "hypothesis": intent.hypothesis,
                "status": intent.status.value,
                "effect_class": intent.effect_class.value,
                "target": intent.target,
                "target_generation": intent.target_generation,
                "priority": intent.priority,
                "attempts": intent.attempts,
                "max_attempts": task.task_solving_config.max_attempts_per_intent
                if task.task_solving_config is not None
                else 0,
                "blocked_reason": intent.blocked_reason,
                "current_worker_slot": (
                    worker_slots.get(lease.worker_instance_id, 0)
                    if lease is not None
                    else 0
                ),
                "depends_on_count": len(intent.depends_on_intent_ids),
                "reserved_budget": _safe_json(intent.reserved_budget),
                "reconciled_usage": _safe_json(intent.reconciled_usage),
                "updated_at": intent.updated_at.isoformat(),
            }
        )

    worker_ids = [*worker_slots]
    workers = []
    for worker_id in worker_ids:
        leases = sorted(
            (
                lease
                for lease in snapshot.leases
                if lease.worker_instance_id == worker_id
            ),
            key=lambda item: (item.created_sequence, item.lease_id),
        )
        traces = sorted(
            (
                trace
                for trace in snapshot.worker_traces
                if trace.worker_instance_id == worker_id
            ),
            key=lambda item: (item.created_sequence, item.trace_id),
        )
        latest_lease = leases[-1] if leases else None
        latest_trace = traces[-1] if traces else None
        intent = (
            intents_by_id.get(latest_lease.intent_id)
            if latest_lease is not None
            else None
        )
        workers.append(
            {
                "slot": worker_slots[worker_id],
                "status": (
                    latest_lease.status.value
                    if latest_lease is not None
                    else "completed"
                ),
                "intent_id": latest_lease.intent_id if latest_lease else "",
                "intent_title": intent.title if intent is not None else "",
                "effect_class": (
                    latest_lease.effect_class.value if latest_lease is not None else ""
                ),
                "attempt": latest_lease.attempt if latest_lease else 0,
                "target_generation": (
                    latest_lease.target_generation if latest_lease is not None else 0
                ),
                "started_at": (
                    latest_lease.acquired_at.isoformat()
                    if latest_lease is not None
                    else None
                ),
                "heartbeat_at": (
                    latest_lease.heartbeat_at.isoformat()
                    if latest_lease is not None
                    else None
                ),
                "expires_at": (
                    latest_lease.expires_at.isoformat()
                    if latest_lease is not None
                    else None
                ),
                "reserved_budget": (
                    _safe_json(latest_lease.reserved_budget)
                    if latest_lease is not None
                    else {"cost_usd": 0.0, "total_tokens": 0, "tool_calls": 0}
                ),
                "reconciled_usage": (
                    _safe_json(latest_lease.reconciled_usage)
                    if latest_lease is not None
                    else {"cost_usd": 0.0, "total_tokens": 0, "tool_calls": 0}
                ),
                "reservation_status": (
                    latest_lease.reservation_status.value
                    if latest_lease is not None
                    else TaskReservationStatus.NONE.value
                ),
                "tool_calls": latest_trace.tool_calls if latest_trace else 0,
                "model_calls": latest_trace.model_calls if latest_trace else 0,
                "last_summary": latest_trace.summary if latest_trace else "",
                "unresolved_questions": (
                    list(latest_trace.unresolved_questions)
                    if latest_trace is not None
                    else []
                ),
            }
        )

    hints = [
        {
            "source": hint.source,
            "message": hint.message,
            "scope": hint.scope,
            "kind": hint.kind.value,
            "intent_id": hint.intent_id,
            "drained": hint.drained_at is not None,
            "created_at": hint.created_at.isoformat(),
        }
        for hint in snapshot.hints
    ]
    blockers = list(
        dict.fromkeys(
            intent.blocked_reason
            for intent in snapshot.intents
            if intent.blocked_reason
        )
    )
    return {
        "schema_version": TASK_BOARD_VIEW_SCHEMA_VERSION,
        "run_id": run_id,
        "enabled": True,
        "mode": "task_solving",
        "target_generations": [
            {"target": target, "generation": generation}
            for target, generation in sorted(snapshot.target_generations.items())
        ],
        "metrics": _safe_json(metrics),
        "overview": {
            "goal_count": len(snapshot.goals),
            "fact_count": len(snapshot.facts),
            "intent_count": len(snapshot.intents),
            "active_worker_count": sum(
                lease.status is TaskLeaseStatus.ACTIVE for lease in snapshot.leases
            ),
            "blocking_reasons": blockers,
            "target_health": (
                "unknown" if not snapshot.target_generations else "tracked"
            ),
        },
        "goals": goals,
        "facts": facts,
        "intents": intents,
        "workers": workers,
        "hints": hints,
    }


def steer_task_board(
    store: Any,
    run_id: str,
    *,
    message: str,
    scope: str = "run",
    intent_id: str = "",
    request_id: str = "",
) -> dict[str, Any]:
    task = store.task(run_id)
    if not task.task_solving_enabled:
        raise TaskSolvingDisabled("task_solving is disabled for this run")
    board = TaskBoardStore(store)
    if intent_id:
        intent = board.task_intent(run_id, intent_id)
        if intent is None:
            raise TaskBoardConflict("unknown task-solving intent")
    token = (
        hashlib.sha256(f"{run_id}|{request_id}".encode("utf-8")).hexdigest()[:24]
        if request_id
        else uuid.uuid4().hex[:24]
    )
    generation = (
        board.current_target_generation(run_id, task.target) if task.target else 1
    )
    board.apply(
        run_id,
        QueueTaskSteer(
            hint_id=f"operator-{token}",
            source="operator",
            message=message,
            scope=scope,
            intent_id=intent_id,
            target_generation=generation,
        ),
        actor="operator",
    )
    return {
        "accepted": True,
        "run_id": run_id,
        "scope": scope,
    }


def cancel_task_board_intent(
    store: Any,
    run_id: str,
    intent_id: str,
    *,
    reason: str = "operator_request",
) -> dict[str, Any]:
    task = store.task(run_id)
    if not task.task_solving_enabled:
        raise TaskSolvingDisabled("task_solving is disabled for this run")
    board = TaskBoardStore(store)
    intent = board.task_intent(run_id, intent_id)
    if intent is None:
        raise TaskBoardConflict("unknown task-solving intent")
    board.apply(
        run_id,
        CancelTaskIntent(
            intent_id=intent_id,
            reason=reason,
        ),
        actor="operator",
    )
    return {
        "cancelled": True,
        "run_id": run_id,
        "intent_id": intent_id,
    }


__all__ = [
    "TASK_BOARD_VIEW_SCHEMA_VERSION",
    "cancel_task_board_intent",
    "steer_task_board",
    "task_board_view",
]
