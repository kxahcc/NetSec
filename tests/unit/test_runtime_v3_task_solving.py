from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agent.kernel.execution_budget import (
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
    ExecutionBudgetReservationError,
)
from agent.runtime import (
    EventStoreError,
    IdempotencyConflict,
    RuntimeV3SQLiteStore,
    StaleTargetGeneration,
    TaskBoardConflict,
    TaskBoardStore,
    TaskBudgetConflict,
    TaskLeaseConflict,
    TaskSolvingDisabled,
    TaskSolvingValidationError,
)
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
    ReconcileTaskLeaseBudget,
    ReconcileTargetGeneration,
    RecordTaskFact,
    RecordTaskWorkerTrace,
    RevokeTaskLease,
    RunEventType,
    SetTaskConstraints,
    TASK_SOLVING_SCHEMA_VERSION,
    TaskBudget,
    TaskEffectClass,
    TaskFactTrustLevel,
    TaskGoal,
    TaskHintKind,
    TaskIntent,
    TaskIntentStatus,
    TaskLease,
    TaskLeaseWriteback,
    TaskSpec,
    YieldTaskIntent,
)


TARGET = "http://target.test"
TARGET_B = "http://target-b.test"
RUN_ID = "run-1"
BASE_TIME = datetime(2026, 12, 15, 8, 0, tzinfo=timezone.utc)


def _task(
    *,
    enabled: bool | None = True,
    scope_targets: tuple[str, ...] = (TARGET,),
    config: dict[str, object] | None = None,
) -> TaskSpec:
    metadata: dict[str, object] = {}
    if enabled is not None:
        metadata["task_solving"] = {
            "schema_version": TASK_SOLVING_SCHEMA_VERSION,
            "enabled": enabled,
            **(config or {}),
        }
    return TaskSpec(
        task_id="task-solving-contract",
        objective="Exercise the V3.2 task-solving contract.",
        task_type="ctf",
        target=TARGET,
        resource_scope_targets=scope_targets,
        metadata=metadata,
    )


def _setup(
    tmp_path: Path,
    *,
    enabled: bool | None = True,
    scope_targets: tuple[str, ...] = (TARGET,),
    config: dict[str, object] | None = None,
    ledger: ExecutionBudgetLedger | None = None,
):
    database = tmp_path / "task-solving.sqlite3"
    event_store = RuntimeV3SQLiteStore(database)
    event_store.create_run(
        RUN_ID,
        _task(
            enabled=enabled,
            scope_targets=scope_targets,
            config=config,
        ),
    )
    event_store.append_event(
        RUN_ID,
        RunEventType.RUN_STARTED,
        {"status": "running"},
        idempotency_key="test-run-start",
    )
    event_store.acquire_lease(RUN_ID, "run-controller", ttl_seconds=3600)
    clock = [BASE_TIME]
    board = TaskBoardStore(
        event_store,
        budget_ledger=ledger,
        clock=lambda: clock[0],
    )
    return database, event_store, board, clock


def _goal(board: TaskBoardStore, *, goal_id: str = "goal-1") -> TaskGoal:
    result = board.apply(
        RUN_ID,
        CreateTaskGoal(
            goal_id=goal_id,
            title="Recover the authorized objective",
            description="Produce a verified result for the authorized target.",
            scope_targets=(TARGET,),
            acceptance_conditions=("official evaluation accepted",),
        ),
        actor="planner",
    )
    return TaskGoal.model_validate(result.events[0].payload["goal"])


def _intent(
    board: TaskBoardStore,
    *,
    intent_id: str = "intent-1",
    target: str = TARGET,
    target_generation: int = 1,
    effect_class: TaskEffectClass = TaskEffectClass.READ_ONLY,
    requested_budget: TaskBudget | None = None,
    depends_on: tuple[str, ...] = (),
) -> TaskIntent:
    result = board.apply(
        RUN_ID,
        ProposeTaskIntent(
            intent_id=intent_id,
            goal_id="goal-1",
            title=f"Explore {intent_id}",
            hypothesis=f"Validate hypothesis {intent_id}.",
            target=target,
            target_generation=target_generation,
            effect_class=effect_class,
            prerequisites=(),
            depends_on_intent_ids=depends_on,
            requested_budget=requested_budget or TaskBudget(),
            priority=50,
        ),
        actor="planner",
    )
    return TaskIntent.model_validate(result.events[0].payload["intent"])


def _lease(
    board: TaskBoardStore,
    *,
    intent_id: str,
    worker: str,
    budget_grant: TaskBudget | None = None,
    ttl_seconds: int | None = None,
    actor: str = "dispatcher",
) -> TaskLease:
    result = board.apply(
        RUN_ID,
        LeaseTaskIntent(
            intent_id=intent_id,
            worker_instance_id=worker,
            ttl_seconds=ttl_seconds,
            budget_grant=budget_grant,
        ),
        actor=actor,
    )
    return TaskLease.model_validate(result.events[-1].payload["lease"])


def _guard(lease: TaskLease) -> TaskLeaseWriteback:
    return TaskLeaseWriteback(
        intent_id=lease.intent_id,
        lease_id=lease.lease_id,
        worker_instance_id=lease.worker_instance_id,
        fencing_token=lease.fencing_token,
        target_generation=lease.target_generation,
    )


def _trace(
    lease: TaskLease,
    *,
    trace_id: str,
    summary: str = "worker checkpoint",
    digest_seed: str | None = None,
) -> RecordTaskWorkerTrace:
    digest = hashlib.sha256(
        (digest_seed or f"{trace_id}-{summary}").encode("utf-8")
    ).hexdigest()
    return RecordTaskWorkerTrace(
        trace_id=trace_id,
        writeback=_guard(lease),
        summary=summary,
        trace_sha256=digest,
        tool_calls=1,
        model_calls=1,
        usage=TaskBudget(cost_usd=0.01, total_tokens=10, tool_calls=1),
        evidence_ids=(),
        artifact_refs=(),
        unresolved_questions=(),
    )


def _yield(
    lease: TaskLease,
    *,
    reconciled_usage: TaskBudget | None = None,
    summary: str = "completed intent",
) -> YieldTaskIntent:
    return YieldTaskIntent(
        writeback=_guard(lease),
        summary=summary,
        reconciled_usage=reconciled_usage,
        unresolved_questions=(),
    )


def test_task_board_update_and_event_append_commit_or_roll_back_together(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _database, event_store, board, _clock = _setup(tmp_path)
    command = CreateTaskGoal(
        goal_id="goal-atomic",
        title="Atomic goal",
        description="A goal used to inject a projection failure.",
        scope_targets=(TARGET,),
        acceptance_conditions=("verified result",),
    )

    with monkeypatch.context() as patch:
        patch.setattr(
            event_store,
            "append_task_board_event_in_transaction",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(
                RuntimeError("event append failed")
            ),
        )
        with pytest.raises(RuntimeError, match="event append failed"):
            board.apply(RUN_ID, command, actor="planner")

    assert board.snapshot(RUN_ID).goals == ()
    assert not any(
        event.event_type == RunEventType.TASK_GOAL_CREATED
        for event in event_store.events(RUN_ID)
    )

    with monkeypatch.context() as patch:
        patch.setattr(
            board,
            "_project_event",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(
                RuntimeError("row projection failed")
            ),
        )
        with pytest.raises(RuntimeError, match="row projection failed"):
            board.apply(RUN_ID, command, actor="planner")

    assert board.snapshot(RUN_ID).goals == ()
    assert not any(
        event.event_type == RunEventType.TASK_GOAL_CREATED
        for event in event_store.events(RUN_ID)
    )

    result = board.apply(RUN_ID, command, actor="planner")
    goal = board.snapshot(RUN_ID).goals[0]
    assert result.events[0].sequence == goal.created_sequence
    assert result.events[0].sequence == goal.updated_sequence
    assert goal.title == "Atomic goal"


def test_task_board_events_cannot_bypass_transactional_store(tmp_path: Path) -> None:
    _database, event_store, _board, _clock = _setup(tmp_path)
    with pytest.raises(EventStoreError, match="TaskBoardStore.apply"):
        event_store.append_event(
            RUN_ID,
            RunEventType.TASK_GOAL_CREATED,
            {
                "schema_version": "netsec.runtime_v3_task_board_event/1",
                "goal": {},
            },
            idempotency_key="bypass-attempt",
        )


def test_duplicate_task_board_mutation_is_idempotent_and_conflicts_fail(
    tmp_path: Path,
) -> None:
    _database, event_store, board, _clock = _setup(tmp_path)
    command = CreateTaskGoal(
        goal_id="goal-idempotent",
        title="Original title",
        description="Original description.",
        scope_targets=(TARGET,),
        acceptance_conditions=("accepted",),
    )

    first = board.apply(RUN_ID, command, actor="planner")
    duplicate = board.apply(RUN_ID, command, actor="planner")

    assert first.already_applied is False
    assert duplicate.already_applied is True
    assert duplicate.events == first.events
    assert (
        sum(
            event.event_type == RunEventType.TASK_GOAL_CREATED
            for event in event_store.events(RUN_ID)
        )
        == 1
    )

    conflict = command.model_copy(update={"title": "Different title"})
    with pytest.raises(IdempotencyConflict):
        board.apply(RUN_ID, conflict, actor="planner")

    assert len(board.snapshot(RUN_ID).goals) == 1


def test_expired_revoked_superseded_leases_and_stale_fencing_reject_writeback(
    tmp_path: Path,
) -> None:
    _database, _event_store, board, clock = _setup(
        tmp_path,
        config={
            "lease_ttl_seconds": 10,
            "lease_heartbeat_seconds": 5,
            "max_attempts_per_intent": 3,
        },
    )
    _goal(board)
    _intent(board)
    first = _lease(board, intent_id="intent-1", worker="worker-a", ttl_seconds=10)

    duplicate_lease = board.apply(
        RUN_ID,
        LeaseTaskIntent(
            intent_id="intent-1",
            worker_instance_id="worker-a",
            ttl_seconds=10,
        ),
        actor="dispatcher",
    )
    assert duplicate_lease.already_applied is True
    assert (
        len([lease for lease in board.snapshot(RUN_ID).leases if lease.is_active]) == 1
    )

    board.apply(RUN_ID, _trace(first, trace_id="trace-valid"), actor="worker")

    clock[0] = BASE_TIME + timedelta(seconds=20)
    with pytest.raises(TaskLeaseConflict):
        board.apply(RUN_ID, _trace(first, trace_id="trace-expired"), actor="worker")
    with pytest.raises(TaskLeaseConflict):
        board.apply(RUN_ID, _yield(first), actor="worker")

    board.apply(
        RUN_ID,
        ExpireTaskLeases(
            recovery_id="ttl-expiry-1",
            reconciled_usage_by_lease={first.lease_id: TaskBudget()},
        ),
        actor="dispatcher",
    )
    with pytest.raises(TaskLeaseConflict):
        board.apply(
            RUN_ID, _trace(first, trace_id="trace-after-expire"), actor="worker"
        )

    second = _lease(board, intent_id="intent-1", worker="worker-b")
    assert second.fencing_token > first.fencing_token
    assert second.attempt == 2

    board.apply(
        RUN_ID,
        RevokeTaskLease(
            lease_id=second.lease_id,
            reason="operator revoke",
            reconciled_usage=TaskBudget(),
        ),
        actor="operator",
    )
    with pytest.raises(TaskLeaseConflict):
        board.apply(
            RUN_ID, _trace(second, trace_id="trace-after-revoke"), actor="worker"
        )

    snapshot = board.snapshot(RUN_ID)
    assert all(lease.status.value != "active" for lease in snapshot.leases)
    assert snapshot.intents[0].status == TaskIntentStatus.PROPOSED


def test_restart_recovery_expires_suspect_leases_without_double_execution(
    tmp_path: Path,
) -> None:
    _database, event_store, board, _clock = _setup(
        tmp_path,
        config={"lease_ttl_seconds": 300, "max_attempts_per_intent": 2},
    )
    _goal(board)
    _intent(board)
    original = _lease(board, intent_id="intent-1", worker="worker-a")

    restarted_clock = [BASE_TIME + timedelta(seconds=1)]
    restarted = TaskBoardStore(
        event_store,
        clock=lambda: restarted_clock[0],
    )
    recovery = ExpireTaskLeases(
        recovery_id="process-restart-1",
        force=True,
        reconciled_usage_by_lease={original.lease_id: TaskBudget()},
    )
    first = restarted.apply(RUN_ID, recovery, actor="dispatcher")
    duplicate = restarted.apply(RUN_ID, recovery, actor="dispatcher")

    assert first.events[0].event_type == RunEventType.TASK_LEASE_RECOVERY
    assert duplicate.already_applied is True
    assert duplicate.events == first.events
    with pytest.raises(TaskLeaseConflict):
        restarted.apply(RUN_ID, _trace(original, trace_id="old-worker"), actor="worker")

    replacement = _lease(
        restarted,
        intent_id="intent-1",
        worker="worker-b",
    )
    assert replacement.fencing_token > original.fencing_token
    active = [lease for lease in restarted.snapshot(RUN_ID).leases if lease.is_active]
    assert [lease.lease_id for lease in active] == [replacement.lease_id]


def test_intent_dependencies_block_then_unblock_after_yield(
    tmp_path: Path,
) -> None:
    _database, _event_store, board, _clock = _setup(tmp_path)
    _goal(board)
    _intent(board, intent_id="parent")
    child = _intent(
        board,
        intent_id="child",
        depends_on=("parent",),
    )
    assert child.status == TaskIntentStatus.BLOCKED
    assert child.blocked_reason == "dependency_pending:parent"

    parent_lease = _lease(board, intent_id="parent", worker="worker-parent")
    with pytest.raises(TaskLeaseConflict):
        _lease(board, intent_id="child", worker="worker-child")

    settled = board.apply(
        RUN_ID,
        _yield(parent_lease),
        actor="worker",
    )
    assert settled.events[0].payload["unblocked_intents"]
    child_after = next(
        intent
        for intent in board.snapshot(RUN_ID).intents
        if intent.intent_id == "child"
    )
    assert child_after.status == TaskIntentStatus.PROPOSED
    assert child_after.blocked_reason == ""
    _lease(board, intent_id="child", worker="worker-child")


def test_pause_blocks_new_leases_and_active_worker_can_settle(
    tmp_path: Path,
) -> None:
    _database, event_store, board, _clock = _setup(tmp_path)
    _goal(board)
    _intent(board, intent_id="active")
    _intent(board, intent_id="queued")
    active_lease = _lease(board, intent_id="active", worker="worker-active")

    event_store.append_event(
        RUN_ID,
        RunEventType.RUN_PAUSED,
        {"reason": "operator_pause"},
        idempotency_key="pause-run",
    )
    with pytest.raises(TaskLeaseConflict):
        _lease(board, intent_id="queued", worker="worker-queued")
    board.apply(RUN_ID, _yield(active_lease), actor="worker")
    board.apply(
        RUN_ID,
        QueueTaskSteer(
            hint_id="steer-paused",
            source="operator",
            message="Persist partial facts before releasing the lease.",
            scope="run",
            intent_id="",
            target_generation=1,
        ),
        actor="operator",
    )
    steer = next(
        hint for hint in board.snapshot(RUN_ID).hints if hint.hint_id == "steer-paused"
    )
    assert steer.kind is TaskHintKind.STEER
    with pytest.raises(ValueError):
        QueueTaskSteer(
            hint_id="invalid-steer",
            source="operator",
            message="Attempt to widen budget.",
            budget_override=1.0,
        )


def test_cancel_revokes_active_leases_and_rejects_old_writeback(
    tmp_path: Path,
) -> None:
    _database, _event_store, board, _clock = _setup(tmp_path)
    _goal(board)
    _intent(board)
    lease = _lease(board, intent_id="intent-1", worker="worker-a")

    result = board.apply(
        RUN_ID,
        CancelTaskIntent(
            intent_id="intent-1",
            reason="operator cancellation",
        ),
        actor="operator",
    )
    assert [event.event_type for event in result.events] == [
        RunEventType.TASK_INTENT_CANCELLED,
        RunEventType.TASK_LEASE_REVOKED,
    ]
    snapshot = board.snapshot(RUN_ID)
    assert snapshot.intents[0].status == TaskIntentStatus.CANCELLED
    assert snapshot.leases[0].status.value == "revoked"
    with pytest.raises(TaskLeaseConflict):
        board.apply(RUN_ID, _trace(lease, trace_id="after-cancel"), actor="worker")


def test_new_lease_requires_an_active_run_lease(tmp_path: Path) -> None:
    _database, event_store, board, _clock = _setup(tmp_path)
    _goal(board)
    _intent(board)
    run_lease = event_store.run_lease(RUN_ID)
    assert run_lease is not None
    event_store.release_lease(run_lease)

    with pytest.raises(TaskLeaseConflict):
        _lease(board, intent_id="intent-1", worker="worker-a")


def test_negative_and_failed_intents_are_lease_bound_terminal_states(
    tmp_path: Path,
) -> None:
    _database, _event_store, board, _clock = _setup(tmp_path)
    _goal(board)
    _intent(board, intent_id="negative-intent")
    _intent(board, intent_id="failed-intent")
    negative_lease = _lease(
        board,
        intent_id="negative-intent",
        worker="worker-negative",
    )
    failed_lease = _lease(
        board,
        intent_id="failed-intent",
        worker="worker-failed",
    )
    negative = board.apply(
        RUN_ID,
        NegativeTaskIntent(
            writeback=_guard(negative_lease),
            summary="The hypothesis was disproved.",
            reconciled_usage=None,
            unresolved_questions=(),
        ),
        actor="worker",
    )
    failed = board.apply(
        RUN_ID,
        FailTaskIntent(
            writeback=_guard(failed_lease),
            summary="The execution failed honestly.",
            reconciled_usage=None,
            unresolved_questions=("retry with another provider",),
        ),
        actor="worker",
    )
    assert negative.events[0].event_type == RunEventType.TASK_INTENT_NEGATIVE
    assert failed.events[0].event_type == RunEventType.TASK_INTENT_FAILED
    snapshot = board.snapshot(RUN_ID)
    by_id = {intent.intent_id: intent for intent in snapshot.intents}
    assert by_id["negative-intent"].status == TaskIntentStatus.NEGATIVE
    assert by_id["failed-intent"].status == TaskIntentStatus.FAILED


def test_target_generation_change_rejects_old_generation_facts_and_writes(
    tmp_path: Path,
) -> None:
    _database, event_store, board, _clock = _setup(tmp_path)
    _goal(board)
    observed = board.apply(
        RUN_ID,
        RecordTaskFact(
            fact_id="fact-gen-1",
            trust_level=TaskFactTrustLevel.OBSERVED_FACT,
            kind="service_identity",
            summary="The service identified itself at generation one.",
            normalized_value={"product": "demo"},
            target=TARGET,
            target_generation=1,
            observation_id="obs-1",
            evidence_ids=("evidence-1",),
            artifact_refs=("artifact-1",),
            source_capability="web.http",
        ),
        actor="platform",
    )
    assert observed.events[0].event_type == RunEventType.TASK_FACT_OBSERVED

    _intent(board)
    lease = _lease(board, intent_id="intent-1", worker="worker-a")

    event_store.append_event(
        RUN_ID,
        RunEventType.TARGET_PROVISIONED,
        {
            "lifecycle": "ephemeral",
            "handle": {
                "target": TARGET,
                "generation": 2,
            },
            "summary": "Target reset to generation two.",
        },
        idempotency_key="target-generation-2",
    )
    assert board.current_target_generation(RUN_ID, TARGET) == 2

    board.apply(
        RUN_ID,
        ReconcileTargetGeneration(target=TARGET),
        actor="dispatcher",
    )
    snapshot = board.snapshot(RUN_ID)
    assert snapshot.facts[0].stale is True
    assert snapshot.leases[0].status.value == "revoked"
    assert snapshot.intents[0].status == TaskIntentStatus.BLOCKED
    assert snapshot.intents[0].blocked_reason == "target_generation_changed"

    with pytest.raises(StaleTargetGeneration):
        board.apply(
            RUN_ID,
            RecordTaskFact(
                fact_id="fact-old-write",
                trust_level=TaskFactTrustLevel.OBSERVED_FACT,
                kind="service_identity",
                summary="Old generation writeback.",
                normalized_value={"product": "demo"},
                target=TARGET,
                target_generation=1,
                observation_id="obs-old",
                evidence_ids=("evidence-old",),
                artifact_refs=(),
                source_capability="web.http",
            ),
            actor="platform",
        )
    with pytest.raises(StaleTargetGeneration):
        board.apply(
            RUN_ID,
            ProposeTaskIntent(
                intent_id="intent-old-generation",
                goal_id="goal-1",
                title="Old endpoint",
                hypothesis="Use the retired endpoint.",
                target=TARGET,
                target_generation=1,
                effect_class=TaskEffectClass.READ_ONLY,
                prerequisites=(),
                depends_on_intent_ids=(),
                requested_budget=TaskBudget(),
                priority=10,
            ),
            actor="planner",
        )
    with pytest.raises(TaskLeaseConflict):
        board.apply(
            RUN_ID,
            _trace(lease, trace_id="stale-target-writeback"),
            actor="worker",
        )

    current = board.apply(
        RUN_ID,
        RecordTaskFact(
            fact_id="fact-gen-2",
            trust_level=TaskFactTrustLevel.OBSERVED_FACT,
            kind="service_identity",
            summary="The service identified itself at generation two.",
            normalized_value={"product": "demo"},
            target=TARGET,
            target_generation=2,
            observation_id="obs-2",
            evidence_ids=("evidence-2",),
            artifact_refs=(),
            source_capability="web.http",
        ),
        actor="platform",
    )
    assert current.events[0].event_type == RunEventType.TASK_FACT_OBSERVED


def test_read_only_parallel_and_mutating_or_unknown_target_writes_are_serialized(
    tmp_path: Path,
) -> None:
    _database, _event_store, board, _clock = _setup(
        tmp_path,
        scope_targets=(TARGET, TARGET_B),
        config={
            "max_workers_per_task": 4,
            "max_read_concurrency_per_target": 2,
        },
    )
    _goal(board)
    for intent_id in ("read-1", "read-2", "read-3"):
        _intent(board, intent_id=intent_id, effect_class=TaskEffectClass.READ_ONLY)
    _intent(board, intent_id="unknown-1", effect_class=TaskEffectClass.UNKNOWN)
    _intent(board, intent_id="mut-1", effect_class=TaskEffectClass.MUTATING)
    _intent(board, intent_id="mut-2", effect_class=TaskEffectClass.MUTATING)
    _intent(
        board,
        intent_id="read-b",
        target=TARGET_B,
        effect_class=TaskEffectClass.READ_ONLY,
    )

    read1 = _lease(board, intent_id="read-1", worker="worker-r1")
    read2 = _lease(board, intent_id="read-2", worker="worker-r2")
    with pytest.raises(TaskLeaseConflict):
        _lease(board, intent_id="read-3", worker="worker-r3")
    with pytest.raises(TaskLeaseConflict):
        _lease(board, intent_id="unknown-1", worker="worker-u1")

    board.apply(RUN_ID, _yield(read1), actor="worker")
    board.apply(RUN_ID, _yield(read2), actor="worker")

    unknown = _lease(board, intent_id="unknown-1", worker="worker-u1")
    assert unknown.effect_class == TaskEffectClass.UNKNOWN
    assert unknown.effective_effect_class == TaskEffectClass.MUTATING
    with pytest.raises(TaskLeaseConflict):
        _lease(board, intent_id="read-3", worker="worker-r3")
    with pytest.raises(TaskLeaseConflict):
        _lease(board, intent_id="mut-1", worker="worker-m1")

    read_b = _lease(board, intent_id="read-b", worker="worker-b")
    board.apply(RUN_ID, _yield(read_b), actor="worker")
    board.apply(RUN_ID, _yield(unknown), actor="worker")

    mutating = _lease(board, intent_id="mut-1", worker="worker-m1")
    with pytest.raises(TaskLeaseConflict):
        _lease(board, intent_id="mut-2", worker="worker-m2")
    board.apply(RUN_ID, _yield(mutating), actor="worker")
    _lease(board, intent_id="mut-2", worker="worker-m2")


def test_fact_trust_levels_are_evidence_bound_and_hypothesis_never_unlocks_a_chain(
    tmp_path: Path,
) -> None:
    _database, event_store, board, _clock = _setup(tmp_path)
    _goal(board)
    observed = board.apply(
        RUN_ID,
        RecordTaskFact(
            fact_id="fact-observed",
            trust_level=TaskFactTrustLevel.OBSERVED_FACT,
            kind="route",
            summary="An evidence-bound route was observed.",
            normalized_value={"path": "/admin"},
            target=TARGET,
            target_generation=1,
            observation_id="obs-1",
            evidence_ids=("ev-1",),
            artifact_refs=("artifact-1",),
            source_capability="web.http",
        ),
        actor="platform",
    )
    observed_fact = board.snapshot(RUN_ID).facts[0]
    assert observed.events[0].event_type == RunEventType.TASK_FACT_OBSERVED
    assert observed_fact.unlocks_deterministic_chain is True

    board.apply(
        RUN_ID,
        RecordTaskFact(
            fact_id="fact-derived",
            trust_level=TaskFactTrustLevel.DERIVED_FACT,
            kind="capability",
            summary="A deterministic rule derived a capability.",
            normalized_value={"capability": "admin-route"},
            target=TARGET,
            target_generation=1,
            observation_id="obs-1",
            evidence_ids=("ev-1",),
            artifact_refs=(),
            source_capability="web.http",
            rule_id="web.route.capability",
            rule_version="1",
            derived_from_fact_ids=("fact-observed",),
        ),
        actor="platform",
    )
    derived_fact = board.snapshot(RUN_ID).facts[1]
    assert derived_fact.unlocks_deterministic_chain is True

    _intent(board)
    lease = _lease(board, intent_id="intent-1", worker="worker-h")
    board.apply(
        RUN_ID,
        RecordTaskFact(
            fact_id="fact-hypothesis",
            intent_id="intent-1",
            trust_level=TaskFactTrustLevel.HYPOTHESIS,
            kind="route",
            summary="The worker suspects a hidden admin route.",
            normalized_value={"path": "/internal/admin"},
            target=TARGET,
            target_generation=1,
            observation_id="obs-hypothesis",
            evidence_ids=("ev-1",),
            artifact_refs=(),
            source_capability="worker",
            writeback=_guard(lease),
        ),
        actor="worker",
    )
    hypothesis = next(
        fact
        for fact in board.snapshot(RUN_ID).facts
        if fact.fact_id == "fact-hypothesis"
    )
    assert hypothesis.trust_level == TaskFactTrustLevel.HYPOTHESIS
    assert hypothesis.unlocks_deterministic_chain is False

    with pytest.raises(TaskBoardConflict):
        board.apply(
            RUN_ID,
            RecordTaskFact(
                fact_id="fact-invalid-derivation",
                trust_level=TaskFactTrustLevel.DERIVED_FACT,
                kind="capability",
                summary="Unsupported derivation.",
                normalized_value={"capability": "invalid"},
                target=TARGET,
                target_generation=1,
                observation_id="obs-1",
                evidence_ids=("ev-1",),
                artifact_refs=(),
                source_capability="web.http",
                rule_id="web.invalid",
                rule_version="1",
                derived_from_fact_ids=("fact-hypothesis",),
            ),
            actor="platform",
        )

    board.apply(
        RUN_ID,
        RecordTaskFact(
            fact_id="fact-negative",
            trust_level=TaskFactTrustLevel.NEGATIVE_FACT,
            kind="route",
            summary="A bounded probe rejected the route.",
            normalized_value={"path": "/disabled"},
            target=TARGET,
            target_generation=1,
            observation_id="obs-negative",
            evidence_ids=("ev-negative",),
            artifact_refs=(),
            source_capability="web.http",
            reopen_conditions=("new route evidence", "new target generation"),
        ),
        actor="platform",
    )
    negative = next(
        fact for fact in board.snapshot(RUN_ID).facts if fact.fact_id == "fact-negative"
    )
    assert negative.unlocks_deterministic_chain is False
    assert negative.reopen_conditions

    with pytest.raises(TaskBoardConflict):
        board.apply(
            RUN_ID,
            RecordTaskFact(
                fact_id="fact-forged-finding",
                trust_level=TaskFactTrustLevel.FINDING,
                kind="finding_reference",
                summary="",
                normalized_value={},
                target=TARGET,
                target_generation=1,
                observation_id="obs-verdict",
                evidence_ids=("ev-1",),
                artifact_refs=(),
                source_capability="judge",
                authority_record_id="finding-1",
            ),
            actor="judge",
        )

    event_store.append_event(
        RUN_ID,
        RunEventType.VERDICT_RECORDED,
        {
            "verdict": {
                "verdict_id": "verdict-1",
                "claim_id": "claim-1",
                "canonical_finding_id": "finding-1",
                "status": "accepted",
                "evidence_refs": ["ev-1"],
            }
        },
        actor="judge",
        idempotency_key="verdict-finding-1",
    )
    finding_ref = board.apply(
        RUN_ID,
        RecordTaskFact(
            fact_id="fact-finding-ref",
            trust_level=TaskFactTrustLevel.FINDING,
            kind="finding_reference",
            summary="",
            normalized_value={},
            target=TARGET,
            target_generation=1,
            observation_id="obs-verdict",
            evidence_ids=("ev-1",),
            artifact_refs=(),
            source_capability="judge",
            authority_record_id="finding-1",
        ),
        actor="judge",
    )
    assert finding_ref.events[0].event_type == RunEventType.TASK_FACT_FINDING_REFERENCE
    finding = next(
        fact
        for fact in board.snapshot(RUN_ID).facts
        if fact.fact_id == "fact-finding-ref"
    )
    assert finding.authority_record_id == "finding-1"
    assert finding.unlocks_deterministic_chain is False


def test_budget_reservation_and_settlement_never_exceed_ledger_ceilings(
    tmp_path: Path,
) -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(
            max_cost_usd=1.0,
            max_total_tokens=1000,
            max_uncached_tokens=800,
            max_tool_calls=10,
        ),
        root_instance_id="worker-a",
    )
    _database, _event_store, board, _clock = _setup(
        tmp_path,
        config={
            "max_workers_per_task": 4,
            "max_read_concurrency_per_target": 5,
            "max_single_intent_budget_ratio": 0.35,
        },
        ledger=ledger,
    )
    _goal(board)
    normalized_budget = TaskBudget(
        cost_usd=0.3,
        total_tokens=300,
        uncached_tokens=240,
        tool_calls=3,
        wall_seconds=60,
    )
    for intent_id in ("budget-1", "budget-2", "budget-3", "budget-4", "budget-5"):
        _intent(board, intent_id=intent_id, requested_budget=normalized_budget)

    with pytest.raises(TaskBudgetConflict):
        _lease(
            board,
            intent_id="budget-1",
            worker="worker-bad-ratio",
            budget_grant=normalized_budget.model_copy(update={"cost_usd": 0.4}),
        )

    leases = [
        _lease(
            board,
            intent_id=intent_id,
            worker=f"worker-{intent_id}",
            budget_grant=normalized_budget,
        )
        for intent_id in ("budget-1", "budget-2", "budget-3")
    ]
    assert set(ledger.reservation_ids()) == {lease.lease_id for lease in leases}
    before_settlement = board.metrics(RUN_ID)
    assert before_settlement.active_lease_count == 3
    assert before_settlement.reserved_cost_usd == pytest.approx(0.9)

    with pytest.raises(TaskBudgetConflict):
        _lease(
            board,
            intent_id="budget-4",
            worker="worker-budget-4",
            budget_grant=normalized_budget.model_copy(update={"cost_usd": 0.2}),
        )

    with pytest.raises(TaskSolvingValidationError):
        board.apply(
            RUN_ID,
            YieldTaskIntent(
                writeback=_guard(leases[0]),
                summary="Missing reconciliation must fail closed.",
                reconciled_usage=None,
                unresolved_questions=(),
            ),
            actor="worker",
        )

    ledger.record_model_usage(
        "budget-1",
        {
            "prompt_tokens": 60,
            "completion_tokens": 20,
            "cached_prompt_tokens": 10,
            "estimated_cost_usd": 0.1,
        },
    )
    ledger.record_tool_call("budget-1")
    board.apply(
        RUN_ID,
        _yield(
            leases[0],
            reconciled_usage=TaskBudget(
                cost_usd=0.1,
                total_tokens=80,
                uncached_tokens=70,
                tool_calls=1,
                wall_seconds=5,
            ),
        ),
        actor="worker",
    )
    assert leases[0].lease_id not in ledger.reservation_ids()
    after_settlement = board.metrics(RUN_ID)
    assert after_settlement.active_lease_count == 2
    assert after_settlement.reserved_cost_usd == pytest.approx(0.6)

    budget4_lease = _lease(
        board,
        intent_id="budget-4",
        worker="worker-budget-4",
        budget_grant=normalized_budget.model_copy(update={"cost_usd": 0.2}),
    )
    board.apply(
        RUN_ID,
        ExpireTaskLeases(
            recovery_id="budget-recovery-1",
            force=True,
            reconciled_usage_by_lease={
                leases[1].lease_id: TaskBudget(),
                leases[2].lease_id: TaskBudget(),
            },
        ),
        actor="dispatcher",
    )
    assert budget4_lease.lease_id in ledger.reservation_ids()
    reconciled = board.apply(
        RUN_ID,
        ReconcileTaskLeaseBudget(
            lease_id=budget4_lease.lease_id,
            reconciled_usage=TaskBudget(
                cost_usd=0.05,
                total_tokens=40,
                uncached_tokens=30,
                tool_calls=1,
            ),
        ),
        actor="operator",
    )
    assert reconciled.events[0].event_type == RunEventType.TASK_LEASE_RECONCILED
    assert budget4_lease.lease_id not in ledger.reservation_ids()
    with pytest.raises(ExecutionBudgetReservationError):
        ledger.reserve_budget(
            "over-ceiling",
            "worker-extra",
            max_cost_usd=1.0,
            max_total_tokens=1000,
            max_uncached_tokens=800,
            max_tool_calls=10,
        )


def test_feature_flag_off_preserves_v315_and_v32_reader_migrates_old_database(
    tmp_path: Path,
) -> None:
    database, event_store, board, _clock = _setup(
        tmp_path,
        enabled=None,
    )
    with pytest.raises(TaskSolvingDisabled):
        board.apply(
            RUN_ID,
            CreateTaskGoal(
                goal_id="disabled-goal",
                title="Disabled",
                description="Task solving is disabled.",
                scope_targets=(TARGET,),
                acceptance_conditions=(),
            ),
            actor="planner",
        )
    before = event_store.events(RUN_ID)
    legacy_task = event_store.task(RUN_ID)
    assert "task_solving" not in legacy_task.metadata
    assert board.snapshot(RUN_ID).task_solving_enabled is False

    event_store.close()
    task_tables = (
        "runtime_v3_task_goals",
        "runtime_v3_task_facts",
        "runtime_v3_task_intents",
        "runtime_v3_task_intent_edges",
        "runtime_v3_task_hints",
        "runtime_v3_task_leases",
        "runtime_v3_task_worker_traces",
    )
    with sqlite3.connect(database) as connection:
        for table in reversed(task_tables):
            connection.execute(f"DROP TABLE {table}")

    reopened = RuntimeV3SQLiteStore(database)
    assert reopened.events(RUN_ID) == before
    assert reopened.task(RUN_ID).metadata == legacy_task.metadata
    with sqlite3.connect(database) as connection:
        actual = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
    assert set(task_tables) <= actual

    with pytest.raises(ValueError, match="task_solving"):
        TaskSpec(
            task_id="invalid-task-solving",
            objective="Reject an invalid task-solving flag.",
            metadata={"task_solving": {"schema_version": "invalid/1"}},
        )


def test_target_generation_limits_task_board_fact_and_writeback_generation(
    tmp_path: Path,
) -> None:
    _database, event_store, board, _clock = _setup(tmp_path)
    _goal(board)
    _intent(board)
    lease = _lease(board, intent_id="intent-1", worker="worker-a")
    event_store.append_event(
        RUN_ID,
        RunEventType.TARGET_PROVISIONED,
        {"handle": {"target": TARGET, "generation": 2}},
        idempotency_key="generation-before-reconcile",
    )
    with pytest.raises(TaskLeaseConflict):
        board.apply(
            RUN_ID, _trace(lease, trace_id="old-generation-trace"), actor="worker"
        )

    with pytest.raises(StaleTargetGeneration) as stale_info:
        board.apply(
            RUN_ID,
            ProposeTaskIntent(
                intent_id="intent-stale-generation",
                goal_id="goal-1",
                title="Stale generation intent",
                hypothesis="Use the retired endpoint.",
                target=TARGET,
                target_generation=1,
                effect_class=TaskEffectClass.READ_ONLY,
                prerequisites=(),
                depends_on_intent_ids=(),
                requested_budget=TaskBudget(),
                priority=50,
            ),
            actor="planner",
        )
    stale = stale_info.value
    assert stale.expected_generation == 1
    assert stale.actual_generation == 2


def test_task_board_projection_rebuilds_from_the_run_event_stream(
    tmp_path: Path,
) -> None:
    database, _event_store, board, _clock = _setup(tmp_path)
    _goal(board)
    board.apply(
        RUN_ID,
        SetTaskConstraints(
            goal_id="goal-1",
            constraints=(
                {
                    "constraint_id": "constraint-1",
                    "kind": "network",
                    "statement": "Stay inside the authorized target.",
                    "immutable": True,
                },
            ),
        ),
        actor="operator",
    )
    board.apply(
        RUN_ID,
        RecordTaskFact(
            fact_id="fact-1",
            trust_level=TaskFactTrustLevel.OBSERVED_FACT,
            kind="observation",
            summary="Observed a target response.",
            normalized_value={"status": 200},
            target=TARGET,
            target_generation=1,
            observation_id="obs-1",
            evidence_ids=("ev-1",),
            artifact_refs=("artifact-1",),
            source_capability="web.http",
        ),
        actor="platform",
    )
    board.apply(
        RUN_ID,
        AddTaskHint(
            hint_id="hint-1",
            source="operator",
            message="Inspect the route discovered by the last probe.",
            scope="target",
            intent_id="",
            target_generation=1,
            consumes_budget=False,
        ),
        actor="operator",
    )
    board.apply(
        RUN_ID,
        QueueTaskSteer(
            hint_id="steer-1",
            source="operator",
            message="Prefer read-only confirmation before any mutation.",
            scope="run",
            intent_id="intent-1",
            target_generation=1,
        ),
        actor="operator",
    )
    _intent(board)
    lease = _lease(board, intent_id="intent-1", worker="worker-a")
    board.apply(RUN_ID, _trace(lease, trace_id="trace-1"), actor="worker")
    original = board.snapshot(RUN_ID)

    task_tables = (
        "runtime_v3_task_goals",
        "runtime_v3_task_facts",
        "runtime_v3_task_intents",
        "runtime_v3_task_intent_edges",
        "runtime_v3_task_hints",
        "runtime_v3_task_leases",
        "runtime_v3_task_worker_traces",
    )
    with sqlite3.connect(database) as connection:
        for table in task_tables:
            connection.execute(f"DELETE FROM {table}")

    assert board.snapshot(RUN_ID).goals == ()
    rebuilt = board.rebuild(RUN_ID)
    assert rebuilt.model_dump() == original.model_dump()
    metrics = board.metrics(RUN_ID)
    assert metrics.goal_count == 1
    assert metrics.fact_count == 1
    assert metrics.worker_trace_count == 1
    assert metrics.pending_hint_count == 2
