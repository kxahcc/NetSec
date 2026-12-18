from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    LeaseConflict,
    RuntimeV3SQLiteStore,
)
from netsec_agent_framework.runtime_v3.sustained_operation import (  # noqa: E402
    OperationStatus,
    OperationWaitKind,
    RuntimeV3OperationStore,
    SustainedOperationCoordinator,
    SustainedOperationPolicy,
    SustainedOperationSpec,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
)


def _run_id(operation_id: str, sequence: int) -> str:
    return f"{operation_id}-run-{sequence:03d}"


class ScriptedExecutor:
    def __init__(self, store: RuntimeV3SQLiteStore) -> None:
        self.store = store
        self.started: list[str] = []
        self.resumed: list[tuple[str, str]] = []
        self.paused: list[tuple[str, str]] = []
        self.cancelled: list[tuple[str, str]] = []
        self.start_behaviors: dict[int, Callable[[ScriptedExecutor, str], None]] = {}
        self.resume_behaviors: dict[str, Callable[[ScriptedExecutor, str], None]] = {}
        self._leases: dict[str, object] = {}

    def start_sustained_run(self, operation, run) -> None:
        del operation
        run_id = run.run_id
        self.started.append(run_id)
        try:
            self.store.task(run_id)
        except Exception:
            self.store.create_run(
                run_id,
                TaskSpec(
                    task_id=f"task-{run_id}",
                    objective="Sustained operation fixture.",
                    task_type="general",
                ),
            )
            self.store.append_event(
                run_id,
                RunEventType.RUN_STARTED,
                {"task_id": f"task-{run_id}"},
                idempotency_key="fixture-started",
            )
        self._leases[run_id] = self.store.acquire_lease(
            run_id,
            "scripted-run-worker",
            ttl_seconds=3600,
        )
        behavior = self.start_behaviors.get(run.sequence)
        if behavior is None:
            self.complete_succeeded(run_id)
        else:
            behavior(self, run_id)

    def resume_sustained_run(self, operation, run, reason: str) -> None:
        del operation
        run_id = run.run_id
        self.resumed.append((run_id, reason))
        cursor = self.store.latest_sequence(run_id)
        self.store.append_event(
            run_id,
            RunEventType.RUN_RESUMED,
            {
                "event_cursor": cursor,
                "resume_reason": reason,
                "previous_terminal_reason": str(
                    self.store.run_row(run_id)["terminal_reason"] or ""
                ),
            },
            actor="operator",
            idempotency_key=f"fixture-resume:{cursor}",
        )
        behavior = self.resume_behaviors.get(run_id)
        if behavior is None:
            self.complete_succeeded(run_id)
        else:
            behavior(self, run_id)

    def pause_sustained_run(self, operation, run, reason: str) -> None:
        del operation
        self.paused.append((run.run_id, reason))

    def cancel_sustained_run(self, operation, run, reason: str) -> None:
        del operation
        run_id = run.run_id
        self.cancelled.append((run_id, reason))
        status = self.store.run_row(run_id)["status"]
        if status not in {RunStatus.CANCELLED.value, RunStatus.FAILED.value}:
            self.store.append_event(
                run_id,
                RunEventType.RUN_CANCELLED,
                {"reason": TerminationReason.CANCELLED.value},
                actor="operator",
                idempotency_key="fixture-cancelled",
            )

    def complete_succeeded(
        self,
        run_id: str,
        *,
        steps: int = 1,
    ) -> None:
        self.add_steps(run_id, steps)
        self.store.append_event(
            run_id,
            RunEventType.RUN_FINISHED,
            {
                "status": RunStatus.SUCCEEDED.value,
                "reason": TerminationReason.OBJECTIVE_VERIFIED.value,
            },
            idempotency_key="fixture-succeeded",
        )

    def pause_for(self, run_id: str, reason: TerminationReason) -> None:
        self.store.append_event(
            run_id,
            RunEventType.RUN_PAUSED,
            {"reason": reason.value},
            idempotency_key=f"fixture-paused:{reason.value}",
        )

    def add_steps(self, run_id: str, count: int) -> None:
        cursor = self.store.latest_sequence(run_id)
        for offset in range(count):
            self.store.append_event(
                run_id,
                RunEventType.STEP_COMPLETED,
                {"summary": f"fixture step {cursor + offset + 1}"},
                idempotency_key=f"fixture-step:{cursor + offset + 1}",
            )


def _coordinator(
    tmp_path: Path,
    *,
    clock: list[datetime],
    owner: str = "coordinator-a",
    lease_ttl_seconds: int = 60,
) -> tuple[
    RuntimeV3SQLiteStore,
    RuntimeV3OperationStore,
    ScriptedExecutor,
    SustainedOperationCoordinator,
]:
    database = tmp_path / "sustained.sqlite3"
    run_store = RuntimeV3SQLiteStore(database)
    operation_store = RuntimeV3OperationStore(database)
    executor = ScriptedExecutor(run_store)
    coordinator = SustainedOperationCoordinator(
        operation_store=operation_store,
        run_store=run_store,
        executor=executor,
        owner_id=owner,
        lease_ttl_seconds=lease_ttl_seconds,
        clock=lambda: clock[0],
    )
    return run_store, operation_store, executor, coordinator


def _create_operation(
    operation_store: RuntimeV3OperationStore,
    *,
    policy: SustainedOperationPolicy | None = None,
    operation_id: str = "op-1",
) -> None:
    operation_store.create(
        SustainedOperationSpec(
            operation_id=operation_id,
            project_id="project-1",
            work_session_id="session-1",
            objective="Continue bounded runs without losing durable state.",
            run_template={"objective": "bounded run"},
            policy=policy or SustainedOperationPolicy(),
        )
    )


def test_coordinator_persists_bounded_run_chain_and_stops_at_max_runs(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    run_store, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(
        operation_store,
        policy=SustainedOperationPolicy(
            max_runs=2,
            max_total_steps=10,
            max_duration_seconds=3600,
            continue_after_statuses=(RunStatus.SUCCEEDED,),
        ),
    )

    coordinator.tick()
    coordinator.tick()
    coordinator.tick()

    snapshot = coordinator.snapshot("op-1")
    assert executor.started == [
        _run_id("op-1", 1),
        _run_id("op-1", 2),
    ]
    assert [run.sequence for run in snapshot.runs] == [1, 2]
    assert [run.run_id for run in snapshot.runs] == executor.started
    assert all(run.status == RunStatus.SUCCEEDED for run in snapshot.runs)
    assert snapshot.state.status == OperationStatus.SUCCEEDED
    assert snapshot.state.total_steps == 2

    reopened = RuntimeV3OperationStore(tmp_path / "sustained.sqlite3")
    restored = reopened.snapshot("op-1")
    assert restored.state == snapshot.state
    assert [run.run_id for run in restored.runs] == executor.started
    assert run_store.run_row(executor.started[0])["status"] == "succeeded"
    assert run_store.run_row(executor.started[1])["status"] == "succeeded"


def test_waiting_evaluator_is_not_terminal_and_resumes_after_backoff(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    run_store, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(
        operation_store,
        policy=SustainedOperationPolicy(
            retry_backoff_seconds=30,
            max_resume_attempts=2,
            max_duration_seconds=3600,
        ),
    )
    first_run_id = _run_id("op-1", 1)
    executor.start_behaviors[1] = lambda fixture, run_id: fixture.pause_for(
        run_id,
        TerminationReason.EVALUATOR_PENDING,
    )
    executor.resume_behaviors[first_run_id] = (
        lambda fixture, run_id: fixture.complete_succeeded(run_id)
    )

    coordinator.tick()
    coordinator.tick()

    waiting = coordinator.snapshot("op-1")
    assert waiting.state.status == OperationStatus.WAITING
    assert waiting.state.wait.kind == OperationWaitKind.TIMER
    assert waiting.state.wait.reason == TerminationReason.EVALUATOR_PENDING.value
    assert waiting.state.wait.next_wakeup_at == now + timedelta(seconds=30)
    assert executor.resumed == []

    clock[0] = now + timedelta(seconds=29)
    coordinator.tick()
    assert executor.resumed == []

    clock[0] = now + timedelta(seconds=30)
    coordinator.tick()
    assert executor.resumed == [
        (first_run_id, TerminationReason.EVALUATOR_PENDING.value)
    ]

    coordinator.tick()
    completed = coordinator.snapshot("op-1")
    assert completed.state.status == OperationStatus.SUCCEEDED
    assert run_store.run_row(first_run_id)["status"] == "succeeded"


def test_approval_wait_requires_a_durable_decision_before_resume(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    run_store, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(operation_store)
    run_id = _run_id("op-1", 1)
    executor.start_behaviors[1] = lambda fixture, item: fixture.pause_for(
        item,
        TerminationReason.AWAITING_APPROVAL,
    )
    executor.resume_behaviors[run_id] = (
        lambda fixture, item: fixture.complete_succeeded(item)
    )

    coordinator.tick()
    coordinator.tick()
    waiting = coordinator.snapshot("op-1")
    assert waiting.state.status == OperationStatus.WAITING
    assert waiting.state.wait.kind == OperationWaitKind.SIGNAL
    assert waiting.state.wait.signal == "approval_decided"
    assert waiting.state.wait.next_wakeup_at is None

    clock[0] = now + timedelta(hours=2)
    coordinator.tick()
    assert executor.resumed == []

    cursor = run_store.latest_sequence(run_id)
    run_store.append_event(
        run_id,
        RunEventType.APPROVAL_DECIDED,
        {"approval_id": "approval-1", "decision": "approved"},
        actor="operator",
        idempotency_key=f"fixture-approval:{cursor}",
    )
    coordinator = SustainedOperationCoordinator(
        operation_store=operation_store,
        run_store=run_store,
        executor=executor,
        owner_id="coordinator-restarted",
        clock=lambda: clock[0],
    )
    coordinator.tick()
    assert executor.resumed == [(run_id, "approval_decided")]
    coordinator.tick()
    assert coordinator.snapshot("op-1").state.status == OperationStatus.SUCCEEDED


def test_operation_lease_takeover_fences_the_stale_owner_and_avoids_duplicate_runs(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    run_store, operation_store, executor, coordinator_b = _coordinator(
        tmp_path,
        clock=clock,
        owner="coordinator-b",
        lease_ttl_seconds=10,
    )
    _create_operation(operation_store)
    lease_a = operation_store.acquire_lease(
        "op-1",
        "coordinator-a",
        ttl_seconds=10,
        now=now,
    )

    clock[0] = now + timedelta(seconds=11)
    coordinator_b.tick()

    taken_over = operation_store.acquire_lease(
        "op-1",
        "coordinator-b",
        ttl_seconds=10,
        now=clock[0],
    )
    assert taken_over.revision > lease_a.revision
    current = operation_store.snapshot("op-1")
    with pytest.raises(LeaseConflict):
        operation_store.mutate(
            "op-1",
            expected_version=current.version,
            lease=lease_a,
            state=current.state,
        )

    coordinator_b.tick()
    assert executor.started == [_run_id("op-1", 1)]
    assert len(operation_store.snapshot("op-1").runs) == 1
    operation_store.release_lease(taken_over)
    assert run_store.run_row(_run_id("op-1", 1))["status"] == "succeeded"


def test_operation_budget_pauses_instead_of_claiming_success(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    _, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(
        operation_store,
        policy=SustainedOperationPolicy(
            max_total_steps=2,
            retry_backoff_seconds=10,
            max_duration_seconds=3600,
        ),
    )

    def pause_after_steps(fixture: ScriptedExecutor, run_id: str) -> None:
        fixture.add_steps(run_id, 2)
        fixture.pause_for(run_id, TerminationReason.EVALUATOR_PENDING)

    executor.start_behaviors[1] = pause_after_steps
    coordinator.tick()
    coordinator.tick()

    snapshot = coordinator.snapshot("op-1")
    assert snapshot.state.status == OperationStatus.PAUSED
    assert snapshot.state.wait.reason == "operation_budget_exhausted"
    assert snapshot.state.total_steps == 2

    clock[0] = now + timedelta(hours=1)
    coordinator.tick()
    assert executor.resumed == []


def test_time_window_stops_scheduling_and_cancels_the_active_run(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    run_store, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(
        operation_store,
        policy=SustainedOperationPolicy(
            max_duration_seconds=10,
            continue_after_statuses=(RunStatus.SUCCEEDED,),
        ),
    )
    executor.start_behaviors[1] = lambda fixture, run_id: fixture.add_steps(run_id, 1)

    coordinator.tick()
    clock[0] = now + timedelta(seconds=11)
    coordinator.tick()

    snapshot = coordinator.snapshot("op-1")
    assert snapshot.state.status == OperationStatus.PARTIAL
    assert snapshot.state.wait.reason == "time_window_exhausted"
    assert snapshot.runs[0].status == RunStatus.CANCELLED
    assert executor.cancelled == [
        (_run_id("op-1", 1), "operation_time_window_exhausted")
    ]
    assert run_store.run_row(_run_id("op-1", 1))["status"] == "cancelled"

    coordinator.tick()
    assert executor.started == [_run_id("op-1", 1)]


def test_operation_cancel_propagates_and_no_later_run_is_started(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    run_store, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(
        operation_store,
        policy=SustainedOperationPolicy(
            continue_after_statuses=(RunStatus.SUCCEEDED,),
        ),
    )
    executor.start_behaviors[1] = lambda fixture, run_id: fixture.add_steps(run_id, 1)

    coordinator.tick()
    snapshot = coordinator.cancel("op-1", reason="operator_cancel")

    assert snapshot.state.status == OperationStatus.CANCELLED
    assert snapshot.state.wait.reason == "operator_cancel"
    assert snapshot.runs[0].status == RunStatus.CANCELLED
    assert executor.cancelled == [(_run_id("op-1", 1), "operator_cancel")]
    assert run_store.run_row(_run_id("op-1", 1))["status"] == "cancelled"

    coordinator.tick()
    assert executor.started == [_run_id("op-1", 1)]


def test_unverified_mutation_blocks_continuation_and_success(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    run_store, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(
        operation_store,
        policy=SustainedOperationPolicy(
            continue_after_statuses=(RunStatus.SUCCEEDED,),
        ),
    )
    run_id = _run_id("op-1", 1)

    def finish_with_unclean_mutation(
        fixture: ScriptedExecutor,
        item: str,
    ) -> None:
        fixture.store.append_event(
            item,
            RunEventType.MUTATION_STARTED,
            {"mutation_id": "mutation-1", "summary": "side effect"},
            idempotency_key="fixture-mutation-started",
        )
        fixture.add_steps(item, 1)
        fixture.store.append_event(
            item,
            RunEventType.RUN_FINISHED,
            {
                "status": RunStatus.PARTIAL.value,
                "reason": TerminationReason.TOOL_FAILED.value,
            },
            idempotency_key="fixture-partial",
        )

    executor.start_behaviors[1] = finish_with_unclean_mutation
    coordinator.tick()
    coordinator.tick()

    snapshot = coordinator.snapshot("op-1")
    assert snapshot.state.status == OperationStatus.WAITING
    assert snapshot.state.wait.signal == "cleanup_verified"
    assert snapshot.state.wait.reason == "cleanup_required"
    assert len(snapshot.runs) == 1
    assert executor.started == [run_id]
    assert run_store.run_row(run_id)["status"] == "partial"


def test_reserved_run_is_reused_after_a_crash_before_start(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    _, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(
        operation_store,
        policy=SustainedOperationPolicy(
            retry_backoff_seconds=15,
            max_duration_seconds=3600,
        ),
    )
    original_start = executor.start_sustained_run
    calls = 0

    def fail_once(operation, run) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("simulated node crash before run start")
        original_start(operation, run)

    executor.start_sustained_run = fail_once
    coordinator.tick()
    waiting = coordinator.snapshot("op-1")
    assert waiting.state.status == OperationStatus.WAITING
    assert waiting.state.wait.reason == "run_start_failed:RuntimeError"
    assert [run.run_id for run in waiting.runs] == [_run_id("op-1", 1)]
    assert executor.started == []

    clock[0] = now + timedelta(seconds=15)
    coordinator.tick()
    coordinator.tick()

    completed = coordinator.snapshot("op-1")
    assert completed.state.status == OperationStatus.SUCCEEDED
    assert executor.started == [_run_id("op-1", 1)]
    assert [run.sequence for run in completed.runs] == [1]


def test_provider_failure_waits_then_resumes_the_same_bounded_run(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    run_store, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(
        operation_store,
        policy=SustainedOperationPolicy(
            retry_backoff_seconds=20,
            max_resume_attempts=2,
            max_duration_seconds=3600,
        ),
    )
    run_id = _run_id("op-1", 1)

    def finish_with_provider_failure(
        fixture: ScriptedExecutor,
        item: str,
    ) -> None:
        fixture.add_steps(item, 1)
        fixture.store.append_event(
            item,
            RunEventType.RUN_FINISHED,
            {
                "status": RunStatus.FAILED.value,
                "reason": TerminationReason.PROVIDER_FAILED.value,
            },
            idempotency_key="fixture-provider-failed",
        )

    executor.start_behaviors[1] = finish_with_provider_failure
    executor.resume_behaviors[run_id] = (
        lambda fixture, item: fixture.complete_succeeded(item)
    )
    coordinator.tick()
    coordinator.tick()

    waiting = coordinator.snapshot("op-1")
    assert waiting.state.status == OperationStatus.WAITING
    assert waiting.state.wait.reason == TerminationReason.PROVIDER_FAILED.value
    assert waiting.state.wait.next_wakeup_at == now + timedelta(seconds=20)
    assert run_store.run_row(run_id)["status"] == "failed"
    assert executor.resumed == []

    clock[0] = now + timedelta(seconds=20)
    coordinator.tick()
    assert executor.resumed == [(run_id, "provider_failed")]
    coordinator.tick()
    completed = coordinator.snapshot("op-1")
    assert completed.state.status == OperationStatus.SUCCEEDED
    assert len(completed.runs) == 1


def test_explicit_manual_resume_can_wake_an_exhausted_recoverable_run(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    _, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(
        operation_store,
        policy=SustainedOperationPolicy(
            max_resume_attempts=0,
            max_duration_seconds=3600,
        ),
    )
    run_id = _run_id("op-1", 1)

    def provider_failed(fixture: ScriptedExecutor, item: str) -> None:
        fixture.add_steps(item, 1)
        fixture.store.append_event(
            item,
            RunEventType.RUN_FINISHED,
            {
                "status": RunStatus.FAILED.value,
                "reason": TerminationReason.PROVIDER_FAILED.value,
            },
            idempotency_key="fixture-manual-provider-failed",
        )

    executor.start_behaviors[1] = provider_failed
    executor.resume_behaviors[run_id] = (
        lambda fixture, item: fixture.complete_succeeded(item)
    )
    coordinator.tick()
    coordinator.tick()
    waiting = coordinator.snapshot("op-1")
    assert waiting.state.status == OperationStatus.WAITING
    assert waiting.state.wait.kind == OperationWaitKind.SIGNAL
    assert waiting.state.wait.signal == "manual_resume"

    coordinator.signal("op-1", "manual_resume")
    coordinator.tick()
    assert executor.resumed == [(run_id, "manual_resume")]
    coordinator.tick()
    assert coordinator.snapshot("op-1").state.status == OperationStatus.SUCCEEDED


def test_operation_pause_blocks_scheduling_until_explicit_resume(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    _, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(operation_store)
    run_id = _run_id("op-1", 1)
    executor.start_behaviors[1] = lambda fixture, item: fixture.pause_for(
        item,
        TerminationReason.EVALUATOR_PENDING,
    )
    executor.resume_behaviors[run_id] = (
        lambda fixture, item: fixture.complete_succeeded(item)
    )
    coordinator.tick()
    coordinator.tick()
    paused = coordinator.pause("op-1", reason="operator_hold")
    assert paused.state.status == OperationStatus.PAUSED
    assert executor.paused == [(run_id, "operator_hold")]

    clock[0] = now + timedelta(hours=1)
    coordinator.tick()
    assert executor.resumed == []

    coordinator.resume("op-1")
    assert executor.resumed == [(run_id, "operator_resume")]
    coordinator.tick()
    assert coordinator.snapshot("op-1").state.status == OperationStatus.SUCCEEDED


def test_operator_resume_on_an_active_run_does_not_leak_a_future_signal(
    tmp_path: Path,
) -> None:
    now = datetime.now(timezone.utc)
    clock = [now]
    _, operation_store, executor, coordinator = _coordinator(
        tmp_path,
        clock=clock,
    )
    _create_operation(operation_store)
    executor.start_behaviors[1] = (
        lambda fixture, item: fixture.add_steps(item, 1)
    )
    coordinator.tick()

    resumed = coordinator.resume("op-1")

    assert resumed.state.status == OperationStatus.ACTIVE
    assert resumed.state.accepted_signal == ""
    assert resumed.runs[0].status == RunStatus.RUNNING
