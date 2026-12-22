from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol

from netsec_runtime_v3_contracts import RunStatus

from agent.runtime.event_store import LeaseConflict, RuntimeV3SQLiteStore
from agent.runtime.operation_controls import OperationControlPlane
from agent.runtime.operation_contracts import (
    TERMINAL_OPERATION_STATUSES,
    OperationRunRecord,
    OperationStatus,
    OperationWait,
    OperationWaitKind,
    SustainedOperationSnapshot,
    SustainedOperationState,
)
from agent.runtime.operation_decisions import (
    DecisionKind,
    OperationDecision,
    plan_paused,
    plan_terminal,
)
from agent.runtime.operation_store import RuntimeV3OperationStore
from agent.runtime.operation_run_view import (
    RunView,
    apply_run_view,
    read_run,
    run_lease_active,
)


class SustainedRunExecutor(Protocol):
    def start_sustained_run(
        self,
        operation: SustainedOperationSnapshot,
        run: OperationRunRecord,
    ) -> None: ...

    def resume_sustained_run(
        self,
        operation: SustainedOperationSnapshot,
        run: OperationRunRecord,
        reason: str,
    ) -> None: ...

    def pause_sustained_run(
        self,
        operation: SustainedOperationSnapshot,
        run: OperationRunRecord,
        reason: str,
    ) -> None: ...

    def cancel_sustained_run(
        self,
        operation: SustainedOperationSnapshot,
        run: OperationRunRecord,
        reason: str,
    ) -> None: ...


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _run_id(operation_id: str, sequence: int) -> str:
    return f"{operation_id}-run-{sequence:03d}"


class SustainedOperationCoordinator:
    """One leased scheduler over bounded Durable Runs.

    Run events and checkpoints remain authoritative. This class only records
    long-lived scheduling intent and delegates every action to the RunManager.
    """

    def __init__(
        self,
        *,
        operation_store: RuntimeV3OperationStore,
        run_store: RuntimeV3SQLiteStore,
        executor: SustainedRunExecutor,
        owner_id: str,
        lease_ttl_seconds: int = 120,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.operation_store = operation_store
        self.run_store = run_store
        self.executor = executor
        self.owner_id = owner_id
        self.lease_ttl_seconds = max(1, int(lease_ttl_seconds))
        self._clock = clock or _utc_now
        self.controls = OperationControlPlane(
            operation_store=operation_store,
            run_store=run_store,
            executor=executor,
            owner_id=owner_id,
            lease_ttl_seconds=self.lease_ttl_seconds,
            clock=self._clock,
            advance=self._advance,
        )

    def snapshot(self, operation_id: str) -> SustainedOperationSnapshot:
        return self.operation_store.snapshot(operation_id)

    def tick(
        self,
        *,
        now: datetime | None = None,
    ) -> tuple[SustainedOperationSnapshot, ...]:
        current = self._now(now)
        changed: list[SustainedOperationSnapshot] = []
        for candidate in self.operation_store.list_operations(limit=None):
            if candidate.state.status == OperationStatus.PAUSED:
                continue
            wait = candidate.state.wait
            if (
                candidate.state.status == OperationStatus.WAITING
                and wait.kind == OperationWaitKind.TIMER
                and wait.next_wakeup_at is not None
                and wait.next_wakeup_at > current
            ):
                continue
            lease = None
            try:
                lease = self.operation_store.acquire_lease(
                    candidate.spec.operation_id,
                    self.owner_id,
                    ttl_seconds=self.lease_ttl_seconds,
                    now=current,
                )
                snapshot = self.operation_store.snapshot(
                    candidate.spec.operation_id
                )
                if snapshot.state.status in TERMINAL_OPERATION_STATUSES:
                    continue
                before = snapshot.version
                if snapshot.state.cancel_requested:
                    snapshot = self.controls.finalize_cancel(
                        snapshot, lease, current
                    )
                else:
                    snapshot = self._advance(snapshot, lease, current)
                if snapshot.version != before:
                    changed.append(snapshot)
            except LeaseConflict:
                continue
            finally:
                if lease is not None:
                    self.operation_store.release_lease(lease)
        return tuple(changed)

    def signal(
        self,
        operation_id: str,
        signal: str,
        *,
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        return self.controls.signal(operation_id, signal, now=now)

    def signal_run(
        self,
        run_id: str,
        signal: str,
        *,
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot | None:
        return self.controls.signal_run(run_id, signal, now=now)

    def pause(
        self,
        operation_id: str,
        *,
        reason: str = "operator_request",
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        return self.controls.pause(
            operation_id, reason=reason, now=now
        )

    def resume(
        self,
        operation_id: str,
        *,
        max_total_steps: int | None = None,
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        return self.controls.resume(
            operation_id,
            max_total_steps=max_total_steps,
            now=now,
        )

    def cancel(
        self,
        operation_id: str,
        *,
        reason: str = "operator_cancel",
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        return self.controls.cancel(
            operation_id, reason=reason, now=now
        )

    def _now(self, override: datetime | None = None) -> datetime:
        value = override or self._clock()
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @staticmethod
    def _current_run(
        snapshot: SustainedOperationSnapshot,
    ) -> OperationRunRecord | None:
        if not snapshot.runs:
            return None
        return snapshot.state.find_run(snapshot.state.current_run_id) or snapshot.runs[-1]

    def _advance(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        snapshot = self._observe_current(snapshot, lease, now)
        run = self._current_run(snapshot)
        data = read_run(self.run_store, run.run_id) if run is not None else None
        if snapshot.state.accepted_signal == "operator_resume" and (
            run is None
            or data is None
            or data.status not in {RunStatus.PAUSED, RunStatus.FAILED}
        ):
            state = snapshot.state.model_copy(
                update={
                    "accepted_signal": "",
                    "accepted_signal_run_id": "",
                }
            )
            snapshot = self._mutate(snapshot, lease, state, now)
        if run is None:
            if self._deadline_reached(snapshot, now):
                return self._terminalize(
                    snapshot, lease, OperationStatus.FAILED,
                    "time_window_exhausted", now,
                )
            return self._reserve_and_start(snapshot, lease, now)
        if data is None:
            if self._deadline_reached(snapshot, now):
                return self._terminalize(
                    snapshot, lease,
                    OperationStatus.PARTIAL
                    if snapshot.state.total_steps else OperationStatus.FAILED,
                    "time_window_exhausted", now,
                )
            return self._start_reserved(snapshot, lease, run, now)
        if data.status in {
            RunStatus.SUCCEEDED, RunStatus.PARTIAL,
            RunStatus.FAILED, RunStatus.CANCELLED,
        }:
            return self._apply_decision(
                snapshot,
                run,
                lease,
                plan_terminal(snapshot, run, data, now),
                now,
            )
        if self._deadline_reached(snapshot, now):
            return self._deadline_stop(snapshot, lease, run, data, now)
        if data.status == RunStatus.PLANNED:
            if run_lease_active(self.run_store, run.run_id, now):
                return snapshot
            return self._start_reserved(snapshot, lease, run, now)
        if data.status == RunStatus.RUNNING:
            if run_lease_active(self.run_store, run.run_id, now):
                return snapshot
            return self._resume_run(
                snapshot, lease, run,
                reason="orphan_run_recovery", now=now,
            )
        return self._apply_decision(
            snapshot,
            run,
            lease,
            plan_paused(snapshot, run, data, now),
            now,
        )

    def _observe_current(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        run = self._current_run(snapshot)
        if run is None:
            return snapshot
        data = read_run(self.run_store, run.run_id)
        if data is None:
            return snapshot
        observed = apply_run_view(snapshot, run, data, now)
        if observed.state == snapshot.state:
            return snapshot
        return self._mutate(snapshot, lease, observed.state, now)

    def _reserve_and_start(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        policy = snapshot.spec.policy
        if snapshot.state.total_steps >= policy.max_total_steps:
            return self._pause_for_budget(snapshot, lease, now)
        if snapshot.state.runs_started >= policy.max_runs:
            return self._terminalize(
                snapshot, lease, OperationStatus.SUCCEEDED,
                "max_runs_reached", now,
            )
        sequence = snapshot.state.runs_started + 1
        record = OperationRunRecord(
            operation_id=snapshot.spec.operation_id,
            sequence=sequence,
            run_id=_run_id(snapshot.spec.operation_id, sequence),
            status=RunStatus.PLANNED,
            updated_at=now,
        )
        state = snapshot.state.model_copy(
            update={
                "status": OperationStatus.ACTIVE,
                "current_run_id": record.run_id,
                "runs": (*snapshot.runs, record),
                "wait": OperationWait(),
                "accepted_signal": "",
                "accepted_signal_run_id": "",
            }
        )
        reserved = self._mutate(snapshot, lease, state, now)
        return self._start_reserved(reserved, lease, record, now)

    def _start_reserved(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        run: OperationRunRecord,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        try:
            self.executor.start_sustained_run(snapshot, run)
        except Exception as exc:  # noqa: BLE001 - scheduler reports the failure
            return self._wait_timer(
                snapshot, lease, "run_start_failed", now,
                detail=type(exc).__name__,
            )
        return snapshot

    def _apply_decision(
        self,
        snapshot: SustainedOperationSnapshot,
        run: OperationRunRecord,
        lease,
        decision: OperationDecision,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        if decision.kind == DecisionKind.NONE:
            return snapshot
        if decision.kind == DecisionKind.RESUME:
            return self._resume_run(
                snapshot,
                lease,
                run,
                reason=decision.reason,
                now=now,
                signal_cursor=decision.signal_cursor,
            )
        if decision.kind == DecisionKind.WAIT_TIMER:
            return self._wait_timer(
                snapshot,
                lease,
                decision.reason,
                now,
                next_wakeup=decision.next_wakeup_at,
            )
        if decision.kind == DecisionKind.WAIT_SIGNAL:
            return self._wait_signal(
                snapshot,
                lease,
                decision.reason,
                decision.signal,
                now,
            )
        if decision.kind == DecisionKind.PAUSE_BUDGET:
            return self._pause_for_budget(snapshot, lease, now)
        if decision.kind == DecisionKind.CONTINUE:
            return self._reserve_and_start(snapshot, lease, now)
        return self._terminalize(
            snapshot,
            lease,
            decision.status or OperationStatus.FAILED,
            decision.reason,
            now,
        )

    def _resume_run(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        run: OperationRunRecord,
        *,
        reason: str,
        now: datetime,
        signal_cursor: int = 0,
    ) -> SustainedOperationSnapshot:
        updated_run = run.model_copy(
            update={
                "resume_attempts": run.resume_attempts + 1,
                "updated_at": now,
            }
        )
        runs = tuple(
            updated_run if item.run_id == run.run_id else item
            for item in snapshot.runs
        )
        state = snapshot.state.model_copy(
            update={
                "status": OperationStatus.ACTIVE,
                "runs": runs,
                "wait": OperationWait(),
                "accepted_signal": "",
                "accepted_signal_run_id": "",
                "last_consumed_signal_cursor": max(
                    snapshot.state.last_consumed_signal_cursor,
                    signal_cursor,
                ),
            }
        )
        updated = self._mutate(snapshot, lease, state, now)
        try:
            self.executor.resume_sustained_run(updated, updated_run, reason)
        except Exception as exc:  # noqa: BLE001 - remain retryable and truthful
            return self._wait_timer(
                updated, lease, "run_resume_failed", now,
                detail=type(exc).__name__,
            )
        return updated

    def _deadline_stop(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        run: OperationRunRecord,
        data: RunView,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        if data.status in {RunStatus.PLANNED, RunStatus.RUNNING}:
            try:
                self.executor.cancel_sustained_run(
                    snapshot, run, "operation_time_window_exhausted",
                )
            except Exception:
                pass
            after_cancel = read_run(self.run_store, run.run_id)
            if after_cancel is not None:
                snapshot = apply_run_view(snapshot, run, after_cancel, now)
        progress = snapshot.state.total_steps > 0 or any(
            item.status not in {RunStatus.PLANNED, RunStatus.FAILED}
            for item in snapshot.runs
        )
        return self._terminalize(
            snapshot, lease,
            OperationStatus.PARTIAL if progress else OperationStatus.FAILED,
            "time_window_exhausted", now,
        )

    def _pause_for_budget(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        state = snapshot.state.model_copy(
            update={
                "status": OperationStatus.PAUSED,
                "wait": OperationWait(reason="operation_budget_exhausted"),
            }
        )
        return self._mutate(snapshot, lease, state, now)

    def _wait_timer(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        reason: str,
        now: datetime,
        *,
        detail: str = "",
        next_wakeup: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        state = snapshot.state.model_copy(
            update={
                "status": OperationStatus.WAITING,
                "wait": OperationWait(
                    kind=OperationWaitKind.TIMER,
                    reason=f"{reason}:{detail}"[:400] if detail else reason,
                    next_wakeup_at=next_wakeup
                    or now
                    + timedelta(
                        seconds=snapshot.spec.policy.retry_backoff_seconds
                    ),
                ),
            }
        )
        return self._mutate(snapshot, lease, state, now)

    def _wait_signal(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        reason: str,
        signal: str,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        wait = snapshot.state.wait
        if (
            snapshot.state.status == OperationStatus.WAITING
            and wait.kind == OperationWaitKind.SIGNAL
            and wait.reason == reason
            and wait.signal == signal
        ):
            return snapshot
        state = snapshot.state.model_copy(
            update={
                "status": OperationStatus.WAITING,
                "wait": OperationWait(
                    kind=OperationWaitKind.SIGNAL,
                    reason=reason[:400],
                    signal=signal,
                ),
            }
        )
        return self._mutate(snapshot, lease, state, now)

    def _terminalize(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        status: OperationStatus,
        reason: str,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        state = snapshot.state.model_copy(
            update={
                "status": status,
                "wait": OperationWait(reason=reason[:400]),
                "accepted_signal": "",
                "accepted_signal_run_id": "",
            }
        )
        return self._mutate(snapshot, lease, state, now)

    def _mutate(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        state: SustainedOperationState,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        return self.operation_store.mutate(
            snapshot.spec.operation_id,
            expected_version=snapshot.version,
            lease=lease,
            state=state,
            now=now,
        )

    @staticmethod
    def _deadline_reached(
        snapshot: SustainedOperationSnapshot,
        now: datetime,
    ) -> bool:
        deadline = snapshot.created_at + timedelta(
            seconds=snapshot.spec.policy.max_duration_seconds
        )
        return now >= deadline
