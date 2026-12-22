from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from netsec_runtime_v3_contracts import RunStatus

from agent.runtime.event_store import RuntimeV3SQLiteStore
from agent.runtime.operation_contracts import (
    TERMINAL_OPERATION_STATUSES,
    OperationRunRecord,
    OperationStatus,
    OperationWait,
    OperationWaitKind,
    SustainedOperationSnapshot,
)
from agent.runtime.operation_run_view import RunView, apply_run_view, read_run
from agent.runtime.operation_store import RuntimeV3OperationStore


class OperationControlPlane:
    """Explicit operator commands over one leased Sustained Operation."""

    def __init__(
        self,
        *,
        operation_store: RuntimeV3OperationStore,
        run_store: RuntimeV3SQLiteStore,
        executor,
        owner_id: str,
        lease_ttl_seconds: int,
        clock: Callable[[], datetime],
        advance: Callable[[SustainedOperationSnapshot, object, datetime], SustainedOperationSnapshot],
    ) -> None:
        self.operation_store = operation_store
        self.run_store = run_store
        self.executor = executor
        self.owner_id = owner_id
        self.lease_ttl_seconds = lease_ttl_seconds
        self.clock = clock
        self.advance = advance

    def _now(self, override: datetime | None = None) -> datetime:
        value = override or self.clock()
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )

    def _lease(self, operation_id: str, now: datetime):
        return self.operation_store.acquire_lease(
            operation_id,
            self.owner_id,
            ttl_seconds=self.lease_ttl_seconds,
            now=now,
        )

    @staticmethod
    def _current_run(
        snapshot: SustainedOperationSnapshot,
    ) -> OperationRunRecord | None:
        if not snapshot.runs:
            return None
        return snapshot.state.find_run(snapshot.state.current_run_id) or snapshot.runs[-1]

    @staticmethod
    def _mutate(
        operation_store: RuntimeV3OperationStore,
        snapshot: SustainedOperationSnapshot,
        lease,
        state,
        now: datetime,
        *,
        spec=None,
    ) -> SustainedOperationSnapshot:
        return operation_store.mutate(
            snapshot.spec.operation_id,
            expected_version=snapshot.version,
            lease=lease,
            state=state,
            spec=spec,
            now=now,
        )

    def signal(
        self,
        operation_id: str,
        signal: str,
        *,
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        normalized = signal.strip()
        if not normalized:
            raise ValueError("operation signal is required")
        current = self._now(now)
        lease = self._lease(operation_id, current)
        try:
            snapshot = self.operation_store.snapshot(operation_id)
            wait = snapshot.state.wait
            if (
                snapshot.state.status in TERMINAL_OPERATION_STATUSES
                or snapshot.state.status != OperationStatus.WAITING
                or wait.kind != OperationWaitKind.SIGNAL
                or wait.signal != normalized
            ):
                return snapshot
            state = snapshot.state.model_copy(
                update={
                    "status": OperationStatus.ACTIVE,
                    "wait": OperationWait(),
                    "accepted_signal": normalized,
                    "accepted_signal_run_id": snapshot.state.current_run_id,
                }
            )
            return self._mutate(
                self.operation_store, snapshot, lease, state, current
            )
        finally:
            self.operation_store.release_lease(lease)

    def signal_run(
        self,
        run_id: str,
        signal: str,
        *,
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot | None:
        operation = self.operation_store.find_operation_for_run(run_id)
        if operation is None:
            return None
        return self.signal(operation.spec.operation_id, signal, now=now)

    def pause(
        self,
        operation_id: str,
        *,
        reason: str,
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        current = self._now(now)
        lease = self._lease(operation_id, current)
        try:
            snapshot = self.operation_store.snapshot(operation_id)
            if snapshot.state.status in TERMINAL_OPERATION_STATUSES:
                return snapshot
            state = snapshot.state.model_copy(
                update={
                    "status": OperationStatus.PAUSED,
                    "wait": OperationWait(reason=reason[:400]),
                    "accepted_signal": "",
                    "accepted_signal_run_id": "",
                }
            )
            updated = self._mutate(
                self.operation_store, snapshot, lease, state, current
            )
            run = self._current_run(updated)
            if run is not None:
                try:
                    self.executor.pause_sustained_run(updated, run, reason)
                except Exception:
                    pass
            return updated
        finally:
            self.operation_store.release_lease(lease)

    def resume(
        self,
        operation_id: str,
        *,
        max_total_steps: int | None = None,
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        current = self._now(now)
        lease = self._lease(operation_id, current)
        try:
            snapshot = self.operation_store.snapshot(operation_id)
            if snapshot.state.status in TERMINAL_OPERATION_STATUSES:
                raise ValueError("terminal sustained operation cannot be resumed")
            spec = snapshot.spec
            if max_total_steps is not None:
                if max_total_steps <= spec.policy.max_total_steps:
                    raise ValueError("max_total_steps must increase")
                spec = spec.model_copy(
                    update={
                        "policy": spec.policy.model_copy(
                            update={"max_total_steps": int(max_total_steps)}
                        )
                    }
                )
            state = snapshot.state.model_copy(
                update={
                    "status": OperationStatus.ACTIVE,
                    "wait": OperationWait(),
                    "cancel_requested": False,
                    "accepted_signal": "operator_resume",
                    "accepted_signal_run_id": snapshot.state.current_run_id,
                }
            )
            updated = self._mutate(
                self.operation_store,
                snapshot,
                lease,
                state,
                current,
                spec=spec,
            )
            return self.advance(updated, lease, current)
        finally:
            self.operation_store.release_lease(lease)

    def cancel(
        self,
        operation_id: str,
        *,
        reason: str,
        now: datetime | None = None,
    ) -> SustainedOperationSnapshot:
        current = self._now(now)
        lease = self._lease(operation_id, current)
        try:
            snapshot = self.operation_store.snapshot(operation_id)
            if snapshot.state.status in TERMINAL_OPERATION_STATUSES:
                return snapshot
            state = snapshot.state.model_copy(
                update={
                    "status": OperationStatus.WAITING,
                    "wait": OperationWait(reason=reason[:400]),
                    "cancel_requested": True,
                    "accepted_signal": "",
                    "accepted_signal_run_id": "",
                }
            )
            updated = self._mutate(
                self.operation_store, snapshot, lease, state, current
            )
            return self.finalize_cancel(updated, lease, current)
        finally:
            self.operation_store.release_lease(lease)

    def finalize_cancel(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        run = self._current_run(snapshot)
        reason = snapshot.state.wait.reason or "operator_cancel"
        if run is None:
            return self._terminalize(snapshot, lease, reason, now)
        data = read_run(self.run_store, run.run_id)
        if data is None:
            cancelled = RunView(
                status=RunStatus.CANCELLED,
                reason=reason,
                cursor=run.event_cursor,
                step_count=run.step_count,
                events=(),
            )
            snapshot = apply_run_view(snapshot, run, cancelled, now)
            return self._terminalize(snapshot, lease, reason, now)
        if data is not None and data.status in {
            RunStatus.SUCCEEDED,
            RunStatus.PARTIAL,
            RunStatus.FAILED,
            RunStatus.CANCELLED,
        }:
            snapshot = apply_run_view(snapshot, run, data, now)
            return self._terminalize(snapshot, lease, reason, now)
        try:
            self.executor.cancel_sustained_run(snapshot, run, reason)
        except Exception:
            return snapshot
        data = read_run(self.run_store, run.run_id)
        if data is not None and data.status in {
            RunStatus.SUCCEEDED,
            RunStatus.PARTIAL,
            RunStatus.FAILED,
            RunStatus.CANCELLED,
        }:
            snapshot = apply_run_view(snapshot, run, data, now)
            return self._terminalize(snapshot, lease, reason, now)
        return snapshot

    def _terminalize(
        self,
        snapshot: SustainedOperationSnapshot,
        lease,
        reason: str,
        now: datetime,
    ) -> SustainedOperationSnapshot:
        state = snapshot.state.model_copy(
            update={
                "status": OperationStatus.CANCELLED,
                "wait": OperationWait(reason=reason[:400]),
                "accepted_signal": "",
                "accepted_signal_run_id": "",
            }
        )
        return self._mutate(self.operation_store, snapshot, lease, state, now)
