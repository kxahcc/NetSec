from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from netsec_runtime_v3_contracts import (
    RunEvent,
    RunEventType,
    RunStatus,
    TerminationReason,
)

from agent.runtime.event_store import EventStoreError, RuntimeV3SQLiteStore
from agent.runtime.operation_contracts import (
    OperationRunRecord,
    OperationStatus,
    SustainedOperationSnapshot,
)


@dataclass(frozen=True)
class RunView:
    status: RunStatus
    reason: str
    cursor: int
    step_count: int
    events: tuple[RunEvent, ...]


def read_run(run_store: RuntimeV3SQLiteStore, run_id: str) -> RunView | None:
    try:
        row = run_store.run_row(run_id)
        events = run_store.events(run_id)
    except EventStoreError:
        return None
    return RunView(
        status=RunStatus(str(row["status"])),
        reason=str(row["terminal_reason"] or ""),
        cursor=events[-1].sequence if events else 0,
        step_count=sum(
            event.event_type == RunEventType.STEP_COMPLETED for event in events
        ),
        events=events,
    )


def run_lease_active(
    run_store: RuntimeV3SQLiteStore,
    run_id: str,
    now: datetime,
) -> bool:
    lease = run_store.run_lease(run_id)
    return lease is not None and lease.expires_at > now


def expected_signal(reason: TerminationReason) -> str:
    return {
        TerminationReason.AWAITING_APPROVAL: "approval_decided",
        TerminationReason.AWAITING_USER: "user_input",
        TerminationReason.EVALUATOR_PENDING: "evaluator_feedback",
        TerminationReason.VERIFICATION_PENDING: "verification_ready",
    }.get(reason, "manual_resume")


def durable_signal(
    events: tuple[RunEvent, ...],
    reason: TerminationReason,
    consumed_cursor: int,
) -> tuple[str, int]:
    expected = {
        TerminationReason.AWAITING_APPROVAL: (
            RunEventType.APPROVAL_DECIDED,
            "approval_decided",
        ),
        TerminationReason.EVALUATOR_PENDING: (
            RunEventType.EVALUATOR_FEEDBACK,
            "evaluator_feedback",
        ),
    }.get(reason)
    if expected is None:
        return "", 0
    event_type, signal = expected
    pause_sequence = max(
        (
            event.sequence
            for event in events
            if event.event_type == RunEventType.RUN_PAUSED
        ),
        default=0,
    )
    cursor = max(
        (
            event.sequence
            for event in events
            if event.event_type == event_type and event.sequence > pause_sequence
        ),
        default=0,
    )
    return (signal, cursor) if cursor > consumed_cursor else ("", 0)


def pending_mutation_ids(events: tuple[RunEvent, ...]) -> set[str]:
    pending: set[str] = set()
    for event in events:
        mutation_id = str(event.payload.get("mutation_id") or "")
        if not mutation_id:
            continue
        if event.event_type == RunEventType.MUTATION_STARTED:
            pending.add(mutation_id)
        elif event.event_type == RunEventType.MUTATION_CLEANED:
            pending.discard(mutation_id)
    return pending


def status_for_run(status: RunStatus) -> OperationStatus:
    return {
        RunStatus.SUCCEEDED: OperationStatus.SUCCEEDED,
        RunStatus.PARTIAL: OperationStatus.PARTIAL,
        RunStatus.FAILED: OperationStatus.FAILED,
        RunStatus.CANCELLED: OperationStatus.CANCELLED,
    }.get(status, OperationStatus.FAILED)


def apply_run_view(
    snapshot: SustainedOperationSnapshot,
    run: OperationRunRecord,
    view: RunView,
    now: datetime,
) -> SustainedOperationSnapshot:
    """Fold read-only Run progress into a not-yet-persisted snapshot."""
    updated_run = run.model_copy(
        update={
            "status": view.status,
            "terminal_reason": view.reason,
            "event_cursor": view.cursor,
            "step_count": view.step_count,
            "updated_at": now,
        }
    )
    if updated_run == run:
        return snapshot
    delta = max(0, view.step_count - run.step_count)
    runs = tuple(
        updated_run if item.run_id == run.run_id else item
        for item in snapshot.runs
    )
    state = snapshot.state.model_copy(
        update={
            "runs": runs,
            "total_steps": snapshot.state.total_steps + delta,
        }
    )
    return snapshot.model_copy(update={"state": state})
