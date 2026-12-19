from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from netsec_runtime_v3_contracts import RunStatus, TerminationReason

from agent.runtime.operation_contracts import (
    OperationRunRecord,
    OperationStatus,
    SustainedOperationSnapshot,
)
from agent.runtime.operation_run_view import (
    RunView,
    durable_signal,
    expected_signal,
    pending_mutation_ids,
    status_for_run,
)


class DecisionKind(StrEnum):
    NONE = "none"
    RESUME = "resume"
    WAIT_TIMER = "wait_timer"
    WAIT_SIGNAL = "wait_signal"
    PAUSE_BUDGET = "pause_budget"
    CONTINUE = "continue"
    TERMINAL = "terminal"


@dataclass(frozen=True)
class OperationDecision:
    kind: DecisionKind
    reason: str = ""
    status: OperationStatus | None = None
    signal: str = ""
    signal_cursor: int = 0
    next_wakeup_at: datetime | None = None


def plan_paused(
    snapshot: SustainedOperationSnapshot,
    run: OperationRunRecord,
    view: RunView,
    now: datetime,
) -> OperationDecision:
    if snapshot.state.total_steps >= snapshot.spec.policy.max_total_steps:
        return OperationDecision(DecisionKind.PAUSE_BUDGET)
    try:
        reason = TerminationReason(view.reason)
    except ValueError:
        reason = TerminationReason.AWAITING_USER
    expected = expected_signal(reason)
    durable, cursor = durable_signal(
        view.events,
        reason,
        snapshot.state.last_consumed_signal_cursor,
    )
    accepted = snapshot.state.accepted_signal
    explicit = accepted in {
        expected, "operator_resume", "manual_resume",
    } and (
        accepted == "operator_resume"
        or snapshot.state.accepted_signal_run_id == run.run_id
    )
    if durable or explicit:
        return OperationDecision(
            DecisionKind.RESUME,
            reason=durable or accepted or expected,
            signal_cursor=cursor,
        )
    if reason in snapshot.spec.policy.auto_resume_reasons:
        if run.resume_attempts >= snapshot.spec.policy.max_resume_attempts:
            return OperationDecision(
                DecisionKind.WAIT_SIGNAL,
                reason="resume_attempts_exhausted",
                signal="manual_resume",
            )
        wait = snapshot.state.wait
        if wait.next_wakeup_at is not None and wait.reason == reason.value:
            if wait.next_wakeup_at > now:
                return OperationDecision(DecisionKind.NONE)
            return OperationDecision(
                DecisionKind.RESUME,
                reason=reason.value,
            )
        return OperationDecision(
            DecisionKind.WAIT_TIMER,
            reason=reason.value,
            next_wakeup_at=now + timedelta(
                seconds=snapshot.spec.policy.retry_backoff_seconds
            ),
        )
    return OperationDecision(
        DecisionKind.WAIT_SIGNAL,
        reason=view.reason or reason.value,
        signal=expected,
    )


def plan_terminal(
    snapshot: SustainedOperationSnapshot,
    run: OperationRunRecord,
    view: RunView,
    now: datetime,
) -> OperationDecision:
    if view.status == RunStatus.CANCELLED:
        return OperationDecision(
            DecisionKind.TERMINAL,
            reason=view.reason or TerminationReason.CANCELLED.value,
            status=OperationStatus.CANCELLED,
        )
    if pending_mutation_ids(view.events):
        return OperationDecision(
            DecisionKind.WAIT_SIGNAL,
            reason="cleanup_required",
            signal="cleanup_verified",
        )
    try:
        reason = TerminationReason(view.reason)
    except ValueError:
        reason = None
    if view.status == RunStatus.FAILED and reason in snapshot.spec.policy.auto_resume_reasons:
        return _plan_recoverable_failure(snapshot, run, view, now, reason)
    policy = snapshot.spec.policy
    should_continue = (
        view.status in policy.continue_after_statuses
        and (not policy.continue_after_reasons or reason in policy.continue_after_reasons)
    )
    if should_continue:
        if snapshot.state.total_steps >= policy.max_total_steps:
            return OperationDecision(DecisionKind.PAUSE_BUDGET)
        if snapshot.state.runs_started >= policy.max_runs:
            return OperationDecision(
                DecisionKind.TERMINAL,
                reason="max_runs_reached",
                status=status_for_run(view.status),
            )
        return OperationDecision(DecisionKind.CONTINUE)
    return OperationDecision(
        DecisionKind.TERMINAL,
        reason=view.reason,
        status=status_for_run(view.status),
    )


def _plan_recoverable_failure(
    snapshot: SustainedOperationSnapshot,
    run: OperationRunRecord,
    view: RunView,
    now: datetime,
    reason: TerminationReason,
) -> OperationDecision:
    if snapshot.state.total_steps >= snapshot.spec.policy.max_total_steps:
        return OperationDecision(DecisionKind.PAUSE_BUDGET)
    accepted = snapshot.state.accepted_signal
    explicit = accepted in {"operator_resume", "manual_resume"} and (
        accepted == "operator_resume"
        or snapshot.state.accepted_signal_run_id == run.run_id
    )
    if explicit:
        return OperationDecision(DecisionKind.RESUME, reason=accepted)
    if run.resume_attempts >= snapshot.spec.policy.max_resume_attempts:
        return OperationDecision(
            DecisionKind.WAIT_SIGNAL,
            reason="resume_attempts_exhausted",
            signal="manual_resume",
        )
    wait = snapshot.state.wait
    if wait.next_wakeup_at is not None and wait.reason == view.reason:
        if wait.next_wakeup_at > now:
            return OperationDecision(DecisionKind.NONE)
        return OperationDecision(DecisionKind.RESUME, reason=view.reason)
    return OperationDecision(
        DecisionKind.WAIT_TIMER,
        reason=view.reason,
        next_wakeup_at=now + timedelta(
            seconds=snapshot.spec.policy.retry_backoff_seconds
        ),
    )
