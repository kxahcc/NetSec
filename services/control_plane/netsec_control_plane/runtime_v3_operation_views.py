"""Read-only projections for sustained operations over canonical Run events."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from agent.runtime.operation_contracts import (
    TERMINAL_OPERATION_STATUSES,
    SustainedOperationSnapshot,
)
from agent.runtime.operation_run_view import (
    apply_run_view,
    pending_mutation_ids,
    read_run,
)

from .runtime_v3_operation_models import (
    OperationBudgetView,
    OperationCleanupView,
    OperationPolicyView,
    OperationRunView,
    OperationWaitView,
    SustainedOperationView,
)


_ACTIVE_RUN_STATUSES = frozenset({"planned", "running", "paused"})
_RECENT_RUN_LIMIT = 50


def build_sustained_operation_view(
    snapshot: SustainedOperationSnapshot,
    *,
    runtime_store: Any,
    now: datetime | None = None,
) -> SustainedOperationView:
    """Fold live run state and cleanup markers into a product read model."""

    current_time = now or datetime.now(timezone.utc)
    folded = snapshot
    run_reads: dict[str, Any] = {}
    for source_run in snapshot.runs:
        run_view = read_run(runtime_store, source_run.run_id)
        if run_view is None:
            continue
        run_reads[source_run.run_id] = run_view
        run = folded.state.find_run(source_run.run_id) or source_run
        folded = apply_run_view(folded, run, run_view, current_time)

    pending_run_ids: list[str] = []
    unverified_run_ids: list[str] = []
    for run in folded.runs:
        run_view = run_reads.get(run.run_id)
        if run_view is not None and pending_mutation_ids(run_view.events):
            pending_run_ids.append(run.run_id)
        if str(run.terminal_reason or "") == "cleanup_unverified":
            unverified_run_ids.append(run.run_id)

    recent_runs = folded.runs[-_RECENT_RUN_LIMIT:]
    run_models = tuple(
        OperationRunView(
            sequence=run.sequence,
            run_id=run.run_id,
            status=run.status.value,
            terminal_reason=str(run.terminal_reason or ""),
            step_count=run.step_count,
            resume_attempts=run.resume_attempts,
            updated_at=run.updated_at,
            cleanup_pending=run.run_id in pending_run_ids,
            cleanup_unverified=run.run_id in unverified_run_ids,
        )
        for run in recent_runs
    )
    current_run_id = str(folded.state.current_run_id or "")
    if not current_run_id and folded.runs:
        current_run_id = folded.runs[-1].run_id
    current_run = folded.state.find_run(current_run_id) if current_run_id else None
    policy = folded.spec.policy
    status = folded.state.status
    terminal = status in TERMINAL_OPERATION_STATUSES
    end_time = max(
        folded.updated_at,
        *(run.updated_at for run in folded.runs),
    )
    elapsed_reference = end_time if terminal else current_time
    elapsed_seconds = max(
        0,
        int((elapsed_reference - folded.created_at).total_seconds()),
    )
    template = folded.spec.run_template
    wait_kind = folded.state.wait.kind.value
    can_pause = status.value in {"active", "waiting"}
    can_resume = status.value == "paused"
    can_cancel = status.value in {"active", "waiting", "paused"}
    can_signal = (
        status.value == "waiting"
        and wait_kind == "signal"
        and bool(folded.state.wait.signal)
    )
    last_activity_at = max(folded.updated_at, *(run.updated_at for run in folded.runs))
    return SustainedOperationView(
        operation_id=folded.spec.operation_id,
        project_id=folded.spec.project_id,
        work_session_id=folded.spec.work_session_id,
        objective=folded.spec.objective,
        status=status.value,
        task_type=str(template.get("task_type") or "general"),
        target_context=str(template.get("target_context") or "lab"),
        continuity_mode=str(template.get("continuity_mode") or "sustained"),
        preset_id=str(template.get("preset_id") or ""),
        agent_role=str(template.get("agent_role") or ""),
        environment_profile=str(template.get("environment_profile") or ""),
        current_run_id=current_run_id,
        current_run_status=current_run.status.value if current_run else "",
        current_run_terminal_reason=(
            str(current_run.terminal_reason or "") if current_run else ""
        ),
        runs_started=len(folded.runs),
        active_run_count=sum(
            run.status.value in _ACTIVE_RUN_STATUSES for run in folded.runs
        ),
        wait=OperationWaitView(
            kind=wait_kind,
            reason=folded.state.wait.reason,
            signal=folded.state.wait.signal,
            next_wakeup_at=folded.state.wait.next_wakeup_at,
        ),
        policy=OperationPolicyView(
            max_runs=policy.max_runs,
            max_total_steps=policy.max_total_steps,
            max_duration_seconds=policy.max_duration_seconds,
            max_resume_attempts=policy.max_resume_attempts,
            retry_backoff_seconds=policy.retry_backoff_seconds,
            auto_resume_reasons=tuple(
                item.value for item in policy.auto_resume_reasons
            ),
            continue_after_statuses=tuple(
                item.value for item in policy.continue_after_statuses
            ),
            continue_after_reasons=tuple(
                item.value for item in policy.continue_after_reasons
            ),
        ),
        budget=OperationBudgetView(
            runs_started=len(folded.runs),
            max_runs=policy.max_runs,
            remaining_runs=max(0, policy.max_runs - len(folded.runs)),
            total_steps=folded.state.total_steps,
            max_total_steps=policy.max_total_steps,
            remaining_steps=max(
                0,
                policy.max_total_steps - folded.state.total_steps,
            ),
            elapsed_seconds=elapsed_seconds,
            max_duration_seconds=policy.max_duration_seconds,
            remaining_seconds=max(
                0,
                policy.max_duration_seconds - elapsed_seconds,
            ),
        ),
        cleanup=OperationCleanupView(
            pending_run_ids=tuple(pending_run_ids),
            unverified_run_ids=tuple(unverified_run_ids),
            clear=not pending_run_ids and not unverified_run_ids,
        ),
        runs=run_models,
        runs_truncated=len(folded.runs) > _RECENT_RUN_LIMIT,
        can_pause=can_pause,
        can_resume=can_resume,
        can_cancel=can_cancel,
        can_signal=can_signal,
        version=folded.version,
        created_at=folded.created_at,
        updated_at=folded.updated_at,
        last_activity_at=last_activity_at,
        generated_at=current_time,
    )
