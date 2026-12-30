"""Target-generation and budget transition for resuming an existing Run."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskSpec,
    TerminationReason,
)


logger = logging.getLogger(__name__)


def _task_target_generation(task: TaskSpec) -> int:
    raw = task.metadata.get("target_lifecycle_handle")
    if not isinstance(raw, Mapping):
        return 1
    try:
        return max(1, int(raw.get("generation") or 1))
    except (TypeError, ValueError):
        return 1


def _target_generation_floor(store: Any, run_id: str) -> int:
    highest = 0
    for event in store.events(run_id):
        if event.event_type not in {
            RunEventType.TARGET_PROVISIONED,
            RunEventType.TARGET_DISPOSED,
        }:
            continue
        payload = event.payload if isinstance(event.payload, Mapping) else {}
        raw: Any = payload.get("generation")
        if raw is None and isinstance(payload.get("handle"), Mapping):
            raw = payload["handle"].get("generation")
        try:
            highest = max(highest, int(raw or 0))
        except (TypeError, ValueError):
            continue
    return highest


def _verified_ephemeral_target_disposal(
    store: Any,
    run_id: str,
    task: TaskSpec,
) -> bool:
    if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
        return False
    latest = None
    for event in reversed(store.events(run_id)):
        if event.event_type in {
            RunEventType.TARGET_PROVISIONED,
            RunEventType.TARGET_DISPOSED,
        }:
            latest = event
            break
    if latest is None or latest.event_type is not RunEventType.TARGET_DISPOSED:
        return False
    proof: Mapping[str, Any] = latest.payload
    nested = proof.get("target_lifecycle")
    if isinstance(nested, Mapping):
        proof = nested
    if proof.get("cleanup_verified") is not True:
        return False
    try:
        disposed_generation = max(1, int(proof.get("generation") or 1))
    except (TypeError, ValueError):
        return False
    return disposed_generation >= _task_target_generation(task)


def _dispose_unstarted_resume_target(
    store: Any,
    target_lifecycle: Any,
    run_id: str,
    task: TaskSpec,
    *,
    record_event: bool = True,
) -> None:
    if task.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
        return
    try:
        proof = target_lifecycle.dispose(run_id=run_id, task=task)
        if proof is not None and record_event:
            target_lifecycle.record_disposed(store, run_id, proof)
    except Exception:  # noqa: BLE001 - preserve the original resume failure
        logger.exception("failed to dispose unstarted resume target")


def _record_failed_resume(
    store: Any,
    target_lifecycle: Any,
    run_id: str,
    task: TaskSpec,
    error: Exception,
    *,
    dispose_target: bool,
) -> None:
    if dispose_target:
        _dispose_unstarted_resume_target(store, target_lifecycle, run_id, task)
    try:
        events = store.events(run_id)
        if events and events[-1].event_type in {
            RunEventType.RUN_FINISHED,
            RunEventType.RUN_CANCELLED,
        }:
            return
        cursor = events[-1].sequence if events else 0
        store.append_event(
            run_id,
            RunEventType.RUN_FINISHED,
            {
                "status": RunStatus.FAILED.value,
                "reason": TerminationReason.PLATFORM_FAILED.value,
                "summary": (
                    "operator resume failed before execution started: "
                    f"{type(error).__name__}: {error}"
                ),
            },
            actor="platform",
            idempotency_key=f"resume-failed:{run_id}:{cursor}",
        )
    except Exception:  # noqa: BLE001 - original error remains authoritative
        logger.exception("failed to persist resume setup failure")


def _merge_extended_target_task(
    extended_task: TaskSpec,
    prepared_task: TaskSpec,
    *,
    rebound_target: bool,
) -> TaskSpec:
    if not rebound_target:
        return extended_task
    prepared_metadata = dict(prepared_task.metadata)
    return extended_task.model_copy(
        update={
            "target": prepared_task.target,
            "metadata": {
                **extended_task.metadata,
                "scope_targets": list(
                    prepared_metadata.get("scope_targets") or ()
                ),
                "target_lifecycle_handle": dict(
                    prepared_metadata.get("target_lifecycle_handle") or {}
                ),
                **(
                    {"environment": prepared_metadata["environment"]}
                    if "environment" in prepared_metadata
                    else {}
                ),
            },
        }
    )


def execute_resume_transition(
    *,
    run_id: str,
    task: TaskSpec,
    store: Any,
    target_lifecycle: Any,
    orphaned_running: bool,
    terminal_reason: str,
    current_max_steps: int,
    resume_reason: str,
    max_steps: int | None,
    max_cost_usd: float | None,
    max_uncached_tokens: int | None,
    max_tool_calls: int | None,
    max_total_tokens: int | None,
    environment_factory: Callable[[], Any],
    load_request: Callable[[str], Any],
    start: Callable[..., Any],
    is_active: Callable[[str], bool],
    on_finished: Callable[[Any], None] | None,
    bundle_factory: Callable[..., Any] | None,
) -> TaskSpec:
    """Prepare required resources, persist the transition, and start work."""

    budget_extension_requested = any(
        value is not None
        for value in (
            max_steps,
            max_cost_usd,
            max_uncached_tokens,
            max_tool_calls,
            max_total_tokens,
        )
    )
    previous_generation = _task_target_generation(task)
    prepared_task = task
    rebound_target = False
    if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
        allow_reprovision = _verified_ephemeral_target_disposal(
            store,
            run_id,
            task,
        )
        generation_floor = _target_generation_floor(store, run_id)
        try:
            prepared_task, _ = target_lifecycle.materialize(
                run_id,
                task,
                environment_factory(),
                allow_reprovision=allow_reprovision,
                minimum_generation=generation_floor,
            )
        except Exception as exc:
            if orphaned_running:
                _record_failed_resume(
                    store,
                    target_lifecycle,
                    run_id,
                    task,
                    exc,
                    dispose_target=False,
                )
            raise
        rebound_target = (
            _task_target_generation(prepared_task) > previous_generation
        )
    budget_extension: dict[str, Any] | None = None
    if budget_extension_requested:
        try:
            extended_task = store.extend_run_budget(
                run_id,
                max_steps=max_steps,
                max_cost_usd=max_cost_usd,
                max_uncached_tokens=max_uncached_tokens,
                max_tool_calls=max_tool_calls,
                max_total_tokens=max_total_tokens,
            )
        except Exception:
            if rebound_target:
                _dispose_unstarted_resume_target(
                    store,
                    target_lifecycle,
                    run_id,
                    prepared_task,
                    record_event=False,
                )
            raise
        history = extended_task.metadata.get("budget_extensions")
        if isinstance(history, list) and history and isinstance(history[-1], Mapping):
            budget_extension = dict(history[-1])
        prepared_task = _merge_extended_target_task(
            extended_task,
            prepared_task,
            rebound_target=rebound_target,
        )
    task = prepared_task
    if not orphaned_running:
        events = store.events(run_id)
        cursor = events[-1].sequence if events else 0
        try:
            store.append_event(
                run_id,
                RunEventType.RUN_RESUMED,
                {
                    "event_cursor": cursor,
                    "previous_terminal_reason": terminal_reason,
                    "resume_reason": resume_reason[:800],
                    "max_steps": int(task.metadata.get("max_steps") or 96),
                    "revised_from_max_steps": current_max_steps,
                    "budget_extension": budget_extension,
                },
                actor="operator",
                idempotency_key=f"operator-resume:{run_id}:{cursor}",
            )
        except Exception:
            if rebound_target:
                _dispose_unstarted_resume_target(
                    store,
                    target_lifecycle,
                    run_id,
                    task,
                )
            raise
    if rebound_target:
        try:
            task = store.rebind_run_ephemeral_target(run_id, task)
            target_lifecycle.record_provisioned(store, run_id, task)
        except Exception as exc:
            _record_failed_resume(
                store,
                target_lifecycle,
                run_id,
                task,
                exc,
                dispose_target=True,
            )
            raise
    request = load_request(run_id)
    try:
        start_kwargs: dict[str, Any] = {
            "run_id": run_id,
            "bundle_factory": bundle_factory,
        }
        if on_finished is not None:
            start_kwargs["on_finished"] = on_finished
        start(request, **start_kwargs)
    except Exception as exc:
        if not is_active(run_id):
            _record_failed_resume(
                store,
                target_lifecycle,
                run_id,
                task,
                exc,
                dispose_target=(
                    task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
                ),
            )
        raise
    return task
