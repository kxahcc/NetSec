"""Preparation and atomic resume transition for headless Runtime V3 Runs."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import (
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskSpec,
)

from .headless_budget import reconcile_resume_budget, resume_event_payload
from .headless_target_lifecycle import (
    verified_ephemeral_target_disposal,
    verified_external_target_disposal,
)


@dataclass(frozen=True)
class PreparedHeadlessResume:
    task: TaskSpec
    resume_events: tuple[Any, ...]
    persisted_task: TaskSpec
    allow_target_reprovision: bool
    minimum_target_generation: int = 0


def resume_minimum_target_generation(
    prepared: PreparedHeadlessResume | None,
) -> int:
    return prepared.minimum_target_generation if prepared is not None else 0


def target_generation(task: TaskSpec) -> int:
    raw = task.metadata.get("target_lifecycle_handle")
    if not isinstance(raw, Mapping):
        return 1
    try:
        return max(1, int(raw.get("generation") or 1))
    except (TypeError, ValueError):
        return 1


def target_generation_floor(events: tuple[Any, ...]) -> int:
    highest = 0
    for event in events:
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
            value = int(raw or 0)
        except (TypeError, ValueError):
            value = 0
        highest = max(highest, value)
    return highest


def _resumable_provider_failure(
    events: tuple[Any, ...],
    terminal_event: Any,
) -> bool:
    payload = (
        terminal_event.payload
        if terminal_event is not None and isinstance(terminal_event.payload, Mapping)
        else {}
    )
    raw = payload.get("provider_failure")
    if isinstance(raw, Mapping):
        return bool(raw.get("retryable"))
    for event in reversed(events):
        if event.event_type is not RunEventType.OBSERVATION_RECORDED:
            continue
        observation = (
            event.payload.get("observation")
            if isinstance(event.payload, Mapping)
            else None
        )
        if not isinstance(observation, Mapping):
            continue
        if str(observation.get("kind") or "") != "provider_error":
            continue
        raw_details = observation.get("payload")
        details = (
            raw_details.get("provider_failure")
            if isinstance(raw_details, Mapping)
            else None
        )
        if isinstance(details, Mapping):
            return bool(details.get("retryable", observation.get("retryable")))
        return bool(observation.get("retryable"))
    return False


def latest_ephemeral_target_handle(
    events: tuple[Any, ...],
) -> dict[str, Any] | None:
    latest: dict[str, Any] | None = None
    for event in events:
        if event.event_type is RunEventType.TARGET_DISPOSED:
            latest = None
            continue
        if event.event_type is not RunEventType.TARGET_PROVISIONED:
            continue
        payload = event.payload if isinstance(event.payload, Mapping) else {}
        handle = payload.get("handle")
        if (
            isinstance(handle, Mapping)
            and handle.get("lifecycle") == TargetLifecycleMode.EPHEMERAL.value
        ):
            latest = dict(handle)
    return latest


def _with_persisted_target(task: TaskSpec, persisted: TaskSpec) -> TaskSpec:
    metadata = dict(task.metadata)
    platform_keys = (
        "project_id",
        "work_session_id",
        "work_session_version",
        "config_snapshot_id",
        "scope_snapshot_id",
        "source_kind",
        "execution_owner",
        "headless_session_id",
    )
    for key in platform_keys:
        if key in persisted.metadata:
            metadata[key] = persisted.metadata[key]
    if task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
        for key in ("target_lifecycle_handle", "scope_targets", "environment"):
            if key in persisted.metadata:
                metadata[key] = persisted.metadata[key]
        target = persisted.target
    else:
        target = task.target
    return task.model_copy(
        update={
            "target": target,
            "metadata": metadata,
        }
    )


def _merge_rebound_target(
    extended: TaskSpec,
    prepared: TaskSpec,
) -> TaskSpec:
    if prepared.target_lifecycle is not TargetLifecycleMode.EPHEMERAL:
        return extended
    metadata = dict(extended.metadata)
    for key in ("target_lifecycle_handle", "scope_targets", "environment"):
        if key in prepared.metadata:
            metadata[key] = prepared.metadata[key]
    return extended.model_copy(
        update={
            "target": prepared.target,
            "metadata": metadata,
        }
    )


def prepare_headless_resume(
    store: Any,
    task: TaskSpec,
    *,
    run_id: str,
) -> PreparedHeadlessResume:
    try:
        resume_events = tuple(store.events(run_id))
        persisted_task = store.task(run_id)
    except (KeyError, ValueError, OSError, sqlite3.Error):
        raise ValueError(f"cannot resume missing headless run: {run_id}") from None
    prepared_task = _with_persisted_target(task, persisted_task)
    if prepared_task.target_lifecycle is TargetLifecycleMode.EPHEMERAL:
        latest_handle = latest_ephemeral_target_handle(resume_events)
        if latest_handle is not None:
            metadata = dict(prepared_task.metadata)
            metadata["target_lifecycle_handle"] = latest_handle
            latest_target = str(latest_handle.get("target") or "")
            if latest_target:
                prepared_task = prepared_task.model_copy(
                    update={
                        "target": latest_target,
                        "metadata": {
                            **metadata,
                            "scope_targets": [latest_target],
                        },
                    }
                )
    return PreparedHeadlessResume(
        task=prepared_task,
        resume_events=resume_events,
        persisted_task=persisted_task,
        allow_target_reprovision=verified_ephemeral_target_disposal(
            persisted_task,
            resume_events,
        )
        or verified_external_target_disposal(resume_events),
        minimum_target_generation=target_generation_floor(resume_events),
    )


def complete_headless_resume(
    store: Any,
    *,
    run_id: str,
    task: TaskSpec,
    prepared: PreparedHeadlessResume,
    materialized_task: TaskSpec,
    requested_budget_manifest: Mapping[str, Any] | None,
    configured_max_steps: int,
) -> tuple[TaskSpec, bool]:
    if not prepared.resume_events:
        raise ValueError(f"cannot resume missing headless run: {run_id}")
    latest_state = next(
        (
            event
            for event in reversed(prepared.resume_events)
            if event.event_type
            in {
                RunEventType.RUN_PAUSED,
                RunEventType.RUN_FINISHED,
                RunEventType.RUN_CANCELLED,
                RunEventType.RUN_RESUMED,
            }
        ),
        None,
    )
    if (
        latest_state is not None
        and latest_state.event_type == RunEventType.RUN_RESUMED
    ):
        raise ValueError("headless run is already active")
    mark_resumed = False
    if latest_state is not None:
        if latest_state.event_type == RunEventType.RUN_CANCELLED:
            raise ValueError("cancelled headless run cannot be resumed")
        if latest_state.event_type == RunEventType.RUN_PAUSED:
            mark_resumed = True
        elif latest_state.event_type == RunEventType.RUN_FINISHED:
            finished_status = str(latest_state.payload.get("status") or "")
            finished_reason = str(latest_state.payload.get("reason") or "")
            if finished_status == RunStatus.SUCCEEDED.value:
                mark_resumed = False
            elif finished_status == RunStatus.PARTIAL.value:
                mark_resumed = True
            elif (
                finished_status == RunStatus.FAILED.value
                and finished_reason == "provider_failed"
                and _resumable_provider_failure(
                    prepared.resume_events,
                    latest_state,
                )
            ):
                mark_resumed = True
            else:
                raise ValueError("headless run is terminal and cannot be resumed")
    task, budget_extension, current_max_steps = reconcile_resume_budget(
        store,
        run_id,
        task,
        dict(requested_budget_manifest)
        if isinstance(requested_budget_manifest, Mapping)
        else None,
        configured_max_steps=configured_max_steps,
        mark_resumed=mark_resumed,
    )
    rebound_target = bool(
        materialized_task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
        and target_generation(materialized_task)
        > target_generation(prepared.persisted_task)
    )
    if rebound_target:
        task = _merge_rebound_target(task, materialized_task)
    if mark_resumed:
        assert latest_state is not None
        store.append_event(
            run_id,
            RunEventType.RUN_RESUMED,
            resume_event_payload(
                latest_state,
                task,
                current_max_steps=current_max_steps,
                budget_extension=budget_extension,
            ),
            actor="operator",
            idempotency_key=f"headless-resume:{latest_state.sequence}",
        )
    if rebound_target:
        task = store.rebind_run_ephemeral_target(run_id, task)
    return task, rebound_target


__all__ = [
    "PreparedHeadlessResume",
    "complete_headless_resume",
    "prepare_headless_resume",
    "target_generation",
]
