"""Execution-budget manifest and resume handling for headless runs."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agent.kernel.execution_budget import ExecutionBudgetLedger
from netsec_runtime_v3_contracts import RunEventType, TaskSpec

from .competition_budget import VIOLATION_METRIC_BY_LIMIT


_BUDGET_LIMIT_KEYS = (
    "max_cost_usd",
    "max_uncached_tokens",
    "max_total_tokens",
    "max_tool_calls",
)


def requested_budget_manifest(
    config: Any,
    task: TaskSpec,
    *,
    source_path: str = "",
) -> dict[str, Any] | None:
    """Freeze finite headless limits into the Run execution-budget manifest."""

    run_limits = {
        "max_cost_usd": round(float(config.limits.max_cost_usd or 0.0), 6),
        "max_uncached_tokens": int(config.limits.max_uncached_tokens or 0),
        "max_total_tokens": int(config.limits.max_total_tokens or 0),
        "max_tool_calls": int(config.limits.max_tool_calls or 0),
    }
    if not any(value > 0 for value in run_limits.values()):
        return None
    root_role = (
        task.agent_profile.role
        if task.agent_profile is not None
        else "main_agent"
    )
    return {
        "schema_version": "netsec.runtime_v3_execution_budget/1",
        "run_id": config.run_id,
        "root_instance_id": task.agent_instance_id,
        "root_role": root_role,
        "run_limits": run_limits,
        "agent_limits_by_role": {},
        "source": {
            "kind": "headless_challenge_limits",
            "config_path": source_path,
            "frozen_at": "run_creation",
        },
    }


def prepare_initial_task(
    config: Any,
    task: TaskSpec,
    *,
    max_steps: int,
    source_path: str = "",
) -> tuple[TaskSpec, dict[str, Any] | None]:
    manifest = requested_budget_manifest(config, task, source_path=source_path)
    metadata = {**task.metadata, "max_steps": int(max_steps)}
    if manifest is not None:
        metadata["execution_budget"] = manifest
    return task.model_copy(update={"metadata": metadata}), manifest


def _positive_budget_values(raw: Mapping[str, Any]) -> dict[str, int | float]:
    values: dict[str, int | float] = {}
    for key in _BUDGET_LIMIT_KEYS:
        try:
            value = float(raw.get(key) or 0)
        except (TypeError, ValueError, OverflowError):
            continue
        if value > 0:
            values[key] = round(value, 6) if key == "max_cost_usd" else int(value)
    return values


def _budget_metadata(source: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: source[key]
        for key in (
            "max_steps",
            "execution_budget",
            "run_budget_policy",
            "budget_extensions",
        )
        if key in source
    }


def reconcile_resume_budget(
    store: Any,
    run_id: str,
    task: TaskSpec,
    requested_manifest: dict[str, Any] | None,
    *,
    configured_max_steps: int,
    mark_resumed: bool,
) -> tuple[TaskSpec, dict[str, Any] | None, int]:
    """Restore frozen ceilings and apply explicit monotonic resume extensions."""

    existing_task = store.task(run_id)
    current_max_steps = int(existing_task.metadata.get("max_steps") or 96)
    existing_raw = existing_task.metadata.get("execution_budget")
    existing_manifest = dict(existing_raw) if isinstance(existing_raw, Mapping) else None
    metadata = dict(task.metadata)
    metadata.pop("max_steps", None)
    if "max_steps" in existing_task.metadata:
        metadata["max_steps"] = current_max_steps
    if existing_manifest is None:
        if requested_manifest is not None:
            raise ValueError(
                "cannot add a finite execution budget while resuming an existing "
                "headless run"
            )
        task = task.model_copy(update={"metadata": metadata})
    else:
        metadata.update(_budget_metadata(existing_task.metadata))
        task = task.model_copy(update={"metadata": metadata})

    budget_extension: dict[str, Any] | None = None
    if mark_resumed:
        extensions: dict[str, int | float] = {}
        if configured_max_steps > current_max_steps:
            extensions["max_steps"] = configured_max_steps
        if existing_manifest is not None and requested_manifest is not None:
            current_limits = existing_manifest.get("run_limits")
            requested_limits = _positive_budget_values(
                requested_manifest.get("run_limits") or {}
            )
            if isinstance(current_limits, Mapping):
                for key, requested_value in requested_limits.items():
                    raw_current = current_limits.get(key)
                    try:
                        current_value = float(raw_current or 0)
                    except (TypeError, ValueError, OverflowError):
                        current_value = 0.0
                    if current_value <= 0:
                        raise ValueError(
                            "cannot convert an unlimited frozen headless budget "
                            f"field to finite: {key}"
                        )
                    if requested_value > current_value:
                        extensions[key] = requested_value
        if extensions:
            updated_task = store.extend_run_budget(run_id, **extensions)
            task = task.model_copy(
                update={
                    "metadata": {
                        **task.metadata,
                        **_budget_metadata(updated_task.metadata),
                    }
                }
            )
            history = updated_task.metadata.get("budget_extensions")
            if (
                isinstance(history, list)
                and history
                and isinstance(history[-1], Mapping)
            ):
                budget_extension = dict(history[-1])
    return task, budget_extension, current_max_steps


def resume_event_payload(
    latest_state: Any,
    task: TaskSpec,
    *,
    current_max_steps: int,
    budget_extension: Mapping[str, Any] | None,
) -> dict[str, Any]:
    effective_max_steps = int(task.metadata.get("max_steps") or current_max_steps)
    payload: dict[str, Any] = {
        "event_cursor": latest_state.sequence,
        "resume_reason": "headless_operator_resume",
        "max_steps": effective_max_steps,
        "revised_from_max_steps": current_max_steps,
    }
    if latest_state.event_type == RunEventType.RUN_FINISHED:
        payload["previous_terminal_reason"] = str(
            latest_state.payload.get("reason") or ""
        )
    if budget_extension is not None:
        payload["budget_extension"] = dict(budget_extension)
    return payload


def execution_budget_ledger(
    task: TaskSpec,
    store: Any,
    *,
    resume: bool,
) -> ExecutionBudgetLedger | None:
    manifest = task.metadata.get("execution_budget")
    if not isinstance(manifest, Mapping):
        return None
    ledger = ExecutionBudgetLedger.from_manifest(manifest)
    if resume:
        events = store.events(str(manifest.get("run_id") or ""))
        if events:
            ledger.hydrate(events, root_instance_id=task.agent_instance_id)
    return ledger


def persisted_budget_state(
    database_path: str | Path,
    run_id: str,
) -> dict[str, Any] | None:
    """Rehydrate one persisted Run budget and its latest exhausted metric."""

    path = Path(database_path)
    if not run_id or not path.is_file():
        return None
    from agent.runtime import RuntimeV3SQLiteStore

    store = RuntimeV3SQLiteStore(path)
    try:
        task = store.task(run_id)
        events = store.events(run_id)
    except (KeyError, ValueError, OSError):
        return None
    finally:
        store.close()
    manifest = task.metadata.get("execution_budget")
    if not isinstance(manifest, Mapping):
        return None
    ledger = ExecutionBudgetLedger.from_manifest(manifest)
    ledger.hydrate(events, root_instance_id=task.agent_instance_id)
    snapshot = ledger.snapshot(task.agent_instance_id)
    exhausted_fields: list[str] = []
    metric_to_limit = {
        metric: field for field, metric in VIOLATION_METRIC_BY_LIMIT.items()
    }
    for event in reversed(events):
        if event.event_type is not RunEventType.OBSERVATION_RECORDED:
            continue
        raw_observation = event.payload.get("observation")
        if not isinstance(raw_observation, Mapping):
            continue
        if str(raw_observation.get("kind") or "") != "budget_exhausted":
            continue
        observation_payload = raw_observation.get("payload")
        violation = (
            observation_payload.get("violation")
            if isinstance(observation_payload, Mapping)
            else None
        )
        metric = str(violation.get("metric") or "") if isinstance(violation, Mapping) else ""
        field = metric_to_limit.get(metric)
        if field:
            exhausted_fields.append(field)
            break
    return {
        "schema_version": "netsec.runtime_v3_persisted_budget_state/1",
        "run_id": run_id,
        "snapshot": snapshot,
        "exhausted_fields": tuple(exhausted_fields),
        "extension_count": len(
            task.metadata.get("budget_extensions") or ()
        ),
    }


__all__ = [
    "execution_budget_ledger",
    "persisted_budget_state",
    "prepare_initial_task",
    "reconcile_resume_budget",
    "requested_budget_manifest",
    "resume_event_payload",
]
