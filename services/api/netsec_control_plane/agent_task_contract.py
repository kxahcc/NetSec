from __future__ import annotations

from collections.abc import Mapping
from typing import Any


TARGET_PHASE_MODEL_CALLS_KEY = "target_phase_model_call_count"
TARGET_PHASE_UNCACHED_TOKENS_KEY = "target_phase_uncached_tokens"
LEGACY_PHASE_MODEL_CALLS_KEY = "host_stage_node_model_call_count"
LEGACY_PHASE_UNCACHED_TOKENS_KEY = "host_stage_node_uncached_tokens"
TARGET_PHASE_LEASE_COUNTS_KEY = "target_phase_lease_counts"
LEGACY_PHASE_LEASE_COUNTS_KEY = "host_stage_node_lease_counts"


def _task_metadata(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        metadata = value.get("metadata")
        return metadata if isinstance(metadata, Mapping) else value
    metadata = getattr(value, "metadata", None)
    return metadata if isinstance(metadata, Mapping) else {}


def is_target_agent_task(value: Any) -> bool:
    """Whether a task is a persistent Host target-session run agent.

    ``host_stage_run_agent`` is read only for historical checkpoints.  New
    tasks are written with ``target_agent_task``.
    """

    metadata = _task_metadata(value)
    return bool(
        metadata.get("target_agent_task")
        or metadata.get("host_stage_run_agent")
    )


def uses_target_task_contract(value: Any) -> bool:
    """Whether this task was created by the native target-loop contract."""

    return bool(_task_metadata(value).get("target_agent_task"))


def host_target_task_id(engagement_id: str, run_id: str) -> str:
    """Stable identity shared by the materializer and target-loop events."""

    return f"host_target.{engagement_id}.{run_id}.run_agent"


def is_legacy_host_stage_task(value: Any) -> bool:
    """Whether this task belongs only to the retired Host stage graph."""

    metadata = _task_metadata(value)
    if metadata.get("target_agent_task") or metadata.get("host_target_loop"):
        return False
    if metadata.get("host_stage_run_agent") or metadata.get("host_stage_node"):
        return True
    task_id = value.get("task_id") if isinstance(value, Mapping) else getattr(value, "task_id", "")
    return str(task_id or "").strip().lower().startswith("host_stage.")


def target_task_phase(value: Any) -> str:
    """Return the task's current target phase with legacy-read fallback."""

    metadata = _task_metadata(value)
    return str(
        metadata.get("target_phase")
        or metadata.get("host_stage_node")
        or ""
    ).strip()


def phase_usage_key(value: Any, metric: str, *, for_write: bool = False) -> str:
    """Return the phase-budget metadata key for one metric.

    Legacy Host stage tasks keep their historical key.  Target tasks read the
    union of both generations and write only the target key.
    """

    if metric not in {"model_call_count", "uncached_tokens"}:
        raise ValueError(f"unknown phase usage metric: {metric}")
    target_key = (
        TARGET_PHASE_MODEL_CALLS_KEY
        if metric == "model_call_count"
        else TARGET_PHASE_UNCACHED_TOKENS_KEY
    )
    legacy_key = (
        LEGACY_PHASE_MODEL_CALLS_KEY
        if metric == "model_call_count"
        else LEGACY_PHASE_UNCACHED_TOKENS_KEY
    )
    if for_write or uses_target_task_contract(value):
        return target_key if uses_target_task_contract(value) else legacy_key
    return target_key


def phase_usage_totals(value: Any, metric: str) -> dict[str, int]:
    """Merge target and legacy per-phase counters without double counting.

    During migration the same phase can appear in both maps.  The maps hold
    cumulative counts, so taking the maximum for duplicate phases preserves the
    newer value while still retaining phases that only exist in the old map.
    """

    metadata = _task_metadata(value)
    target_key = phase_usage_key(value, metric, for_write=True)
    legacy_key = phase_usage_key({"metadata": {}}, metric, for_write=True)
    merged: dict[str, int] = {}
    keys = (legacy_key, target_key) if uses_target_task_contract(value) else (legacy_key,)
    for key in keys:
        raw = metadata.get(key)
        if not isinstance(raw, Mapping):
            continue
        for phase, count in raw.items():
            phase_id = str(phase or "").strip()
            if not phase_id:
                continue
            try:
                numeric = int(count)
            except (TypeError, ValueError):
                continue
            if numeric < 0:
                continue
            merged[phase_id] = max(merged.get(phase_id, 0), numeric)
    return merged


def phase_lease_counts(value: Any, *, for_write: bool = False) -> dict[str, int]:
    """Read or select the per-phase lease counter with migration compatibility."""

    metadata = _task_metadata(value)
    native_target = uses_target_task_contract(value)
    if for_write:
        return metadata if native_target else {}
    keys = (
        (LEGACY_PHASE_LEASE_COUNTS_KEY, TARGET_PHASE_LEASE_COUNTS_KEY)
        if native_target
        else (LEGACY_PHASE_LEASE_COUNTS_KEY,)
    )
    merged: dict[str, int] = {}
    for key in keys:
        raw = metadata.get(key)
        if not isinstance(raw, Mapping):
            continue
        for phase, count in raw.items():
            phase_id = str(phase or "").strip()
            if not phase_id:
                continue
            try:
                numeric = int(count)
            except (TypeError, ValueError):
                continue
            if numeric >= 0:
                merged[phase_id] = max(merged.get(phase_id, 0), numeric)
    return merged


def phase_lease_counts_key(value: Any) -> str:
    return (
        TARGET_PHASE_LEASE_COUNTS_KEY
        if uses_target_task_contract(value)
        else LEGACY_PHASE_LEASE_COUNTS_KEY
    )
