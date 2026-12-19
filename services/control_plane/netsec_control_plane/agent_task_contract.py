from __future__ import annotations

from collections.abc import Mapping
from typing import Any


TARGET_PHASE_MODEL_CALLS_KEY = "target_phase_model_call_count"
TARGET_PHASE_UNCACHED_TOKENS_KEY = "target_phase_uncached_tokens"
TARGET_PHASE_LEASE_COUNTS_KEY = "target_phase_lease_counts"


def _task_metadata(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        metadata = value.get("metadata")
        return metadata if isinstance(metadata, Mapping) else value
    metadata = getattr(value, "metadata", None)
    return metadata if isinstance(metadata, Mapping) else {}


def is_target_agent_task(value: Any) -> bool:
    """Whether a task is a persistent Host target-session run agent."""

    return bool(_task_metadata(value).get("target_agent_task"))


def uses_target_task_contract(value: Any) -> bool:
    """Whether this task was created by the native target-loop contract."""

    return bool(_task_metadata(value).get("target_agent_task"))


def host_target_task_id(engagement_id: str, run_id: str) -> str:
    """Stable identity shared by the materializer and target-loop events."""

    return f"host_target.{engagement_id}.{run_id}.run_agent"


def is_retired_execution_task(value: Any) -> bool:
    """Quarantine rows from the deleted Host-stage execution contract.

    The API rejects these metadata keys on create/update. This reader protects
    the claim boundary from direct database writes, stale replicas and backups.
    """

    metadata = _task_metadata(value)
    if metadata.get("target_agent_task") or metadata.get("host_target_loop"):
        return False
    if metadata.get("host_stage_run_agent") or metadata.get("host_stage_node"):
        return True
    task_id = value.get("task_id") if isinstance(value, Mapping) else getattr(value, "task_id", "")
    return str(task_id or "").strip().lower().startswith("host_stage.")


def target_task_phase(value: Any) -> str:
    """Return the persistent target phase; retired node names never qualify."""

    return str(_task_metadata(value).get("target_phase") or "").strip()


def phase_usage_key(value: Any, metric: str, *, for_write: bool = False) -> str:
    """Return the single native target-loop phase-budget key."""

    if metric not in {"model_call_count", "uncached_tokens"}:
        raise ValueError(f"unknown phase usage metric: {metric}")
    target_key = (
        TARGET_PHASE_MODEL_CALLS_KEY
        if metric == "model_call_count"
        else TARGET_PHASE_UNCACHED_TOKENS_KEY
    )
    if for_write or uses_target_task_contract(value):
        return target_key
    return target_key


def phase_usage_totals(value: Any, metric: str) -> dict[str, int]:
    """Read the native target-loop cumulative counters for one metric."""

    metadata = _task_metadata(value)
    target_key = phase_usage_key(value, metric, for_write=True)
    merged: dict[str, int] = {}
    raw = metadata.get(target_key)
    if not isinstance(raw, Mapping):
        return merged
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
        merged[phase_id] = numeric
    return merged


def phase_lease_counts(value: Any, *, for_write: bool = False) -> dict[str, int]:
    """Read or select the native target-loop per-phase lease counter."""

    metadata = _task_metadata(value)
    native_target = uses_target_task_contract(value)
    if for_write:
        return metadata if native_target else {}
    if not native_target:
        return {}
    keys = (TARGET_PHASE_LEASE_COUNTS_KEY,)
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
    _ = value
    return TARGET_PHASE_LEASE_COUNTS_KEY
