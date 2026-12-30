"""Budget extension and resume helpers for ChallengeSession."""

from __future__ import annotations

import math
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .challenge_session_models import ChallengeSessionRecord, SessionStatus
from .headless import LoadedHeadlessChallenge
from .headless_budget import persisted_budget_state


_OVERRIDE_FIELDS = (
    "max_steps",
    "wall_time_seconds",
    "max_cost_usd",
    "max_uncached_tokens",
    "max_total_tokens",
    "max_tool_calls",
)


def apply_limit_overrides(
    loaded: LoadedHeadlessChallenge,
    limit_overrides: Mapping[str, Any] | None,
) -> LoadedHeadlessChallenge:
    if not limit_overrides:
        return loaded
    overrides: dict[str, int | float] = {}
    for key in _OVERRIDE_FIELDS:
        raw = limit_overrides.get(key)
        if raw is None:
            continue
        if key == "max_cost_usd":
            parsed = float(raw)
            if not math.isfinite(parsed) or parsed <= 0:
                raise ValueError(f"{key} must be a positive finite number")
            overrides[key] = round(parsed, 6)
        else:
            parsed_int = int(raw)
            if parsed_int <= 0:
                raise ValueError(f"{key} must be positive")
            overrides[key] = parsed_int
    if not overrides:
        return loaded
    return LoadedHeadlessChallenge(
        config=loaded.config.model_copy(
            update={
                "limits": loaded.config.limits.model_copy(update=overrides)
            }
        ),
        base_dir=loaded.base_dir,
        secret_values=loaded.secret_values,
        source_path=loaded.source_path,
    )


def current_session_record(manager: Any, session_id: str) -> ChallengeSessionRecord:
    with manager._lock:
        current = manager._records.get(session_id)
        if current is not None:
            return current
        current = manager._read_record(manager._manifest_path(session_id))
        manager._records[session_id] = current
        return current


def resume_session_record(
    manager: Any,
    current: ChallengeSessionRecord,
    *,
    limit_overrides: Mapping[str, Any] | None = None,
) -> ChallengeSessionRecord:
    source = Path(current.source_path)
    if not source.is_file():
        manager._cleanup_terminal(
            current.session_id,
            retention=current.retention,
        )
        return manager._update(
            current.session_id,
            status=SessionStatus.FAILED,
            error=f"resume source is unavailable: {source}",
        )
    return manager.submit(
        source,
        session_id=current.session_id,
        retention=current.retention,
        resume=True,
        limit_overrides=limit_overrides,
    )


def resume_budget_session(
    manager: Any,
    current: ChallengeSessionRecord,
    limit_overrides: Mapping[str, Any],
) -> ChallengeSessionRecord:
    """Validate one terminal budget extension and resume the same Session."""

    if (
        current.status is not SessionStatus.PARTIAL
        or str(current.result.get("run_reason") or "") != "budget_exhausted"
    ):
        raise ValueError(
            "only partial/budget_exhausted sessions can be resumed with more budget"
        )
    run_id = str(current.result.get("run_id") or "")
    local_database = Path(current.isolation_root) / "state" / "runtime-v3.sqlite3"
    reported_database = str(current.result.get("database_path") or "").strip()
    published_database = Path(reported_database).expanduser() if reported_database else None
    database = (
        published_database
        if published_database is not None and published_database.is_file()
        else local_database
    )
    state = persisted_budget_state(database, run_id)
    snapshot = state.get("snapshot") if isinstance(state, Mapping) else None
    run_snapshot = snapshot.get("run") if isinstance(snapshot, Mapping) else None
    current_limits = (
        run_snapshot.get("limits") if isinstance(run_snapshot, Mapping) else None
    )
    if not isinstance(current_limits, Mapping):
        raise ValueError("cannot read the persisted Run budget before continuation")
    current_max_steps = int(state.get("max_steps") or 0)
    increased = False
    for key in (
        "max_steps",
        "max_cost_usd",
        "max_uncached_tokens",
        "max_total_tokens",
        "max_tool_calls",
    ):
        raw = limit_overrides.get(key)
        if raw is None:
            continue
        current_value = (
            float(current_max_steps)
            if key == "max_steps"
            else float(current_limits.get(key) or 0.0)
        )
        if key == "max_steps" and current_value <= 0:
            increased = True
            continue
        if current_value <= 0:
            raise ValueError(
                f"cannot convert unlimited persisted budget field to finite: {key}"
            )
        new_value = float(raw)
        if new_value + 1e-12 < current_value:
            raise ValueError(
                f"budget continuation cannot lower {key}: "
                f"{new_value:g} < {current_value:g}"
            )
        if new_value > current_value + 1e-12:
            increased = True
    if not increased:
        raise ValueError("budget continuation must increase at least one finite limit")
    return resume_session_record(
        manager,
        current,
        limit_overrides=limit_overrides,
    )


def finalize_budget_partial_session(
    manager: Any,
    session_id: str,
) -> ChallengeSessionRecord:
    current = manager.get(session_id)
    if (
        current.status is SessionStatus.PARTIAL
        and str(current.result.get("run_reason") or "") == "budget_exhausted"
    ):
        manager._cleanup_terminal(session_id, retention=current.retention)
    return current


__all__ = [
    "apply_limit_overrides",
    "current_session_record",
    "finalize_budget_partial_session",
    "resume_budget_session",
    "resume_session_record",
]
