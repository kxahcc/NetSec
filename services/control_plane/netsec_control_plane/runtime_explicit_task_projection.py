"""Runtime explicit-task projection, claim serialization and host-run facts."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Mapping
from filelock import FileLock
from pathlib import Path
from typing import Any
from sqlalchemy import text
from .agent_runtime import (
    AgentRuntimeTask,
    build_runtime_explicit_tasks,
)
from .agent_task_contract import is_target_agent_task


_runtime_projection_lock = threading.RLock()
_runtime_task_projection: dict[str, dict[str, Any]] = {}
_RUNTIME_TASK_PROJECTION_LIMIT = 64


def _projected_runtime_explicit_tasks(
    engagement_id: str,
    events: tuple[Any, ...],
    *,
    current_phase: str,
    host_runs: tuple[Any, ...] = (),
) -> tuple[AgentRuntimeTask, ...] | None:
    """Return incrementally projected explicit tasks, or None to rebuild fully.

    ``None`` (not empty) means "no usable projection"; callers fall back to
    the full event replay path.  The projection is only valid when its
    watermark is still present in the supplied event window.
    """
    if not events:
        with _runtime_projection_lock:
            _runtime_task_projection.pop(engagement_id, None)
        return None
    latest_id = str(getattr(events[-1], "event_id", "") or "")
    if not latest_id:
        return None
    with _runtime_projection_lock:
        entry = _runtime_task_projection.get(engagement_id)
        if entry is not None and str(entry.get("watermark") or "") == latest_id:
            projected = tuple(entry.get("tasks") or ())
            if _runtime_projection_has_required_host_tasks(projected, host_runs):
                return projected
            return None
        watermark = str((entry or {}).get("watermark") or "")
        base_tasks = tuple((entry or {}).get("tasks") or ()) if entry else ()
        stored_phase = str((entry or {}).get("phase") or "")
    if not base_tasks or not watermark:
        return None
    if not _runtime_projection_has_required_host_tasks(base_tasks, host_runs):
        return None
    # Watermark must still be inside the event window; otherwise the history
    # was truncated or reset and the projection must be rebuilt from scratch.
    watermark_index = -1
    for index, event in enumerate(events):
        if str(getattr(event, "event_id", "") or "") == watermark:
            watermark_index = index
            break
    if watermark_index < 0:
        return None
    incremental = events[watermark_index + 1 :]
    if not incremental:
        return None
    from .agent_runtime import AgentRuntimeContextWindow

    built = build_runtime_explicit_tasks(
        engagement_id=engagement_id,
        events=incremental,
        current_phase=stored_phase or current_phase,
        context_window=AgentRuntimeContextWindow(
            schema_version="netsec.agent_context_window/1",
            strategy="lightweight",
            max_context_tokens=1,
            estimated_input_tokens=0,
            retained_tokens=0,
            compressed_tokens=0,
            raw_item_count=0,
            retained_item_count=0,
            compressed_item_count=0,
            overflow_state="ok",
            pinned_refs=(),
            sections=(),
        ),
        base_tasks=base_tasks,
    )
    with _runtime_projection_lock:
        _runtime_task_projection[engagement_id] = {
            "watermark": latest_id,
            "tasks": built,
            "phase": stored_phase or current_phase,
        }
        _trim_runtime_task_projection_locked()
    return built


def _runtime_projection_has_required_host_tasks(
    tasks: tuple[AgentRuntimeTask, ...],
    host_runs: tuple[Any, ...],
) -> bool:
    """Whether an incremental projection still owns every live Host run.

    A warm projection can outlive the recent-event window that created its
    first tasks. If all Host task_created events fall outside that window and
    the projection is later rebuilt from a partial window, a long run can lose
    its persistent run-agent and become unclaimable. A non-terminal Host run
    must therefore always have a run-agent row in the projection; otherwise the
    caller must replay the full event ledger.
    """

    for host_run in host_runs:
        status_value = str(
            getattr(
                getattr(host_run, "status", None),
                "value",
                getattr(host_run, "status", ""),
            )
            or ""
        )
        if status_value in {"succeeded", "budget_exhausted", "failed", "cancelled"}:
            continue
        run_id = str(getattr(host_run, "run_id", "") or "")
        if not run_id:
            continue
        run_tasks = [
            task
            for task in tasks
            if str(getattr(task, "host_run_id", "") or "") == run_id
        ]
        if not run_tasks:
            return False
        if not any(
            is_target_agent_task(getattr(task, "metadata", None) or {})
            for task in run_tasks
        ):
            return False
    return True


def _store_runtime_projection(
    engagement_id: str,
    tasks: tuple[AgentRuntimeTask, ...],
    *,
    watermark: str,
    current_phase: str,
) -> None:
    with _runtime_projection_lock:
        _runtime_task_projection[engagement_id] = {
            "watermark": watermark,
            "tasks": tasks,
            "phase": current_phase,
        }
        _trim_runtime_task_projection_locked()


def _trim_runtime_task_projection_locked() -> None:
    """Bound the engagement projection cache; callers hold ``_runtime_projection_lock``."""

    if len(_runtime_task_projection) <= _RUNTIME_TASK_PROJECTION_LIMIT:
        return
    for stale_key in list(_runtime_task_projection)[
        : _RUNTIME_TASK_PROJECTION_LIMIT // 2
    ]:
        _runtime_task_projection.pop(stale_key, None)


_ENGAGEMENT_CLAIM_LOCKS: dict[str, "_EngagementClaimLock"] = {}


_ENGAGEMENT_CLAIM_LOCKS_GUARD = threading.Lock()


class _EngagementClaimLock:
    """Thread- and process-safe claim mutex for one engagement.

    Lease validation remains Journey-owned; the generic mutual exclusion is not.
    A process-local threading lock only protected one embedded daemon. Multiple
    control-plane processes on the same host could still race snapshot -> lease
    -> event writes, so the lock now combines a thread lock with the mature
    ``filelock`` primitive.
    """

    def __init__(self, engagement_id: str, *, store: Any | None = None) -> None:
        digest = hashlib.sha256(engagement_id.encode("utf-8")).hexdigest()[:24]
        lock_dir = Path("runtime/state/locks")
        lock_dir.mkdir(parents=True, exist_ok=True)
        self._thread_lock = threading.Lock()
        self._file_lock = FileLock(str(lock_dir / f"engagement-claim-{digest}.lock"))
        self._connection: Any | None = None
        self._advisory_key = int.from_bytes(
            hashlib.sha256(
                f"engagement-claim:{engagement_id}".encode("utf-8")
            ).digest()[:8],
            "big",
            signed=True,
        )
        engine = getattr(store, "engine", None) if store is not None else None
        dialect = str(getattr(getattr(engine, "dialect", None), "name", "") or "")
        self._postgres_engine = engine if dialect == "postgresql" else None

    def __enter__(self) -> "_EngagementClaimLock":
        self._thread_lock.acquire()
        try:
            if self._postgres_engine is not None:
                self._connection = self._postgres_engine.connect()
                self._connection.execute(
                    text("SELECT pg_advisory_lock(:key)"),
                    {"key": self._advisory_key},
                )
            else:
                self._file_lock.acquire()
        except Exception:
            if self._connection is not None:
                self._connection.close()
                self._connection = None
            self._thread_lock.release()
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        try:
            if self._connection is not None:
                try:
                    self._connection.execute(
                        text("SELECT pg_advisory_unlock(:key)"),
                        {"key": self._advisory_key},
                    )
                finally:
                    self._connection.close()
                    self._connection = None
            else:
                self._file_lock.release()
        finally:
            self._thread_lock.release()


def _engagement_claim_lock(
    engagement_id: str,
    *,
    store: Any | None = None,
) -> _EngagementClaimLock:
    with _ENGAGEMENT_CLAIM_LOCKS_GUARD:
        lock = _ENGAGEMENT_CLAIM_LOCKS.get(engagement_id)
        if lock is None:
            lock = _EngagementClaimLock(engagement_id, store=store)
            _ENGAGEMENT_CLAIM_LOCKS[engagement_id] = lock
        return lock


def _host_runs_signature(host_runs: tuple[Any, ...]) -> str:
    """Host run state must participate in projection cache invalidation.

    A host run can become terminal through scheduler paths that do not always
    journal a host_run.completed event; without this, mission projections keep
    reporting the pre-success status forever.
    """
    parts = [
        f"{run.run_id}:{getattr(run.status, 'value', run.status)}:{run.updated_at}:{run.completed_at or ''}"
        for run in host_runs
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:24]


def _host_target_tool_call_count(
    active_store: Any,
    *,
    engagement_id: str,
    host_runs: tuple[Any, ...],
) -> int:
    """Count logical Host target calls from durable per-run budgets.

    Host target tools are emitted as ``host.tool_batch.completed`` results, not
    generic ``agent_runtime.tool_call_started`` events.  r52 therefore executed
    166 calls while the task-center summary reported only the 8 Stage-1 calls.
    """

    total = 0
    reader = getattr(active_store, "get_host_target_state", None)
    if not callable(reader):
        return 0
    for run in host_runs:
        run_id = str(getattr(run, "run_id", "") or "").strip()
        if not run_id:
            continue
        try:
            state = reader(engagement_id, run_id)
        except Exception:  # noqa: BLE001 - a missing checkpoint means no call count
            continue
        if not isinstance(state, Mapping):
            continue
        budget = state.get("budget") if isinstance(state.get("budget"), Mapping) else {}
        try:
            total += max(0, int(budget.get("tool_calls_used") or 0))
        except (TypeError, ValueError):
            continue
    return total
