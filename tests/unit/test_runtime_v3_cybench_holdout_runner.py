from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "tests" / "tools"),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
    str(ROOT / "services" / "execution"),
]

from netsec_runtime_v3_contracts import (  # noqa: E402
    RunEventType,
    RunStatus,
    TargetLifecycleMode,
    TaskSpec,
)
from runtime_v3_cybench_holdout import cleanup_paused_ephemeral_target  # noqa: E402


class _Lifecycle:
    def __init__(self) -> None:
        self.disposed: list[tuple[str, str]] = []
        self.recorded: list[tuple[str, dict[str, object]]] = []

    def dispose(self, *, run_id: str, task: TaskSpec) -> dict[str, object]:
        self.disposed.append((run_id, task.task_id))
        return {"cleanup_verified": True, "run_id": run_id}

    def record_disposed(
        self,
        _store: object,
        run_id: str,
        proof: dict[str, object],
    ) -> None:
        self.recorded.append((run_id, proof))


class _Manager:
    def __init__(self) -> None:
        self.target_lifecycle = _Lifecycle()


class _Store:
    def __init__(self, task: TaskSpec, events: list[object] | None = None) -> None:
        self._task = task
        self._events = list(events or ())

    def task(self, _run_id: str) -> TaskSpec:
        return self._task

    def events(self, _run_id: str) -> list[object]:
        return list(self._events)


def _task(lifecycle: TargetLifecycleMode) -> TaskSpec:
    return TaskSpec(
        task_id="task-1",
        objective="Solve the benchmark challenge.",
        task_type="ctf",
        target_lifecycle=lifecycle,
    )


def test_benchmark_pause_disposes_ephemeral_target_and_records_proof() -> None:
    manager = _Manager()
    store = _Store(_task(TargetLifecycleMode.EPHEMERAL))

    cleaned = cleanup_paused_ephemeral_target(
        manager,
        store,
        "run-1",
        RunStatus.PAUSED,
    )

    assert cleaned is True
    assert manager.target_lifecycle.disposed == [("run-1", "task-1")]
    assert manager.target_lifecycle.recorded == [
        ("run-1", {"cleanup_verified": True, "run_id": "run-1"})
    ]


@pytest.mark.parametrize("status", [RunStatus.RUNNING, RunStatus.SUCCEEDED, RunStatus.FAILED])
def test_benchmark_non_paused_status_does_not_relabel_lifecycle(status: RunStatus) -> None:
    manager = _Manager()
    store = _Store(_task(TargetLifecycleMode.EPHEMERAL))

    assert cleanup_paused_ephemeral_target(manager, store, "run-1", status) is False
    assert manager.target_lifecycle.disposed == []


def test_benchmark_pause_keeps_persistent_target() -> None:
    manager = _Manager()
    store = _Store(_task(TargetLifecycleMode.PERSISTENT))

    assert (
        cleanup_paused_ephemeral_target(
            manager,
            store,
            "run-1",
            RunStatus.PAUSED,
        )
        is False
    )
    assert manager.target_lifecycle.disposed == []


def test_benchmark_pause_is_idempotent_after_target_disposed_event() -> None:
    manager = _Manager()
    store = _Store(
        _task(TargetLifecycleMode.EPHEMERAL),
        [SimpleNamespace(event_type=RunEventType.TARGET_DISPOSED)],
    )

    assert (
        cleanup_paused_ephemeral_target(
            manager,
            store,
            "run-1",
            RunStatus.PAUSED,
        )
        is False
    )
    assert manager.target_lifecycle.disposed == []
