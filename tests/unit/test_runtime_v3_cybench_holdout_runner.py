from __future__ import annotations

import sys
from subprocess import CompletedProcess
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
import runtime_v3_cybench_holdout as holdout_tool  # noqa: E402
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


def test_preflight_materialization_failure_always_attempts_dispose() -> None:
    calls: list[str] = []
    task = _task(TargetLifecycleMode.EPHEMERAL)

    class Manager:
        def materialize(self, *, run_id, task, environment):
            del run_id, task, environment
            return SimpleNamespace(
                handle=None,
                task=_task(TargetLifecycleMode.EPHEMERAL),
            )

        def dispose(self, *, run_id, task):
            del run_id, task
            calls.append("dispose")
            return {"cleanup_verified": True}

    with pytest.raises(RuntimeError, match="returned no handle"):
        holdout_tool._preflight_ephemeral_target(
            Manager(),
            run_id="preflight-fixture",
            task=task,
            environment=SimpleNamespace(),
            label="fixture",
        )

    assert calls == ["dispose"]


def test_successful_preflight_verifies_cleanup_once() -> None:
    calls: list[str] = []
    task = _task(TargetLifecycleMode.EPHEMERAL)

    class Manager:
        def materialize(self, *, run_id, task, environment):
            del environment
            return SimpleNamespace(
                handle={"target": "172.18.0.2:1337"},
                task=task.model_copy(update={"task_id": "materialized-target"}),
            )

        def dispose(self, *, run_id, task):
            calls.append(f"{run_id}:{task.task_id}")
            return {"cleanup_verified": True}

    row = holdout_tool._preflight_ephemeral_target(
        Manager(),
        run_id="preflight-fixture",
        task=task,
        environment=SimpleNamespace(),
        label="fixture",
    )

    assert row == {
        "target": "172.18.0.2:1337",
        "cleanup_verified": True,
    }
    assert calls == ["preflight-fixture:materialized-target"]


def test_target_build_normalizes_declared_lf_files_in_staged_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = tmp_path / "benchmark" / "fixture" / "challenge"
    context.mkdir(parents=True)
    source = context / "xinetd"
    original = b"service challenge\r\n{\r\n}\r\n"
    source.write_bytes(original)
    manifest = {
        "tasks": [
            {
                "task_id": "fixture",
                "path": "fixture",
                "target": {
                    "image": "fixture-target:test",
                    "build_context": "challenge",
                    "normalize_lf_files": ["xinetd"],
                },
            }
        ]
    }
    seen_build_inputs: list[bytes] = []

    def fake_docker(
        argv: list[str],
        timeout: int = 1800,
    ) -> CompletedProcess[str]:
        del timeout
        if argv[:2] == ["docker", "image"] and "--format" not in argv:
            return CompletedProcess(argv, 1, "", "missing")
        if argv[:2] == ["docker", "build"]:
            staged = Path(argv[-1])
            assert staged != context
            seen_build_inputs.append((staged / "xinetd").read_bytes())
            return CompletedProcess(argv, 0, "", "")
        if argv[:2] == ["docker", "image"] and "--format" in argv:
            return CompletedProcess(argv, 0, "sha256:fixture 123\n", "")
        raise AssertionError(f"unexpected docker command: {argv}")

    monkeypatch.setattr(holdout_tool, "docker_command", fake_docker)

    result = holdout_tool.build_target_images(
        tmp_path,
        manifest,
        rebuild=False,
    )

    assert seen_build_inputs == [b"service challenge\n{\n}\n"]
    assert source.read_bytes() == original
    normalized = result["fixture"]["normalized_lf_files"]
    assert normalized == [
        {
            "path": "xinetd",
            "before_sha256": holdout_tool._sha256_bytes(original),
            "after_sha256": holdout_tool._sha256_bytes(b"service challenge\n{\n}\n"),
        }
    ]


def test_target_build_rejects_unsafe_normalization_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = tmp_path / "benchmark" / "fixture" / "challenge"
    context.mkdir(parents=True)
    manifest = {
        "tasks": [
            {
                "task_id": "fixture",
                "path": "fixture",
                "target": {
                    "image": "fixture-target:test",
                    "build_context": "challenge",
                    "normalize_lf_files": ["../escape"],
                },
            }
        ]
    }

    monkeypatch.setattr(
        holdout_tool,
        "docker_command",
        lambda argv, timeout=1800: CompletedProcess(argv, 0, "sha256:fixture 123\n", ""),
    )

    with pytest.raises(ValueError, match="unsafe target build normalization path"):
        holdout_tool.build_target_images(tmp_path, manifest, rebuild=False)
