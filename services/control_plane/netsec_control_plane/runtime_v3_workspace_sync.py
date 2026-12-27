"""Terminal workspace synchronization projection for remote Runtime V3 runs."""

from __future__ import annotations

import json
import mimetypes
import os
import re
import tempfile
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from netsec_execution_service import workspace_runtime_is_local
from netsec_runtime_v3_contracts import RunEventType


def _spec_safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value)[:120].strip("-") or "run"


def stage_remote_workspace(
    *,
    process_runner: Any,
    workspace_directory: Path,
    workspace: Path,
    task: Any,
) -> None:
    """Stage a remote workspace once and keep its identity marker platform-owned."""

    stage_workspace = getattr(process_runner, "stage_workspace", None)
    if not callable(stage_workspace):
        return
    marker = (
        workspace_directory
        / ".remote-staging"
        / f"{_spec_safe(task.task_id)}.json"
    )
    identity = {
        "schema_version": "netsec.runtime_v3_remote_staging/1",
        "task_id": task.task_id,
        "environment_id": task.environment_id,
        "local_workspace": str(workspace),
        "runner": f"{type(process_runner).__module__}.{type(process_runner).__qualname__}",
        "host": str(getattr(process_runner, "host", "") or ""),
        "user": str(getattr(process_runner, "user", "") or ""),
        "port": int(getattr(process_runner, "port", 0) or 0),
        "remote_workspace": str(
            getattr(process_runner, "remote_workspace", "") or ""
        ),
    }
    if marker.is_symlink():
        raise ValueError("remote staging marker must not be a symbolic link")
    if marker.exists():
        try:
            existing = json.loads(marker.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("remote staging marker is unreadable") from exc
        if existing != identity:
            raise ValueError("remote staging identity mismatch")
        return
    stage_workspace()
    marker.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{marker.name}.",
        dir=marker.parent,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(
                json.dumps(identity, ensure_ascii=False, sort_keys=True, indent=2)
                + "\n"
            )
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, marker)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def build_terminal_cleanup_with_workspace_sync(
    *,
    base_cleanup: Callable[[Any, str, Any], Any] | None,
    workspace_sync: Callable[[], Mapping[str, Any]] | None,
    store: Any,
    runtime: Any,
    before_sync: Callable[[], None] | None = None,
) -> Callable[[Any, str, Any], Any] | None:
    if workspace_sync is None:
        if before_sync is None:
            return base_cleanup

        def cleanup_without_sync(task: Any, run_id: str, status: Any) -> Any:
            before_sync()
            return base_cleanup(task, run_id, status) if callable(base_cleanup) else None

        return cleanup_without_sync

    def cleanup(task: Any, run_id: str, status: Any) -> Mapping[str, Any]:
        if before_sync is not None:
            before_sync()
        sync_ok = True
        sync_summary: dict[str, Any] = {}
        try:
            sync_summary = dict(workspace_sync())
            if sync_summary.get("verified") is not True:
                raise RuntimeError("remote workspace sync was not verified")
            sync_summary.setdefault("summary", _workspace_sync_event_summary(sync_summary))
            payload = json.dumps(
                sync_summary,
                ensure_ascii=False,
                sort_keys=True,
            ).encode("utf-8")
            artifact = (
                runtime.artifacts.write(
                    payload,
                    media_type="application/json",
                    summary="Remote workspace synchronization manifest",
                )
                if runtime is not None
                else None
            )
            if artifact is not None:
                store.append_event(
                    run_id,
                    RunEventType.ARTIFACT_CREATED,
                    {"artifact": artifact.model_dump(mode="json"), "kind": "workspace_sync"},
                    actor="platform",
                    idempotency_key=f"workspace-sync-artifact:{run_id}",
                )
            record_workspace_sync_artifacts(store, run_id, runtime, sync_summary)
            store.append_event(
                run_id,
                RunEventType.WORKSPACE_SYNCED,
                sync_summary,
                actor="platform",
                idempotency_key=f"workspace-synced:{run_id}",
            )
        except Exception as exc:  # noqa: BLE001 - sync failure must stay auditable
            sync_ok = False
            sync_summary = {
                "schema_version": "netsec.runtime_v3_remote_workspace_sync/1",
                "status": "failed",
                "verified": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
            store.append_event(
                run_id,
                RunEventType.WORKSPACE_SYNC_FAILED,
                sync_summary,
                actor="platform",
                idempotency_key=f"workspace-sync-failed:{run_id}",
            )
        target_proof = base_cleanup(task, run_id, status) if callable(base_cleanup) else None
        target_verified = True if target_proof is None else target_proof.get("cleanup_verified") is True
        return {
            "schema_version": "netsec.runtime_v3_terminal_cleanup/1",
            "cleanup_verified": bool(sync_ok and target_verified),
            "workspace_sync": sync_summary,
            "target_lifecycle": target_proof or {},
        }

    return cleanup


def _workspace_sync_event_summary(summary: Mapping[str, Any]) -> str:
    counts = summary.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    return (
        f"+{int(counts.get('added') or 0)} "
        f"~{int(counts.get('modified') or 0)} "
        f"-{int(counts.get('deleted') or 0)} "
        f"!{int(counts.get('conflicts') or 0)}"
    )


class RuntimeV3WorkspaceMirror:
    """Bounded live remote-to-local mirror owned by one active Run."""

    def __init__(
        self,
        *,
        run_id: str,
        workspace_sync: Callable[[], Mapping[str, Any]],
        store: Any,
        runtime: Any,
        interval_seconds: float = 10.0,
        first_delay_seconds: float = 0.5,
    ) -> None:
        self.run_id = run_id
        self.workspace_sync = workspace_sync
        self.store = store
        self.runtime = runtime
        self.interval_seconds = max(1.0, float(interval_seconds))
        self.first_delay_seconds = max(0.1, float(first_delay_seconds))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_lock = threading.Lock()
        self._failed = False
        self._failure_sequence = 0

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run,
            name=f"runtime-v3-workspace-mirror-{self.run_id}",
            daemon=True,
        )
        self._thread.start()

    def stop(self, *, wait_seconds: float = 5.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.0, float(wait_seconds)))

    def _run(self) -> None:
        delay = self.first_delay_seconds
        while not self._stop.wait(delay):
            self.sync_once()
            delay = self.interval_seconds

    def sync_once(self) -> bool:
        if self._stop.is_set():
            return False
        try:
            summary = dict(self.workspace_sync())
            if summary.get("verified") is not True:
                raise RuntimeError("remote workspace sync was not verified")
            was_failed = self._failed
            if summary.get("status") == "unchanged":
                if was_failed:
                    self._emit_workspace_synced(summary, recovered=True)
                self._mark_recovered()
                return False
            if self._stop.is_set():
                return False
            self._emit_workspace_synced(summary)
            self._mark_recovered()
            return True
        except Exception as exc:  # noqa: BLE001 - live mirror failure stays auditable
            with self._state_lock:
                first_failure = not self._failed
                self._failed = True
                if first_failure:
                    self._failure_sequence += 1
                    sequence = self._failure_sequence
                else:
                    sequence = 0
            if first_failure and not self._stop.is_set():
                self.store.append_event(
                    self.run_id,
                    RunEventType.WORKSPACE_SYNC_FAILED,
                    {
                        "schema_version": "netsec.runtime_v3_remote_workspace_sync/1",
                        "status": "failed",
                        "verified": False,
                        "live": True,
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                    actor="platform",
                    idempotency_key=(
                        f"workspace-sync-failed-live:{self.run_id}:{sequence}"
                    ),
                )
            return False

    def _mark_recovered(self) -> None:
        with self._state_lock:
            self._failed = False

    def _emit_workspace_synced(
        self,
        summary: dict[str, Any],
        *,
        recovered: bool = False,
    ) -> None:
        summary.setdefault("summary", _workspace_sync_event_summary(summary))
        if summary.get("status") != "unchanged":
            record_workspace_sync_artifacts(
                self.store,
                self.run_id,
                self.runtime,
                summary,
            )
        revision = summary.get("revision") or summary.get("remote_tree_sha256") or "live"
        suffix = (
            f":recovered:{self._failure_sequence}"
            if recovered
            else ""
        )
        self.store.append_event(
            self.run_id,
            RunEventType.WORKSPACE_SYNCED,
            summary,
            actor="platform",
            idempotency_key=(
                f"workspace-synced-live:{self.run_id}:{revision}{suffix}"
            ),
        )


def build_workspace_sync_runtime(
    *,
    run_id: str,
    base_cleanup: Callable[[Any, str, Any], Any] | None,
    terminal_sync: Callable[[], Mapping[str, Any]] | None,
    live_sync: Callable[[], Mapping[str, Any]] | None,
    store: Any,
    runtime: Any,
    interval_seconds: float = 10.0,
) -> tuple[RuntimeV3WorkspaceMirror | None, Callable[[Any, str, Any], Any] | None]:
    mirror = (
        RuntimeV3WorkspaceMirror(
            run_id=run_id,
            workspace_sync=live_sync,
            store=store,
            runtime=runtime,
            interval_seconds=interval_seconds,
        )
        if live_sync is not None
        else None
    )
    cleanup = build_terminal_cleanup_with_workspace_sync(
        base_cleanup=base_cleanup,
        workspace_sync=terminal_sync,
        store=store,
        runtime=runtime,
        before_sync=(mirror.stop if mirror is not None else None),
    )
    return mirror, cleanup


def record_workspace_sync_artifacts(
    store: Any,
    run_id: str,
    runtime: Any,
    summary: Mapping[str, Any],
) -> None:
    if runtime is None:
        return
    workspace_value = str(summary.get("local_workspace") or "")
    if not workspace_value:
        return
    workspace = Path(workspace_value).resolve()
    source_revision = str(
        summary.get("revision")
        or summary.get("remote_tree_sha256")
        or "terminal"
    )
    candidates: list[tuple[str, str, Path]] = []
    for relative in (*summary.get("added", ()), *summary.get("modified", ())):
        text = str(relative or "")
        if text and ".." not in Path(text).parts:
            candidates.append(("workspace_file", text, workspace / text))
    for conflict in summary.get("conflicts", ()):
        if not isinstance(conflict, Mapping):
            continue
        backup = str(conflict.get("local_backup") or "")
        relative = str(conflict.get("path") or "")
        if backup and relative and ".." not in Path(relative).parts:
            candidates.append(("workspace_conflict", relative, Path(backup)))
    total_bytes = 0
    count = 0
    for kind, relative, path in candidates:
        if count >= 24 or total_bytes >= 32 * 1024 * 1024:
            break
        try:
            if path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
            if size > 8 * 1024 * 1024 or total_bytes + size > 32 * 1024 * 1024:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        artifact = runtime.artifacts.write(
            data,
            media_type=mimetypes.guess_type(relative)[0] or "application/octet-stream",
            summary=f"Remote workspace {kind.replace('_', ' ')}: {relative}",
        )
        total_bytes += len(data)
        count += 1
        store.append_event(
            run_id,
            RunEventType.ARTIFACT_CREATED,
            {"artifact": artifact.model_dump(mode="json"), "kind": kind, "workspace_path": relative},
            actor="platform",
            idempotency_key=f"workspace-sync-{kind}:{run_id}:{source_revision}:{count}",
        )


__all__ = [
    "build_terminal_cleanup_with_workspace_sync",
    "build_workspace_sync_runtime",
    "record_workspace_sync_artifacts",
    "RuntimeV3WorkspaceMirror",
    "stage_remote_workspace",
    "workspace_runtime_is_local",
]
