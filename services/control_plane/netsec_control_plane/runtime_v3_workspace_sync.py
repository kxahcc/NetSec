"""Terminal workspace synchronization projection for remote Runtime V3 runs."""

from __future__ import annotations

import json
import mimetypes
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import ExecutionEnvironmentKind, ExecutionEnvironmentSpec, RunEventType


def workspace_runtime_is_local(environment: ExecutionEnvironmentSpec) -> bool:
    if environment.limits.get("remote_shell") is not None:
        return False
    if environment.kind is ExecutionEnvironmentKind.CONTAINER:
        raw = environment.limits.get("container")
        if isinstance(raw, Mapping):
            return str(raw.get("mode") or "current").strip().lower() != "docker"
    return True


def build_terminal_cleanup_with_workspace_sync(
    *,
    base_cleanup: Callable[[Any, str, Any], Any] | None,
    workspace_sync: Callable[[], Mapping[str, Any]] | None,
    store: Any,
    runtime: Any,
) -> Callable[[Any, str, Any], Any] | None:
    if workspace_sync is None:
        return base_cleanup

    def cleanup(task: Any, run_id: str, status: Any) -> Mapping[str, Any]:
        sync_ok = True
        sync_summary: dict[str, Any] = {}
        try:
            sync_summary = dict(workspace_sync())
            if sync_summary.get("verified") is not True:
                raise RuntimeError("remote workspace sync was not verified")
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
            idempotency_key=f"workspace-sync-{kind}:{run_id}:{count}",
        )


__all__ = [
    "build_terminal_cleanup_with_workspace_sync",
    "record_workspace_sync_artifacts",
    "workspace_runtime_is_local",
]
