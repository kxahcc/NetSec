from __future__ import annotations

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def _module():
    path = ROOT / "scripts" / "runtime_v3_retention.py"
    spec = importlib.util.spec_from_file_location("runtime_v3_retention", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_retention_prunes_only_terminal_task_directories(tmp_path: Path) -> None:
    module = _module()
    from netsec_agent_framework.runtime_v3 import RuntimeV3SQLiteStore
    from netsec_runtime_v3_contracts import RunEventType, TaskSpec

    database = tmp_path / "runtime.sqlite3"
    store = RuntimeV3SQLiteStore(database)
    task = TaskSpec(task_id="task-retention", objective="clean storage")
    store.create_run("run-retention", task)
    store.append_event(
        "run-retention",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
        idempotency_key="terminal",
    )
    artifact_dir = tmp_path / "artifacts" / task.task_id
    workspace_dir = tmp_path / "workspaces" / task.task_id
    artifact_dir.mkdir(parents=True)
    workspace_dir.mkdir(parents=True)
    (artifact_dir / "artifact").write_bytes(b"evidence")
    (workspace_dir / "scratch").write_bytes(b"temp")

    result = module.prune_terminal_runtime_files(
        database_path=database,
        artifact_root=tmp_path / "artifacts",
        workspace_root=tmp_path / "workspaces",
        cutoff=datetime.now(timezone.utc) + timedelta(days=1),
        dry_run=False,
    )

    assert result["files"] == 2
    assert result["bytes"] == 12
    assert not artifact_dir.exists()
    assert not workspace_dir.exists()
    assert store.events("run-retention")
