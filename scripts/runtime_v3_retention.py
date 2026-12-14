#!/usr/bin/env python3
"""Prune terminal Runtime V3 artifact/workspace files without deleting event truth."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import RuntimeV3SQLiteStore  # noqa: E402
from netsec_runtime_v3_contracts import RunStatus  # noqa: E402


TERMINAL = {
    RunStatus.SUCCEEDED.value,
    RunStatus.PARTIAL.value,
    RunStatus.FAILED.value,
    RunStatus.CANCELLED.value,
}


def _safe_task_name(task_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", task_id)[:120].strip("-") or "run"


def _tree_stats(path: Path) -> tuple[int, int]:
    files = 0
    size = 0
    if not path.exists():
        return files, size
    for item in path.rglob("*"):
        if item.is_file():
            files += 1
            try:
                size += item.stat().st_size
            except OSError:
                pass
    return files, size


def prune_terminal_runtime_files(
    *,
    database_path: str | Path,
    artifact_root: str | Path,
    workspace_root: str | Path,
    cutoff: datetime,
    dry_run: bool = True,
) -> dict[str, Any]:
    store = RuntimeV3SQLiteStore(database_path)
    artifact_base = Path(artifact_root).resolve()
    workspace_base = Path(workspace_root).resolve()
    rows: list[dict[str, Any]] = []
    for row in store.list_runs(limit=500):
        if str(row.get("status") or "") not in TERMINAL:
            continue
        updated = datetime.fromisoformat(str(row["updated_at"]))
        if updated >= cutoff:
            continue
        run_id = str(row["run_id"])
        task = store.task(run_id)
        name = _safe_task_name(task.task_id)
        for kind, base, root in (
            ("artifacts", artifact_base / name, artifact_base),
            ("workspace", workspace_base / name, workspace_base),
        ):
            resolved = base.resolve()
            if resolved.parent != root:
                continue
            files, size = _tree_stats(resolved)
            if files:
                rows.append(
                    {
                        "kind": kind,
                        "run_id": run_id,
                        "path": str(resolved),
                        "files": files,
                        "bytes": size,
                    }
                )
                if not dry_run:
                    shutil.rmtree(resolved)
    return {
        "schema_version": "netsec.runtime_v3_retention/1",
        "dry_run": dry_run,
        "cutoff": cutoff.isoformat(),
        "entries": rows,
        "files": sum(item["files"] for item in rows),
        "bytes": sum(item["bytes"] for item in rows),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True)
    parser.add_argument("--artifact-root", required=True)
    parser.add_argument("--workspace-root", required=True)
    parser.add_argument("--older-than-days", type=int, default=14)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, args.older_than_days))
    result = prune_terminal_runtime_files(
        database_path=args.database,
        artifact_root=args.artifact_root,
        workspace_root=args.workspace_root,
        cutoff=cutoff,
        dry_run=not args.apply,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
