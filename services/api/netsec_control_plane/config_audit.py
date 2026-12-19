from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ConfigSnapshotStore:
    """Config snapshots for audit and rollback (G71)."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)

    def snapshot(self, path: str | Path) -> dict[str, Any]:
        source = Path(path)
        if not source.exists():
            raise FileNotFoundError(source)
        content = source.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        snapshot_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-{digest[:12]}"
        self.directory.mkdir(parents=True, exist_ok=True)
        target = self.directory / f"{snapshot_id}.bin"
        target.write_bytes(content)
        meta = self.directory / f"{snapshot_id}.json"
        meta.write_text(
            json.dumps(
                {
                    "snapshot_id": snapshot_id,
                    "path": str(source.resolve()),
                    "sha256": digest,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "bytes": len(content),
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        return {
            "snapshot_id": snapshot_id,
            "path": str(source.resolve()),
            "sha256": digest,
        }

    def list(self, *, limit: int = 200) -> tuple[dict[str, Any], ...]:
        if not self.directory.exists():
            return ()
        rows: list[dict[str, Any]] = []
        bounded = max(1, min(int(limit), 1000))
        # Snapshot names begin with a UTC timestamp, so reverse lexical order
        # selects the newest records without reading unbounded history first.
        for meta in sorted(self.directory.glob("*.json"), reverse=True)[:bounded]:
            try:
                rows.append(json.loads(meta.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
        return tuple(rows)

    def rollback(self, snapshot_id: str) -> dict[str, Any]:
        meta_path = self.directory / f"{snapshot_id}.json"
        data_path = self.directory / f"{snapshot_id}.bin"
        if not meta_path.exists() or not data_path.exists():
            raise FileNotFoundError(snapshot_id)
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        target = Path(meta["path"])
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(data_path, target)
        return {"snapshot_id": snapshot_id, "path": str(target), "restored": True}
