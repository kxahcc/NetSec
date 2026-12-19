from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class RetentionPolicy:
    artifacts_ttl_days: int = 30
    backups_ttl_days: int = 14
    dry_run: bool = True


def run_retention(
    workspace: Path,
    store: Any,
    engagement_id: str,
    *,
    policy: RetentionPolicy | None = None,
    now: float | None = None,
    audit: Callable[[str, dict[str, Any]], None] | None = None,
    skip_store_event: bool = False,
) -> dict[str, Any]:
    """Delete expired run artifacts/backups and record an audit event (G69)."""

    effective = policy or RetentionPolicy()
    moment = now if now is not None else time.time()
    roots = {
        "artifacts": (workspace / "artifacts").resolve(),
        "backups": (workspace / "runtime" / "backups").resolve(),
    }
    removed: list[str] = []
    sizes: dict[str, int] = {}
    for kind, root in roots.items():
        if not root.exists():
            continue
        ttl_days = effective.artifacts_ttl_days if kind == "artifacts" else effective.backups_ttl_days
        cutoff = moment - ttl_days * 86400
        for dirpath, _dirnames, filenames in os.walk(root):
            for filename in filenames:
                path = Path(dirpath) / filename
                try:
                    stat = path.stat()
                except OSError:
                    continue
                if stat.st_mtime >= cutoff:
                    continue
                sizes[kind] = sizes.get(kind, 0) + int(stat.st_size or 0)
                removed.append(str(path))
                if not effective.dry_run:
                    try:
                        path.unlink()
                    except OSError:
                        pass
    if not effective.dry_run:
        for root in roots.values():
            if not root.exists():
                continue
            for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
                try:
                    os.rmdir(dirpath)
                except OSError:
                    pass
    audit_payload = {
            "schema_version": "netsec.retention/1",
            "dry_run": effective.dry_run,
            "removed_count": len(removed),
            "removed_bytes": sizes,
            "artifacts_ttl_days": effective.artifacts_ttl_days,
            "backups_ttl_days": effective.backups_ttl_days,
            "ran_at": datetime.now(timezone.utc).isoformat(),
            "removed_preview": removed[:20],
        }
    if audit is not None:
        audit("retention.cleaned", audit_payload)
    elif not skip_store_event:
        emit_control_plane_event(store,
            engagement_id,
            event_type="retention.cleaned",
            actor="system:retention",
            payload=audit_payload,
        )
    return {
        "dry_run": effective.dry_run,
        "removed_count": len(removed),
        "removed_bytes": sizes,
        "removed_preview": removed[:20],
    }
