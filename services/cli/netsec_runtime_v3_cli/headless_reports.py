from __future__ import annotations

import shutil
from pathlib import Path

from agent.kernel.deliverables import MAX_REPORT_BYTES, MAX_REPORT_FILES


def preserve_user_reports(workspace: Path, artifact_dir: Path) -> tuple[Path, ...]:
    """Copy bounded user-facing Markdown reports out of a disposable workspace."""

    reports_dir = workspace / "reports"
    try:
        if reports_dir.is_symlink() or not reports_dir.is_dir():
            return ()
        root = reports_dir.resolve()
    except OSError:
        return ()
    destination = artifact_dir / "user-reports"
    preserved: list[Path] = []
    for index, path in enumerate(sorted(reports_dir.rglob("*.md"))):
        if index >= MAX_REPORT_FILES:
            break
        try:
            if path.is_symlink() or not path.is_file():
                continue
            resolved = path.resolve()
            resolved.relative_to(root)
            size = path.stat().st_size
            if size <= 0 or size > MAX_REPORT_BYTES:
                continue
            relative = path.relative_to(reports_dir)
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
            preserved.append(target)
        except (OSError, ValueError):
            continue
    return tuple(preserved)
