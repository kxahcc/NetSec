"""The old pipeline panels must not come back (C27).

The disposal page used to render the run as a pipeline: a host-evidence panel (stage
progress, channel lists, work orders) plus a recovery panel.  Both told a second, coarser
story about the same run, and the console now renders the obligation ledger instead.

Deleting them is the point: a hidden panel is still a second projection the reader can
open, and the next change would have to keep it in sync.  This guard keeps the deleted
files and their exported symbols out of the frontend source.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_ROOT = REPO_ROOT / "apps" / "web" / "src"
SKIP_DIRS = frozenset({"node_modules", "dist", "build", ".next"})

#: Files that were the old projection, and the symbols they exported.
DELETED_FILES = (
    "components/host-evidence-panel.tsx",
    "components/host-evidence-board.tsx",
    "components/host-evidence-types.ts",
    "components/host-evidence-presentation.ts",
    "components/host-recovery-panel.tsx",
)
FORBIDDEN_SYMBOLS = ("HostEvidencePanel", "RunRecoveryPanel", "HostEvidencePanelProps")

_PATTERN = re.compile(
    "|".join(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])" for name in FORBIDDEN_SYMBOLS)
)


def _offenders(root: Path = REPO_ROOT) -> list[str]:
    found: list[str] = []
    for relative in DELETED_FILES:
        path = root / "apps" / "web" / "src" / relative
        if path.exists():
            found.append(f"{path.relative_to(root).as_posix()}: file still exists")
    frontend = root / "apps" / "web" / "src"
    if not frontend.is_dir():
        return found
    for path in frontend.rglob("*"):
        if not path.is_file() or SKIP_DIRS.intersection(path.parts):
            continue
        if path.suffix not in {".ts", ".tsx"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        match = _PATTERN.search(text)
        if match:
            found.append(f"{path.relative_to(root).as_posix()}: {match.group(0)}")
    return found


def test_the_old_disposal_panels_stay_deleted() -> None:
    assert _offenders() == []


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "apps" / "web" / "src" / "components" / "host-evidence-panel.tsx"
    planted.parent.mkdir(parents=True)
    planted.write_text("export function HostEvidencePanel() { return null; }\n", encoding="utf-8")
    offenders = _offenders(tmp_path)
    assert "apps/web/src/components/host-evidence-panel.tsx: file still exists" in offenders
    # ... and the symbol is caught too, so a re-introduced panel under another name fails.
    assert "apps/web/src/components/host-evidence-panel.tsx: HostEvidencePanel" in offenders
