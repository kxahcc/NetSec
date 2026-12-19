"""The per-class evidence standard is the judge's table (F91).

Review 00 §5 decision 3: the threshold table is *one* versioned data file, read
only by the judge module; the report and the UI may show a derived summary, but
they must not read the thresholds, and no worker may read them at all (a worker
that can see the gate argues with the gate instead of producing evidence --
review 02 §1.1).

The failure this guard exists to prevent is the one the external review found:
``coverage_depths`` lived in ``host-state-machine.yaml`` and was consumed by
the now-retired workspace completion engine, so the *completion gate* was
holding a class -> depth table that the judge never saw. The current
obligation/domain ledgers consume only Judge-owned evidence outcomes.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

PRODUCT_TREES = ("services", "agent", "apps", "packages", "deploy")

SKIP_DIRS = frozenset(
    {"__pycache__", "node_modules", ".next", "dist", "build", ".venv", "venv", ".git"}
)

#: The only modules that may reach the threshold table.
ALLOWED = {
    "services/control_plane/netsec_control_plane/evidence_standards.py",
    "services/control_plane/netsec_control_plane/judgement_ledger.py",
}

_IMPORT = re.compile(r"(?:from|import)\s+[\w.]*evidence_standards\b")
_TABLE_FILE = re.compile(r"evidence-standards")


def _offenders(root: Path = REPO_ROOT) -> list[str]:
    found: list[str] = []
    for tree in PRODUCT_TREES:
        tree_root = root / tree
        if not tree_root.is_dir():
            continue
        for path in tree_root.rglob("*"):
            if not path.is_file() or SKIP_DIRS.intersection(path.parts):
                continue
            if path.suffix not in {".py", ".ts", ".tsx", ".js", ".yaml", ".yml", ".json"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if not (_IMPORT.search(text) or _TABLE_FILE.search(text)):
                continue
            try:
                relative = str(path.relative_to(root)).replace("\\", "/")
            except ValueError:  # pragma: no cover - defensive
                relative = str(path)
            if relative in ALLOWED:
                continue
            found.append(relative)
    return sorted(found)


def test_only_the_judge_reads_the_evidence_standards() -> None:
    offenders = _offenders()

    assert offenders == [], (
        "the per-class evidence standard is the judge's table; these files read "
        "it (or name its data file) and must not:\n  " + "\n  ".join(offenders)
    )


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    """A worker that imported the table would be caught (self-test)."""

    planted = tmp_path / "services" / "control_plane" / "netsec_control_plane"
    planted.mkdir(parents=True)
    (planted / "reporting.py").write_text(
        "from .evidence_standards import standard_for\n", encoding="utf-8"
    )
    (planted / "worker.py").write_text(
        'TABLE = "configs/evidence-standards.yaml"\n', encoding="utf-8"
    )

    offenders = _offenders(tmp_path)

    assert any("reporting.py" in item for item in offenders)
    assert any("worker.py" in item for item in offenders)
