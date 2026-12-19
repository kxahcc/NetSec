"""The class -> depth completion gate must not come back.

The completion gate used to demand that every channel reach the depth its class
required, with a profile default of ``l4_control`` for anything unlisted.  On a
web-led run that made "we could not classify this" the strictest requirement
there is, and it measured bookkeeping instead of evidence.

The gate now reads the judgement ledger: a channel is closed when the ledger
holds an accepted, bound finding (or an evidence-backed refutation), and is
otherwise a blocker that names what is missing.  This guard keeps the deleted
names out of the product, because a re-introduced depth table would quietly
restore the old behaviour.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCT_TREES = ("services", "agent", "packages", "apps", "configs")
SKIP_DIRS = frozenset(
    {"__pycache__", "node_modules", ".next", "dist", "build", ".venv", "venv", ".git"}
)

#: Names that belong to the deleted gate.  ``VALIDATION_*`` depth constants stay:
#: the channel object still records the depth a producer observed, it just no
#: longer decides completion.
FORBIDDEN = (
    "required_depth_for",
    "coverage_depths",
    "_channel_required_depth",
    "unclassified_depth_floor",
    "default_coverage_depth",
    "ledger_missing",
)

#: Whole identifiers only: ``judgement_ledger_missing_reasons`` is a metric name,
#: not a use of the deleted ``ledger_missing`` key.
_PATTERN = re.compile(
    "|".join(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])" for name in FORBIDDEN)
)


def _offenders(root: Path = REPO_ROOT) -> list[str]:
    found: list[str] = []
    for tree in PRODUCT_TREES:
        tree_root = root / tree
        if not tree_root.is_dir():
            continue
        for path in tree_root.rglob("*"):
            if not path.is_file() or SKIP_DIRS.intersection(path.parts):
                continue
            if path.suffix not in {".py", ".ts", ".tsx", ".yaml", ".yml", ".json"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if not _PATTERN.search(text):
                continue
            try:
                found.append(str(path.relative_to(root)).replace("\\", "/"))
            except ValueError:  # pragma: no cover - defensive
                found.append(str(path))
    return sorted(found)


def test_the_deleted_depth_gate_names_are_absent_from_the_product() -> None:
    offenders = _offenders()
    assert offenders == [], (
        "the class -> depth completion gate was deleted; these files still name "
        "its symbols:\n  " + "\n  ".join(offenders)
    )


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "control_plane"
    planted.mkdir(parents=True)
    (planted / "regression.py").write_text(
        "def required_depth_for(*a):\n    return 'l4_control'\n", encoding="utf-8"
    )
    assert any("regression.py" in item for item in _offenders(tmp_path))
