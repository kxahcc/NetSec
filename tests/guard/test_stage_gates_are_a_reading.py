"""Stage gates are a reading; judgement and completion must not depend on them.

The per-stage checklist used to be described as something a run had to satisfy
before it could progress.  Progression is decided by obligation terminal states
and the evidence standard (see the completion gate): a count table that can be
satisfied by bookkeeping is exactly what made a run look complete with nothing
proven.

Runtime V3 retired the V2 stage-gate machine entirely.  This guard pins both
that absence and the original separation rule: judgement/completion modules may
not import a stage-gate checklist.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCT_TREES = ("services", "agent", "packages")
SKIP_DIRS = frozenset(
    {"__pycache__", "node_modules", ".next", "dist", "build", ".venv", "venv", ".git"}
)

#: Modules that decide a verdict or a run's completion.
DECISION_MODULES = (
    "judgement_ledger.py",
    "domain_ledger.py",
    "finalize_gate.py",
    "obligations.py",
)

_IMPORT = re.compile(r"(?:from|import)\s+[\w.]*stage_gates\b")


def _offenders(root: Path = REPO_ROOT) -> list[str]:
    found: list[str] = []
    for tree in PRODUCT_TREES:
        tree_root = root / tree
        if not tree_root.is_dir():
            continue
        for path in tree_root.rglob("*.py"):
            if SKIP_DIRS.intersection(path.parts):
                continue
            if path.name not in DECISION_MODULES:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if _IMPORT.search(text):
                try:
                    found.append(str(path.relative_to(root)).replace("\\", "/"))
                except ValueError:  # pragma: no cover - defensive
                    found.append(str(path))
    return sorted(found)


def test_the_decision_modules_do_not_depend_on_the_stage_checklist() -> None:
    offenders = _offenders()
    assert offenders == [], (
        "the judgement/completion path must not read the stage-gate checklist:\n  "
        + "\n  ".join(offenders)
    )


def test_the_v2_stage_gate_machine_is_retired() -> None:
    retired = (
        "services/control_plane/netsec_control_plane/stage_gates.py",
        "services/control_plane/netsec_control_plane/route_engagements_stage_gates.py",
        "configs/stage-gates.yaml",
    )
    present = [path for path in retired if (REPO_ROOT / path).exists()]
    assert present == [], f"retired V2 stage-gate machinery returned: {present}"


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "control_plane" / "netsec_control_plane"
    planted.mkdir(parents=True)
    (planted / "finalize_gate.py").write_text(
        "from .stage_gates import evaluate_stage_gate\n", encoding="utf-8"
    )
    assert any("finalize_gate.py" in item for item in _offenders(tmp_path))
