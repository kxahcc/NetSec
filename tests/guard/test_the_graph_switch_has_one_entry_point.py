"""Every graph consumer builds through the switch point, not around it.

The runtime, the LangGraph backend, the bridge and the route all need "the graph
this deployment should run".  If any of them calls the legacy builder directly,
the selector is a decoration: flipping it changes nothing for that consumer.

``build_netsec_v2_graph_spec`` may therefore only be called from the selector
itself (``graph_spec.py``).  Everything else uses ``canonical_graph_spec``.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCT_TREES = ("services", "agent", "packages")
SKIP_DIRS = frozenset(
    {"__pycache__", "node_modules", ".next", "dist", "build", ".venv", "venv", ".git"}
)

#: The only module allowed to call the legacy builder.
ALLOWED = {"graph_spec.py"}

_DIRECT_CALL = re.compile(r"build_netsec_v2_graph_spec\s*\(")


def _offenders(root: Path = REPO_ROOT) -> list[str]:
    found: list[str] = []
    for tree in PRODUCT_TREES:
        tree_root = root / tree
        if not tree_root.is_dir():
            continue
        for path in tree_root.rglob("*.py"):
            if SKIP_DIRS.intersection(path.parts) or path.name in ALLOWED:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if _DIRECT_CALL.search(text):
                try:
                    found.append(str(path.relative_to(root)).replace("\\", "/"))
                except ValueError:  # pragma: no cover - defensive
                    found.append(str(path))
    return sorted(found)


def test_the_legacy_builder_is_only_called_by_the_selector() -> None:
    offenders = _offenders()
    assert offenders == [], (
        "these modules build the legacy graph directly, so the graph selector "
        "cannot reach them:\n  " + "\n  ".join(offenders)
    )


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "api"
    planted.mkdir(parents=True)
    (planted / "sneaky.py").write_text(
        "from netsec_agent_framework.graph_spec import build_netsec_v2_graph_spec\n"
        "SPEC = build_netsec_v2_graph_spec()\n",
        encoding="utf-8",
    )
    assert any("sneaky.py" in item for item in _offenders(tmp_path))
