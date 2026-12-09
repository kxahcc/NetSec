"""The product compiles one graph, and no environment variable can change that.

Why this guard exists (measured 2026-09-18): the orchestration used to be chosen by an
environment variable, so *which product was running* was an environment fact.  A restart
that did not set it silently ran the old methodology graph for three minutes, and every
reading looked like a fix that had not taken effect -- the failure mode this whole wave
exists to remove.

So the guard has two halves, and the second is the non-vacuous one:

* the methodology graph builder must not exist in product code at all;
* the selector variable must not appear anywhere in product code, not even in a comment
  explaining why it is gone: a name a reader can see is a name the next reader will
  believe, and the history of it lives in docs/history/legacy/v2.

Both are checked by scanning, and the scan is tested against a planted file so it cannot
pass by looking at nothing.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCT_TREES = ("services", "agent", "packages", "apps")
SKIP_DIRS = frozenset(
    {"__pycache__", "node_modules", ".next", "dist", "build", ".venv", "venv", ".git"}
)

#: The deleted builder, and the deleted selector.
_LEGACY_BUILDER = re.compile(r"\bbuild_netsec_v2_graph_spec\b")
_SELECTOR = re.compile(r"\bNETSEC_AGENT_GRAPH\b")


def _hits(pattern: re.Pattern[str], root: Path) -> list[str]:
    found: list[str] = []
    for tree in PRODUCT_TREES:
        tree_root = root / tree
        if not tree_root.is_dir():
            continue
        for path in tree_root.rglob("*"):
            if not path.is_file() or path.suffix not in {".py", ".ts", ".tsx", ".mjs", ".sh"}:
                continue
            if SKIP_DIRS.intersection(path.parts):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if pattern.search(text):
                found.append(str(path.relative_to(root)).replace("\\", "/"))
    return sorted(found)


def test_the_methodology_graph_is_gone_from_product_code() -> None:
    offenders = _hits(_LEGACY_BUILDER, REPO_ROOT)
    assert offenders == [], (
        "the methodology graph came back; one product compiles one graph:\n  "
        + "\n  ".join(offenders)
    )


def test_no_environment_variable_chooses_the_orchestration() -> None:
    offenders = _hits(_SELECTOR, REPO_ROOT)
    assert offenders == [], (
        "the graph selector came back, so which product runs is an environment fact "
        "again:\n  " + "\n  ".join(offenders)
    )


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "api"
    planted.mkdir(parents=True)
    (planted / "sneaky.py").write_text(
        "import os\n"
        "from netsec_agent_framework.graph_spec import build_netsec_v2_graph_spec\n"
        "SPEC = build_netsec_v2_graph_spec()\n"
        "SELECTOR = os.environ.get('NETSEC_AGENT_GRAPH')\n",
        encoding="utf-8",
    )
    assert any("sneaky.py" in item for item in _hits(_LEGACY_BUILDER, tmp_path))
    assert any("sneaky.py" in item for item in _hits(_SELECTOR, tmp_path))


def test_the_guard_covers_what_graph_consumers_are_made_of() -> None:
    """A guard that scans nothing is a guard that passes: prove it sees real files."""

    assert _hits(re.compile(r"\bcanonical_graph_spec\b"), REPO_ROOT), (
        "no product file mentions canonical_graph_spec -- the scan is looking in the "
        "wrong place"
    )


#: The *global* compiler's legacy conditional-routing seam (C63, 2026-09-18).  It was keyed
#: on the methodology graph's node names and reachable only for a spec that brings no
#: router -- which the product graph always does -- so it compiled nothing the product ran.
#: Scoped to the global compiler on purpose: the host lane's own subgraph keeps its route
#: table, and a guard that flagged that would be flagging live code.
_LEGACY_ROUTES = re.compile(
    r"\bconditional_routes\b|\b_route_after_scope\b|\b_route_after_evidence_judge\b"
)
_GLOBAL_COMPILER = (
    REPO_ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "langgraph_backend.py"
)


def _legacy_route_hits(path: Path) -> bool:
    return bool(_LEGACY_ROUTES.search(path.read_text(encoding="utf-8", errors="ignore")))


def test_the_global_compiler_has_no_legacy_route_table() -> None:
    assert not _legacy_route_hits(_GLOBAL_COMPILER), (
        "the global compiler's legacy route table came back; a graph's routes are its "
        "edges, evaluated by the graph's own router"
    )


def test_the_route_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "compiler.py"
    planted.write_text(
        "conditional_routes = {'target_selection': _route_after_target_selection}\n",
        encoding="utf-8",
    )
    assert _legacy_route_hits(planted)
    assert not _legacy_route_hits(_GLOBAL_COMPILER)
