"""Structural guard: no wildcard imports in the control-plane package.

The route modules used `from .app_helpers import *`, which made every helper
implicitly available, hid real import drift and made monkeypatch targets
ambiguous.  Every module now imports the names it uses explicitly, and this
test keeps it that way.
"""
from __future__ import annotations

import ast
from pathlib import Path

CONTROL_PLANE = Path(__file__).resolve().parents[2] / "services" / "control_plane" / "netsec_control_plane"


def test_no_wildcard_imports_in_control_plane() -> None:
    offenders: list[str] = []
    for path in sorted(CONTROL_PLANE.glob("*.py")):
        for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("from ") and " import *" in stripped:
                offenders.append(f"{path.name}:{number}: {stripped}")
    assert not offenders, "wildcard imports reintroduced:\n" + "\n".join(offenders)


def _exported_names(module: str) -> set[str]:
    tree = ast.parse((CONTROL_PLANE / f"{module}.py").read_text(encoding="utf-8-sig"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "__all__":
            return {str(ast.literal_eval(item)) for item in node.value.elts}
    return set()


def test_route_modules_declare_their_helper_dependencies() -> None:
    """A route module may only use helpers it imported or received as arguments."""
    helper_names = _exported_names("app_helpers") | _exported_names("app_models")
    missing: list[str] = []
    for path in sorted(CONTROL_PLANE.glob("route_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8-sig"))
        imported: set[str] = set()
        bound: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    imported.add(alias.asname or alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add((alias.asname or alias.name).split(".")[0])
            elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                bound.add(node.id)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bound.add(node.name)
            elif isinstance(node, ast.arg):
                bound.add(node.arg)
        used = {
            node.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        unresolved = (used & helper_names) - imported - bound
        if unresolved:
            missing.append(f"{path.name}: {sorted(unresolved)[:8]}")
    assert not missing, "route modules use helpers they did not import:\n" + "\n".join(missing)
