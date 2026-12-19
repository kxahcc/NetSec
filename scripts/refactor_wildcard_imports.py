#!/usr/bin/env python3
"""Replace `from .app_helpers import *` with explicit imports.

Structural refactor helper (Phase R step 4).  The wildcard imports in the
route modules made every helper implicitly available, which hid real import
drift and made monkeypatch targets ambiguous.  This script computes, per
module, the exact set of exported names the module actually uses (plus any
name the test suite patches on that module) and rewrites the wildcard import
as an explicit import block.  Behaviour is unchanged: the same objects are
bound to the same names.

Usage:
    python scripts/refactor_wildcard_imports.py [--apply] [--limit N] [--only NAME]
"""
from __future__ import annotations

import argparse
import ast
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTROL_PLANE = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane"
TESTS_ROOT = REPO_ROOT / "tests"
WILDCARD_RE = re.compile(
    r"^from \.(\w+) import \*[^\n]*\n",
    re.MULTILINE,
)
GENERIC_WILDCARD_RE = re.compile(r"^from \.(\w+) import \*[^\n]*$", re.MULTILINE)


def _module_all(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "__all__":
            return {str(ast.literal_eval(item)) for item in node.value.elts}
    return set()


def _used_names(path: Path) -> tuple[set[str], set[str]]:
    """Return (loaded names, locally bound names) for one module."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    loaded: set[str] = set()
    bound: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load):
                loaded.add(node.id)
            else:
                bound.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, ast.alias):
            bound.add((node.asname or node.name).split(".")[0])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
    return loaded, bound


def _patched_names(module_name: str) -> set[str]:
    """Names the test suite monkeypatches on `module_name`."""
    alias_re = re.compile(
        r"(?:from netsec_control_plane import "
        + re.escape(module_name)
        + r" as (\w+))|(?:import netsec_control_plane\."
        + re.escape(module_name)
        + r" as (\w+))"
    )
    patched: set[str] = set()
    for path in TESTS_ROOT.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        aliases = {m.group(1) or m.group(2) for m in alias_re.finditer(text)}
        for alias in aliases:
            for hit in re.finditer(
                r"setattr\(\s*" + re.escape(alias) + r"\s*,\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']",
                text,
            ):
                patched.add(hit.group(1))
        for hit in re.finditer(
            r"setattr\(\s*[\"'](?:netsec_control_plane\.)?"
            + re.escape(module_name)
            + r"\.([A-Za-z_][A-Za-z0-9_]*)[\"']",
            text,
        ):
            patched.add(hit.group(1))
    return patched


def _render(module: str, names: list[str], *, reexport: bool = False) -> str:
    if not names:
        return ""
    body = "\n".join(f"    {name}," for name in names)
    comment = "  # noqa: F401  (re-exported for other modules/tests)" if reexport else ""
    return f"from .{module} import ({comment}\n{body}\n)\n"


def _source_all(module: str) -> set[str]:
    path = CONTROL_PLANE / f"{module}.py"
    return _module_all(path) if path.is_file() else set()


def _import_insert_offset(text: str) -> int:
    """Offset just after the leading import preamble (E402-safe insertion)."""
    tree = ast.parse(text)
    last_import = None
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            last_import = node
            continue
        if (
            isinstance(node, ast.Expr)
            and isinstance(getattr(node, "value", None), ast.Constant)
            and isinstance(node.value.value, str)
        ):
            continue  # module docstring
        break
    if last_import is None:
        return 0
    lines = text.splitlines(keepends=True)
    return sum(len(line) for line in lines[: last_import.end_lineno])


def _consumed_names(module_name: str) -> set[str]:
    """Names that other modules/tests import *from* this module.

    Removing a wildcard import also removes the implicit re-export surface, so
    names consumed elsewhere must stay importable from this module.
    """
    from_re = re.compile(
        r"from (?:\.|netsec_control_plane\.)"
        + re.escape(module_name)
        + r" import \(([^)]*)\)|from (?:\.|netsec_control_plane\.)"
        + re.escape(module_name)
        + r" import ([^\n(]+)"
    )
    consumed: set[str] = set()
    for base in (CONTROL_PLANE, TESTS_ROOT):
        for path in base.rglob("*.py"):
            if path.name == f"{module_name}.py":
                continue
            text = path.read_text(encoding="utf-8-sig")
            for match in from_re.finditer(text):
                chunk = match.group(1) or match.group(2) or ""
                for line in chunk.splitlines():
                    # Strip an inline comment per line; the opening
                    # `import (  # noqa` line must not swallow the name list.
                    for raw in line.split("#", 1)[0].replace("\\", " ").split(","):
                        candidate = raw.strip().split(" as ")[0].strip()
                        if candidate and candidate.isidentifier():
                            consumed.add(candidate)
    return consumed


def plan_module(path: Path, helper_all: set[str], model_all: set[str]) -> tuple[str, int] | None:
    text = path.read_text(encoding="utf-8")
    if not WILDCARD_RE.search(text):
        return None
    loaded, _bound = _used_names(path)
    patched = _patched_names(path.stem)
    consumed = _consumed_names(path.stem)
    needed = loaded | patched | consumed
    sources = [match.group(1) for match in GENERIC_WILDCARD_RE.finditer(text)]
    exports: dict[str, set[str]] = {}
    for source in sources:
        if source == "app_helpers":
            exports[source] = helper_all
        elif source == "app_models":
            exports[source] = model_all
        else:
            exports[source] = _source_all(source)
    known = set().union(*exports.values()) if exports else set()
    reexport_only = ((patched | consumed) & known) - loaded
    blocks: list[str] = []
    for source in dict.fromkeys(sources):
        source_names = needed & exports[source]
        used_here = sorted(source_names - reexport_only)
        reexported = sorted(source_names & reexport_only)
        blocks.append(_render(source, used_here))
        blocks.append(_render(source, reexported, reexport=True))
    insertion = "".join(block for block in blocks if block)
    if not insertion:
        insertion = "# NOTE: no names from the wildcard imports are used by this module.\n"
    new_text = WILDCARD_RE.sub("", text)
    # Insert after the leading import preamble so the block stays at the top of
    # the file (ruff E402) even when the original wildcard import sat below a
    # class/constant definition.
    anchor = _import_insert_offset(new_text)
    head = new_text[:anchor]
    if head and not head.endswith("\n"):
        head += "\n"
    tail = new_text[anchor:]
    return head + insertion + tail, sum(
        len(sorted(needed & exports[source])) for source in exports
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--only", default="")
    args = parser.parse_args()

    helper_all = _module_all(CONTROL_PLANE / "app_helpers.py")
    model_all = _module_all(CONTROL_PLANE / "app_models.py")
    targets = sorted(CONTROL_PLANE.glob("*.py"))
    if args.only:
        targets = [path for path in targets if path.stem == args.only]
    if args.limit:
        targets = targets[: args.limit]

    changed = 0
    for path in targets:
        planned = plan_module(path, helper_all, model_all)
        if planned is None:
            continue
        new_text, count = planned
        changed += 1
        print(f"{path.name}: {count} explicit names")
        if args.apply:
            path.write_text(new_text, encoding="utf-8")
    print(f"{'applied' if args.apply else 'planned'}: {changed} module(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
