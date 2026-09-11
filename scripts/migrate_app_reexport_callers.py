"""Point callers at the module that actually defines the name.

``netsec_control_plane/app.py`` carries an explicit compatibility re-export
block: when the wildcard import was removed, the private helpers it had leaked
were re-exported by name so callers would not break. The block's own comment
says the intent is to migrate callers one module at a time.

This script performs that migration for callers that import only names the
source module exports. A mixed import is split rather than rewritten, so an
app-local helper keeps resolving from ``app``.

Usage::

    python scripts/migrate_app_reexport_callers.py --check
    python scripts/migrate_app_reexport_callers.py --apply
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "netsec_control_plane.app"
TARGET = "netsec_control_plane.app_helpers"
SCAN = (ROOT / "tests", ROOT / "scripts")

_SINGLE = re.compile(
    r"^(?P<indent>\s*)from netsec_control_plane\.app import (?P<names>[^(].*)$", re.M
)
_BLOCK = re.compile(
    # A trailing comment may follow the opening paren (`import (  # noqa: E402`).
    r"^(?P<indent>\s*)from netsec_control_plane\.app import \([^\n]*\n(?P<body>.*?)^\s*\)\s*$",
    re.M | re.S,
)




def _clean_name(token: str) -> str:
    """Strip a trailing comment and punctuation from one imported name."""

    return token.split("#", 1)[0].strip().rstrip(",").strip()


def _target_exports() -> set[str]:
    sys.path.insert(0, str(ROOT / "packages" / "contracts"))
    sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
    sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
    sys.path.insert(0, str(ROOT / "services" / "skill-service"))
    sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
    sys.path.insert(0, str(ROOT / "services" / "api"))
    from netsec_control_plane import app_helpers  # noqa: PLC0415 - script-local import

    # Only names the *source* module exposes may move: a helper that app.py
    # defines itself must keep resolving from app.
    return set(dir(app_helpers))


def _rewrite_file(path: Path, available: set[str], *, apply: bool) -> list[str]:
    text = path.read_text(encoding="utf-8")
    changed: list[str] = []

    def _block_replacement(match: re.Match[str]) -> str:
        names = [
            cleaned
            for cleaned in (_clean_name(line) for line in match.group("body").splitlines())
            if cleaned
        ]
        movable = [name for name in names if name in available]
        keep = [name for name in names if name not in available]
        if not movable:
            return match.group(0)
        changed.append(f"{path.name}: {len(movable)} name(s) -> app_helpers")
        parts = []
        indent = match.group("indent")
        item_indent = indent + "    "
        if movable:
            body = "".join(f"{item_indent}{name},\n" for name in movable)
            parts.append(
                f"{indent}from netsec_control_plane.app_helpers import (  # noqa: E402\n"
                f"{body}{indent})"
            )
        if keep:
            body = "".join(f"{item_indent}{name},\n" for name in keep)
            parts.append(
                f"{indent}from netsec_control_plane.app import (  # noqa: E402\n{body}{indent})"
            )
        return "\n".join(parts)

    updated = _BLOCK.sub(_block_replacement, text)

    def _single_replacement(match: re.Match[str]) -> str:
        names = [
            cleaned
            for cleaned in (_clean_name(part) for part in match.group("names").split(","))
            if cleaned
        ]
        movable = [name for name in names if name in available]
        keep = [name for name in names if name not in available]
        if not movable:
            return match.group(0)
        changed.append(f"{path.name}: {len(movable)} name(s) -> app_helpers (single line)")
        lines = []
        if movable:
            lines.append(
                f"{match.group('indent')}from netsec_control_plane.app_helpers import "
                + ", ".join(movable)
            )
        if keep:
            lines.append(
                f"{match.group('indent')}from netsec_control_plane.app import " + ", ".join(keep)
            )
        return "\n".join(lines)

    updated = _SINGLE.sub(_single_replacement, updated)
    if updated != text and apply:
        path.write_text(updated, encoding="utf-8")
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not args.apply and not args.check:
        parser.error("pass --apply or --check")

    available = _target_exports()
    total = 0
    for base in SCAN:
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.py")):
            if path.name == Path(__file__).name:
                continue
            for line in _rewrite_file(path, available, apply=args.apply):
                print(line)
                total += 1
    print(f"{'rewrote' if args.apply else 'would rewrite'} {total} import site(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
