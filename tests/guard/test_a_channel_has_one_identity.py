"""A channel's identity is its obligation, and no producer invents one.

The same "unit x class" used to travel under three names -- a ``work_order:`` id the
producer made up, a ``channel`` name, and the ``obligation:`` identity the ledger
counts.  Because none was derived from what the channel *is*, a verdict could be
recorded against a name no obligation was ever opened for, and two runs on one
target could not be compared (measured 2026-09-19: ``work_order:`` appeared **4308
times across 12 event types**, including the channel-terminal-state record).

Two rules, both mechanical:

1. no product file *builds* a ``work_order:`` identity (an f-string, or a schema
   example that teaches the model to invent one);
2. the channel identity helper derives an ``obligation:`` id from the channel's own
   facts, so the id a verdict echoes and the id the ledger counts are the same.

Declared rules only: a field named ``name:`` or ``scheme:`` is not an identity, and
the reader that still recognises a legacy name (``candidate:`` / ``finding:``) is not
a producer.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCT_TREES = ("services", "agent", "packages", "apps", "configs")
SKIP_DIRS = frozenset(
    {"__pycache__", "node_modules", ".next", "dist", "build", ".venv", "venv", ".git"}
)

#: An f-string that yields the legacy identity prefix.
FSTRING_IDENTITY = re.compile(r"""f["'][^"'\n]*\bwork_order:""")

#: A schema example handed to the model that shows the legacy identity prefix.
SCHEMA_IDENTITY = re.compile(r"""["'`]work_order:<""")


def _offenders(root: Path = REPO_ROOT) -> list[str]:
    found: list[str] = []
    for tree in PRODUCT_TREES:
        tree_root = root / tree
        if not tree_root.is_dir():
            continue
        for path in tree_root.rglob("*"):
            if not path.is_file() or SKIP_DIRS.intersection(path.parts):
                continue
            if path.suffix not in {".py", ".ts", ".tsx"}:
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for number, line in enumerate(lines, start=1):
                if FSTRING_IDENTITY.search(line) or SCHEMA_IDENTITY.search(line):
                    found.append(f"{path.relative_to(root).as_posix()}:{number}")
    return found


def test_no_product_file_builds_a_work_order_identity() -> None:
    assert _offenders() == []


def test_the_channel_identity_is_an_obligation() -> None:
    """The one helper a channel identity comes from yields an ``obligation:`` id."""

    import sys

    sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
    sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))

    from netsec_control_plane.app_helpers import _channel_identity

    identity = _channel_identity(
        url="http://host:9100/vulnerabilities/sqli/?id=1",
        method="GET",
        param="id",
        category="sql_injection",
    )
    assert identity.startswith("obligation:")
    # Two parameters on one URL are two units -- collapsing them by URL is what
    # made "which input point is untested" unanswerable.
    other = _channel_identity(
        url="http://host:9100/vulnerabilities/sqli/?id=1",
        method="GET",
        param="Submit",
        category="sql_injection",
    )
    assert identity != other


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "control_plane" / "planted.py"
    planted.parent.mkdir(parents=True)
    planted.write_text(
        'def f(n):\n    return f"work_order:{n}"\n',
        encoding="utf-8",
    )
    assert _offenders(tmp_path) == ["services/control_plane/planted.py:2"]
