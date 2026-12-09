"""The expected-findings set is evaluation data, not platform knowledge (F85).

Acceptance needs a written-down expectation of what the target contains ("无漏报、
无误报" is unquantifiable without one).  That list names a *specific* target's
modules, so it must never be reachable from product code: the moment a service or
a config reads it, the platform knows the answer and the test proves nothing.

The list lives under ``ref/docs-archive/v2/评估/`` (the ignored local maintenance area)
and is read only by ``docs/history/legacy/v2/tools/acceptance_pack.py``.  This guard walks the
product trees and fails if any of them mentions it.
"""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Trees that ship (or are imported by) the product.  `docs/` is deliberately
#: absent -- the evaluation data and its reader live there.
PRODUCT_TREES = ("services", "agent", "apps", "packages", "configs", "deploy")

NEEDLE = "expected-findings"

#: Build output / dependency trees: nothing there ships as product source, and
#: walking them turned a one-second scan into minutes.
SKIP_DIRS = frozenset(
    {"__pycache__", "node_modules", ".next", "dist", "build", ".venv", "venv", ".git"}
)


def _offenders(root: Path = REPO_ROOT) -> list[str]:
    found: list[str] = []
    for tree in PRODUCT_TREES:
        tree_root = root / tree
        if not tree_root.is_dir():
            continue
        for path in tree_root.rglob("*"):
            if not path.is_file():
                continue
            if SKIP_DIRS.intersection(path.parts):
                continue
            if path.suffix in {".pyc", ".png", ".jpg", ".webp", ".woff", ".woff2", ".map"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if NEEDLE in text:
                try:
                    found.append(str(path.relative_to(root)))
                except ValueError:  # pragma: no cover - defensive
                    found.append(str(path))
    return found


def test_no_product_tree_reads_the_expected_findings() -> None:
    offenders = _offenders()

    assert offenders == [], (
        "the expected-findings set is evaluation data and must not be reachable "
        "from product code/configs:\n  " + "\n  ".join(offenders)
    )


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    """A file placed in a product tree would be caught (self-test of the scan)."""

    planted = tmp_path / "services" / "api"
    planted.mkdir(parents=True)
    (planted / "sneaky.py").write_text(
        "PATH = 'ref/docs-archive/v2/评估/expected-findings-dvwa.yaml'\n", encoding="utf-8"
    )

    offenders = _offenders(tmp_path)

    assert offenders and "sneaky.py" in offenders[0]
