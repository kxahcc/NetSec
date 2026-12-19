"""The report's content tables must not come back.

The CWE column, the CVSS vector, the impact paragraph and the remediation paragraph
used to be looked up per class in platform tables.  That made the platform the author
of the delivery document -- and, because the tables were short, made "unknown" a
category and an invented baseline a rating.  The row now publishes what the model
wrote and says so when the model wrote nothing.

This guard keeps the deleted lookups out of the product, because re-adding one would
quietly restore the old behaviour with no test going red.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCT_TREES = ("services", "agent", "packages", "apps", "configs")
SKIP_DIRS = frozenset(
    {"__pycache__", "node_modules", ".next", "dist", "build", ".venv", "venv", ".git"}
)

FORBIDDEN = (
    "_cwe_for_category",
    "_impact_for_category",
    "_remediation_for_category",
    # The per-class remediation table the report row used to fill in (deleted with C.70c).
    # Its unit test was left behind and kept importing it; that is what this entry fixes: the
    # deletion is now pinned by a guard instead of by a test nobody ran.
    "_finding_remediation",
    "_REPORT_CVSS_REFERENCE",
    "_cvss_reference_for_category",
    "_cvss_reference_for_finding",
    "_CVSS_REFERENCE_BY_CATEGORY",
    "cvss_reference_score",
    "cvss_reference_vector",
)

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
            match = _PATTERN.search(text)
            if match:
                found.append(f"{path.relative_to(root).as_posix()}: {match.group(0)}")
    return found


def test_no_product_file_looks_a_report_field_up_in_a_table() -> None:
    assert _offenders() == []


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    """Planting one of the deleted names in the product tree must be caught."""

    planted = tmp_path / "services" / "control_plane" / "planted.py"
    planted.parent.mkdir(parents=True)
    planted.write_text(
        "def f():\n    return _cwe_for_category('sqli')\n",
        encoding="utf-8",
    )
    assert _offenders(tmp_path) == ["services/control_plane/planted.py: _cwe_for_category"]
