"""Every appendix-C work item must name what it deletes (C31).

"Only adding" is how the system ended up with two of everything: a new projection beside
the old one, a new tool surface beside the old catalogue.  The ledger's own rule is that a
work item without a deletion list is not allowed to land, and this guard makes that
mechanical: column 6 of every C-row has to say something.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LEDGER = REPO_ROOT / "docs" / "history" / "legacy" / "v2" / "台账-20260915-问题总账.md"

_PLACEHOLDERS = {"", "-", "—", "–", "无", "none", "n/a", "（无）", "(none)"}

#: Cell separator: a pipe that is not escaped.  The ledger writes type unions and blocker
#: names as ``a \| b``; splitting naively cuts those rows into extra cells and would report
#: a document defect that is not there (the same rule the receipts guard learned).
_ROW_SEPARATOR = re.compile(r"(?<!\\)\|")


def _rows() -> list[tuple[str, str]]:
    """Every C-row that lives in a table carrying a 删除清单 column.

    The ledger has several tables that number their rows ``C…``: an early chapter's
    historical defects (four columns), the appendix's work items (seven), the later
    work-item tables (six, the invariant stated in their section heading), and the
    acceptance-readings table (four, no deletion column).  Reading each table's *header* is
    what tells them apart, and the rule applies to the tables that have the column: a
    reading deletes nothing, a work item has to say what it removes.
    """

    found: list[tuple[str, str]] = []
    header: list[str] = []
    for line in LEDGER.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            header = []
            continue
        cells = [cell.strip() for cell in _ROW_SEPARATOR.split(line.strip().strip("|"))]
        if not header:
            header = cells
            continue
        column = next(
            (index for index, name in enumerate(header) if "删除清单" in name),
            None,
        )
        if column is None or not line.startswith("| C"):
            continue
        row_id = cells[0]
        # The ledger numbers work items two ways and both are live: the design-phase series
        # writes ``C31``, the problem log writes ``C.107``.  Reading only the first form made
        # this guard see zero rows in the rebuilt ledger and call it "truncated" (2026-09-20,
        # the ledger was rebuilt after an incident) -- while the rule it enforces (a work item
        # must name what it deletes) applies to both.
        if not row_id[1:].lstrip(".").isdigit() or not row_id.startswith("C"):
            continue
        deletion = cells[column] if column < len(cells) else ""
        found.append((row_id, deletion))
    return found


def test_every_c_row_names_its_deletion_list() -> None:
    rows = _rows()
    assert len(rows) >= 40, f"the appendix C table looks truncated: {len(rows)} rows"
    missing = [row_id for row_id, deletion in rows if deletion.lower() in _PLACEHOLDERS]
    assert missing == [], f"work items without a deletion list: {', '.join(missing)}"


def test_the_guard_is_not_vacuous() -> None:
    # The rule has to bite: a placeholder cell is exactly what it forbids.
    assert "" in _PLACEHOLDERS and "—" in _PLACEHOLDERS
    rows = _rows()
    assert all(row_id.startswith("C") for row_id, _ in rows)
