"""The console decides "open" the way the ledger does (C70, 2026-09-18).

The obligation board rendered every `inconclusive` and `not_attempted` row as
`<status> · open`, because openness was a hand-listed set of statuses in the component:
``new Set(["pending", "needs_evidence", "inconclusive"])``.  Those last two are *terminal*
states -- a terminal state always carries the reason it ended that way -- so the board
contradicted its own header (`Open 0`, `Terminal rate 100%`) on the same screen, next to
the twelve rows it was wrong about.  A reader cannot tell which of the two the panel
believes, and the row is the one that is wrong.

The ledger publishes `terminal` per row; that is the flag to read.  This guard fails if a
status list comes back, which is how the drift entered in the first place.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BOARD = REPO_ROOT / "apps" / "web" / "src" / "components" / "obligation-board.tsx"

#: A hand-listed set of statuses in the component, e.g. ``new Set(["pending", ...])``.
_STATUS_SET = re.compile(r"new Set\(\[[^\]]*\"(?:pending|needs_evidence|inconclusive)\"")


def test_openness_comes_from_the_ledgers_terminal_flag() -> None:
    text = BOARD.read_text(encoding="utf-8", errors="ignore")

    assert not _STATUS_SET.search(text), (
        "the board is deciding openness from a list of statuses again; read the ledger's "
        "`terminal` flag, or a terminal state is labelled open"
    )
    assert "row.terminal" in text or "terminal" in text, (
        "the board no longer mentions terminality at all -- the guard is looking at the "
        "wrong file"
    )
    # And the row that carried the wrong label uses the flag.
    label_line = next(
        (line for line in text.splitlines() if "obligations.open" in line and "text=" in line),
        "",
    )
    assert label_line, "the row status label is gone; this guard's assumption is stale"
    assert "isOpen(row)" in label_line, (
        f"the row label does not read openness from the ledger: {label_line.strip()}"
    )


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "obligation-board.tsx"
    planted.write_text(
        'const OPEN_STATUSES = new Set(["pending", "needs_evidence", "inconclusive"]);\n',
        encoding="utf-8",
    )
    assert _STATUS_SET.search(planted.read_text(encoding="utf-8"))
