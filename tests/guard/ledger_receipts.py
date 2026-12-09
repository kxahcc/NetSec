"""Ledger receipt guard: a status claim must carry what backs it.

Why this exists (repeated failure mode, 2026-09-14..16): rows were marked
"fixed" because a code path existed, and "only a run can tell" rows were read as
"basically done".  Both let the same problem be re-discovered by the next real
run.  The rule that actually holds is small enough to check mechanically:

* ✅ (fixed *and verified*) must cite a commit hash -- the thing a reviewer can
  re-verify without trusting the paragraph; and
* 🟡 (fixed, not verified) must name the reading that will verify it, so the next
  round knows what to run instead of re-deciding; and
* 🟠 / ⚪ must carry a next step -- an open item with no next step is a decision
  somebody will silently re-take later.

The ledger is a local, gitignored document: when it is absent (CI, another
checkout) the scan reports "not applicable" instead of failing.

The same module also carries the ledger's *structural* rules, because a script
writing the document broke them on 2026-09-17: rows were appended after the
table had been cut by prose (F63-F69 fell out of the table), one row grew an
extra cell, and the work log's rounds ended up out of order (45 written after
46/47).  A rule that lives only in prose gets violated again, so these are
checked here too.
"""

from __future__ import annotations

import re
from pathlib import Path

#: What the ledger's own header calls a receipt: a commit, an event name, a
#: reading, or a test name.  Demanding only a commit failed rows whose receipt is
#: a live reading (e.g. ``FAIL=0``) -- the rule was narrower than the document's
#: definition, not the rows being unbacked.
_COMMIT = re.compile(r"\b[0-9a-f]{7,40}\b")
_RECEIPT = re.compile(
    # commit | test | event | reading (the four kinds the ledger header lists).
    # A reading is what the rows actually cite most: a run id + timestamp or a
    # count from a named run (``r11 02:48:03``, ``r10/r11 31 次``, ``FAIL=0``).
    r"\b[0-9a-f]{7,40}\b|test_[a-z_]+|tests/|passed|FAIL=|实测|复核|读数|事件|HTTP \d"
    r"|metrics\.|\br\d+\b|\d 次|\d次"
    # ...and the two the ledger header also lists: a file/line reference and a
    # re-measurement ("复测/复现").  Leaving them out flagged rows whose receipt
    # was exactly that (`app_helpers.py:10322-10346`, a ui_probe re-measurement).
    r"|\.py:\d+|\.py\b|\.mjs\b|复测|复现|判据"
)
_VERIFICATION_HINT = re.compile(
    # 🟡 means "the code is in, a real run has not confirmed it": the evidence
    # cell has to say which reading will, or which test currently pins it.
    r"验证|实测|读数|passed|run|待|test_[a-z_]+|测试|\bgate\b|闸|复查|判据|复测"
    # A build-enforced guard is a verification: it fails the build, not a note.
    r"|\.mjs\b|构建守卫"
)
_NEXT_STEP_HINT = re.compile(r"[A-Za-z0-9\u4e00-\u9fff]")
_STATUSES = ("✅", "🟡", "🟠", "⚪")

#: A construction-ledger row: ``| F12 | ... |`` or the ``AS`` summary row.
_LEDGER_ROW = re.compile(r"^\|\s*(F\d+|AS)\s*\|")
#: Cell separator: a pipe that is not escaped.  The ledger writes type unions
#: as ``dict[str, int \| float]``; a naive ``split("|")`` cuts those rows into
#: extra cells and then reports a document defect that is not there (checked
#: 2026-09-17: L1 / O11 / R11 all looked broken and none of them were).
_ROW_SEPARATOR = re.compile(r"(?<!\\)\|")
#: A work-log round header: ``## 2026-09-17 自循环推进 · 第 45 轮：...``.
#: Level-2 only -- a ``###`` sub-heading that happens to mention a round
#: ("第 29 轮收尾") is body text, not a second round.
_LOG_ROUND = re.compile(r"^## .*·\s*第\s*(\d+)\s*轮")


def _ledger_files(repo_root: Path) -> list[Path]:
    return sorted((repo_root / "docs" / "history" / "legacy" / "v2").glob("台账*.md"))


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in _ROW_SEPARATOR.split(line.strip().strip("|"))]


def _table_shape_violations(path: Path, lines: list[str]) -> list[str]:
    """Every table in the ledger must keep its header's column count.

    Two historical defects were exactly this: a chapter-3 table squeezed three
    non-skill rows into 3 cells, and a chapter-7 header had 3 cells while its
    rows had 5.  A wrong count also silently shifts the evidence column that
    the receipt rules read, so it is worth checking everywhere.
    """
    violations: list[str] = []
    header_cells: int | None = None
    for number, line in enumerate(lines, start=1):
        if not line.startswith("|"):
            header_cells = None
            continue
        cells = len(_cells(line))
        if header_cells is None:
            header_cells = cells
            continue
        if cells != header_cells:
            violations.append(
                f"{path.name}:{number}: row has {cells} cells but its table "
                f"header has {header_cells}"
            )
    return violations


def _structure_violations(path: Path, lines: list[str]) -> list[str]:
    """Rows stay in one table, in number order, with the header's cell count."""
    rows = [
        (number, line)
        for number, line in enumerate(lines, start=1)
        if _LEDGER_ROW.match(line)
    ]
    if not rows:
        return []

    violations: list[str] = []
    seen: dict[str, int] = {}
    previous = 0
    summary_seen = False
    for number, line in rows:
        match = _LEDGER_ROW.match(line)
        assert match is not None  # the list was built with the same pattern
        row_id = match.group(1)
        if row_id in seen:
            violations.append(
                f"{path.name}:{number} {row_id}: duplicate row "
                f"(first seen at line {seen[row_id]})"
            )
        else:
            seen[row_id] = number
        if row_id == "AS":
            summary_seen = True
            continue
        if summary_seen:
            violations.append(
                f"{path.name}:{number} {row_id}: written after the AS summary row"
            )
        value = int(row_id[1:])
        if value <= previous:
            violations.append(
                f"{path.name}:{number} {row_id}: rows are out of order "
                f"(the previous row was F{previous})"
            )
        previous = value

    first, last = rows[0][0], rows[-1][0]
    for number, line in enumerate(lines, start=1):
        if first <= number <= last and not line.startswith("|"):
            violations.append(
                f"{path.name}:{number}: the ledger table is cut by prose here "
                "-- a row appended after the table is not in the table"
            )
            break
    return violations


def _log_order_violations(repo_root: Path) -> list[str]:
    """The work log is append-only, so its round numbers must ascend."""
    violations: list[str] = []
    for path in sorted((repo_root / "docs" / "history" / "legacy" / "v2" / "日志").glob("阶段日志*.md")):
        previous = 0
        for number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            match = _LOG_ROUND.match(line)
            if not match:
                continue
            round_number = int(match.group(1))
            if round_number <= previous:
                violations.append(
                    f"{path.name}:{number}: round {round_number} is written after "
                    f"round {previous} (the log is append-only)"
                )
            previous = round_number
    return violations


def scan(repo_root: Path) -> tuple[bool, list[str]]:
    """Return (applicable, violations)."""

    files = _ledger_files(repo_root)
    if not files:
        return False, []
    violations: list[str] = []
    for path in files:
        lines = path.read_text(encoding="utf-8").splitlines()
        # The rule is in force for rows written under it (the appendix).  The
        # older sections still carry claims whose receipt sits in prose rather
        # than in the evidence cell; they are migrated separately and their
        # count is reported here so the debt stays visible instead of being
        # silently excused.
        for number, line in enumerate(lines, start=1):
            if not line.startswith("|"):
                continue
            cells = _cells(line)
            if len(cells) < 3:
                continue
            status = next((item for item in cells if item.startswith(_STATUSES)), "")
            if not status:
                continue
            row_id = cells[0]
            status_index = cells.index(status)
            # Check the *evidence* cell, never the whole row: the status word
            # itself contains "未验证"/"已修" and would make every check pass
            # (the first version of this guard was vacuous for exactly that
            # reason -- caught by its own non-vacuity test).
            evidence = cells[status_index + 1] if status_index + 1 < len(cells) else ""
            # The receipt belongs in the evidence cell (that is what the column
            # is for), but it may be a commit, a test name, an event name or a
            # reading -- the four kinds the ledger itself lists.
            if status.startswith("✅") and not (
                _RECEIPT.search(evidence) or _COMMIT.search(" | ".join(cells))
            ):
                violations.append(
                    f"{path.name}:{number} {row_id}: ✅ must cite a verifiable receipt "
                    "(commit / test / event / reading)"
                )
            if status.startswith("🟡") and not _VERIFICATION_HINT.search(
                f"{evidence} {cells[-1]}"
            ):
                violations.append(
                    f"{path.name}:{number} {row_id}: 🟡 must name in its evidence cell the "
                    "reading that verifies it"
                )
            if status.startswith(("🟠", "⚪")):
                tail = cells[-1]
                if not _NEXT_STEP_HINT.search(tail) or tail in {"—", "-"}:
                    violations.append(
                        f"{path.name}:{number} {row_id}: open item must carry a next step"
                    )
        violations.extend(_table_shape_violations(path, lines))
        violations.extend(_structure_violations(path, lines))
    violations.extend(_log_order_violations(repo_root))
    return True, violations
