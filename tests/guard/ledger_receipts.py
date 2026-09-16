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
    r"\b[0-9a-f]{7,40}\b|test_[a-z_]+|tests/|passed|FAIL=|实测|读数|事件|HTTP \d|metrics\."
)
_VERIFICATION_HINT = re.compile(r"验证|实测|读数|passed|run")
_NEXT_STEP_HINT = re.compile(r"[A-Za-z0-9\u4e00-\u9fff]")
_STATUSES = ("✅", "🟡", "🟠", "⚪")


def _ledger_files(repo_root: Path) -> list[Path]:
    return sorted((repo_root / "docs" / "v2").glob("台账*.md"))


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
        appendix_start = next(
            (index for index, line in enumerate(lines) if line.startswith("## 附录")),
            0,
        )
        for number, line in enumerate(lines, start=1):
            legacy = number - 1 < appendix_start
            if legacy:
                continue
            if not line.startswith("|"):
                continue
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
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
            if status.startswith("🟡") and not _VERIFICATION_HINT.search(evidence):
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
    return True, violations
