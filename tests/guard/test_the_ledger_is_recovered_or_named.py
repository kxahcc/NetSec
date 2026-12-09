"""An empty ledger must say so, and point at a recovery that actually has rows.

Why this exists (2026-09-20): a script of mine opened the ledger with mode ``w`` and then raised
before writing, truncating a 1400-line document to zero bytes.  The file is gitignored (local
document, not committed), so there was no copy in git, on the server, or in editor history.
**The whole suite stayed green** -- a lost ledger was indistinguishable from a healthy one,
because the receipt guard is explicitly written to stay quiet when the document is absent.

So the quiet rule gets one condition: when the canonical ledger exists and has no rows, it must
name the incident and point at a recovery edition that does have rows.  The moment the recovered
body returns to the canonical name, this guard stops applying -- there is nothing to remember
about an incident whose cure is in place.

Not applicable (for CI and other checkouts) when the ledger directory or file is absent, exactly
like the receipt guard: ``docs/history/legacy/v2`` is archived documentation.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LEDGER = REPO_ROOT / "docs" / "history" / "legacy" / "v2" / "台账-20260915-问题总账.md"
RECOVERY_DIR = REPO_ROOT / "docs" / "history" / "legacy" / "v2" / "归档"
_ROW = re.compile(r"(?<!\\)\|")


def _row_count(text: str) -> int:
    return sum(
        1
        for line in text.splitlines()
        if line.strip().startswith("|") and len(_ROW.split(line.strip())) >= 4
    )


def _recovery_files() -> list[Path]:
    if not RECOVERY_DIR.is_dir():
        return []
    return sorted(RECOVERY_DIR.glob("恢复版*台账*.md"))


def _check(ledger_text: str, recovery_texts: list[str]) -> list[str]:
    violations: list[str] = []
    if _row_count(ledger_text) > 0:
        return violations
    if "截成 0 字节" not in ledger_text and "恢复版" not in ledger_text:
        violations.append(
            "the ledger has no rows and does not name the incident that emptied it; "
            "an empty ledger is a loss, not a state"
        )
        return violations
    if not recovery_texts:
        violations.append(
            "the ledger names a recovery but no 归档/恢复版*台账*.md exists next to it"
        )
        return violations
    if max(_row_count(text) for text in recovery_texts) < 20:
        violations.append(
            "the recovery edition the ledger points at carries almost no rows "
            f"(max {max(_row_count(text) for text in recovery_texts)}); it is not a recovery"
        )
    return violations


def test_the_ledger_is_recovered_or_the_loss_is_named() -> None:
    if not LEDGER.is_file():
        return  # local document absent (CI): nothing to check
    violations = _check(
        LEDGER.read_text(encoding="utf-8"),
        [path.read_text(encoding="utf-8") for path in _recovery_files()],
    )
    assert violations == [], "\n".join(violations)


def test_the_check_notices_a_silent_empty_ledger(tmp_path: Path) -> None:
    """Non-vacuity: an emptied ledger with nothing said about it has to be reported."""

    assert _check("# 问题总账\n\n本文档正在维护中。\n", ["| C.1 | ✅ 已修（`abc1234`） |\n"] * 30) != []
    assert _check("# 问题总账\n\n事故：被截成 0 字节。\n", []) != []
    assert _check("# 问题总账\n\n事故：被截成 0 字节。\n", ["| C.1 | ✅ 已修（`abc1234`） |\n"]) != []
    healthy = "# 问题总账\n\n| id | 状态 |\n|---|---|\n| C.1 | ✅ 已修（`abc1234`） |\n"
    assert _check(healthy, []) == []
    named = (
        "# 问题总账\n\n事故：被截成 0 字节。恢复版在 归档/恢复版v1-台账-20260920.md。\n"
    )
    recovered = "\n".join(f"| C.{index} | 🟡 |" for index in range(1, 31))
    assert _check(named, [recovered]) == []
