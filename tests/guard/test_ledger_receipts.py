"""The ledger receipt guard runs in the ordinary suite.

Two properties are pinned: the current ledger satisfies the receipt rules, and
the scanner is not vacuous (it really does flag a claim with no receipt).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ledger_receipts import scan  # noqa: E402 - sibling module, not a package

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_every_ledger_status_claim_carries_its_receipt() -> None:
    applicable, violations = scan(REPO_ROOT)
    if not applicable:
        return  # the ledger is a local document; nothing to check here.
    assert violations == [], "status claims without receipts:\n" + "\n".join(violations)



def test_the_guard_flags_a_claim_without_a_receipt(tmp_path: Path) -> None:
    docs = tmp_path / "docs" / "history" / "legacy" / "v2"
    docs.mkdir(parents=True)
    (docs / "台账-test.md").write_text(
        "\n".join(
            [
                "| ID | 问题 | 状态 | 证据 | 下一步 |",
                "|---|---|---|---|---|",
                "| X1 | something | ✅ 已修 | 我改好了，真的 | — |",
                "| X2 | something | 🟡 已修未验证 | 只改了代码 | — |",
                "| X3 | something | ⚪ 没修 | 还没动 |  |",
            ]
        ),
        encoding="utf-8",
    )

    applicable, violations = scan(tmp_path)

    assert applicable is True
    assert len(violations) == 3, violations
    assert any("X1" in row and "commit" in row for row in violations)
    assert any("X2" in row and "reading" in row for row in violations)
    assert any("X3" in row for row in violations)


_HEADER = "| # | 状态（唯一状态位） | 现状 | 违反 | 改法 | 判据 | 风险 |"
_RULE = "|---|---|---|---|---|---|---|"
_GOOD_ROW = "| F{n} | ✅ 已修（`abcdef0`） | a | b | c | d | e |"


def _write_ledger(tmp_path: Path, body: list[str]) -> None:
    docs = tmp_path / "docs" / "history" / "legacy" / "v2"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "台账-test.md").write_text(
        "\n".join([_HEADER, _RULE, *body]), encoding="utf-8"
    )


def test_the_guard_flags_a_row_appended_after_the_table(tmp_path: Path) -> None:
    """2026-09-17: F63-F69 were appended *after* the convention prose, so they
    rendered as rows of a table with no header -- the ledger said they were in
    the ledger, and they were not."""
    _write_ledger(
        tmp_path,
        [
            _GOOD_ROW.format(n=1),
            _GOOD_ROW.format(n=2),
            "",
            "#### B.6 状态与维护约定",
            "",
            _GOOD_ROW.format(n=3),
        ],
    )

    applicable, violations = scan(tmp_path)

    assert applicable is True
    assert any("cut by prose" in row for row in violations), violations


def test_the_guard_flags_a_row_with_the_wrong_cell_count(tmp_path: Path) -> None:
    """F53 had one cell too many after a script edit, which silently shifts the
    evidence column the receipt rules read."""
    _write_ledger(
        tmp_path,
        [
            _GOOD_ROW.format(n=1),
            "| F2 | ✅ 已修（`abcdef0`） | a | b | c | d | e | extra |",
        ],
    )

    applicable, violations = scan(tmp_path)

    assert applicable is True
    assert any("row has 8 cells" in row for row in violations), violations


def test_the_guard_flags_a_round_written_out_of_order(tmp_path: Path) -> None:
    """The work log is append-only; 2026-09-17 found round 45 written after 47."""
    _write_ledger(tmp_path, [_GOOD_ROW.format(n=1)])
    log = tmp_path / "docs" / "history" / "legacy" / "v2" / "日志"
    log.mkdir(parents=True, exist_ok=True)
    (log / "阶段日志-test.md").write_text(
        "\n".join(
            [
                "## 2026-09-17 自循环推进 · 第 1 轮：first",
                "",
                "## 2026-09-17 自循环推进 · 第 3 轮：third",
                "",
                "## 2026-09-17 自循环推进 · 第 2 轮：second",
            ]
        ),
        encoding="utf-8",
    )

    applicable, violations = scan(tmp_path)

    assert applicable is True
    assert any("round 2 is written after round 3" in row for row in violations), violations


def test_an_escaped_pipe_is_not_a_cell_boundary(tmp_path: Path) -> None:
    """Type unions are written ``dict[str, int \\| float \\| bool]``.  Counting
    those pipes as separators made three perfectly good rows (L1 / O11 / R11)
    look like defects on 2026-09-17."""
    _write_ledger(
        tmp_path,
        [
            "| F1 | ✅ 已修（`abcdef0`） | metrics is `dict[str, int \\| float]` "
            "| b | c | d | e |",
        ],
    )

    applicable, violations = scan(tmp_path)

    assert applicable is True
    assert violations == [], violations
