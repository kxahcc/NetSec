"""The ledger receipt guard runs in the ordinary suite.

Two properties are pinned: the current ledger satisfies the receipt rules, and
the scanner is not vacuous (it really does flag a claim with no receipt).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ledger_receipts import scan  # noqa: E402 - sibling module, not a package
from ledger_receipts import legacy_receipt_gaps  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_every_ledger_status_claim_carries_its_receipt() -> None:
    applicable, violations = scan(REPO_ROOT)
    if not applicable:
        return  # the ledger is a local document; nothing to check here.
    assert violations == [], "status claims without receipts:\n" + "\n".join(violations)


def test_legacy_sections_keep_their_receipt_debt_visible() -> None:
    """The pre-rule sections are printed every run, not silently excused.

    Asserting zero here would be a lie until the migration is done; hiding the
    list would be the "make the guard pass" move this project keeps paying for.
    """

    gaps = legacy_receipt_gaps(REPO_ROOT)
    if gaps:
        # Write bytes: a Chinese row rendered to a non-UTF-8 console raises
        # UnicodeEncodeError and would fail this test for the wrong reason
        # (measured on a GBK console with -s).
        import sys as _sys

        out = _sys.stdout.buffer
        out.write(f"\n[ledger] {len(gaps)} legacy row(s) still need a receipt:\n".encode("utf-8"))
        for row in gaps[:40]:
            out.write(f"[ledger]   {row}\n".encode("utf-8"))
        out.flush()


def test_the_guard_flags_a_claim_without_a_receipt(tmp_path: Path) -> None:
    docs = tmp_path / "docs" / "v2"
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
