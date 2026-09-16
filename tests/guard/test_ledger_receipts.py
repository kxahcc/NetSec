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
