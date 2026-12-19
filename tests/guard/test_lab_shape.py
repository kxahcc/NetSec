"""The generality guard runs in the ordinary suite (ledger item G3).

Two properties are pinned, and both matter:

* the repository is clean -- no product code or config carries one target's
  knowledge (``FAIL == 0``); and
* the guard is not vacuous -- it really does flag a planted violation, so a
  future refactor that accidentally neuters the scanner fails here instead of
  reporting a comfortable zero.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lab_shape_scan import scan  # noqa: E402 - sibling module, not a package

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_no_target_knowledge_in_product_code_or_config() -> None:
    fails, warns, allowed = scan(REPO_ROOT)
    assert fails == [], (
        "one target's knowledge reached product code/config; delete it or prove "
        "it holds for every target:\n"
        + "\n".join(f"  {rel}:{line}  [{token}]  {text}" for rel, line, token, text in fails)
    )
    # The other two classes are recorded so a baseline change is visible in the
    # test output rather than silently absorbed.
    assert isinstance(warns, list) and isinstance(allowed, list)


def test_the_guard_flags_a_planted_violation(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "control_plane"
    planted.mkdir(parents=True)
    (planted / "module_list.py").write_text(
        'MODULES = ["sqli_blind", "xss_r"]\n', encoding="utf-8"
    )
    fails, _, _ = scan(tmp_path)
    assert any("module_list.py" in rel for rel, _, _, _ in fails)


def test_comments_and_test_fixtures_are_warnings(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "control_plane"
    planted.mkdir(parents=True)
    (planted / "notes.py").write_text("# the lab calls this module sqli_blind\n", encoding="utf-8")
    (planted / "allowed_note.py").write_text(
        'LABEL = "xss_r"  # lab-shape-ok: generic abbreviation\n', encoding="utf-8"
    )
    fails, warns, allowed = scan(tmp_path)
    assert fails == []
    assert any("notes.py" in rel for rel, _, _, _ in warns)
    assert any("allowed_note.py" in rel for rel, _, _, _ in allowed)
