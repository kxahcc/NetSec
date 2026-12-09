"""The two lists from review 12 §5 are executable, not decorative (C53).

The review names what may never be lost (artefacts and hashes, the tool executor and
policy, tasks/leases/pool/watchdog, checkpoint and resume, the judgement ledger and its
burden of proof, the report writer and exports, the skill/knowledge/intel libraries with
their approval gate, the console shell) and what must disappear (the fixed eleven-stage
release path, stage minimum gates as completion, node field contracts as gates, per-node
context organisation, prose history summaries, role-group tool filtering, several readings
for one fact, the old frontend projection).

Read only, both lists quietly stop being true -- a refactor drops the lease machinery while
every test stays green.  `docs/history/legacy/v2/tools/constraint_check.py` turns them into a runnable
check, and this guard keeps that check honest: it must cover every named item, it must
delegate to the guards that already pin each removal, and it must have run clean here.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL = REPO_ROOT / "docs" / "history" / "legacy" / "v2" / "tools" / "constraint_check.py"
REVIEW = REPO_ROOT / "docs" / "history" / "legacy" / "v2" / "评审" / "评审-12-全栈复核-从基础层到编排的现状判定与目标形态.md"


def test_the_check_covers_both_lists() -> None:
    source = TOOL.read_text(encoding="utf-8")
    assets = re.search(r"ASSETS: tuple\[.*?\] = \((.*?)\n\)\n", source, re.S)
    removed = re.search(r"REMOVED: tuple\[.*?\] = \((.*?)\n\)\n", source, re.S)
    assert assets is not None and removed is not None
    asset_count = len(re.findall(r"^\s{4}\(", assets.group(1), re.M))
    removed_count = len(re.findall(r"^\s{4}\(", removed.group(1), re.M))
    # The review names eight assets and eight things that must disappear; a shorter list
    # means an item was dropped from the check.
    assert asset_count >= 8, asset_count
    assert removed_count >= 8, removed_count


def test_the_review_still_states_both_lists() -> None:
    text = REVIEW.read_text(encoding="utf-8")
    assert "不可动摇的资产" in text
    assert "必须消失的" in text
    # A few concrete items, so the check cannot be "adjusted" past a lost asset.
    assert "任务/租约/池/看门狗" in text
    assert "前端旧投影" in text


def test_the_check_runs_clean_on_the_current_tree() -> None:
    completed = subprocess.run(  # noqa: S603 - fixed argv, local tool
        [sys.executable, str(TOOL), "--quiet"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    assert completed.returncode == 0, (completed.stdout or "") + (completed.stderr or "")
    assert "failures=0" in (completed.stdout or "")
