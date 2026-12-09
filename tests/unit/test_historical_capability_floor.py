from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from acceptance_oracle_regression import compare_oracles  # noqa: E402
from capability_counterfactual_replay import replay as replay_capability_floor  # noqa: E402


def _oracle(run: int) -> dict:
    return json.loads(
        (ROOT / "docs" / "history" / "runs" / f"r{run}-dvwa-oracle.json").read_text(encoding="utf-8")
    )


def test_r143_is_a_failure_baseline_not_a_capability_floor() -> None:
    r124 = _oracle(124)
    r141 = _oracle(141)
    r143 = _oracle(143)

    assert compare_oracles(r124, r124)["passed"] is True
    assert compare_oracles(r141, r143)["passed"] is False

    result = compare_oracles(r124, r143)
    regressed = {
        row["capability_id"]
        for row in result["failures"]
        if row["kind"] == "capability_regressed"
    }

    assert result["passed"] is False
    assert {
        "setup-exposure",
        "stored-xss",
        "brute-force",
        "weak-session",
    } <= regressed


def test_a_candidate_must_preserve_both_r124_and_r141_high_watermarks() -> None:
    r124 = _oracle(124)
    r141 = _oracle(141)

    assert compare_oracles(r124, r124)["passed"] is True
    assert compare_oracles(r141, r141)["passed"] is True
    assert compare_oracles(r124, r141)["passed"] is False


def test_r148_is_a_failure_baseline_below_r124_and_r145() -> None:
    r124 = _oracle(124)
    r145 = _oracle(145)
    r148 = _oracle(148)

    for baseline in (r124, r145):
        result = compare_oracles(baseline, r148)

        assert result["passed"] is False
        assert any(
            row["kind"] == "confirmed_findings_regressed"
            for row in result["failures"]
        )

    r124_result = compare_oracles(r124, r148)
    regressed = {
        row["capability_id"]
        for row in r124_result["failures"]
        if row["kind"] == "capability_regressed"
    }
    assert {
        "setup-exposure",
        "csrf-password-change",
        "brute-force",
        "upload-directory-listing",
    } <= regressed


def test_accepted_high_watermark_verdicts_survive_current_projection() -> None:
    report = replay_capability_floor()

    assert report["passed"] is True, report
    assert {
        row["run_id"]: row["projected_findings"]
        for row in report["comparisons"]
    } == {"r124": 20, "r145": 16}
