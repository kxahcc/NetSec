from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from capability_maturity_gate import evaluate_maturity_gate  # noqa: E402


def _write(path: Path, value: dict) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_maturity_gate_requires_capability_replay_behavior_and_score(tmp_path: Path) -> None:
    baseline = _write(
        tmp_path / "baseline.json",
        {
            "core": [{"id": "sqli", "class": "sqli", "endpoint": "/sqli", "status": "hit"}],
            "extended": [],
            "core_recall": 1.0,
            "extended_recall": 1.0,
            "unique_confirmed_count": 1,
        },
    )
    candidate = _write(
        tmp_path / "candidate.json",
        {
            "core": [{"id": "sqli", "class": "sqli", "endpoint": "/sqli", "status": "hit"}],
            "extended": [],
            "core_recall": 1.0,
            "extended_recall": 1.0,
            "unique_confirmed_count": 1,
        },
    )
    replay = _write(
        tmp_path / "replay.json",
        {"invariants_pass": True, "behavior": {"passed": True, "failures": []}},
    )
    scorecard = _write(tmp_path / "scorecard.json", {"overall": "PASS"})

    report = evaluate_maturity_gate(
        candidate,
        replay,
        scorecard,
        baselines=(baseline,),
    )

    assert report["passed"] is True
    assert all(report["checks"].values())


def test_maturity_gate_fails_when_behavior_or_score_regresses(tmp_path: Path) -> None:
    baseline = _write(tmp_path / "baseline.json", {"core": [], "extended": [], "unique_confirmed_count": 0})
    candidate = _write(tmp_path / "candidate.json", {"core": [], "extended": [], "unique_confirmed_count": 0})
    replay = _write(
        tmp_path / "replay.json",
        {"invariants_pass": True, "behavior": {"passed": False, "failures": [{"kind": "duplicate"}]}},
    )
    scorecard = _write(tmp_path / "scorecard.json", {"overall": "FAIL"})

    report = evaluate_maturity_gate(
        candidate,
        replay,
        scorecard,
        baselines=(baseline,),
    )

    assert report["passed"] is False
    assert report["checks"]["behavior_strict"] is False
    assert report["checks"]["scorecard_pass"] is False
