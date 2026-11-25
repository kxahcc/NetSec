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


def test_maturity_gate_requires_runtime_ratchet_when_configured(tmp_path: Path) -> None:
    baseline = _write(
        tmp_path / "capability.json",
        {
            "core": [],
            "extended": [],
            "core_recall": 0.0,
            "extended_recall": 0.0,
            "unique_confirmed_count": 0,
        },
    )
    candidate = _write(
        tmp_path / "candidate.json",
        {
            "core": [],
            "extended": [],
            "core_recall": 0.0,
            "extended_recall": 0.0,
            "unique_confirmed_count": 0,
        },
    )
    replay = _write(
        tmp_path / "replay.json",
        {
            "invariants_pass": True,
            "behavior": {"passed": True, "failures": []},
            "turns": 120,
            "model_calls": 140,
            "cache_hit_rate": 0.70,
            "prompt_token_median": 90_000,
            "contract_failures": 4,
            "decision_loop_breaker_count": 1,
            "terminal_status": "budget_exhausted",
        },
    )
    scorecard = _write(
        tmp_path / "scorecard.json",
        {
            "overall": "PASS",
            "facts": {
                "confirmed_findings": 20,
                "host_turns": 120,
                "host_model_calls": 140,
                "cache_hit": 0.70,
                "prompt_tokens_median": 90_000,
                "host_memory": {"rss_growth_bytes": 10},
                "uncached_tokens_per_confirmed_finding": 100_000,
            },
        },
    )
    runtime_baseline = _write(
        tmp_path / "runtime.json",
        {
            "schema_version": "netsec.runtime_ratchet_baseline/1",
            "source_run": "base",
            "policy": {
                "confirmed_findings_floor": 20,
                "cache_hit_floor": 0.83,
                "prompt_tokens_median_ceiling": 80_000,
                "host_turns_ceiling": 116,
                "model_calls_ceiling": 131,
                "contract_failures_ceiling": 15,
                "decision_loop_breaker_count_ceiling": 5,
                "duplicate_successful_tool_actions_ceiling": 0,
                "rss_growth_bytes_ceiling": 100,
                "uncached_tokens_per_confirmed_finding_ceiling": 110_000,
            },
            "targets": {
                "terminal_status": ["finished", "succeeded"],
                "cache_hit_floor": 0.9,
                "host_turns_ceiling": 80,
                "model_calls_ceiling": 90,
                "prompt_tokens_median_ceiling": 80_000,
                "contract_failures_ceiling": 0,
                "duplicate_successful_tool_actions_ceiling": 0,
                "uncached_tokens_per_confirmed_finding_ceiling": 90_000,
            },
        },
    )

    report = evaluate_maturity_gate(
        candidate,
        replay,
        scorecard,
        baselines=(baseline,),
        runtime_baseline=runtime_baseline,
    )

    assert report["passed"] is False
    assert report["checks"]["runtime_non_regression"] is False
