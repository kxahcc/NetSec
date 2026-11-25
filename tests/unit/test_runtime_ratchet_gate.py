from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from runtime_ratchet_gate import evaluate_runtime_ratchet  # noqa: E402


def _baseline() -> dict:
    return {
        "schema_version": "netsec.runtime_ratchet_baseline/1",
        "source_run": "base",
        "policy": {
            "confirmed_findings_floor": 20,
            "core_recall_floor": 1.0,
            "evidence_bound_ratio_floor": 1.0,
            "duplicate_confirmed_count_ceiling": 0,
            "cache_hit_floor": 0.83,
            "prompt_tokens_median_ceiling": 80_000,
            "host_turns_ceiling": 116,
            "model_calls_ceiling": 131,
            "contract_failures_ceiling": 15,
            "decision_loop_breaker_count_ceiling": 5,
            "duplicate_successful_tool_actions_ceiling": 1,
            "rss_growth_bytes_ceiling": 70_000_000,
            "uncached_tokens_per_confirmed_finding_ceiling": 120_000,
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
    }


def _scorecard(*, terminal: str = "succeeded") -> dict:
    return {
        "facts": {
            "confirmed_findings": 20,
            "cache_hit": 0.91,
            "prompt_tokens_median": 70_000,
            "host_turns": 70,
            "host_model_calls": 82,
            "host_terminal_status": terminal,
            "host_memory": {"rss_growth_bytes": 60_000_000},
            "uncached_tokens_per_confirmed_finding": 80_000,
        }
    }


def _replay() -> dict:
    return {
        "invariants_pass": True,
        "behavior": {"passed": True, "failures": []},
        "contract_failures": 0,
        "decision_loop_breaker_count": 0,
    }


def test_runtime_ratchet_accepts_capability_with_better_cost() -> None:
    report = evaluate_runtime_ratchet(_scorecard(), _replay(), _baseline())

    assert report["passed"] is True
    assert report["failures"] == []
    assert report["target_failures"] == []


def test_runtime_ratchet_rejects_capability_preserved_by_cache_or_turn_regression() -> None:
    scorecard = _scorecard(terminal="budget_exhausted")
    scorecard["facts"]["cache_hit"] = 0.70
    scorecard["facts"]["host_turns"] = 130
    replay = _replay()
    replay["contract_failures"] = 20
    replay["behavior"]["failures"] = [{"kind": "duplicate_successful_tool_action"}]

    report = evaluate_runtime_ratchet(scorecard, replay, _baseline())

    kinds = {row["kind"] for row in report["failures"]}
    target_kinds = {row["kind"] for row in report["target_failures"]}
    assert report["passed"] is False
    assert "cache_hit_regressed" in kinds
    assert "turn_cost_regressed" in kinds
    assert "contract_failures_regressed" in kinds
    assert "terminal_status_missed" in target_kinds
    assert "duplicate_action_target_missed" in target_kinds


def test_runtime_ratchet_keeps_zero_findings_as_a_measured_regression() -> None:
    scorecard = _scorecard()
    scorecard["facts"]["confirmed_findings"] = 0

    report = evaluate_runtime_ratchet(scorecard, _replay(), _baseline())

    kinds = {row["kind"] for row in report["failures"]}
    assert report["passed"] is False
    assert "capability_count_regressed" in kinds
    assert "runtime_metrics_missing" not in kinds


def test_runtime_ratchet_rejects_incomplete_baseline_policy() -> None:
    report = evaluate_runtime_ratchet(_scorecard(), _replay(), {})

    kinds = {row["kind"] for row in report["failures"]}
    assert report["passed"] is False
    assert "runtime_baseline_schema_mismatch" in kinds
    assert "runtime_baseline_source_run_missing" in kinds
    assert "runtime_baseline_policy_incomplete" in kinds
    assert "runtime_baseline_targets_incomplete" in kinds


def test_runtime_ratchet_rejects_disagreeing_state_projections() -> None:
    replay = _replay()
    replay.update(
        {
            "findings": 19,
            "cache_hit_rate": 0.70,
            "prompt_token_median": 71_000,
            "turns": 72,
            "model_calls": 83,
            "terminal_status": "budget_exhausted",
        }
    )

    report = evaluate_runtime_ratchet(_scorecard(), replay, _baseline())

    mismatches = {
        row["metric"]
        for row in report["failures"]
        if row["kind"] == "runtime_metric_source_mismatch"
    }
    assert {
        "confirmed_findings",
        "cache_hit",
        "prompt_tokens_median",
        "host_turns",
        "host_model_calls",
        "host_terminal_status",
    } <= mismatches


def test_runtime_ratchet_uses_event_run_cache_projection() -> None:
    scorecard = _scorecard()
    scorecard["facts"]["cache_hit"] = 0.8388
    replay = _replay()
    replay.update(
        {
            "cache_hit_rate": 0.8412,
            "run_model_usage": {
                "calls": 143,
                "prompt_tokens": 10_989_103,
                "cached_prompt_tokens": 9_217_408,
                "cache_hit_rate": 0.8388,
            },
        }
    )

    report = evaluate_runtime_ratchet(scorecard, replay, _baseline())

    assert report["values"]["cache_hit"] == 0.8388
    assert not any(
        row.get("metric") == "cache_hit"
        for row in report["failures"]
        if row.get("kind") == "runtime_metric_source_mismatch"
    )
