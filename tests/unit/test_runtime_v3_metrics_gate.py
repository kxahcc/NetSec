from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tests" / "gates" / "runtime_v3_metrics_gate.py"


def _module():
    spec = importlib.util.spec_from_file_location("runtime_v3_metrics_gate", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _summary(**overrides):
    values = {
        "turn_count": 20,
        "model_calls": 24,
        "prompt_tokens": 10_000,
        "cached_prompt_tokens": 9_000,
        "uncached_prompt_tokens": 1_000,
        "completion_tokens": 500,
        "cache_hit_rate": 0.9,
        "estimated_cost_usd": 0.25,
        "contract_failure_count": 1,
        "duplicate_action_count": 0,
    }
    values.update(overrides)
    return values


def _baseline(**overrides):
    values = {
        "turn_count_ceiling": 24,
        "model_calls_ceiling": 28,
        "prompt_tokens_ceiling": 12_000,
        "cache_hit_floor": 0.85,
        "estimated_cost_usd_ceiling": 0.30,
        "contract_failure_count_ceiling": 2,
        "duplicate_action_count_ceiling": 1,
    }
    values.update(overrides)
    return values


def test_metrics_gate_passes_only_inside_every_frozen_bound() -> None:
    report = _module().evaluate_v3_runtime_metrics(_summary(), _baseline())

    assert report["passed"] is True
    assert report["failures"] == []
    assert report["values"]["cache_hit_rate"] == 0.9
    assert report["values"]["estimated_cost_usd"] == 0.25


def test_metrics_gate_fails_each_quality_and_cost_regression() -> None:
    report = _module().evaluate_v3_runtime_metrics(
        _summary(
            turn_count=25,
            model_calls=29,
            prompt_tokens=12_001,
            cached_prompt_tokens=10_000,
            uncached_prompt_tokens=2_001,
            cache_hit_rate=10_000 / 12_001,
            estimated_cost_usd=0.31,
            contract_failure_count=3,
            duplicate_action_count=2,
        ),
        _baseline(),
    )

    assert report["passed"] is False
    assert {item["metric"] for item in report["failures"]} == {
        "turn_count",
        "model_calls",
        "prompt_tokens",
        "cache_hit_rate",
        "estimated_cost_usd",
        "contract_failure_count",
        "duplicate_action_count",
    }


def test_metrics_gate_fails_closed_for_missing_or_inconsistent_usage() -> None:
    summary = _summary()
    summary.pop("estimated_cost_usd")
    summary["cached_prompt_tokens"] = 10_001

    report = _module().evaluate_v3_runtime_metrics(summary, _baseline())

    assert report["passed"] is False
    assert {item["kind"] for item in report["failures"]} >= {
        "missing_metric",
        "inconsistent_usage",
    }


def test_checked_in_bootstrap_baseline_declares_every_required_bound() -> None:
    path = ROOT / "tests" / "fixtures" / "runtime-v3" / "metrics-baseline.json"
    baseline = json.loads(path.read_text(encoding="utf-8"))

    assert baseline["schema_version"] == "netsec.runtime_v3_metrics_baseline/1"
    assert baseline["baseline_kind"] == "bootstrap_release_budget"
    assert baseline["cache_hit_floor"] == 0.9
    assert baseline["contract_failure_count_ceiling"] == 0
    assert baseline["duplicate_action_count_ceiling"] == 0
