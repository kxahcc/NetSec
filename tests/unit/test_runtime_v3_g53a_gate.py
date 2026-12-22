from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / "tests" / "fixtures" / "runtime-v3" / "g53a-metrics-baseline.json"
GATE = ROOT / "tests" / "gates" / "runtime_v3_g53a_gate.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _baseline() -> dict:
    payload = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _cases(nodes: tuple[str, ...], *, status: str = "passed") -> list[dict[str, str]]:
    return [
        {
            "key": f"{Path(node.split('::')[0]).stem}::{node.split('::', 1)[1]}",
            "status": status,
        }
        for node in nodes
    ]


def _observations(baseline: dict) -> dict:
    steady = copy.deepcopy(baseline["workloads"]["steady_context_cost"])
    latency = {
        "samples": 6,
        "failed_samples": 0,
        "in_flight_samples": 0,
        "missing_samples": 0,
        "min_ms": 20.0,
        "mean_ms": 30.0,
        "p50_ms": 29.0,
        "p95_ms": 40.0,
        "max_ms": 40.0,
        "total_ms": 180.0,
        "slowest_capability_id": "fixture.inspect",
    }
    return {
        "workloads": copy.deepcopy(baseline["workloads"]),
        "steady_runs": [copy.deepcopy(steady) for _ in range(3)],
        "steady_contract_observations": [
            {
                "cache": {
                    "steady_state_cache_hit_rate": 0.95,
                    "missing_telemetry_samples": 0,
                },
                "context": {
                    "missing_samples": 0,
                    "stable_prefix_changes": 0,
                    "max_compaction_retained_ratio": 0.01,
                },
                "summary": {
                    "contract_failure_count": 0,
                    "duplicate_action_count": 0,
                },
                "tool_latency": {
                    "samples": latency["samples"],
                    "missing_samples": latency["missing_samples"],
                    "p95_ms": latency["p95_ms"],
                },
            }
            for _ in range(3)
        ],
        "latency_reference": copy.deepcopy(baseline["latency_reference"]),
    }


def _evaluate(
    module,
    baseline: dict,
    observations: dict,
    *,
    cases: list[dict[str, str]] | None = None,
    counts: dict[str, int] | None = None,
    returncode: int = 0,
    dirty: bool = False,
):
    nodes = module.required_tests(baseline)
    return module.evaluate_g53a_gate(
        baseline,
        observations,
        tests_run=nodes,
        cases=cases if cases is not None else _cases(nodes),
        junit_counts=counts or {"passed": len(nodes), "failed": 0, "skipped": 0},
        returncode=returncode,
        commit="a" * 40,
        dirty=dirty,
    )


def test_g53a_gate_passes_only_measured_clean_complete_baseline() -> None:
    module = _load_module("runtime_v3_g53a_gate_clean", GATE)
    baseline = _baseline()
    assert baseline["schema_version"] == "netsec.runtime_v3_g53a_metrics_baseline/1"
    assert baseline["baseline_kind"] == "measured_offline_harness_baseline"
    assert baseline["generated_from"]["latency_runs"] == 3
    assert baseline["latency_reference"]["measurement_count"] == 3
    assert baseline["hard_contract"]["steady_state_cache_hit_rate_floor"] == 0.9
    assert baseline["hard_contract"]["max_compaction_retained_ratio_ceiling"] == 0.25

    report = _evaluate(module, baseline, _observations(baseline))
    assert report["passed"] is True
    assert report["failures"] == []
    assert report["schema_version"] == "netsec.runtime_v3_g53a_gate/1"
    assert report["mode"] == "offline_only"
    assert report["pytest"]["skipped_count"] == 0


def test_g53a_gate_fails_when_measured_metrics_regress_or_missing_semantics_are_zero_filled() -> (
    None
):
    module = _load_module("runtime_v3_g53a_gate_regression", GATE)
    baseline = _baseline()
    observations = _observations(baseline)
    for steady, contract in zip(
        observations["steady_runs"],
        observations["steady_contract_observations"],
        strict=True,
    ):
        steady["cache"]["steady_state_cache_hit_rate"] = 0.89
        contract["cache"]["steady_state_cache_hit_rate"] = 0.89
        contract["context"]["max_compaction_retained_ratio"] = 0.30
        contract["tool_latency"]["p95_ms"] = 600.0
    observations["workloads"]["steady_context_cost"]["cache"][
        "steady_state_cache_hit_rate"
    ] = 0.89
    missing = observations["workloads"]["missing_telemetry"]
    missing["cache"]["overall_cache_hit_rate"] = 0.0
    missing["tool_latency"]["min_ms"] = 0.0

    report = _evaluate(module, baseline, observations)
    kinds = {item["kind"] for item in report["failures"]}
    assert report["passed"] is False
    assert "metric_mismatch" in kinds
    assert "steady_state_cache_hit_rate_regressed" in kinds
    assert "compaction_retained_ratio_regressed" in kinds
    assert "tool_latency_p95_regressed" in kinds
    paths = {item.get("path") for item in report["failures"]}
    assert "workloads.missing_telemetry.cache.overall_cache_hit_rate" in paths
    assert "workloads.missing_telemetry.tool_latency.min_ms" in paths


def test_g53a_gate_rejects_loosened_hard_contracts() -> None:
    module = _load_module("runtime_v3_g53a_gate_contracts", GATE)
    baseline = _baseline()
    loosened = copy.deepcopy(baseline)
    loosened["hard_contract"]["steady_state_cache_hit_rate_floor"] = 0.80
    loosened["hard_contract"]["max_compaction_retained_ratio_ceiling"] = 0.50
    loosened["hard_contract"]["context_missing_samples_ceiling"] = 1
    loosened["hard_contract"]["tool_latency_p95_ms_ceiling"] = 1000.0

    report = _evaluate(module, loosened, _observations(baseline))
    assert report["passed"] is False
    loosened_fields = {
        item.get("field")
        for item in report["failures"]
        if item["kind"] == "hard_contract_loosened"
    }
    assert {
        "steady_state_cache_hit_rate_floor",
        "max_compaction_retained_ratio_ceiling",
        "context_missing_samples_ceiling",
        "tool_latency_p95_ms_ceiling",
    } <= loosened_fields


def test_g53a_gate_fails_closed_for_dirty_skipped_missing_or_failed_tests() -> None:
    module = _load_module("runtime_v3_g53a_gate_fail_closed", GATE)
    baseline = _baseline()
    observations = _observations(baseline)
    nodes = module.required_tests(baseline)

    dirty = _evaluate(module, baseline, observations, dirty=True)
    assert dirty["passed"] is False
    assert any(item["kind"] == "source_worktree_dirty" for item in dirty["failures"])

    skipped_cases = _cases(nodes)
    skipped_cases[-1]["status"] = "skipped"
    skipped = _evaluate(
        module,
        baseline,
        observations,
        cases=skipped_cases,
        counts={"passed": len(nodes) - 1, "failed": 0, "skipped": 1},
    )
    assert skipped["passed"] is False
    assert any(
        item["kind"] == "g53a_required_tests_skipped" for item in skipped["failures"]
    )
    assert any(
        item["kind"] == "required_test_not_passed" and item["status"] == "skipped"
        for item in skipped["failures"]
    )

    missing_cases = _cases(nodes)[:-1]
    missing = _evaluate(
        module,
        baseline,
        observations,
        cases=missing_cases,
        counts={"passed": len(nodes) - 1, "failed": 0, "skipped": 0},
    )
    assert missing["passed"] is False
    assert any(
        item["kind"] == "required_test_not_passed" and item["status"] == "missing"
        for item in missing["failures"]
    )

    failed_cases = _cases(nodes)
    failed_cases[-1]["status"] = "failed"
    failed = _evaluate(
        module,
        baseline,
        observations,
        cases=failed_cases,
        counts={"passed": len(nodes) - 1, "failed": 1, "skipped": 0},
        returncode=1,
    )
    assert failed["passed"] is False
    assert any(item["kind"] == "g53a_pytest_failed" for item in failed["failures"])
    assert any(
        item["kind"] == "required_test_not_passed" and item["status"] == "failed"
        for item in failed["failures"]
    )
