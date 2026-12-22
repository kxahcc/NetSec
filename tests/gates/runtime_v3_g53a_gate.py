#!/usr/bin/env python3
"""Run and bind the offline Runtime V3 G5.3A performance-metrics gate."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.gates.runtime_v3_r1_gate import (  # noqa: E402
    golden_results,
    parse_junit,
    source_identity,
)
from tests.unit.g53a_metrics_support import (  # noqa: E402
    run_g53a_measurement_suite,
)


SCHEMA_VERSION = "netsec.runtime_v3_g53a_gate/1"
BASELINE_SCHEMA = "netsec.runtime_v3_g53a_metrics_baseline/1"
BASELINE_KIND = "measured_offline_harness_baseline"
DEFAULT_BASELINE = Path("tests/fixtures/runtime-v3/g53a-metrics-baseline.json")
REQUIRED_WORKLOADS = (
    "steady_context_cost",
    "missing_telemetry",
    "compaction_target",
    "compaction_unsplittable",
    "latency_percentiles",
)
HARD_CONTRACT_MINIMUMS = {
    "steady_state_cache_hit_rate_floor": 0.90,
}
HARD_CONTRACT_MAXIMUMS = {
    "max_compaction_retained_ratio_ceiling": 0.25,
    "tool_latency_p95_ms_ceiling": 500.0,
}
HARD_CONTRACT_ZERO_CEILINGS = (
    "context_missing_samples_ceiling",
    "stable_prefix_changes_ceiling",
    "tool_latency_missing_samples_ceiling",
    "cache_missing_telemetry_samples_ceiling",
    "contract_failure_count_ceiling",
    "duplicate_action_count_ceiling",
)
MIN_LATENCY_REFERENCE_RUNS = 3


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _rows(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _number(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def required_tests(baseline: Mapping[str, Any]) -> tuple[str, ...]:
    raw = baseline.get("required_tests")
    if not isinstance(raw, list):
        return ()
    return tuple(dict.fromkeys(str(item).strip() for item in raw if str(item).strip()))


def _latency_counts(latency: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "samples": latency.get("samples"),
        "failed_samples": latency.get("failed_samples"),
        "in_flight_samples": latency.get("in_flight_samples"),
        "missing_samples": latency.get("missing_samples"),
    }


def _steady_projection(result: Mapping[str, Any]) -> dict[str, Any]:
    report = _mapping(result.get("report"))
    cache = _mapping(report.get("cache"))
    context = _mapping(report.get("context"))
    latency = _mapping(report.get("tool_latency"))
    return {
        "result_status": result.get("status"),
        "report_status": report.get("status"),
        "event_counts": dict(_mapping(result.get("event_counts"))),
        "summary": dict(_mapping(result.get("summary"))),
        "cache": {
            key: cache.get(key)
            for key in (
                "agent_invocations",
                "measured_samples",
                "missing_telemetry_samples",
                "measured_prompt_tokens",
                "measured_cached_prompt_tokens",
                "overall_cache_hit_rate",
                "cold_start_samples",
                "steady_state_samples",
                "steady_state_prompt_tokens",
                "steady_state_cached_prompt_tokens",
                "steady_state_cache_hit_rate",
            )
        },
        "context": {
            key: context.get(key)
            for key in (
                "model_decisions",
                "samples",
                "missing_samples",
                "malformed_samples",
                "agent_instances",
                "stable_prefix_changes",
                "compaction_count",
                "max_context_generation",
                "max_history_entries",
                "max_observation_pointers",
                "max_evidence_pointers",
                "max_prompt_tokens",
                "mean_prompt_tokens",
                "window_tokens",
                "watermark_tokens",
                "over_watermark_samples",
                "max_prompt_to_watermark_ratio",
                "compaction_target_overrun_count",
            )
        },
        "tool_latency_counts": _latency_counts(latency),
    }


def _steady_contract_observation(result: Mapping[str, Any]) -> dict[str, Any]:
    report = _mapping(result.get("report"))
    cache = _mapping(report.get("cache"))
    context = _mapping(report.get("context"))
    latency = _mapping(report.get("tool_latency"))
    summary = _mapping(result.get("summary"))
    return {
        "cache": {
            "steady_state_cache_hit_rate": cache.get("steady_state_cache_hit_rate"),
            "missing_telemetry_samples": cache.get("missing_telemetry_samples"),
        },
        "context": {
            "missing_samples": context.get("missing_samples"),
            "stable_prefix_changes": context.get("stable_prefix_changes"),
            "max_compaction_retained_ratio": context.get(
                "max_compaction_retained_ratio"
            ),
        },
        "summary": {
            "contract_failure_count": summary.get("contract_failure_count"),
            "duplicate_action_count": summary.get("duplicate_action_count"),
        },
        "tool_latency": {
            "samples": latency.get("samples"),
            "missing_samples": latency.get("missing_samples"),
            "p95_ms": latency.get("p95_ms"),
        },
    }


def _missing_telemetry_projection(result: Mapping[str, Any]) -> dict[str, Any]:
    report = _mapping(result.get("report"))
    cache = _mapping(report.get("cache"))
    context = _mapping(report.get("context"))
    latency = _mapping(report.get("tool_latency"))
    gates = {
        str(item.get("gate_id") or ""): item.get("status")
        for item in _rows(report.get("gates"))
    }
    return {
        "result_status": result.get("status"),
        "report_status": report.get("status"),
        "cache": {
            key: cache.get(key)
            for key in (
                "agent_invocations",
                "measured_samples",
                "missing_telemetry_samples",
                "measured_prompt_tokens",
                "measured_cached_prompt_tokens",
                "overall_cache_hit_rate",
                "steady_state_cache_hit_rate",
            )
        },
        "context": {
            key: context.get(key)
            for key in (
                "model_decisions",
                "samples",
                "missing_samples",
                "stable_prefix_changes",
                "window_tokens",
                "watermark_tokens",
            )
        },
        "tool_latency": {
            key: latency.get(key)
            for key in (
                "samples",
                "failed_samples",
                "in_flight_samples",
                "missing_samples",
                "min_ms",
                "mean_ms",
                "p50_ms",
                "p95_ms",
                "max_ms",
                "total_ms",
                "slowest_capability_id",
            )
        },
        "gate_statuses": {
            key: gates.get(key)
            for key in (
                "steady_state_cache_hit_rate",
                "context_sample_coverage",
                "stable_prefix_changes",
            )
        },
    }


def _compaction_projection(result: Mapping[str, Any]) -> dict[str, Any]:
    compaction = _mapping(result.get("compaction"))
    report = _mapping(result.get("report"))
    context = _mapping(report.get("context"))
    return {
        "window_tokens": context.get("window_tokens"),
        "watermark_tokens": compaction.get("watermark_tokens"),
        "target_tokens": compaction.get("target_tokens"),
        "retained_estimated_tokens": compaction.get("retained_estimated_tokens"),
        "target_met": compaction.get("target_met"),
        "overrun_reason": compaction.get("overrun_reason"),
        "through_entry_count": compaction.get("through_entry_count"),
        "retained_entry_count": compaction.get("retained_entry_count"),
        "report_compaction_count": context.get("compaction_count"),
        "report_target_overrun_count": context.get("compaction_target_overrun_count"),
    }


def _latency_reference(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    latencies = [
        _mapping(_mapping(item.get("report")).get("tool_latency")) for item in results
    ]
    values = [
        latency for latency in latencies if _number(latency.get("p50_ms")) is not None
    ]
    if not values:
        return {"measurement_count": 0}
    p50s = [float(latency["p50_ms"]) for latency in values]
    p95s = [float(latency["p95_ms"]) for latency in values]
    maxes = [float(latency["max_ms"]) for latency in values]
    return {
        "measurement_count": len(values),
        "p50_median_ms": round(median(p50s), 3),
        "p95_median_ms": round(median(p95s), 3),
        "p95_worst_ms": round(max(p95s), 3),
        "max_worst_ms": round(max(maxes), 3),
    }


def project_measurement_suite(suite: Mapping[str, Any]) -> dict[str, Any]:
    steady_results = _rows(suite.get("steady_context_cost"))
    steady_projection = _steady_projection(steady_results[0]) if steady_results else {}
    compaction = _mapping(suite.get("compaction_target"))
    unsplittable = _mapping(suite.get("compaction_unsplittable"))
    latency_percentiles = _mapping(suite.get("latency_percentiles"))
    return {
        "workloads": {
            "steady_context_cost": steady_projection,
            "missing_telemetry": _missing_telemetry_projection(
                _mapping(suite.get("missing_telemetry"))
            ),
            "compaction_target": _compaction_projection(compaction),
            "compaction_unsplittable": _compaction_projection(unsplittable),
            "latency_percentiles": dict(
                _mapping(
                    _mapping(latency_percentiles.get("report")).get("tool_latency")
                )
            ),
        },
        "steady_runs": [_steady_projection(item) for item in steady_results],
        "steady_contract_observations": [
            _steady_contract_observation(item) for item in steady_results
        ],
        "latency_reference": _latency_reference(steady_results),
    }


def _compare_tree(
    actual: object,
    expected: object,
    path: str,
    failures: list[dict[str, Any]],
) -> None:
    if expected is None:
        if actual is not None:
            failures.append(
                {
                    "kind": "metric_mismatch",
                    "path": path,
                    "expected": None,
                    "actual": actual,
                }
            )
        return
    if isinstance(expected, bool):
        if actual is not expected:
            failures.append(
                {
                    "kind": "metric_mismatch",
                    "path": path,
                    "expected": expected,
                    "actual": actual,
                }
            )
        return
    if isinstance(expected, (int, float)):
        observed = _number(actual)
        if observed is None or abs(observed - float(expected)) > 1e-9:
            failures.append(
                {
                    "kind": "metric_mismatch",
                    "path": path,
                    "expected": expected,
                    "actual": actual,
                }
            )
        return
    if isinstance(expected, str):
        if actual != expected:
            failures.append(
                {
                    "kind": "metric_mismatch",
                    "path": path,
                    "expected": expected,
                    "actual": actual,
                }
            )
        return
    if isinstance(expected, Mapping):
        if not isinstance(actual, Mapping):
            failures.append(
                {"kind": "metric_shape_mismatch", "path": path, "expected": "object"}
            )
            return
        if set(actual) != set(expected):
            failures.append(
                {
                    "kind": "metric_shape_mismatch",
                    "path": path,
                    "expected_keys": sorted(str(key) for key in expected),
                    "actual_keys": sorted(str(key) for key in actual),
                }
            )
        for key in expected:
            if key in actual:
                _compare_tree(actual[key], expected[key], f"{path}.{key}", failures)
        return
    if isinstance(expected, list):
        if not isinstance(actual, list) or len(actual) != len(expected):
            failures.append(
                {"kind": "metric_shape_mismatch", "path": path, "expected": "list"}
            )
            return
        for index, item in enumerate(expected):
            _compare_tree(actual[index], item, f"{path}[{index}]", failures)


def _hard_contract_failures(
    baseline: Mapping[str, Any],
) -> tuple[dict[str, float], list[dict[str, Any]]]:
    raw = _mapping(baseline.get("hard_contract"))
    failures: list[dict[str, Any]] = []
    resolved: dict[str, float] = {}
    if not raw:
        return resolved, [{"kind": "hard_contract_missing"}]
    for key, hard_floor in HARD_CONTRACT_MINIMUMS.items():
        value = _number(raw.get(key))
        if value is None:
            failures.append({"kind": "hard_contract_field_missing", "field": key})
        elif value + 1e-12 < hard_floor:
            failures.append(
                {
                    "kind": "hard_contract_loosened",
                    "field": key,
                    "committed": value,
                    "required_floor": hard_floor,
                }
            )
        else:
            resolved[key] = value
    for key, hard_ceiling in HARD_CONTRACT_MAXIMUMS.items():
        value = _number(raw.get(key))
        if value is None:
            failures.append({"kind": "hard_contract_field_missing", "field": key})
        elif value <= 0 or value > hard_ceiling + 1e-12:
            failures.append(
                {
                    "kind": "hard_contract_loosened",
                    "field": key,
                    "committed": value,
                    "required_ceiling": hard_ceiling,
                }
            )
        else:
            resolved[key] = value
    for key in HARD_CONTRACT_ZERO_CEILINGS:
        value = _number(raw.get(key))
        if value is None:
            failures.append({"kind": "hard_contract_field_missing", "field": key})
        elif abs(value) > 1e-12:
            failures.append(
                {
                    "kind": "hard_contract_loosened",
                    "field": key,
                    "committed": value,
                    "required_ceiling": 0.0,
                }
            )
        else:
            resolved[key] = value
    return resolved, failures


def _validate_latency_reference_baseline(
    baseline: Mapping[str, Any],
) -> tuple[int, list[dict[str, Any]]]:
    failures: list[dict[str, Any]] = []
    generated = _mapping(baseline.get("generated_from"))
    reference = _mapping(baseline.get("latency_reference"))
    runs = _number(generated.get("latency_runs"))
    if runs is None or int(runs) != runs or int(runs) < MIN_LATENCY_REFERENCE_RUNS:
        failures.append({"kind": "invalid_latency_reference_run_count"})
        runs = MIN_LATENCY_REFERENCE_RUNS
    for key in (
        "measurement_count",
        "p50_median_ms",
        "p95_median_ms",
        "p95_worst_ms",
        "max_worst_ms",
    ):
        if _number(reference.get(key)) is None:
            failures.append(
                {"kind": "invalid_latency_reference_baseline", "field": key}
            )
    if (
        int(_number(reference.get("measurement_count")) or 0)
        < MIN_LATENCY_REFERENCE_RUNS
    ):
        failures.append({"kind": "latency_reference_requires_three_runs"})
    return int(runs), failures


def _steady_contract_failures(
    index: int,
    observation: Mapping[str, Any],
    hard_contract: Mapping[str, float],
) -> list[dict[str, Any]]:
    failures: list[dict[str, Any]] = []
    prefix = f"steady_runs[{index}]"
    cache = _mapping(observation.get("cache"))
    context = _mapping(observation.get("context"))
    summary = _mapping(observation.get("summary"))
    latency = _mapping(observation.get("tool_latency"))

    cache_rate = _number(cache.get("steady_state_cache_hit_rate"))
    cache_floor = hard_contract.get("steady_state_cache_hit_rate_floor", 0.90)
    if cache_rate is None or cache_rate + 1e-12 < cache_floor:
        failures.append(
            {
                "kind": "steady_state_cache_hit_rate_regressed",
                "path": f"{prefix}.cache.steady_state_cache_hit_rate",
                "floor": cache_floor,
                "actual": cache_rate,
            }
        )

    checks = (
        (
            "context_missing_samples_ceiling",
            context.get("missing_samples"),
            f"{prefix}.context.missing_samples",
        ),
        (
            "stable_prefix_changes_ceiling",
            context.get("stable_prefix_changes"),
            f"{prefix}.context.stable_prefix_changes",
        ),
        (
            "cache_missing_telemetry_samples_ceiling",
            cache.get("missing_telemetry_samples"),
            f"{prefix}.cache.missing_telemetry_samples",
        ),
        (
            "contract_failure_count_ceiling",
            summary.get("contract_failure_count"),
            f"{prefix}.summary.contract_failure_count",
        ),
        (
            "duplicate_action_count_ceiling",
            summary.get("duplicate_action_count"),
            f"{prefix}.summary.duplicate_action_count",
        ),
        (
            "tool_latency_missing_samples_ceiling",
            latency.get("missing_samples"),
            f"{prefix}.tool_latency.missing_samples",
        ),
    )
    for key, raw_value, path in checks:
        value = _number(raw_value)
        ceiling = hard_contract.get(key, 0.0)
        if value is None or value > ceiling + 1e-12:
            failures.append(
                {
                    "kind": f"{key}_regressed",
                    "path": path,
                    "ceiling": ceiling,
                    "actual": value,
                }
            )

    ratio = _number(context.get("max_compaction_retained_ratio"))
    ratio_ceiling = hard_contract.get("max_compaction_retained_ratio_ceiling", 0.25)
    if ratio is None or ratio > ratio_ceiling + 1e-12:
        failures.append(
            {
                "kind": "compaction_retained_ratio_regressed",
                "path": f"{prefix}.context.max_compaction_retained_ratio",
                "ceiling": ratio_ceiling,
                "actual": ratio,
            }
        )

    p95 = _number(latency.get("p95_ms"))
    p95_ceiling = hard_contract.get("tool_latency_p95_ms_ceiling", 500.0)
    samples = _number(latency.get("samples"))
    if samples is None or samples <= 0:
        failures.append(
            {
                "kind": "tool_latency_samples_missing",
                "path": f"{prefix}.tool_latency.samples",
            }
        )
    elif p95 is None or p95 < 0 or p95 > p95_ceiling + 1e-12:
        failures.append(
            {
                "kind": "tool_latency_p95_regressed",
                "path": f"{prefix}.tool_latency.p95_ms",
                "ceiling": p95_ceiling,
                "actual": p95,
            }
        )
    return failures


def evaluate_g53a_gate(
    baseline: Mapping[str, Any],
    observations: Mapping[str, Any],
    *,
    tests_run: Sequence[str],
    cases: Sequence[Mapping[str, str]],
    junit_counts: Mapping[str, int],
    returncode: int,
    commit: str,
    dirty: bool,
) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    if str(baseline.get("schema_version") or "") != BASELINE_SCHEMA:
        failures.append({"kind": "baseline_schema_mismatch"})
    if str(baseline.get("baseline_kind") or "") != BASELINE_KIND:
        failures.append({"kind": "baseline_kind_mismatch"})

    expected_tests = required_tests(baseline)
    if not expected_tests or tuple(tests_run) != expected_tests:
        failures.append(
            {
                "kind": "manifest_tests_mismatch",
                "expected": list(expected_tests),
                "actual": list(tests_run),
            }
        )
    test_results = golden_results(cases, expected_tests)
    for result in test_results:
        if result.get("status") != "passed":
            failures.append(
                {
                    "kind": "required_test_not_passed",
                    "node_id": result.get("node_id"),
                    "status": result.get("status"),
                }
            )
    if returncode != 0 or int(junit_counts.get("failed") or 0) > 0:
        failures.append(
            {
                "kind": "g53a_pytest_failed",
                "returncode": returncode,
                "failed_count": int(junit_counts.get("failed") or 0),
            }
        )
    if int(junit_counts.get("skipped") or 0) > 0:
        failures.append(
            {
                "kind": "g53a_required_tests_skipped",
                "skipped_count": int(junit_counts.get("skipped") or 0),
            }
        )
    if int(junit_counts.get("passed") or 0) < len(expected_tests):
        failures.append(
            {
                "kind": "g53a_required_test_count_insufficient",
                "expected": len(expected_tests),
                "actual": int(junit_counts.get("passed") or 0),
            }
        )
    if not commit:
        failures.append({"kind": "source_commit_missing"})
    if dirty:
        failures.append({"kind": "source_worktree_dirty"})

    hard_contract, hard_failures = _hard_contract_failures(baseline)
    failures.extend(hard_failures)
    latency_runs, latency_failures = _validate_latency_reference_baseline(baseline)
    failures.extend(latency_failures)

    expected_workloads = _mapping(baseline.get("workloads"))
    actual_workloads = _mapping(observations.get("workloads"))
    missing_workloads = sorted(set(REQUIRED_WORKLOADS) - set(expected_workloads))
    if missing_workloads:
        failures.append(
            {"kind": "baseline_workloads_missing", "workloads": missing_workloads}
        )
    _compare_tree(
        actual_workloads,
        expected_workloads,
        "workloads",
        failures,
    )

    steady_runs = _rows(observations.get("steady_runs"))
    contract_observations = _rows(observations.get("steady_contract_observations"))
    if len(steady_runs) != latency_runs or len(contract_observations) != latency_runs:
        failures.append(
            {
                "kind": "steady_measurement_run_count_mismatch",
                "expected": latency_runs,
                "actual_runs": len(steady_runs),
                "actual_contract_observations": len(contract_observations),
            }
        )
    expected_steady = _mapping(expected_workloads.get("steady_context_cost"))
    for index, steady in enumerate(steady_runs):
        _compare_tree(
            steady,
            expected_steady,
            f"steady_runs[{index}]",
            failures,
        )
        contract = (
            contract_observations[index] if index < len(contract_observations) else {}
        )
        failures.extend(_steady_contract_failures(index, contract, hard_contract))

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "offline_only",
        "baseline_kind": str(baseline.get("baseline_kind") or ""),
        "commit": commit,
        "dirty": dirty,
        "tests": list(tests_run),
        "required_tests": test_results,
        "pytest": {
            "returncode": returncode,
            "passed_count": int(junit_counts.get("passed") or 0),
            "failed_count": int(junit_counts.get("failed") or 0),
            "skipped_count": int(junit_counts.get("skipped") or 0),
        },
        "latency_reference": dict(_mapping(observations.get("latency_reference"))),
        "workloads": dict(actual_workloads),
        "hard_contract": dict(hard_contract),
        "failures": failures,
        "passed": not failures,
    }


def generate(baseline_path: Path = DEFAULT_BASELINE) -> dict[str, Any]:
    baseline = _load(baseline_path)
    tests = required_tests(baseline)
    latency_runs, _ = _validate_latency_reference_baseline(baseline)
    start_commit, start_dirty = source_identity()
    command = [sys.executable, "-m", "pytest", *tests, "-q", "--tb=short"]
    with tempfile.TemporaryDirectory(prefix="runtime-v3-g53a-") as raw_dir:
        temp_root = Path(raw_dir)
        measurement_root = temp_root / "measurements"
        measurement_root.mkdir(parents=True, exist_ok=True)
        measurement_suite = run_g53a_measurement_suite(
            measurement_root,
            latency_runs=latency_runs,
        )
        observations = project_measurement_suite(measurement_suite)
        junit = temp_root / "g53a-junit.xml"
        completed = subprocess.run(
            [*command, f"--junitxml={junit}"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=1800,
        )
        cases, counts = parse_junit(junit)
    end_commit, end_dirty = source_identity()
    commit = end_commit if end_commit == start_commit else ""
    dirty = bool(start_dirty or end_dirty or start_commit != end_commit)
    report = evaluate_g53a_gate(
        baseline,
        observations,
        tests_run=tests,
        cases=cases,
        junit_counts=counts,
        returncode=completed.returncode,
        commit=commit,
        dirty=dirty,
    )
    report["baseline"] = str(baseline_path)
    report["command"] = command
    report["stdout_tail"] = "\n".join(completed.stdout.splitlines()[-80:])
    report["stderr_tail"] = "\n".join(completed.stderr.splitlines()[-80:])
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = generate(args.baseline)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
