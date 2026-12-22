#!/usr/bin/env python3
"""Run and bind the offline Runtime V3 G5.3B pressure and SLO ratchet gate."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.gates.runtime_v3_r1_gate import (  # noqa: E402
    golden_results,
    parse_junit,
    source_identity,
)
from tests.unit.g53b_pressure_support import run_g53b_pressure_suite  # noqa: E402


SCHEMA_VERSION = "netsec.runtime_v3_g53b_gate/1"
BASELINE_SCHEMA = "netsec.runtime_v3_g53b_pressure_baseline/1"
BASELINE_KIND = "measured_offline_sustained_pressure_baseline"
DEFAULT_BASELINE = Path("tests/fixtures/runtime-v3/g53b-pressure-baseline.json")
PRIOR_BASELINE = Path("tests/fixtures/runtime-v3/g53a-metrics-baseline.json")
PRIOR_BASELINE_SCHEMA = "netsec.runtime_v3_g53a_metrics_baseline/1"
MIN_TIMING_ITERATIONS = 3
ZERO_CEILINGS = (
    "active_overcommit_count_ceiling",
    "project_overcommit_count_ceiling",
    "session_overcommit_count_ceiling",
    "duplicate_run_id_count_ceiling",
    "cross_project_link_count_ceiling",
    "cross_session_link_count_ceiling",
    "continuation_predecessor_mismatch_count_ceiling",
    "cancelled_operation_future_runs_ceiling",
    "missed_recoverable_runs_ceiling",
    "starved_active_operations_ceiling",
    "retention_missed_old_terminal_files_ceiling",
    "retention_deleted_active_files_ceiling",
)
TIMING_CEILING_LIMITS = {
    "scheduler_tick_p95_ms_ceiling": 5000.0,
    "restart_takeover_ms_ceiling": 5000.0,
    "retention_scan_ms_ceiling": 5000.0,
}
REQUIRED_WORKLOADS = (
    "multi_project",
    "background_cancel",
    "restart_takeover",
    "retention_history",
)
PRIOR_RATCHET_REQUIRED = {
    "steady_state_cache_hit_rate_floor_min": 0.90,
    "max_compaction_retained_ratio_ceiling_max": 0.25,
    "context_missing_samples_ceiling_max": 0,
    "stable_prefix_changes_ceiling_max": 0,
    "tool_latency_missing_samples_ceiling_max": 0,
}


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
    return tuple(
        dict.fromkeys(str(item).strip() for item in raw if str(item).strip())
    )


def _workload_projection(iteration: Mapping[str, Any]) -> dict[str, Any]:
    multi = _mapping(iteration.get("multi_project"))
    cancel = _mapping(iteration.get("background_cancel"))
    restart = _mapping(iteration.get("restart_takeover"))
    retention = _mapping(iteration.get("retention_history"))
    return {
        "multi_project": {
            "projects": multi.get("projects"),
            "work_sessions": multi.get("work_sessions"),
            "operations": multi.get("operations"),
            "successful_operations": multi.get("successful_operations"),
            "runs_completed": multi.get("runs_completed"),
            "unique_runs": multi.get("unique_runs"),
            "duplicate_run_ids": multi.get("duplicate_run_ids"),
            "active_limit_global": multi.get("active_limit_global"),
            "peak_active_global": multi.get("peak_active_global"),
            "active_overcommit_count": multi.get("active_overcommit_count"),
            "project_overcommit_count": multi.get("project_overcommit_count"),
            "session_overcommit_count": multi.get("session_overcommit_count"),
            "admission_blocked": int(multi.get("admission_blocked_calls") or 0) > 0,
            "cross_project_link_count": multi.get("cross_project_link_count"),
            "cross_session_link_count": multi.get("cross_session_link_count"),
            "continuation_predecessor_mismatch_count": multi.get(
                "continuation_predecessor_mismatch_count"
            ),
        },
        "background_cancel": {
            "operations": cancel.get("operations"),
            "cancelled_operations": cancel.get("cancelled_operations"),
            "successful_operations": cancel.get("successful_operations"),
            "successful_runs": cancel.get("successful_runs"),
            "cancelled_operation_future_runs": cancel.get(
                "cancelled_operation_future_runs"
            ),
            "cancelled_operation_status": cancel.get("cancelled_operation_status"),
            "cross_scope_cancellations": cancel.get("cross_scope_cancellations"),
        },
        "restart_takeover": {
            "terminal_run_history": restart.get("terminal_run_history"),
            "terminal_operation_history": restart.get("terminal_operation_history"),
            "orphan_run_recovered_once": restart.get("orphan_run_recovered_once"),
            "operation_completed": restart.get("operation_completed"),
            "resume_attempts": restart.get("resume_attempts"),
            "duplicate_run_ids": restart.get("duplicate_run_ids"),
            "missed_recoverable_runs": restart.get("missed_recoverable_runs"),
            "starved_active_operations": restart.get("starved_active_operations"),
            "stale_owner_fenced": restart.get("stale_owner_fenced"),
        },
        "retention_history": {
            "terminal_run_history": retention.get("terminal_run_history"),
            "old_terminal_files_expected": retention.get(
                "old_terminal_files_expected"
            ),
            "active_files_expected": retention.get("active_files_expected"),
            "recent_terminal_files_expected": retention.get(
                "recent_terminal_files_expected"
            ),
            "reclaimed_files": retention.get("reclaimed_files"),
            "missed_old_terminal_files": retention.get(
                "missed_old_terminal_files"
            ),
            "deleted_active_files": retention.get("deleted_active_files"),
            "event_truth_preserved": retention.get("event_truth_preserved"),
        },
    }


def _timing_projection(iteration: Mapping[str, Any]) -> dict[str, Any]:
    multi = _mapping(iteration.get("multi_project"))
    restart = _mapping(iteration.get("restart_takeover"))
    retention = _mapping(iteration.get("retention_history"))
    return {
        "scheduler_tick_p95_ms": multi.get("scheduler_tick_p95_ms"),
        "restart_takeover_ms": restart.get("restart_takeover_ms"),
        "retention_scan_ms": retention.get("retention_scan_ms"),
        "admission_blocked_calls": multi.get("admission_blocked_calls"),
    }


def project_pressure_suite(suite: Mapping[str, Any]) -> dict[str, Any]:
    iterations = _rows(suite.get("iterations"))
    return {
        "workloads": _workload_projection(iterations[0]) if iterations else {},
        "iteration_workloads": [
            _workload_projection(item) for item in iterations
        ],
        "iteration_timings": [_timing_projection(item) for item in iterations],
        "timing_reference": dict(_mapping(suite.get("timing_reference"))),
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
                {"kind": "metric_mismatch", "path": path, "expected": None, "actual": actual}
            )
        return
    if isinstance(expected, bool):
        if actual is not expected:
            failures.append(
                {"kind": "metric_mismatch", "path": path, "expected": expected, "actual": actual}
            )
        return
    if isinstance(expected, (int, float)):
        observed = _number(actual)
        if observed is None or abs(observed - float(expected)) > 1e-9:
            failures.append(
                {"kind": "metric_mismatch", "path": path, "expected": expected, "actual": actual}
            )
        return
    if isinstance(expected, str):
        if actual != expected:
            failures.append(
                {"kind": "metric_mismatch", "path": path, "expected": expected, "actual": actual}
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


def _hard_contract_failures(
    baseline: Mapping[str, Any],
) -> tuple[dict[str, float], list[dict[str, Any]]]:
    raw = _mapping(baseline.get("hard_contract"))
    resolved: dict[str, float] = {}
    failures: list[dict[str, Any]] = []
    if not raw:
        return resolved, [{"kind": "hard_contract_missing"}]
    limit = _number(raw.get("active_limit_global"))
    if limit != 3.0:
        failures.append(
            {
                "kind": "hard_contract_changed",
                "field": "active_limit_global",
                "expected": 3.0,
                "actual": limit,
            }
        )
    else:
        resolved["active_limit_global"] = limit
    for key in ZERO_CEILINGS:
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
    minimum_blocks = _number(raw.get("minimum_admission_blocked_calls"))
    if minimum_blocks is None or minimum_blocks < 1:
        failures.append(
            {
                "kind": "hard_contract_loosened",
                "field": "minimum_admission_blocked_calls",
                "committed": minimum_blocks,
                "required_minimum": 1.0,
            }
        )
    else:
        resolved["minimum_admission_blocked_calls"] = minimum_blocks
    for key, maximum in TIMING_CEILING_LIMITS.items():
        value = _number(raw.get(key))
        if value is None or value <= 0 or value > maximum + 1e-12:
            failures.append(
                {
                    "kind": "hard_contract_loosened",
                    "field": key,
                    "committed": value,
                    "required_ceiling": maximum,
                }
            )
        else:
            resolved[key] = value
    return resolved, failures


def _prior_ratchet_failures(baseline: Mapping[str, Any]) -> list[dict[str, Any]]:
    failures: list[dict[str, Any]] = []
    prior = _mapping(baseline.get("prior_ratchet"))
    if str(prior.get("baseline") or "") != str(PRIOR_BASELINE).replace("\\", "/"):
        failures.append({"kind": "prior_ratchet_path_mismatch"})
    if str(prior.get("schema_version") or "") != PRIOR_BASELINE_SCHEMA:
        failures.append({"kind": "prior_ratchet_schema_mismatch"})
    for key, floor in (
        ("steady_state_cache_hit_rate_floor_min", 0.90),
        ("max_compaction_retained_ratio_ceiling_max", 0.25),
        ("context_missing_samples_ceiling_max", 0.0),
        ("stable_prefix_changes_ceiling_max", 0.0),
        ("tool_latency_missing_samples_ceiling_max", 0.0),
    ):
        value = _number(prior.get(key))
        loosened = (
            value is None
            or (key == "steady_state_cache_hit_rate_floor_min" and value < floor)
            or (key != "steady_state_cache_hit_rate_floor_min" and value > floor)
        )
        if loosened:
            failures.append(
                {
                    "kind": "prior_ratchet_declaration_loosened",
                    "field": key,
                    "committed": value,
                    "required": floor,
                }
            )
    path = ROOT / PRIOR_BASELINE
    try:
        actual = _load(path)
    except (OSError, ValueError, TypeError):
        failures.append({"kind": "prior_g53a_baseline_unreadable"})
        return failures
    if str(actual.get("schema_version") or "") != PRIOR_BASELINE_SCHEMA:
        failures.append({"kind": "prior_g53a_baseline_schema_mismatch"})
    contracts = _mapping(actual.get("hard_contract"))
    checks = (
        ("steady_state_cache_hit_rate_floor", "min", 0.90),
        ("max_compaction_retained_ratio_ceiling", "max", 0.25),
        ("context_missing_samples_ceiling", "max", 0.0),
        ("stable_prefix_changes_ceiling", "max", 0.0),
        ("tool_latency_missing_samples_ceiling", "max", 0.0),
    )
    for field, direction, limit in checks:
        value = _number(contracts.get(field))
        loosened = value is None or (
            value < limit - 1e-12 if direction == "min" else value > limit + 1e-12
        )
        if loosened:
            failures.append(
                {
                    "kind": "prior_g53a_contract_loosened",
                    "field": field,
                    "committed": value,
                    "required": limit,
                }
            )
    return failures


def _validate_measurement_baseline(
    baseline: Mapping[str, Any],
) -> tuple[int, list[dict[str, Any]]]:
    failures: list[dict[str, Any]] = []
    generated = _mapping(baseline.get("generated_from"))
    iterations = _number(generated.get("iterations"))
    if (
        iterations is None
        or int(iterations) != iterations
        or int(iterations) < MIN_TIMING_ITERATIONS
    ):
        failures.append({"kind": "invalid_pressure_iteration_count"})
        iterations = MIN_TIMING_ITERATIONS
    timing = _mapping(baseline.get("timing_reference"))
    for key in (
        "measurement_count",
        "scheduler_tick_p95_median_ms",
        "scheduler_tick_p95_worst_ms",
        "restart_takeover_median_ms",
        "restart_takeover_worst_ms",
        "retention_scan_median_ms",
        "retention_scan_worst_ms",
    ):
        if _number(timing.get(key)) is None:
            failures.append({"kind": "invalid_timing_reference", "field": key})
    if int(_number(timing.get("measurement_count")) or 0) < MIN_TIMING_ITERATIONS:
        failures.append({"kind": "timing_reference_requires_three_runs"})
    return int(iterations), failures


def _timing_failures(
    index: int,
    timing: Mapping[str, Any],
    hard_contract: Mapping[str, float],
) -> list[dict[str, Any]]:
    failures: list[dict[str, Any]] = []
    minimum_blocks = hard_contract.get("minimum_admission_blocked_calls", 1.0)
    blocked = _number(timing.get("admission_blocked_calls"))
    if blocked is None or blocked < minimum_blocks:
        failures.append(
            {
                "kind": "admission_pressure_not_observed",
                "path": f"iteration_timings[{index}].admission_blocked_calls",
                "minimum": minimum_blocks,
                "actual": blocked,
            }
        )
    checks = (
        ("scheduler_tick_p95_ms", "scheduler_tick_p95_ms_ceiling"),
        ("restart_takeover_ms", "restart_takeover_ms_ceiling"),
        ("retention_scan_ms", "retention_scan_ms_ceiling"),
    )
    for timed_field, ceiling_field in checks:
        actual = _number(timing.get(timed_field))
        ceiling = hard_contract.get(ceiling_field, 5000.0)
        if actual is None or actual < 0 or actual > ceiling + 1e-12:
            failures.append(
                {
                    "kind": f"{timed_field}_regressed",
                    "path": f"iteration_timings[{index}].{timed_field}",
                    "ceiling": ceiling,
                    "actual": actual,
                }
            )
    return failures


def evaluate_g53b_gate(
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
                "kind": "g53b_pytest_failed",
                "returncode": returncode,
                "failed_count": int(junit_counts.get("failed") or 0),
            }
        )
    if int(junit_counts.get("skipped") or 0) > 0:
        failures.append(
            {
                "kind": "g53b_required_tests_skipped",
                "skipped_count": int(junit_counts.get("skipped") or 0),
            }
        )
    if int(junit_counts.get("passed") or 0) < len(expected_tests):
        failures.append(
            {
                "kind": "g53b_required_test_count_insufficient",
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
    iterations, baseline_failures = _validate_measurement_baseline(baseline)
    failures.extend(baseline_failures)
    failures.extend(_prior_ratchet_failures(baseline))

    expected_workloads = _mapping(baseline.get("workloads"))
    missing_workloads = sorted(set(REQUIRED_WORKLOADS) - set(expected_workloads))
    if missing_workloads:
        failures.append(
            {"kind": "baseline_workloads_missing", "workloads": missing_workloads}
        )
    actual_workloads = _mapping(observations.get("workloads"))
    _compare_tree(actual_workloads, expected_workloads, "workloads", failures)

    iteration_workloads = _rows(observations.get("iteration_workloads"))
    iteration_timings = _rows(observations.get("iteration_timings"))
    if len(iteration_workloads) != iterations or len(iteration_timings) != iterations:
        failures.append(
            {
                "kind": "pressure_iteration_count_mismatch",
                "expected": iterations,
                "actual_workloads": len(iteration_workloads),
                "actual_timings": len(iteration_timings),
            }
        )
    for index, workloads in enumerate(iteration_workloads):
        _compare_tree(
            workloads,
            expected_workloads,
            f"iteration_workloads[{index}]",
            failures,
        )
    for index, timing in enumerate(iteration_timings):
        failures.extend(_timing_failures(index, timing, hard_contract))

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
        "timing_reference": dict(_mapping(observations.get("timing_reference"))),
        "workloads": dict(actual_workloads),
        "hard_contract": dict(hard_contract),
        "failures": failures,
        "passed": not failures,
    }


def generate(baseline_path: Path = DEFAULT_BASELINE) -> dict[str, Any]:
    baseline = _load(baseline_path)
    tests = required_tests(baseline)
    iterations, _ = _validate_measurement_baseline(baseline)
    start_commit, start_dirty = source_identity()
    command = [sys.executable, "-m", "pytest", *tests, "-q", "--tb=short"]
    with tempfile.TemporaryDirectory(prefix="runtime-v3-g53b-") as raw_dir:
        temp_root = Path(raw_dir)
        suite = run_g53b_pressure_suite(
            temp_root / "pressure",
            iterations=iterations,
        )
        observations = project_pressure_suite(suite)
        junit = temp_root / "g53b-junit.xml"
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
    report = evaluate_g53b_gate(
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
