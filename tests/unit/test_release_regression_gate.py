from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "gates"))

from release_regression_gate import (  # noqa: E402
    BASELINE_SCHEMA,
    PYTEST_SUITE_ARGS,
    SCHEMA_VERSION,
    evaluate_regression_gate_report,
    evaluate_regression_gate,
)


COMMIT = "a" * 40


def _baseline() -> dict:
    return {
        "schema_version": BASELINE_SCHEMA,
        "scope": "runtime_v3_only_after_v2_retirement",
        "policy": {
            "unit_min_passed": 1649,
            "guard_min_passed": 48,
            "runtime_v3_r1_min_passed": 361,
            "holdout_min_passed": 153,
            "golden_fault_min_passed": 19,
        },
    }


def _suite(target: str, count: int) -> dict:
    return {
        "target": target,
        "command": ["python", "-m", "pytest", target, "-q"],
        "returncode": 0,
        "passed": True,
        "passed_count": count,
        "stdout_tail": f"{count} passed",
        "stderr_tail": "",
    }


def _runtime_v3_gate() -> dict:
    return {
        "command": ["python", "tests/gates/runtime_v3_r1_gate.py"],
        "returncode": 0,
        "report": {
            "schema_version": "netsec.runtime_v3_r1_gate/1",
            "commit": COMMIT,
            "dirty": False,
            "passed": True,
            "pytest": {
                "returncode": 0,
                "passed_count": 361,
                "failed_count": 0,
                "skipped_count": 0,
            },
            "golden_fault_tests": [{"status": "passed"} for _ in range(19)],
        },
        "stdout_tail": "",
        "stderr_tail": "",
    }


def _report() -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "commit": COMMIT,
        "dirty": False,
        "passed": True,
        "suites": {
            "unit": _suite("tests/unit", 1649),
            "guard": _suite("tests/guard", 48),
        },
        "runtime_v3_gate": _runtime_v3_gate(),
        "frontend": {
            "typecheck": {"returncode": 0, "passed": True},
            "build": {"returncode": 0, "passed": True},
        },
    }


def test_regression_gate_accepts_full_clean_same_commit_evidence() -> None:
    report = _report()

    direct = evaluate_regression_gate(
        _baseline(),
        unit=report["suites"]["unit"],
        guard=report["suites"]["guard"],
        runtime_v3_gate=report["runtime_v3_gate"],
        frontend=report["frontend"],
        commit=COMMIT,
        dirty=False,
    )
    bound = evaluate_regression_gate_report(
        report,
        baseline=_baseline(),
        expected_commit=COMMIT,
    )

    assert direct["passed"] is True
    assert bound["passed"] is True


def test_regression_gate_rejects_reduced_suite_dirty_source_and_v3_gate_regression() -> None:
    report = _report()
    baseline = _baseline()
    report["dirty"] = True
    report["suites"]["unit"]["passed_count"] = baseline["policy"]["unit_min_passed"] - 1
    report["runtime_v3_gate"]["report"]["pytest"]["passed_count"] = (
        baseline["policy"]["runtime_v3_r1_min_passed"] - 1
    )
    report["runtime_v3_gate"]["report"]["golden_fault_tests"] = [{"status": "failed"}]
    report["runtime_v3_gate"]["report"]["dirty"] = True
    report["frontend"]["build"]["returncode"] = 1
    report["frontend"]["build"]["passed"] = False

    bound = evaluate_regression_gate_report(
        report,
        baseline=baseline,
        expected_commit=COMMIT,
    )

    kinds = {row["kind"] for row in bound["failures"]}
    assert bound["passed"] is False
    assert "source_worktree_dirty" in kinds
    assert "unit_suite_count_regressed" in kinds
    assert "runtime_v3_r1_passed_count_regressed" in kinds
    assert "runtime_v3_golden_fault_regressed" in kinds
    assert "runtime_v3_r1_source_not_clean" in kinds
    assert "frontend_build_failed" in kinds


def test_regression_gate_rejects_wrong_commit_and_failed_suite() -> None:
    report = _report()
    report["suites"]["guard"]["returncode"] = 1
    report["suites"]["guard"]["passed"] = False

    bound = evaluate_regression_gate_report(
        report,
        baseline=_baseline(),
        expected_commit="b" * 40,
    )

    kinds = {row["kind"] for row in bound["failures"]}
    assert bound["passed"] is False
    assert "guard_suite_failed" in kinds
    assert "regression_commit_mismatch" in kinds


def test_regression_baseline_cannot_drop_below_v3_only_frozen_floors() -> None:
    baseline = json.loads(
        (ROOT / "tests" / "fixtures" / "runtime-v3" / "regression-baseline.json").read_text(
            encoding="utf-8"
        )
    )
    policy = baseline["policy"]

    assert baseline["scope"] == "runtime_v3_only_after_v2_retirement"
    assert policy["unit_min_passed"] >= 1649
    assert policy["guard_min_passed"] >= 48
    assert policy["runtime_v3_r1_min_passed"] >= 361
    assert policy["holdout_min_passed"] >= 153
    assert policy["golden_fault_min_passed"] >= 19


def test_regression_gate_uses_bounded_pytest_output() -> None:
    assert PYTEST_SUITE_ARGS == ("-q", "--tb=short")
    assert "-vv" not in PYTEST_SUITE_ARGS
