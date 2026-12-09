from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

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
        "policy": {
            "unit_min_passed": 4600,
            "guard_min_passed": 170,
            "replay_min_scenarios": 23,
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


def _deterministic() -> dict:
    return {
        "command": ["python", "scripts/deterministic_contract_replay.py"],
        "returncode": 0,
        "report": {
            "schema_version": "netsec.deterministic_contract_replay/1",
            "commit": COMMIT,
            "dirty": False,
            "passed": True,
            "scenario_count": 23,
            "scenarios": [],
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
            "unit": _suite("tests/unit", 4602),
            "guard": _suite("tests/guard", 170),
        },
        "deterministic": _deterministic(),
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
        deterministic=report["deterministic"],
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


def test_regression_gate_rejects_reduced_suite_dirty_source_and_replay_regression() -> None:
    report = _report()
    report["dirty"] = True
    report["suites"]["unit"]["passed_count"] = 4599
    report["deterministic"]["report"]["scenario_count"] = 22
    report["deterministic"]["report"]["dirty"] = True
    report["frontend"]["build"]["returncode"] = 1
    report["frontend"]["build"]["passed"] = False

    bound = evaluate_regression_gate_report(
        report,
        baseline=_baseline(),
        expected_commit=COMMIT,
    )

    kinds = {row["kind"] for row in bound["failures"]}
    assert bound["passed"] is False
    assert "source_worktree_dirty" in kinds
    assert "unit_suite_count_regressed" in kinds
    assert "deterministic_replay_scenarios_regressed" in kinds
    assert "regression_source_not_clean" in kinds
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


def test_regression_baseline_cannot_drop_below_frozen_floors() -> None:
    import json

    baseline = json.loads(
        (ROOT / "docs" / "gates" / "release-regression-baseline.json").read_text(encoding="utf-8")
    )
    policy = baseline["policy"]

    assert policy["unit_min_passed"] >= 4611
    assert policy["guard_min_passed"] >= 170
    assert policy["replay_min_scenarios"] >= 27


def test_regression_gate_uses_bounded_pytest_output() -> None:
    # Capturing full ``-vv`` output from 4,600+ Windows tests caused an access
    # violation inside the gate process. Quiet mode preserves the exact test
    # set, exit status and pass count while keeping captured output bounded.
    assert PYTEST_SUITE_ARGS == ("-q", "--tb=short")
    assert "-vv" not in PYTEST_SUITE_ARGS
