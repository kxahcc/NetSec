#!/usr/bin/env python3
"""Run and bind the full pre-release regression evidence to one clean commit."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping


SCHEMA_VERSION = "netsec.runtime_v3_regression_gate/1"
BASELINE_SCHEMA = "netsec.runtime_v3_regression_baseline/1"
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASELINE = Path("tests/fixtures/runtime-v3/regression-baseline.json")
SUITES = {"unit": "tests/unit", "guard": "tests/guard"}
PYTEST_SUITE_ARGS = ("-q", "--tb=short")


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _git_value(*args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


def _source_identity() -> tuple[str, bool]:
    commit = _git_value("rev-parse", "HEAD")
    if commit:
        return commit, bool(_git_value("status", "--porcelain"))
    manifest_path = ROOT / "NETSEC_PACKAGE_MANIFEST.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, TypeError):
        return "", True
    source = manifest.get("source") if isinstance(manifest, dict) else {}
    source = source if isinstance(source, dict) else {}
    return str(source.get("commit") or "").strip(), bool(
        source.get("working_tree_dirty", True)
    )


def _passed_count(stdout: str) -> int:
    matches = re.findall(r"(\d+)\s+passed", stdout)
    return int(matches[-1]) if matches else 0


def _run_suite(name: str, target: str, timeout_seconds: int) -> dict[str, Any]:
    command = [sys.executable, "-m", "pytest", target, *PYTEST_SUITE_ARGS]
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
    )
    stdout_lines = completed.stdout.splitlines()
    started_tests = [line for line in stdout_lines if "::" in line]
    return {
        "target": target,
        "command": command,
        "returncode": completed.returncode,
        "passed": completed.returncode == 0,
        "passed_count": _passed_count(completed.stdout),
        "last_started_tests": started_tests[-20:],
        "stdout_tail": "\n".join(stdout_lines[-80:]),
        "stderr_tail": "\n".join(completed.stderr.splitlines()[-80:]),
    }


def _run_runtime_v3_r1_gate() -> dict[str, Any]:
    command = [sys.executable, "tests/gates/runtime_v3_r1_gate.py"]
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
    )
    try:
        report = json.loads(completed.stdout)
    except (TypeError, ValueError):
        report = {}
    return {
        "command": command,
        "returncode": completed.returncode,
        "report": report if isinstance(report, dict) else {},
        "stdout_tail": "\n".join(completed.stdout.splitlines()[-20:]),
        "stderr_tail": "\n".join(completed.stderr.splitlines()[-20:]),
    }


def _run_frontend_step(name: str, script: str) -> dict[str, Any]:
    npm = shutil.which("npm") or "npm"
    command = [npm, "--prefix", "apps/web", "run", script]
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )
    return {
        "name": name,
        "command": command,
        "returncode": completed.returncode,
        "passed": completed.returncode == 0,
        "stdout_tail": "\n".join(completed.stdout.splitlines()[-20:]),
        "stderr_tail": "\n".join(completed.stderr.splitlines()[-20:]),
    }


def evaluate_regression_gate(
    baseline: Mapping[str, Any],
    *,
    unit: Mapping[str, Any],
    guard: Mapping[str, Any],
    runtime_v3_gate: Mapping[str, Any],
    frontend: Mapping[str, Any] | None = None,
    commit: str,
    dirty: bool,
) -> dict[str, Any]:
    policy = baseline.get("policy") if isinstance(baseline.get("policy"), Mapping) else {}
    failures: list[dict[str, Any]] = []
    if str(baseline.get("schema_version") or "") != BASELINE_SCHEMA:
        failures.append({"kind": "regression_baseline_schema_mismatch"})
    for name, suite in (("unit", unit), ("guard", guard)):
        floor = int(policy.get(f"{name}_min_passed") or 0)
        actual = int(suite.get("passed_count") or 0)
        if suite.get("returncode") != 0 or suite.get("passed") is not True:
            failures.append({"kind": f"{name}_suite_failed"})
        if floor <= 0 or actual < floor:
            failures.append(
                {
                    "kind": f"{name}_suite_count_regressed",
                    "baseline": floor,
                    "actual": actual,
                }
            )
    gate_report = (
        runtime_v3_gate.get("report")
        if isinstance(runtime_v3_gate.get("report"), Mapping)
        else {}
    )
    pytest_report = (
        gate_report.get("pytest")
        if isinstance(gate_report.get("pytest"), Mapping)
        else {}
    )
    r1_floor = int(policy.get("runtime_v3_r1_min_passed") or 0)
    r1_passed = int(pytest_report.get("passed_count") or 0)
    golden_rows = [
        row for row in gate_report.get("golden_fault_tests") or () if isinstance(row, Mapping)
    ]
    golden_floor = int(policy.get("golden_fault_min_passed") or 0)
    if runtime_v3_gate.get("returncode") != 0 or gate_report.get("passed") is not True:
        failures.append({"kind": "runtime_v3_r1_gate_failed"})
    if r1_floor <= 0 or r1_passed < r1_floor:
        failures.append(
            {
                "kind": "runtime_v3_r1_passed_count_regressed",
                "baseline": r1_floor,
                "actual": r1_passed,
            }
        )
    if len(golden_rows) < golden_floor or any(
        str(row.get("status") or "") != "passed" for row in golden_rows
    ):
        failures.append(
            {
                "kind": "runtime_v3_golden_fault_regressed",
                "baseline": golden_floor,
                "actual": len(golden_rows),
            }
        )
    if str(gate_report.get("schema_version") or "") != "netsec.runtime_v3_r1_gate/1":
        failures.append({"kind": "runtime_v3_r1_schema_mismatch"})
    if frontend is not None:
        for step_name in ("typecheck", "build"):
            step = (
                frontend.get(step_name)
                if isinstance(frontend.get(step_name), Mapping)
                else {}
            )
            if step.get("returncode") != 0 or step.get("passed") is not True:
                failures.append({"kind": f"frontend_{step_name}_failed"})
    if not commit:
        failures.append({"kind": "source_commit_missing"})
    if dirty:
        failures.append({"kind": "source_worktree_dirty"})
    for label, value in (("runtime_v3_r1", gate_report),):
        report_commit = str(value.get("commit") or "").strip()
        if report_commit != commit:
            failures.append(
                {
                    "kind": f"{label}_commit_mismatch",
                    "expected": commit,
                    "actual": report_commit,
                }
            )
        if value.get("dirty") is not False:
            failures.append({"kind": f"{label}_source_not_clean"})
    return {"passed": not failures, "failures": failures}


def evaluate_regression_gate_report(
    report: Mapping[str, Any] | None,
    *,
    baseline: Mapping[str, Any],
    expected_commit: str,
) -> dict[str, Any]:
    if not isinstance(report, Mapping):
        return {"passed": False, "failures": [{"kind": "regression_report_missing"}]}
    if str(report.get("schema_version") or "") != SCHEMA_VERSION:
        return {"passed": False, "failures": [{"kind": "regression_schema_mismatch"}]}
    suites = report.get("suites") if isinstance(report.get("suites"), Mapping) else {}
    runtime_v3_gate = (
        report.get("runtime_v3_gate")
        if isinstance(report.get("runtime_v3_gate"), Mapping)
        else {}
    )
    frontend = (
        report.get("frontend")
        if isinstance(report.get("frontend"), Mapping)
        else {}
    )
    evaluated = evaluate_regression_gate(
        baseline,
        unit=suites.get("unit") or {},
        guard=suites.get("guard") or {},
        runtime_v3_gate=runtime_v3_gate,
        frontend=frontend,
        commit=str(report.get("commit") or "").strip(),
        dirty=report.get("dirty") is not False,
    )
    failures = list(evaluated["failures"])
    commit = str(report.get("commit") or "").strip()
    if expected_commit and commit != expected_commit:
        failures.append(
            {
                "kind": "regression_commit_mismatch",
                "expected": expected_commit,
                "actual": commit,
            }
        )
    if report.get("passed") is not True:
        failures.append({"kind": "regression_report_marked_failed"})
    return {"passed": not failures, "failures": failures}


def generate(baseline_path: Path = DEFAULT_BASELINE) -> dict[str, Any]:
    baseline = _load(baseline_path)
    start_commit, start_dirty = _source_identity()
    unit = _run_suite("unit", SUITES["unit"], 2_400)
    guard = _run_suite("guard", SUITES["guard"], 900)
    runtime_v3_gate = _run_runtime_v3_r1_gate()
    frontend = {
        "typecheck": _run_frontend_step("typecheck", "typecheck"),
        "build": _run_frontend_step("build", "build"),
    }
    end_commit, end_dirty = _source_identity()
    commit = end_commit if end_commit == start_commit else ""
    dirty = bool(start_dirty or end_dirty or start_commit != end_commit)
    evaluation = evaluate_regression_gate(
        baseline,
        unit=unit,
        guard=guard,
        runtime_v3_gate=runtime_v3_gate,
        frontend=frontend,
        commit=commit,
        dirty=dirty,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit": commit,
        "dirty": dirty,
        "baseline": str(baseline_path),
        "suites": {"unit": unit, "guard": guard},
        "runtime_v3_gate": runtime_v3_gate,
        "frontend": frontend,
        "failures": evaluation["failures"],
        "passed": evaluation["passed"],
    }


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = generate(args.baseline)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
