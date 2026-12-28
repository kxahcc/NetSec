#!/usr/bin/env python3
"""Run the non-benchmark and anti-overfit contracts as one release gate."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "netsec.holdout_gate/1"
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASELINE = Path("tests/fixtures/runtime-v3/regression-baseline.json")
TESTS = (
    "tests/unit/test_runtime_v3_evidence_ledger.py",
    "tests/unit/test_benchmark_generic_guard.py",
    "tests/unit/test_runtime_v3_capability_packs.py",
    "tests/unit/test_runtime_v3_domain_packs.py",
    "tests/unit/test_runtime_v3_architecture_contract.py",
    "tests/unit/test_runtime_v3_kernel.py",
    "tests/unit/test_runtime_v3_real_domain_holdout.py",
    "tests/unit/test_runtime_v3_vertical_slice.py",
    "tests/unit/test_runtime_v3_metrics_gate.py",
    "tests/guard/test_runtime_v3_has_no_legacy_model_dsl.py",
    "tests/unit/test_release_regression_gate.py",
    "tests/guard/test_expected_findings_are_evaluation_only.py",
    "tests/guard/test_the_platform_does_not_write_report_content.py",
    "tests/guard/test_agent_surface_is_not_a_workflow.py",
    "tests/guard/test_execution_authority.py",
)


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
    return str(source.get("commit") or "").strip(), bool(source.get("working_tree_dirty", True))


def _passed_count(output: str) -> int:
    matches = re.findall(r"(\d+)\s+passed", output)
    return int(matches[-1]) if matches else 0


def minimum_passed(baseline_path: Path = DEFAULT_BASELINE) -> int:
    path = baseline_path if baseline_path.is_absolute() else ROOT / baseline_path
    baseline = json.loads(path.read_text(encoding="utf-8-sig"))
    return int((baseline.get("policy") or {}).get("holdout_min_passed") or 0)


def evaluate_holdout_gate(
    *, baseline_path: Path = DEFAULT_BASELINE
) -> dict[str, Any]:
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", *TESTS, "-q"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=600,
    )
    commit, dirty = _source_identity()
    passed_count = _passed_count(completed.stdout)
    required_passed = minimum_passed(baseline_path)
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit": commit,
        "dirty": dirty,
        "tests": list(TESTS),
        "command": [sys.executable, "-m", "pytest", *TESTS, "-q"],
        "returncode": completed.returncode,
        "passed_count": passed_count,
        "minimum_passed": required_passed,
        "passed": (
            completed.returncode == 0
            and bool(commit)
            and not dirty
            and required_passed > 0
            and passed_count >= required_passed
        ),
        "stdout_tail": "\n".join(completed.stdout.splitlines()[-20:]),
        "stderr_tail": "\n".join(completed.stderr.splitlines()[-20:]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    args = parser.parse_args()
    report = evaluate_holdout_gate(baseline_path=args.baseline)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
