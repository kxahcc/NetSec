#!/usr/bin/env python3
"""Run the non-benchmark and anti-overfit contracts as one release gate."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "netsec.holdout_gate/1"
ROOT = Path(__file__).resolve().parents[1]
TESTS = (
    "tests/unit/test_non_dvwa_holdout.py",
    "tests/unit/test_proof_plan.py",
    "tests/unit/test_capability_conversion_matrix.py",
    "tests/unit/test_historical_capability_floor.py",
    "tests/unit/test_benchmark_generic_guard.py",
    "tests/unit/test_runtime_ratchet_gate.py",
    "tests/unit/test_runtime_v3_domain_packs.py",
    "tests/unit/test_runtime_v3_kernel.py",
    "tests/unit/test_runtime_v3_real_domain_holdout.py",
    "tests/guard/test_runtime_v3_has_no_legacy_model_dsl.py",
    "tests/unit/test_release_regression_gate.py",
    "tests/unit/test_phase_g_tool_depth.py::test_state_change_workflow_uses_readback_when_change_body_is_generic",
    "tests/unit/test_phase_g_tool_depth.py::test_state_change_workflow_rejects_status_only_without_effect_oracle",
    "tests/unit/test_phase_g_tool_depth.py::test_state_change_workflow_rejects_a_rollback_that_cannot_remove_the_marker",
    "tests/unit/test_phase_g_tool_depth.py::test_stored_xss_workflow_proves_browser_execution_and_restoration",
    "tests/unit/test_phase_g_tool_depth.py::test_stored_xss_browser_execution_proves_change_without_response_echo",
    "tests/unit/test_phase_g_tool_depth.py::test_upload_workflow_probes_parent_directory_before_cleanup",
    "tests/guard/test_body_text_does_not_decide.py",
    "tests/guard/test_expected_findings_are_evaluation_only.py",
    "tests/guard/test_generic_runtime_debt_does_not_regress.py",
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


def evaluate_holdout_gate() -> dict[str, Any]:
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
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "commit": commit,
        "dirty": dirty,
        "tests": list(TESTS),
        "command": [sys.executable, "-m", "pytest", *TESTS, "-q"],
        "returncode": completed.returncode,
        "passed": completed.returncode == 0 and bool(commit) and not dirty,
        "stdout_tail": "\n".join(completed.stdout.splitlines()[-20:]),
        "stderr_tail": "\n".join(completed.stderr.splitlines()[-20:]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = evaluate_holdout_gate()
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
