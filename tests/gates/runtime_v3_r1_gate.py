#!/usr/bin/env python3
"""Run and bind the offline Runtime V3 R1 golden/fault gate."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "netsec.runtime_v3_r1_gate/1"
MANIFEST_SCHEMA = "netsec.runtime_v3_r1_gate_manifest/1"
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = Path("tests/fixtures/runtime-v3/r1-gate.json")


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


def source_identity() -> tuple[str, bool]:
    commit = _git_value("rev-parse", "HEAD")
    return commit, bool(_git_value("status", "--porcelain"))


def required_tests(manifest: Mapping[str, Any]) -> tuple[str, ...]:
    values: list[str] = []
    phases = manifest.get("phases")
    if isinstance(phases, Mapping):
        for raw in phases.values():
            if isinstance(raw, list):
                values.extend(str(item) for item in raw if str(item).strip())
    crosscutting = manifest.get("crosscutting_tests")
    if isinstance(crosscutting, list):
        values.extend(str(item) for item in crosscutting if str(item).strip())
    return tuple(dict.fromkeys(values))


def golden_node_ids(manifest: Mapping[str, Any]) -> tuple[str, ...]:
    raw = manifest.get("golden_fault_tests")
    if not isinstance(raw, list):
        return ()
    return tuple(dict.fromkeys(str(item) for item in raw if str(item).strip()))


def _node_key(node_id: str) -> str:
    path, separator, test_name = node_id.partition("::")
    if not separator:
        return node_id
    return f"{Path(path).stem}::{test_name}"


def parse_junit(path: Path) -> tuple[list[dict[str, str]], dict[str, int]]:
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return [], {"passed": 0, "failed": 0, "skipped": 0}
    cases: list[dict[str, str]] = []
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    for item in root.iter("testcase"):
        classname = str(item.attrib.get("classname") or "")
        module = classname.rsplit(".", 1)[-1]
        name = str(item.attrib.get("name") or "")
        status = "passed"
        if item.find("failure") is not None or item.find("error") is not None:
            status = "failed"
        elif item.find("skipped") is not None:
            status = "skipped"
        counts[status] += 1
        cases.append({"key": f"{module}::{name}", "status": status})
    return cases, counts


def golden_results(
    cases: Sequence[Mapping[str, str]],
    golden_nodes: Sequence[str],
) -> list[dict[str, str]]:
    report: list[dict[str, str]] = []
    for node_id in golden_nodes:
        key = _node_key(node_id)
        matches = [
            str(case.get("status") or "missing")
            for case in cases
            if str(case.get("key") or "") == key
            or str(case.get("key") or "").startswith(key + "[")
        ]
        if not matches:
            status = "missing"
        elif "failed" in matches:
            status = "failed"
        elif all(value == "skipped" for value in matches):
            status = "skipped"
        else:
            status = "passed"
        report.append({"node_id": node_id, "status": status})
    return report


def evaluate_r1_gate(
    manifest: Mapping[str, Any],
    *,
    tests_run: Sequence[str],
    junit_counts: Mapping[str, int],
    golden_fault_results: Sequence[Mapping[str, str]],
    returncode: int,
    commit: str,
    dirty: bool,
) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    if str(manifest.get("schema_version") or "") != MANIFEST_SCHEMA:
        failures.append({"kind": "manifest_schema_mismatch"})
    if str(manifest.get("mode") or "") != "offline_only":
        failures.append({"kind": "r1_gate_must_be_offline_only"})
    required = required_tests(manifest)
    if not required or tuple(tests_run) != required:
        failures.append(
            {
                "kind": "required_tests_mismatch",
                "expected": list(required),
                "actual": list(tests_run),
            }
        )
    if not commit:
        failures.append({"kind": "source_commit_missing"})
    if dirty:
        failures.append({"kind": "source_worktree_dirty"})
    if returncode != 0 or int(junit_counts.get("failed") or 0) > 0:
        failures.append(
            {
                "kind": "r1_pytest_failed",
                "returncode": returncode,
                "failed_count": int(junit_counts.get("failed") or 0),
            }
        )
    skipped_count = int(junit_counts.get("skipped") or 0)
    if skipped_count > 0:
        failures.append(
            {
                "kind": "r1_required_tests_skipped",
                "skipped_count": skipped_count,
            }
        )
    if int(junit_counts.get("passed") or 0) <= 0:
        failures.append({"kind": "r1_no_passing_tests"})
    expected_golden = golden_node_ids(manifest)
    actual_golden = tuple(
        str(item.get("node_id") or "") for item in golden_fault_results
    )
    if actual_golden != expected_golden:
        failures.append({"kind": "golden_fault_coverage_mismatch"})
    for item in golden_fault_results:
        if str(item.get("status") or "") != "passed":
            failures.append(
                {
                    "kind": "golden_fault_not_passed",
                    "node_id": str(item.get("node_id") or ""),
                    "status": str(item.get("status") or "missing"),
                }
            )
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "offline_only",
        "commit": commit,
        "dirty": dirty,
        "phases": dict(manifest.get("phases") or {}),
        "tests": list(tests_run),
        "pytest": {
            "returncode": returncode,
            "passed_count": int(junit_counts.get("passed") or 0),
            "failed_count": int(junit_counts.get("failed") or 0),
            "skipped_count": int(junit_counts.get("skipped") or 0),
        },
        "golden_fault_tests": list(golden_fault_results),
        "failures": failures,
        "passed": not failures,
    }


def generate(manifest_path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    manifest = _load(manifest_path)
    tests = required_tests(manifest)
    start_commit, start_dirty = source_identity()
    command = [
        sys.executable,
        "-m",
        "pytest",
        *tests,
        "-q",
        "--tb=short",
    ]
    with tempfile.TemporaryDirectory(prefix="runtime-v3-r1-") as raw_dir:
        junit = Path(raw_dir) / "r1-junit.xml"
        completed = subprocess.run(
            [*command, f"--junitxml={junit}"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=1_800,
        )
        cases, counts = parse_junit(junit)
    end_commit, end_dirty = source_identity()
    commit = end_commit if end_commit == start_commit else ""
    dirty = bool(start_dirty or end_dirty or start_commit != end_commit)
    golden = golden_results(cases, golden_node_ids(manifest))
    report = evaluate_r1_gate(
        manifest,
        tests_run=tests,
        junit_counts=counts,
        golden_fault_results=golden,
        returncode=completed.returncode,
        commit=commit,
        dirty=dirty,
    )
    report["manifest"] = str(manifest_path)
    report["command"] = command
    report["stdout_tail"] = "\n".join(completed.stdout.splitlines()[-60:])
    report["stderr_tail"] = "\n".join(completed.stderr.splitlines()[-60:])
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = generate(args.manifest)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
