#!/usr/bin/env python3
"""Run and bind the offline R5 G5.1A cross-domain golden/fault trace gate."""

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


SCHEMA_VERSION = "netsec.runtime_v3_g51a_gate/1"
MANIFEST_SCHEMA = "netsec.runtime_v3_g51a_golden_trace_manifest/1"
DEFAULT_MANIFEST = Path("tests/fixtures/runtime-v3/g51a-golden-traces.json")
REQUIRED_SCENARIOS = (
    "multi_agent_web_recon_osint",
    "competition_crypto_reverse_web",
    "live_assessment_cleanup_readback",
    "sustained_cancel_recovery",
)
REQUIRED_SCENARIO_DOMAINS = {
    "multi_agent_web_recon_osint": frozenset({"recon", "web", "osint"}),
    "competition_crypto_reverse_web": frozenset(
        {"crypto", "reverse", "web", "competition"}
    ),
    "live_assessment_cleanup_readback": frozenset(
        {"web", "live", "cleanup"}
    ),
    "sustained_cancel_recovery": frozenset(
        {"sustained", "cancel", "recovery"}
    ),
}
REQUIRED_OUTCOMES = (
    "truthful_terminal",
    "evidence_binding",
    "steady_state_cache_floor",
    "context_sample_coverage",
    "cleanup_readback",
    "no_secret_leak",
    "no_domain_workflow_branch",
)


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _scenario_rows(manifest: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = manifest.get("scenarios")
    return [dict(item) for item in raw if isinstance(item, Mapping)] if isinstance(raw, list) else []


def scenario_node_ids(manifest: Mapping[str, Any]) -> tuple[str, ...]:
    values: list[str] = []
    for scenario in _scenario_rows(manifest):
        for key in ("golden_tests", "fault_tests"):
            raw = scenario.get(key)
            if isinstance(raw, list):
                values.extend(str(item) for item in raw if str(item).strip())
    return tuple(dict.fromkeys(values))


def scenario_results(
    manifest: Mapping[str, Any],
    cases: Sequence[Mapping[str, str]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for scenario in _scenario_rows(manifest):
        golden_nodes = [str(item) for item in scenario.get("golden_tests") or ()]
        fault_nodes = [str(item) for item in scenario.get("fault_tests") or ()]
        golden = golden_results(cases, golden_nodes)
        faults = golden_results(cases, fault_nodes)
        rows.append(
            {
                "scenario_id": str(scenario.get("scenario_id") or ""),
                "domains": list(scenario.get("domains") or ()),
                "golden_tests": golden,
                "fault_tests": faults,
                "passed": bool(golden)
                and bool(faults)
                and all(item["status"] == "passed" for item in (*golden, *faults)),
            }
        )
    return rows


def evaluate_g51a_gate(
    manifest: Mapping[str, Any],
    *,
    tests_run: Sequence[str],
    junit_counts: Mapping[str, int],
    scenarios: Sequence[Mapping[str, Any]],
    returncode: int,
    commit: str,
    dirty: bool,
) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    if str(manifest.get("schema_version") or "") != MANIFEST_SCHEMA:
        failures.append({"kind": "manifest_schema_mismatch"})
    if str(manifest.get("mode") or "") != "offline_only":
        failures.append({"kind": "g51a_gate_must_be_offline_only"})
    expected_nodes = scenario_node_ids(manifest)
    if not expected_nodes or tuple(tests_run) != expected_nodes:
        failures.append(
            {
                "kind": "scenario_tests_mismatch",
                "expected": list(expected_nodes),
                "actual": list(tests_run),
            }
        )
    scenario_ids = tuple(str(item.get("scenario_id") or "") for item in scenarios)
    if scenario_ids != REQUIRED_SCENARIOS:
        failures.append(
            {
                "kind": "scenario_coverage_mismatch",
                "expected": list(REQUIRED_SCENARIOS),
                "actual": list(scenario_ids),
            }
        )
    required_outcomes = tuple(
        str(item) for item in manifest.get("required_outcomes") or ()
    )
    if not set(REQUIRED_OUTCOMES) <= set(required_outcomes):
        failures.append(
            {
                "kind": "required_outcomes_missing",
                "expected": list(REQUIRED_OUTCOMES),
                "actual": list(required_outcomes),
            }
        )
    for scenario in scenarios:
        scenario_id = str(scenario.get("scenario_id") or "")
        domains = {
            str(item).casefold()
            for item in scenario.get("domains") or ()
            if str(item).strip()
        }
        required_domains = REQUIRED_SCENARIO_DOMAINS.get(scenario_id, frozenset())
        if not required_domains <= domains:
            failures.append(
                {
                    "kind": "scenario_domains_mismatch",
                    "scenario_id": scenario_id,
                    "expected": sorted(required_domains),
                    "actual": sorted(domains),
                }
            )
        if not scenario.get("domains"):
            failures.append({"kind": "scenario_domains_missing", "scenario_id": scenario_id})
        if not scenario.get("golden_tests"):
            failures.append({"kind": "scenario_golden_tests_missing", "scenario_id": scenario_id})
        if not scenario.get("fault_tests"):
            failures.append({"kind": "scenario_fault_tests_missing", "scenario_id": scenario_id})
        if scenario.get("passed") is not True:
            failures.append({"kind": "scenario_not_passed", "scenario_id": scenario_id})
    if not commit:
        failures.append({"kind": "source_commit_missing"})
    if dirty:
        failures.append({"kind": "source_worktree_dirty"})
    if returncode != 0 or int(junit_counts.get("failed") or 0) > 0:
        failures.append(
            {
                "kind": "g51a_pytest_failed",
                "returncode": returncode,
                "failed_count": int(junit_counts.get("failed") or 0),
            }
        )
    if int(junit_counts.get("skipped") or 0) > 0:
        failures.append(
            {
                "kind": "g51a_required_tests_skipped",
                "skipped_count": int(junit_counts.get("skipped") or 0),
            }
        )
    if int(junit_counts.get("passed") or 0) <= 0:
        failures.append({"kind": "g51a_no_passing_tests"})
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "offline_only",
        "commit": commit,
        "dirty": dirty,
        "tests": list(tests_run),
        "pytest": {
            "returncode": returncode,
            "passed_count": int(junit_counts.get("passed") or 0),
            "failed_count": int(junit_counts.get("failed") or 0),
            "skipped_count": int(junit_counts.get("skipped") or 0),
        },
        "scenarios": list(scenarios),
        "failures": failures,
        "passed": not failures,
    }


def generate(manifest_path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    manifest = _load(manifest_path)
    tests = scenario_node_ids(manifest)
    start_commit, start_dirty = source_identity()
    command = [sys.executable, "-m", "pytest", *tests, "-q", "--tb=short"]
    with tempfile.TemporaryDirectory(prefix="runtime-v3-g51a-") as raw_dir:
        junit = Path(raw_dir) / "g51a-junit.xml"
        completed = subprocess.run(
            [*command, f"--junitxml={junit}"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=900,
        )
        cases, counts = parse_junit(junit)
    end_commit, end_dirty = source_identity()
    commit = end_commit if end_commit == start_commit else ""
    dirty = bool(start_dirty or end_dirty or start_commit != end_commit)
    scenarios = scenario_results(manifest, cases)
    report = evaluate_g51a_gate(
        manifest,
        tests_run=tests,
        junit_counts=counts,
        scenarios=scenarios,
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
