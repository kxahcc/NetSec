#!/usr/bin/env python3
"""Run and bind the offline R5 G5.2B concurrency and staging boundary gate."""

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


SCHEMA_VERSION = "netsec.runtime_v3_g52b_gate/1"
MANIFEST_SCHEMA = "netsec.runtime_v3_g52b_concurrency_staging_manifest/1"
DEFAULT_MANIFEST = Path(
    "tests/fixtures/runtime-v3/g52b-concurrency-staging-boundaries.json"
)
REQUIRED_CONTROL_GROUPS = (
    "concurrency_and_target_arbitration",
    "leases_fencing_and_idempotency",
    "approval_cleanup_and_readback",
    "provider_lifecycle_integrity",
    "remote_staging_and_material_boundaries",
)
REQUIRED_OUTCOMES = (
    "independent_read_only_concurrency_without_unsafe_readback",
    "same_target_mutation_and_readback_serialization",
    "durable_single_writer_lease_and_revision_fencing",
    "idempotent_approval_and_revalidated_cleanup_proof",
    "provider_cannot_author_platform_lifecycle_facts",
    "staging_markers_archives_and_workspace_containment",
)
GROUP_TEST_KEYS = ("golden_tests", "negative_tests")


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _rows(value: Any) -> list[dict[str, Any]]:
    return (
        [dict(item) for item in value if isinstance(item, Mapping)]
        if isinstance(value, list)
        else []
    )


def manifest_node_ids(manifest: Mapping[str, Any]) -> tuple[str, ...]:
    nodes = [str(item) for item in manifest.get("global_contract_tests") or ()]
    for group in _rows(manifest.get("control_groups")):
        for key in GROUP_TEST_KEYS:
            nodes.extend(str(item) for item in group.get(key) or ())
    return tuple(dict.fromkeys(item for item in nodes if item.strip()))


def group_results(
    manifest: Mapping[str, Any],
    cases: Sequence[Mapping[str, str]],
) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for group in _rows(manifest.get("control_groups")):
        golden = golden_results(
            cases,
            [str(item) for item in group.get("golden_tests") or ()],
        )
        negative = golden_results(
            cases,
            [str(item) for item in group.get("negative_tests") or ()],
        )
        tests = [*golden, *negative]
        output.append(
            {
                "control_group_id": str(group.get("control_group_id") or ""),
                "golden_tests": golden,
                "negative_tests": negative,
                "passed": bool(tests)
                and all(item["status"] == "passed" for item in tests),
            }
        )
    return output


def evaluate_g52b_gate(
    manifest: Mapping[str, Any],
    *,
    tests_run: Sequence[str],
    junit_counts: Mapping[str, int],
    global_results: Sequence[Mapping[str, str]],
    groups: Sequence[Mapping[str, Any]],
    returncode: int,
    commit: str,
    dirty: bool,
) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    if str(manifest.get("schema_version") or "") != MANIFEST_SCHEMA:
        failures.append({"kind": "manifest_schema_mismatch"})
    if str(manifest.get("mode") or "") != "offline_only":
        failures.append({"kind": "g52b_gate_must_be_offline_only"})

    expected_nodes = manifest_node_ids(manifest)
    if not expected_nodes or tuple(tests_run) != expected_nodes:
        failures.append(
            {
                "kind": "manifest_tests_mismatch",
                "expected": list(expected_nodes),
                "actual": list(tests_run),
            }
        )

    outcomes = tuple(str(item) for item in manifest.get("required_outcomes") or ())
    if not set(REQUIRED_OUTCOMES) <= set(outcomes):
        failures.append(
            {
                "kind": "required_outcomes_missing",
                "expected": list(REQUIRED_OUTCOMES),
                "actual": list(outcomes),
            }
        )

    raw_groups = _rows(manifest.get("control_groups"))
    group_ids = tuple(str(item.get("control_group_id") or "") for item in raw_groups)
    if group_ids != REQUIRED_CONTROL_GROUPS:
        failures.append(
            {
                "kind": "control_group_coverage_mismatch",
                "expected": list(REQUIRED_CONTROL_GROUPS),
                "actual": list(group_ids),
            }
        )
    for group in raw_groups:
        group_id = str(group.get("control_group_id") or "")
        for key in GROUP_TEST_KEYS:
            if not group.get(key):
                failures.append(
                    {
                        "kind": "control_group_tests_missing",
                        "control_group_id": group_id,
                        "field": key,
                    }
                )

    if not global_results or any(
        item.get("status") != "passed" for item in global_results
    ):
        failures.append({"kind": "global_contract_tests_not_passed"})

    result_ids = tuple(str(item.get("control_group_id") or "") for item in groups)
    if result_ids != REQUIRED_CONTROL_GROUPS:
        failures.append(
            {
                "kind": "control_group_result_mismatch",
                "expected": list(REQUIRED_CONTROL_GROUPS),
                "actual": list(result_ids),
            }
        )
    for group in groups:
        group_id = str(group.get("control_group_id") or "")
        if group.get("passed") is not True:
            failures.append(
                {
                    "kind": "control_group_not_passed",
                    "control_group_id": group_id,
                }
            )
        for key in GROUP_TEST_KEYS:
            tests = list(group.get(key) or ())
            if not tests or any(item.get("status") != "passed" for item in tests):
                failures.append(
                    {
                        "kind": "control_group_test_failed",
                        "control_group_id": group_id,
                        "field": key,
                    }
                )

    if not commit:
        failures.append({"kind": "source_commit_missing"})
    if dirty:
        failures.append({"kind": "source_worktree_dirty"})
    if returncode != 0 or int(junit_counts.get("failed") or 0) > 0:
        failures.append(
            {
                "kind": "g52b_pytest_failed",
                "returncode": returncode,
                "failed_count": int(junit_counts.get("failed") or 0),
            }
        )
    if int(junit_counts.get("skipped") or 0) > 0:
        failures.append(
            {
                "kind": "g52b_required_tests_skipped",
                "skipped_count": int(junit_counts.get("skipped") or 0),
            }
        )
    if int(junit_counts.get("passed") or 0) <= 0:
        failures.append({"kind": "g52b_no_passing_tests"})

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
        "global_contract_tests": list(global_results),
        "control_groups": list(groups),
        "failures": failures,
        "passed": not failures,
    }


def generate(manifest_path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    manifest = _load(manifest_path)
    tests = manifest_node_ids(manifest)
    start_commit, start_dirty = source_identity()
    command = [sys.executable, "-m", "pytest", *tests, "-q", "--tb=short"]
    with tempfile.TemporaryDirectory(prefix="runtime-v3-g52b-") as raw_dir:
        junit = Path(raw_dir) / "g52b-junit.xml"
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
    global_tests = golden_results(
        cases,
        [str(item) for item in manifest.get("global_contract_tests") or ()],
    )
    groups = group_results(manifest, cases)
    report = evaluate_g52b_gate(
        manifest,
        tests_run=tests,
        junit_counts=counts,
        global_results=global_tests,
        groups=groups,
        returncode=completed.returncode,
        commit=commit,
        dirty=dirty,
    )
    report["manifest"] = str(manifest_path)
    report["command"] = command
    report["stdout_tail"] = "\n".join(completed.stdout.splitlines()[-80:])
    report["stderr_tail"] = "\n".join(completed.stderr.splitlines()[-80:])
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
