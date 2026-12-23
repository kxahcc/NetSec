#!/usr/bin/env python3
"""Run and bind the offline R5 G5.1B domain holdout and Agent-path gate."""

from __future__ import annotations

import argparse
import json
import os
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


SCHEMA_VERSION = "netsec.runtime_v3_g51b_gate/1"
MANIFEST_SCHEMA = "netsec.runtime_v3_g51b_domain_holdout_manifest/1"
DEFAULT_MANIFEST = Path("tests/fixtures/runtime-v3/g51b-domain-holdouts.json")


def child_process_env() -> dict[str, str]:
    """Force UTF-8 pytest output even when the host console is GBK."""

    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env
REQUIRED_DOMAIN_IDS = (
    "reconnaissance",
    "web_api",
    "whitebox_vuln_repair",
    "cryptography",
    "reverse_pwn",
    "forensics",
    "host_ad",
    "cloud",
    "supply_chain",
    "osint",
    "adversarial",
    "misc",
    "integrated_pentest_e2e",
    "competition_benchmark",
)
REQUIRED_ROLE_IDS = (
    "web_security_analyst",
    "api_security_analyst",
    "whitebox_code_analyst",
    "cryptography_analyst",
    "reverse_engineer",
    "digital_forensics_analyst",
    "ctf_solver",
    "reconnaissance_analyst",
    "osint_analyst",
    "binary_and_pwn_analyst",
    "vulnerability_research_analyst",
    "repair_engineer",
    "exploitation_analyst",
    "end_to_end_pentesting_analyst",
    "cloud_security_analyst",
    "adversarial_security_analyst",
    "miscellaneous_challenge_solver",
    "host_and_directory_security_analyst",
    "evaluated_challenge_solver",
)
REQUIRED_OUTCOMES = (
    "fourteen_domain_holdout_coverage",
    "nineteen_role_agent_path_coverage",
    "real_handlers_without_core_branches",
    "structured_normalizer_coverage",
    "truthful_negative_boundaries",
    "registry_count_truth",
)
DOMAIN_TEST_KEYS = (
    "handler_tests",
    "normalizer_tests",
    "agent_path_tests",
    "negative_tests",
)


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _mapping_rows(value: Any) -> list[dict[str, Any]]:
    return [dict(item) for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []


def manifest_node_ids(manifest: Mapping[str, Any]) -> tuple[str, ...]:
    nodes = [str(item) for item in manifest.get("global_contract_tests") or ()]
    for domain in _mapping_rows(manifest.get("domains")):
        for key in DOMAIN_TEST_KEYS:
            nodes.extend(str(item) for item in domain.get(key) or ())
    for role in _mapping_rows(manifest.get("role_surfaces")):
        node = str(role.get("agent_path_test") or "").strip()
        if node:
            nodes.append(node)
    return tuple(dict.fromkeys(item for item in nodes if item.strip()))


def matrix_results(
    manifest: Mapping[str, Any],
    cases: Sequence[Mapping[str, str]],
) -> dict[str, Any]:
    global_tests = [str(item) for item in manifest.get("global_contract_tests") or ()]
    domains: list[dict[str, Any]] = []
    for domain in _mapping_rows(manifest.get("domains")):
        grouped: dict[str, list[dict[str, str]]] = {}
        for key in DOMAIN_TEST_KEYS:
            grouped[key] = golden_results(
                cases,
                [str(item) for item in domain.get(key) or ()],
            )
        domain_tests = [item for values in grouped.values() for item in values]
        domains.append(
            {
                "domain_id": str(domain.get("domain_id") or ""),
                **grouped,
                "passed": bool(domain_tests)
                and all(item["status"] == "passed" for item in domain_tests),
            }
        )
    roles: list[dict[str, Any]] = []
    for role in _mapping_rows(manifest.get("role_surfaces")):
        node = str(role.get("agent_path_test") or "")
        result = golden_results(cases, [node]) if node else []
        roles.append(
            {
                "role_id": str(role.get("role_id") or ""),
                "domain_id": str(role.get("domain_id") or ""),
                "secondary_domain_ids": list(role.get("secondary_domain_ids") or ()),
                "agent_path_test": result,
                "passed": bool(result)
                and all(item["status"] == "passed" for item in result),
            }
        )
    return {
        "global_contract_tests": golden_results(cases, global_tests),
        "domains": domains,
        "roles": roles,
    }


def evaluate_g51b_gate(
    manifest: Mapping[str, Any],
    *,
    tests_run: Sequence[str],
    junit_counts: Mapping[str, int],
    matrix: Mapping[str, Any],
    returncode: int,
    commit: str,
    dirty: bool,
) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    if str(manifest.get("schema_version") or "") != MANIFEST_SCHEMA:
        failures.append({"kind": "manifest_schema_mismatch"})
    if str(manifest.get("mode") or "") != "offline_only":
        failures.append({"kind": "g51b_gate_must_be_offline_only"})
    expected_nodes = manifest_node_ids(manifest)
    if not expected_nodes or tuple(tests_run) != expected_nodes:
        failures.append(
            {
                "kind": "manifest_tests_mismatch",
                "expected": list(expected_nodes),
                "actual": list(tests_run),
            }
        )

    baseline = manifest.get("registry_baseline")
    baseline = dict(baseline) if isinstance(baseline, Mapping) else {}
    expected_baseline = {
        "pack_count",
        "pack_declared_capability_count",
        "registered_unique_capability_count",
        "resident_base_capability_count",
        "builtin_descriptor_count",
        "unclassified_pack_output_kind_count",
    }
    if not expected_baseline <= set(baseline):
        failures.append({"kind": "registry_baseline_missing"})
    elif int(baseline.get("unclassified_pack_output_kind_count") or 0) != 0:
        failures.append({"kind": "registry_unclassified_output_kinds"})

    raw_domains = _mapping_rows(manifest.get("domains"))
    domain_ids = tuple(str(item.get("domain_id") or "") for item in raw_domains)
    if domain_ids != REQUIRED_DOMAIN_IDS:
        failures.append(
            {
                "kind": "domain_coverage_mismatch",
                "expected": list(REQUIRED_DOMAIN_IDS),
                "actual": list(domain_ids),
            }
        )
    for domain in raw_domains:
        domain_id = str(domain.get("domain_id") or "")
        for key in (
            "pack_ids",
            "holdout_capability_ids",
            "known_boundary",
            *DOMAIN_TEST_KEYS,
        ):
            if not domain.get(key):
                failures.append(
                    {"kind": "domain_matrix_field_missing", "domain_id": domain_id, "field": key}
                )

    raw_roles = _mapping_rows(manifest.get("role_surfaces"))
    role_ids = tuple(str(item.get("role_id") or "") for item in raw_roles)
    if len(role_ids) != len(REQUIRED_ROLE_IDS) or set(role_ids) != set(REQUIRED_ROLE_IDS):
        failures.append(
            {
                "kind": "role_surface_coverage_mismatch",
                "expected": list(REQUIRED_ROLE_IDS),
                "actual": list(role_ids),
            }
        )
    if len(role_ids) != len(set(role_ids)):
        failures.append({"kind": "duplicate_role_surface"})

    covered_domains: set[str] = set()
    for role in raw_roles:
        role_id = str(role.get("role_id") or "")
        primary = str(role.get("domain_id") or "")
        if primary not in REQUIRED_DOMAIN_IDS:
            failures.append({"kind": "role_domain_invalid", "role_id": role_id, "domain_id": primary})
        else:
            covered_domains.add(primary)
        for secondary in role.get("secondary_domain_ids") or ():
            value = str(secondary)
            if value not in REQUIRED_DOMAIN_IDS:
                failures.append(
                    {"kind": "role_domain_invalid", "role_id": role_id, "domain_id": value}
                )
            else:
                covered_domains.add(value)
    missing_role_domains = sorted(set(REQUIRED_DOMAIN_IDS) - covered_domains)
    if missing_role_domains:
        failures.append(
            {"kind": "domain_without_role_surface", "domain_ids": missing_role_domains}
        )

    required_outcomes = tuple(str(item) for item in manifest.get("required_outcomes") or ())
    if not set(REQUIRED_OUTCOMES) <= set(required_outcomes):
        failures.append(
            {
                "kind": "required_outcomes_missing",
                "expected": list(REQUIRED_OUTCOMES),
                "actual": list(required_outcomes),
            }
        )

    global_results = list(matrix.get("global_contract_tests") or ())
    if not global_results or any(item.get("status") != "passed" for item in global_results):
        failures.append({"kind": "global_contract_tests_not_passed"})
    domain_results = list(matrix.get("domains") or ())
    result_domains = tuple(str(item.get("domain_id") or "") for item in domain_results)
    if result_domains != REQUIRED_DOMAIN_IDS:
        failures.append(
            {
                "kind": "domain_result_coverage_mismatch",
                "expected": list(REQUIRED_DOMAIN_IDS),
                "actual": list(result_domains),
            }
        )
    for domain in domain_results:
        domain_id = str(domain.get("domain_id") or "")
        if domain.get("passed") is not True:
            failures.append({"kind": "domain_holdout_not_passed", "domain_id": domain_id})
        for key in DOMAIN_TEST_KEYS:
            tests = list(domain.get(key) or ())
            if not tests or any(item.get("status") != "passed" for item in tests):
                failures.append(
                    {"kind": "domain_test_group_not_passed", "domain_id": domain_id, "field": key}
                )
    role_results = list(matrix.get("roles") or ())
    result_roles = tuple(str(item.get("role_id") or "") for item in role_results)
    if set(result_roles) != set(REQUIRED_ROLE_IDS):
        failures.append({"kind": "role_result_coverage_mismatch"})
    for role in role_results:
        if role.get("passed") is not True:
            failures.append(
                {"kind": "role_agent_path_not_passed", "role_id": str(role.get("role_id") or "")}
            )

    if not commit:
        failures.append({"kind": "source_commit_missing"})
    if dirty:
        failures.append({"kind": "source_worktree_dirty"})
    if returncode != 0 or int(junit_counts.get("failed") or 0) > 0:
        failures.append(
            {
                "kind": "g51b_pytest_failed",
                "returncode": returncode,
                "failed_count": int(junit_counts.get("failed") or 0),
            }
        )
    if int(junit_counts.get("skipped") or 0) > 0:
        failures.append(
            {
                "kind": "g51b_required_tests_skipped",
                "skipped_count": int(junit_counts.get("skipped") or 0),
            }
        )
    if int(junit_counts.get("passed") or 0) <= 0:
        failures.append({"kind": "g51b_no_passing_tests"})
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
        "registry_baseline": baseline,
        "global_contract_tests": global_results,
        "domains": domain_results,
        "roles": role_results,
        "failures": failures,
        "passed": not failures,
    }


def generate(manifest_path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    manifest = _load(manifest_path)
    tests = manifest_node_ids(manifest)
    start_commit, start_dirty = source_identity()
    command = [sys.executable, "-m", "pytest", *tests, "-q", "--tb=short"]
    with tempfile.TemporaryDirectory(prefix="runtime-v3-g51b-") as raw_dir:
        junit = Path(raw_dir) / "g51b-junit.xml"
        completed = subprocess.run(
            [*command, f"--junitxml={junit}"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=child_process_env(),
            timeout=1800,
        )
        cases, counts = parse_junit(junit)
    end_commit, end_dirty = source_identity()
    commit = end_commit if end_commit == start_commit else ""
    dirty = bool(start_dirty or end_dirty or start_commit != end_commit)
    matrix = matrix_results(manifest, cases)
    report = evaluate_g51b_gate(
        manifest,
        tests_run=tests,
        junit_counts=counts,
        matrix=matrix,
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
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="replace")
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
