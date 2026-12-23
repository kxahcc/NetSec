#!/usr/bin/env python3
"""Run the offline G5.5A capability-matrix and architecture-closure gate."""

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
    parse_junit,
    source_identity,
)


SCHEMA_VERSION = "netsec.runtime_v3_g55a_gate/1"
CLOSURE_SCHEMA = "netsec.runtime_v3_g55a_capability_closure/1"
BASELINE_SCHEMA = "netsec.runtime_v3_g51b_domain_holdout_manifest/1"
DEFAULT_CLOSURE = Path("tests/fixtures/runtime-v3/g55a-capability-closure.json")
DEFAULT_BASELINE = Path("tests/fixtures/runtime-v3/g51b-domain-holdouts.json")
MATRIX_DOC = Path("docs/runtime-v3-contracts/28-unified-capability-matrix.md")

ALLOWED_STATUSES = frozenset(
    {
        "implemented",
        "implemented_bounded",
        "implemented_read_only",
        "implemented_operator_registry",
        "implemented_generic",
        "partial",
    }
)
ALLOWED_SURFACE_OWNERS = frozenset({"runtime_v3"})
ALLOWED_BOUNDARY_OWNERS = frozenset(
    {"G5.4B", "post_R5_extension", "environment_preflight"}
)
IMPLEMENTED_DISPOSITIONS = frozenset(
    {"implemented_surface", "implemented_with_external_boundary"}
)
PARTIAL_DISPOSITION = "owned_partial_surface"
REGISTRY_TRUTH = {
    "pack_count": 47,
    "pack_declared_capability_count": 110,
    "registered_unique_capability_count": 114,
    "resident_base_capability_count": 16,
    "builtin_descriptor_count": 17,
}

REQUIRED_TESTS = (
    "tests/unit/test_runtime_v3_g55a_capability_closure.py",
    "tests/unit/test_runtime_v3_architecture_contract.py",
    "tests/unit/test_runtime_v3_legacy_removal.py",
    "tests/unit/test_runtime_v3_capability_packs.py",
    "tests/unit/test_runtime_v3_domain_agents.py",
    "tests/unit/test_runtime_v3_r5_g51b_domain_holdouts.py",
    "tests/unit/test_runtime_v3_g51b_gate.py",
    "tests/guard",
)


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _rooted(path: Path) -> Path:
    return path if path.is_absolute() else ROOT / path


def _rows(value: Any) -> list[dict[str, Any]]:
    return [dict(item) for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []


def child_process_env() -> dict[str, str]:
    """Force UTF-8 between gate and pytest even on a GBK Windows console."""

    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def validate_closure_manifest(
    closure: Mapping[str, Any],
    baseline: Mapping[str, Any],
) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    if str(closure.get("schema_version") or "") != CLOSURE_SCHEMA:
        failures.append({"kind": "closure_schema_mismatch"})
    if str(baseline.get("schema_version") or "") != BASELINE_SCHEMA:
        failures.append({"kind": "baseline_schema_mismatch"})

    closure_baseline = closure.get("registry_baseline")
    baseline_registry = baseline.get("registry_baseline")
    closure_baseline = dict(closure_baseline) if isinstance(closure_baseline, Mapping) else {}
    baseline_registry = dict(baseline_registry) if isinstance(baseline_registry, Mapping) else {}
    for key, expected in REGISTRY_TRUTH.items():
        if int(closure_baseline.get(key) or 0) != expected:
            failures.append(
                {
                    "kind": "registry_truth_mismatch",
                    "key": key,
                    "expected": expected,
                    "actual": closure_baseline.get(key),
                }
            )
        if int(baseline_registry.get(key) or 0) != expected:
            failures.append(
                {
                    "kind": "baseline_registry_truth_mismatch",
                    "key": key,
                    "expected": expected,
                    "actual": baseline_registry.get(key),
                }
            )

    baseline_rows = {
        str(item.get("domain_id") or ""): item
        for item in _rows(baseline.get("domains"))
        if str(item.get("domain_id") or "")
    }
    closure_rows = _rows(closure.get("domains"))
    closure_ids = [str(item.get("domain_id") or "") for item in closure_rows]
    if len(closure_ids) != len(set(closure_ids)):
        failures.append({"kind": "duplicate_closure_domain"})
    if set(closure_ids) != set(baseline_rows):
        failures.append(
            {
                "kind": "domain_coverage_mismatch",
                "missing": sorted(set(baseline_rows) - set(closure_ids)),
                "unexpected": sorted(set(closure_ids) - set(baseline_rows)),
            }
        )
    matrix_text = (ROOT / MATRIX_DOC).read_text(encoding="utf-8") if (ROOT / MATRIX_DOC).is_file() else ""

    for row in closure_rows:
        domain_id = str(row.get("domain_id") or "")
        status = str(row.get("status") or "")
        disposition = str(row.get("disposition") or "")
        surface_owner = str(row.get("surface_owner") or "")
        boundary_owners = tuple(str(item) for item in row.get("boundary_owners") or ())
        matrix_rows = tuple(str(item) for item in row.get("matrix_rows") or ())
        known_boundary = str(row.get("known_boundary") or "").strip()
        scope_claim = str(row.get("r5_scope_claim") or "").strip()
        evidence_refs = tuple(str(item) for item in row.get("evidence_refs") or ())
        baseline_row = baseline_rows.get(domain_id, {})

        if status not in ALLOWED_STATUSES:
            failures.append(
                {"kind": "invalid_domain_status", "domain_id": domain_id, "status": status}
            )
        if surface_owner not in ALLOWED_SURFACE_OWNERS:
            failures.append(
                {
                    "kind": "invalid_surface_owner",
                    "domain_id": domain_id,
                    "owner": surface_owner,
                }
            )
        if not matrix_rows:
            failures.append({"kind": "matrix_rows_missing", "domain_id": domain_id})
        if not scope_claim:
            failures.append({"kind": "scope_claim_missing", "domain_id": domain_id})
        if not known_boundary:
            failures.append({"kind": "known_boundary_missing", "domain_id": domain_id})
        elif known_boundary != str(baseline_row.get("known_boundary") or "").strip():
            failures.append({"kind": "known_boundary_mismatch", "domain_id": domain_id})
        if not evidence_refs:
            failures.append({"kind": "evidence_refs_missing", "domain_id": domain_id})
        for ref in evidence_refs:
            candidate = (ROOT / ref).resolve()
            try:
                candidate.relative_to(ROOT.resolve())
            except ValueError:
                failures.append(
                    {"kind": "evidence_ref_escapes_repository", "domain_id": domain_id, "ref": ref}
                )
                continue
            if not candidate.is_file():
                failures.append(
                    {"kind": "evidence_ref_missing", "domain_id": domain_id, "ref": ref}
                )
        for label in matrix_rows:
            if f"| {label} |" not in matrix_text:
                failures.append(
                    {"kind": "matrix_row_missing_in_document", "domain_id": domain_id, "row": label}
                )

        unknown_owners = sorted(set(boundary_owners) - ALLOWED_BOUNDARY_OWNERS)
        if unknown_owners:
            failures.append(
                {
                    "kind": "unknown_boundary_owner",
                    "domain_id": domain_id,
                    "owners": unknown_owners,
                }
            )
        if status == "partial":
            if disposition != PARTIAL_DISPOSITION:
                failures.append(
                    {
                        "kind": "partial_disposition_invalid",
                        "domain_id": domain_id,
                        "disposition": disposition,
                    }
                )
            if not boundary_owners:
                failures.append(
                    {"kind": "partial_boundary_owner_missing", "domain_id": domain_id}
                )
        elif disposition not in IMPLEMENTED_DISPOSITIONS:
            failures.append(
                {
                    "kind": "implemented_disposition_invalid",
                    "domain_id": domain_id,
                    "disposition": disposition,
                }
            )
        if disposition == "implemented_with_external_boundary" and not boundary_owners:
            failures.append(
                {"kind": "external_boundary_owner_missing", "domain_id": domain_id}
            )
        if "unowned" in known_boundary.casefold():
            failures.append({"kind": "unowned_boundary_text", "domain_id": domain_id})

    return {
        "passed": not failures,
        "domain_count": len(closure_rows),
        "partial_domains": sorted(
            str(item.get("domain_id") or "")
            for item in closure_rows
            if item.get("status") == "partial"
        ),
        "failures": failures,
    }


def evaluate_g55a_gate(
    *,
    closure: Mapping[str, Any],
    baseline: Mapping[str, Any],
    tests_run: Sequence[str],
    junit_counts: Mapping[str, int],
    returncode: int,
    commit: str,
    dirty: bool,
) -> dict[str, Any]:
    validation = validate_closure_manifest(closure, baseline)
    failures = list(validation["failures"])
    if tuple(tests_run) != REQUIRED_TESTS:
        failures.append({"kind": "required_tests_mismatch"})
    if not commit:
        failures.append({"kind": "source_commit_missing"})
    if dirty:
        failures.append({"kind": "source_worktree_dirty"})
    if returncode != 0 or int(junit_counts.get("failed") or 0) > 0:
        failures.append(
            {
                "kind": "g55a_pytest_failed",
                "returncode": returncode,
                "failed_count": int(junit_counts.get("failed") or 0),
            }
        )
    if int(junit_counts.get("skipped") or 0) > 0:
        failures.append(
            {
                "kind": "g55a_required_tests_skipped",
                "skipped_count": int(junit_counts.get("skipped") or 0),
            }
        )
    if int(junit_counts.get("passed") or 0) <= 0:
        failures.append({"kind": "g55a_no_passing_tests"})
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "offline_only",
        "commit": commit,
        "dirty": dirty,
        "closure_validation": validation,
        "tests": list(tests_run),
        "pytest": {
            "returncode": returncode,
            "passed_count": int(junit_counts.get("passed") or 0),
            "failed_count": int(junit_counts.get("failed") or 0),
            "skipped_count": int(junit_counts.get("skipped") or 0),
        },
        "failures": failures,
        "passed": not failures,
    }


def generate(
    closure_path: Path = DEFAULT_CLOSURE,
    baseline_path: Path = DEFAULT_BASELINE,
) -> dict[str, Any]:
    closure = _load(_rooted(closure_path))
    baseline = _load(_rooted(baseline_path))
    start_commit, start_dirty = source_identity()
    command = [sys.executable, "-m", "pytest", *REQUIRED_TESTS, "-q", "--tb=short"]
    with tempfile.TemporaryDirectory(prefix="runtime-v3-g55a-") as raw_dir:
        junit = Path(raw_dir) / "g55a-junit.xml"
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
        _cases, counts = parse_junit(junit)
    end_commit, end_dirty = source_identity()
    commit = end_commit if end_commit == start_commit else ""
    dirty = bool(start_dirty or end_dirty or start_commit != end_commit)
    report = evaluate_g55a_gate(
        closure=closure,
        baseline=baseline,
        tests_run=REQUIRED_TESTS,
        junit_counts=counts,
        returncode=completed.returncode,
        commit=commit,
        dirty=dirty,
    )
    report["closure_manifest"] = str(closure_path)
    report["baseline_manifest"] = str(baseline_path)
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
    parser.add_argument("--closure", type=Path, default=DEFAULT_CLOSURE)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = generate(args.closure, args.baseline)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
