#!/usr/bin/env python3
"""Fail-closed admission gate for a live acceptance run.

This gate combines four independent questions:

* every deterministic closure row is actually closed;
* the candidate preserves the historical capability floor;
* state/behavior replay and the acceptance scorecard pass;
* a live-run request can name the exact clean build being admitted.

Historical empirical debt is allowed to remain ``empirical_pending`` because a
target run is the only valid way to resolve it. Open design, implementation or
contract-replay work is never waived by an empirical-pending row.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from capability_maturity_gate import evaluate_maturity_gate
from holdout_gate import TESTS as REQUIRED_HOLDOUT_TESTS
from release_regression_gate import evaluate_regression_gate_report
from runtime_ownership_audit import (
    DEFAULT_MANIFEST as DEFAULT_RUNTIME_OWNERSHIP_MANIFEST,
    evaluate_runtime_ownership,
)


SCHEMA_VERSION = "netsec.release_gate/1"
LEDGER_SCHEMA = "netsec.release_closure_ledger/1"
BASELINE_SCHEMA = "netsec.release_capability_baseline/1"
DEFAULT_RUNTIME_BASELINE = Path("tests/fixtures/runtime-v3/metrics-baseline.json")
DEFAULT_REQUIREMENTS = Path("docs/runtime-v3-contracts/requirement-ledger.json")
DEFAULT_HOLDOUT_REPORT = Path("artifacts/release-holdout-gate.json")
DEFAULT_REGRESSION_REPORT = Path("artifacts/release-regression-gate.json")
DEFAULT_REGRESSION_BASELINE = Path("docs/gates/release-regression-baseline.json")
HOLDOUT_SCHEMA = "netsec.holdout_gate/1"
REGRESSION_SCHEMA = "netsec.release_regression_gate/1"
REQUIREMENT_SCHEMA = "netsec.runtime_v3_requirement_ledger/1"
VERIFICATION_SCOPES = frozenset({"kernel", "adapter", "product", "live"})
ALLOWED_STATUSES = frozenset(
    {
        "open_design",
        "open_implementation",
        "fixed_awaiting_replay",
        "closed_by_replay",
        "empirical_pending",
        "deferred_with_operator_reason",
    }
)
DEFAULT_BLOCKING_STATUSES = frozenset(
    {
        "open_design",
        "open_implementation",
        "fixed_awaiting_replay",
        "deferred_with_operator_reason",
    }
)
REQUIRED_ENTRY_FIELDS = (
    "id",
    "title",
    "category",
    "invariant",
    "root_mechanism",
    "evidence_runs",
    "fix_commit",
    "fail_first_tests",
    "replay_evidence",
    "capability_impact",
    "status",
    "owner",
    "notes",
)


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _rows(value: Any) -> list[dict[str, Any]]:
    return [dict(row) for row in value or () if isinstance(row, Mapping)]


def _items(value: Any) -> list[str]:
    if isinstance(value, (str, bytes)):
        value = (value,)
    return [str(item) for item in value or () if str(item).strip()]


def _relative_exists(path_text: str, *, root: Path) -> bool:
    if not path_text:
        return False
    path = Path(path_text)
    if not path.is_absolute():
        path = root / path
    return path.exists()


def _test_reference_exists(reference: str, *, root: Path) -> bool:
    """Require a fail-first pytest file and, when present, its named test node."""

    parts = str(reference or "").split("::")
    path_text = parts[0].strip()
    if not path_text or not _relative_exists(path_text, root=root):
        return False
    if len(parts) == 1:
        return True
    test_name = parts[-1].split("[", 1)[0].strip()
    if not test_name:
        return False
    path = Path(path_text)
    if not path.is_absolute():
        path = root / path
    try:
        source = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return False
    return bool(re.search(rf"\bdef\s+{re.escape(test_name)}\s*\(", source))


def _retired_test_prefixes(ledger: Mapping[str, Any]) -> tuple[str, ...]:
    prefixes: list[str] = []
    for raw in ledger.get("retired_components") or ():
        if not isinstance(raw, Mapping):
            continue
        prefixes.extend(
            str(item).strip()
            for item in raw.get("retired_test_prefixes") or ()
            if str(item).strip()
        )
    return tuple(prefixes)


def _validate_retired_components(
    ledger: Mapping[str, Any],
    *,
    root: Path,
) -> list[str]:
    errors: list[str] = []
    for index, raw in enumerate(ledger.get("retired_components") or ()):
        if not isinstance(raw, Mapping):
            errors.append(f"invalid_retired_component:{index}")
            continue
        component_id = str(raw.get("id") or "").strip()
        if not component_id:
            errors.append(f"retired_component_missing_id:{index}")
        removed = _items(raw.get("removed_source_paths"))
        replacements = _items(raw.get("replacement_tests"))
        if not removed:
            errors.append(f"retired_component_without_removed_paths:{component_id}")
        if not replacements:
            errors.append(f"retired_component_without_replacements:{component_id}")
        for path_text in removed:
            if _relative_exists(path_text, root=root):
                errors.append(
                    f"retired_source_still_exists:{component_id}:{path_text}"
                )
        for reference in replacements:
            if not _test_reference_exists(reference, root=root):
                errors.append(
                    f"missing_retired_component_replacement:{component_id}:{reference}"
                )
    return errors


def evaluate_closure_ledger(
    ledger: Mapping[str, Any],
    *,
    root: Path,
    blocking_statuses: Iterable[str] = DEFAULT_BLOCKING_STATUSES,
) -> dict[str, Any]:
    """Validate ledger shape and return every blocking closure row."""

    errors: list[str] = []
    if str(ledger.get("schema_version") or "") != LEDGER_SCHEMA:
        errors.append("ledger_schema_mismatch")
    errors.extend(_validate_retired_components(ledger, root=root))
    retired_prefixes = _retired_test_prefixes(ledger)
    policy = (
        ledger.get("release_policy")
        if isinstance(ledger.get("release_policy"), Mapping)
        else {}
    )
    declared_blocking = set(_items(policy.get("blocking_statuses")))
    if declared_blocking != set(DEFAULT_BLOCKING_STATUSES):
        errors.append("blocking_status_policy_changed")
    if set(_items(policy.get("nonblocking_statuses"))) != {"empirical_pending"}:
        errors.append("nonblocking_status_policy_changed")
    if set(_items(policy.get("closed_statuses"))) != {"closed_by_replay"}:
        errors.append("closed_status_policy_changed")
    expected_policy = {
        "live_run_requires_no_blocking_entries": True,
        "live_run_requires_capability_floor": False,
        "live_run_requires_replay_invariants": True,
        "live_run_requires_behavior_strict": False,
        "live_run_requires_passing_scorecard": False,
        "live_run_requires_exact_build_provenance": True,
        "post_run_requires_capability_floor": True,
        "post_run_requires_replay_invariants": True,
        "post_run_requires_behavior_strict": True,
        "post_run_requires_passing_scorecard": True,
        "live_run_requires_full_regression": True,
        "live_run_requires_anti_overfit_gate": True,
        "post_run_requires_full_regression": True,
        "post_run_requires_anti_overfit_gate": True,
    }
    for policy_field, expected in expected_policy.items():
        if policy.get(policy_field) is not expected:
            errors.append(f"release_policy_changed:{policy_field}")
    entries = _rows(ledger.get("entries"))
    if not entries:
        errors.append("ledger_entries_empty")
    blocking = set(str(item) for item in blocking_statuses)
    seen: set[str] = set()
    blockers: list[dict[str, Any]] = []
    invalid: list[dict[str, Any]] = []
    for index, row in enumerate(entries):
        missing = [field for field in REQUIRED_ENTRY_FIELDS if field not in row]
        entry_id = str(row.get("id") or "").strip()
        status = str(row.get("status") or "").strip()
        row_errors: list[str] = []
        if missing:
            row_errors.append("missing_fields:" + ",".join(missing))
        if not entry_id:
            row_errors.append("missing_id")
        elif entry_id in seen:
            row_errors.append("duplicate_id")
        seen.add(entry_id)
        if status not in ALLOWED_STATUSES:
            row_errors.append("invalid_status")
        if status == "closed_by_replay":
            if not str(row.get("fix_commit") or "").strip():
                row_errors.append("closed_without_fix_commit")
            if not _items(row.get("fail_first_tests")):
                row_errors.append("closed_without_fail_first_test")
            if not _items(row.get("replay_evidence")):
                row_errors.append("closed_without_replay_evidence")
            for evidence in _items(row.get("replay_evidence")):
                if not _relative_exists(evidence, root=root):
                    if not any(
                        evidence.startswith(prefix)
                        for prefix in retired_prefixes
                    ):
                        row_errors.append(f"missing_replay_evidence:{evidence}")
        for reference in _items(row.get("fail_first_tests")):
            if not _test_reference_exists(reference, root=root):
                if not any(
                    reference.startswith(prefix)
                    for prefix in retired_prefixes
                ):
                    row_errors.append(f"missing_fail_first_test:{reference}")
        if status == "fixed_awaiting_replay":
            if not str(row.get("fix_commit") or "").strip():
                row_errors.append("fixed_without_commit")
            if not _items(row.get("fail_first_tests")):
                row_errors.append("fixed_without_fail_first_test")
        if status == "empirical_pending" and not _items(row.get("evidence_runs")):
            row_errors.append("empirical_pending_without_target_evidence_reference")
        if row_errors:
            invalid.append({"index": index, "id": entry_id, "errors": row_errors})
        if status in blocking:
            blockers.append(
                {
                    "id": entry_id,
                    "status": status,
                    "category": str(row.get("category") or ""),
                    "title": str(row.get("title") or ""),
                    "owner": str(row.get("owner") or ""),
                }
            )
    return {
        "schema_version": "netsec.release_closure_audit/1",
        "passed": not errors and not invalid,
        "errors": errors,
        "invalid_entries": invalid,
        "entry_count": len(entries),
        "status_counts": {
            status: sum(1 for row in entries if str(row.get("status") or "") == status)
            for status in sorted(ALLOWED_STATUSES)
        },
        "blocking_entries": blockers,
        "blocking_count": len(blockers),
    }


def evaluate_requirement_ledger(
    requirements: Mapping[str, Any] | None,
    *,
    root: Path,
) -> dict[str, Any]:
    """Verify that design requirements cannot be closed by the wrong test scope."""

    if not isinstance(requirements, Mapping):
        return {
            "passed": False,
            "errors": ["requirement_ledger_missing"],
            "blocking_requirements": [],
        }
    errors: list[str] = []
    if str(requirements.get("schema_version") or "") != REQUIREMENT_SCHEMA:
        errors.append("requirement_schema_mismatch")
    phase_status = str(requirements.get("phase_status") or "")
    if phase_status not in {"blocked", "passed"}:
        errors.append("requirement_phase_status_invalid")
    rows = _rows(requirements.get("requirements"))
    if not rows:
        errors.append("requirement_rows_empty")
    seen: set[str] = set()
    blockers: list[str] = []
    for row in rows:
        requirement_id = str(row.get("requirement_id") or "").strip()
        status = str(row.get("status") or "").strip()
        scope = str(row.get("verification_scope") or "").strip()
        if not requirement_id:
            errors.append("requirement_id_missing")
        elif requirement_id in seen:
            errors.append(f"requirement_id_duplicate:{requirement_id}")
        seen.add(requirement_id)
        if status != "verified" and bool(row.get("blocking")):
            blockers.append(requirement_id)
        if scope not in VERIFICATION_SCOPES:
            errors.append(f"verification_scope_invalid:{requirement_id}")
        if (
            bool(row.get("blocking"))
            and str(row.get("phase") or "").startswith("8")
            and scope not in {"product", "live"}
        ):
            errors.append(
                f"phase8_blocker_requires_product_or_live:{requirement_id}"
            )
        for test_path in _items(row.get("tests")):
            if not _test_reference_exists(test_path, root=root):
                errors.append(f"requirement_test_missing:{requirement_id}:{test_path}")
        for evidence in _items(row.get("evidence")):
            if not _relative_exists(evidence, root=root):
                errors.append(
                    f"requirement_evidence_missing:{requirement_id}:{evidence}"
                )
        if status == "verified" and not _items(row.get("tests")):
            errors.append(f"verified_requirement_without_test:{requirement_id}")
    phase_blockers = _items(requirements.get("phase_blockers"))
    if phase_status == "passed" and (blockers or phase_blockers):
        errors.append("phase_passed_with_unresolved_blockers")
    return {
        "schema_version": "netsec.runtime_v3_requirement_audit/1",
        "passed": not errors,
        "errors": errors,
        "requirement_count": len(rows),
        "blocking_requirements": blockers,
        "scope_counts": {
            scope: sum(
                1 for row in rows if str(row.get("verification_scope") or "") == scope
            )
            for scope in sorted(VERIFICATION_SCOPES)
        },
    }


def evaluate_capability_floor(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    root: Path,
) -> dict[str, Any]:
    """Apply explicit count, recall and observation floors to one oracle."""

    policy = baseline.get("policy") if isinstance(baseline.get("policy"), Mapping) else {}
    failures: list[dict[str, Any]] = []
    comparisons = _rows(baseline.get("comparisons"))
    for row in comparisons:
        if not bool(row.get("required", True)):
            continue
        oracle = str(row.get("oracle") or "")
        if not _relative_exists(oracle, root=root):
            failures.append({"kind": "baseline_missing", "path": oracle})

    checks = (
        ("unique_confirmed_count", "confirmed_findings_floor", "confirmed_findings_below_floor"),
        ("core_recall", "core_recall_floor", "core_recall_below_floor"),
        ("extended_recall", "extended_recall_floor", "extended_recall_below_floor"),
        ("evidence_bound_ratio", "evidence_bound_ratio_floor", "evidence_binding_below_floor"),
    )
    for candidate_field, policy_field, failure_kind in checks:
        floor = float(policy.get(policy_field) or 0)
        actual = float(candidate.get(candidate_field) or 0)
        if actual + 1e-9 < floor:
            failures.append(
                {"kind": failure_kind, "baseline": floor, "candidate": actual}
            )

    ceilings = (
        (
            "duplicate_confirmed_count",
            "duplicate_confirmed_count_ceiling",
            "duplicate_findings_above_ceiling",
        ),
        (
            "surface_observation_misclassified",
            "surface_observation_misclassified_ceiling",
            "surface_misclassification_above_ceiling",
        ),
    )
    for candidate_field, policy_field, failure_kind in ceilings:
        ceiling = int(policy.get(policy_field) or 0)
        actual = int(candidate.get(candidate_field) or 0)
        if actual > ceiling:
            failures.append(
                {"kind": failure_kind, "baseline": ceiling, "candidate": actual}
            )

    floor_capabilities = baseline.get("floor_capabilities")
    floor_capabilities = (
        floor_capabilities if isinstance(floor_capabilities, Mapping) else {}
    )
    for section in ("core", "extended"):
        candidate_rows = {
            str(row.get("id") or ""): row for row in _rows(candidate.get(section))
        }
        for required in _rows(floor_capabilities.get(section)):
            capability_id = str(required.get("id") or "")
            actual = candidate_rows.get(capability_id)
            if actual is None or str(actual.get("status") or "").lower() != "hit":
                failures.append(
                    {
                        "kind": "floor_capability_missing",
                        "section": section,
                        "capability_id": capability_id,
                    }
                )
    return {
        "schema_version": "netsec.release_capability_floor/1",
        "passed": not failures,
        "failures": failures,
    }


def _git_head(root: Path) -> str:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        if completed.returncode == 0:
            return completed.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    # Exact packages intentionally contain no .git directory. Their embedded
    # manifest is the authoritative source identity for same-package tests.
    manifest_path = root / "NETSEC_PACKAGE_MANIFEST.json"
    try:
        manifest = _load(manifest_path)
    except (OSError, ValueError, TypeError):
        return ""
    source = manifest.get("source")
    return str(source.get("commit") or "").strip() if isinstance(source, Mapping) else ""


def evaluate_provenance(
    provenance: Mapping[str, Any] | None,
    *,
    expected_commit: str,
) -> dict[str, Any]:
    """Require a clean exact package identity for live admission."""

    if not isinstance(provenance, Mapping):
        return {
            "passed": False,
            "failures": [{"kind": "provenance_missing"}],
        }
    package_manifest = provenance.get("manifest")
    package_manifest = (
        package_manifest if isinstance(package_manifest, Mapping) else {}
    )
    source = package_manifest.get("source")
    source = source if isinstance(source, Mapping) else {}
    normalized = {
        **dict(provenance),
        "commit": str(
            provenance.get("commit") or source.get("commit") or ""
        ).strip(),
        "dirty": provenance.get("dirty", source.get("dirty")),
        "package_name": str(
            provenance.get("package_name")
            or package_manifest.get("package_name")
            or ""
        ).strip(),
        "package_sha256": str(
            provenance.get("package_sha256")
            or provenance.get("archive_sha256")
            or ""
        ).strip(),
    }
    failures: list[dict[str, Any]] = []
    if not normalized["commit"]:
        failures.append({"kind": "commit_missing"})
    elif expected_commit and normalized["commit"] != expected_commit:
        failures.append(
            {
                "kind": "commit_mismatch",
                "expected": expected_commit,
                "actual": normalized["commit"],
            }
        )
    if normalized.get("dirty") is not False:
        failures.append({"kind": "worktree_not_clean"})
    for field in ("package_name", "package_sha256"):
        if not normalized.get(field):
            failures.append({"kind": f"{field}_missing"})
    package_sha = str(normalized.get("package_sha256") or "").strip().lower()
    if package_sha and (
        len(package_sha) != 64
        or any(character not in "0123456789abcdef" for character in package_sha)
    ):
        failures.append({"kind": "package_sha256_invalid"})
    return {
        "passed": not failures,
        "failures": failures,
        "normalized": normalized,
    }


def evaluate_holdout(
    holdout: Mapping[str, Any] | None,
    *,
    expected_commit: str,
) -> dict[str, Any]:
    """Require a clean, passing non-benchmark/anti-overfit test bundle."""

    if not isinstance(holdout, Mapping):
        return {"passed": False, "failures": [{"kind": "holdout_report_missing"}]}
    failures: list[dict[str, Any]] = []
    if str(holdout.get("schema_version") or "") != HOLDOUT_SCHEMA:
        failures.append({"kind": "holdout_schema_mismatch"})
    if holdout.get("passed") is not True:
        failures.append({"kind": "holdout_tests_failed"})
    if holdout.get("returncode") != 0:
        failures.append({"kind": "holdout_returncode_not_zero"})
    if holdout.get("dirty") is not False:
        failures.append({"kind": "holdout_source_not_clean"})
    reported_tests = holdout.get("tests")
    normalized_tests = (
        tuple(str(item).replace("\\", "/") for item in reported_tests)
        if isinstance(reported_tests, (list, tuple))
        else ()
    )
    required_tests = tuple(str(item).replace("\\", "/") for item in REQUIRED_HOLDOUT_TESTS)
    if normalized_tests != required_tests:
        failures.append(
            {
                "kind": "holdout_test_suite_mismatch",
                "required_count": len(required_tests),
                "reported_count": len(normalized_tests),
            }
        )
    commit = str(holdout.get("commit") or "").strip()
    if not commit:
        failures.append({"kind": "holdout_commit_missing"})
    elif expected_commit and commit != expected_commit:
        failures.append(
            {
                "kind": "holdout_commit_mismatch",
                "expected": expected_commit,
                "actual": commit,
            }
        )
    return {"passed": not failures, "failures": failures}


def evaluate_release_gate(
    *,
    ledger: Mapping[str, Any],
    requirements: Mapping[str, Any] | None,
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any] | None,
    maturity: Mapping[str, Any] | None,
    runtime_ownership: Mapping[str, Any],
    root: Path = Path("."),
    provenance: Mapping[str, Any] | None = None,
    holdout: Mapping[str, Any] | None = None,
    regression: Mapping[str, Any] | None = None,
    regression_baseline: Mapping[str, Any] | None = None,
    admit_live_run: bool = False,
    accept_release: bool = False,
) -> dict[str, Any]:
    """Return a fail-closed release decision from already loaded evidence."""

    ledger_audit = evaluate_closure_ledger(ledger, root=root)
    requirement_audit = evaluate_requirement_ledger(requirements, root=root)
    mode = "post_run" if accept_release else "pre_run"
    capability_floor = (
        evaluate_capability_floor(baseline, candidate or {}, root=root)
        if mode == "post_run"
        else {
            "schema_version": "netsec.release_capability_floor/1",
            "passed": True,
            "failures": [],
            "deferred_to": "post_run",
        }
    )
    provenance_audit = (
        evaluate_provenance(provenance, expected_commit=_git_head(root))
        if admit_live_run or accept_release
        else {"passed": True, "failures": [], "not_required": True}
    )
    holdout_audit = (
        evaluate_holdout(holdout, expected_commit=_git_head(root))
        if admit_live_run or accept_release
        else {"passed": True, "failures": [], "not_required": True}
    )
    regression_audit = (
        evaluate_regression_gate_report(
            regression,
            baseline=regression_baseline or {},
            expected_commit=_git_head(root),
        )
        if admit_live_run or accept_release
        else {"passed": True, "failures": [], "not_required": True}
    )
    checks = {
        "closure_ledger_valid": bool(ledger_audit.get("passed")),
        "no_blocking_closure_entries": int(ledger_audit.get("blocking_count") or 0)
        == 0,
        "requirement_ledger_valid": bool(requirement_audit.get("passed")),
        "runtime_ownership": bool(runtime_ownership.get("passed")),
        "exact_build_provenance": bool(provenance_audit.get("passed")),
        "holdout_gate": bool(holdout_audit.get("passed")),
        "full_regression_gate": bool(regression_audit.get("passed")),
    }
    if mode == "post_run":
        checks["capability_floor"] = bool(capability_floor.get("passed"))
        checks["maturity_gate"] = bool((maturity or {}).get("passed"))
    passed = all(checks.values())
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "passed": passed,
        "contracts_ready": all(
            value
            for key, value in checks.items()
            if key != "exact_build_provenance"
        ),
        "live_run_authorized": bool(passed and admit_live_run and mode == "pre_run"),
        "release_accepted": bool(passed and mode == "post_run"),
        "checks": checks,
        "closure_ledger": ledger_audit,
        "requirement_ledger": requirement_audit,
        "capability_floor": capability_floor,
        "runtime_ownership": dict(runtime_ownership),
        "maturity_gate": dict(maturity or {}),
        "provenance": provenance_audit,
        "holdout": holdout_audit,
        "regression": regression_audit,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--requirements", type=Path, default=DEFAULT_REQUIREMENTS)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--scorecard", type=Path)
    parser.add_argument("--provenance", type=Path)
    parser.add_argument("--runtime-baseline", type=Path, default=DEFAULT_RUNTIME_BASELINE)
    parser.add_argument("--holdout-report", type=Path, default=DEFAULT_HOLDOUT_REPORT)
    parser.add_argument("--regression-report", type=Path, default=DEFAULT_REGRESSION_REPORT)
    parser.add_argument(
        "--regression-baseline",
        type=Path,
        default=DEFAULT_REGRESSION_BASELINE,
    )
    parser.add_argument(
        "--runtime-ownership",
        type=Path,
        default=DEFAULT_RUNTIME_OWNERSHIP_MANIFEST,
    )
    parser.add_argument(
        "--mode",
        choices=("pre-run", "post-run"),
        default="pre-run",
    )
    parser.add_argument("--admit-live-run", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)

    if args.mode == "post-run" and not (
        args.candidate and args.replay and args.scorecard
    ):
        parser.error("post-run mode requires --candidate, --replay and --scorecard")
    if args.admit_live_run and args.mode != "pre-run":
        parser.error("--admit-live-run is only valid in pre-run mode")

    ledger = _load(args.ledger)
    baseline = _load(args.baseline)
    if str(baseline.get("schema_version") or "") != BASELINE_SCHEMA:
        raise SystemExit("baseline_schema_mismatch")
    comparison_paths = tuple(
        Path(str(row.get("oracle") or ""))
        for row in _rows(baseline.get("comparisons"))
        if bool(row.get("required", True)) and str(row.get("oracle") or "")
    )
    maturity = (
        evaluate_maturity_gate(
            args.candidate,
            args.replay,
            args.scorecard,
            baselines=comparison_paths,
            runtime_baseline=args.runtime_baseline,
        )
        if args.mode == "post-run"
        else {"passed": False, "deferred_to": "post_run"}
    )
    runtime_ownership = evaluate_runtime_ownership(
        _load(args.runtime_ownership),
        root=Path.cwd(),
    )
    provenance = _load(args.provenance) if args.provenance else None
    holdout = (
        _load(args.holdout_report)
        if args.holdout_report and args.holdout_report.exists()
        else None
    )
    regression = (
        _load(args.regression_report)
        if args.regression_report and args.regression_report.exists()
        else None
    )
    regression_baseline = (
        _load(args.regression_baseline)
        if args.regression_baseline and args.regression_baseline.exists()
        else None
    )
    report = evaluate_release_gate(
        ledger=ledger,
        requirements=(
            _load(args.requirements) if args.requirements.exists() else None
        ),
        baseline=baseline,
        candidate=_load(args.candidate) if args.candidate else None,
        maturity=maturity,
        runtime_ownership=runtime_ownership,
        root=Path.cwd(),
        provenance=provenance,
        holdout=holdout,
        regression=regression,
        regression_baseline=regression_baseline,
        admit_live_run=args.admit_live_run,
        accept_release=args.mode == "post-run",
    )
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
