"""Pure Runtime V3 post-run acceptance checks.

These helpers operate only on Runtime V3 acceptance documents and package
provenance. They intentionally contain no V2 closure-ledger or historical-run
knowledge.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any


def _rows(value: Any) -> list[dict[str, Any]]:
    return [dict(row) for row in value or () if isinstance(row, Mapping)]


def _relative_exists(path_text: str, *, root: Path) -> bool:
    if not path_text:
        return False
    path = Path(path_text)
    if not path.is_absolute():
        path = root / path
    return path.exists()


def evaluate_capability_floor(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    root: Path,
) -> dict[str, Any]:
    """Apply explicit count, recall and observation floors to one V3 oracle."""

    policy = baseline.get("policy") if isinstance(baseline.get("policy"), Mapping) else {}
    failures: list[dict[str, Any]] = []
    for row in _rows(baseline.get("comparisons")):
        if not bool(row.get("required", True)):
            continue
        oracle = str(row.get("oracle") or "")
        if oracle and not _relative_exists(oracle, root=root):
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
