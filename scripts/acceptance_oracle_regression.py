#!/usr/bin/env python3
"""Compare two external acceptance-oracle snapshots without model calls.

The oracle is evaluation-only and never enters an Agent prompt.  This gate
turns a historical capability baseline into a deterministic regression check:
every previously hit capability must still be hit, result counts may not fall,
and evidence/duplicate quality may not deteriorate.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "netsec.acceptance_oracle_regression/1"


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _rows(value: Any) -> list[Mapping[str, Any]]:
    return [row for row in value or () if isinstance(row, Mapping)]


def compare_oracles(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
) -> dict[str, Any]:
    """Return a fail-closed capability regression reading."""

    failures: list[dict[str, Any]] = []

    def keyed(rows: Any) -> dict[str, Mapping[str, Any]]:
        return {
            str(row.get("id") or ""): row
            for row in _rows(rows)
            if str(row.get("id") or "").strip()
        }

    for section in ("core", "extended"):
        baseline_rows = keyed(baseline.get(section))
        candidate_rows = keyed(candidate.get(section))
        for capability_id, baseline_row in baseline_rows.items():
            if str(baseline_row.get("status") or "").lower() != "hit":
                continue
            candidate_row = candidate_rows.get(capability_id)
            if candidate_row is None or str(
                candidate_row.get("status") or ""
            ).lower() != "hit":
                failures.append(
                    {
                        "kind": "capability_regressed",
                        "section": section,
                        "capability_id": capability_id,
                        "class": str(baseline_row.get("class") or ""),
                        "endpoint": str(baseline_row.get("endpoint") or ""),
                    }
                )

    checks = (
        ("unique_confirmed_count", "confirmed_findings_regressed"),
        ("evidence_bound_ratio", "evidence_binding_regressed"),
        ("core_recall", "core_recall_regressed"),
        ("extended_recall", "extended_recall_regressed"),
    )
    for field, failure_kind in checks:
        baseline_value = float(baseline.get(field) or 0)
        candidate_value = float(candidate.get(field) or 0)
        if candidate_value + 1e-9 < baseline_value:
            failures.append(
                {
                    "kind": failure_kind,
                    "baseline": baseline_value,
                    "candidate": candidate_value,
                }
            )

    baseline_duplicates = int(baseline.get("duplicate_confirmed_count") or 0)
    candidate_duplicates = int(candidate.get("duplicate_confirmed_count") or 0)
    if candidate_duplicates > baseline_duplicates:
        failures.append(
            {
                "kind": "duplicate_findings_regressed",
                "baseline": baseline_duplicates,
                "candidate": candidate_duplicates,
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "baseline_engagement_id": str(baseline.get("engagement_id") or ""),
        "candidate_engagement_id": str(candidate.get("engagement_id") or ""),
        "passed": not failures,
        "failures": failures,
        "baseline": {
            "unique_confirmed_count": int(
                baseline.get("unique_confirmed_count") or 0
            ),
            "core_recall": float(baseline.get("core_recall") or 0),
            "extended_recall": float(baseline.get("extended_recall") or 0),
            "evidence_bound_ratio": float(
                baseline.get("evidence_bound_ratio") or 0
            ),
            "duplicate_confirmed_count": baseline_duplicates,
        },
        "candidate": {
            "unique_confirmed_count": int(
                candidate.get("unique_confirmed_count") or 0
            ),
            "core_recall": float(candidate.get("core_recall") or 0),
            "extended_recall": float(candidate.get("extended_recall") or 0),
            "evidence_bound_ratio": float(
                candidate.get("evidence_bound_ratio") or 0
            ),
            "duplicate_confirmed_count": candidate_duplicates,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("candidate")
    parser.add_argument("--output", default="")
    args = parser.parse_args(argv)
    baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    candidate = json.loads(Path(args.candidate).read_text(encoding="utf-8"))
    result = compare_oracles(_mapping(baseline), _mapping(candidate))
    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    print(rendered)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
