#!/usr/bin/env python3
"""Fail a release when a candidate loses any historical proven capability."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable

from acceptance_oracle_regression import compare_oracles


DEFAULT_BASELINES = (
    Path("docs/history/runs/r124-dvwa-oracle.json"),
    Path("docs/history/runs/r145-dvwa-oracle.json"),
)


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def evaluate_capability_gate(
    candidate: Path,
    baselines: Iterable[Path] = DEFAULT_BASELINES,
) -> dict[str, Any]:
    candidate_oracle = _load(candidate)
    comparisons: list[dict[str, Any]] = []
    for baseline in baselines:
        result = compare_oracles(_load(baseline), candidate_oracle)
        comparisons.append(
            {
                "baseline": str(baseline),
                "passed": bool(result.get("passed")),
                "failures": list(result.get("failures") or ()),
            }
        )
    return {
        "schema_version": "netsec.capability_release_gate/1",
        "candidate": str(candidate),
        "passed": all(row["passed"] for row in comparisons),
        "comparisons": comparisons,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Compare one acceptance-oracle candidate against all historical "
            "capability high-watermarks."
        )
    )
    parser.add_argument("candidate", type=Path)
    parser.add_argument(
        "--baseline",
        action="append",
        type=Path,
        default=[],
        help="Override the default R124/R145 baselines; may be repeated.",
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    baselines = tuple(args.baseline) or DEFAULT_BASELINES
    report = evaluate_capability_gate(args.candidate, baselines)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
