#!/usr/bin/env python3
"""Offline release gate for capability, state and lifecycle maturity."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable

from capability_release_gate import DEFAULT_BASELINES, evaluate_capability_gate
from runtime_ratchet_gate import evaluate_runtime_ratchet


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def evaluate_maturity_gate(
    candidate: Path,
    replay: Path,
    scorecard: Path,
    *,
    baselines: Iterable[Path] = DEFAULT_BASELINES,
    runtime_baseline: Path | None = None,
) -> dict[str, Any]:
    capability = evaluate_capability_gate(candidate, baselines)
    replay_doc = _load(replay)
    score_doc = _load(scorecard)
    behavior = replay_doc.get("behavior") if isinstance(replay_doc.get("behavior"), dict) else {}
    checks = {
        "capability_high_watermarks": bool(capability.get("passed")),
        "replay_invariants": bool(replay_doc.get("invariants_pass")),
        "behavior_strict": bool(behavior.get("passed")),
        "scorecard_pass": str(score_doc.get("overall") or "").upper() == "PASS",
    }
    runtime_ratchet = None
    if runtime_baseline is not None:
        runtime_ratchet = evaluate_runtime_ratchet(
            score_doc,
            replay_doc,
            _load(runtime_baseline),
        )
        checks["runtime_non_regression"] = bool(runtime_ratchet.get("passed"))
    return {
        "schema_version": "netsec.capability_maturity_gate/1",
        "candidate": str(candidate),
        "replay": str(replay),
        "scorecard": str(scorecard),
        "passed": all(checks.values()),
        "checks": checks,
        "capability_gate": capability,
        "behavior_failures": list(behavior.get("failures") or ()),
        "runtime_ratchet": runtime_ratchet,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Require capability high-watermarks, replay invariants, strict "
            "behavior and a passing scorecard before a release is accepted."
        )
    )
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--scorecard", type=Path, required=True)
    parser.add_argument("--baseline", action="append", type=Path, default=[])
    parser.add_argument("--runtime-baseline", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    baselines = tuple(args.baseline) or DEFAULT_BASELINES
    report = evaluate_maturity_gate(
        args.candidate,
        args.replay,
        args.scorecard,
        baselines=baselines,
        runtime_baseline=args.runtime_baseline,
    )
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
