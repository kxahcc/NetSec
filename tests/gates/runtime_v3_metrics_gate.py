#!/usr/bin/env python3
"""Fail closed when a Runtime V3 run regresses its frozen resource envelope."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Mapping


SCHEMA_VERSION = "netsec.runtime_v3_metrics_gate/1"
BASELINE_SCHEMA = "netsec.runtime_v3_metrics_baseline/1"
SUMMARY_METRICS = (
    "turn_count",
    "model_calls",
    "prompt_tokens",
    "cached_prompt_tokens",
    "uncached_prompt_tokens",
    "completion_tokens",
    "cache_hit_rate",
    "estimated_cost_usd",
    "contract_failure_count",
    "duplicate_action_count",
)
BASELINE_METRICS = (
    "turn_count_ceiling",
    "model_calls_ceiling",
    "prompt_tokens_ceiling",
    "cache_hit_floor",
    "estimated_cost_usd_ceiling",
    "contract_failure_count_ceiling",
    "duplicate_action_count_ceiling",
)
CEILINGS = {
    "turn_count": "turn_count_ceiling",
    "model_calls": "model_calls_ceiling",
    "prompt_tokens": "prompt_tokens_ceiling",
    "estimated_cost_usd": "estimated_cost_usd_ceiling",
    "contract_failure_count": "contract_failure_count_ceiling",
    "duplicate_action_count": "duplicate_action_count_ceiling",
}


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _number(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except (TypeError, ValueError, OverflowError):
        return None


def evaluate_v3_runtime_metrics(
    summary: Mapping[str, Any],
    baseline: Mapping[str, Any],
) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    values: dict[str, float] = {}

    for metric in SUMMARY_METRICS:
        number = _number(summary.get(metric))
        if number is None or number < 0:
            failures.append({"kind": "missing_metric", "metric": metric})
            continue
        values[metric] = number

    bounds: dict[str, float] = {}
    for metric in BASELINE_METRICS:
        number = _number(baseline.get(metric))
        if number is None or number < 0:
            failures.append({"kind": "missing_baseline_bound", "metric": metric})
            continue
        bounds[metric] = number

    prompt = values.get("prompt_tokens")
    cached = values.get("cached_prompt_tokens")
    uncached = values.get("uncached_prompt_tokens")
    if None not in (prompt, cached, uncached):
        assert prompt is not None and cached is not None and uncached is not None
        if cached > prompt or not (
            abs((cached + uncached) - prompt) <= 1e-6
        ):
            failures.append(
                {
                    "kind": "inconsistent_usage",
                    "prompt_tokens": prompt,
                    "cached_prompt_tokens": cached,
                    "uncached_prompt_tokens": uncached,
                }
            )
        expected_rate = cached / prompt if prompt else 0.0
        reported_rate = values.get("cache_hit_rate")
        if reported_rate is not None and abs(reported_rate - expected_rate) > 1e-6:
            failures.append(
                {
                    "kind": "inconsistent_cache_rate",
                    "expected": round(expected_rate, 6),
                    "actual": reported_rate,
                }
            )

    if "cache_hit_floor" in bounds and "cache_hit_rate" in values:
        floor = bounds["cache_hit_floor"]
        actual = values["cache_hit_rate"]
        if actual + 1e-12 < floor:
            failures.append(
                {
                    "kind": "cache_hit_regressed",
                    "metric": "cache_hit_rate",
                    "floor": floor,
                    "actual": actual,
                }
            )

    for metric, bound_key in CEILINGS.items():
        if bound_key not in bounds or metric not in values:
            continue
        ceiling = bounds[bound_key]
        actual = values[metric]
        if actual > ceiling + 1e-12:
            failures.append(
                {
                    "kind": f"{metric}_regressed",
                    "metric": metric,
                    "ceiling": ceiling,
                    "actual": actual,
                }
            )

    return {
        "schema_version": SCHEMA_VERSION,
        "passed": not failures,
        "values": values,
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    summary_payload = _load(args.summary)
    summary = (
        summary_payload.get("summary")
        if isinstance(summary_payload.get("summary"), Mapping)
        else summary_payload
    )
    baseline = _load(args.baseline)
    if baseline.get("schema_version") != BASELINE_SCHEMA:
        report = {
            "schema_version": SCHEMA_VERSION,
            "passed": False,
            "values": {},
            "failures": [
                {
                    "kind": "invalid_baseline_schema",
                    "expected": BASELINE_SCHEMA,
                    "actual": baseline.get("schema_version"),
                }
            ],
        }
    else:
        report = evaluate_v3_runtime_metrics(summary, baseline)
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
