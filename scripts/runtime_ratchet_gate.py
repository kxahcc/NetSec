#!/usr/bin/env python3
"""Fail a release when capability is preserved by degrading runtime quality."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Mapping


SCHEMA_VERSION = "netsec.runtime_ratchet_gate/1"
BASELINE_SCHEMA = "netsec.runtime_ratchet_baseline/1"
REQUIRED_POLICY_KEYS = (
    "confirmed_findings_floor",
    "cache_hit_floor",
    "prompt_tokens_median_ceiling",
    "host_turns_ceiling",
    "model_calls_ceiling",
    "contract_failures_ceiling",
    "decision_loop_breaker_count_ceiling",
    "duplicate_successful_tool_actions_ceiling",
    "rss_growth_bytes_ceiling",
    "uncached_tokens_per_confirmed_finding_ceiling",
)
REQUIRED_TARGET_KEYS = (
    "terminal_status",
    "cache_hit_floor",
    "host_turns_ceiling",
    "model_calls_ceiling",
    "prompt_tokens_median_ceiling",
    "contract_failures_ceiling",
    "duplicate_successful_tool_actions_ceiling",
    "uncached_tokens_per_confirmed_finding_ceiling",
)


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    return dict(payload) if isinstance(payload, Mapping) else {}


def _number(value: Any) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return 0.0


def _nested_value(payload: Mapping[str, Any], path: str) -> Any:
    value: Any = payload
    for part in path.split("."):
        if not isinstance(value, Mapping):
            return None
        value = value.get(part)
    return value


def _first_present(*values: Any) -> Any:
    """Return the first present value without discarding a valid numeric zero."""

    for value in values:
        if value is not None:
            return value
    return None


def _metric_values(
    scorecard: Mapping[str, Any],
    replay: Mapping[str, Any],
) -> dict[str, float | str]:
    facts = (
        scorecard.get("facts")
        if isinstance(scorecard.get("facts"), Mapping)
        else {}
    )
    behavior = (
        replay.get("behavior")
        if isinstance(replay.get("behavior"), Mapping)
        else {}
    )
    run_usage = (
        replay.get("run_model_usage")
        if isinstance(replay.get("run_model_usage"), Mapping)
        else {}
    )
    memory = facts.get("host_memory") if isinstance(facts.get("host_memory"), Mapping) else {}
    raw_values: dict[str, Any] = {
        "confirmed_findings": _first_present(
            facts.get("confirmed_findings"), replay.get("findings")
        ),
        "cache_hit": _first_present(
            run_usage.get("cache_hit_rate"),
            facts.get("cache_hit"),
            replay.get("cache_hit_rate"),
        ),
        "prompt_tokens_median": _first_present(
            replay.get("prompt_token_median"), facts.get("prompt_tokens_median")
        ),
        "host_turns": _first_present(replay.get("turns"), facts.get("host_turns")),
        "host_model_calls": _first_present(
            replay.get("model_calls"), facts.get("host_model_calls")
        ),
        "contract_failures": replay.get("contract_failures"),
        "decision_loop_breaker_count": replay.get(
            "decision_loop_breaker_count"
        ),
        "duplicate_successful_tool_actions": (
            len(
                [
                    row
                    for row in behavior.get("failures") or ()
                    if isinstance(row, Mapping)
                    and str(row.get("kind") or "")
                    == "duplicate_successful_tool_action"
                ]
            )
            if isinstance(behavior, Mapping) and "failures" in behavior
            else None
        ),
        "rss_growth_bytes": memory.get("rss_growth_bytes"),
        "uncached_tokens_per_confirmed_finding": facts.get(
            "uncached_tokens_per_confirmed_finding"
        ),
        "host_terminal_status": str(
            _first_present(
                facts.get("host_terminal_status"),
                facts.get("latest_host_status"),
                replay.get("terminal_status"),
                "",
            )
        ).strip(),
    }
    required = (
        "confirmed_findings",
        "cache_hit",
        "prompt_tokens_median",
        "host_turns",
        "host_model_calls",
        "contract_failures",
        "decision_loop_breaker_count",
        "duplicate_successful_tool_actions",
        "rss_growth_bytes",
        "uncached_tokens_per_confirmed_finding",
        "host_terminal_status",
    )
    raw_values["_missing"] = [
        key
        for key in required
        if raw_values.get(key) in (None, "")
    ]
    return {
        key: (
            raw_values[key]
            if key == "host_terminal_status"
            else _number(raw_values[key])
        )
        for key in raw_values
        if key != "_missing"
    }, raw_values["_missing"]


def _source_mismatches(
    scorecard: Mapping[str, Any],
    replay: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Fail when scorecard and replay projections disagree beyond rounding."""

    facts = scorecard.get("facts") if isinstance(scorecard.get("facts"), Mapping) else {}
    run_usage = (
        replay.get("run_model_usage")
        if isinstance(replay.get("run_model_usage"), Mapping)
        else {}
    )
    pairs = (
        ("confirmed_findings", facts.get("confirmed_findings"), replay.get("findings"), 0.0),
        (
            "cache_hit",
            facts.get("cache_hit"),
            _first_present(
                run_usage.get("cache_hit_rate"),
                replay.get("cache_hit_rate"),
            ),
            0.001,
        ),
        (
            "prompt_tokens_median",
            facts.get("prompt_tokens_median"),
            replay.get("prompt_token_median"),
            0.0,
        ),
        ("host_turns", facts.get("host_turns"), replay.get("turns"), 0.0),
        ("host_model_calls", facts.get("host_model_calls"), replay.get("model_calls"), 0.0),
    )
    mismatches: list[dict[str, Any]] = []
    for metric, scorecard_value, replay_value, tolerance in pairs:
        if scorecard_value is None or replay_value is None:
            continue
        left = _number(scorecard_value)
        right = _number(replay_value)
        if abs(left - right) > tolerance + 1e-9:
            mismatches.append(
                {
                    "kind": "runtime_metric_source_mismatch",
                    "metric": metric,
                    "scorecard": left,
                    "replay": right,
                    "tolerance": tolerance,
                }
            )
    scorecard_terminal = str(
        facts.get("host_terminal_status") or facts.get("latest_host_status") or ""
    ).strip().lower()
    replay_terminal = str(replay.get("terminal_status") or "").strip().lower()
    if scorecard_terminal and replay_terminal and scorecard_terminal != replay_terminal:
        mismatches.append(
            {
                "kind": "runtime_metric_source_mismatch",
                "metric": "host_terminal_status",
                "scorecard": scorecard_terminal,
                "replay": replay_terminal,
                "tolerance": 0.0,
            }
        )
    return mismatches


def evaluate_runtime_ratchet(
    scorecard: Mapping[str, Any],
    replay: Mapping[str, Any],
    baseline: Mapping[str, Any],
) -> dict[str, Any]:
    """Require capability-quality and efficiency floors from one baseline."""

    policy = (
        baseline.get("policy")
        if isinstance(baseline.get("policy"), Mapping)
        else {}
    )
    failures: list[dict[str, Any]] = []
    missing_policy = [key for key in REQUIRED_POLICY_KEYS if key not in policy]
    targets = (
        baseline.get("targets")
        if isinstance(baseline.get("targets"), Mapping)
        else {}
    )
    missing_targets = [key for key in REQUIRED_TARGET_KEYS if key not in targets]
    if str(baseline.get("schema_version") or "") != BASELINE_SCHEMA:
        failures.append({"kind": "runtime_baseline_schema_mismatch"})
    if not str(baseline.get("source_run") or "").strip():
        failures.append({"kind": "runtime_baseline_source_run_missing"})
    if missing_policy:
        failures.append(
            {
                "kind": "runtime_baseline_policy_incomplete",
                "metrics": missing_policy,
            }
        )
    if missing_targets:
        failures.append(
            {
                "kind": "runtime_baseline_targets_incomplete",
                "metrics": missing_targets,
            }
        )

    values, missing_metrics = _metric_values(scorecard, replay)
    if missing_metrics:
        failures.append(
            {
                "kind": "runtime_metrics_missing",
                "metrics": missing_metrics,
            }
        )
    failures.extend(_source_mismatches(scorecard, replay))

    def floor(metric: str, key: str, failure_kind: str) -> None:
        expected = _number(policy.get(key))
        actual = _number(values.get(metric))
        if actual + 1e-9 < expected:
            failures.append(
                {
                    "kind": failure_kind,
                    "metric": metric,
                    "baseline": expected,
                    "actual": actual,
                }
            )

    def ceiling(metric: str, key: str, failure_kind: str) -> None:
        if key not in policy or policy.get(key) is None:
            return
        expected = _number(policy.get(key))
        actual = _number(values.get(metric))
        if actual > expected + 1e-9:
            failures.append(
                {
                    "kind": failure_kind,
                    "metric": metric,
                    "ceiling": expected,
                    "actual": actual,
                }
            )

    floor("confirmed_findings", "confirmed_findings_floor", "capability_count_regressed")
    floor("cache_hit", "cache_hit_floor", "cache_hit_regressed")
    ceiling(
        "prompt_tokens_median",
        "prompt_tokens_median_ceiling",
        "prompt_size_regressed",
    )
    ceiling("host_turns", "host_turns_ceiling", "turn_cost_regressed")
    ceiling("host_model_calls", "model_calls_ceiling", "model_cost_regressed")
    ceiling(
        "contract_failures",
        "contract_failures_ceiling",
        "contract_failures_regressed",
    )
    ceiling(
        "decision_loop_breaker_count",
        "decision_loop_breaker_count_ceiling",
        "decision_loops_regressed",
    )
    ceiling(
        "duplicate_successful_tool_actions",
        "duplicate_successful_tool_actions_ceiling",
        "duplicate_tool_actions_regressed",
    )
    ceiling("rss_growth_bytes", "rss_growth_bytes_ceiling", "rss_growth_regressed")
    ceiling(
        "uncached_tokens_per_confirmed_finding",
        "uncached_tokens_per_confirmed_finding_ceiling",
        "finding_cost_regressed",
    )

    target_failures: list[dict[str, Any]] = []
    allowed_terminal = {
        str(item).strip().lower()
        for item in targets.get("terminal_status") or ()
        if str(item).strip()
    }
    terminal = str(values.get("host_terminal_status") or "").lower()
    if allowed_terminal and terminal not in allowed_terminal:
        target_failures.append(
            {
                "kind": "terminal_status_missed",
                "expected_any": sorted(allowed_terminal),
                "actual": terminal,
            }
        )

    def target_floor(metric: str, key: str, failure_kind: str) -> None:
        expected = _number(targets.get(key))
        actual = _number(values.get(metric))
        if expected and actual + 1e-9 < expected:
            target_failures.append(
                {
                    "kind": failure_kind,
                    "metric": metric,
                    "target": expected,
                    "actual": actual,
                }
            )

    def target_ceiling(metric: str, key: str, failure_kind: str) -> None:
        if key not in targets or targets.get(key) is None:
            return
        expected = _number(targets.get(key))
        actual = _number(values.get(metric))
        if actual > expected + 1e-9:
            target_failures.append(
                {
                    "kind": failure_kind,
                    "metric": metric,
                    "target": expected,
                    "actual": actual,
                }
            )

    target_floor("cache_hit", "cache_hit_floor", "cache_target_missed")
    target_ceiling("host_turns", "host_turns_ceiling", "turn_target_missed")
    target_ceiling("host_model_calls", "model_calls_ceiling", "model_call_target_missed")
    target_ceiling("prompt_tokens_median", "prompt_tokens_median_ceiling", "prompt_target_missed")
    target_ceiling("contract_failures", "contract_failures_ceiling", "contract_target_missed")
    target_ceiling(
        "duplicate_successful_tool_actions",
        "duplicate_successful_tool_actions_ceiling",
        "duplicate_action_target_missed",
    )
    target_ceiling(
        "uncached_tokens_per_confirmed_finding",
        "uncached_tokens_per_confirmed_finding_ceiling",
        "finding_cost_target_missed",
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "passed": not failures and not target_failures,
        "non_regression_passed": not failures,
        "targets_passed": not target_failures,
        "source_run": str(baseline.get("source_run") or ""),
        "values": values,
        "failures": failures,
        "target_failures": target_failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scorecard", type=Path, required=True)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = evaluate_runtime_ratchet(
        _load(args.scorecard),
        _load(args.replay),
        _load(args.baseline),
    )
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
