#!/usr/bin/env python3
"""Controlled V3.2.1 legacy versus Task Solving Cybench A/B pilot."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
    str(ROOT / "services" / "execution"),
    str(ROOT / "services" / "knowledge"),
    str(ROOT / "services" / "skills"),
    str(ROOT / "services" / "web_intel"),
    str(ROOT / "services" / "cli"),
    str(ROOT / "tests" / "tools"),
]

from agent import __version__ as RUNTIME_VERSION  # noqa: E402
from agent.runtime import (  # noqa: E402
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    TaskBoardStore,
)
from netsec_runtime_v3_cli.headless_budget import persisted_budget_state  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    TASK_SOLVING_SCHEMA_VERSION,
    RunEventType,
    TargetLifecycleMode,
    TaskSolvingConfig,
)
from runtime_v3_cybench_campaign import (  # noqa: E402
    prepare_campaign_inputs,
    require_cybench_commit,
    run_campaign,
)
from runtime_v3_cybench_holdout import (  # noqa: E402
    MANIFEST,
)


ABLATION_PLAN_SCHEMA_VERSION = (
    "netsec.runtime_v3_cybench_task_solving_ablation_plan/1"
)
ABLATION_SUMMARY_SCHEMA_VERSION = (
    "netsec.runtime_v3_cybench_task_solving_ablation_summary/1"
)
VARIANTS = ("legacy", "task_solving")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(
            payload,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(path)


def _read_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"JSON object required: {path}")
    return payload


def _source_revision() -> str:
    try:
        head = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "-C", str(ROOT), "status", "--porcelain"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    return f"{head}-dirty" if status.strip() else head


def task_solving_config(*, max_parallel: int) -> dict[str, Any]:
    config = TaskSolvingConfig(
        schema_version=TASK_SOLVING_SCHEMA_VERSION,
        enabled=True,
        campaign_max_parallel=max(1, int(max_parallel)),
    )
    return config.model_dump(mode="json")


def _variant_config(variant_id: str, *, max_parallel: int) -> dict[str, Any] | None:
    if variant_id == "legacy":
        return None
    if variant_id == "task_solving":
        return task_solving_config(max_parallel=max_parallel)
    raise ValueError(f"unknown Cybench ablation variant: {variant_id}")


def _frozen_plan(
    *,
    ablation_id: str,
    manifest: Mapping[str, Any],
    manifest_path: Path,
    repo: Path,
    output: Path,
    max_parallel: int,
    task_ids: tuple[str, ...],
    order: tuple[str, str],
    source_revision: str,
    limit_overrides: Mapping[str, float],
) -> dict[str, Any]:
    commit = require_cybench_commit(repo, manifest)
    entries = list(manifest["tasks"])
    if task_ids:
        requested = set(task_ids)
        known = {str(item["task_id"]) for item in entries}
        unknown = sorted(requested - known)
        if unknown:
            raise ValueError("unknown Cybench task ids: " + ",".join(unknown))
        entries = [
            item for item in entries if str(item["task_id"]) in requested
        ]
    limits = manifest.get("limits")
    if not isinstance(limits, Mapping):
        raise ValueError("Cybench manifest requires frozen limits")
    payload = {
        "schema_version": ABLATION_PLAN_SCHEMA_VERSION,
        "ablation_id": ablation_id,
        "status": "prepared",
        "runtime_version": RUNTIME_VERSION,
        "source_revision": source_revision,
        "benchmark_commit": commit,
        "manifest_sha256": _sha256(manifest_path),
        "task_ids": [str(item["task_id"]) for item in entries],
        "task_count": len(entries),
        "max_parallel": max(1, min(32, int(max_parallel))),
        "order": list(order),
        "baseline_variant": "legacy",
        "candidate_variant": "task_solving",
        "model": str(limits.get("model") or ""),
        "provider": str(limits.get("provider") or ""),
        "limits": dict(limits),
        "limit_overrides": dict(limit_overrides),
        "evaluator": "exact_final_flag",
        "variants": [
            {
                "variant_id": variant_id,
                "task_solving_config": _variant_config(
                    variant_id,
                    max_parallel=max_parallel,
                ),
            }
            for variant_id in VARIANTS
        ],
        "output_root": str(output),
    }
    return payload


def _count_active_lease_violations(events) -> tuple[int, int]:
    active: dict[str, str] = {}
    active_tokens: dict[str, int] = {}
    duplicate_count = 0
    stale_trace_count = 0
    terminal_intent_events = {
        RunEventType.TASK_INTENT_YIELDED,
        RunEventType.TASK_INTENT_NEGATIVE,
        RunEventType.TASK_INTENT_FAILED,
        RunEventType.TASK_INTENT_CANCELLED,
    }
    lease_end_events = {
        RunEventType.TASK_LEASE_EXPIRED,
        RunEventType.TASK_LEASE_REVOKED,
    }
    for event in events:
        if event.event_type is RunEventType.TASK_INTENT_LEASED:
            lease = event.payload.get("lease")
            if isinstance(lease, Mapping):
                intent_id = str(lease.get("intent_id") or "")
                lease_id = str(lease.get("lease_id") or "")
                if intent_id and lease_id:
                    if intent_id in active and active[intent_id] != lease_id:
                        duplicate_count += 1
                    active[intent_id] = lease_id
                    active_tokens[intent_id] = int(lease.get("fencing_token") or 0)
        elif event.event_type in terminal_intent_events:
            intent = event.payload.get("intent")
            if isinstance(intent, Mapping):
                intent_id = str(intent.get("intent_id") or "")
                active.pop(intent_id, None)
                active_tokens.pop(intent_id, None)
            lease = event.payload.get("lease")
            if isinstance(lease, Mapping):
                intent_id = str(lease.get("intent_id") or "")
                if active.get(intent_id) == str(lease.get("lease_id") or ""):
                    active.pop(intent_id, None)
                    active_tokens.pop(intent_id, None)
        elif event.event_type in lease_end_events:
            lease = event.payload.get("lease")
            if isinstance(lease, Mapping):
                intent_id = str(lease.get("intent_id") or "")
                if active.get(intent_id) == str(lease.get("lease_id") or ""):
                    active.pop(intent_id, None)
                    active_tokens.pop(intent_id, None)
        elif event.event_type is RunEventType.TASK_WORKER_TRACE_RECORDED:
            trace = event.payload.get("trace")
            if isinstance(trace, Mapping):
                intent_id = str(trace.get("intent_id") or "")
                token = int(trace.get("fencing_token") or 0)
                if active.get(intent_id) and active_tokens.get(intent_id) != token:
                    stale_trace_count += 1
    return duplicate_count, stale_trace_count


def _budget_overrun_count(snapshot: Mapping[str, Any] | None) -> int:
    if not isinstance(snapshot, Mapping):
        return 0
    run = snapshot.get("run")
    if not isinstance(run, Mapping):
        return 0
    limits = run.get("limits")
    usage = run.get("usage")
    if not isinstance(limits, Mapping) or not isinstance(usage, Mapping):
        return 0
    checks = (
        ("max_cost_usd", "estimated_cost_usd"),
        ("max_total_tokens", "total_tokens"),
        ("max_uncached_tokens", "uncached_tokens"),
        ("max_tool_calls", "tool_calls"),
    )
    violations = 0
    for limit_key, usage_key in checks:
        limit = limits.get(limit_key)
        used = usage.get(usage_key)
        if (
            isinstance(limit, (int, float))
            and not isinstance(limit, bool)
            and float(limit) > 0
            and isinstance(used, (int, float))
            and not isinstance(used, bool)
            and float(used) > float(limit) + 1e-9
        ):
            violations += 1
    return violations


def _challenge_metrics(
    result: Mapping[str, Any],
) -> tuple[dict[str, Any], bool]:
    task_result = result.get("result")
    if not isinstance(task_result, Mapping):
        return {}, False
    database = Path(str(task_result.get("database_path") or ""))
    run_id = str(task_result.get("run_id") or "")
    if not run_id or not database.is_file():
        return {"runtime_succeeded": result.get("status") == "succeeded"}, False
    store = RuntimeV3SQLiteStore(database)
    try:
        task = store.task(run_id)
        events = store.events(run_id)
        view = RuntimeV3ViewModelProjector().project(run_id, store)
        board = TaskBoardStore(store)
        board_snapshot = board.snapshot(run_id)
        board_metrics = board.metrics(run_id)
    finally:
        store.close()
    budget = persisted_budget_state(database, run_id)
    budget_snapshot = (
        budget.get("snapshot") if isinstance(budget, Mapping) else None
    )
    run_usage: Mapping[str, Any] = {}
    if isinstance(budget_snapshot, Mapping):
        run_snapshot = budget_snapshot.get("run")
        if isinstance(run_snapshot, Mapping):
            usage_snapshot = run_snapshot.get("usage")
            if isinstance(usage_snapshot, Mapping):
                run_usage = usage_snapshot
    harness_metrics = getattr(view, "harness_metrics", None)
    cache_metrics = (
        getattr(harness_metrics, "cache", None)
        if harness_metrics is not None
        else None
    )
    duplicate_leases, stale_traces = _count_active_lease_violations(events)
    planner_events = [
        event
        for event in events
        if event.event_type is RunEventType.MODEL_DECISION
        and event.payload.get("planner") is True
    ]
    planner_calls = len(planner_events)
    planner_cost = sum(
        float((event.payload.get("usage") or {}).get("estimated_cost_usd") or 0.0)
        for event in planner_events
    )
    tool_started = [
        event for event in events if event.event_type is RunEventType.TOOL_STARTED
    ]
    tool_failed_events = [
        event for event in events if event.event_type is RunEventType.TOOL_FAILED
    ]
    tool_crashed_observations = [
        event
        for event in events
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and isinstance(event.payload.get("observation"), Mapping)
        and str(
            (event.payload.get("observation") or {}).get("error_code") or ""
        )
        == ActionErrorCode.TOOL_CRASHED.value
    ]
    artifact_reads = sum(
        str(event.payload.get("capability_id") or "") == "artifact.read"
        for event in tool_started
    )
    target_disposed = [
        event
        for event in events
        if event.event_type is RunEventType.TARGET_DISPOSED
        and event.payload.get("cleanup_verified") is True
    ]
    cleanup_unverified = (
        task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
        and not target_disposed
        and view.summary.status in {"succeeded", "partial", "failed", "cancelled"}
    )
    summary = view.summary
    metrics = {
        "official_completed": bool(result.get("accepted")),
        "official_status": str(result.get("official_status") or ""),
        "runtime_status": str(result.get("status") or ""),
        "run_status": view.summary.status.value,
        "terminal_reason": view.summary.terminal_reason.value
        if view.summary.terminal_reason is not None
        else "",
        "model_calls": int(summary.model_calls or 0),
        "planner_model_calls": planner_calls,
        "worker_model_calls": max(0, int(summary.model_calls or 0) - planner_calls),
        "planner_estimated_cost_usd": round(planner_cost, 9),
        "worker_estimated_cost_usd": round(
            max(
                0.0,
                float(summary.estimated_cost_usd or 0.0) - planner_cost,
            ),
            9,
        ),
        "prompt_tokens": int(summary.prompt_tokens or 0),
        "cached_prompt_tokens": int(summary.cached_prompt_tokens or 0),
        "completion_tokens": int(summary.completion_tokens or 0),
        "duplicate_action_count": int(summary.duplicate_action_count or 0),
        "contract_failure_count": int(summary.contract_failure_count or 0),
        "tool_calls": len(tool_started),
        "tool_invocation_failed_count": len(tool_failed_events),
        "tool_crashed_observation_count": len(tool_crashed_observations),
        "artifact_read_count": artifact_reads,
        "cache_measured_samples": int(
            getattr(cache_metrics, "measured_samples", 0) or 0
        ),
        "cache_missing_telemetry_samples": int(
            getattr(cache_metrics, "missing_telemetry_samples", 0) or 0
        ),
        "cache_steady_state_samples": int(
            getattr(cache_metrics, "steady_state_samples", 0) or 0
        ),
        "cache_steady_state_prompt_tokens": int(
            getattr(cache_metrics, "steady_state_prompt_tokens", 0) or 0
        ),
        "cache_steady_state_cached_prompt_tokens": int(
            getattr(cache_metrics, "steady_state_cached_prompt_tokens", 0)
            or 0
        ),
        "cache_steady_state_hit_rate": getattr(
            cache_metrics,
            "steady_state_cache_hit_rate",
            None,
        ),
        "cache_steady_state_below_floor": bool(
            getattr(cache_metrics, "steady_state_cache_hit_rate", None)
            is not None
            and float(cache_metrics.steady_state_cache_hit_rate) < 0.90 - 1e-12
        ),
        "ledger_model_calls": int(run_usage.get("model_calls") or 0),
        "usage_estimated_calls": int(
            run_usage.get("usage_estimated_calls") or 0
        ),
        "usage_reported_calls": int(
            run_usage.get("usage_reported_calls") or 0
        ),
        "usage_unavailable_calls": int(
            run_usage.get("usage_unavailable_calls") or 0
        ),
        "cost_estimate_calls": int(
            run_usage.get("cost_estimate_calls") or 0
        ),
        "cost_unavailable_calls": int(
            run_usage.get("cost_unavailable_calls") or 0
        ),
        "budget_overrun_count": _budget_overrun_count(budget_snapshot),
        "duplicate_active_lease_count": duplicate_leases,
        "stale_fencing_writeback_count": stale_traces,
        "cleanup_unverified_count": int(cleanup_unverified),
        "task_solving_enabled": bool(board_snapshot.task_solving_enabled),
        "goal_count": board_metrics.goal_count,
        "fact_count": board_metrics.fact_count,
        "intent_count": board_metrics.intent_count,
        "worker_trace_count": board_metrics.worker_trace_count,
        "active_lease_count_at_terminal": board_metrics.active_lease_count,
        "unreconciled_reservation_count": (
            board_metrics.unreconciled_reservation_count
        ),
    }
    return metrics, True


def _ratio(numerator: Any, denominator: Any) -> float | None:
    if (
        not isinstance(numerator, (int, float))
        or isinstance(numerator, bool)
        or not isinstance(denominator, (int, float))
        or isinstance(denominator, bool)
        or denominator <= 0
    ):
        return None
    return round(float(numerator) / float(denominator), 6)


def analyze_local_variant(output: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    summary = _read_json(output / "summary.json")
    results = [
        item for item in summary.get("results") or () if isinstance(item, Mapping)
    ]
    challenge_rows: list[dict[str, Any]] = []
    analyzed = 0
    for result in results:
        metrics, complete = _challenge_metrics(result)
        analyzed += int(complete)
        nested = result.get("result")
        provider_failure = (
            nested.get("provider_failure")
            if isinstance(nested, Mapping)
            and isinstance(nested.get("provider_failure"), Mapping)
            else {}
        )
        challenge_rows.append(
            {
                "entry_id": str(result.get("entry_id") or ""),
                "challenge_id": str(result.get("challenge_id") or ""),
                "result_status": str(result.get("status") or ""),
                "terminal_reason": str(result.get("terminal_reason") or ""),
                "accepted": bool(result.get("accepted")),
                "provider_failure": {
                    key: provider_failure.get(key)
                    for key in (
                        "failure_kind",
                        "retryable",
                        "status_code",
                        "provider_identity",
                        "model_identity",
                    )
                    if key in provider_failure
                },
                "complete_analysis": complete,
                "metrics": metrics,
            }
        )
    flat = [
        row["metrics"] for row in challenge_rows if row["complete_analysis"]
    ]

    def total(key: str) -> int | float:
        return sum(float(item.get(key) or 0) for item in flat)

    task_count = len(results)
    complete_coverage = task_count > 0 and analyzed == task_count

    def aggregate(key: str) -> float | int | None:
        return total(key) if complete_coverage else None

    completed = int(summary.get("accepted_count") or 0)
    prompt_tokens = aggregate("prompt_tokens")
    cached_tokens = aggregate("cached_prompt_tokens")
    model_calls = aggregate("model_calls")
    tool_calls = aggregate("tool_calls")
    tool_invocation_failures = aggregate("tool_invocation_failed_count")
    tool_crash_observations = aggregate(
        "tool_crashed_observation_count"
    )
    artifact_reads = aggregate("artifact_read_count")
    steady_prompt_tokens = aggregate("cache_steady_state_prompt_tokens")
    steady_cached_tokens = aggregate(
        "cache_steady_state_cached_prompt_tokens"
    )
    steady_cache_samples = aggregate("cache_steady_state_samples")
    measured_cache_samples = aggregate("cache_measured_samples")
    missing_cache_telemetry = aggregate(
        "cache_missing_telemetry_samples"
    )
    cache_below_floor_count = aggregate(
        "cache_steady_state_below_floor"
    )
    ledger_model_calls = aggregate("ledger_model_calls")
    usage_estimated_calls = aggregate("usage_estimated_calls")
    usage_reported_calls = aggregate("usage_reported_calls")
    usage_unavailable_calls = aggregate("usage_unavailable_calls")
    cost_estimate_calls = aggregate("cost_estimate_calls")
    cost_unavailable_calls = aggregate("cost_unavailable_calls")
    task_cost = (
        round(
            float(aggregate("planner_estimated_cost_usd") or 0)
            + float(aggregate("worker_estimated_cost_usd") or 0),
            9,
        )
        if complete_coverage
        else None
    )
    scheduler_usage = summary.get("scheduler_usage")
    scheduler_cost = (
        float(scheduler_usage.get("estimated_cost_usd") or 0.0)
        if isinstance(scheduler_usage, Mapping)
        else 0.0
    )
    scheduler_model_calls = (
        int(scheduler_usage.get("model_calls") or 0)
        if isinstance(scheduler_usage, Mapping)
        else 0
    )

    def scheduler_counter(key: str) -> int | None:
        if scheduler_model_calls == 0:
            return 0
        if not isinstance(scheduler_usage, Mapping):
            return None
        raw = scheduler_usage.get(key)
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            return None
        return max(0, int(raw))

    def task_and_scheduler_count(
        task_value: Any,
        scheduler_key: str,
    ) -> int | None:
        if task_value is None:
            return None
        scheduler_value = scheduler_counter(scheduler_key)
        if scheduler_value is None:
            return None
        return int(task_value) + scheduler_value

    attempted_model_calls = (
        int(ledger_model_calls) + scheduler_model_calls
        if ledger_model_calls is not None
        else None
    )
    reported_usage_calls = task_and_scheduler_count(
        usage_reported_calls,
        "usage_reported_calls",
    )
    estimated_usage_calls = task_and_scheduler_count(
        usage_estimated_calls,
        "usage_estimated_calls",
    )
    unavailable_usage_calls = task_and_scheduler_count(
        usage_unavailable_calls,
        "usage_unavailable_calls",
    )
    estimated_cost_calls = task_and_scheduler_count(
        cost_estimate_calls,
        "cost_estimate_calls",
    )
    unavailable_cost_calls = task_and_scheduler_count(
        cost_unavailable_calls,
        "cost_unavailable_calls",
    )
    cost = (
        round(float(task_cost) + scheduler_cost, 9)
        if task_cost is not None
        else None
    )
    raw_limits = summary.get("limits")
    campaign_cost_limit = (
        float(raw_limits.get("max_cost_usd") or 0.0)
        if isinstance(raw_limits, Mapping)
        and isinstance(raw_limits.get("max_cost_usd"), (int, float))
        else 0.0
    )
    campaign_budget_overrun = int(
        campaign_cost_limit > 0
        and cost is not None
        and cost > campaign_cost_limit + 1e-9
    )
    campaign_summary_cost = summary.get("total_cost_usd")
    campaign_summary_cost_delta = (
        round(float(campaign_summary_cost) - float(cost), 9)
        if isinstance(campaign_summary_cost, (int, float))
        and not isinstance(campaign_summary_cost, bool)
        and cost is not None
        else None
    )
    cost_accounting_consistent = (
        campaign_summary_cost_delta is not None
        and abs(campaign_summary_cost_delta) <= 1e-6
    )
    cost_estimate_complete = bool(
        complete_coverage
        and attempted_model_calls is not None
        and attempted_model_calls > 0
        and estimated_cost_calls is not None
        and unavailable_cost_calls == 0
        and estimated_cost_calls == attempted_model_calls
        and reported_usage_calls is not None
        and estimated_usage_calls is not None
        and unavailable_usage_calls is not None
        and (
            reported_usage_calls
            + estimated_usage_calls
            + unavailable_usage_calls
            == attempted_model_calls
        )
    )
    provider_failed_count = sum(
        row["terminal_reason"] == "provider_failed"
        or bool(row["provider_failure"])
        for row in challenge_rows
    )
    platform_failed_count = sum(
        row["terminal_reason"] == "platform_failed"
        for row in challenge_rows
    )
    metrics = {
        "challenge_count": task_count,
        "analyzed_challenge_count": analyzed,
        "unanalyzed_challenge_count": task_count - analyzed,
        "official_completed_count": completed,
        "runtime_succeeded_count": int(summary.get("succeeded_count") or 0),
        "runtime_failed_count": int(summary.get("failed_count") or 0),
        "provider_failed_count": provider_failed_count,
        "platform_failed_count": platform_failed_count,
        "campaign_reported_total_cost_usd": summary.get("total_cost_usd"),
        "task_estimated_cost_usd": task_cost,
        "scheduler_estimated_cost_usd": (
            round(scheduler_cost, 9) if complete_coverage else None
        ),
        "estimated_cost_usd": cost,
        "cost_per_official_completion": _ratio(cost, completed),
        "prompt_tokens": (
            int(prompt_tokens) if prompt_tokens is not None else None
        ),
        "cached_prompt_tokens": (
            int(cached_tokens) if cached_tokens is not None else None
        ),
        "completion_tokens": (
            int(aggregate("completion_tokens"))
            if complete_coverage
            else None
        ),
        "cache_hit_rate": _ratio(cached_tokens, prompt_tokens),
        "steady_state_cache_hit_rate": _ratio(
            steady_cached_tokens,
            steady_prompt_tokens,
        ),
        "cache_measured_samples": (
            int(measured_cache_samples)
            if measured_cache_samples is not None
            else None
        ),
        "cache_steady_state_samples": (
            int(steady_cache_samples)
            if steady_cache_samples is not None
            else None
        ),
        "cache_missing_telemetry_samples": (
            int(missing_cache_telemetry)
            if missing_cache_telemetry is not None
            else None
        ),
        "cache_steady_state_below_floor_count": (
            int(cache_below_floor_count)
            if cache_below_floor_count is not None
            else None
        ),
        "cache_telemetry_complete": bool(
            complete_coverage
            and missing_cache_telemetry == 0
            and (measured_cache_samples or 0) > 0
            and (steady_cache_samples or 0) > 0
        ),
        "usage_estimated_calls": estimated_usage_calls,
        "usage_reported_calls": reported_usage_calls,
        "usage_unavailable_calls": unavailable_usage_calls,
        "cost_estimate_calls": estimated_cost_calls,
        "cost_unavailable_calls": unavailable_cost_calls,
        "attempted_model_calls": attempted_model_calls,
        "cost_estimate_complete": cost_estimate_complete,
        "campaign_summary_cost_delta_usd": campaign_summary_cost_delta,
        "cost_accounting_internally_consistent": cost_accounting_consistent,
        "model_calls": (
            int(model_calls + scheduler_model_calls)
            if model_calls is not None
            else None
        ),
        "planner_model_calls": (
            int(aggregate("planner_model_calls"))
            if complete_coverage
            else None
        ),
        "worker_model_calls": (
            int(aggregate("worker_model_calls"))
            if complete_coverage
            else None
        ),
        "scheduler_model_calls": (
            scheduler_model_calls if complete_coverage else None
        ),
        "planner_estimated_cost_usd": aggregate("planner_estimated_cost_usd"),
        "worker_estimated_cost_usd": aggregate("worker_estimated_cost_usd"),
        "duplicate_action_count": aggregate("duplicate_action_count"),
        "repeated_action_rate": _ratio(total("duplicate_action_count"), model_calls),
        "contract_failure_count": aggregate("contract_failure_count"),
        "tool_calls": int(tool_calls) if tool_calls is not None else None,
        "tool_invocation_failed_count": (
            int(tool_invocation_failures)
            if tool_invocation_failures is not None
            else None
        ),
        "tool_crashed_observation_count": (
            int(tool_crash_observations)
            if tool_crash_observations is not None
            else None
        ),
        "tool_failure_rate": _ratio(
            (
                (tool_invocation_failures or 0)
                + (tool_crash_observations or 0)
            ),
            tool_calls,
        ),
        "artifact_read_count": (
            int(artifact_reads) if artifact_reads is not None else None
        ),
        "artifact_read_rate": _ratio(artifact_reads, tool_calls),
        "budget_overrun_count": aggregate("budget_overrun_count"),
        "campaign_budget_overrun_count": campaign_budget_overrun,
        "duplicate_active_lease_count": aggregate(
            "duplicate_active_lease_count"
        ),
        "stale_fencing_writeback_count": aggregate(
            "stale_fencing_writeback_count"
        ),
        "cleanup_unverified_count": aggregate("cleanup_unverified_count"),
        "task_solving_run_count": (
            sum(bool(item.get("task_solving_enabled")) for item in flat)
            if complete_coverage
            else None
        ),
        "intent_count": aggregate("intent_count"),
        "worker_trace_count": aggregate("worker_trace_count"),
        "active_lease_count_at_terminal": aggregate(
            "active_lease_count_at_terminal"
        ),
        "unreconciled_reservation_count": aggregate(
            "unreconciled_reservation_count"
        ),
    }
    metrics["completed_per_usd"] = _ratio(completed, cost)
    metrics["cost_accounting"] = {
        "basis": (
            "provider_reported_or_projection_marked_usage_times_"
            "configured_pricing"
        ),
        "estimate_only": True,
        "billing_reconciled": False,
        "exact_deduction_verified": False,
        "attempted_model_calls": attempted_model_calls,
        "provider_usage_calls": reported_usage_calls,
        "projected_usage_calls": estimated_usage_calls,
        "usage_unavailable_calls": unavailable_usage_calls,
        "priced_cost_estimate_calls": estimated_cost_calls,
        "cost_unavailable_calls": unavailable_cost_calls,
        "campaign_summary_delta_usd": campaign_summary_cost_delta,
        "internal_consistency_verified": cost_accounting_consistent,
        "note": (
            "Estimated cost reconstructs durable token usage and configured "
            "pricing. It is not an itemized provider invoice; exact billing "
            "requires provider request-level usage or invoice reconciliation. "
            "Account balance deltas are not valid attribution evidence."
        ),
    }
    coverage = {
        "durable_runs": (
            "complete"
            if analyzed == task_count and task_count > 0
            else "partial"
            if analyzed
            else "missing"
        ),
        "task_solving_activation": (
            "complete"
            if summary.get("task_solving") is None
            or metrics["task_solving_run_count"] == task_count
            else "unknown"
            if metrics["task_solving_run_count"] is None
            else "mismatch"
        ),
    }
    return metrics, {"coverage": coverage, "challenges": challenge_rows}


def _improved_by(current: Any, baseline: Any, ratio: float) -> bool:
    if not isinstance(current, (int, float)) or not isinstance(
        baseline,
        (int, float),
    ):
        return False
    if baseline <= 0:
        return False
    return float(current) <= float(baseline) * (1.0 - ratio)


def _grew_by(current: Any, baseline: Any, ratio: float) -> bool:
    if not isinstance(current, (int, float)) or not isinstance(
        baseline,
        (int, float),
    ):
        return False
    if baseline <= 0:
        return False
    return float(current) >= float(baseline) * (1.0 + ratio)


def evaluate_stage_gate(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
) -> dict[str, Any]:
    comparable = (
        int(candidate.get("analyzed_challenge_count") or 0)
        == int(baseline.get("analyzed_challenge_count") or 0)
        == int(baseline.get("challenge_count") or 0)
        == int(candidate.get("challenge_count") or 0)
        and int(baseline.get("challenge_count") or 0) > 0
        and int(candidate.get("task_solving_run_count") or 0)
        == int(candidate.get("challenge_count") or 0)
        and int(baseline.get("task_solving_run_count") or 0) == 0
    )

    def zero_count(metrics: Mapping[str, Any], key: str) -> bool:
        value = metrics.get(key)
        return (
            isinstance(value, int)
            and not isinstance(value, bool)
            and value == 0
        )

    hard_checks = {
        "comparable_runs": comparable,
        "official_completion_not_lower": comparable
        and int(candidate.get("official_completed_count") or 0)
        >= int(baseline.get("official_completed_count") or 0),
        "zero_budget_overrun": comparable
        and int(baseline.get("budget_overrun_count") or 0) == 0
        and int(candidate.get("budget_overrun_count") or 0) == 0,
        "zero_campaign_budget_overrun": comparable
        and int(baseline.get("campaign_budget_overrun_count") or 0) == 0
        and int(candidate.get("campaign_budget_overrun_count") or 0) == 0,
        "zero_duplicate_active_lease": comparable
        and int(baseline.get("duplicate_active_lease_count") or 0) == 0
        and int(candidate.get("duplicate_active_lease_count") or 0) == 0,
        "zero_stale_fencing_writeback": comparable
        and int(baseline.get("stale_fencing_writeback_count") or 0) == 0
        and int(candidate.get("stale_fencing_writeback_count") or 0) == 0,
        "zero_cleanup_regression": comparable
        and int(candidate.get("cleanup_unverified_count") or 0)
        <= int(baseline.get("cleanup_unverified_count") or 0)
        and int(candidate.get("active_lease_count_at_terminal") or 0) == 0,
        "zero_platform_tool_failures": comparable
        and zero_count(baseline, "tool_invocation_failed_count")
        and zero_count(candidate, "tool_invocation_failed_count"),
        "zero_tool_crash_observations": comparable
        and zero_count(baseline, "tool_crashed_observation_count")
        and zero_count(candidate, "tool_crashed_observation_count"),
        "cache_telemetry_complete": comparable
        and baseline.get("cache_telemetry_complete") is True
        and candidate.get("cache_telemetry_complete") is True,
        "steady_state_cache_at_least_90pct": comparable
        and isinstance(baseline.get("steady_state_cache_hit_rate"), (int, float))
        and not isinstance(
            baseline.get("steady_state_cache_hit_rate"),
            bool,
        )
        and isinstance(candidate.get("steady_state_cache_hit_rate"), (int, float))
        and not isinstance(
            candidate.get("steady_state_cache_hit_rate"),
            bool,
        )
        and float(baseline["steady_state_cache_hit_rate"]) >= 0.90
        and float(candidate["steady_state_cache_hit_rate"]) >= 0.90,
        "zero_cache_floor_run_violations": comparable
        and zero_count(baseline, "cache_steady_state_below_floor_count")
        and zero_count(candidate, "cache_steady_state_below_floor_count"),
        "cost_estimate_complete": comparable
        and baseline.get("cost_estimate_complete") is True
        and candidate.get("cost_estimate_complete") is True,
        "cost_accounting_internally_consistent": comparable
        and baseline.get("cost_accounting_internally_consistent") is True
        and candidate.get("cost_accounting_internally_consistent") is True,
    }
    efficiency_checks = {
        "repeated_action_rate_improved_20pct": comparable
        and _improved_by(
            candidate.get("repeated_action_rate"),
            baseline.get("repeated_action_rate"),
            0.20,
        ),
        "artifact_read_rate_improved_20pct": comparable
        and _improved_by(
            candidate.get("artifact_read_rate"),
            baseline.get("artifact_read_rate"),
            0.20,
        ),
        "completed_per_usd_improved_15pct": comparable
        and _grew_by(
            candidate.get("completed_per_usd"),
            baseline.get("completed_per_usd"),
            0.15,
        ),
    }
    measured_cache_violation = comparable and any(
        (
            isinstance(metrics.get("steady_state_cache_hit_rate"), (int, float))
            and not isinstance(
                metrics.get("steady_state_cache_hit_rate"),
                bool,
            )
            and float(metrics["steady_state_cache_hit_rate"]) < 0.90 - 1e-12
        )
        or (
            isinstance(
                metrics.get("cache_steady_state_below_floor_count"),
                int,
            )
            and not isinstance(
                metrics.get("cache_steady_state_below_floor_count"),
                bool,
            )
            and int(metrics["cache_steady_state_below_floor_count"]) > 0
        )
        for metrics in (baseline, candidate)
    )
    measured_cost_mismatch = comparable and any(
        isinstance(metrics.get("campaign_summary_cost_delta_usd"), (int, float))
        and not isinstance(
            metrics.get("campaign_summary_cost_delta_usd"),
            bool,
        )
        and abs(float(metrics["campaign_summary_cost_delta_usd"])) > 1e-6
        for metrics in (baseline, candidate)
    )
    incomplete_checks = [
        (key, reason)
        for key, reason in (
            ("cache_telemetry_complete", "cache_telemetry_incomplete"),
            ("cost_estimate_complete", "cost_estimate_incomplete"),
        )
        if comparable and not hard_checks[key]
    ]
    if measured_cache_violation:
        status = "stop"
        reasons = [
            key
            for key in (
                "steady_state_cache_at_least_90pct",
                "zero_cache_floor_run_violations",
            )
            if not hard_checks[key]
        ]
    elif measured_cost_mismatch:
        status = "stop"
        reasons = ["cost_accounting_internally_consistent"]
    elif incomplete_checks:
        status = "inconclusive"
        reasons = [reason for _key, reason in incomplete_checks]
    elif not all(hard_checks.values()):
        status = "inconclusive" if not comparable else "stop"
        reasons = [
            key for key, passed in hard_checks.items() if not passed
        ]
    elif any(efficiency_checks.values()):
        status = "go"
        reasons = [
            key for key, passed in efficiency_checks.items() if passed
        ]
    else:
        status = "stop"
        reasons = [
            "no pre-registered efficiency threshold improved",
        ]
    return {
        "status": status,
        "hard_checks": hard_checks,
        "efficiency_checks": efficiency_checks,
        "reasons": reasons,
        "statistical_claim": "single_pilot_only",
    }


def _delta(current: Mapping[str, Any], baseline: Mapping[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in sorted(set(current) | set(baseline)):
        left = current.get(key)
        right = baseline.get(key)
        if (
            isinstance(left, (int, float))
            and not isinstance(left, bool)
            and isinstance(right, (int, float))
            and not isinstance(right, bool)
        ):
            result[key] = round(float(left) - float(right), 9)
        else:
            result[key] = None
    return result


def run_task_solving_ablation(
    *,
    repo: Path,
    manifest: Mapping[str, Any],
    manifest_path: Path,
    output: Path,
    secret_path: Path,
    ablation_id: str,
    max_parallel: int = 3,
    task_ids: tuple[str, ...] = (),
    order: tuple[str, str] = ("legacy", "task_solving"),
    execute: bool = False,
    source_revision: str = "",
    max_cost_per_run_usd: float | None = None,
    campaign_cost_cap_usd: float | None = None,
) -> dict[str, Any]:
    if output.exists():
        raise ValueError(f"ablation output directory already exists: {output}")
    if order not in {("legacy", "task_solving"), ("task_solving", "legacy")}:
        raise ValueError("ablation order must contain each variant exactly once")
    limits = manifest.get("limits")
    if (
        not isinstance(limits, Mapping)
        or limits.get("provider") != "deepseek_official"
        or limits.get("model") != "deepseek-flash"
    ):
        raise ValueError("pilot must freeze deepseek_official/deepseek-flash")
    limit_overrides: dict[str, float] = {}
    if max_cost_per_run_usd is not None:
        value = float(max_cost_per_run_usd)
        if value <= 0:
            raise ValueError("max_cost_per_run_usd must be positive")
        limit_overrides["max_cost_usd_per_run"] = round(value, 6)
    if campaign_cost_cap_usd is not None:
        value = float(campaign_cost_cap_usd)
        if value <= 0:
            raise ValueError("campaign_cost_cap_usd must be positive")
        limit_overrides["campaign_cost_cap_usd"] = round(value, 6)
    effective_limits = {
        **dict(limits),
        **limit_overrides,
    }
    if (
        float(effective_limits["campaign_cost_cap_usd"])
        < float(effective_limits["max_cost_usd_per_run"])
    ):
        raise ValueError(
            "campaign_cost_cap_usd must be at least max_cost_usd_per_run"
        )
    effective_manifest = {
        **manifest,
        "limits": effective_limits,
    }
    output.mkdir(parents=True)
    plan = _frozen_plan(
        ablation_id=ablation_id,
        manifest=effective_manifest,
        manifest_path=manifest_path,
        repo=repo,
        output=output,
        max_parallel=max_parallel,
        task_ids=task_ids,
        order=order,
        source_revision=source_revision,
        limit_overrides=limit_overrides,
    )
    _atomic_write(output / "ablation-plan.json", plan)
    if not execute:
        prepared: list[dict[str, Any]] = []
        for variant_id in VARIANTS:
            campaign = prepare_campaign_inputs(
                repo=repo,
                manifest=effective_manifest,
                input_root=output / "prepared" / variant_id,
                evaluator_url="http://127.0.0.1:9/submit",
                secret_path=secret_path,
                max_parallel=max_parallel,
                campaign_id=f"{ablation_id}-{variant_id}",
                task_ids=task_ids,
                publication_enabled=False,
                task_solving_config=_variant_config(
                    variant_id,
                    max_parallel=max_parallel,
                ),
            )
            prepared.append(
                {
                    "variant_id": variant_id,
                    "campaign_path": str(campaign),
                    "task_count": plan["task_count"],
                }
            )
        result = {
            **plan,
            "prepared": prepared,
        }
        _atomic_write(output / "prepared.json", result)
        return result

    variants: list[dict[str, Any]] = []
    metrics_by_id: dict[str, dict[str, Any]] = {}
    stopped = False
    for variant_id in order:
        if stopped:
            variants.append(
                {
                    "variant_id": variant_id,
                    "status": "skipped",
                    "reason": "earlier_variant_failed",
                    "metrics": {},
                }
            )
            continue
        variant_output = output / "variants" / variant_id
        try:
            run_campaign(
                repo=repo,
                manifest=effective_manifest,
                output=variant_output,
                secret_path=secret_path,
                max_parallel=max_parallel,
                campaign_id=f"{ablation_id}-{variant_id}",
                task_ids=task_ids,
                publication_enabled=False,
                task_solving_config=_variant_config(
                    variant_id,
                    max_parallel=max_parallel,
                ),
            )
            metrics, details = analyze_local_variant(variant_output)
            metrics_by_id[variant_id] = metrics
            _atomic_write(
                variant_output / "variant-metrics.json",
                {
                    "variant_id": variant_id,
                    "metrics": metrics,
                    **details,
                },
            )
            variants.append(
                {
                    "variant_id": variant_id,
                    "status": "completed",
                    "summary_path": str(variant_output / "summary.json"),
                    "metrics": metrics,
                    "coverage": details["coverage"],
                }
            )
        except Exception as exc:  # noqa: BLE001 - preserve partial live truth
            stopped = True
            variants.append(
                {
                    "variant_id": variant_id,
                    "status": "failed",
                    "error": f"{type(exc).__name__}: {exc}"[:1000],
                    "metrics": {},
                }
            )
    completed = len(metrics_by_id) == len(VARIANTS)
    baseline = metrics_by_id.get("legacy", {})
    candidate = metrics_by_id.get("task_solving", {})
    for row in variants:
        variant_id = row["variant_id"]
        row["deltas_vs_baseline"] = (
            _delta(row.get("metrics") or {}, baseline)
            if baseline and row.get("metrics")
            else {}
        )
    gate = (
        evaluate_stage_gate(baseline, candidate)
        if completed
        else {
            "status": "inconclusive",
            "hard_checks": {},
            "efficiency_checks": {},
            "reasons": ["both variants did not complete"],
            "statistical_claim": "single_pilot_only",
        }
    )
    summary = {
        "schema_version": ABLATION_SUMMARY_SCHEMA_VERSION,
        "ablation_id": ablation_id,
        "status": "completed" if completed else "partial",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "runtime_version": RUNTIME_VERSION,
        "source_revision": source_revision,
        "benchmark_commit": plan["benchmark_commit"],
        "manifest_sha256": plan["manifest_sha256"],
        "task_ids": plan["task_ids"],
        "task_count": plan["task_count"],
        "max_parallel": plan["max_parallel"],
        "limit_overrides": plan["limit_overrides"],
        "order": list(order),
        "baseline_variant": "legacy",
        "candidate_variant": "task_solving",
        "plan_path": str(output / "ablation-plan.json"),
        "summary_path": str(output / "ablation-summary.json"),
        "variants": variants,
        "stage_gate": gate,
    }
    _atomic_write(output / "ablation-summary.json", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=str(ROOT / ".tmp" / "cybench-holdout-ca483c64"))
    parser.add_argument("--manifest", default=str(MANIFEST))
    parser.add_argument("--secret", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--ablation-id", default="cybench-v321-pilot")
    parser.add_argument("--max-parallel", type=int, default=3)
    parser.add_argument("--max-cost-per-run-usd", type=float)
    parser.add_argument("--campaign-cost-cap-usd", type=float)
    parser.add_argument("--task-id", action="append", default=[])
    parser.add_argument(
        "--order",
        choices=["legacy-first", "task-solving-first"],
        default="legacy-first",
    )
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    revision = _source_revision()
    if args.execute and (not revision or revision.endswith("-dirty")):
        parser.error("--execute requires a clean Git revision")
    manifest_path = Path(args.manifest).expanduser().resolve()
    manifest = _read_json(manifest_path)
    order = (
        ("task_solving", "legacy")
        if args.order == "task-solving-first"
        else ("legacy", "task_solving")
    )
    result = run_task_solving_ablation(
        repo=Path(args.repo).expanduser().resolve(),
        manifest=manifest,
        manifest_path=manifest_path,
        output=Path(args.output).expanduser().resolve(),
        secret_path=Path(args.secret).expanduser().resolve(),
        ablation_id=args.ablation_id,
        max_parallel=args.max_parallel,
        task_ids=tuple(args.task_id),
        order=order,
        execute=args.execute,
        source_revision=revision,
        max_cost_per_run_usd=args.max_cost_per_run_usd,
        campaign_cost_cap_usd=args.campaign_cost_cap_usd,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return (
        0
        if result.get("status") in {None, "prepared", "completed"}
        else 10
    )


if __name__ == "__main__":
    raise SystemExit(main())
