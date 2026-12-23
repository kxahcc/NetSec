"""Build a typed project-level analytics view from real Run projections."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from agent.verification.viewmodel import RuntimeV3ViewModelProjector

from .runtime_v3_analytics_models import (
    AnalyticsAnomalyKind,
    AnalyticsSeverity,
    AnalyticsUnit,
    ProjectAnalyticsAnomaly,
    ProjectAnalyticsScope,
    ProjectHarnessAggregate,
    ProjectModelUsageAggregate,
    ProjectRunAnalyticsRow,
    ProjectRunAnalyticsView,
)
from .runtime_v3_product_utils import canonical_sha256, stable_id
from .runtime_v3_project_runtime_views import build_project_run_briefs


_SEVERITY_ORDER = {
    AnalyticsSeverity.ERROR: 0,
    AnalyticsSeverity.WARNING: 1,
    AnalyticsSeverity.INFO: 2,
}


def _bounded_ratio(value: float | None) -> float | None:
    if value is None:
        return None
    return max(0.0, min(1.0, round(float(value), 4)))


def _gate_unit(gate_id: str) -> AnalyticsUnit:
    lowered = gate_id.casefold()
    if any(token in lowered for token in ("cache", "rate", "ratio", "coverage")):
        return AnalyticsUnit.RATIO
    if any(token in lowered for token in ("token", "context")):
        return AnalyticsUnit.TOKENS
    return AnalyticsUnit.COUNT


def build_project_run_analytics(
    project_id: str,
    *,
    runtime_store: Any,
    product_store: Any,
) -> ProjectRunAnalyticsView:
    now = datetime.now(timezone.utc)
    briefs = build_project_run_briefs(
        project_id,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    projector = RuntimeV3ViewModelProjector()
    rows: list[ProjectRunAnalyticsRow] = []
    issues: list[dict[str, Any]] = []
    usage = ProjectModelUsageAggregate()
    harness = ProjectHarnessAggregate()
    cache_prompt = 0
    cache_cached = 0
    steady_prompt = 0
    steady_cached = 0
    active_tool_total = 0.0
    active_tool_samples = 0
    slowest_tool_latency_ms: float | None = None
    slowest_capability_id = ""

    for brief in briefs:
        run_id = brief.run_id
        row_issue_kinds: set[str] = set()
        try:
            view = projector.project(run_id, runtime_store)
        except Exception:  # noqa: BLE001 - analytics must stay readable
            issues.append(_issue(
                AnalyticsAnomalyKind.RUN_PROJECTION_ERROR,
                AnalyticsSeverity.ERROR,
                run_id,
                source="runtime_view_model",
            ))
            row_issue_kinds.add(AnalyticsAnomalyKind.RUN_PROJECTION_ERROR.value)
            rows.append(ProjectRunAnalyticsRow(
                run_id=run_id,
                title=brief.title or brief.objective,
                status=brief.status,
                task_type=brief.task_type,
                anomaly_kinds=tuple(sorted(row_issue_kinds)),
            ))
            continue

        summary = view.summary
        metrics = view.harness_metrics
        model_usage = metrics.model_usage if metrics is not None else None
        model_calls = int(model_usage.model_calls if model_usage else summary.model_calls)
        prompt_tokens = int(model_usage.prompt_tokens if model_usage else summary.prompt_tokens)
        cached_tokens = int(
            model_usage.cached_prompt_tokens if model_usage else summary.cached_prompt_tokens
        )
        uncached_tokens = int(
            model_usage.uncached_prompt_tokens if model_usage else summary.uncached_prompt_tokens
        )
        completion_tokens = int(
            model_usage.completion_tokens if model_usage else summary.completion_tokens
        )
        estimated_cost = float(
            model_usage.estimated_cost_usd if model_usage else summary.estimated_cost_usd
        )
        # Provider/model identities may come from static run bindings before a
        # model call reports usage.  Treat telemetry as measured only when an
        # actual usage sample exists; zero-valued placeholders must stay
        # missing and never be counted as measured zero usage.
        has_telemetry = bool(
            prompt_tokens
            or completion_tokens
            or estimated_cost
            or (metrics is not None and metrics.cache.measured_samples > 0)
        )
        measured_samples = int(metrics.cache.measured_samples if metrics else 0)
        missing_samples = int(metrics.cache.missing_telemetry_samples if metrics else 0)
        cache_rate: float | None = None
        if measured_samples > 0 and metrics is not None:
            cache_rate = _bounded_ratio(metrics.cache.overall_cache_hit_rate)
        elif metrics is None and has_telemetry and (cached_tokens + uncached_tokens) > 0:
            cache_rate = _bounded_ratio(cached_tokens / prompt_tokens)
        steady_rate = _bounded_ratio(
            metrics.cache.steady_state_cache_hit_rate
            if metrics and metrics.cache.steady_state_samples > 0
            else None
        )

        if has_telemetry:
            usage = usage.model_copy(update={
                "model_calls": usage.model_calls + model_calls,
                "prompt_tokens": usage.prompt_tokens + prompt_tokens,
                "cached_prompt_tokens": usage.cached_prompt_tokens + cached_tokens,
                "uncached_prompt_tokens": usage.uncached_prompt_tokens + uncached_tokens,
                "completion_tokens": usage.completion_tokens + completion_tokens,
                "estimated_cost_usd": round(usage.estimated_cost_usd + estimated_cost, 8),
                "measured_runs": usage.measured_runs + 1,
            })
        else:
            usage = usage.model_copy(update={"missing_telemetry_runs": usage.missing_telemetry_runs + 1})
        if metrics is not None:
            cache = metrics.cache
            context = metrics.context
            delegation = metrics.delegation
            memory = metrics.memory
            recovery = metrics.recovery
            active_tools = metrics.active_tools
            latency = metrics.tool_latency
            active_tool_total += float(active_tools.mean_active_tools or 0.0) * active_tools.samples
            active_tool_samples += active_tools.samples
            if latency.samples > 0 and latency.max_ms is not None:
                if slowest_tool_latency_ms is None or latency.max_ms >= slowest_tool_latency_ms:
                    slowest_tool_latency_ms = float(latency.max_ms)
                    slowest_capability_id = latency.slowest_capability_id
            harness = harness.model_copy(update={
                "cache_measured_samples": harness.cache_measured_samples + cache.measured_samples,
                "cache_missing_samples": harness.cache_missing_samples + cache.missing_telemetry_samples,
                "cache_cold_start_samples": harness.cache_cold_start_samples + cache.cold_start_samples,
                "cache_steady_samples": harness.cache_steady_samples + cache.steady_state_samples,
                "context_samples": harness.context_samples + context.samples,
                "context_missing_samples": harness.context_missing_samples + context.missing_samples,
                "stable_prefix_changes": harness.stable_prefix_changes + context.stable_prefix_changes,
                "compaction_count": harness.compaction_count + context.compaction_count,
                "max_prompt_tokens": max(
                    harness.max_prompt_tokens or 0,
                    context.max_prompt_tokens or 0,
                ) or None,
                "max_context_watermark_tokens": max(
                    harness.max_context_watermark_tokens or 0,
                    context.watermark_tokens or 0,
                ) or None,
                "context_over_watermark_samples": harness.context_over_watermark_samples
                + context.over_watermark_samples,
                "max_compaction_retained_ratio": max(
                    harness.max_compaction_retained_ratio or 0.0,
                    context.max_compaction_retained_ratio or 0.0,
                ) or None,
                "compaction_target_overrun_count": harness.compaction_target_overrun_count
                + context.compaction_target_overrun_count,
                "active_tool_samples": harness.active_tool_samples + active_tools.samples,
                "max_active_tools": max(
                    harness.max_active_tools or 0,
                    active_tools.max_active_tools or 0,
                ) or None,
                "tool_surface_changes": harness.tool_surface_changes
                + active_tools.tool_surface_changes,
                "tool_latency_samples": harness.tool_latency_samples + latency.samples,
                "failed_tool_latency_samples": harness.failed_tool_latency_samples
                + latency.failed_samples,
                "max_tool_p95_ms": max(
                    harness.max_tool_p95_ms or 0.0,
                    latency.p95_ms or 0.0,
                ) or None,
                "slowest_tool_latency_ms": slowest_tool_latency_ms,
                "slowest_capability_id": slowest_capability_id,
                "delegation_requests": harness.delegation_requests + delegation.requests,
                "delegation_completed": harness.delegation_completed + delegation.completed,
                "delegation_blocked": harness.delegation_blocked + delegation.blocked,
                "delegation_failed": harness.delegation_failed + delegation.failed,
                "max_delegation_depth": max(
                    harness.max_delegation_depth,
                    delegation.max_depth,
                ),
                "memory_recall_samples": harness.memory_recall_samples + memory.recall_samples,
                "memory_scope_violation_count": (
                    harness.memory_scope_violation_count + memory.scope_violation_count
                ),
                "recovery_resume_count": harness.recovery_resume_count + recovery.resume_count,
                "tool_recovery_count": harness.tool_recovery_count + recovery.tool_recovery_count,
                "delegation_recovery_count": (
                    harness.delegation_recovery_count + recovery.delegation_recovery_count
                ),
                "evaluator_recovery_count": (
                    harness.evaluator_recovery_count + recovery.evaluator_recovery_count
                ),
                "replayed_pending_action_count": (
                    harness.replayed_pending_action_count
                    + recovery.replayed_pending_action_count
                ),
                "cleanup_unverified_count": (
                    harness.cleanup_unverified_count
                    + recovery.cleanup_unverified_terminal_events
                ),
                "harness_passed_runs": harness.harness_passed_runs
                + int(metrics.status.value == "passed"),
                "harness_failed_runs": harness.harness_failed_runs
                + int(metrics.status.value == "failed"),
                "harness_incomplete_runs": harness.harness_incomplete_runs
                + int(metrics.status.value == "incomplete"),
            })
            if cache.measured_samples > 0:
                cache_prompt += cache.measured_prompt_tokens
                cache_cached += cache.measured_cached_prompt_tokens
            steady_prompt += cache.steady_state_prompt_tokens
            steady_cached += cache.steady_state_cached_prompt_tokens
            for gate in metrics.gates:
                if gate.status.value == "failed":
                    issue = _issue(
                        AnalyticsAnomalyKind.HARNESS_GATE_FAILED,
                        AnalyticsSeverity.ERROR,
                        run_id,
                        source="harness_gate",
                        gate_id=gate.gate_id,
                        observed=gate.observed,
                        threshold=gate.threshold,
                        unit=_gate_unit(gate.gate_id),
                    )
                    issues.append(issue)
                    row_issue_kinds.add(issue["kind"].value)
            if cache.missing_telemetry_samples > 0:
                issue = _issue(
                    AnalyticsAnomalyKind.CACHE_TELEMETRY_MISSING,
                    AnalyticsSeverity.INFO,
                    run_id,
                    observed=float(cache.missing_telemetry_samples),
                    source="harness_cache",
                )
                issues.append(issue)
                row_issue_kinds.add(issue["kind"].value)
            if cache_rate is not None and cache_rate < 0.90:
                issue = _issue(
                    AnalyticsAnomalyKind.CACHE_BELOW_FLOOR,
                    AnalyticsSeverity.WARNING,
                    run_id,
                    observed=cache_rate,
                    threshold=0.90,
                    unit=AnalyticsUnit.RATIO,
                    source="harness_cache",
                )
                issues.append(issue)
                row_issue_kinds.add(issue["kind"].value)
            if context.missing_samples > 0:
                issue = _issue(
                    AnalyticsAnomalyKind.CONTEXT_SAMPLES_MISSING,
                    AnalyticsSeverity.INFO,
                    run_id,
                    observed=float(context.missing_samples),
                    source="harness_context",
                )
                issues.append(issue)
                row_issue_kinds.add(issue["kind"].value)
            if context.stable_prefix_changes > 0:
                issue = _issue(
                    AnalyticsAnomalyKind.STABLE_PREFIX_CHURN,
                    AnalyticsSeverity.WARNING,
                    run_id,
                    observed=float(context.stable_prefix_changes),
                    source="harness_context",
                )
                issues.append(issue)
                row_issue_kinds.add(issue["kind"].value)
            if delegation.blocked > 0:
                issue = _issue(
                    AnalyticsAnomalyKind.DELEGATION_BLOCKED,
                    AnalyticsSeverity.INFO,
                    run_id,
                    observed=float(delegation.blocked),
                    source="harness_delegation",
                )
                issues.append(issue)
                row_issue_kinds.add(issue["kind"].value)
            if memory.scope_violation_count > 0:
                issue = _issue(
                    AnalyticsAnomalyKind.MEMORY_SCOPE_VIOLATION,
                    AnalyticsSeverity.ERROR,
                    run_id,
                    observed=float(memory.scope_violation_count),
                    source="harness_memory",
                )
                issues.append(issue)
                row_issue_kinds.add(issue["kind"].value)
            if recovery.replayed_pending_action_count > 0:
                issue = _issue(
                    AnalyticsAnomalyKind.PENDING_ACTION_REPLAYED,
                    AnalyticsSeverity.ERROR,
                    run_id,
                    observed=float(recovery.replayed_pending_action_count),
                    source="harness_recovery",
                )
                issues.append(issue)
                row_issue_kinds.add(issue["kind"].value)
            if recovery.cleanup_unverified_terminal_events > 0:
                issue = _issue(
                    AnalyticsAnomalyKind.CLEANUP_UNVERIFIED,
                    AnalyticsSeverity.ERROR,
                    run_id,
                    observed=float(recovery.cleanup_unverified_terminal_events),
                    source="harness_recovery",
                )
                issues.append(issue)
                row_issue_kinds.add(issue["kind"].value)

        if summary.contract_failure_count > 0:
            issue = _issue(
                AnalyticsAnomalyKind.CONTRACT_FAILURES,
                AnalyticsSeverity.ERROR,
                run_id,
                observed=float(summary.contract_failure_count),
                source="run_summary",
            )
            issues.append(issue)
            row_issue_kinds.add(issue["kind"].value)
        if summary.duplicate_action_count > 0:
            issue = _issue(
                AnalyticsAnomalyKind.DUPLICATE_ACTIONS,
                AnalyticsSeverity.WARNING,
                run_id,
                observed=float(summary.duplicate_action_count),
                source="run_summary",
            )
            issues.append(issue)
            row_issue_kinds.add(issue["kind"].value)
        status = str(summary.status.value)
        if status == "failed":
            issue = _issue(
                AnalyticsAnomalyKind.RUN_FAILED,
                AnalyticsSeverity.ERROR,
                run_id,
                source="run_summary",
            )
            issues.append(issue)
            row_issue_kinds.add(issue["kind"].value)
        elif status == "partial":
            issue = _issue(
                AnalyticsAnomalyKind.RUN_PARTIAL,
                AnalyticsSeverity.WARNING,
                run_id,
                source="run_summary",
            )
            issues.append(issue)
            row_issue_kinds.add(issue["kind"].value)
        elif status == "paused":
            issue = _issue(
                AnalyticsAnomalyKind.RUN_PAUSED,
                AnalyticsSeverity.INFO,
                run_id,
                source="run_summary",
            )
            issues.append(issue)
            row_issue_kinds.add(issue["kind"].value)

        rows.append(ProjectRunAnalyticsRow(
            run_id=run_id,
            title=brief.title or brief.objective,
            status=status,
            task_type=brief.task_type,
            harness_status=metrics.status.value if metrics is not None else "incomplete",
            has_model_telemetry=has_telemetry,
            model_calls=model_calls,
            prompt_tokens=prompt_tokens,
            cached_prompt_tokens=cached_tokens,
            uncached_prompt_tokens=uncached_tokens,
            completion_tokens=completion_tokens,
            estimated_cost_usd=estimated_cost,
            cache_hit_rate=cache_rate,
            steady_state_cache_hit_rate=steady_rate,
            cache_measured_samples=measured_samples,
            cache_missing_samples=missing_samples,
            contract_failure_count=int(summary.contract_failure_count),
            duplicate_action_count=int(summary.duplicate_action_count),
            anomaly_kinds=tuple(sorted(row_issue_kinds)),
        ))

    overall_rate = _bounded_ratio(cache_cached / cache_prompt) if cache_prompt > 0 else None
    steady_rate = _bounded_ratio(steady_cached / steady_prompt) if steady_prompt > 0 else None
    harness = harness.model_copy(update={
        "overall_cache_hit_rate": overall_rate,
        "steady_state_cache_hit_rate": steady_rate,
        "mean_active_tools": (
            round(active_tool_total / active_tool_samples, 4)
            if active_tool_samples > 0
            else None
        ),
    })
    anomalies = _aggregate_anomalies(project_id, issues)
    scope = ProjectAnalyticsScope(
        run_count=len(rows),
        active_run_count=sum(row.status in {"planned", "running", "paused"} for row in rows),
        completed_run_count=sum(row.status == "succeeded" for row in rows),
        attention_run_count=sum(row.status in {"partial", "failed", "cancelled"} for row in rows),
        final_report_count=sum(brief.report_status == "final" for brief in briefs),
    )
    payload = {
        "project_id": project_id,
        "scope": scope.model_dump(mode="json"),
        "model_usage": usage.model_dump(mode="json"),
        "harness": harness.model_dump(mode="json"),
        "anomalies": [item.model_dump(mode="json") for item in anomalies],
        "runs": [item.model_dump(mode="json") for item in rows],
    }
    return ProjectRunAnalyticsView(
        project_id=project_id,
        generated_at=now,
        scope=scope,
        model_usage=usage,
        harness=harness,
        anomalies=anomalies,
        runs=tuple(rows),
        projection_sha256=canonical_sha256(payload),
    )


def _issue(
    kind: AnalyticsAnomalyKind,
    severity: AnalyticsSeverity,
    run_id: str,
    *,
    source: str,
    gate_id: str = "",
    observed: float | None = None,
    threshold: float | None = None,
    unit: AnalyticsUnit = AnalyticsUnit.COUNT,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "severity": severity,
        "run_id": run_id,
        "source": source,
        "gate_id": gate_id,
        "observed": observed,
        "threshold": threshold,
        "unit": unit,
    }


def _aggregate_anomalies(
    project_id: str,
    issues: list[dict[str, Any]],
) -> tuple[ProjectAnalyticsAnomaly, ...]:
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = defaultdict(
        lambda: {"count": 0, "run_ids": set(), "observed": []}
    )
    for item in issues:
        key = (
            item["kind"].value,
            item["severity"].value,
            str(item["gate_id"]),
            item["unit"].value,
        )
        group = groups[key]
        group["count"] += 1
        group["run_ids"].add(str(item["run_id"]))
        if item["observed"] is not None:
            group["observed"].append(float(item["observed"]))

    anomalies: list[ProjectAnalyticsAnomaly] = []
    for (kind_value, severity_value, gate_id, unit_value), group in groups.items():
        kind = AnalyticsAnomalyKind(kind_value)
        severity = AnalyticsSeverity(severity_value)
        unit = AnalyticsUnit(unit_value)
        observed_values: list[float] = group["observed"]
        if unit is AnalyticsUnit.RATIO:
            observed = min(observed_values) if observed_values else None
            threshold = 0.90 if kind is AnalyticsAnomalyKind.CACHE_BELOW_FLOOR else None
        elif observed_values:
            observed = round(sum(observed_values), 4)
            threshold = None
        else:
            observed = None
            threshold = None
        anomalies.append(ProjectAnalyticsAnomaly(
            anomaly_id=stable_id(
                "anomaly",
                [project_id, kind.value, severity.value, gate_id],
            ),
            kind=kind,
            severity=severity,
            count=len(group["run_ids"]),
            run_ids=tuple(sorted(group["run_ids"])),
            gate_id=gate_id,
            observed=observed,
            threshold=threshold,
            unit=unit,
            source=next(
                (
                    str(item["source"])
                    for item in issues
                    if item["kind"].value == kind_value
                    and item["severity"].value == severity_value
                    and str(item["gate_id"]) == gate_id
                ),
                "",
            ),
        ))
    anomalies.sort(key=lambda item: (_SEVERITY_ORDER[item.severity], -item.count, item.kind.value))
    return tuple(anomalies)


__all__ = ["build_project_run_analytics"]
