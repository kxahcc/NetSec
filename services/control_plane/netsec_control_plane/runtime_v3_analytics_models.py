"""Typed project-level Runtime V3 analytics projections for V4.2."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field

from .runtime_v3_product_base import ProductModel, utc_now


PROJECT_ANALYTICS_SCHEMA_VERSION = (
    "netsec.runtime_v3_project_analytics/1"
)


class AnalyticsSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class AnalyticsAnomalyKind(StrEnum):
    CONTRACT_FAILURES = "contract_failures"
    DUPLICATE_ACTIONS = "duplicate_actions"
    RUN_FAILED = "run_failed"
    RUN_PARTIAL = "run_partial"
    RUN_PAUSED = "run_paused"
    HARNESS_GATE_FAILED = "harness_gate_failed"
    CACHE_BELOW_FLOOR = "cache_below_floor"
    CACHE_TELEMETRY_MISSING = "cache_telemetry_missing"
    STABLE_PREFIX_CHURN = "stable_prefix_churn"
    CONTEXT_SAMPLES_MISSING = "context_samples_missing"
    DELEGATION_BLOCKED = "delegation_blocked"
    MEMORY_SCOPE_VIOLATION = "memory_scope_violation"
    PENDING_ACTION_REPLAYED = "pending_action_replayed"
    CLEANUP_UNVERIFIED = "cleanup_unverified"
    RUN_PROJECTION_ERROR = "run_projection_error"


class AnalyticsUnit(StrEnum):
    COUNT = "count"
    RATIO = "ratio"
    TOKENS = "tokens"


class ProjectAnalyticsAnomaly(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_analytics_anomaly/1"
    ] = "netsec.runtime_v3_project_analytics_anomaly/1"
    anomaly_id: str
    kind: AnalyticsAnomalyKind
    severity: AnalyticsSeverity
    count: int = Field(ge=1)
    run_ids: tuple[str, ...] = Field(default_factory=tuple)
    gate_id: str = ""
    observed: float | None = None
    threshold: float | None = None
    unit: AnalyticsUnit = AnalyticsUnit.COUNT
    source: str = ""


class ProjectRunAnalyticsRow(ProductModel):
    run_id: str
    title: str = ""
    status: str
    task_type: str = ""
    harness_status: Literal["passed", "failed", "incomplete"] = "incomplete"
    has_model_telemetry: bool = False
    model_calls: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    cached_prompt_tokens: int = Field(default=0, ge=0)
    uncached_prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    cache_hit_rate: float | None = None
    steady_state_cache_hit_rate: float | None = None
    cache_measured_samples: int = Field(default=0, ge=0)
    cache_missing_samples: int = Field(default=0, ge=0)
    contract_failure_count: int = Field(default=0, ge=0)
    duplicate_action_count: int = Field(default=0, ge=0)
    anomaly_kinds: tuple[str, ...] = Field(default_factory=tuple)


class ProjectAnalyticsScope(ProductModel):
    run_count: int = Field(default=0, ge=0)
    active_run_count: int = Field(default=0, ge=0)
    completed_run_count: int = Field(default=0, ge=0)
    attention_run_count: int = Field(default=0, ge=0)
    final_report_count: int = Field(default=0, ge=0)


class ProjectModelUsageAggregate(ProductModel):
    model_calls: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    cached_prompt_tokens: int = Field(default=0, ge=0)
    uncached_prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    measured_runs: int = Field(default=0, ge=0)
    missing_telemetry_runs: int = Field(default=0, ge=0)


class ProjectHarnessAggregate(ProductModel):
    cache_measured_samples: int = Field(default=0, ge=0)
    cache_missing_samples: int = Field(default=0, ge=0)
    cache_cold_start_samples: int = Field(default=0, ge=0)
    cache_steady_samples: int = Field(default=0, ge=0)
    overall_cache_hit_rate: float | None = None
    steady_state_cache_hit_rate: float | None = None
    context_samples: int = Field(default=0, ge=0)
    context_missing_samples: int = Field(default=0, ge=0)
    stable_prefix_changes: int = Field(default=0, ge=0)
    compaction_count: int = Field(default=0, ge=0)
    max_prompt_tokens: int | None = None
    max_context_watermark_tokens: int | None = None
    context_over_watermark_samples: int = Field(default=0, ge=0)
    max_compaction_retained_ratio: float | None = None
    compaction_target_overrun_count: int = Field(default=0, ge=0)
    active_tool_samples: int = Field(default=0, ge=0)
    mean_active_tools: float | None = None
    max_active_tools: int | None = None
    tool_surface_changes: int = Field(default=0, ge=0)
    tool_latency_samples: int = Field(default=0, ge=0)
    failed_tool_latency_samples: int = Field(default=0, ge=0)
    max_tool_p95_ms: float | None = None
    slowest_tool_latency_ms: float | None = None
    slowest_capability_id: str = ""
    delegation_requests: int = Field(default=0, ge=0)
    delegation_completed: int = Field(default=0, ge=0)
    delegation_blocked: int = Field(default=0, ge=0)
    delegation_failed: int = Field(default=0, ge=0)
    max_delegation_depth: int = Field(default=0, ge=0)
    memory_recall_samples: int = Field(default=0, ge=0)
    memory_scope_violation_count: int = Field(default=0, ge=0)
    recovery_resume_count: int = Field(default=0, ge=0)
    tool_recovery_count: int = Field(default=0, ge=0)
    delegation_recovery_count: int = Field(default=0, ge=0)
    evaluator_recovery_count: int = Field(default=0, ge=0)
    replayed_pending_action_count: int = Field(default=0, ge=0)
    cleanup_unverified_count: int = Field(default=0, ge=0)
    harness_passed_runs: int = Field(default=0, ge=0)
    harness_failed_runs: int = Field(default=0, ge=0)
    harness_incomplete_runs: int = Field(default=0, ge=0)


class ProjectRunAnalyticsView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_analytics/1"
    ] = PROJECT_ANALYTICS_SCHEMA_VERSION
    project_id: str
    generated_at: datetime = Field(default_factory=utc_now)
    scope: ProjectAnalyticsScope
    model_usage: ProjectModelUsageAggregate
    harness: ProjectHarnessAggregate
    anomalies: tuple[ProjectAnalyticsAnomaly, ...] = Field(default_factory=tuple)
    runs: tuple[ProjectRunAnalyticsRow, ...] = Field(default_factory=tuple)
    projection_sha256: str = ""


__all__ = [
    "AnalyticsAnomalyKind",
    "AnalyticsSeverity",
    "AnalyticsUnit",
    "PROJECT_ANALYTICS_SCHEMA_VERSION",
    "ProjectAnalyticsAnomaly",
    "ProjectAnalyticsScope",
    "ProjectHarnessAggregate",
    "ProjectModelUsageAggregate",
    "ProjectRunAnalyticsRow",
    "ProjectRunAnalyticsView",
]
