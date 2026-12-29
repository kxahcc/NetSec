from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import Field, model_validator

from .base import V3Model


HARNESS_METRICS_SCHEMA_VERSION = "netsec.runtime_v3_harness_metrics/1"
HARNESS_CONTEXT_SAMPLE_SCHEMA_VERSION = "netsec.runtime_v3_harness_context/1"
STEADY_STATE_CACHE_HIT_FLOOR = 0.90


class HarnessMetricsStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    INCOMPLETE = "incomplete"


class HarnessMetricGateStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    NOT_MEASURED = "not_measured"
    NOT_APPLICABLE = "not_applicable"


class HarnessMetricComparison(StrEnum):
    GTE = "gte"
    LTE = "lte"
    EQ = "eq"


class HarnessMetricGate(V3Model):
    gate_id: str = Field(min_length=1, max_length=120)
    status: HarnessMetricGateStatus
    comparison: HarnessMetricComparison
    observed: float | None = None
    threshold: float | None = None
    sample_count: int = Field(default=0, ge=0)
    summary: str = Field(default="", max_length=600)


class HarnessModelUsageMetrics(V3Model):
    model_calls: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    cached_prompt_tokens: int = Field(default=0, ge=0)
    uncached_prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    provider_identities: tuple[str, ...] = Field(default_factory=tuple)
    model_identities: tuple[str, ...] = Field(default_factory=tuple)


class HarnessCacheMetrics(V3Model):
    agent_invocations: int = Field(default=0, ge=0)
    measured_samples: int = Field(default=0, ge=0)
    agent_cache_samples: int = Field(default=0, ge=0)
    missing_telemetry_samples: int = Field(default=0, ge=0)
    measured_prompt_tokens: int = Field(default=0, ge=0)
    measured_cached_prompt_tokens: int = Field(default=0, ge=0)
    overall_cache_hit_rate: float | None = None
    cold_start_samples: int = Field(default=0, ge=0)
    steady_state_samples: int = Field(default=0, ge=0)
    steady_state_prompt_tokens: int = Field(default=0, ge=0)
    steady_state_cached_prompt_tokens: int = Field(default=0, ge=0)
    steady_state_cache_hit_rate: float | None = None


class HarnessContextMetrics(V3Model):
    model_decisions: int = Field(default=0, ge=0)
    samples: int = Field(default=0, ge=0)
    missing_samples: int = Field(default=0, ge=0)
    malformed_samples: int = Field(default=0, ge=0)
    agent_instances: int = Field(default=0, ge=0)
    stable_prefix_changes: int = Field(default=0, ge=0)
    compaction_count: int = Field(default=0, ge=0)
    max_context_generation: int = Field(default=0, ge=0)
    max_history_entries: int = Field(default=0, ge=0)
    max_observation_pointers: int = Field(default=0, ge=0)
    max_evidence_pointers: int = Field(default=0, ge=0)
    max_prompt_tokens: int | None = None
    mean_prompt_tokens: float | None = None
    window_tokens: int | None = Field(default=None, ge=1)
    watermark_tokens: int | None = Field(default=None, ge=1)
    over_watermark_samples: int = Field(default=0, ge=0)
    max_prompt_to_watermark_ratio: float | None = Field(default=None, ge=0.0)
    max_compaction_retained_ratio: float | None = Field(default=None, ge=0.0)
    compaction_target_overrun_count: int = Field(default=0, ge=0)


class HarnessActiveToolMetrics(V3Model):
    samples: int = Field(default=0, ge=0)
    min_active_tools: int | None = None
    max_active_tools: int | None = None
    mean_active_tools: float | None = None
    min_resident_tools: int | None = None
    max_resident_tools: int | None = None
    max_control_actions: int = Field(default=0, ge=0)
    tool_surface_changes: int = Field(default=0, ge=0)
    distinct_tool_surfaces: int = Field(default=0, ge=0)


class HarnessToolLatencyMetrics(V3Model):
    samples: int = Field(default=0, ge=0)
    failed_samples: int = Field(default=0, ge=0)
    in_flight_samples: int = Field(default=0, ge=0)
    missing_samples: int = Field(default=0, ge=0)
    min_ms: float | None = Field(default=None, ge=0.0)
    mean_ms: float | None = Field(default=None, ge=0.0)
    p50_ms: float | None = Field(default=None, ge=0.0)
    p95_ms: float | None = Field(default=None, ge=0.0)
    max_ms: float | None = Field(default=None, ge=0.0)
    total_ms: float = Field(default=0.0, ge=0.0)
    slowest_capability_id: str = Field(default="", max_length=160)


class HarnessDelegationMetrics(V3Model):
    requests: int = Field(default=0, ge=0)
    rejected_requests: int = Field(default=0, ge=0)
    outcomes: int = Field(default=0, ge=0)
    completed: int = Field(default=0, ge=0)
    partial: int = Field(default=0, ge=0)
    blocked: int = Field(default=0, ge=0)
    unavailable: int = Field(default=0, ge=0)
    cancelled: int = Field(default=0, ge=0)
    failed: int = Field(default=0, ge=0)
    unknown: int = Field(default=0, ge=0)
    malformed_results: int = Field(default=0, ge=0)
    completed_rate: float | None = None
    evidence_bearing_results: int = Field(default=0, ge=0)
    evidence_bearing_rate: float | None = None
    evidence_refs_returned: int = Field(default=0, ge=0)
    unresolved_gap_count: int = Field(default=0, ge=0)
    steps_used: int = Field(default=0, ge=0)
    prompt_tokens: int = Field(default=0, ge=0)
    distinct_role_count: int = Field(default=0, ge=0)
    max_depth: int = Field(default=0, ge=0)


class HarnessMemoryMetrics(V3Model):
    policy_mode: str = "read_write"
    cross_run_policy_enabled: bool = False
    recall_samples: int = Field(default=0, ge=0)
    turns_with_recalls: int = Field(default=0, ge=0)
    recall_record_samples: int = Field(default=0, ge=0)
    agent_instance_record_samples: int = Field(default=0, ge=0)
    work_session_record_samples: int = Field(default=0, ge=0)
    project_record_samples: int = Field(default=0, ge=0)
    global_knowledge_record_samples: int = Field(default=0, ge=0)
    cross_run_record_samples: int = Field(default=0, ge=0)
    max_records_per_turn: int = Field(default=0, ge=0)
    scope_violation_count: int = Field(default=0, ge=0)


class HarnessRecoveryMetrics(V3Model):
    resume_count: int = Field(default=0, ge=0)
    tool_recovery_count: int = Field(default=0, ge=0)
    delegation_recovery_count: int = Field(default=0, ge=0)
    evaluator_recovery_count: int = Field(default=0, ge=0)
    replayed_pending_action_count: int = Field(default=0, ge=0)
    cleanup_unverified_terminal_events: int = Field(default=0, ge=0)

    @property
    def recovery_count(self) -> int:
        return (
            self.tool_recovery_count
            + self.delegation_recovery_count
            + self.evaluator_recovery_count
        )


class HarnessContextSample(V3Model):
    schema_version: Literal["netsec.runtime_v3_harness_context/1"] = (
        HARNESS_CONTEXT_SAMPLE_SCHEMA_VERSION
    )
    agent_instance_id: str = Field(min_length=1, max_length=240)
    context_generation: int = Field(default=0, ge=0)
    stable_prefix_sha256: str = Field(default="", max_length=128)
    history_entry_count: int = Field(default=0, ge=0)
    recent_observation_count: int = Field(default=0, ge=0)
    evidence_pointer_count: int = Field(default=0, ge=0)
    active_tool_count: int = Field(default=0, ge=0)
    resident_tool_count: int = Field(default=0, ge=0)
    active_tool_surface_sha256: str = Field(default="", max_length=128)
    allowed_action_count: int = Field(default=0, ge=0)
    memory_recall_count: int = Field(default=0, ge=0)
    memory_agent_instance_count: int = Field(default=0, ge=0)
    memory_work_session_count: int = Field(default=0, ge=0)
    memory_project_count: int = Field(default=0, ge=0)
    memory_global_knowledge_count: int = Field(default=0, ge=0)
    memory_scope_violation_count: int = Field(default=0, ge=0)
    context_selection_mode: Literal["legacy", "proof_graph"] = "legacy"
    proof_node_count: int = Field(default=0, ge=0)
    proof_edge_count: int = Field(default=0, ge=0)
    proof_requirement_open_count: int = Field(default=0, ge=0)
    proof_requirement_satisfied_count: int = Field(default=0, ge=0)
    proof_branch_count: int = Field(default=0, ge=0)
    proof_branch_satisfied_count: int = Field(default=0, ge=0)
    proof_frontier_count: int = Field(default=0, ge=0)


class HarnessMetricsReport(V3Model):
    schema_version: Literal["netsec.runtime_v3_harness_metrics/1"] = (
        HARNESS_METRICS_SCHEMA_VERSION
    )
    status: HarnessMetricsStatus = HarnessMetricsStatus.INCOMPLETE
    model_usage: HarnessModelUsageMetrics = Field(
        default_factory=HarnessModelUsageMetrics
    )
    cache: HarnessCacheMetrics = Field(default_factory=HarnessCacheMetrics)
    context: HarnessContextMetrics = Field(default_factory=HarnessContextMetrics)
    active_tools: HarnessActiveToolMetrics = Field(
        default_factory=HarnessActiveToolMetrics
    )
    tool_latency: HarnessToolLatencyMetrics = Field(
        default_factory=HarnessToolLatencyMetrics
    )
    delegation: HarnessDelegationMetrics = Field(
        default_factory=HarnessDelegationMetrics
    )
    memory: HarnessMemoryMetrics = Field(default_factory=HarnessMemoryMetrics)
    recovery: HarnessRecoveryMetrics = Field(default_factory=HarnessRecoveryMetrics)
    gates: tuple[HarnessMetricGate, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def validate_status(self) -> HarnessMetricsReport:
        if not self.gates:
            if self.status is not HarnessMetricsStatus.INCOMPLETE:
                raise ValueError("harness metrics without gates must be incomplete")
            return self
        statuses = {gate.status for gate in self.gates}
        expected = (
            HarnessMetricsStatus.FAILED
            if HarnessMetricGateStatus.FAILED in statuses
            else HarnessMetricsStatus.INCOMPLETE
            if HarnessMetricGateStatus.NOT_MEASURED in statuses
            else HarnessMetricsStatus.PASSED
        )
        if self.status is not expected:
            raise ValueError(
                f"harness metrics status {self.status.value} does not match gates: "
                f"{expected.value}"
            )
        return self
