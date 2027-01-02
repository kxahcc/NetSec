from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field

from .base import V3Model, utc_now
from .models import ActionErrorCode, ArtifactRef


TRACE_EXCHANGE_SCHEMA_VERSION = "netsec.runtime_v3_trace_exchange/1"
TOOL_TRACE_SCHEMA_VERSION = "netsec.runtime_v3_tool_invocation_trace/1"
RUNTIME_LOG_SCHEMA_VERSION = "netsec.runtime_v3_runtime_log/1"


class TraceExchangeStatus(StrEnum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"


class TraceCaptureStatus(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    UNAVAILABLE = "unavailable"


class RuntimeLogSeverity(StrEnum):
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class TraceSegmentKind(StrEnum):
    MESSAGE = "message"
    TOOL_CATALOG = "tool_catalog"
    REQUEST_OPTIONS = "request_options"
    PROVIDER_RESPONSE = "provider_response"


class TraceInvocationContext(V3Model):
    """Execution identity supplied by the caller for one model exchange."""

    trace_id: str = Field(min_length=1, max_length=240)
    run_id: str = Field(min_length=1, max_length=240)
    project_id: str = Field(default="", max_length=240)
    work_session_id: str = Field(default="", max_length=240)
    agent_instance_id: str = Field(min_length=1, max_length=240)
    parent_agent_instance_id: str = Field(default="", max_length=240)
    operation_id: str = Field(default="agent.decide", max_length=160)
    step: int = Field(default=0, ge=0)
    attempt: int = Field(default=1, ge=1)
    role: str = Field(default="", max_length=160)
    metadata: dict[str, Any] = Field(default_factory=dict)


class TraceSegment(V3Model):
    schema_version: Literal["netsec.runtime_v3_trace_exchange/1"] = (
        TRACE_EXCHANGE_SCHEMA_VERSION
    )
    exchange_id: str = Field(min_length=1, max_length=240)
    position: int = Field(ge=0)
    kind: TraceSegmentKind
    label: str = Field(default="", max_length=240)
    artifact: ArtifactRef
    original_sha256: str = Field(default="", max_length=64)
    original_size_bytes: int = Field(ge=0)
    truncated: bool = False
    omitted: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class ModelExchangeTrace(V3Model):
    schema_version: Literal["netsec.runtime_v3_trace_exchange/1"] = (
        TRACE_EXCHANGE_SCHEMA_VERSION
    )
    exchange_id: str = Field(min_length=1, max_length=240)
    trace_id: str = Field(min_length=1, max_length=240)
    run_id: str = Field(min_length=1, max_length=240)
    project_id: str = Field(default="", max_length=240)
    work_session_id: str = Field(default="", max_length=240)
    agent_instance_id: str = Field(min_length=1, max_length=240)
    parent_agent_instance_id: str = Field(default="", max_length=240)
    operation_id: str = Field(default="agent.decide", max_length=160)
    step: int = Field(default=0, ge=0)
    attempt: int = Field(default=1, ge=1)
    role: str = Field(default="", max_length=160)
    provider_identity: str = Field(default="", max_length=240)
    model_identity: str = Field(default="", max_length=240)
    status: TraceExchangeStatus = TraceExchangeStatus.PENDING
    capture_status: TraceCaptureStatus = TraceCaptureStatus.COMPLETE
    provider_request_id: str = Field(default="", max_length=240)
    error_code: str = Field(default="", max_length=120)
    error_summary: str = Field(default="", max_length=1000)
    retryable: bool = False
    request_sha256: str = Field(default="", max_length=64)
    response_sha256: str = Field(default="", max_length=64)
    prompt_tokens: int = Field(default=0, ge=0)
    cached_prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    estimated_cost_usd: float | None = Field(default=None, ge=0.0)
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    segments: tuple[TraceSegment, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)


class TraceRequestView(V3Model):
    exchange_id: str = Field(min_length=1, max_length=240)
    messages: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    request_options: dict[str, Any] = Field(default_factory=dict)
    complete: bool = False
    truncated: bool = False
    missing_positions: tuple[int, ...] = Field(default_factory=tuple)


class TraceResponseView(V3Model):
    exchange_id: str = Field(min_length=1, max_length=240)
    payload: dict[str, Any] | None = None
    complete: bool = False
    truncated: bool = False
    missing_segment: bool = True


class ToolInvocationTrace(V3Model):
    """Structured correlation view embedded in existing tool Run events."""

    schema_version: Literal["netsec.runtime_v3_tool_invocation_trace/1"] = (
        TOOL_TRACE_SCHEMA_VERSION
    )
    trace_id: str = Field(min_length=1, max_length=240)
    run_id: str = Field(min_length=1, max_length=240)
    project_id: str = Field(default="", max_length=240)
    work_session_id: str = Field(default="", max_length=240)
    agent_instance_id: str = Field(default="", max_length=240)
    step: int = Field(ge=0)
    action_id: str = Field(min_length=1, max_length=240)
    tool_call_id: str = Field(min_length=1, max_length=240)
    capability_id: str = Field(min_length=1, max_length=240)
    provider: str = Field(default="", max_length=240)
    provider_version: str = Field(default="", max_length=160)
    effect_class: str = Field(default="", max_length=80)
    target: str = Field(default="", max_length=4000)
    arguments_sha256: str = Field(default="", max_length=64)
    argument_keys: tuple[str, ...] = Field(default_factory=tuple)
    arguments: dict[str, Any] = Field(default_factory=dict)
    intent_id: str = Field(default="", max_length=240)
    lease_id: str = Field(default="", max_length=240)
    fencing_token: int | None = Field(default=None, ge=1)
    target_generation: int | None = Field(default=None, ge=1)
    outcome: Literal[
        "running",
        "ok",
        "blocked",
        "error",
        "pending",
        "unknown",
        "crashed",
    ] = "running"
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_ms: int = Field(default=0, ge=0)
    retry_count: int | None = Field(default=None, ge=0)
    timeout: bool = False
    reused_cache: bool = False
    budget_decision: str = Field(default="", max_length=80)
    policy_decision: str = Field(default="", max_length=80)
    side_effect_possible: bool = False
    cleanup_required: bool = False
    cleanup_verified: bool | None = None
    observation_id: str = Field(default="", max_length=240)
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_ids: tuple[str, ...] = Field(default_factory=tuple)
    error_code: ActionErrorCode | None = None
    error_summary: str = Field(default="", max_length=1000)


class StructuredRuntimeLog(V3Model):
    """Bounded, correlated projection over canonical Run events."""

    schema_version: Literal["netsec.runtime_v3_runtime_log/1"] = (
        RUNTIME_LOG_SCHEMA_VERSION
    )
    log_id: str = Field(min_length=1, max_length=240)
    trace_id: str = Field(min_length=1, max_length=240)
    run_id: str = Field(min_length=1, max_length=240)
    project_id: str = Field(default="", max_length=240)
    work_session_id: str = Field(default="", max_length=240)
    agent_instance_id: str = Field(default="", max_length=240)
    sequence: int = Field(ge=1)
    step: int | None = Field(default=None, ge=0)
    occurred_at: datetime
    actor: str = Field(default="", max_length=120)
    event_type: str = Field(min_length=1, max_length=160)
    severity: RuntimeLogSeverity = RuntimeLogSeverity.INFO
    category: str = Field(default="runtime", max_length=120)
    error_code: str = Field(default="", max_length=120)
    message_template: str = Field(min_length=1, max_length=240)
    summary: str = Field(default="", max_length=1000)
    action_id: str = Field(default="", max_length=240)
    tool_call_id: str = Field(default="", max_length=240)
    observation_id: str = Field(default="", max_length=240)
    evidence_id: str = Field(default="", max_length=240)
    lease_id: str = Field(default="", max_length=240)
    target_generation: int | None = Field(default=None, ge=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


__all__ = [
    "TRACE_EXCHANGE_SCHEMA_VERSION",
    "TOOL_TRACE_SCHEMA_VERSION",
    "RUNTIME_LOG_SCHEMA_VERSION",
    "ModelExchangeTrace",
    "RuntimeLogSeverity",
    "StructuredRuntimeLog",
    "ToolInvocationTrace",
    "TraceCaptureStatus",
    "TraceExchangeStatus",
    "TraceInvocationContext",
    "TraceRequestView",
    "TraceResponseView",
    "TraceSegment",
    "TraceSegmentKind",
]
