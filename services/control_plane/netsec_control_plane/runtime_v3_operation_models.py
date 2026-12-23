"""Typed product read models for Runtime V3 sustained operations."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field

from .runtime_v3_product_base import ProductModel, utc_now


OPERATION_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_sustained_operation_view/1"
OPERATION_LIST_SCHEMA_VERSION = "netsec.runtime_v3_sustained_operation_list/1"


class OperationWaitView(ProductModel):
    kind: Literal["", "timer", "signal"] = ""
    reason: str = ""
    signal: str = ""
    next_wakeup_at: datetime | None = None


class OperationRunView(ProductModel):
    sequence: int = Field(ge=1)
    run_id: str
    status: str = "planned"
    terminal_reason: str = ""
    step_count: int = Field(default=0, ge=0)
    resume_attempts: int = Field(default=0, ge=0)
    updated_at: datetime
    cleanup_pending: bool = False
    cleanup_unverified: bool = False


class OperationPolicyView(ProductModel):
    max_runs: int = Field(ge=1)
    max_total_steps: int = Field(ge=1)
    max_duration_seconds: int = Field(ge=1)
    max_resume_attempts: int = Field(ge=0)
    retry_backoff_seconds: int = Field(ge=0)
    auto_resume_reasons: tuple[str, ...] = Field(default_factory=tuple)
    continue_after_statuses: tuple[str, ...] = Field(default_factory=tuple)
    continue_after_reasons: tuple[str, ...] = Field(default_factory=tuple)


class OperationBudgetView(ProductModel):
    runs_started: int = Field(ge=0)
    max_runs: int = Field(ge=1)
    remaining_runs: int = Field(ge=0)
    total_steps: int = Field(ge=0)
    max_total_steps: int = Field(ge=1)
    remaining_steps: int = Field(ge=0)
    elapsed_seconds: int = Field(ge=0)
    max_duration_seconds: int = Field(ge=1)
    remaining_seconds: int = Field(ge=0)


class OperationCleanupView(ProductModel):
    pending_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    unverified_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    clear: bool = True


class SustainedOperationView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_sustained_operation_view/1"
    ] = OPERATION_VIEW_SCHEMA_VERSION
    operation_id: str
    project_id: str
    work_session_id: str
    objective: str
    status: Literal[
        "active",
        "waiting",
        "paused",
        "succeeded",
        "partial",
        "failed",
        "cancelled",
    ]
    task_type: str = ""
    target_context: str = ""
    continuity_mode: str = ""
    preset_id: str = ""
    agent_role: str = ""
    environment_profile: str = ""
    current_run_id: str = ""
    current_run_status: str = ""
    current_run_terminal_reason: str = ""
    runs_started: int = Field(default=0, ge=0)
    active_run_count: int = Field(default=0, ge=0)
    wait: OperationWaitView = Field(default_factory=OperationWaitView)
    policy: OperationPolicyView
    budget: OperationBudgetView
    cleanup: OperationCleanupView = Field(default_factory=OperationCleanupView)
    runs: tuple[OperationRunView, ...] = Field(default_factory=tuple)
    runs_truncated: bool = False
    can_pause: bool = False
    can_resume: bool = False
    can_cancel: bool = False
    can_signal: bool = False
    version: int = Field(ge=1)
    created_at: datetime
    updated_at: datetime
    last_activity_at: datetime
    generated_at: datetime = Field(default_factory=utc_now)


class SustainedOperationListView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_sustained_operation_list/1"
    ] = OPERATION_LIST_SCHEMA_VERSION
    project_id: str
    include_terminal: bool = False
    operations: tuple[SustainedOperationView, ...] = Field(default_factory=tuple)
    total: int = Field(default=0, ge=0)
    generated_at: datetime = Field(default_factory=utc_now)


class OperationControlRequest(ProductModel):
    reason: str = Field(default="operator_request", max_length=800)


class OperationResumeRequest(ProductModel):
    reason: str = Field(default="operator_resume", max_length=800)
    max_total_steps: int | None = Field(default=None, ge=1, le=10_000_000)


class OperationSignalRequest(ProductModel):
    signal: str = Field(min_length=1, max_length=160)
    reason: str = Field(default="operator_signal", max_length=800)
