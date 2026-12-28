from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from netsec_runtime_v3_contracts import (
    MAX_TASK_OBJECTIVE_CHARS,
    RunStatus,
    TerminationReason,
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class OperationModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class OperationStatus(StrEnum):
    ACTIVE = "active"
    WAITING = "waiting"
    PAUSED = "paused"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_OPERATION_STATUSES = frozenset(
    {
        OperationStatus.SUCCEEDED,
        OperationStatus.PARTIAL,
        OperationStatus.FAILED,
        OperationStatus.CANCELLED,
    }
)


class OperationWaitKind(StrEnum):
    NONE = ""
    TIMER = "timer"
    SIGNAL = "signal"


class OperationWait(OperationModel):
    kind: OperationWaitKind = OperationWaitKind.NONE
    reason: str = Field(default="", max_length=400)
    signal: str = Field(default="", max_length=160)
    next_wakeup_at: datetime | None = None

    @model_validator(mode="after")
    def validate_shape(self) -> OperationWait:
        if self.kind == OperationWaitKind.TIMER and self.next_wakeup_at is None:
            raise ValueError("timer wait requires next_wakeup_at")
        if self.kind == OperationWaitKind.SIGNAL and not self.signal:
            raise ValueError("signal wait requires signal")
        return self


_RESUMABLE_WAITS = frozenset(
    {
        TerminationReason.EVALUATOR_PENDING,
        TerminationReason.VERIFICATION_PENDING,
        TerminationReason.PROVIDER_FAILED,
        TerminationReason.MODEL_PROTOCOL_FAILED,
        TerminationReason.PLATFORM_FAILED,
    }
)


class SustainedOperationPolicy(OperationModel):
    max_runs: int = Field(default=8, ge=1, le=10000)
    max_total_steps: int = Field(default=1024, ge=1, le=10_000_000)
    max_duration_seconds: int = Field(default=86400, ge=1, le=31_536_000)
    max_resume_attempts: int = Field(default=3, ge=0, le=1000)
    retry_backoff_seconds: int = Field(default=30, ge=0, le=86400)
    auto_resume_reasons: tuple[TerminationReason, ...] = Field(
        default_factory=lambda: tuple(_RESUMABLE_WAITS)
    )
    continue_after_statuses: tuple[RunStatus, ...] = Field(default_factory=tuple)
    continue_after_reasons: tuple[TerminationReason, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def validate_policy(self) -> SustainedOperationPolicy:
        if len(self.auto_resume_reasons) != len(set(self.auto_resume_reasons)):
            raise ValueError("auto_resume_reasons contains duplicates")
        if set(self.auto_resume_reasons) - _RESUMABLE_WAITS:
            raise ValueError("auto_resume_reasons contains a non-resumable reason")
        terminal = {RunStatus.SUCCEEDED, RunStatus.PARTIAL, RunStatus.FAILED}
        if len(self.continue_after_statuses) != len(
            set(self.continue_after_statuses)
        ) or set(self.continue_after_statuses) - terminal:
            raise ValueError("continue_after_statuses must be unique terminal states")
        if len(self.continue_after_reasons) != len(
            set(self.continue_after_reasons)
        ):
            raise ValueError("continue_after_reasons contains duplicates")
        return self


class SustainedOperationSpec(OperationModel):
    schema_version: Literal["netsec.sustained_operation_spec/1"] = (
        "netsec.sustained_operation_spec/1"
    )
    operation_id: str = Field(min_length=1, max_length=240)
    project_id: str = Field(min_length=1, max_length=240)
    work_session_id: str = Field(min_length=1, max_length=240)
    objective: str = Field(min_length=1, max_length=MAX_TASK_OBJECTIVE_CHARS)
    run_template: dict[str, Any]
    policy: SustainedOperationPolicy = Field(
        default_factory=SustainedOperationPolicy
    )
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_template(self) -> SustainedOperationSpec:
        if not self.run_template:
            raise ValueError("run_template is required")
        return self


class OperationRunRecord(OperationModel):
    operation_id: str
    sequence: int = Field(ge=1)
    run_id: str
    status: RunStatus = RunStatus.PLANNED
    terminal_reason: str = ""
    event_cursor: int = Field(default=0, ge=0)
    step_count: int = Field(default=0, ge=0)
    resume_attempts: int = Field(default=0, ge=0)
    updated_at: datetime = Field(default_factory=utc_now)


class SustainedOperationState(OperationModel):
    schema_version: Literal["netsec.sustained_operation_state/1"] = (
        "netsec.sustained_operation_state/1"
    )
    status: OperationStatus = OperationStatus.ACTIVE
    current_run_id: str = ""
    total_steps: int = Field(default=0, ge=0)
    runs: tuple[OperationRunRecord, ...] = Field(default_factory=tuple)
    wait: OperationWait = Field(default_factory=OperationWait)
    cancel_requested: bool = False
    accepted_signal: str = ""
    accepted_signal_run_id: str = ""
    last_consumed_signal_cursor: int = Field(default=0, ge=0)

    @property
    def runs_started(self) -> int:
        return len(self.runs)

    def find_run(self, run_id: str) -> OperationRunRecord | None:
        return next((run for run in self.runs if run.run_id == run_id), None)


class OperationLease(OperationModel):
    operation_id: str
    owner_id: str
    revision: int = Field(ge=1)
    expires_at: datetime


class SustainedOperationSnapshot(OperationModel):
    spec: SustainedOperationSpec
    state: SustainedOperationState
    version: int = Field(ge=1)
    created_at: datetime
    updated_at: datetime

    @property
    def runs(self) -> tuple[OperationRunRecord, ...]:
        return self.state.runs
