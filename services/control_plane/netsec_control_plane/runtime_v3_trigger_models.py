"""Typed V4.2 trigger-rule, dispatch and queue contracts."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field, field_validator

from .runtime_v3_assessment_models import (
    TriggerConditionKind,
    TriggerRuleDefinition,
    assert_trigger_metadata_free,
)
from .runtime_v3_product_base import ProductModel, utc_now


TRIGGER_RULE_RECORD_SCHEMA_VERSION = "netsec.runtime_v3_trigger_rule_record/1"
TRIGGER_RULE_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_trigger_rule_view/1"
TRIGGER_DISPATCH_SCHEMA_VERSION = "netsec.runtime_v3_trigger_dispatch/1"
TRIGGER_DISPATCH_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_trigger_dispatch_view/1"
TRIGGER_AUDIT_SCHEMA_VERSION = "netsec.runtime_v3_trigger_audit/1"
TRIGGER_BATCH_SCHEMA_VERSION = "netsec.runtime_v3_trigger_dispatch_batch/1"


class TriggerDispatchStatus(StrEnum):
    QUEUED = "queued"
    BLOCKED = "blocked"
    LEASED = "leased"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


ACTIVE_DISPATCH_STATUSES = frozenset(
    {
        TriggerDispatchStatus.QUEUED,
        TriggerDispatchStatus.BLOCKED,
        TriggerDispatchStatus.LEASED,
        TriggerDispatchStatus.RUNNING,
    }
)


class TriggerRuleRecord(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_trigger_rule_record/1"
    ] = TRIGGER_RULE_RECORD_SCHEMA_VERSION
    definition: TriggerRuleDefinition
    next_run_at: datetime | None = None
    last_enqueued_at: datetime | None = None
    last_event_at: datetime | None = None
    run_count_total: int = Field(default=0, ge=0)
    run_count_day: int = Field(default=0, ge=0)
    run_day_key: str = ""
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    archived_at: datetime | None = None
    revision: int = Field(default=1, ge=1)

    @property
    def rule_id(self) -> str:
        return self.definition.rule_id

    @property
    def project_id(self) -> str:
        return self.definition.project_id


class TriggerRuleView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_trigger_rule_view/1"
    ] = TRIGGER_RULE_VIEW_SCHEMA_VERSION
    rule: TriggerRuleDefinition
    next_run_at: datetime | None = None
    last_enqueued_at: datetime | None = None
    run_count_total: int = Field(default=0, ge=0)
    run_count_today: int = Field(default=0, ge=0)
    archived_at: datetime | None = None
    active_dispatch_count: int = Field(default=0, ge=0)
    queued_dispatch_count: int = Field(default=0, ge=0)
    revision: int = Field(default=1, ge=1)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class TriggerRuleUpdateRequest(ProductModel):
    enabled: bool | None = None
    condition_kind: TriggerConditionKind | None = None
    interval_seconds: int | None = Field(default=None, ge=60, le=2_592_000)
    event_type: str | None = Field(default=None, max_length=160)
    cooldown_seconds: int | None = Field(default=None, ge=0, le=86_400)
    max_runs_per_day: int | None = Field(default=None, ge=1, le=100)
    max_total_runs: int | None = Field(default=None, ge=1, le=10_000)
    budget_tokens: int | None = Field(default=None, ge=0)
    requires_confirmation: bool | None = None
    stop_condition: str | None = Field(default=None, max_length=1000)
    metadata: dict[str, object] | None = None
    reason: str = Field(default="trigger rule updated", max_length=1000)
    actor_id: str = Field(default="operator", min_length=1, max_length=160)

    @field_validator("metadata")
    @classmethod
    def reject_execution_controls(
        cls,
        value: dict[str, object] | None,
    ) -> dict[str, object] | None:
        if value is not None:
            assert_trigger_metadata_free(value)
        return value


class TriggerRuleArchiveRequest(ProductModel):
    reason: str = Field(default="trigger rule archived", max_length=1000)
    actor_id: str = Field(default="operator", min_length=1, max_length=160)


class TriggerDispatchCreateRequest(ProductModel):
    idempotency_key: str = Field(default="", max_length=200)
    scheduled_for: datetime | None = None
    reason: str = Field(default="manual trigger", max_length=1000)
    actor_id: str = Field(default="operator", min_length=1, max_length=160)


class TriggerDispatchCancelRequest(ProductModel):
    reason: str = Field(default="operator cancelled trigger dispatch", max_length=1000)
    actor_id: str = Field(default="operator", min_length=1, max_length=160)


class TriggerDispatchConfirmRequest(ProductModel):
    actor_id: str = Field(default="operator", min_length=1, max_length=160)


class TriggerDispatchRecord(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_trigger_dispatch/1"
    ] = TRIGGER_DISPATCH_SCHEMA_VERSION
    dispatch_id: str
    rule_id: str
    project_id: str
    work_item_id: str = ""
    template_id: str = ""
    intent: TriggerConditionKind = TriggerConditionKind.MANUAL
    reason: str = ""
    idempotency_key: str = ""
    status: TriggerDispatchStatus = TriggerDispatchStatus.QUEUED
    blocked_scope: str = ""
    error_code: str = ""
    error_message: str = ""
    scheduled_for: datetime = Field(default_factory=utc_now)
    queued_at: datetime = Field(default_factory=utc_now)
    not_before: datetime = Field(default_factory=utc_now)
    lease_owner: str = ""
    lease_expires_at: datetime | None = None
    attempt_count: int = Field(default=0, ge=0)
    run_id: str = ""
    work_session_id: str = ""
    config_snapshot_id: str = ""
    operation_id: str = ""
    metadata: dict[str, object] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    revision: int = Field(default=1, ge=1)


class TriggerAuditEvent(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_trigger_audit/1"
    ] = TRIGGER_AUDIT_SCHEMA_VERSION
    event_id: str
    rule_id: str = ""
    dispatch_id: str = ""
    project_id: str
    event_type: str
    actor_id: str = "operator"
    summary: str = ""
    metadata: dict[str, object] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)


class TriggerDispatchView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_trigger_dispatch_view/1"
    ] = TRIGGER_DISPATCH_VIEW_SCHEMA_VERSION
    dispatch: TriggerDispatchRecord
    audit: tuple[TriggerAuditEvent, ...] = Field(default_factory=tuple)


class TriggerDispatchBatchView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_trigger_dispatch_batch/1"
    ] = TRIGGER_BATCH_SCHEMA_VERSION
    generated_at: datetime = Field(default_factory=utc_now)
    reconciled: int = Field(default=0, ge=0)
    processed: int = Field(default=0, ge=0)
    launched: int = Field(default=0, ge=0)
    blocked: int = Field(default=0, ge=0)
    dispatches: tuple[TriggerDispatchView, ...] = Field(default_factory=tuple)


__all__ = [
    "ACTIVE_DISPATCH_STATUSES",
    "TRIGGER_BATCH_SCHEMA_VERSION",
    "TriggerAuditEvent",
    "TriggerConditionKind",
    "TriggerDispatchBatchView",
    "TriggerDispatchCancelRequest",
    "TriggerDispatchConfirmRequest",
    "TriggerDispatchCreateRequest",
    "TriggerDispatchRecord",
    "TriggerDispatchStatus",
    "TriggerDispatchView",
    "TriggerRuleArchiveRequest",
    "TriggerRuleDefinition",
    "TriggerRuleRecord",
    "TriggerRuleUpdateRequest",
    "TriggerRuleView",
]
