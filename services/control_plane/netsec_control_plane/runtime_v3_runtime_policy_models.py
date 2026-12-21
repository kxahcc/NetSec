"""Typed contracts for V4.5 runtime policy, audit and local notifications."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AdmissionPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    max_active_runs_global: int = Field(default=0, ge=0, le=10_000)
    max_active_runs_per_project: int = Field(default=0, ge=0, le=10_000)
    max_active_runs_per_session: Literal[1] = 1


class TriggerQuotaPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    max_dispatches_per_day_global: int = Field(default=0, ge=0, le=1_000_000)
    max_active_dispatches_global: int = Field(default=0, ge=0, le=10_000)
    max_tokens_per_day_global: int = Field(default=0, ge=0, le=10_000_000_000)


class NotificationPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = True
    retention_limit: int = Field(default=200, ge=1, le=100_000)


class RuntimePolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_policy/1"] = (
        "netsec.runtime_v3_policy/1"
    )
    admission: AdmissionPolicy = Field(default_factory=AdmissionPolicy)
    triggers: TriggerQuotaPolicy = Field(default_factory=TriggerQuotaPolicy)
    notifications: NotificationPolicy = Field(default_factory=NotificationPolicy)


class RuntimePolicyRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    document: RuntimePolicyDocument
    revision: int = Field(ge=0)
    source: Literal["runtime_config", "runtime_defaults"]
    updated_at: datetime
    updated_by: str


class RuntimePolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    admission: AdmissionPolicy
    triggers: TriggerQuotaPolicy
    notifications: NotificationPolicy
    expected_revision: int | None = Field(default=None, ge=0)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="operator updated runtime policy", max_length=1000)


class RuntimePolicyAuditRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    audit_id: str
    revision: int
    actor_id: str
    reason: str
    before: RuntimePolicyDocument
    after: RuntimePolicyDocument
    created_at: datetime


class RuntimePolicyView(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_runtime_policy_view/1"] = (
        "netsec.runtime_v3_runtime_policy_view/1"
    )
    policy: RuntimePolicyDocument
    revision: int
    source: Literal["runtime_config", "runtime_defaults"]
    updated_at: datetime
    updated_by: str
    sources: dict[str, str] = Field(default_factory=dict)
    consumers: dict[str, str] = Field(default_factory=dict)
    apply_modes: dict[str, str] = Field(default_factory=dict)
    live: dict[str, Any] = Field(default_factory=dict)
    audit: tuple[RuntimePolicyAuditRecord, ...] = Field(default_factory=tuple)


class NotificationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    notification_id: str
    project_id: str = ""
    run_id: str
    event_kind: str
    severity: Literal["info", "warning", "error"]
    title: str
    message: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    read_at: datetime | None = None
    dedupe_key: str


class NotificationInboxView(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_notifications/1"] = (
        "netsec.runtime_v3_notifications/1"
    )
    enabled: bool
    retention_limit: int
    unread_count: int
    total_count: int
    items: tuple[NotificationRecord, ...] = Field(default_factory=tuple)


class NotificationMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_notification_mutation/1"] = (
        "netsec.runtime_v3_notification_mutation/1"
    )
    updated: int = Field(ge=0)
    unread_count: int = Field(ge=0)
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


__all__ = [
    "AdmissionPolicy",
    "NotificationInboxView",
    "NotificationMutationResponse",
    "NotificationPolicy",
    "NotificationRecord",
    "RuntimePolicyAuditRecord",
    "RuntimePolicyDocument",
    "RuntimePolicyRecord",
    "RuntimePolicyUpdateRequest",
    "RuntimePolicyView",
    "TriggerQuotaPolicy",
]
