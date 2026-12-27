"""Typed operator-facing views for Runtime V3 long-term memory."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field

from .runtime_v3_product_base import ProductModel, utc_now
from .runtime_v3_product_models import ProjectMemoryPolicy


class ProjectMemoryRecordView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project_memory_record/1"] = (
        "netsec.runtime_v3_project_memory_record/1"
    )
    memory_id: str
    layer: str
    scope_key: str
    project_id: str = ""
    work_session_id: str = ""
    run_id: str = ""
    agent_instance_id: str = ""
    task_id: str = ""
    kind: str = ""
    target: str = ""
    summary: str = ""
    trust_status: str = "candidate"
    confidence: float = 0.0
    source_kind: str = ""
    source_ref: str = ""
    source_run_id: str = ""
    source_observation_id: str = ""
    source_agent_instance_id: str = ""
    source_evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None = None
    promoted_at: datetime | None = None
    promoted_by: str = ""
    promotion_reason: str = ""
    deleted_at: datetime | None = None
    deletion_reason: str = ""
    active: bool = True


class ProjectMemoryAuditView(ProductModel):
    audit_id: str
    memory_id: str
    layer: str
    action: str
    actor: str
    reason: str = ""
    occurred_at: datetime


class ProjectMemoryView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project_memory/1"] = (
        "netsec.runtime_v3_project_memory/1"
    )
    project_id: str
    work_session_id: str = ""
    layers: tuple[str, ...] = Field(default_factory=tuple)
    backend_enabled: bool
    backend: Literal["sqlite", "disabled"] = "sqlite"
    policy: ProjectMemoryPolicy
    include_deleted: bool = False
    records: tuple[ProjectMemoryRecordView, ...] = Field(default_factory=tuple)
    audit: tuple[ProjectMemoryAuditView, ...] = Field(default_factory=tuple)
    total_count: int = Field(default=0, ge=0)
    active_count: int = Field(default=0, ge=0)
    tombstone_count: int = Field(default=0, ge=0)
    generated_at: datetime = Field(default_factory=utc_now)


class ProjectMemoryDeleteResponse(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project_memory_delete/1"] = (
        "netsec.runtime_v3_project_memory_delete/1"
    )
    project_id: str
    memory_id: str
    deleted: bool
    generated_at: datetime = Field(default_factory=utc_now)


__all__ = [
    "ProjectMemoryAuditView",
    "ProjectMemoryDeleteResponse",
    "ProjectMemoryRecordView",
    "ProjectMemoryView",
]
