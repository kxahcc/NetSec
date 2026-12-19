from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field

from .models import V3Model, utc_now


class MemoryLayer(StrEnum):
    AGENT_INSTANCE = "agent_instance"
    WORK_SESSION = "work_session"
    PROJECT = "project"
    GLOBAL_KNOWLEDGE = "global_knowledge"


class MemoryTrustStatus(StrEnum):
    CANDIDATE = "candidate"
    CONFIRMED = "confirmed"


class MemoryAuditAction(StrEnum):
    WRITTEN = "written"
    PROMOTED = "promoted"
    EXPIRED = "expired"
    DELETED = "deleted"


class MemoryRecord(V3Model):
    """Durable internal memory record.

    This model is an audit/store contract. Model context projects only the
    bounded, redacted fields returned by the MemoryPort; internal ids and source
    handles never leave the platform boundary.
    """

    schema_version: Literal["netsec.runtime_v3_memory_record/1"] = (
        "netsec.runtime_v3_memory_record/1"
    )
    memory_id: str = Field(min_length=1, max_length=160)
    layer: MemoryLayer
    scope_key: str = Field(min_length=1, max_length=320)
    project_id: str = Field(default="", max_length=240)
    work_session_id: str = Field(default="", max_length=240)
    run_id: str = Field(default="", max_length=240)
    agent_instance_id: str = Field(default="", max_length=240)
    task_id: str = Field(default="", max_length=240)
    kind: str = Field(default="observation", max_length=80)
    target: str = Field(default="", max_length=400)
    summary: str = Field(default="", max_length=1200)
    trust_status: MemoryTrustStatus = MemoryTrustStatus.CANDIDATE
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    source_kind: str = Field(default="observation", max_length=80)
    source_ref: str = Field(default="", max_length=240)
    source_run_id: str = Field(default="", max_length=240)
    source_observation_id: str = Field(default="", max_length=240)
    source_agent_instance_id: str = Field(default="", max_length=240)
    source_evidence_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=32)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple, max_length=32)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None
    promoted_at: datetime | None = None
    promoted_by: str = Field(default="", max_length=80)
    promotion_reason: str = Field(default="", max_length=400)
    deleted_at: datetime | None = None
    deletion_reason: str = Field(default="", max_length=160)
