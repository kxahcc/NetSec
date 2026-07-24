from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

KNOWLEDGE_SCHEMA_VERSION = "v2.knowledge/1"
KNOWLEDGE_SOURCE_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.:-]{1,159}$")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class KnowledgeSourceType(StrEnum):
    BUILTIN = "builtin"
    IMPORTED_FILE = "imported_file"
    WEB = "web"
    TOOL_DOC = "tool_doc"
    UPSTREAM = "upstream"
    EXPERIMENT = "experiment"


class KnowledgeStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    DISABLED = "disabled"
    DEPRECATED = "deprecated"
    REJECTED = "rejected"


class KnowledgeTrustLevel(StrEnum):
    BUILTIN_REVIEWED = "builtin_reviewed"
    OPERATOR_REVIEWED = "operator_reviewed"
    UPSTREAM_REVIEWED = "upstream_reviewed"
    NETWORK_UNTRUSTED = "network_untrusted"


class KnowledgeApplicability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    technologies: tuple[str, ...] = Field(default_factory=tuple)
    services: tuple[str, ...] = Field(default_factory=tuple)
    vulnerability_families: tuple[str, ...] = Field(default_factory=tuple)
    asset_types: tuple[str, ...] = Field(default_factory=tuple)
    stages: tuple[str, ...] = Field(default_factory=tuple)

    @field_validator("technologies", "services", "vulnerability_families", "asset_types", "stages", mode="before")
    @classmethod
    def normalize_text_tuple(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple)):
            raise TypeError("knowledge applicability field must be a string or list")
        return tuple(sorted({str(item).strip().lower() for item in value if str(item).strip()}))


class KnowledgeSource(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["v2.knowledge/1"] = KNOWLEDGE_SCHEMA_VERSION
    source_id: str = Field(min_length=2, max_length=160)
    title: str = Field(min_length=1)
    source_type: KnowledgeSourceType = KnowledgeSourceType.BUILTIN
    status: KnowledgeStatus = KnowledgeStatus.DRAFT
    trust_level: KnowledgeTrustLevel = KnowledgeTrustLevel.NETWORK_UNTRUSTED
    uri: str | None = None
    version: str = Field(default="0.1.0", min_length=1)
    retrieved_at: datetime | None = None
    ttl_seconds: int | None = Field(default=None, ge=1)
    content_sha256: str = Field(min_length=64, max_length=64)
    summary: str = ""
    tags: tuple[str, ...] = Field(default_factory=tuple)
    applies_to: KnowledgeApplicability = Field(default_factory=KnowledgeApplicability)
    metadata: dict[str, str | int | float | bool] = Field(default_factory=dict)
    path: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator("source_id")
    @classmethod
    def validate_source_id(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not KNOWLEDGE_SOURCE_ID_PATTERN.fullmatch(normalized):
            raise ValueError("knowledge source_id must be a lowercase stable slug")
        return normalized

    @field_validator("tags", mode="before")
    @classmethod
    def normalize_tags(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple)):
            raise TypeError("tags must be a string or list")
        return tuple(sorted({str(item).strip().lower() for item in value if str(item).strip()}))

    @model_validator(mode="after")
    def validate_network_trust(self) -> KnowledgeSource:
        if self.source_type is KnowledgeSourceType.WEB and self.trust_level is not KnowledgeTrustLevel.NETWORK_UNTRUSTED:
            raise ValueError("web knowledge sources must remain network_untrusted until explicitly reviewed into a new source")
        return self

    def ttl_state(self, *, as_of: datetime | None = None) -> str:
        if self.ttl_seconds is None or self.retrieved_at is None:
            return "not_applicable"
        now = as_of or utc_now()
        if now > self.retrieved_at + timedelta(seconds=self.ttl_seconds):
            return "expired"
        return "fresh"


class KnowledgeChunk(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk_id: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    ordinal: int = Field(ge=0)
    title: str = Field(min_length=1)
    text: str = Field(min_length=1)
    text_sha256: str = Field(min_length=64, max_length=64)
    tags: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, str | int | float | bool] = Field(default_factory=dict)


class KnowledgeQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    query: str = Field(default="", max_length=2000)
    technologies: tuple[str, ...] = Field(default_factory=tuple)
    services: tuple[str, ...] = Field(default_factory=tuple)
    vulnerability_families: tuple[str, ...] = Field(default_factory=tuple)
    asset_types: tuple[str, ...] = Field(default_factory=tuple)
    stages: tuple[str, ...] = Field(default_factory=tuple)
    tags: tuple[str, ...] = Field(default_factory=tuple)
    source_types: tuple[KnowledgeSourceType, ...] = Field(default_factory=tuple)
    include_untrusted: bool = True
    include_expired: bool = False
    max_results: int = Field(default=8, ge=1, le=25)

    @field_validator("technologies", "services", "vulnerability_families", "asset_types", "stages", "tags", mode="before")
    @classmethod
    def normalize_query_tuple(cls, value: object) -> tuple[str, ...]:
        return KnowledgeApplicability.normalize_text_tuple(value)


class KnowledgeCitation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str
    chunk_id: str
    title: str
    uri: str | None = None
    version: str
    retrieved_at: datetime | None = None
    content_sha256: str
    text_sha256: str
    trust_level: KnowledgeTrustLevel
    ttl_state: str
    usage_policy: str


class KnowledgeSearchHit(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source: KnowledgeSource
    chunk: KnowledgeChunk
    score: int = Field(ge=0)
    reasons: tuple[str, ...] = Field(default_factory=tuple)
    citation: KnowledgeCitation


class KnowledgeSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    query: KnowledgeQuery
    hits: tuple[KnowledgeSearchHit, ...] = Field(default_factory=tuple)


class KnowledgeCatalogEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source: KnowledgeSource
    chunk_count: int = Field(ge=0)
    markdown_path: str
    managed: bool = False
    index_snapshot_path: str | None = None
    reindexed_at: datetime | None = None


class KnowledgeCatalogResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    entries: tuple[KnowledgeCatalogEntry, ...] = Field(default_factory=tuple)


class KnowledgeSourceVersionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version_id: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    source_version: str = Field(min_length=1)
    status: KnowledgeStatus
    title: str
    content_sha256: str = Field(min_length=64, max_length=64)
    markdown_sha256: str = Field(min_length=64, max_length=64)
    markdown_path: str
    is_current: bool = False
    managed: bool = False
    archived_at: datetime | None = None
    updated_at: datetime | None = None


class KnowledgeSourceVersionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str
    versions: tuple[KnowledgeSourceVersionRecord, ...] = Field(default_factory=tuple)


class KnowledgeSourceDiffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    left_version_id: str = Field(default="current", min_length=1)
    right_version_id: str = Field(default="current", min_length=1)
    context_lines: int = Field(default=3, ge=0, le=20)


class KnowledgeSourceDiffResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str
    left: KnowledgeSourceVersionRecord
    right: KnowledgeSourceVersionRecord
    unified_diff: str
    changed: bool


class KnowledgeSourceRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    version_id: str = Field(min_length=1)
    reason: str | None = Field(default=None, max_length=500)
    status: KnowledgeStatus | None = None


class KnowledgeSourceUpsertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    source_id: str = Field(min_length=2, max_length=160)
    title: str = Field(min_length=1)
    body: str = Field(min_length=1)
    source_type: KnowledgeSourceType = KnowledgeSourceType.IMPORTED_FILE
    status: KnowledgeStatus = KnowledgeStatus.DRAFT
    trust_level: KnowledgeTrustLevel | None = None
    uri: str | None = None
    version: str = Field(default="0.1.0", min_length=1)
    retrieved_at: datetime | None = None
    ttl_seconds: int | None = Field(default=None, ge=1)
    summary: str = ""
    tags: tuple[str, ...] = Field(default_factory=tuple)
    applies_to: KnowledgeApplicability = Field(default_factory=KnowledgeApplicability)
    metadata: dict[str, str | int | float | bool] = Field(default_factory=dict)
    replace_existing: bool = True


class KnowledgeSourceStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    status: KnowledgeStatus
    reason: str | None = None


class KnowledgeReindexRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    reason: str | None = None


class KnowledgeReindexResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    reindexed_at: datetime
    index_snapshot_path: str
    source_count: int = Field(ge=0)
    chunk_count: int = Field(ge=0)


class KnowledgeIndexRunRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    index_id: str
    backend: str
    embedding_provider: str | None = None
    embedding_model: str | None = None
    source_count: int = Field(ge=0)
    chunk_count: int = Field(ge=0)
    embedding_count: int = Field(ge=0)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
