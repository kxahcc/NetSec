from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

KNOWLEDGE_SCHEMA_VERSION = "netsec.runtime_v3_knowledge/1"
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


class KnowledgeDocumentStatus(StrEnum):
    UPLOADED = "uploaded"
    EXTRACTING = "extracting"
    INDEXING = "indexing"
    DRAFT = "draft"
    ACTIVE = "active"
    DEGRADED = "degraded"
    DISABLED = "disabled"
    SUPERSEDED = "superseded"
    FAILED = "failed"


class KnowledgeIngestionStage(StrEnum):
    STORED = "stored"
    EXTRACTING = "extracting"
    CHUNKING = "chunking"
    EMBEDDING = "embedding"
    SEARCH_INDEXING = "search_indexing"
    GRAPH_INDEXING = "graph_indexing"
    PUBLISHING = "publishing"
    COMPLETED = "completed"


class KnowledgeIngestionJobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    DEGRADED = "degraded"
    FAILED = "failed"


class KnowledgeGraphCandidateStatus(StrEnum):
    CANDIDATE = "candidate"
    CONFIRMED = "confirmed"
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


class KnowledgeGraphEntity(BaseModel):
    """An explicitly asserted entity that can be linked to indexed knowledge chunks.

    Free-form Markdown is useful for people but not sufficient evidence for a durable graph.  Graph entities are
    therefore sourced from frontmatter/applicability metadata and retain their originating source and version through
    the index, rather than being inferred as unreviewed facts at query time.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=256)
    entity_type: str = Field(default="concept", min_length=1, max_length=64)
    aliases: tuple[str, ...] = Field(default_factory=tuple)

    @field_validator("name", "entity_type", mode="before")
    @classmethod
    def normalize_entity_text(cls, value: object) -> str:
        normalized = str(value or "").strip().lower()
        if not normalized:
            raise ValueError("knowledge graph entity values must not be empty")
        return normalized

    @field_validator("aliases", mode="before")
    @classmethod
    def normalize_aliases(cls, value: object) -> tuple[str, ...]:
        return KnowledgeApplicability.normalize_text_tuple(value)


class KnowledgeGraphRelation(BaseModel):
    """A typed, source-provenanced relation between explicit graph entities."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subject: str = Field(min_length=1, max_length=256)
    predicate: str = Field(min_length=1, max_length=96)
    object: str = Field(min_length=1, max_length=256)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)

    @field_validator("subject", "predicate", "object", mode="before")
    @classmethod
    def normalize_relation_text(cls, value: object) -> str:
        normalized = str(value or "").strip().lower()
        if not normalized:
            raise ValueError("knowledge graph relation values must not be empty")
        return normalized


class KnowledgeGraphSpec(BaseModel):
    """Optional reviewed graph assertions included with a knowledge source."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entities: tuple[KnowledgeGraphEntity, ...] = Field(default_factory=tuple)
    relations: tuple[KnowledgeGraphRelation, ...] = Field(default_factory=tuple)


class KnowledgeSource(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_v3_knowledge/1"] = KNOWLEDGE_SCHEMA_VERSION
    source_id: str = Field(min_length=2, max_length=160)
    title: str = Field(min_length=1)
    owner: str = "global"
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
    knowledge_graph: KnowledgeGraphSpec = Field(default_factory=KnowledgeGraphSpec)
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
        expires_at = self.retrieved_at + timedelta(seconds=self.ttl_seconds)
        if now > expires_at:
            stale_while_revalidate = max(0, int(self.metadata.get("stale_while_revalidate_seconds") or 0))
            if stale_while_revalidate and now <= expires_at + timedelta(seconds=stale_while_revalidate):
                return "stale"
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
    owner: str = "global"
    model_config = ConfigDict(extra="forbid", frozen=True)

    query: str = Field(default="", max_length=2000)
    query_variants: tuple[str, ...] = Field(default_factory=tuple)
    rewrite_reason: str = Field(default="", max_length=500)
    rewrite_model: str = Field(default="", max_length=200)
    rewrite_prompt_version: str = Field(default="", max_length=160)
    rewrite_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    rewrite_mode: Literal["auto", "always", "never"] = "auto"
    from_agent: bool = False
    authorized_target_terms: tuple[str, ...] = Field(default_factory=tuple, max_length=50)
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
    include_adjacent_chunks: bool = True
    include_parent_section: bool = True
    adjacent_chunk_window: int = Field(default=1, ge=0, le=3)
    context_token_budget: int = Field(default=2400, ge=0, le=12000)

    @field_validator(
        "technologies",
        "services",
        "vulnerability_families",
        "asset_types",
        "stages",
        "tags",
        "authorized_target_terms",
        mode="before",
    )
    @classmethod
    def normalize_query_tuple(cls, value: object) -> tuple[str, ...]:
        return KnowledgeApplicability.normalize_text_tuple(value)

    @field_validator("query_variants", mode="before")
    @classmethod
    def normalize_query_variants(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple)):
            raise TypeError("query_variants must be a string or list")
        variants: list[str] = []
        for item in value:
            normalized = " ".join(str(item or "").split())[:2000]
            if normalized and normalized not in variants:
                variants.append(normalized)
        return tuple(variants[:4])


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


class KnowledgeRankingDetails(BaseModel):
    """Auditable ranking details for a single retrieved chunk."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rank: int = Field(ge=1)
    rrf_score: float = Field(ge=0.0)
    channel_ranks: dict[str, int] = Field(default_factory=dict)
    rerank_score: float | None = None


class KnowledgeRetrievalTrace(BaseModel):
    """Search-level diagnostics suitable for the Web knowledge console and test replay."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    strategy: str = "hybrid_rrf"
    fusion: str = "reciprocal_rank_fusion"
    reranker: str = "deterministic_metadata"
    channels: tuple[str, ...] = Field(default_factory=tuple)
    candidate_counts: dict[str, int] = Field(default_factory=dict)
    graph_enabled: bool = False
    vector_backend: str = "unavailable"
    query_rewrite: dict[str, Any] = Field(default_factory=dict)
    context_expansion: dict[str, int] = Field(default_factory=dict)
    notes: tuple[str, ...] = Field(default_factory=tuple)


class KnowledgeContextChunk(BaseModel):
    """Source-provenanced context added after ranking under a bounded token budget."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    relation: Literal["adjacent_before", "adjacent_after", "same_section"]
    chunk: KnowledgeChunk
    citation: KnowledgeCitation


class KnowledgeSearchHit(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    information_source: Literal["knowledge"] = "knowledge"
    source: KnowledgeSource
    chunk: KnowledgeChunk
    score: int = Field(ge=0)
    reasons: tuple[str, ...] = Field(default_factory=tuple)
    citation: KnowledgeCitation
    ranking: KnowledgeRankingDetails | None = None
    context_chunks: tuple[KnowledgeContextChunk, ...] = Field(default_factory=tuple)


class KnowledgeSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    query: KnowledgeQuery
    hits: tuple[KnowledgeSearchHit, ...] = Field(default_factory=tuple)
    retrieval: KnowledgeRetrievalTrace = Field(default_factory=KnowledgeRetrievalTrace)


class KnowledgeChunkReadResponse(BaseModel):
    """Exact, lifecycle-checked read of one published knowledge chunk."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    information_source: Literal["knowledge"] = "knowledge"
    evidence_eligible: Literal[False] = False
    source: KnowledgeSource
    chunk: KnowledgeChunk
    citation: KnowledgeCitation


class KnowledgeSectionReadResponse(BaseModel):
    """A bounded reconstruction of one parent section from ordered child chunks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    information_source: Literal["knowledge"] = "knowledge"
    evidence_eligible: Literal[False] = False
    source: KnowledgeSource
    parent_section_id: str
    chunks: tuple[KnowledgeChunk, ...] = Field(default_factory=tuple)
    citations: tuple[KnowledgeCitation, ...] = Field(default_factory=tuple)
    text: str = ""
    truncated: bool = False


class KnowledgeGraphExpandRequest(BaseModel):
    """Bounded graph expansion requested by an Agent after a cited retrieval hit."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entity_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=20)
    entity_names: tuple[str, ...] = Field(default_factory=tuple, max_length=20)
    relation_types: tuple[str, ...] = Field(default_factory=tuple, max_length=20)
    source_id: str | None = Field(default=None, max_length=160)
    max_hops: int = Field(default=1, ge=1, le=2)
    max_results: int = Field(default=40, ge=1, le=200)

    @field_validator("entity_ids", "entity_names", "relation_types", mode="before")
    @classmethod
    def normalize_graph_filters(cls, value: object) -> tuple[str, ...]:
        return KnowledgeApplicability.normalize_text_tuple(value)

    @model_validator(mode="after")
    def require_seed(self) -> KnowledgeGraphExpandRequest:
        if not self.entity_ids and not self.entity_names:
            raise ValueError("graph expansion requires at least one entity id or name")
        return self


class KnowledgeGraphExpandResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    information_source: Literal["knowledge"] = "knowledge"
    evidence_eligible: Literal[False] = False
    nodes: tuple[KnowledgeGraphNode, ...] = Field(default_factory=tuple)
    edges: tuple[KnowledgeGraphEdge, ...] = Field(default_factory=tuple)
    citations: tuple[KnowledgeCitation, ...] = Field(default_factory=tuple)
    seed_entity_ids: tuple[str, ...] = Field(default_factory=tuple)
    max_hops: int = Field(default=1, ge=1, le=2)
    truncated: bool = False


class KnowledgeCitationVerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str = Field(min_length=1, max_length=160)
    version: str = Field(min_length=1, max_length=96)
    chunk_id: str = Field(min_length=1, max_length=220)
    # Hash fields are optional: an Agent citing a loaded chunk may not carry
    # the exact sha256 back. Existence/version verification still works; hash
    # verification is enforced only when the caller supplies the value.
    content_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    text_sha256: str | None = Field(default=None, min_length=64, max_length=64)


class KnowledgeCitationVerificationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    information_source: Literal["knowledge"] = "knowledge"
    evidence_eligible: Literal[False] = False
    valid: bool
    status: Literal["valid", "stale", "missing", "disabled", "expired"]
    reasons: tuple[str, ...] = Field(default_factory=tuple)
    citation: KnowledgeCitation | None = None
    active_generation: str | None = None


class KnowledgeDocumentMetadataResponse(BaseModel):
    """Safe Agent-facing source and generation metadata; secrets are never included."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    information_source: Literal["knowledge"] = "knowledge"
    evidence_eligible: Literal[False] = False
    source: KnowledgeSource
    active_generation: str | None = None
    chunk_count: int = Field(default=0, ge=0)
    document: dict[str, Any] = Field(default_factory=dict)
    replication: dict[str, Any] = Field(default_factory=dict)


class KnowledgeMaintenanceRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    checked_count: int = Field(default=0, ge=0)
    updated_count: int = Field(default=0, ge=0)
    not_modified_count: int = Field(default=0, ge=0)
    failed_count: int = Field(default=0, ge=0)
    directory_ingested_count: int = Field(default=0, ge=0)
    directory_disabled_count: int = Field(default=0, ge=0)
    recovered_job_count: int = Field(default=0, ge=0)


class KnowledgeGraphStats(BaseModel):
    """Persisted graph health, separate from the vector index health."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entity_count: int = Field(default=0, ge=0)
    relation_count: int = Field(default=0, ge=0)
    mention_count: int = Field(default=0, ge=0)
    source_count: int = Field(default=0, ge=0)
    enabled: bool = False


class KnowledgeGraphNode(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    node_id: str
    node_type: str
    name: str
    aliases: tuple[str, ...] = Field(default_factory=tuple)
    source_count: int = Field(default=0, ge=0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class KnowledgeGraphEdge(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    edge_id: str
    source_node_id: str
    target_node_id: str
    predicate: str
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    source_id: str
    version: str
    chunk_id: str | None = None
    provenance: dict[str, Any] = Field(default_factory=dict)


class KnowledgeGraphViewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    nodes: tuple[KnowledgeGraphNode, ...] = Field(default_factory=tuple)
    edges: tuple[KnowledgeGraphEdge, ...] = Field(default_factory=tuple)
    generation_id: str | None = None
    truncated: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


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
    knowledge_graph: KnowledgeGraphSpec = Field(default_factory=KnowledgeGraphSpec)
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
    index_id: str | None = None
    # SQL is authoritative.  These per-backend records make a partially synced
    # derived index visible to operators instead of silently serving stale data.
    replication: dict[str, dict[str, Any]] = Field(default_factory=dict)


class KnowledgeReindexScheduledResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scheduled: bool = True
    status: Literal["pending"] = "pending"
    reason: str = Field(default="", max_length=500)


class KnowledgeProjectionReconciliationResponse(BaseModel):
    """Lifecycle records repaired from one fully synced index generation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    index_id: str = Field(min_length=1, max_length=160)
    source_count: int = Field(ge=0)
    reconciled_document_count: int = Field(ge=0)
    unchanged_source_count: int = Field(ge=0)
    projection_statuses: dict[str, str] = Field(default_factory=dict)
    reconciled_at: datetime = Field(default_factory=utc_now)


class KnowledgeGraphCandidateRecord(BaseModel):
    """Auditable LLM graph proposal before or after operator review."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    candidate_id: str = Field(min_length=1, max_length=160)
    source_id: str = Field(min_length=1, max_length=160)
    version: str = Field(min_length=1, max_length=96)
    chunk_id: str = Field(min_length=1, max_length=220)
    candidate_kind: Literal["entity", "relation"]
    status: KnowledgeGraphCandidateStatus
    confidence: float = Field(ge=0.0, le=1.0)
    model: str = Field(max_length=200)
    prompt_version: str = Field(max_length=160)
    ontology_version: str = Field(max_length=160)
    payload: dict[str, Any] = Field(default_factory=dict)
    validation_errors: tuple[str, ...] = Field(default_factory=tuple)
    review: dict[str, Any] = Field(default_factory=dict)


class KnowledgeGraphCandidateListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    candidates: tuple[KnowledgeGraphCandidateRecord, ...] = Field(default_factory=tuple)
    counts: dict[str, int] = Field(default_factory=dict)


class KnowledgeGraphCandidateReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    status: Literal["confirmed", "rejected"]
    reason: str = Field(min_length=1, max_length=500)


class KnowledgeGraphCandidateReviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    candidate: KnowledgeGraphCandidateRecord
    reindex: KnowledgeReindexResponse | None = None


class KnowledgeDocumentVersionRecord(BaseModel):
    """One immutable raw object and the derived artifacts for that version."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: str = Field(min_length=1, max_length=160)
    version: int = Field(ge=1)
    status: KnowledgeDocumentStatus
    index_status: str = Field(default="pending", min_length=1, max_length=64)
    original_filename: str = Field(min_length=1, max_length=512)
    content_type: str = Field(default="application/octet-stream", max_length=256)
    byte_size: int = Field(ge=0)
    object_uri: str = Field(min_length=1, max_length=1024)
    object_sha256: str = Field(min_length=64, max_length=64)
    source_id: str | None = None
    source_version: str | None = None
    extracted_markdown_path: str | None = None
    extracted_markdown_uri: str | None = None
    extracted_text_sha256: str | None = None
    parser: str | None = None
    parser_version: str | None = None
    page_count: int = Field(default=0, ge=0)
    chunk_count: int = Field(default=0, ge=0)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    replication: dict[str, dict[str, Any]] = Field(default_factory=dict)
    error_message: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    published_at: datetime | None = None
    superseded_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class KnowledgeDocumentRecord(BaseModel):
    """Operator-facing document aggregate with a stable id and version history."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: str = Field(min_length=1, max_length=160)
    source_id: str = Field(min_length=1, max_length=160)
    title: str = Field(min_length=1, max_length=512)
    status: KnowledgeDocumentStatus
    active_version: int | None = Field(default=None, ge=1)
    latest_version: int = Field(ge=1)
    source_type: KnowledgeSourceType = KnowledgeSourceType.IMPORTED_FILE
    trust_level: KnowledgeTrustLevel = KnowledgeTrustLevel.OPERATOR_REVIEWED
    tags: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)
    latest: KnowledgeDocumentVersionRecord
    created_at: datetime
    updated_at: datetime


class KnowledgeDocumentListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    documents: tuple[KnowledgeDocumentRecord, ...] = Field(default_factory=tuple)


class KnowledgeDocumentDetailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    document: KnowledgeDocumentRecord
    versions: tuple[KnowledgeDocumentVersionRecord, ...] = Field(default_factory=tuple)
    jobs: tuple["KnowledgeIngestionJobRecord", ...] = Field(default_factory=tuple)


class KnowledgeIngestionJobRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: str = Field(min_length=1, max_length=160)
    document_id: str = Field(min_length=1, max_length=160)
    version: int = Field(ge=1)
    stage: KnowledgeIngestionStage
    status: KnowledgeIngestionJobStatus
    attempts: int = Field(default=0, ge=0)
    error_type: str | None = None
    error_message: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None = None


class KnowledgeDocumentMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    document: KnowledgeDocumentRecord
    version: KnowledgeDocumentVersionRecord
    job: KnowledgeIngestionJobRecord
    reindex: KnowledgeReindexResponse | None = None


class KnowledgeDocumentStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    status: Literal["active", "disabled"]
    reason: str | None = Field(default=None, max_length=500)


class KnowledgeDocumentRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    version: int = Field(ge=1)
    reason: str | None = Field(default=None, max_length=500)


class KnowledgeDocumentRetryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    version: int | None = Field(default=None, ge=1)
    reason: str | None = Field(default=None, max_length=500)


class KnowledgeDocumentReprocessRequest(BaseModel):
    """Rebuild one document from an immutable raw version.

    Reprocessing creates a new version instead of mutating previously
    published chunks, embeddings, lexical documents, or graph records.
    """

    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    version: int | None = Field(default=None, ge=1)
    reason: str | None = Field(default=None, max_length=500)


class KnowledgeDocumentPurgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    confirmation: str = Field(min_length=1, max_length=160)
    reason: str = Field(min_length=1, max_length=500)


class KnowledgeDocumentVersionCleanupResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    document: KnowledgeDocumentRecord
    removed_version: int = Field(ge=1)
    retained_object_uris: tuple[str, ...] = Field(default_factory=tuple)


class KnowledgeDocumentPurgeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: str = Field(min_length=1, max_length=160)
    source_id: str = Field(min_length=1, max_length=160)
    retained_object_uris: tuple[str, ...] = Field(default_factory=tuple)
    reindex: KnowledgeReindexResponse | None = None
    replica_cleanup_pending: bool = False


class KnowledgeObjectGarbageCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    uri: str = Field(min_length=1, max_length=2048)
    namespace: str = Field(min_length=1, max_length=64)
    sha256: str = Field(min_length=64, max_length=64)
    byte_size: int = Field(ge=0)
    last_modified: datetime


class KnowledgeObjectGarbageCollectionPreview(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scanned_object_count: int = Field(ge=0)
    referenced_object_count: int = Field(ge=0)
    candidate_count: int = Field(ge=0)
    candidate_bytes: int = Field(ge=0)
    minimum_age_seconds: int = Field(ge=0)
    candidates: tuple[KnowledgeObjectGarbageCandidate, ...] = Field(default_factory=tuple)
    generated_at: datetime = Field(default_factory=utc_now)


class KnowledgeObjectGarbageCollectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    confirmation: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=500)
    minimum_age_seconds: int = Field(default=86400, ge=0, le=31_536_000)
    object_uris: tuple[str, ...] = Field(default_factory=tuple, max_length=5000)


class KnowledgeObjectGarbageCollectionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    deleted_object_uris: tuple[str, ...] = Field(default_factory=tuple)
    deleted_bytes: int = Field(ge=0)
    skipped_object_uris: tuple[str, ...] = Field(default_factory=tuple)
    preview: KnowledgeObjectGarbageCollectionPreview


class KnowledgeCatalogOrphanRecord(BaseModel):
    """A managed retrieval source that is not owned by document lifecycle SQL."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str = Field(min_length=1, max_length=160)
    title: str = Field(min_length=1, max_length=512)
    status: KnowledgeStatus
    source_type: KnowledgeSourceType
    trust_level: KnowledgeTrustLevel
    chunk_count: int = Field(ge=0)
    conversion_mode: Literal["raw_object", "markdown_snapshot"]
    original_object_available: bool = False


class KnowledgeCatalogReconciliationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    orphan_sources: tuple[KnowledgeCatalogOrphanRecord, ...] = Field(default_factory=tuple)
    document_source_ids: tuple[str, ...] = Field(default_factory=tuple)
    generated_at: datetime = Field(default_factory=utc_now)


class KnowledgeCatalogAdoptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    reason: str | None = Field(default=None, max_length=500)


class KnowledgeDocumentRefreshControlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    paused: bool
    reason: str | None = Field(default=None, max_length=500)


class KnowledgeDocumentRefreshResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    outcome: Literal["updated", "not_modified"]
    document: KnowledgeDocumentRecord


class KnowledgeRelevantChunkRef(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str = Field(min_length=1, max_length=160)
    chunk_id: str = Field(min_length=1, max_length=220)
    version: str | None = Field(default=None, max_length=96)


class KnowledgeGoldenQueryCase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    query_id: str = Field(min_length=1, max_length=160)
    query: KnowledgeQuery
    relevant_chunks: tuple[KnowledgeRelevantChunkRef, ...] = Field(min_length=1)


class KnowledgeRetrievalEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str = Field(min_length=1, max_length=160)
    cases: tuple[KnowledgeGoldenQueryCase, ...] = Field(min_length=1, max_length=500)
    k_values: tuple[int, ...] = Field(default=(1, 3, 5, 10), min_length=1, max_length=8)

    @field_validator("k_values", mode="before")
    @classmethod
    def normalize_k_values(cls, value: object) -> tuple[int, ...]:
        values = value if isinstance(value, (list, tuple)) else (value,)
        normalized = tuple(sorted({max(1, min(100, int(item))) for item in values}))
        if not normalized:
            raise ValueError("evaluation k_values must not be empty")
        return normalized


class KnowledgeRetrievalCaseResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    query_id: str
    retrieved_chunks: tuple[KnowledgeRelevantChunkRef, ...] = Field(default_factory=tuple)
    relevant_retrieved: int = Field(ge=0)
    reciprocal_rank: float = Field(ge=0.0, le=1.0)
    citation_correctness: float = Field(ge=0.0, le=1.0)
    context_tokens: int = Field(ge=0)
    latency_ms: float = Field(ge=0.0)


class KnowledgeRetrievalEvaluationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    evaluation_id: str = Field(min_length=1, max_length=160)
    dataset_id: str = Field(min_length=1, max_length=160)
    query_count: int = Field(ge=1)
    k_values: tuple[int, ...]
    recall_at_k: dict[str, float] = Field(default_factory=dict)
    ndcg_at_k: dict[str, float] = Field(default_factory=dict)
    mrr: float = Field(ge=0.0, le=1.0)
    citation_correctness: float = Field(ge=0.0, le=1.0)
    average_context_tokens: float = Field(ge=0.0)
    latency_ms: dict[str, float] = Field(default_factory=dict)
    cases: tuple[KnowledgeRetrievalCaseResult, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class KnowledgeRetrievalEvaluationListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    evaluations: tuple[KnowledgeRetrievalEvaluationRecord, ...] = Field(default_factory=tuple)


class KnowledgeUrlIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    url: str = Field(min_length=8, max_length=2000)
    document_id: str | None = Field(default=None, max_length=160)
    source_id: str | None = Field(default=None, max_length=160)
    title: str | None = Field(default=None, max_length=512)
    tags: tuple[str, ...] = Field(default_factory=tuple)
    ttl_seconds: int = Field(default=604800, ge=300, le=31536000)
    timeout_seconds: float = Field(default=20.0, ge=2.0, le=120.0)


class KnowledgeDocumentPreviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    document_id: str
    version: int = Field(ge=1)
    markdown: str
    parser: str | None = None
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class KnowledgeSourceDocumentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    information_source: Literal["knowledge"] = "knowledge"
    source: KnowledgeSource
    chunks: tuple[KnowledgeChunk, ...] = Field(default_factory=tuple)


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

def source_owner_allowed(source_owner: str, query_owner: str) -> bool:
    """Multi-tenant knowledge visibility.

    ``global`` (admin/system) may see every source; a regular user only sees
    the global library plus their own private sources.
    """

    query_owner = query_owner or "global"
    if query_owner == "global":
        return True
    return source_owner in {"global", query_owner}
