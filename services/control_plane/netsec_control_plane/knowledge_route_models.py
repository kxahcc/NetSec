"""Route envelopes owned by the control plane for the knowledge service."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from netsec_knowledge_service import (
    KnowledgeCatalogEntry,
    KnowledgeIndexRunRecord,
    KnowledgeSource,
)


class KnowledgeSourceListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sources: tuple[KnowledgeSource, ...]


class KnowledgeCatalogMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry: KnowledgeCatalogEntry


class KnowledgeIndexRunListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    index_runs: tuple[KnowledgeIndexRunRecord, ...] = Field(default_factory=tuple)

