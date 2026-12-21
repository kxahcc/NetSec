"""Typed V4.4 global resource catalog and project resource matrix contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from .runtime_v3_product_base import ProductModel, utc_now


RESOURCE_CATALOG_SCHEMA_VERSION = "netsec.runtime_v3_resource_catalog/1"
PROJECT_RESOURCE_MATRIX_SCHEMA_VERSION = "netsec.runtime_v3_project_resource_matrix/1"

ResourceKind = Literal["mcp_connector", "skill", "knowledge_collection"]
ResourceHealth = Literal[
    "available",
    "degraded",
    "pending_approval",
    "disabled",
    "blocked",
]
ResourceCategory = Literal[
    "capability_packs",
    "environment_profiles",
    "skills",
    "mcp_connectors",
    "knowledge_collections",
]


class ResourceCatalogItem(ProductModel):
    resource_kind: ResourceKind
    resource_id: str
    title: str
    description: str = ""
    version: str = ""
    source: str = ""
    status: str = ""
    health: ResourceHealth = "available"
    enabled: bool = True
    capability_summary: str = ""
    tags: tuple[str, ...] = Field(default_factory=tuple)
    tools: tuple[str, ...] = Field(default_factory=tuple)
    issue_codes: tuple[str, ...] = Field(default_factory=tuple)
    project_ids: tuple[str, ...] = Field(default_factory=tuple)
    project_usage_count: int = Field(default=0, ge=0)
    last_updated_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ResourceCatalogMetrics(ProductModel):
    mcp_connectors: int = Field(default=0, ge=0)
    skills: int = Field(default=0, ge=0)
    knowledge_collections: int = Field(default=0, ge=0)
    healthy_items: int = Field(default=0, ge=0)
    attention_items: int = Field(default=0, ge=0)
    project_count: int = Field(default=0, ge=0)


class KnowledgeRetrievalSummary(ProductModel):
    strategy: Literal["bm25", "hybrid", "unavailable"] = "unavailable"
    graph_expansion_enabled: bool = False
    default_requires_embeddings: bool = False
    semantic_provider_available: bool = False
    reranker_available: bool = False
    issue_codes: tuple[str, ...] = Field(default_factory=tuple)


class UnifiedResourceCatalogView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_resource_catalog/1"
    ] = RESOURCE_CATALOG_SCHEMA_VERSION
    generated_at: datetime = Field(default_factory=utc_now)
    metrics: ResourceCatalogMetrics = Field(default_factory=ResourceCatalogMetrics)
    knowledge_retrieval: KnowledgeRetrievalSummary = Field(
        default_factory=KnowledgeRetrievalSummary
    )
    mcp_connectors: tuple[ResourceCatalogItem, ...] = Field(default_factory=tuple)
    skills: tuple[ResourceCatalogItem, ...] = Field(default_factory=tuple)
    knowledge_collections: tuple[ResourceCatalogItem, ...] = Field(default_factory=tuple)
    projection_sha256: str = ""


class ProjectResourceMatrixCategory(ProductModel):
    category: ResourceCategory
    mode: Literal["all_installed", "allowlist", "none"] = "none"
    selected_ids: tuple[str, ...] = Field(default_factory=tuple)
    installed_ids: tuple[str, ...] = Field(default_factory=tuple)
    effective_ids: tuple[str, ...] = Field(default_factory=tuple)
    disabled_ids: tuple[str, ...] = Field(default_factory=tuple)
    missing_ids: tuple[str, ...] = Field(default_factory=tuple)


class ProjectResourceMatrixView(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_resource_matrix/1"
    ] = PROJECT_RESOURCE_MATRIX_SCHEMA_VERSION
    project_id: str
    project_title: str = ""
    config_snapshot_id: str = ""
    config_version: int = Field(default=0, ge=0)
    policy_sha256: str = ""
    generated_at: datetime = Field(default_factory=utc_now)
    categories: tuple[ProjectResourceMatrixCategory, ...] = Field(default_factory=tuple)
    read_only: bool = True
    edit_workspace: Literal["projects"] = "projects"
    projection_sha256: str = ""


__all__ = [
    "KnowledgeRetrievalSummary",
    "PROJECT_RESOURCE_MATRIX_SCHEMA_VERSION",
    "ProjectResourceMatrixCategory",
    "ProjectResourceMatrixView",
    "RESOURCE_CATALOG_SCHEMA_VERSION",
    "ResourceCatalogItem",
    "ResourceCatalogMetrics",
    "UnifiedResourceCatalogView",
]
