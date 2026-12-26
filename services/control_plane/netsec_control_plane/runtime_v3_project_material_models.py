"""Project-level input material contracts for Runtime V3."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator

from .runtime_v3_product_base import ProductModel, utc_now


PROJECT_MATERIAL_SCHEMA_VERSION = "netsec.runtime_v3_project_material/1"
PROJECT_MATERIAL_LIST_SCHEMA_VERSION = "netsec.runtime_v3_project_material_list/1"
PROJECT_MATERIAL_PREVIEW_SCHEMA_VERSION = "netsec.runtime_v3_project_material_preview/1"


class ProjectMaterialKind(StrEnum):
    FILE = "file"
    ARCHIVE = "archive"
    GIT_REPOSITORY = "git_repository"


class ProjectMaterialSourceKind(StrEnum):
    UPLOAD = "upload"
    GIT = "git"


class ProjectMaterialStatus(StrEnum):
    READY = "ready"
    FAILED = "failed"
    ARCHIVED = "archived"


class ProjectMaterialRecord(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_material/1"
    ] = PROJECT_MATERIAL_SCHEMA_VERSION
    material_id: str = Field(min_length=1, max_length=160)
    project_id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=200)
    kind: ProjectMaterialKind
    source_kind: ProjectMaterialSourceKind
    media_type: str = Field(default="application/octet-stream", max_length=200)
    filename: str = Field(default="", max_length=240)
    content_sha256: str = Field(default="", max_length=64)
    size_bytes: int = Field(default=0, ge=0)
    file_count: int = Field(default=0, ge=0)
    status: ProjectMaterialStatus = ProjectMaterialStatus.READY
    root_relpath: str = Field(default="", max_length=500)
    content_relpath: str = Field(default="content", max_length=240)
    source_ref: str = Field(default="", max_length=240)
    resolved_commit: str = Field(default="", max_length=120)
    repository_url: str = Field(default="", max_length=2000)
    error: str = Field(default="", max_length=1200)
    created_by: str = Field(default="operator", min_length=1, max_length=160)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    archived_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ProjectMaterialListResponse(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_material_list/1"
    ] = PROJECT_MATERIAL_LIST_SCHEMA_VERSION
    project_id: str
    materials: tuple[ProjectMaterialRecord, ...] = Field(default_factory=tuple)


class ProjectMaterialTreeEntry(ProductModel):
    path: str = Field(min_length=1, max_length=1000)
    kind: Literal["file", "directory"]
    size_bytes: int = Field(default=0, ge=0)
    depth: int = Field(default=0, ge=0, le=64)


class ProjectMaterialPreviewResponse(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_material_preview/1"
    ] = PROJECT_MATERIAL_PREVIEW_SCHEMA_VERSION
    project_id: str
    material_id: str
    entries: tuple[ProjectMaterialTreeEntry, ...] = Field(default_factory=tuple)
    truncated: bool = False
    max_entries: int = Field(ge=1, le=5000)
    max_depth: int = Field(ge=0, le=32)


class ProjectMaterialFilePreview(ProductModel):
    project_id: str
    material_id: str
    path: str
    size_bytes: int = Field(default=0, ge=0)
    previewable: bool = False
    text: str = ""
    truncated: bool = False
    reason: str = ""


class ProjectMaterialGitCreateRequest(ProductModel):
    name: str = Field(default="", max_length=120)
    repository_url: str = Field(min_length=8, max_length=2000)
    ref: str = Field(default="", max_length=240)
    credential_ref: str = Field(default="", max_length=160)
    credential_kind: Literal["https_token", "ssh_key"] = "https_token"
    actor_id: str = Field(default="operator", min_length=1, max_length=160)

    @field_validator("name", "ref", mode="before")
    @classmethod
    def strip_text(cls, value: Any) -> str:
        return str(value or "").strip()

    @field_validator("credential_ref")
    @classmethod
    def validate_credential_ref(cls, value: str) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        if not text.startswith("GIT_CREDENTIAL_"):
            raise ValueError(
                "Git credential_ref must use the GIT_CREDENTIAL_* namespace"
            )
        allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
        if len(text) > 160 or any(character not in allowed for character in text):
            raise ValueError("invalid Git credential_ref")
        return text


class ProjectMaterialArchiveRequest(ProductModel):
    actor_id: str = Field(default="operator", min_length=1, max_length=160)
    reason: str = Field(default="project material archived", max_length=600)


__all__ = [
    "PROJECT_MATERIAL_LIST_SCHEMA_VERSION",
    "PROJECT_MATERIAL_SCHEMA_VERSION",
    "ProjectMaterialGitCreateRequest",
    "ProjectMaterialKind",
    "ProjectMaterialListResponse",
    "ProjectMaterialRecord",
    "ProjectMaterialSourceKind",
    "ProjectMaterialStatus",
    "ProjectMaterialArchiveRequest",
]
