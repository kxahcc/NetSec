"""Project resource catalog contracts used by the R3 management workbench."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from .runtime_v3_product_base import ProductModel


PROJECT_RESOURCE_OPTIONS_SCHEMA_VERSION = (
    "netsec.runtime_v3_project_resource_options/1"
)
PROJECT_RESOURCE_POLICY_SCHEMA_VERSION = (
    "netsec.runtime_v3_project_resource_policy/1"
)


class ResourceSelectionMode(StrEnum):
    ALL_INSTALLED = "all_installed"
    ALLOWLIST = "allowlist"
    NONE = "none"


def _normalize_ids(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted({str(item).strip() for item in values if str(item).strip()}))


class ResourceSelection(ProductModel):
    mode: ResourceSelectionMode = ResourceSelectionMode.NONE
    ids: tuple[str, ...] = Field(default_factory=tuple)

    @field_validator("ids", mode="before")
    @classmethod
    def normalize_ids(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            return (value.strip(),) if value.strip() else ()
        return _normalize_ids(tuple(value))

    @model_validator(mode="after")
    def validate_ids_for_mode(self) -> ResourceSelection:
        if self.mode is not ResourceSelectionMode.ALLOWLIST and self.ids:
            raise ValueError(
                f"resource selection mode {self.mode.value} must not carry ids"
            )
        if self.mode is ResourceSelectionMode.ALLOWLIST and not self.ids:
            raise ValueError("allowlist resource selection requires at least one id")
        return self


class ProjectResourcePolicy(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_resource_policy/1"
    ] = PROJECT_RESOURCE_POLICY_SCHEMA_VERSION
    capability_packs: ResourceSelection
    environment_profiles: ResourceSelection
    skills: ResourceSelection
    mcp_connectors: ResourceSelection
    knowledge_collections: ResourceSelection


class ProjectResourceOptionSet(ProductModel):
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    environment_profiles: tuple[str, ...] = Field(default_factory=tuple)
    skills: tuple[str, ...] = Field(default_factory=tuple)
    mcp_connectors: tuple[str, ...] = Field(default_factory=tuple)
    knowledge_collections: tuple[str, ...] = Field(default_factory=tuple)


class ProjectResourceOptions(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_resource_options/1"
    ] = PROJECT_RESOURCE_OPTIONS_SCHEMA_VERSION
    project_id: str
    policy: ProjectResourcePolicy
    options: ProjectResourceOptionSet
    default_capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    default_environment_profile: str = ""
