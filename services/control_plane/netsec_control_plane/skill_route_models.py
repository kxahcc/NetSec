"""Skill management API envelopes and presentation helpers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field

from netsec_skill_service import NetSecSkill


class SkillSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    version: str
    kind: Literal["plugin", "experience"] = "plugin"
    status: str
    enabled: bool = True
    title: str | None = None
    description: str
    summary: str
    risk: str
    applies_to: dict[str, Any]
    tags: tuple[str, ...] = Field(default_factory=tuple)
    allowed_tools: tuple[str, ...] = Field(default_factory=tuple)
    source: Literal["local_directory", "distilled_experience"] = "local_directory"
    path: str | None = None


class SkillListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skills: tuple[SkillSummary, ...]
    total_skills: int = Field(default=0, ge=0)


class SkillSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    total: int = Field(default=0, ge=0)
    skills: tuple[SkillSummary, ...] = Field(default_factory=tuple)


class SkillResourceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    kind: Literal["reference", "script", "asset", "agent_metadata", "file"]
    mime_type: str
    byte_count: int = Field(ge=0)
    loadable: bool
    resource_uri: str


class SkillDetailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: SkillSummary
    body: str
    resource_uri: str
    resources: tuple[SkillResourceSummary, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SkillResourceContentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill_name: str
    resource: SkillResourceSummary
    content: str
    truncated: bool = False


class SkillAvailabilityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    actor_id: str = Field(default="operator", min_length=1, max_length=120)


class SkillAvailabilityResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: SkillSummary


class SkillPluginCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(
        min_length=2,
        max_length=64,
        pattern=r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$",
    )
    description: str = Field(min_length=4, max_length=1200)
    body: str = Field(min_length=8, max_length=120000)
    replace_existing: bool = False


class SkillPluginCreateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: SkillSummary
    path: str


def skill_summary(skill: NetSecSkill, *, enabled: bool = True) -> SkillSummary:
    return SkillSummary(
        name=skill.name,
        version=skill.version,
        kind=skill.kind.value,
        status=skill.status.value,
        enabled=enabled,
        title=skill.title,
        description=skill.summary,
        summary=skill.summary,
        risk=skill.risk.value,
        applies_to=skill.applies_to.model_dump(mode="json"),
        tags=skill.tags,
        allowed_tools=skill.allowed_tools,
        source=(
            "distilled_experience"
            if skill.kind.value == "experience"
            else "local_directory"
        ),
        path=skill.path,
    )


def skill_resource_summary(
    skill_name: str,
    resource: Mapping[str, Any],
) -> SkillResourceSummary:
    path = str(resource.get("path") or "").replace("\\", "/")
    kind = str(resource.get("kind") or "file")
    if kind not in {"reference", "script", "asset", "agent_metadata", "file"}:
        kind = "file"
    return SkillResourceSummary(
        path=path,
        kind=kind,
        mime_type=str(resource.get("mime_type") or "application/octet-stream"),
        byte_count=max(0, int(resource.get("byte_count") or 0)),
        loadable=bool(resource.get("loadable")),
        resource_uri=(
            f"netsec://skills/{quote(skill_name, safe='')}/{quote(path, safe='/')}"
        ),
    )


def skill_resource_summaries(
    registry: Any,
    skill_name: str,
) -> tuple[SkillResourceSummary, ...]:
    try:
        resources = registry.list_resources(skill_name)
    except (FileNotFoundError, OSError, ValueError):
        return ()
    return tuple(
        skill_resource_summary(skill_name, item) for item in resources
    )



