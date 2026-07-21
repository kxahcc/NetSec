from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from netsec_v2_contracts import AssetType, RiskMode

SKILL_SCHEMA_VERSION = "v2.skill/1"
SKILL_NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,127}$")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SkillStatus(StrEnum):
    DRAFT = "draft"
    APPROVED = "approved"
    DEPRECATED = "deprecated"
    REJECTED = "rejected"


class SkillApplicability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    technologies: tuple[str, ...] = Field(default_factory=tuple)
    services: tuple[str, ...] = Field(default_factory=tuple)
    vulnerability_families: tuple[str, ...] = Field(default_factory=tuple)
    asset_types: tuple[AssetType, ...] = Field(default_factory=tuple)
    risk_modes: tuple[RiskMode, ...] = Field(default_factory=tuple)

    @field_validator("technologies", "services", "vulnerability_families", mode="before")
    @classmethod
    def normalize_text_tuple(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple)):
            raise TypeError("skill applicability field must be a string or list")
        return tuple(sorted({str(item).strip().lower() for item in value if str(item).strip()}))


class SkillReview(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    sanitized: bool = False
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    notes: str | None = None


class NetSecSkill(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["v2.skill/1"] = SKILL_SCHEMA_VERSION
    name: str = Field(min_length=2, max_length=128)
    version: str = Field(default="0.1.0", min_length=1)
    status: SkillStatus = SkillStatus.DRAFT
    title: str | None = None
    summary: str = Field(min_length=1)
    applies_to: SkillApplicability = Field(default_factory=SkillApplicability)
    risk: RiskMode = RiskMode.SAFE_RECON
    evidence_requirements: tuple[str, ...] = Field(default_factory=tuple)
    tags: tuple[str, ...] = Field(default_factory=tuple)
    source_run_id: str | None = None
    upstream_refs: tuple[str, ...] = Field(default_factory=tuple)
    review: SkillReview = Field(default_factory=SkillReview)
    path: str | None = None
    body: str = ""
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not SKILL_NAME_PATTERN.fullmatch(normalized):
            raise ValueError("skill name must be a lowercase slug using letters, digits, '.', '_' or '-'")
        return normalized

    @field_validator("evidence_requirements", "tags", "upstream_refs", mode="before")
    @classmethod
    def normalize_string_tuple(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple)):
            raise TypeError("field must be a string or list")
        return tuple(sorted({str(item).strip() for item in value if str(item).strip()}))

    @model_validator(mode="after")
    def validate_approved_skill_review(self) -> NetSecSkill:
        if self.status is SkillStatus.APPROVED and not self.review.sanitized:
            raise ValueError("approved skills must be sanitized before publication")
        return self


class SkillRecommendationContext(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    technologies: tuple[str, ...] = Field(default_factory=tuple)
    services: tuple[str, ...] = Field(default_factory=tuple)
    vulnerability_families: tuple[str, ...] = Field(default_factory=tuple)
    asset_type: AssetType | None = None
    risk_mode: RiskMode | None = None
    max_results: int = Field(default=5, ge=1, le=25)

    @field_validator("technologies", "services", "vulnerability_families", mode="before")
    @classmethod
    def normalize_context_tuple(cls, value: object) -> tuple[str, ...]:
        return SkillApplicability.normalize_text_tuple(value)


class SkillRecommendation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill: NetSecSkill
    score: int = Field(ge=0)
    reasons: tuple[str, ...] = Field(default_factory=tuple)
