from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal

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


class SkillKind(StrEnum):
    PLUGIN = "plugin"
    EXPERIENCE = "experience"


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
    kind: SkillKind = SkillKind.PLUGIN
    status: SkillStatus = SkillStatus.DRAFT
    title: str | None = None
    summary: str = Field(min_length=1)
    applies_to: SkillApplicability = Field(default_factory=SkillApplicability)
    risk: RiskMode = RiskMode.SAFE_MODE
    evidence_requirements: tuple[str, ...] = Field(default_factory=tuple)
    tags: tuple[str, ...] = Field(default_factory=tuple)
    allowed_tools: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)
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

    @field_validator("evidence_requirements", "tags", "upstream_refs", "allowed_tools", mode="before")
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
    phase: str = Field(default="", max_length=80)
    max_results: int = Field(default=5, ge=1, le=25)

    @field_validator("technologies", "services", "vulnerability_families", mode="before")
    @classmethod
    def normalize_context_tuple(cls, value: object) -> tuple[str, ...]:
        return SkillApplicability.normalize_text_tuple(value)

    @field_validator("phase", mode="before")
    @classmethod
    def normalize_phase(cls, value: object) -> str:
        return str(value or "").strip().lower()


class SkillRecommendation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill: NetSecSkill
    score: int = Field(ge=0)
    ranking_score: float = Field(default=0.0, ge=0.0)
    reasons: tuple[str, ...] = Field(default_factory=tuple)
    learning_sample_count: int = Field(default=0, ge=0)
    learning_success_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    learning_evidence_acceptance_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    learning_failure_categories: dict[str, int] = Field(default_factory=dict)


class SkillStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    status: SkillStatus
    notes: str | None = Field(default=None, max_length=1000)


class SkillImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    markdown: str = Field(min_length=1)
    replace_existing: bool = True
    force_status: SkillStatus | None = None
    notes: str | None = Field(default=None, max_length=1000)


class SkillExportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill: NetSecSkill
    markdown: str
    markdown_sha256: str = Field(min_length=64, max_length=64)


class SkillVersionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version_id: str = Field(min_length=1)
    skill_name: str = Field(min_length=1)
    skill_version: str = Field(min_length=1)
    status: SkillStatus
    title: str | None = None
    markdown_sha256: str = Field(min_length=64, max_length=64)
    markdown_path: str
    is_current: bool = False
    managed: bool = False
    archived_at: datetime | None = None
    updated_at: datetime | None = None


class SkillVersionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill_name: str
    versions: tuple[SkillVersionRecord, ...] = Field(default_factory=tuple)


class SkillDiffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    left_version_id: str = Field(default="current", min_length=1)
    right_version_id: str = Field(default="current", min_length=1)
    context_lines: int = Field(default=3, ge=0, le=20)


class SkillDiffResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill_name: str
    left: SkillVersionRecord
    right: SkillVersionRecord
    unified_diff: str
    changed: bool


class SkillRollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    version_id: str = Field(min_length=1)
    reason: str | None = Field(default=None, max_length=500)
    status: SkillStatus | None = None


class SkillEvaluationScenario(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str = Field(default="manual-review", min_length=1, max_length=160)
    technologies: tuple[str, ...] = Field(default_factory=tuple)
    services: tuple[str, ...] = Field(default_factory=tuple)
    vulnerability_families: tuple[str, ...] = Field(default_factory=tuple)
    asset_type: AssetType | None = None
    risk_mode: RiskMode | None = None
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    expected_stage: str | None = Field(default=None, max_length=80)

    @field_validator("technologies", "services", "vulnerability_families", "evidence_refs", mode="before")
    @classmethod
    def normalize_scenario_tuple(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple)):
            raise TypeError("scenario tuple field must be a string or list")
        return tuple(sorted({str(item).strip().lower() for item in value if str(item).strip()}))


class SkillEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    scenarios: tuple[SkillEvaluationScenario, ...] = Field(default_factory=tuple)
    notes: str | None = Field(default=None, max_length=1000)
    persist: bool = True
    include_cross_run_metrics: bool = True
    compare_version: str | None = Field(default=None, max_length=80)


class SkillEvaluationCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    check_id: str
    passed: bool
    severity: Literal["info", "warning", "blocker"]
    detail: str


class SkillRunOutcome(BaseModel):
    """One observed application of a concrete Skill version in a real run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    signal_id: str
    skill_name: str
    skill_version: str
    engagement_id: str
    mission_id: str = ""
    run_id: str = ""
    task_id: str = ""
    environment_fingerprint: str = ""
    status: Literal["succeeded", "failed", "blocked", "deferred", "cancelled"]
    success_level: str = ""
    evidence_accepted: bool = False
    evidence_ref_count: int = Field(default=0, ge=0)
    tool_call_count: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    latency_ms: int = Field(default=0, ge=0)
    failure_category: str = ""
    repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime = Field(default_factory=utc_now)


class SkillPerformanceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill_name: str
    skill_version: str = ""
    run_count: int = Field(default=0, ge=0)
    success_count: int = Field(default=0, ge=0)
    failure_count: int = Field(default=0, ge=0)
    blocked_count: int = Field(default=0, ge=0)
    evidence_acceptance_count: int = Field(default=0, ge=0)
    success_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    evidence_acceptance_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    average_tool_calls: float = Field(default=0.0, ge=0.0)
    average_total_tokens: float = Field(default=0.0, ge=0.0)
    average_latency_ms: float = Field(default=0.0, ge=0.0)
    failure_categories: dict[str, int] = Field(default_factory=dict)
    environment_counts: dict[str, int] = Field(default_factory=dict)
    latest_signal_at: datetime | None = None


class SkillABComparison(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill_name: str
    left: SkillPerformanceSummary
    right: SkillPerformanceSummary
    recommended_version: str = ""
    confidence: Literal["insufficient", "low", "medium", "high"] = "insufficient"
    rationale: tuple[str, ...] = Field(default_factory=tuple)


class SkillEvaluationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    eval_id: str
    skill_name: str
    skill_version: str
    status: Literal["passed", "warning", "failed"]
    score: int = Field(ge=0)
    checks: tuple[SkillEvaluationCheck, ...] = Field(default_factory=tuple)
    scenario_count: int = Field(ge=0)
    actor_id: str
    notes: str | None = None
    record_path: str | None = None
    evaluation_method: Literal["rules", "hybrid", "llm_reviewer"] = "hybrid"
    performance: SkillPerformanceSummary | None = None
    ab_comparison: SkillABComparison | None = None
    reviewer_verdict: dict[str, object] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)


class SkillEvaluationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    skill: NetSecSkill
    evaluation: SkillEvaluationRecord


class SkillEvaluationListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    evaluations: tuple[SkillEvaluationRecord, ...] = Field(default_factory=tuple)
