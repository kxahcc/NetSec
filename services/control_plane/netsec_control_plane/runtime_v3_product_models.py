"""R2 product-layer contracts for projects, work sessions and result projections."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from agent.providers.llm.reasoning import normalize_reasoning_effort
from agent.runtime import SustainedOperationPolicy
from netsec_runtime_v3_contracts import (
    MAX_TASK_OBJECTIVE_CHARS,
    CAPABILITY_RESULT_SCHEMA_VERSION as CAPABILITY_RESULT_SCHEMA_VERSION,
    CapabilityAsset as CapabilityAsset,
    CapabilityCoverage as CapabilityCoverage,
    CapabilityDelivery as CapabilityDelivery,
    CapabilitySignal as CapabilitySignal,
    NormalizedCapabilityResult as NormalizedCapabilityResult,
)
from .runtime_v3_product_base import (
    ProductModel as ProductModel,
    utc_now as utc_now,
)
from .runtime_v3_product_resource_models import (
    PROJECT_RESOURCE_OPTIONS_SCHEMA_VERSION as PROJECT_RESOURCE_OPTIONS_SCHEMA_VERSION,
    PROJECT_RESOURCE_POLICY_SCHEMA_VERSION as PROJECT_RESOURCE_POLICY_SCHEMA_VERSION,
    ProjectResourceOptions as ProjectResourceOptions,
    ProjectResourceOptionSet as ProjectResourceOptionSet,
    ProjectResourcePolicy as ProjectResourcePolicy,
    ResourceSelection as ResourceSelection,
    ResourceSelectionMode as ResourceSelectionMode,
)
from .model_provider_types import ModelProviderRoute
from .runtime_v3_work_session_models import (
    WORK_SESSION_RUN_LINK_SCHEMA_VERSION as WORK_SESSION_RUN_LINK_SCHEMA_VERSION,
    WORK_SESSION_SCHEMA_VERSION as WORK_SESSION_SCHEMA_VERSION,
    ProjectWorkSessionCreateRequest as ProjectWorkSessionCreateRequest,
    WorkSessionCreateRequest as WorkSessionCreateRequest,
    WorkSessionDeliveryContract as WorkSessionDeliveryContract,
    WorkSessionExecutionDefaults as WorkSessionExecutionDefaults,
    WorkSessionKind as WorkSessionKind,
    WorkSessionRecord as WorkSessionRecord,
    WorkSessionRunLink as WorkSessionRunLink,
    WorkSessionStatus as WorkSessionStatus,
    WorkSessionUpdateRequest as WorkSessionUpdateRequest,
    WorkSessionVersion as WorkSessionVersion,
)
from .runtime_v3_work_session_execution_models import (
    MemoryExecutionPolicy as MemoryExecutionPolicy,
)
from .runtime_v3_project_memory_models import (
    ProjectMemoryPolicy as ProjectMemoryPolicy,
)


PROJECT_CONFIG_SNAPSHOT_SCHEMA_VERSION = (
    "netsec.runtime_v3_project_config_snapshot/1"
)
PROJECT_SCOPE_SNAPSHOT_SCHEMA_VERSION = "netsec.runtime_v3_project_scope/1"
PROJECT_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_project/1"
PROJECT_READ_MODEL_SCHEMA_VERSION = (
    "netsec.runtime_v3_project_read_model/1"
)

class ProjectRiskMode(StrEnum):
    SAFE_MODE = "safe_mode"
    MANUAL_REVIEW = "manual_review"
    OPEN_MODE = "open_mode"


class ProjectQuotas(ProductModel):
    passive_candidates: int = Field(default=10_000, ge=0)
    dns_verification: int = Field(default=5_000, ge=0)
    http_probe: int = Field(default=2000, ge=0)
    port_scan: int = Field(default=100, ge=0)
    deep_test_targets: int = Field(default=5, ge=0)
    auto_approve_candidates: bool = Field(default=True)


class ProjectScopeSnapshot(ProductModel):
    """Immutable project authorization snapshot owned by Runtime V3 product state."""

    schema_version: Literal[
        "netsec.runtime_v3_project_scope/1"
    ] = PROJECT_SCOPE_SNAPSHOT_SCHEMA_VERSION
    snapshot_id: str = Field(min_length=1)
    project_id: str = Field(min_length=1)
    title: str = Field(default="", max_length=200)
    allowed_roots: tuple[str, ...] = Field(default_factory=tuple)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    risk_mode: ProjectRiskMode = ProjectRiskMode.MANUAL_REVIEW
    default_target_context: Literal["lab", "live", "competition"] = "lab"
    default_continuity_mode: Literal["single_run", "sustained"] = "single_run"
    quotas: ProjectQuotas = Field(default_factory=ProjectQuotas)
    roe_notes: str = Field(default="", max_length=4000)
    objectives: str = Field(default="", max_length=4000)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("allowed_roots")
    @classmethod
    def require_allowed_roots(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("allowed_roots must contain at least one root")
        return value

class ProjectRecord(ProductModel):
    project_id: str = Field(min_length=1, max_length=200)
    title: str = Field(default="", max_length=200)
    owner_user_id: str | None = None
    scope_snapshot: ProjectScopeSnapshot
    created_at: datetime
    updated_at: datetime

    @model_validator(mode="after")
    def validate_project_identity(self) -> ProjectRecord:
        if self.scope_snapshot.project_id != self.project_id:
            raise ValueError("scope snapshot must belong to the same project")
        return self


def _model_route_identity(route: ModelProviderRoute) -> tuple[str, str, str, str, str, str]:
    return (
        route.provider.strip(),
        (route.backend or "auto").strip() or "auto",
        route.model.strip(),
        (route.base_url or "").strip(),
        (route.api_path or "").strip(),
        (route.auth_env or "").strip(),
    )


class ProjectModelPolicy(ProductModel):
    """Long-lived model boundary and defaults owned by one project."""

    allowed_model_routes: tuple[ModelProviderRoute, ...] = Field(
        default_factory=tuple
    )
    default_model_route: ModelProviderRoute | None = None
    default_reasoning_effort: str = Field(default="", max_length=32)
    max_cost_usd: float | None = Field(default=None, ge=0.0)
    max_uncached_tokens: int | None = Field(default=None, ge=1)
    max_tool_calls: int | None = Field(default=None, ge=1)

    @field_validator("allowed_model_routes", mode="before")
    @classmethod
    def normalize_allowed_routes(cls, value: Any) -> tuple[ModelProviderRoute, ...]:
        if value is None:
            return ()
        routes = tuple(ModelProviderRoute.model_validate(item) for item in value)
        deduplicated: dict[tuple[str, str, str, str, str, str], ModelProviderRoute] = {}
        for route in routes:
            deduplicated.setdefault(_model_route_identity(route), route)
        return tuple(deduplicated.values())

    @field_validator("default_reasoning_effort")
    @classmethod
    def normalize_default_reasoning(cls, value: str) -> str:
        return normalize_reasoning_effort(value)

    @model_validator(mode="after")
    def validate_default_within_boundary(self) -> ProjectModelPolicy:
        if self.allowed_model_routes and self.default_model_route is None:
            raise ValueError(
                "project model allowlist requires a default_model_route"
            )
        if self.default_model_route is not None and self.allowed_model_routes:
            allowed = {
                _model_route_identity(item)
                for item in self.allowed_model_routes
            }
            if _model_route_identity(self.default_model_route) not in allowed:
                raise ValueError(
                    "default_model_route must be inside allowed_model_routes"
                )
        return self


class ProjectConfigSnapshot(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_config_snapshot/1"
    ] = PROJECT_CONFIG_SNAPSHOT_SCHEMA_VERSION
    project_id: str = Field(min_length=1, max_length=200)
    config_snapshot_id: str = Field(min_length=1, max_length=200)
    version: int = Field(ge=1)
    scope_snapshot: ProjectScopeSnapshot
    resource_policy: ProjectResourcePolicy
    assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    default_environment_profile: str = Field(default="", max_length=200)
    model_policy: ProjectModelPolicy = Field(default_factory=ProjectModelPolicy)
    memory_policy: ProjectMemoryPolicy = Field(default_factory=ProjectMemoryPolicy)
    policy_sha256: str = Field(min_length=64, max_length=64)
    config_sha256: str = Field(min_length=64, max_length=64)
    previous_config_snapshot_id: str = ""
    created_at: datetime = Field(default_factory=utc_now)
    actor_id: str = Field(default="platform", min_length=1, max_length=160)
    reason: str = Field(default="", max_length=1000)

    @model_validator(mode="after")
    def validate_project_identity(self) -> ProjectConfigSnapshot:
        if self.scope_snapshot.project_id != self.project_id:
            raise ValueError("scope snapshot must belong to the same project")
        return self


class ProjectView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project/1"] = (
        PROJECT_VIEW_SCHEMA_VERSION
    )
    project_id: str
    title: str = ""
    owner_user_id: str | None = None
    created_at: datetime
    config_snapshot: ProjectConfigSnapshot
    work_session_count: int = Field(default=0, ge=0)
    run_count: int = Field(default=0, ge=0)
    last_run_status: str = ""
    last_run_at: datetime | None = None


class ProjectCreateRequest(ProductModel):
    project_id: str = Field(default="", max_length=200)
    title: str = Field(min_length=1, max_length=200)
    targets: tuple[str, ...] = Field(min_length=1)
    risk_mode: ProjectRiskMode = ProjectRiskMode.MANUAL_REVIEW
    default_target_context: Literal["lab", "live", "competition"] = "lab"
    default_continuity_mode: Literal["single_run", "sustained"] = "single_run"
    quotas: ProjectQuotas | None = None
    roe_notes: str = Field(default="", max_length=4000)
    objectives: str = Field(default="", max_length=4000)
    assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    default_environment_profile: str = Field(default="", max_length=200)
    model_policy: ProjectModelPolicy = Field(default_factory=ProjectModelPolicy)
    memory_policy: ProjectMemoryPolicy = Field(default_factory=ProjectMemoryPolicy)

    @field_validator("targets", mode="before")
    @classmethod
    def normalize_targets(cls, value: Any) -> tuple[str, ...]:
        if isinstance(value, str):
            return (value.strip(),) if value.strip() else ()
        return tuple(
            dict.fromkeys(
                str(item).strip() for item in value if str(item).strip()
            )
        )

    @field_validator("title", mode="before")
    @classmethod
    def normalize_title(cls, value: Any) -> str:
        title = str(value or "").strip()
        if not title:
            raise ValueError("project title must not be blank")
        return title

    @field_validator("assessment_focus", mode="before")
    @classmethod
    def normalize_assessment_focus(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        return tuple(
            sorted(
                {
                    str(item).strip()
                    for item in value
                    if str(item).strip()
                }
            )
        )


class ProjectUpdateRequest(ProductModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    risk_mode: ProjectRiskMode | None = None
    default_target_context: Literal["lab", "live", "competition"] | None = None
    default_continuity_mode: Literal["single_run", "sustained"] | None = None
    quotas: ProjectQuotas | None = None
    roe_notes: str | None = Field(default=None, max_length=4000)
    objectives: str | None = Field(default=None, max_length=4000)
    new_roots: tuple[str, ...] = Field(default_factory=tuple)
    assessment_focus: tuple[str, ...] | None = None
    default_environment_profile: str | None = Field(default=None, max_length=200)
    model_policy: ProjectModelPolicy | None = None
    memory_policy: ProjectMemoryPolicy | None = None
    reason: str = Field(default="project updated", max_length=1000)

    @field_validator("title", mode="before")
    @classmethod
    def normalize_title(cls, value: Any) -> str | None:
        if value is None:
            return None
        title = str(value or "").strip()
        if not title:
            raise ValueError("project title must not be blank")
        return title

    @field_validator("new_roots", mode="before")
    @classmethod
    def normalize_new_roots(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        return tuple(
            dict.fromkeys(
                str(item).strip() for item in value if str(item).strip()
            )
        )

    @field_validator("assessment_focus", mode="before")
    @classmethod
    def normalize_assessment_focus(cls, value: Any) -> tuple[str, ...] | None:
        if value is None:
            return None
        if isinstance(value, str):
            value = (value,)
        return tuple(
            sorted(
                {
                    str(item).strip()
                    for item in value
                    if str(item).strip()
                }
            )
        )


class ProjectScopeExpansionRequest(ProductModel):
    roots: tuple[str, ...] = Field(min_length=1)
    reason: str = Field(default="", max_length=1000)
    actor_id: str = Field(default="operator", min_length=1, max_length=160)

    @field_validator("roots", mode="before")
    @classmethod
    def normalize_roots(cls, value: Any) -> tuple[str, ...]:
        return tuple(dict.fromkeys(str(item).strip() for item in value if str(item).strip()))


class ProjectResourcePolicyUpdateRequest(ProductModel):
    policy: ProjectResourcePolicy
    reason: str = Field(default="project resource policy update", max_length=1000)
    actor_id: str = Field(default="operator", min_length=1, max_length=160)


class AgentInstanceNode(ProductModel):
    agent_instance_id: str
    parent_agent_instance_id: str = ""
    role: str = ""
    preset_id: str = ""
    status: str = "running"
    task_id: str = ""
    effective_profile_hash: str = ""
    objective: str = ""
    task_type: str = ""
    target_context: str = ""
    continuity_mode: str = ""
    max_steps: int = Field(default=0, ge=0)
    reasoning_effort: str = ""
    result_summary: str = ""
    evidence_count: int = Field(default=0, ge=0)


class RunAgentTree(ProductModel):
    schema_version: Literal["netsec.runtime_v3_agent_tree/1"] = (
        "netsec.runtime_v3_agent_tree/1"
    )
    run_id: str
    project_id: str = ""
    root_agent_instance_id: str = ""
    nodes: tuple[AgentInstanceNode, ...] = Field(default_factory=tuple)


class ProjectAsset(ProductModel):
    asset_key: str
    asset_type: str
    value: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    confidence: float | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    run_ids: tuple[str, ...] = Field(default_factory=tuple)
    observation_ids: tuple[str, ...] = Field(default_factory=tuple)
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_ids: tuple[str, ...] = Field(default_factory=tuple)
    capabilities: tuple[str, ...] = Field(default_factory=tuple)
    result_kinds: tuple[str, ...] = Field(default_factory=tuple)


class ProjectCoverageRecord(ProductModel):
    coverage_key: str
    surface: str
    subject: str
    state: Literal[
        "observed", "observed_negative", "unknown", "blocked", "unavailable"
    ]
    summary: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
    observation_count: int = Field(default=1, ge=1)
    run_ids: tuple[str, ...] = Field(default_factory=tuple)
    observation_ids: tuple[str, ...] = Field(default_factory=tuple)
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_ids: tuple[str, ...] = Field(default_factory=tuple)
    last_observed_at: datetime


class ProjectFinding(ProductModel):
    record_id: str
    finding_id: str
    run_id: str
    title: str = ""
    summary: str = ""
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    artifact_ids: tuple[str, ...] = Field(default_factory=tuple)
    verdict_ids: tuple[str, ...] = Field(default_factory=tuple)
    provenance_ids: tuple[str, ...] = Field(default_factory=tuple)
    aliases: tuple[str, ...] = Field(default_factory=tuple)
    created_at: datetime


class ProjectReportSummary(ProductModel):
    run_id: str
    report_id: str
    status: Literal["not_started", "pending", "final", "failed"]
    generated_at: datetime | None = None
    source_revision: int = Field(default=0, ge=0)
    source_sha256: str = ""
    content_sha256: str = ""


class ProjectDeliveryOutcome(ProductModel):
    run_id: str
    work_session_id: str = ""
    delivery_mode: str = ""
    adapter_id: str = ""
    status: Literal[
        "accepted", "rejected", "pending", "unknown", "unverified"
    ] = "unverified"
    answer_present: bool = False
    answer: str = ""
    answer_sha256: str = ""
    submission_id: str = ""
    score: float | None = None
    evaluator_message: str = ""
    terminal_status: str = ""
    terminal_reason: str = ""
    sequence: int = Field(default=0, ge=0)


class ProjectRunBrief(ProductModel):
    run_id: str
    project_id: str
    operation_id: str = ""
    work_session_id: str = ""
    work_session_kind: str = ""
    work_session_version: int = Field(default=0, ge=0)
    plan_id: str = ""
    work_item_id: str = ""
    source_kind: str = ""
    title: str = ""
    task_id: str = ""
    task_type: str = "general"
    objective: str = ""
    status: str = "planned"
    terminal_reason: str = ""
    agent_role: str = ""
    preset_id: str = ""
    target_context: str = ""
    continuity_mode: str = ""
    environment_profile: str = ""
    delivery_mode: str = ""
    adapter_id: str = ""
    config_snapshot_id: str = ""
    scope_snapshot_id: str = ""
    finding_count: int = Field(default=0, ge=0)
    evidence_count: int = Field(default=0, ge=0)
    report_status: str = "not_started"
    created_at: datetime | None = None
    updated_at: datetime | None = None


class ProjectDossier(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project_dossier/1"] = (
        "netsec.runtime_v3_project_dossier/1"
    )
    dossier_id: str
    project_id: str
    generated_at: datetime = Field(default_factory=utc_now)
    status: Literal["empty", "partial", "complete"]
    confirmed_finding_record_ids: tuple[str, ...] = Field(default_factory=tuple)
    run_report_ids: tuple[str, ...] = Field(default_factory=tuple)
    source_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    missing_report_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    pending_delivery_run_ids: tuple[str, ...] = Field(default_factory=tuple)
    observed_surface_count: int = Field(default=0, ge=0)
    projection_sha256: str = ""


class ProjectReadModel(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_read_model/1"
    ] = PROJECT_READ_MODEL_SCHEMA_VERSION
    project_id: str
    generated_at: datetime = Field(default_factory=utc_now)
    config_snapshot_id: str
    scope_snapshot_id: str
    policy_sha256: str
    run_count: int = Field(default=0, ge=0)
    work_session_count: int = Field(default=0, ge=0)
    observation_count: int = Field(default=0, ge=0)
    unclassified_observation_count: int = Field(default=0, ge=0)
    assets: tuple[ProjectAsset, ...] = Field(default_factory=tuple)
    coverage: tuple[ProjectCoverageRecord, ...] = Field(default_factory=tuple)
    findings: tuple[ProjectFinding, ...] = Field(default_factory=tuple)
    reports: tuple[ProjectReportSummary, ...] = Field(default_factory=tuple)
    delivery_outcomes: tuple[ProjectDeliveryOutcome, ...] = Field(default_factory=tuple)
    runs: tuple[ProjectRunBrief, ...] = Field(default_factory=tuple)
    dossier: ProjectDossier
    projection_sha256: str


class ProjectTaskListResponse(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project_tasks/1"] = (
        "netsec.runtime_v3_project_tasks/1"
    )
    project_id: str
    tasks: tuple[ProjectRunBrief, ...] = Field(default_factory=tuple)
    total: int = Field(default=0, ge=0)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=0, ge=0)


class WorkSessionView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_work_session_view/1"] = (
        "netsec.runtime_v3_work_session_view/1"
    )
    session: WorkSessionRecord
    versions: tuple[WorkSessionVersion, ...] = Field(default_factory=tuple)
    runs: tuple[ProjectRunBrief, ...] = Field(default_factory=tuple)


class WorkSessionListResponse(ProductModel):
    schema_version: Literal["netsec.runtime_v3_work_sessions/1"] = (
        "netsec.runtime_v3_work_sessions/1"
    )
    work_sessions: tuple[WorkSessionRecord, ...] = Field(default_factory=tuple)


class WorkSessionRunCreateRequest(ProductModel):
    project_id: str = Field(default="", max_length=200)
    objective: str = Field(default="", max_length=MAX_TASK_OBJECTIVE_CHARS)
    response_language: Literal["auto", "zh-CN", "en-US"] = "auto"
    task_type: str = Field(default="", max_length=80)
    target: str = Field(default="", max_length=2000)
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    environment_profile: str = Field(default="", max_length=160)
    agent_role: str = Field(default="", max_length=120)
    agent_profile_id: str = Field(default="", max_length=160)
    preset_id: str = Field(default="", max_length=160)
    target_context: Literal["lab", "live", "competition"] | None = None
    continuity_mode: Literal["single_run", "sustained"] | None = None
    operation_policy: SustainedOperationPolicy | None = None
    adapter_id: str = Field(default="", max_length=160)
    title: str = Field(default="", max_length=180)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)
    max_steps: int = Field(default=96, ge=1, le=10000)
    max_cost_usd: float | None = Field(default=None, ge=0.0)
    max_uncached_tokens: int | None = Field(default=None, ge=1)
    max_tool_calls: int | None = Field(default=None, ge=1)
    material_ids: tuple[str, ...] | None = None
    model_route: ModelProviderRoute | None = None
    reasoning_effort: str = Field(default="", max_length=32)
    memory_policy: MemoryExecutionPolicy | None = None

    @field_validator("reasoning_effort")
    @classmethod
    def _validate_reasoning_effort(cls, value: str) -> str:
        return normalize_reasoning_effort(value)


class ProjectRunLaunchResponse(ProductModel):
    schema_version: Literal["netsec.runtime_v3_run_launch/1"] = (
        "netsec.runtime_v3_run_launch/1"
    )
    project_id: str
    work_session_id: str
    work_session_version: int
    config_snapshot_id: str
    run_id: str
    operation_id: str = ""
    task_id: str = ""
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    environment_profile: str = ""
