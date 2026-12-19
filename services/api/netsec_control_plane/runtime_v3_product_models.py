"""R2 product-layer contracts for projects, work sessions and result projections."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from netsec_v2_contracts import LayeredQuotas, RiskMode, ScopePolicySnapshot

from .runtime_v3_capability_result_models import (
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


PROJECT_CONFIG_SNAPSHOT_SCHEMA_VERSION = (
    "netsec.runtime_v3_project_config_snapshot/1"
)
PROJECT_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_project/1"
WORK_SESSION_SCHEMA_VERSION = "netsec.runtime_v3_work_session/1"
WORK_SESSION_RUN_LINK_SCHEMA_VERSION = (
    "netsec.runtime_v3_work_session_run_link/1"
)
PROJECT_READ_MODEL_SCHEMA_VERSION = (
    "netsec.runtime_v3_project_read_model/1"
)


def _normalize_ids(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted({str(item).strip() for item in values if str(item).strip()}))


class WorkSessionKind(StrEnum):
    AGENT_CHAT = "agent_chat"
    PROFESSIONAL_TASK = "professional_task"


class WorkSessionStatus(StrEnum):
    OPEN = "open"
    ARCHIVED = "archived"


class ProjectConfigSnapshot(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_project_config_snapshot/1"
    ] = PROJECT_CONFIG_SNAPSHOT_SCHEMA_VERSION
    project_id: str = Field(min_length=1, max_length=200)
    engagement_id: str = Field(min_length=1, max_length=200)
    config_snapshot_id: str = Field(min_length=1, max_length=200)
    version: int = Field(ge=1)
    scope_snapshot: ScopePolicySnapshot
    resource_policy: ProjectResourcePolicy
    policy_sha256: str = Field(min_length=64, max_length=64)
    config_sha256: str = Field(min_length=64, max_length=64)
    previous_config_snapshot_id: str = ""
    created_at: datetime = Field(default_factory=utc_now)
    actor_id: str = Field(default="platform", min_length=1, max_length=160)
    reason: str = Field(default="", max_length=1000)

    @model_validator(mode="after")
    def validate_project_identity(self) -> ProjectConfigSnapshot:
        if self.project_id != self.engagement_id:
            raise ValueError("project_id must equal engagement_id")
        if self.scope_snapshot.engagement_id != self.project_id:
            raise ValueError("scope snapshot must belong to the same project")
        return self


class ProjectView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project/1"] = (
        PROJECT_VIEW_SCHEMA_VERSION
    )
    project_id: str
    engagement_id: str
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
    risk_mode: RiskMode = RiskMode.MANUAL_REVIEW
    quotas: LayeredQuotas | None = None
    roe_notes: str = Field(default="", max_length=4000)
    objectives: str = Field(default="", max_length=4000)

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


class ProjectUpdateRequest(ProductModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    risk_mode: RiskMode | None = None
    quotas: LayeredQuotas | None = None
    roe_notes: str | None = Field(default=None, max_length=4000)
    objectives: str | None = Field(default=None, max_length=4000)
    new_roots: tuple[str, ...] = Field(default_factory=tuple)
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


class WorkSessionDeliveryContract(ProductModel):
    task_type: str = Field(default="general", max_length=80)
    verification_mode: Literal[
        "report", "flag", "evaluator", "trace", "repair"
    ] = "report"
    evaluator_required: bool = False
    adapter_id: str = Field(default="", max_length=160)
    preset_id: str = Field(default="", max_length=160)
    target_context: Literal["lab", "live", "competition"] = "lab"
    continuity_mode: Literal["single_run", "sustained"] = "single_run"
    environment_profile: str = Field(default="", max_length=160)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    task_package: str = Field(default="", max_length=160)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("capability_packs", mode="before")
    @classmethod
    def normalize_packs(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        return _normalize_ids(tuple(value))

    @model_validator(mode="after")
    def validate_evaluator_delivery(self) -> WorkSessionDeliveryContract:
        if self.verification_mode == "evaluator" and not self.adapter_id:
            raise ValueError("evaluator delivery requires an adapter_id")
        if self.evaluator_required and not self.adapter_id:
            raise ValueError("evaluator_required delivery requires an adapter_id")
        if self.verification_mode == "evaluator" and not self.evaluator_required:
            raise ValueError("evaluator delivery requires evaluator_required=true")
        if self.evaluator_required and self.verification_mode != "evaluator":
            raise ValueError("evaluator_required requires verification_mode=evaluator")
        return self


class WorkSessionCreateRequest(ProductModel):
    project_id: str = Field(default="", max_length=200)
    kind: WorkSessionKind
    title: str = Field(min_length=1, max_length=200)
    objective: str = Field(default="", max_length=10000)
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_by: str = Field(default="operator", min_length=1, max_length=160)

    @model_validator(mode="after")
    def validate_kind_requirements(self) -> WorkSessionCreateRequest:
        if self.kind is WorkSessionKind.PROFESSIONAL_TASK:
            if not self.project_id:
                raise ValueError("professional_task requires an existing project_id")
            if not self.objective.strip():
                raise ValueError("professional_task requires an objective")
            if self.delivery_contract is None:
                raise ValueError("professional_task requires a delivery_contract")
        elif self.delivery_contract is not None:
            raise ValueError("agent_chat does not own a professional delivery_contract")
        return self

    @field_validator("title", mode="before")
    @classmethod
    def normalize_title(cls, value: Any) -> str:
        title = str(value or "").strip()
        if not title:
            raise ValueError("work session title must not be blank")
        return title


class ProjectWorkSessionCreateRequest(ProductModel):
    kind: WorkSessionKind
    title: str = Field(min_length=1, max_length=200)
    objective: str = Field(default="", max_length=10000)
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_kind_requirements(self) -> ProjectWorkSessionCreateRequest:
        if self.kind is WorkSessionKind.PROFESSIONAL_TASK:
            if not self.objective.strip():
                raise ValueError("professional_task requires an objective")
            if self.delivery_contract is None:
                raise ValueError("professional_task requires a delivery_contract")
        elif self.delivery_contract is not None:
            raise ValueError("agent_chat does not own a professional delivery_contract")
        return self

    @field_validator("title", mode="before")
    @classmethod
    def normalize_title(cls, value: Any) -> str:
        title = str(value or "").strip()
        if not title:
            raise ValueError("work session title must not be blank")
        return title


class WorkSessionUpdateRequest(ProductModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    objective: str | None = Field(default=None, max_length=10000)
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] | None = None
    actor_id: str = Field(default="operator", min_length=1, max_length=160)

    @field_validator("title", mode="before")
    @classmethod
    def normalize_title(cls, value: Any) -> str | None:
        if value is None:
            return None
        title = str(value).strip()
        if not title:
            raise ValueError("work session title must not be blank")
        return title


class WorkSessionVersion(ProductModel):
    version: int = Field(ge=1)
    title: str
    objective: str = ""
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_by: str = "operator"
    created_at: datetime = Field(default_factory=utc_now)
    config_snapshot_id: str = ""


class WorkSessionRecord(ProductModel):
    schema_version: Literal["netsec.runtime_v3_work_session/1"] = (
        WORK_SESSION_SCHEMA_VERSION
    )
    work_session_id: str
    project_id: str = ""
    kind: WorkSessionKind
    title: str
    status: WorkSessionStatus = WorkSessionStatus.OPEN
    current_version: int = Field(ge=1)
    objective: str = ""
    delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_by: str = "operator"
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    last_run_id: str = ""
    last_run_status: str = ""
    last_run_at: datetime | None = None


class WorkSessionRunLink(ProductModel):
    schema_version: Literal[
        "netsec.runtime_v3_work_session_run_link/1"
    ] = WORK_SESSION_RUN_LINK_SCHEMA_VERSION
    work_session_id: str
    run_id: str
    project_id: str
    source_kind: str = "agent_chat"
    work_session_version: int = Field(ge=1)
    config_snapshot_id: str = ""
    created_at: datetime = Field(default_factory=utc_now)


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
    capabilities: tuple[str, ...] = Field(default_factory=tuple)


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
    last_observed_at: datetime


class ProjectFinding(ProductModel):
    record_id: str
    finding_id: str
    run_id: str
    title: str = ""
    summary: str = ""
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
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
    objective: str = Field(default="", max_length=10000)
    task_type: str = Field(default="", max_length=80)
    target: str = Field(default="", max_length=2000)
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    environment_profile: str = Field(default="", max_length=160)
    agent_role: str = Field(default="", max_length=120)
    agent_profile_id: str = Field(default="", max_length=160)
    preset_id: str = Field(default="", max_length=160)
    target_context: Literal["lab", "live", "competition"] | None = None
    continuity_mode: Literal["single_run", "sustained"] | None = None
    adapter_id: str = Field(default="", max_length=160)
    title: str = Field(default="", max_length=180)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)
    max_steps: int = Field(default=96, ge=1, le=10000)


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
    task_id: str
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    environment_profile: str = ""
