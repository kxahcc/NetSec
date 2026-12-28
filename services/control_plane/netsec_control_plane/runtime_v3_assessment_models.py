"""Typed product contracts for V4.1 assessment plans and project surfaces."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator
from netsec_runtime_v3_contracts import MAX_TASK_OBJECTIVE_CHARS

from .runtime_v3_product_base import ProductModel, utc_now
from .runtime_v3_product_models import (
    ProjectRunBrief,
    WorkSessionDeliveryContract,
)


ASSESSMENT_PLAN_SCHEMA_VERSION = "netsec.runtime_v3_assessment_plan/1"
ASSESSMENT_PLAN_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_assessment_plan_view/1"
ASSESSMENT_TEMPLATE_SCHEMA_VERSION = "netsec.runtime_v3_assessment_template/1"
PLAN_PROPOSAL_SCHEMA_VERSION = "netsec.runtime_v3_plan_proposal/1"
PLAN_PROPOSAL_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_plan_proposal_view/1"
PROJECT_OVERVIEW_SCHEMA_VERSION = "netsec.runtime_v3_project_overview/1"
PROJECT_RELATION_SCHEMA_VERSION = "netsec.runtime_v3_project_relation/1"
PERSPECTIVE_SCHEMA_VERSION = "netsec.runtime_v3_perspective/1"
WORK_ITEM_SCHEMA_VERSION = "netsec.runtime_v3_work_item/1"
WORK_ITEM_VIEW_SCHEMA_VERSION = "netsec.runtime_v3_work_item_view/1"


_FORBIDDEN_WORKFLOW_KEYS = frozenset(
    {
        "steps",
        "workflow",
        "workflows",
        "workflow_steps",
        "tool_sequence",
        "tool_steps",
        "fixed_script",
        "script",
        "dag",
    }
)


def assert_workflow_free(value: Any) -> None:
    """Reject hidden workflow/DSL controls in assessment metadata."""

    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = str(raw_key).strip().casefold()
            if key in _FORBIDDEN_WORKFLOW_KEYS:
                raise ValueError(
                    f"assessment metadata cannot define a workflow control: {raw_key}"
                )
            assert_workflow_free(item)
        return
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for item in value:
            assert_workflow_free(item)


def _sorted_ids(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        values = (value,)
    else:
        values = tuple(value)
    return tuple(
        sorted(
            {
                str(item).strip()
                for item in values
                if str(item).strip()
            }
        )
    )


def _ordered_ids(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        values = (value,)
    else:
        values = tuple(value)
    return tuple(
        dict.fromkeys(
            str(item).strip() for item in values if str(item).strip()
        )
    )


class AssessmentPlanStatus(StrEnum):
    EMPTY = "empty"
    PLANNED = "planned"
    RUNNING = "running"
    PAUSED = "paused"
    TERMINAL = "terminal"


class WorkItemOrigin(StrEnum):
    MANUAL = "manual"
    TEMPLATE = "template"
    PLATFORM_SUGGESTION = "platform_suggestion"
    AGENT_PROPOSAL = "agent_proposal"
    TRIGGER = "trigger"


class WorkItemStatus(StrEnum):
    PLANNED = "planned"
    RUNNING = "running"
    PAUSED = "paused"
    TERMINAL = "terminal"
    CAPACITY_BLOCKED = "capacity_blocked"


class PlanProposalIntent(StrEnum):
    SAVE_WORK_ITEM = "save_work_item"
    CREATE_PLAN = "create_plan"


class PlanProposalStatus(StrEnum):
    PENDING_CONFIRMATION = "pending_confirmation"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    EXPIRED = "expired"


class PerspectiveStatus(StrEnum):
    AVAILABLE = "available"
    PARTIAL = "partial"
    BLOCKED = "blocked"


class SuggestedActionKind(StrEnum):
    RUN_TEMPLATE = "run_template"
    SAVE_WORK_ITEM = "save_work_item"
    CONFIGURE_PROVIDER = "configure_provider"
    IMPORT_MATERIAL = "import_material"
    CONFIGURE_ASSESSMENT_FOCUS = "configure_assessment_focus"


class SuggestedActionAvailability(StrEnum):
    READY = "ready"
    BLOCKED = "blocked"


class TriggerConditionKind(StrEnum):
    MANUAL = "manual"
    TIME = "time"
    EVENT = "event"


_FORBIDDEN_TRIGGER_KEYS = frozenset(
    {
        "argv",
        "command",
        "commands",
        "entrypoint",
        "exec",
        "execute",
        "program",
        "shell",
        "tool",
        "tools",
    }
)


def assert_trigger_metadata_free(value: Any) -> None:
    """Reject direct execution or workflow controls in a future TriggerRule."""

    assert_workflow_free(value)
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = str(raw_key).strip().casefold()
            if key in _FORBIDDEN_TRIGGER_KEYS:
                raise ValueError(
                    "trigger metadata cannot define direct execution: "
                    + str(raw_key)
                )
            assert_trigger_metadata_free(item)
        return
    if isinstance(value, Sequence) and not isinstance(
        value, (str, bytes, bytearray)
    ):
        for item in value:
            assert_trigger_metadata_free(item)


class TriggerRuleDefinition(ProductModel):
    """V4.2 interface semantics frozen in V4.1; never scheduled by V4.1."""

    schema_version: Literal["netsec.runtime_v3_trigger_rule/1"] = (
        "netsec.runtime_v3_trigger_rule/1"
    )
    rule_id: str = Field(default="", max_length=200)
    project_id: str = Field(min_length=1, max_length=200)
    work_item_id: str = Field(default="", max_length=200)
    template_id: str = Field(default="", max_length=160)
    condition_kind: TriggerConditionKind = TriggerConditionKind.MANUAL
    interval_seconds: int | None = Field(default=None, ge=60, le=2_592_000)
    event_type: str = Field(default="", max_length=160)
    cooldown_seconds: int = Field(default=300, ge=0, le=86_400)
    max_runs_per_day: int = Field(default=4, ge=1, le=100)
    max_total_runs: int = Field(default=20, ge=1, le=10_000)
    budget_tokens: int = Field(default=0, ge=0)
    requires_confirmation: bool = True
    stop_condition: str = Field(default="", max_length=1000)
    enabled: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def reject_execution_controls(cls, value: dict[str, Any]) -> dict[str, Any]:
        assert_trigger_metadata_free(value)
        return value

    @model_validator(mode="after")
    def validate_condition(self) -> "TriggerRuleDefinition":
        if bool(self.work_item_id) == bool(self.template_id):
            raise ValueError(
                "trigger rule must reference exactly one WorkItem or template"
            )
        if self.condition_kind is TriggerConditionKind.TIME:
            if self.interval_seconds is None:
                raise ValueError("time trigger requires interval_seconds")
            if self.event_type:
                raise ValueError("time trigger cannot also define event_type")
        elif self.condition_kind is TriggerConditionKind.EVENT:
            if not self.event_type:
                raise ValueError("event trigger requires event_type")
            if self.interval_seconds is not None:
                raise ValueError("event trigger cannot define interval_seconds")
        elif self.interval_seconds is not None or self.event_type:
            raise ValueError(
                "manual trigger cannot define time or event conditions"
            )
        return self


class CoverageDimensionDefinition(ProductModel):
    dimension_id: str = Field(min_length=1, max_length=120)
    label_key: str = Field(min_length=1, max_length=240)
    coverage_surfaces: tuple[str, ...] = Field(default_factory=tuple)
    result_kinds: tuple[str, ...] = Field(default_factory=tuple)
    required: bool = True
    evidence_standard_key: str = Field(default="", max_length=240)


class CoverageBlueprintDefinition(ProductModel):
    schema_version: Literal["netsec.runtime_v3_coverage_blueprint/1"] = (
        "netsec.runtime_v3_coverage_blueprint/1"
    )
    blueprint_id: str = Field(min_length=1, max_length=160)
    perspective_id: str = Field(min_length=1, max_length=120)
    title_key: str = Field(min_length=1, max_length=240)
    description_key: str = Field(default="", max_length=240)
    dimensions: tuple[CoverageDimensionDefinition, ...] = Field(default_factory=tuple)

    @field_validator("dimensions")
    @classmethod
    def require_unique_dimensions(
        cls,
        value: tuple[CoverageDimensionDefinition, ...],
    ) -> tuple[CoverageDimensionDefinition, ...]:
        ids = [item.dimension_id for item in value]
        if len(ids) != len(set(ids)):
            raise ValueError("coverage blueprint dimensions must be unique")
        return value


class CoverageDimensionSummary(ProductModel):
    dimension_id: str
    label_key: str
    required: bool = True
    state: Literal[
        "observed",
        "observed_negative",
        "unknown",
        "blocked",
        "unavailable",
        "missing",
    ] = "missing"
    observation_count: int = Field(default=0, ge=0)
    coverage_surfaces: tuple[str, ...] = Field(default_factory=tuple)
    result_kinds: tuple[str, ...] = Field(default_factory=tuple)
    reason_key: str = ""


class CoverageSummary(ProductModel):
    total_records: int = Field(default=0, ge=0)
    expected_dimensions: int = Field(default=0, ge=0)
    covered_dimensions: int = Field(default=0, ge=0)
    observed: int = Field(default=0, ge=0)
    observed_negative: int = Field(default=0, ge=0)
    unknown: int = Field(default=0, ge=0)
    blocked: int = Field(default=0, ge=0)
    unavailable: int = Field(default=0, ge=0)
    missing: int = Field(default=0, ge=0)
    unclassified_observations: int = Field(default=0, ge=0)


class PerspectiveSummary(ProductModel):
    schema_version: Literal["netsec.runtime_v3_perspective/1"] = (
        PERSPECTIVE_SCHEMA_VERSION
    )
    perspective_id: str
    display_name_key: str
    description_key: str = ""
    status: PerspectiveStatus
    coverage: CoverageSummary = Field(default_factory=CoverageSummary)
    dimensions: tuple[CoverageDimensionSummary, ...] = Field(default_factory=tuple)
    missing_capabilities: tuple[str, ...] = Field(default_factory=tuple)
    missing_providers: tuple[str, ...] = Field(default_factory=tuple)
    default_selected: bool = False
    reason_key: str = ""


class SuggestedAction(ProductModel):
    schema_version: Literal["netsec.runtime_v3_suggested_action/1"] = (
        "netsec.runtime_v3_suggested_action/1"
    )
    action_id: str
    project_id: str
    perspective_id: str = ""
    kind: SuggestedActionKind
    title_key: str
    reason_key: str
    coverage_gap_ids: tuple[str, ...] = Field(default_factory=tuple)
    template_id: str = ""
    work_item_id: str = ""
    requirements: tuple[str, ...] = Field(default_factory=tuple)
    availability: SuggestedActionAvailability = SuggestedActionAvailability.READY
    blocked_reason_key: str = ""
    created_at: datetime = Field(default_factory=utc_now)


class AssessmentTemplateView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_assessment_template/1"] = (
        ASSESSMENT_TEMPLATE_SCHEMA_VERSION
    )
    template_id: str
    title_key: str
    description_key: str
    perspective_ids: tuple[str, ...] = Field(default_factory=tuple)
    default_assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    coverage_blueprint_refs: tuple[str, ...] = Field(default_factory=tuple)
    suggested_preset_ids: tuple[str, ...] = Field(default_factory=tuple)
    suggested_agent_profile_ids: tuple[str, ...] = Field(default_factory=tuple)
    suggested_capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    default_delivery_contract: WorkSessionDeliveryContract | None = None
    default_environment_profile: str = ""
    required_capability_ids: tuple[str, ...] = Field(default_factory=tuple)
    required_provider_kinds: tuple[str, ...] = Field(default_factory=tuple)
    required_mcp_connector_ids: tuple[str, ...] = Field(default_factory=tuple)
    required_skill_ids: tuple[str, ...] = Field(default_factory=tuple)
    required_knowledge_collection_ids: tuple[str, ...] = Field(default_factory=tuple)
    availability: Literal["ready", "blocked"] = "ready"
    requirements: tuple[str, ...] = Field(default_factory=tuple)
    blocked_reason_key: str = ""


class AssessmentPlanCreateRequest(ProductModel):
    plan_id: str = Field(default="", max_length=200)
    title: str = Field(min_length=1, max_length=240)
    objective: str = Field(default="", max_length=MAX_TASK_OBJECTIVE_CHARS)
    assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    coverage_blueprint_refs: tuple[str, ...] = Field(default_factory=tuple)
    default_delivery_contract: WorkSessionDeliveryContract | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("assessment_focus", mode="before")
    @classmethod
    def normalize_focus(cls, value: Any) -> tuple[str, ...]:
        return _sorted_ids(value)

    @field_validator("coverage_blueprint_refs", mode="before")
    @classmethod
    def normalize_blueprints(cls, value: Any) -> tuple[str, ...]:
        return _sorted_ids(value)

    @field_validator("metadata")
    @classmethod
    def reject_workflow(cls, value: dict[str, Any]) -> dict[str, Any]:
        assert_workflow_free(value)
        return value


class AssessmentPlanUpdateRequest(ProductModel):
    title: str | None = Field(default=None, min_length=1, max_length=240)
    objective: str | None = Field(default=None, max_length=MAX_TASK_OBJECTIVE_CHARS)
    assessment_focus: tuple[str, ...] | None = None
    coverage_blueprint_refs: tuple[str, ...] | None = None
    default_delivery_contract: WorkSessionDeliveryContract | None = None
    reason: str = Field(default="assessment plan updated", max_length=1000)

    @field_validator("assessment_focus", mode="before")
    @classmethod
    def normalize_focus(cls, value: Any) -> tuple[str, ...] | None:
        return None if value is None else _sorted_ids(value)

    @field_validator("coverage_blueprint_refs", mode="before")
    @classmethod
    def normalize_blueprints(cls, value: Any) -> tuple[str, ...] | None:
        return None if value is None else _sorted_ids(value)


class ArchiveAssessmentRequest(ProductModel):
    reason: str = Field(default="archived by operator", max_length=1000)
    actor_id: str = Field(default="operator", min_length=1, max_length=160)


class AssessmentPlanRecord(ProductModel):
    schema_version: Literal["netsec.runtime_v3_assessment_plan/1"] = (
        ASSESSMENT_PLAN_SCHEMA_VERSION
    )
    plan_id: str
    project_id: str
    title: str
    objective: str = ""
    assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    coverage_blueprint_refs: tuple[str, ...] = Field(default_factory=tuple)
    default_delivery_contract: WorkSessionDeliveryContract | None = None
    source_proposal_id: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_by: str = "operator"
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    archived_at: datetime | None = None

    @field_validator("metadata")
    @classmethod
    def reject_workflow(cls, value: dict[str, Any]) -> dict[str, Any]:
        assert_workflow_free(value)
        return value


class WorkItemCreateRequest(ProductModel):
    work_item_id: str = Field(default="", max_length=200)
    plan_id: str = Field(default="", max_length=200)
    title: str = Field(min_length=1, max_length=240)
    objective: str = Field(default="", max_length=MAX_TASK_OBJECTIVE_CHARS)
    assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    coverage_blueprint_refs: tuple[str, ...] = Field(default_factory=tuple)
    origin: WorkItemOrigin = WorkItemOrigin.MANUAL
    agent_profile_id: str = Field(default="", max_length=160)
    delivery_contract: WorkSessionDeliveryContract | None = None
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    max_steps: int = Field(default=96, ge=1, le=10000)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("assessment_focus", mode="before")
    @classmethod
    def normalize_focus(cls, value: Any) -> tuple[str, ...]:
        return _sorted_ids(value)

    @field_validator("coverage_blueprint_refs", mode="before")
    @classmethod
    def normalize_blueprints(cls, value: Any) -> tuple[str, ...]:
        return _sorted_ids(value)

    @field_validator("resource_scope_targets", mode="before")
    @classmethod
    def normalize_scope_targets(cls, value: Any) -> tuple[str, ...]:
        return _ordered_ids(value)

    @field_validator("metadata")
    @classmethod
    def reject_workflow(cls, value: dict[str, Any]) -> dict[str, Any]:
        assert_workflow_free(value)
        return value


class WorkItemUpdateRequest(ProductModel):
    plan_id: str | None = Field(default=None, max_length=200)
    title: str | None = Field(default=None, min_length=1, max_length=240)
    objective: str | None = Field(default=None, max_length=MAX_TASK_OBJECTIVE_CHARS)
    assessment_focus: tuple[str, ...] | None = None
    coverage_blueprint_refs: tuple[str, ...] | None = None
    agent_profile_id: str | None = Field(default=None, max_length=160)
    delivery_contract: WorkSessionDeliveryContract | None = None
    resource_scope_targets: tuple[str, ...] | None = None
    max_steps: int | None = Field(default=None, ge=1, le=10000)
    metadata: dict[str, Any] | None = None
    reason: str = Field(default="work item updated", max_length=1000)

    @field_validator("assessment_focus", mode="before")
    @classmethod
    def normalize_focus(cls, value: Any) -> tuple[str, ...] | None:
        return None if value is None else _sorted_ids(value)

    @field_validator("coverage_blueprint_refs", mode="before")
    @classmethod
    def normalize_blueprints(cls, value: Any) -> tuple[str, ...] | None:
        return None if value is None else _sorted_ids(value)

    @field_validator("resource_scope_targets", mode="before")
    @classmethod
    def normalize_scope_targets(cls, value: Any) -> tuple[str, ...] | None:
        return None if value is None else _ordered_ids(value)

    @field_validator("metadata")
    @classmethod
    def reject_workflow(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is not None:
            assert_workflow_free(value)
        return value


class WorkItemRecord(ProductModel):
    schema_version: Literal["netsec.runtime_v3_work_item/1"] = (
        WORK_ITEM_SCHEMA_VERSION
    )
    work_item_id: str
    project_id: str
    plan_id: str = ""
    title: str
    objective: str = ""
    assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    coverage_blueprint_refs: tuple[str, ...] = Field(default_factory=tuple)
    origin: WorkItemOrigin = WorkItemOrigin.MANUAL
    agent_profile_id: str = ""
    delivery_contract: WorkSessionDeliveryContract | None = None
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    max_steps: int = Field(default=96, ge=1, le=10000)
    source_proposal_id: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_by: str = "operator"
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    archived_at: datetime | None = None

    @field_validator("metadata")
    @classmethod
    def reject_workflow(cls, value: dict[str, Any]) -> dict[str, Any]:
        assert_workflow_free(value)
        return value


class AssessmentPlanView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_assessment_plan_view/1"] = (
        ASSESSMENT_PLAN_VIEW_SCHEMA_VERSION
    )
    plan: AssessmentPlanRecord
    status: AssessmentPlanStatus
    work_items: tuple["WorkItemView", ...] = Field(default_factory=tuple)
    active_run_count: int = Field(default=0, ge=0)
    projection_sha256: str
    generated_at: datetime = Field(default_factory=utc_now)


class WorkItemView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_work_item_view/1"] = (
        WORK_ITEM_VIEW_SCHEMA_VERSION
    )
    item: WorkItemRecord
    status: WorkItemStatus
    last_run: ProjectRunBrief | None = None
    runs: tuple[ProjectRunBrief, ...] = Field(default_factory=tuple)
    projection_sha256: str
    generated_at: datetime = Field(default_factory=utc_now)


class WorkItemLaunchRequest(ProductModel):
    idempotency_key: str = Field(default="", max_length=200)
    reason: str = Field(default="work item launched", max_length=1000)
    response_language: Literal["auto", "zh-CN", "en-US"] = "auto"


class WorkItemLaunchResponse(ProductModel):
    schema_version: Literal["netsec.runtime_v3_work_item_launch/1"] = (
        "netsec.runtime_v3_work_item_launch/1"
    )
    work_item_id: str
    work_session_id: str
    run_id: str
    operation_id: str = ""
    config_snapshot_id: str = ""
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    environment_profile: str = ""
    idempotent: bool = False


class WorkItemLaunchLink(ProductModel):
    work_item_id: str
    idempotency_key: str
    work_session_id: str
    run_id: str = ""
    operation_id: str = ""
    config_snapshot_id: str = ""
    capability_packs: tuple[str, ...] = Field(default_factory=tuple)
    environment_profile: str = ""
    created_at: datetime = Field(default_factory=utc_now)


class PlanProposalCreateRequest(ProductModel):
    project_id: str
    work_session_id: str = ""
    run_id: str = ""
    action_id: str = ""
    observation_id: str = ""
    intent: PlanProposalIntent = PlanProposalIntent.SAVE_WORK_ITEM
    target_plan_id: str = ""
    title: str = Field(min_length=1, max_length=240)
    objective: str = Field(default="", max_length=MAX_TASK_OBJECTIVE_CHARS)
    assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    template_id: str = ""
    coverage_blueprint_refs: tuple[str, ...] = Field(default_factory=tuple)
    agent_profile_id: str = ""
    delivery_contract: WorkSessionDeliveryContract | None = None
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)
    expires_in_seconds: int | None = Field(default=None, ge=60, le=604800)

    @field_validator("assessment_focus", mode="before")
    @classmethod
    def normalize_focus(cls, value: Any) -> tuple[str, ...]:
        return _sorted_ids(value)

    @field_validator("coverage_blueprint_refs", mode="before")
    @classmethod
    def normalize_blueprints(cls, value: Any) -> tuple[str, ...]:
        return _sorted_ids(value)

    @field_validator("resource_scope_targets", mode="before")
    @classmethod
    def normalize_scope_targets(cls, value: Any) -> tuple[str, ...]:
        return _ordered_ids(value)

    @field_validator("metadata")
    @classmethod
    def reject_workflow(cls, value: dict[str, Any]) -> dict[str, Any]:
        assert_workflow_free(value)
        return value


class PlanProposalRecord(ProductModel):
    schema_version: Literal["netsec.runtime_v3_plan_proposal/1"] = (
        PLAN_PROPOSAL_SCHEMA_VERSION
    )
    proposal_id: str
    project_id: str
    work_session_id: str = ""
    run_id: str = ""
    action_id: str = ""
    observation_id: str = ""
    proposal_sha256: str
    intent: PlanProposalIntent
    target_plan_id: str = ""
    title: str
    objective: str = ""
    assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    template_id: str = ""
    coverage_blueprint_refs: tuple[str, ...] = Field(default_factory=tuple)
    agent_profile_id: str = ""
    delivery_contract: WorkSessionDeliveryContract | None = None
    resource_scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)
    status: PlanProposalStatus = PlanProposalStatus.PENDING_CONFIRMATION
    created_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime
    decided_at: datetime | None = None
    decided_by: str = ""
    created_object_kind: str = ""
    created_object_id: str = ""
    rejection_reason: str = ""


class PlanProposalView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_plan_proposal_view/1"] = (
        PLAN_PROPOSAL_VIEW_SCHEMA_VERSION
    )
    proposal: PlanProposalRecord
    current_availability: Literal["ready", "blocked"] = "ready"
    requirements: tuple[str, ...] = Field(default_factory=tuple)
    blocked_reason_key: str = ""
    target_exists: bool = True
    generated_at: datetime = Field(default_factory=utc_now)


class PlanProposalDecisionRequest(ProductModel):
    reason: str = Field(default="", max_length=1000)


class PlanProposalAcceptanceResponse(ProductModel):
    schema_version: Literal["netsec.runtime_v3_plan_proposal_acceptance/1"] = (
        "netsec.runtime_v3_plan_proposal_acceptance/1"
    )
    proposal: PlanProposalView
    created_object_kind: Literal["assessment_plan", "work_item"]
    created_object_id: str
    plan: AssessmentPlanView | None = None
    work_item: WorkItemView | None = None


class ProjectOverviewView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project_overview/1"] = (
        PROJECT_OVERVIEW_SCHEMA_VERSION
    )
    project_id: str
    title: str
    config_snapshot_id: str
    config_version: int = Field(ge=1)
    assessment_focus: tuple[str, ...] = Field(default_factory=tuple)
    perspectives: tuple[PerspectiveSummary, ...] = Field(default_factory=tuple)
    coverage_summary: CoverageSummary = Field(default_factory=CoverageSummary)
    suggested_actions: tuple[SuggestedAction, ...] = Field(default_factory=tuple)
    active_plan_count: int = Field(default=0, ge=0)
    active_plans: tuple[AssessmentPlanView, ...] = Field(default_factory=tuple)
    work_items: tuple[WorkItemView, ...] = Field(default_factory=tuple)
    active_run_count: int = Field(default=0, ge=0)
    projection_sha256: str
    generated_at: datetime = Field(default_factory=utc_now)


class AdmissionLimitsView(ProductModel):
    max_active_runs_global: int = Field(ge=0)
    max_active_runs_per_project: int = Field(ge=0)
    max_active_runs_per_session: int = Field(ge=1)


class AdmissionActiveRun(ProductModel):
    run_id: str
    project_id: str = ""
    work_session_id: str = ""
    environment_profile: str = ""
    status: str
    cpu_cores: float = Field(default=0.0, ge=0.0)
    memory_mb: int = Field(default=0, ge=0)
    workspace_mb: int = Field(default=0, ge=0)


class AdmissionResourceBudget(ProductModel):
    cpu_cores: float = Field(default=0.0, ge=0.0)
    memory_mb: int = Field(default=0, ge=0)
    workspace_mb: int = Field(default=0, ge=0)


class AdmissionResourceSnapshot(ProductModel):
    source: str = "unavailable"
    available: bool = False
    cpu_cores: float = Field(default=0.0, ge=0.0)
    load_average_1m: float = Field(default=0.0, ge=0.0)
    memory_total_mb: int = Field(default=0, ge=0)
    memory_available_mb: int = Field(default=0, ge=0)
    disk_total_mb: int = Field(default=0, ge=0)
    disk_free_mb: int = Field(default=0, ge=0)


class AdmissionPolicyView(ProductModel):
    schema_version: Literal["netsec.runtime_v3_admission/1"] = (
        "netsec.runtime_v3_admission/1"
    )
    project_id: str
    limits: AdmissionLimitsView
    active_global: int = Field(default=0, ge=0)
    active_project: int = Field(default=0, ge=0)
    active_session: int = Field(default=0, ge=0)
    can_start: bool = True
    blocked_scope: str = ""
    active_runs: tuple[AdmissionActiveRun, ...] = Field(default_factory=tuple)
    resource_mode: Literal["resource_aware", "count_bounded", "unavailable"] = (
        "resource_aware"
    )
    environment_profile: str = ""
    resources: AdmissionResourceSnapshot | None = None
    reserved: AdmissionResourceBudget = Field(default_factory=AdmissionResourceBudget)
    next_run_budget: AdmissionResourceBudget = Field(
        default_factory=AdmissionResourceBudget
    )
    remaining_resources: AdmissionResourceBudget = Field(
        default_factory=AdmissionResourceBudget
    )
    remaining_run_slots: int = Field(default=0, ge=0)


class ProjectRelationRecord(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project_relation/1"] = (
        PROJECT_RELATION_SCHEMA_VERSION
    )
    relation_key: str
    relation_type: str
    source_asset_key: str
    source_type: str
    source_value: str
    target_asset_key: str
    target_type: str
    target_value: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    run_ids: tuple[str, ...] = Field(default_factory=tuple)
    observation_ids: tuple[str, ...] = Field(default_factory=tuple)
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)
    capabilities: tuple[str, ...] = Field(default_factory=tuple)
    result_kinds: tuple[str, ...] = Field(default_factory=tuple)
    first_seen_at: datetime
    last_seen_at: datetime
    availability: str = "observed"


class ProjectRelationProjection(ProductModel):
    schema_version: Literal["netsec.runtime_v3_project_relations/1"] = (
        "netsec.runtime_v3_project_relations/1"
    )
    project_id: str
    relations: tuple[ProjectRelationRecord, ...] = Field(default_factory=tuple)
    total: int = Field(default=0, ge=0)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=200, ge=1, le=500)
    truncated: bool = False
    projection_sha256: str
    generated_at: datetime = Field(default_factory=utc_now)


AssessmentPlanView.model_rebuild()
