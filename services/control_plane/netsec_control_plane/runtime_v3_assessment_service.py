"""Business service for V4.1 assessment plans, overview, proposals and launches."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any, Mapping, Sequence
from uuid import uuid4

from .runtime_v3_admission import AdmissionBlockedError
from netsec_runtime_v3_contracts import RunEventType
from .runtime_v3_assessment_errors import (
    AssessmentConflictError,
    AssessmentOperationError,
)
from .runtime_v3_assessment_models import (
    AdmissionResourceBudget,
    AdmissionResourceSnapshot,
    AdmissionActiveRun,
    AdmissionLimitsView,
    AdmissionPolicyView,
    AssessmentPlanCreateRequest,
    AssessmentPlanRecord,
    AssessmentPlanStatus,
    AssessmentPlanUpdateRequest,
    AssessmentPlanView,
    AssessmentTemplateView,
    CoverageDimensionSummary,
    CoverageSummary,
    PerspectiveSummary,
    ProjectOverviewView,
    ProjectRelationProjection,
    PlanProposalAcceptanceResponse,
    PlanProposalCreateRequest,
    PlanProposalDecisionRequest,
    PlanProposalIntent,
    PlanProposalRecord,
    PlanProposalStatus,
    PlanProposalView,
    SuggestedAction,
    SuggestedActionAvailability,
    SuggestedActionKind,
    WorkItemCreateRequest,
    WorkItemLaunchLink,
    WorkItemLaunchRequest,
    WorkItemLaunchResponse,
    WorkItemOrigin,
    WorkItemRecord,
    WorkItemStatus,
    WorkItemUpdateRequest,
    WorkItemView,
)
from .runtime_v3_assessment_registry import (
    ASSESSMENT_TEMPLATES,
    AssessmentTemplateDefinition,
    COVERAGE_BLUEPRINTS,
    PERSPECTIVES,
    PerspectiveDefinition,
    coverage_blueprint,
    validate_assessment_focus,
    validate_coverage_blueprint_refs,
)
from .runtime_v3_assessment_run_context import coverage_run_metadata
from .runtime_v3_defaults import load_runtime_v3_defaults
from .runtime_v3_product_models import (
    ProjectReadModel,
    ProjectRunBrief,
    ResourceSelectionMode,
    WorkSessionCreateRequest,
    WorkSessionDeliveryContract,
    WorkSessionKind,
    WorkSessionRunCreateRequest,
    utc_now,
)
from .runtime_v3_product_service import RuntimeV3ProductService
from .runtime_v3_product_utils import canonical_sha256, stable_id
from .runtime_v3_project_relations import build_project_relation_projection
from .runtime_v3_project_runtime_views import build_project_run_briefs
from .runtime_v3_project_scope import normalize_task_resource_scope_targets


_ACTIVE_RUN_STATUSES = frozenset({"running", "paused"})
logger = logging.getLogger(__name__)


class RuntimeV3AssessmentService:
    """Own product planning state while keeping Runtime events authoritative."""

    def __init__(
        self,
        *,
        product_service: RuntimeV3ProductService,
        proposal_ttl_seconds: int | None = None,
        max_pending_proposals: int | None = None,
    ) -> None:
        self.product_service = product_service
        self.product_store = product_service.product_store
        self.runtime_store = product_service.runtime_store
        defaults = load_runtime_v3_defaults().admission
        self.proposal_ttl_seconds = (
            int(proposal_ttl_seconds)
            if proposal_ttl_seconds is not None
            else defaults.plan_proposal_ttl_seconds
        )
        self.max_pending_proposals = (
            int(max_pending_proposals)
            if max_pending_proposals is not None
            else defaults.max_pending_plan_proposals
        )

    def _catalog(self) -> Any:
        return self.product_service.model_catalog_provider()

    @staticmethod
    def _selected_ids(selection: Any, installed: Sequence[str]) -> set[str]:
        installed_set = set(installed)
        if selection.mode is ResourceSelectionMode.NONE:
            return set()
        if selection.mode is ResourceSelectionMode.ALL_INSTALLED:
            return installed_set
        return set(selection.ids) & installed_set

    def _capability_context(self, project_id: str) -> dict[str, Any]:
        _project, config = self.product_service.ensure_project(project_id)
        inventory = self.product_service.inventory()
        catalog = self._catalog()
        policy = config.resource_policy
        allowed_environments = self._selected_ids(
            policy.environment_profiles,
            inventory.environment_profiles,
        )
        policy_packs = self._selected_ids(
            policy.capability_packs,
            inventory.capability_packs,
        )
        enabled_packs: set[str] = set()
        for environment_id in sorted(allowed_environments):
            environment_packs = inventory.allowed_packs_for_environment(
                environment_id
            )
            if environment_packs is None:
                enabled_packs.update(policy_packs)
            else:
                enabled_packs.update(policy_packs & set(environment_packs))
        pack_capabilities: dict[str, set[str]] = {}
        for pack in getattr(catalog, "capability_packs", ()) or ():
            if isinstance(pack, Mapping):
                pack_id = str(pack.get("pack_id") or "")
                raw_caps = pack.get("capabilities") or ()
            else:
                pack_id = str(getattr(pack, "pack_id", "") or "")
                raw_caps = getattr(pack, "capabilities", ()) or ()
            capabilities: set[str] = set()
            for capability in raw_caps:
                if isinstance(capability, Mapping):
                    capability_id = str(capability.get("capability_id") or "")
                else:
                    capability_id = str(getattr(capability, "capability_id", "") or "")
                if capability_id:
                    capabilities.add(capability_id)
            if pack_id:
                pack_capabilities[pack_id] = capabilities
        enabled_capabilities = {
            capability_id
            for pack_id in enabled_packs
            for capability_id in pack_capabilities.get(pack_id, ())
        }
        profiles = {
            str(getattr(role, "profile_id", "") or "")
            for role in (getattr(catalog, "roles", ()) or ())
            if str(getattr(role, "profile_id", "") or "")
        }
        enabled_skills = self._selected_ids(
            policy.skills,
            inventory.skills,
        )
        enabled_mcp_connectors = self._selected_ids(
            policy.mcp_connectors,
            inventory.mcp_connectors,
        )
        enabled_knowledge_collections = self._selected_ids(
            policy.knowledge_collections,
            inventory.knowledge_collections,
        )
        return {
            "project": _project,
            "config": config,
            "inventory": inventory,
            "catalog": catalog,
            "enabled_packs": enabled_packs,
            "enabled_capabilities": enabled_capabilities,
            "catalog_has_capabilities": any(pack_capabilities.values()),
            "profiles": profiles,
            "enabled_skills": enabled_skills,
            "enabled_mcp_connectors": enabled_mcp_connectors,
            "enabled_knowledge_collections": enabled_knowledge_collections,
        }

    def _template_resource_requirements(
        self,
        definition: AssessmentTemplateDefinition,
        *,
        context: Mapping[str, Any],
    ) -> tuple[str, ...]:
        required_groups = (
            (
                "mcp_connectors",
                definition.required_mcp_connector_ids,
                "enabled_mcp_connectors",
                "mcp_connector",
            ),
            (
                "skills",
                definition.required_skill_ids,
                "enabled_skills",
                "skill",
            ),
            (
                "knowledge_collections",
                definition.required_knowledge_collection_ids,
                "enabled_knowledge_collections",
                "knowledge_collection",
            ),
        )
        missing: list[str] = []
        health_candidates: list[tuple[str, str, str]] = []
        for category, ids, allowed_key, resource_kind in required_groups:
            allowed = set(context.get(allowed_key) or ())
            for resource_id in ids:
                token = f"{category}:{resource_id}"
                if resource_id not in allowed:
                    missing.append(token)
                else:
                    health_candidates.append(
                        (resource_kind, resource_id, token)
                    )
        if not health_candidates:
            return tuple(dict.fromkeys(missing))
        project_id = str(
            getattr(context.get("project"), "project_id", "") or ""
        )
        catalog = self.product_service.unified_resource_catalog(
            project_ids=(project_id,) if project_id else (),
        )
        health = {
            (item.resource_kind, item.resource_id): item.health
            for item in (
                *catalog.mcp_connectors,
                *catalog.skills,
                *catalog.knowledge_collections,
            )
        }
        for resource_kind, resource_id, token in health_candidates:
            if health.get((resource_kind, resource_id)) != "available":
                missing.append(token)
        return tuple(dict.fromkeys(missing))

    def _validate_template_resources_for_item(
        self,
        item: WorkItemRecord,
        *,
        context: Mapping[str, Any],
    ) -> None:
        template_id = str(item.metadata.get("template_id") or "").strip()
        if not template_id:
            return
        definition = ASSESSMENT_TEMPLATES.get(template_id)
        if definition is None:
            raise AssessmentConflictError(
                "template_unavailable",
                "work item references an unknown assessment template",
            )
        missing_resources = self._template_resource_requirements(
            definition,
            context=context,
        )
        if missing_resources:
            raise AssessmentConflictError(
                "resource_unavailable",
                "required resources are unavailable: "
                + ", ".join(missing_resources),
                details={"requirements": list(missing_resources)},
            )

    def _validate_focus(self, values: tuple[str, ...]) -> tuple[str, ...]:
        try:
            return validate_assessment_focus(values)
        except ValueError as exc:
            raise AssessmentOperationError("invalid_assessment_focus", str(exc)) from exc

    def _validate_blueprints(self, values: tuple[str, ...]) -> tuple[str, ...]:
        try:
            return validate_coverage_blueprint_refs(values)
        except ValueError as exc:
            raise AssessmentOperationError("invalid_coverage_blueprint", str(exc)) from exc

    def _validate_scope_targets(
        self,
        project: Any,
        targets: tuple[str, ...],
    ) -> None:
        if not targets:
            return
        try:
            normalize_task_resource_scope_targets(
                project.scope_snapshot.allowed_roots,
                targets,
            )
        except ValueError as exc:
            raise AssessmentOperationError(
                "scope_denied",
                str(exc),
                status_code=403,
            ) from exc

    @staticmethod
    def _coverage_projection(
        blueprint: Any | None,
        records: Sequence[Any],
        *,
        unclassified_observations: int,
    ) -> tuple[CoverageSummary, tuple[CoverageDimensionSummary, ...]]:
        counts = {
            "observed": 0,
            "observed_negative": 0,
            "unknown": 0,
            "blocked": 0,
            "unavailable": 0,
        }
        for record in records:
            state = str(getattr(record, "state", "unknown"))
            if state in counts:
                counts[state] += 1
            else:
                counts["unknown"] += 1
        dimensions: list[CoverageDimensionSummary] = []
        if blueprint is not None:
            for definition in blueprint.dimensions:
                matches = tuple(
                    record
                    for record in records
                    if str(getattr(record, "surface", ""))
                    in set(definition.coverage_surfaces)
                )
                if not matches:
                    state = "missing"
                    reason_key = "assessment.coverage.reason.notObserved"
                else:
                    available_states = {
                        str(getattr(record, "state", "unknown")) for record in matches
                    }
                    state = next(
                        (
                            candidate
                            for candidate in (
                                "observed",
                                "observed_negative",
                                "unknown",
                                "blocked",
                                "unavailable",
                            )
                            if candidate in available_states
                        ),
                        "unknown",
                    )
                    reason_key = ""
                dimensions.append(
                    CoverageDimensionSummary(
                        dimension_id=definition.dimension_id,
                        label_key=definition.label_key,
                        required=definition.required,
                        state=state,
                        observation_count=len(matches),
                        coverage_surfaces=definition.coverage_surfaces,
                        result_kinds=definition.result_kinds,
                        reason_key=reason_key,
                    )
                )
        missing = sum(1 for item in dimensions if item.state == "missing")
        covered_dimensions = sum(
            1
            for item in dimensions
            if item.state in {"observed", "observed_negative"}
        )
        summary = CoverageSummary(
            total_records=len(records),
            expected_dimensions=len(dimensions),
            covered_dimensions=covered_dimensions,
            observed=counts["observed"],
            observed_negative=counts["observed_negative"],
            unknown=counts["unknown"],
            blocked=counts["blocked"],
            unavailable=counts["unavailable"],
            missing=missing,
            unclassified_observations=max(0, int(unclassified_observations)),
        )
        return summary, tuple(dimensions)

    def _perspective_summary(
        self,
        definition: PerspectiveDefinition,
        *,
        context: Mapping[str, Any],
        read_model: ProjectReadModel,
        assessment_focus: tuple[str, ...],
    ) -> PerspectiveSummary:
        blueprint = (
            coverage_blueprint(definition.coverage_blueprint_id)
            if definition.coverage_blueprint_id in COVERAGE_BLUEPRINTS
            else None
        )
        coverage, dimensions = self._coverage_projection(
            blueprint,
            read_model.coverage,
            unclassified_observations=read_model.unclassified_observation_count,
        )
        enabled_packs = set(context["enabled_packs"])
        enabled_capabilities = set(context["enabled_capabilities"])
        if not definition.v41_active or definition.static_blocked_reason_key:
            status = "blocked"
            missing_capabilities = definition.missing_capabilities
            missing_providers = definition.missing_providers
            reason_key = definition.static_blocked_reason_key
        else:
            missing_packs = tuple(
                item for item in definition.required_packs if item not in enabled_packs
            )
            if context["catalog_has_capabilities"]:
                missing_capabilities = tuple(
                    item
                    for item in definition.required_capability_ids
                    if item not in enabled_capabilities
                )
            else:
                missing_capabilities = (
                    definition.required_capability_ids if missing_packs else ()
                )
            if len(missing_packs) >= len(definition.required_packs):
                status = "blocked"
            elif missing_packs or missing_capabilities:
                status = "partial"
            else:
                status = "available"
            missing_providers = ()
            reason_key = (
                "assessment.perspective.reason.missingCapability"
                if status in {"partial", "blocked"}
                else ""
            )
        return PerspectiveSummary(
            perspective_id=definition.perspective_id,
            display_name_key=definition.display_name_key,
            description_key=definition.description_key,
            status=status,
            coverage=coverage,
            dimensions=dimensions,
            missing_capabilities=missing_capabilities,
            missing_providers=missing_providers,
            default_selected=definition.perspective_id in assessment_focus,
            reason_key=reason_key,
        )

    def _template_view(
        self,
        definition: AssessmentTemplateDefinition,
        *,
        context: Mapping[str, Any],
    ) -> AssessmentTemplateView:
        enabled_capabilities = set(context["enabled_capabilities"])
        requires_catalog_caps = bool(context["catalog_has_capabilities"])
        missing_capabilities = tuple(
            item
            for item in definition.required_capability_ids
            if requires_catalog_caps and item not in enabled_capabilities
        )
        missing_resources = self._template_resource_requirements(
            definition,
            context=context,
        )
        blocked = bool(
            definition.static_blocked_reason_key
            or missing_capabilities
            or missing_resources
        )
        requirements = tuple(
            dict.fromkeys(
                (
                    *missing_capabilities,
                    *definition.required_provider_kinds,
                    *missing_resources,
                )
            )
        )
        reason_key = definition.static_blocked_reason_key
        if not reason_key and missing_capabilities:
            reason_key = "assessment.template.reason.missingCapability"
        if not reason_key and missing_resources:
            reason_key = "assessment.template.reason.missingResource"
        if not blocked and definition.default_delivery_contract is not None:
            try:
                self.product_service._validate_delivery_contract(
                    definition.default_delivery_contract,
                    project_config=context["config"],
                    inventory=context["inventory"],
                    catalog=context["catalog"],
                )
            except ValueError:
                blocked = True
                reason_key = "assessment.template.reason.resourcePolicyBlocked"
                requirements = tuple(
                    dict.fromkeys(
                        (*requirements, *definition.suggested_capability_packs)
                    )
                )
        return AssessmentTemplateView(
            template_id=definition.template_id,
            title_key=definition.title_key,
            description_key=definition.description_key,
            perspective_ids=definition.perspective_ids,
            default_assessment_focus=definition.default_assessment_focus,
            coverage_blueprint_refs=definition.coverage_blueprint_refs,
            suggested_preset_ids=definition.suggested_preset_ids,
            suggested_agent_profile_ids=definition.suggested_agent_profile_ids,
            suggested_capability_packs=definition.suggested_capability_packs,
            default_delivery_contract=definition.default_delivery_contract,
            default_environment_profile=definition.default_environment_profile,
            required_capability_ids=definition.required_capability_ids,
            required_provider_kinds=definition.required_provider_kinds,
            required_mcp_connector_ids=definition.required_mcp_connector_ids,
            required_skill_ids=definition.required_skill_ids,
            required_knowledge_collection_ids=(
                definition.required_knowledge_collection_ids
            ),
            availability="blocked" if blocked else "ready",
            requirements=requirements,
            blocked_reason_key=reason_key if blocked else "",
        )

    def assessment_templates(self, project_id: str) -> tuple[AssessmentTemplateView, ...]:
        context = self._capability_context(project_id)
        return tuple(
            self._template_view(definition, context=context)
            for definition in ASSESSMENT_TEMPLATES.values()
        )

    def _project_run_briefs(self, project_id: str) -> tuple[ProjectRunBrief, ...]:
        return build_project_run_briefs(
            project_id,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
        )

    def _work_item_view(
        self,
        item: WorkItemRecord,
        *,
        briefs: Sequence[ProjectRunBrief],
    ) -> WorkItemView:
        runs = tuple(
            brief for brief in briefs if brief.work_item_id == item.work_item_id
        )
        if any(run.status == "running" for run in runs):
            status = WorkItemStatus.RUNNING
        elif any(run.status == "paused" for run in runs):
            status = WorkItemStatus.PAUSED
        elif runs:
            status = WorkItemStatus.TERMINAL
        else:
            try:
                self.product_service.admission_service.ensure_can_start(
                    project_id=item.project_id,
                    environment_profile=(
                        item.delivery_contract.environment_profile
                        if item.delivery_contract is not None
                        else ""
                    ),
                )
            except AdmissionBlockedError:
                status = WorkItemStatus.CAPACITY_BLOCKED
            else:
                status = WorkItemStatus.PLANNED
        projection_sha = canonical_sha256(
            {
                "item": item,
                "status": status.value,
                "runs": [
                    {
                        "run_id": run.run_id,
                        "status": run.status,
                        "updated_at": run.updated_at,
                    }
                    for run in runs
                ],
            }
        )
        return WorkItemView(
            item=item,
            status=status,
            last_run=runs[0] if runs else None,
            runs=runs,
            projection_sha256=projection_sha,
        )

    def _plan_view(
        self,
        plan: AssessmentPlanRecord,
        *,
        work_item_views: Sequence[WorkItemView],
    ) -> AssessmentPlanView:
        linked = tuple(
            view for view in work_item_views if view.item.plan_id == plan.plan_id
        )
        if not linked:
            status = AssessmentPlanStatus.EMPTY
        elif any(view.status is WorkItemStatus.RUNNING for view in linked):
            status = AssessmentPlanStatus.RUNNING
        elif any(view.status is WorkItemStatus.PAUSED for view in linked):
            status = AssessmentPlanStatus.PAUSED
        elif all(view.status is WorkItemStatus.TERMINAL for view in linked):
            status = AssessmentPlanStatus.TERMINAL
        else:
            status = AssessmentPlanStatus.PLANNED
        active_runs = sum(
            1
            for view in linked
            for run in view.runs
            if run.status in _ACTIVE_RUN_STATUSES
        )
        projection_sha = canonical_sha256(
            {
                "plan": plan,
                "status": status.value,
                "work_items": [view.projection_sha256 for view in linked],
                "active_run_count": active_runs,
            }
        )
        return AssessmentPlanView(
            plan=plan,
            status=status,
            work_items=linked,
            active_run_count=active_runs,
            projection_sha256=projection_sha,
        )

    def _validate_plan(self, plan: AssessmentPlanRecord) -> AssessmentPlanRecord:
        focus = self._validate_focus(plan.assessment_focus)
        blueprints = self._validate_blueprints(plan.coverage_blueprint_refs)
        if plan.default_delivery_contract is not None:
            _project, config = self.product_service.ensure_project(plan.project_id)
            self.product_service._validate_delivery_contract(
                plan.default_delivery_contract,
                project_config=config,
                inventory=self.product_service.inventory(),
            )
        return plan.model_copy(
            update={
                "assessment_focus": focus,
                "coverage_blueprint_refs": blueprints,
            }
        )

    def list_plans(
        self,
        project_id: str,
        *,
        include_archived: bool = False,
    ) -> tuple[AssessmentPlanView, ...]:
        self.product_service.ensure_project(project_id)
        briefs = self._project_run_briefs(project_id)
        work_views = tuple(
            self._work_item_view(item, briefs=briefs)
            for item in self.product_store.list_work_items(
                project_id,
                include_archived=include_archived,
            )
        )
        return tuple(
            self._plan_view(plan, work_item_views=work_views)
            for plan in self.product_store.list_assessment_plans(
                project_id,
                include_archived=include_archived,
            )
        )

    def get_plan(self, plan_id: str) -> AssessmentPlanView:
        plan = self.product_store.get_assessment_plan(plan_id)
        briefs = self._project_run_briefs(plan.project_id)
        work_views = tuple(
            self._work_item_view(item, briefs=briefs)
            for item in self.product_store.list_work_items(
                plan.project_id,
                plan_id=plan.plan_id,
            )
        )
        return self._plan_view(plan, work_item_views=work_views)

    def create_plan(
        self,
        project_id: str,
        request: AssessmentPlanCreateRequest,
        *,
        actor_id: str = "operator",
        source_proposal_id: str = "",
    ) -> AssessmentPlanView:
        self.product_service.ensure_project(project_id)
        now = utc_now()
        plan = self._validate_plan(
            AssessmentPlanRecord(
                plan_id=request.plan_id.strip() or f"plan_{uuid4().hex}",
                project_id=project_id,
                title=request.title,
                objective=request.objective,
                assessment_focus=request.assessment_focus,
                coverage_blueprint_refs=request.coverage_blueprint_refs,
                default_delivery_contract=request.default_delivery_contract,
                source_proposal_id=source_proposal_id,
                metadata=dict(request.metadata),
                created_by=actor_id,
                created_at=now,
                updated_at=now,
            )
        )
        self.product_store.insert_assessment_plan(plan)
        return self.get_plan(plan.plan_id)

    def update_plan(
        self,
        plan_id: str,
        request: AssessmentPlanUpdateRequest,
    ) -> AssessmentPlanView:
        current = self.product_store.get_assessment_plan(plan_id)
        updated = current.model_copy(
            update={
                "title": request.title if request.title is not None else current.title,
                "objective": (
                    request.objective
                    if request.objective is not None
                    else current.objective
                ),
                "assessment_focus": (
                    request.assessment_focus
                    if request.assessment_focus is not None
                    else current.assessment_focus
                ),
                "coverage_blueprint_refs": (
                    request.coverage_blueprint_refs
                    if request.coverage_blueprint_refs is not None
                    else current.coverage_blueprint_refs
                ),
                "default_delivery_contract": (
                    request.default_delivery_contract
                    if request.default_delivery_contract is not None
                    else current.default_delivery_contract
                ),
                "updated_at": utc_now(),
            }
        )
        try:
            self.product_store.update_assessment_plan(self._validate_plan(updated))
        except ValueError as exc:
            raise AssessmentConflictError("plan_read_only", str(exc)) from exc
        return self.get_plan(plan_id)

    def archive_plan(
        self,
        plan_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> AssessmentPlanView:
        del actor_id, reason
        self.product_store.archive_assessment_plan(plan_id, utc_now())
        return self.get_plan(plan_id)

    def _validate_work_item(self, item: WorkItemRecord) -> WorkItemRecord:
        context = self._capability_context(item.project_id)
        self._validate_template_resources_for_item(item, context=context)
        self._validate_scope_targets(
            context["project"],
            item.resource_scope_targets,
        )
        focus = self._validate_focus(item.assessment_focus)
        blueprints = self._validate_blueprints(item.coverage_blueprint_refs)
        if item.plan_id:
            plan = self.product_store.get_assessment_plan(item.plan_id)
            if plan.project_id != item.project_id:
                raise AssessmentOperationError(
                    "invalid_plan",
                    "work item plan belongs to another project",
                )
            if plan.archived_at is not None:
                raise AssessmentConflictError(
                    "plan_archived",
                    "cannot save work under an archived assessment plan",
                )
        if item.agent_profile_id:
            if (
                context["profiles"]
                and item.agent_profile_id not in context["profiles"]
            ):
                raise AssessmentOperationError(
                    "invalid_agent_profile",
                    "agent profile is not registered in the runtime catalog",
                )
        if item.delivery_contract is not None:
            self.product_service._validate_delivery_contract(
                item.delivery_contract,
                project_config=context["config"],
                inventory=context["inventory"],
                catalog=context["catalog"],
            )
        return item.model_copy(
            update={
                "assessment_focus": focus,
                "coverage_blueprint_refs": blueprints,
            }
        )

    def list_work_items(
        self,
        project_id: str,
        *,
        plan_id: str = "",
        include_archived: bool = False,
    ) -> tuple[WorkItemView, ...]:
        self.product_service.ensure_project(project_id)
        briefs = self._project_run_briefs(project_id)
        return tuple(
            self._work_item_view(item, briefs=briefs)
            for item in self.product_store.list_work_items(
                project_id,
                plan_id=plan_id,
                include_archived=include_archived,
            )
        )

    def get_work_item(self, work_item_id: str) -> WorkItemView:
        item = self.product_store.get_work_item(work_item_id)
        briefs = self._project_run_briefs(item.project_id)
        return self._work_item_view(item, briefs=briefs)

    def create_work_item(
        self,
        project_id: str,
        request: WorkItemCreateRequest,
        *,
        actor_id: str = "operator",
        source_proposal_id: str = "",
        allow_trigger_origin: bool = False,
    ) -> WorkItemView:
        self.product_service.ensure_project(project_id)
        if request.origin is WorkItemOrigin.TRIGGER and not allow_trigger_origin:
            raise AssessmentOperationError(
                "trigger_not_available",
                "trigger-origin WorkItems require the project trigger service",
            )
        now = utc_now()
        item = self._validate_work_item(
            WorkItemRecord(
                work_item_id=request.work_item_id.strip() or f"wi_{uuid4().hex}",
                project_id=project_id,
                plan_id=request.plan_id,
                title=request.title,
                objective=request.objective,
                assessment_focus=request.assessment_focus,
                coverage_blueprint_refs=request.coverage_blueprint_refs,
                origin=request.origin,
                agent_profile_id=request.agent_profile_id,
                delivery_contract=request.delivery_contract,
                resource_scope_targets=request.resource_scope_targets,
                max_steps=request.max_steps,
                source_proposal_id=source_proposal_id,
                metadata=dict(request.metadata),
                created_by=actor_id,
                created_at=now,
                updated_at=now,
            )
        )
        self.product_store.insert_work_item(item)
        return self.get_work_item(item.work_item_id)

    def update_work_item(
        self,
        work_item_id: str,
        request: WorkItemUpdateRequest,
    ) -> WorkItemView:
        current = self.product_store.get_work_item(work_item_id)
        updated = current.model_copy(
            update={
                "plan_id": request.plan_id if request.plan_id is not None else current.plan_id,
                "title": request.title if request.title is not None else current.title,
                "objective": request.objective if request.objective is not None else current.objective,
                "assessment_focus": request.assessment_focus if request.assessment_focus is not None else current.assessment_focus,
                "coverage_blueprint_refs": request.coverage_blueprint_refs if request.coverage_blueprint_refs is not None else current.coverage_blueprint_refs,
                "agent_profile_id": request.agent_profile_id if request.agent_profile_id is not None else current.agent_profile_id,
                "delivery_contract": request.delivery_contract if request.delivery_contract is not None else current.delivery_contract,
                "resource_scope_targets": request.resource_scope_targets if request.resource_scope_targets is not None else current.resource_scope_targets,
                "max_steps": request.max_steps if request.max_steps is not None else current.max_steps,
                "metadata": dict(request.metadata) if request.metadata is not None else dict(current.metadata),
                "updated_at": utc_now(),
            }
        )
        try:
            self.product_store.update_work_item(self._validate_work_item(updated))
        except ValueError as exc:
            raise AssessmentConflictError("work_item_read_only", str(exc)) from exc
        return self.get_work_item(work_item_id)

    def archive_work_item(
        self,
        work_item_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> WorkItemView:
        del actor_id, reason
        self.product_store.archive_work_item(work_item_id, utc_now())
        return self.get_work_item(work_item_id)

    def _proposal_availability(
        self,
        proposal: PlanProposalRecord,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> tuple[str, tuple[str, ...], str, bool]:
        context = context or self._capability_context(proposal.project_id)
        target_exists = True
        if proposal.target_plan_id:
            try:
                target_plan = self.product_store.get_assessment_plan(
                    proposal.target_plan_id
                )
                target_exists = (
                    target_plan.project_id == proposal.project_id
                    and target_plan.archived_at is None
                )
            except KeyError:
                target_exists = False
        if not target_exists:
            return "blocked", (proposal.target_plan_id,), "assessment.proposal.reason.targetMissing", False
        if proposal.template_id:
            try:
                definition = ASSESSMENT_TEMPLATES[proposal.template_id]
            except KeyError:
                return "blocked", (proposal.template_id,), "assessment.proposal.reason.templateUnknown", target_exists
            view = self._template_view(definition, context=context)
            return (
                view.availability,
                view.requirements,
                view.blocked_reason_key
                if view.availability == "blocked"
                else "",
                target_exists,
            )
        if proposal.intent is PlanProposalIntent.SAVE_WORK_ITEM:
            read_model = self.product_service.project_read_model(
                proposal.project_id
            )
            summaries = {
                definition.perspective_id: self._perspective_summary(
                    definition,
                    context=context,
                    read_model=read_model,
                    assessment_focus=proposal.assessment_focus,
                )
                for definition in PERSPECTIVES.values()
            }
            blocked = tuple(
                item
                for item in proposal.assessment_focus
                if summaries.get(item) is None
                or summaries[item].status.value == "blocked"
            )
            if blocked:
                return (
                    "blocked",
                    blocked,
                    "assessment.proposal.reason.perspectiveBlocked",
                    target_exists,
                )
        if proposal.agent_profile_id and context["profiles"]:
            if proposal.agent_profile_id not in context["profiles"]:
                return "blocked", (proposal.agent_profile_id,), "assessment.proposal.reason.agentUnknown", target_exists
        if proposal.delivery_contract is not None:
            try:
                self.product_service._validate_delivery_contract(
                    proposal.delivery_contract,
                    project_config=context["config"],
                    inventory=context["inventory"],
                    catalog=context["catalog"],
                )
            except ValueError:
                return "blocked", (), "assessment.proposal.reason.resourcePolicyBlocked", target_exists
        return "ready", (), "", target_exists

    def _proposal_view(
        self,
        proposal: PlanProposalRecord,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> PlanProposalView:
        if proposal.run_id and (
            not proposal.action_id or not proposal.observation_id
        ):
            try:
                events = self.runtime_store.events(proposal.run_id)
            except Exception:  # noqa: BLE001 - projection remains readable
                events = ()
            for event in reversed(events):
                if event.event_type is not RunEventType.OBSERVATION_RECORDED:
                    continue
                raw = event.payload.get("observation")
                if not isinstance(raw, Mapping):
                    continue
                payload = raw.get("payload")
                if (
                    isinstance(payload, Mapping)
                    and str(payload.get("proposal_id") or "")
                    == proposal.proposal_id
                ):
                    proposal = proposal.model_copy(
                        update={
                            "action_id": str(
                                event.action_id
                                or event.payload.get("action_id")
                                or proposal.action_id
                            ),
                            "observation_id": str(
                                raw.get("observation_id")
                                or proposal.observation_id
                            ),
                        }
                    )
                    break
        availability, requirements, reason_key, target_exists = (
            self._proposal_availability(proposal, context=context)
        )
        return PlanProposalView(
            proposal=proposal,
            current_availability=availability,
            requirements=requirements,
            blocked_reason_key=reason_key if availability == "blocked" else "",
            target_exists=target_exists,
        )

    def _proposal_payload(
        self,
        request: PlanProposalCreateRequest,
        *,
        assessment_focus: tuple[str, ...],
        coverage_blueprint_refs: tuple[str, ...],
        agent_profile_id: str,
        delivery_contract: WorkSessionDeliveryContract | None,
    ) -> dict[str, Any]:
        return {
            "work_session_id": request.work_session_id,
            "run_id": request.run_id,
            "intent": request.intent.value,
            "target_plan_id": request.target_plan_id,
            "title": request.title,
            "objective": request.objective,
            "assessment_focus": assessment_focus,
            "template_id": request.template_id,
            "coverage_blueprint_refs": coverage_blueprint_refs,
            "agent_profile_id": agent_profile_id,
            "delivery_contract": delivery_contract,
            "resource_scope_targets": request.resource_scope_targets,
            "metadata": request.metadata,
        }

    def create_plan_proposal(
        self,
        request: PlanProposalCreateRequest,
    ) -> PlanProposalView:
        self.product_store.mark_expired_plan_proposals(utc_now())
        context = self._capability_context(request.project_id)
        if request.work_session_id:
            session = self.product_store.get_work_session(request.work_session_id)
            if session.project_id and session.project_id != request.project_id:
                raise AssessmentOperationError(
                    "invalid_work_session",
                    "work session belongs to another project",
                )
        if request.run_id:
            try:
                task = self.runtime_store.task(request.run_id)
            except KeyError as exc:
                raise AssessmentOperationError(
                    "invalid_run",
                    "proposal run does not exist",
                ) from exc
            if str(task.metadata.get("project_id") or "") != request.project_id:
                raise AssessmentOperationError(
                    "invalid_run",
                    "proposal run belongs to another project",
                )
        assessment_focus = request.assessment_focus
        coverage_refs = request.coverage_blueprint_refs
        agent_profile_id = request.agent_profile_id
        delivery_contract = request.delivery_contract
        if request.template_id:
            try:
                definition = ASSESSMENT_TEMPLATES[request.template_id]
            except KeyError as exc:
                raise AssessmentOperationError(
                    "invalid_template",
                    f"unknown assessment template: {request.template_id}",
                ) from exc
            assessment_focus = assessment_focus or definition.default_assessment_focus
            coverage_refs = coverage_refs or definition.coverage_blueprint_refs
            agent_profile_id = agent_profile_id or (
                definition.suggested_agent_profile_ids[0]
                if definition.suggested_agent_profile_ids
                else ""
            )
            delivery_contract = delivery_contract or definition.default_delivery_contract
        assessment_focus = self._validate_focus(assessment_focus)
        coverage_refs = self._validate_blueprints(coverage_refs)
        self._validate_scope_targets(context["project"], request.resource_scope_targets)
        if agent_profile_id and context["profiles"] and agent_profile_id not in context["profiles"]:
            raise AssessmentOperationError(
                "invalid_agent_profile",
                "agent profile is not registered in the runtime catalog",
            )
        if delivery_contract is not None:
            self.product_service._validate_delivery_contract(
                delivery_contract,
                project_config=context["config"],
                inventory=context["inventory"],
                catalog=context["catalog"],
            )
        if request.target_plan_id:
            target_plan = self.product_store.get_assessment_plan(request.target_plan_id)
            if (
                target_plan.project_id != request.project_id
                or target_plan.archived_at is not None
            ):
                raise AssessmentOperationError(
                    "invalid_target_plan",
                    "target plan is missing, archived, or belongs to another project",
                )
        payload = self._proposal_payload(
            request,
            assessment_focus=assessment_focus,
            coverage_blueprint_refs=coverage_refs,
            agent_profile_id=agent_profile_id,
            delivery_contract=delivery_contract,
        )
        proposal_sha = canonical_sha256(payload)
        proposal_id = stable_id(
            "proposal",
            [
                request.project_id,
                request.work_session_id,
                request.run_id,
                proposal_sha,
            ],
        )
        try:
            existing = self.product_store.get_plan_proposal(proposal_id)
        except KeyError:
            existing = None
        if existing is not None:
            return self._proposal_view(existing, context=context)
        if (
            self.product_store.count_pending_plan_proposals(
                request.project_id,
                work_session_id=request.work_session_id,
                run_id=request.run_id,
            )
            >= self.max_pending_proposals
        ):
            raise AssessmentConflictError(
                "proposal_limit_reached",
                "too many pending plan proposals in this scope",
            )
        now = utc_now()
        expires_at = now + timedelta(
            seconds=request.expires_in_seconds or self.proposal_ttl_seconds
        )
        proposal = PlanProposalRecord(
            proposal_id=proposal_id,
            project_id=request.project_id,
            work_session_id=request.work_session_id,
            run_id=request.run_id,
            action_id=request.action_id,
            observation_id=request.observation_id,
            proposal_sha256=proposal_sha,
            intent=request.intent,
            target_plan_id=request.target_plan_id,
            title=request.title,
            objective=request.objective,
            assessment_focus=assessment_focus,
            template_id=request.template_id,
            coverage_blueprint_refs=coverage_refs,
            agent_profile_id=agent_profile_id,
            delivery_contract=delivery_contract,
            resource_scope_targets=request.resource_scope_targets,
            metadata=dict(request.metadata),
            status=PlanProposalStatus.PENDING_CONFIRMATION,
            created_at=now,
            expires_at=expires_at,
        )
        stored = self.product_store.insert_plan_proposal(proposal)
        return self._proposal_view(stored, context=context)

    def list_plan_proposals(
        self,
        project_id: str,
        *,
        status: str = "",
    ) -> tuple[PlanProposalView, ...]:
        self.product_store.mark_expired_plan_proposals(utc_now())
        self.product_service.ensure_project(project_id)
        context = self._capability_context(project_id)
        return tuple(
            self._proposal_view(item, context=context)
            for item in self.product_store.list_plan_proposals(
                project_id,
                status=status,
            )
        )

    def get_plan_proposal(self, proposal_id: str) -> PlanProposalView:
        self.product_store.mark_expired_plan_proposals(utc_now())
        proposal = self.product_store.get_plan_proposal(proposal_id)
        context = self._capability_context(proposal.project_id)
        return self._proposal_view(proposal, context=context)

    def accept_plan_proposal(
        self,
        proposal_id: str,
        *,
        actor_id: str = "operator",
    ) -> PlanProposalAcceptanceResponse:
        self.product_store.mark_expired_plan_proposals(utc_now())
        proposal = self.product_store.get_plan_proposal(proposal_id)
        context = self._capability_context(proposal.project_id)
        if proposal.status is PlanProposalStatus.ACCEPTED:
            view = self._proposal_view(proposal, context=context)
            plan_view = None
            work_item_view = None
            kind = proposal.created_object_kind
            object_id = proposal.created_object_id
            if kind == "assessment_plan":
                plan_view = self.get_plan(object_id)
            elif kind == "work_item":
                work_item_view = self.get_work_item(object_id)
            return PlanProposalAcceptanceResponse(
                proposal=view,
                created_object_kind=kind,  # type: ignore[arg-type]
                created_object_id=object_id,
                plan=plan_view,
                work_item=work_item_view,
            )
        if proposal.status is not PlanProposalStatus.PENDING_CONFIRMATION:
            raise AssessmentConflictError(
                "proposal_not_pending",
                "proposal is no longer pending confirmation",
            )
        view = self._proposal_view(proposal, context=context)
        if view.current_availability != "ready":
            raise AssessmentConflictError(
                "proposal_blocked",
                "proposal prerequisites are not currently satisfied",
                details={"blocked_reason_key": view.blocked_reason_key},
            )
        now = utc_now()
        if proposal.intent is PlanProposalIntent.CREATE_PLAN:
            created = self.create_plan(
                proposal.project_id,
                AssessmentPlanCreateRequest(
                    title=proposal.title,
                    objective=proposal.objective,
                    assessment_focus=proposal.assessment_focus,
                    coverage_blueprint_refs=proposal.coverage_blueprint_refs,
                    default_delivery_contract=proposal.delivery_contract,
                    metadata=proposal.metadata,
                ),
                actor_id=actor_id,
                source_proposal_id=proposal.proposal_id,
            )
            kind = "assessment_plan"
            object_id = created.plan.plan_id
            work_item_view = None
        else:
            created = self.create_work_item(
                proposal.project_id,
                WorkItemCreateRequest(
                    plan_id=proposal.target_plan_id,
                    title=proposal.title,
                    objective=proposal.objective,
                    assessment_focus=proposal.assessment_focus,
                    coverage_blueprint_refs=proposal.coverage_blueprint_refs,
                    origin=WorkItemOrigin.AGENT_PROPOSAL,
                    agent_profile_id=proposal.agent_profile_id,
                    delivery_contract=proposal.delivery_contract,
                    resource_scope_targets=proposal.resource_scope_targets,
                    metadata=proposal.metadata,
                ),
                actor_id=actor_id,
                source_proposal_id=proposal.proposal_id,
            )
            kind = "work_item"
            object_id = created.item.work_item_id
            plan_view = None
        decided = self.product_store.mark_plan_proposal_accepted(
            proposal.proposal_id,
            created_object_kind=kind,
            created_object_id=object_id,
            decided_at=now,
            decided_by=actor_id,
        )
        if kind == "assessment_plan":
            plan_view = self.get_plan(object_id)
        else:
            work_item_view = self.get_work_item(object_id)
        return PlanProposalAcceptanceResponse(
            proposal=self._proposal_view(decided, context=context),
            created_object_kind=kind,  # type: ignore[arg-type]
            created_object_id=object_id,
            plan=plan_view,
            work_item=work_item_view,
        )

    def reject_plan_proposal(
        self,
        proposal_id: str,
        request: PlanProposalDecisionRequest,
        *,
        actor_id: str = "operator",
    ) -> PlanProposalView:
        self.product_store.mark_expired_plan_proposals(utc_now())
        try:
            proposal = self.product_store.mark_plan_proposal_rejected(
                proposal_id,
                decided_at=utc_now(),
                decided_by=actor_id,
                reason=request.reason,
            )
        except ValueError as exc:
            raise AssessmentConflictError(
                "proposal_decision_conflict",
                str(exc),
            ) from exc
        context = self._capability_context(proposal.project_id)
        return self._proposal_view(proposal, context=context)

    def admission(
        self,
        project_id: str,
        *,
        work_session_id: str = "",
        environment_profile: str = "",
    ) -> AdmissionPolicyView:
        self.product_service.ensure_project(project_id)
        admission = self.product_service.admission_service
        snapshot = admission.snapshot(
            project_id=project_id,
            work_session_id=work_session_id,
            environment_profile=environment_profile,
        )
        active_runs = tuple(
            AdmissionActiveRun(
                run_id=str(item.get("run_id") or ""),
                project_id=str(item.get("project_id") or ""),
                work_session_id=str(item.get("work_session_id") or ""),
                environment_profile=str(item.get("environment_profile") or ""),
                status=str(item.get("status") or ""),
                cpu_cores=float(item.get("cpu_cores") or 0.0),
                memory_mb=int(item.get("memory_mb") or 0),
                workspace_mb=int(item.get("workspace_mb") or 0),
            )
            for item in snapshot["active_runs"]
        )
        return AdmissionPolicyView(
            project_id=project_id,
            limits=AdmissionLimitsView(**snapshot["limits"]),
            active_global=int(snapshot["active_global"]),
            active_project=int(snapshot["active_project"]),
            active_session=int(snapshot["active_session"]),
            can_start=bool(snapshot.get("can_start")),
            blocked_scope=str(snapshot.get("blocked_scope") or ""),
            active_runs=active_runs,
            resource_mode=str(snapshot.get("resource_mode") or "resource_aware"),
            environment_profile=str(snapshot.get("environment_profile") or ""),
            resources=AdmissionResourceSnapshot.model_validate(
                snapshot.get("resources") or {}
            ),
            reserved=AdmissionResourceBudget.model_validate(
                snapshot.get("reserved") or {}
            ),
            next_run_budget=AdmissionResourceBudget.model_validate(
                snapshot.get("next_run_budget") or {}
            ),
            remaining_resources=AdmissionResourceBudget.model_validate(
                snapshot.get("remaining_resources") or {}
            ),
            remaining_run_slots=max(0, int(snapshot.get("remaining_run_slots") or 0)),
        )

    def overview(self, project_id: str) -> ProjectOverviewView:
        context = self._capability_context(project_id)
        config = context["config"]
        project = context["project"]
        read_model = self.product_service.project_read_model(project_id)
        briefs = self._project_run_briefs(project_id)
        work_views = tuple(
            self._work_item_view(item, briefs=briefs)
            for item in self.product_store.list_work_items(project_id)
        )
        plans = tuple(
            self._plan_view(plan, work_item_views=work_views)
            for plan in self.product_store.list_assessment_plans(project_id)
        )
        perspectives = tuple(
            self._perspective_summary(
                definition,
                context=context,
                read_model=read_model,
                assessment_focus=config.assessment_focus,
            )
            for definition in PERSPECTIVES.values()
        )
        attack_blueprint = coverage_blueprint("attack_surface.v1")
        coverage_summary, dimensions = self._coverage_projection(
            attack_blueprint,
            read_model.coverage,
            unclassified_observations=read_model.unclassified_observation_count,
        )
        admission_snapshot = self.product_service.admission_service.snapshot(
            project_id=project_id
        )
        active_run_count = int(admission_snapshot["active_project"])
        actions = self._suggested_actions(
            project_id=project_id,
            context=context,
            perspectives=perspectives,
            work_views=work_views,
            coverage_dimensions=dimensions,
        )
        projection_sha = canonical_sha256(
            {
                "project_id": project_id,
                "title": project.scope_snapshot.title,
                "config_snapshot_id": config.config_snapshot_id,
                "config_version": config.version,
                "assessment_focus": config.assessment_focus,
                "perspectives": [item.model_dump(mode="json") for item in perspectives],
                "coverage_summary": coverage_summary.model_dump(mode="json"),
                "suggested_actions": [item.action_id for item in actions],
                "active_plans": [item.projection_sha256 for item in plans],
                "work_items": [item.projection_sha256 for item in work_views],
                "active_run_count": active_run_count,
            }
        )
        return ProjectOverviewView(
            project_id=project_id,
            title=project.scope_snapshot.title,
            config_snapshot_id=config.config_snapshot_id,
            config_version=config.version,
            assessment_focus=config.assessment_focus,
            perspectives=perspectives,
            coverage_summary=coverage_summary,
            suggested_actions=actions,
            active_plan_count=len(plans),
            active_plans=plans,
            work_items=work_views,
            active_run_count=active_run_count,
            projection_sha256=projection_sha,
        )

    def relations(
        self,
        project_id: str,
        *,
        relation_type: str = "",
        offset: int = 0,
        limit: int = 200,
    ) -> ProjectRelationProjection:
        self.product_service.ensure_project(project_id)
        results = self.product_service.project_capability_results(project_id)
        return build_project_relation_projection(
            project_id,
            results,
            relation_type=relation_type,
            offset=offset,
            limit=limit,
        )

    def _suggested_actions(
        self,
        *,
        project_id: str,
        context: Mapping[str, Any],
        perspectives: Sequence[PerspectiveSummary],
        work_views: Sequence[WorkItemView],
        coverage_dimensions: Sequence[CoverageDimensionSummary],
    ) -> tuple[SuggestedAction, ...]:
        now = utc_now()
        actions: list[SuggestedAction] = []
        assessment_focus = context["config"].assessment_focus
        if not assessment_focus:
            actions.append(
                SuggestedAction(
                    action_id=stable_id(
                        "saction",
                        [project_id, "configure_assessment_focus"],
                    ),
                    project_id=project_id,
                    kind=SuggestedActionKind.CONFIGURE_ASSESSMENT_FOCUS,
                    title_key="assessment.suggestion.configureFocus.title",
                    reason_key="assessment.suggestion.configureFocus.reason",
                    requirements=("attack_surface",),
                    availability=SuggestedActionAvailability.READY,
                    created_at=now,
                )
            )
        summary_by_id = {item.perspective_id: item for item in perspectives}
        attack = summary_by_id.get("attack_surface")
        template = self._template_view(
            ASSESSMENT_TEMPLATES["attack_surface_baseline"],
            context=context,
        )
        has_attack_item = any(
            "attack_surface" in view.item.assessment_focus for view in work_views
        )
        if (
            attack is not None
            and attack.status.value in {"available", "partial"}
            and template.availability == "ready"
            and not has_attack_item
        ):
            gaps = tuple(
                item.dimension_id
                for item in coverage_dimensions
                if item.required and item.state == "missing"
            )
            if gaps:
                has_partial_coverage = (
                    attack.coverage.total_records > 0
                    or attack.coverage.covered_dimensions > 0
                )
                actions.append(
                    SuggestedAction(
                        action_id=stable_id(
                            "saction",
                            [project_id, "run_template", "attack_surface_baseline", gaps],
                        ),
                        project_id=project_id,
                        perspective_id="attack_surface",
                        kind=SuggestedActionKind.RUN_TEMPLATE,
                        title_key=(
                            "assessment.suggestion.attackSurfaceGaps.title"
                            if has_partial_coverage
                            else "assessment.suggestion.attackSurfaceBaseline.title"
                        ),
                        reason_key=(
                            "assessment.suggestion.attackSurfaceGaps.reason"
                            if has_partial_coverage
                            else "assessment.suggestion.attackSurfaceBaseline.reason"
                        ),
                        coverage_gap_ids=gaps,
                        template_id="attack_surface_baseline",
                        requirements=template.requirements,
                        availability=SuggestedActionAvailability.READY,
                        created_at=now,
                    )
                )
        return tuple(actions)

    def launch_work_item(
        self,
        work_item_id: str,
        request: WorkItemLaunchRequest | None = None,
        *,
        actor_id: str = "operator",
    ) -> WorkItemLaunchResponse:
        request = request or WorkItemLaunchRequest()
        item = self.product_store.get_work_item(work_item_id)
        if item.archived_at is not None:
            raise AssessmentConflictError(
                "work_item_archived",
                "archived work item cannot be launched",
            )
        context = self._capability_context(item.project_id)
        self._validate_template_resources_for_item(item, context=context)
        self._validate_scope_targets(
            context["project"],
            item.resource_scope_targets,
        )
        if item.plan_id:
            plan = self.product_store.get_assessment_plan(item.plan_id)
            if plan.project_id != item.project_id or plan.archived_at is not None:
                raise AssessmentConflictError(
                    "plan_archived",
                    "work item plan is missing or archived",
                )
        contract = item.delivery_contract or WorkSessionDeliveryContract(
            task_type="general",
            verification_mode="report",
            preset_id="assessment",
            target_context="lab",
            continuity_mode="single_run",
        )
        try:
            self.product_service._validate_delivery_contract(
                contract,
                project_config=context["config"],
                inventory=context["inventory"],
                catalog=context["catalog"],
            )
        except ValueError as exc:
            message = str(exc).casefold()
            code = (
                "provider_unavailable"
                if any(
                    token in message
                    for token in (
                        "environment",
                        "capability pack",
                        "provider",
                    )
                )
                else "template_unavailable"
            )
            raise AssessmentConflictError(
                code,
                str(exc),
            ) from exc
        idempotency_key = request.idempotency_key.strip() or stable_id(
            "wi_launch",
            [
                work_item_id,
                item.updated_at.isoformat(),
                context["config"].config_snapshot_id,
            ],
        )
        link, existing_reservation = self.product_store.reserve_work_item_launch(
            work_item_id,
            idempotency_key,
            utc_now(),
        )
        if existing_reservation:
            if not link.run_id:
                raise AssessmentConflictError(
                    "launch_in_progress",
                    "work item launch is already in progress",
                )
            return WorkItemLaunchResponse(
                work_item_id=work_item_id,
                work_session_id=link.work_session_id,
                run_id=link.run_id,
                operation_id=link.operation_id,
                config_snapshot_id=link.config_snapshot_id,
                capability_packs=link.capability_packs,
                environment_profile=link.environment_profile,
                idempotent=True,
            )
        active_work_runs = tuple(
            brief
            for brief in self._project_run_briefs(item.project_id)
            if brief.work_item_id == work_item_id
            and brief.status in _ACTIVE_RUN_STATUSES
        )
        if active_work_runs:
            self.product_store.release_work_item_launch(work_item_id, idempotency_key)
            raise AssessmentConflictError(
                "work_item_already_active",
                "work item already has an active run",
                details={"run_ids": [brief.run_id for brief in active_work_runs]},
            )
        created_session_id = ""
        try:
            self.product_service.admission_service.ensure_can_start(
                project_id=item.project_id,
                work_session_id="",
                environment_profile=contract.environment_profile,
            )
            coverage_metadata = coverage_run_metadata(
                coverage_blueprint_refs=item.coverage_blueprint_refs,
                read_model=self.product_service.project_read_model(
                    item.project_id
                ),
            )
            launch_metadata = {
                "work_item_id": item.work_item_id,
                "plan_id": item.plan_id,
                "work_item_launch_idempotency_key": idempotency_key,
                "assessment_focus": list(item.assessment_focus),
                "resource_scope_targets": list(item.resource_scope_targets),
                **coverage_metadata,
            }
            session_view = self.product_service.create_work_session(
                WorkSessionCreateRequest(
                    project_id=item.project_id,
                    kind=WorkSessionKind.PROFESSIONAL_TASK,
                    title=item.title,
                    objective=item.objective or item.title,
                    delivery_contract=contract,
                    metadata=launch_metadata,
                    created_by=actor_id,
                )
            )
            created_session_id = session_view.session.work_session_id
            launched = self.product_service.start_work_session_run(
                session_view.session.work_session_id,
                WorkSessionRunCreateRequest(
                    project_id=item.project_id,
                    objective=item.objective or item.title,
                    response_language=request.response_language,
                    task_type=contract.task_type,
                    target="",
                    resource_scope_targets=item.resource_scope_targets,
                    capability_packs=contract.capability_packs,
                    environment_profile=contract.environment_profile,
                    adapter_id=contract.adapter_id,
                    agent_profile_id=item.agent_profile_id,
                    preset_id=contract.preset_id,
                    target_context=contract.target_context,
                    continuity_mode=contract.continuity_mode,
                    max_steps=item.max_steps,
                    metadata=launch_metadata,
                    actor_id=actor_id,
                    title=item.title,
                ),
            )
        except Exception as exc:
            if created_session_id:
                try:
                    has_run = any(
                        brief.work_session_id == created_session_id
                        for brief in self._project_run_briefs(item.project_id)
                    )
                    if not has_run:
                        self.product_store.discard_empty_work_session(
                            created_session_id
                        )
                except Exception:  # noqa: BLE001 - preserve launch failure
                    logger.exception(
                        "failed to discard empty launch session %s",
                        created_session_id,
                    )
            self.product_store.release_work_item_launch(work_item_id, idempotency_key)
            if isinstance(exc, ValueError):
                message = str(exc).casefold()
                if "material" in message:
                    raise AssessmentOperationError(
                        "material_missing",
                        str(exc),
                        status_code=409,
                    ) from exc
                if "scope" in message:
                    raise AssessmentOperationError(
                        "scope_denied",
                        str(exc),
                        status_code=403,
                    ) from exc
                if any(
                    token in message
                    for token in (
                        "environment",
                        "capability pack",
                        "provider",
                    )
                ):
                    raise AssessmentOperationError(
                        "provider_unavailable",
                        str(exc),
                        status_code=409,
                    ) from exc
            raise
        completed = WorkItemLaunchLink(
            work_item_id=work_item_id,
            idempotency_key=idempotency_key,
            work_session_id=launched.work_session_id,
            run_id=launched.run_id,
            operation_id=launched.operation_id,
            config_snapshot_id=launched.config_snapshot_id,
            capability_packs=launched.capability_packs,
            environment_profile=launched.environment_profile,
            created_at=link.created_at,
        )
        self.product_store.complete_work_item_launch(completed)
        return WorkItemLaunchResponse(
            work_item_id=work_item_id,
            work_session_id=launched.work_session_id,
            run_id=launched.run_id,
            operation_id=launched.operation_id,
            config_snapshot_id=launched.config_snapshot_id,
            capability_packs=launched.capability_packs,
            environment_profile=launched.environment_profile,
            idempotent=False,
        )
