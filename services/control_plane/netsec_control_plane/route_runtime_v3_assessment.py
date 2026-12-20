"""FastAPI routes for V4.1 assessment plans, overview and launches."""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Query, Request

from .runtime_v3_assessment_errors import AssessmentOperationError
from .runtime_v3_assessment_models import (
    AdmissionPolicyView,
    ArchiveAssessmentRequest,
    AssessmentPlanCreateRequest,
    AssessmentPlanUpdateRequest,
    AssessmentPlanView,
    AssessmentTemplateView,
    PlanProposalAcceptanceResponse,
    PlanProposalDecisionRequest,
    PlanProposalView,
    ProjectOverviewView,
    ProjectRelationProjection,
    WorkItemCreateRequest,
    WorkItemLaunchRequest,
    WorkItemLaunchResponse,
    WorkItemUpdateRequest,
    WorkItemView,
)
from .runtime_v3_assessment_service import RuntimeV3AssessmentService


def _http_error(exc: AssessmentOperationError) -> HTTPException:
    return HTTPException(
        status_code=exc.status_code,
        detail={
            "code": exc.code,
            "message": exc.message,
            "details": exc.details,
        },
    )


def register_runtime_v3_assessment_routes(
    router: APIRouter,
    *,
    service: RuntimeV3AssessmentService,
    project_authorizer: Callable[[Request, str], None],
    actor_resolver: Callable[[Request], str],
) -> None:
    def require_plan(http_request: Request, plan_id: str) -> AssessmentPlanView:
        plan_view = _call(service.get_plan, plan_id)
        project_authorizer(http_request, plan_view.plan.project_id)
        return plan_view

    def require_work_item(
        http_request: Request,
        work_item_id: str,
    ) -> WorkItemView:
        item_view = _call(service.get_work_item, work_item_id)
        project_authorizer(http_request, item_view.item.project_id)
        return item_view

    def require_proposal(
        http_request: Request,
        proposal_id: str,
    ) -> PlanProposalView:
        proposal_view = _call(service.get_plan_proposal, proposal_id)
        project_authorizer(http_request, proposal_view.proposal.project_id)
        return proposal_view

    def _call(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        try:
            return function(*args, **kwargs)
        except AssessmentOperationError as exc:
            raise _http_error(exc) from None
        except KeyError as exc:
            message = str(exc.args[0]) if exc.args else str(exc)
            raise HTTPException(
                status_code=404,
                detail={"code": "not_found", "message": message, "details": {}},
            ) from None
        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "invalid_assessment_request",
                    "message": str(exc),
                    "details": {},
                },
            ) from None

    @router.get(
        "/projects/{project_id}/overview",
        response_model=ProjectOverviewView,
    )
    def get_project_overview(
        project_id: str,
        http_request: Request,
    ) -> ProjectOverviewView:
        project_authorizer(http_request, project_id)
        return _call(service.overview, project_id)

    @router.get(
        "/assessment-templates",
        response_model=tuple[AssessmentTemplateView, ...],
    )
    def list_assessment_templates(
        http_request: Request,
        project_id: str = Query(min_length=1, max_length=200),
    ) -> tuple[AssessmentTemplateView, ...]:
        project_authorizer(http_request, project_id)
        return _call(service.assessment_templates, project_id)

    @router.get(
        "/projects/{project_id}/assessment-plans",
        response_model=tuple[AssessmentPlanView, ...],
    )
    def list_assessment_plans(
        project_id: str,
        http_request: Request,
        include_archived: bool = Query(default=False),
    ) -> tuple[AssessmentPlanView, ...]:
        project_authorizer(http_request, project_id)
        return _call(
            service.list_plans,
            project_id,
            include_archived=include_archived,
        )

    @router.post(
        "/projects/{project_id}/assessment-plans",
        response_model=AssessmentPlanView,
        status_code=201,
    )
    def create_assessment_plan(
        project_id: str,
        request: AssessmentPlanCreateRequest,
        http_request: Request,
    ) -> AssessmentPlanView:
        project_authorizer(http_request, project_id)
        return _call(
            service.create_plan,
            project_id,
            request,
            actor_id=actor_resolver(http_request),
        )

    @router.patch(
        "/assessment-plans/{plan_id}",
        response_model=AssessmentPlanView,
    )
    def update_assessment_plan(
        plan_id: str,
        request: AssessmentPlanUpdateRequest,
        http_request: Request,
    ) -> AssessmentPlanView:
        require_plan(http_request, plan_id)
        return _call(service.update_plan, plan_id, request)

    @router.post(
        "/assessment-plans/{plan_id}:archive",
        response_model=AssessmentPlanView,
    )
    def archive_assessment_plan(
        plan_id: str,
        http_request: Request,
        request: ArchiveAssessmentRequest | None = None,
    ) -> AssessmentPlanView:
        require_plan(http_request, plan_id)
        payload = request or ArchiveAssessmentRequest()
        return _call(
            service.archive_plan,
            plan_id,
            actor_id=actor_resolver(http_request),
            reason=payload.reason,
        )

    @router.get(
        "/projects/{project_id}/work-items",
        response_model=tuple[WorkItemView, ...],
    )
    def list_work_items(
        project_id: str,
        http_request: Request,
        plan_id: str = Query(default="", max_length=200),
        include_archived: bool = Query(default=False),
    ) -> tuple[WorkItemView, ...]:
        project_authorizer(http_request, project_id)
        return _call(
            service.list_work_items,
            project_id,
            plan_id=plan_id,
            include_archived=include_archived,
        )

    @router.post(
        "/projects/{project_id}/work-items",
        response_model=WorkItemView,
        status_code=201,
    )
    def create_work_item(
        project_id: str,
        request: WorkItemCreateRequest,
        http_request: Request,
    ) -> WorkItemView:
        project_authorizer(http_request, project_id)
        return _call(
            service.create_work_item,
            project_id,
            request,
            actor_id=actor_resolver(http_request),
        )

    @router.patch(
        "/work-items/{work_item_id}",
        response_model=WorkItemView,
    )
    def update_work_item(
        work_item_id: str,
        request: WorkItemUpdateRequest,
        http_request: Request,
    ) -> WorkItemView:
        require_work_item(http_request, work_item_id)
        return _call(service.update_work_item, work_item_id, request)

    @router.post(
        "/work-items/{work_item_id}:archive",
        response_model=WorkItemView,
    )
    def archive_work_item(
        work_item_id: str,
        http_request: Request,
        request: ArchiveAssessmentRequest | None = None,
    ) -> WorkItemView:
        require_work_item(http_request, work_item_id)
        payload = request or ArchiveAssessmentRequest()
        return _call(
            service.archive_work_item,
            work_item_id,
            actor_id=actor_resolver(http_request),
            reason=payload.reason,
        )

    @router.post(
        "/work-items/{work_item_id}:launch",
        response_model=WorkItemLaunchResponse,
        status_code=202,
    )
    def launch_work_item(
        work_item_id: str,
        http_request: Request,
        request: WorkItemLaunchRequest | None = None,
    ) -> WorkItemLaunchResponse:
        require_work_item(http_request, work_item_id)
        return _call(
            service.launch_work_item,
            work_item_id,
            request,
            actor_id=actor_resolver(http_request),
        )

    @router.get(
        "/projects/{project_id}/plan-proposals",
        response_model=tuple[PlanProposalView, ...],
    )
    def list_plan_proposals(
        project_id: str,
        http_request: Request,
        status: str = Query(default="", max_length=80),
    ) -> tuple[PlanProposalView, ...]:
        project_authorizer(http_request, project_id)
        return _call(service.list_plan_proposals, project_id, status=status)

    @router.get(
        "/plan-proposals/{proposal_id}",
        response_model=PlanProposalView,
    )
    def get_plan_proposal(
        proposal_id: str,
        http_request: Request,
    ) -> PlanProposalView:
        return require_proposal(http_request, proposal_id)

    @router.post(
        "/plan-proposals/{proposal_id}:accept",
        response_model=PlanProposalAcceptanceResponse,
    )
    def accept_plan_proposal(
        proposal_id: str,
        http_request: Request,
    ) -> PlanProposalAcceptanceResponse:
        require_proposal(http_request, proposal_id)
        return _call(
            service.accept_plan_proposal,
            proposal_id,
            actor_id=actor_resolver(http_request),
        )

    @router.post(
        "/plan-proposals/{proposal_id}:reject",
        response_model=PlanProposalView,
    )
    def reject_plan_proposal(
        proposal_id: str,
        http_request: Request,
        request: PlanProposalDecisionRequest | None = None,
    ) -> PlanProposalView:
        require_proposal(http_request, proposal_id)
        return _call(
            service.reject_plan_proposal,
            proposal_id,
            request or PlanProposalDecisionRequest(),
            actor_id=actor_resolver(http_request),
        )

    @router.get(
        "/projects/{project_id}/admission",
        response_model=AdmissionPolicyView,
    )
    def get_project_admission(
        project_id: str,
        http_request: Request,
        work_session_id: str = Query(default="", max_length=200),
        environment_profile: str = Query(default="", max_length=160),
    ) -> AdmissionPolicyView:
        project_authorizer(http_request, project_id)
        return _call(
            service.admission,
            project_id,
            work_session_id=work_session_id,
            environment_profile=environment_profile,
        )

    @router.get(
        "/projects/{project_id}/relations",
        response_model=ProjectRelationProjection,
    )
    def get_project_relations(
        project_id: str,
        http_request: Request,
        relation_type: str = Query(default="", max_length=120),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=200, ge=1, le=500),
    ) -> ProjectRelationProjection:
        project_authorizer(http_request, project_id)
        return _call(
            service.relations,
            project_id,
            relation_type=relation_type,
            offset=offset,
            limit=limit,
        )
