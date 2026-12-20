"""FastAPI routes for V4.2 trigger rules and bounded dispatch queues."""

from __future__ import annotations

from typing import Callable

from fastapi import APIRouter, HTTPException, Query, Request

from .runtime_v3_assessment_errors import AssessmentOperationError
from .runtime_v3_assessment_models import TriggerRuleDefinition
from .runtime_v3_trigger_models import (
    TriggerDispatchBatchView,
    TriggerDispatchCancelRequest,
    TriggerDispatchConfirmRequest,
    TriggerDispatchCreateRequest,
    TriggerDispatchView,
    TriggerRuleArchiveRequest,
    TriggerRuleUpdateRequest,
    TriggerRuleView,
)
from .runtime_v3_trigger_service import RuntimeV3TriggerService


def _http_error(exc: AssessmentOperationError) -> HTTPException:
    return HTTPException(
        status_code=exc.status_code,
        detail={
            "code": exc.code,
            "message": exc.message,
            "details": exc.details,
        },
    )


def register_runtime_v3_trigger_routes(
    router: APIRouter,
    *,
    service: RuntimeV3TriggerService,
    project_authorizer: Callable[[Request, str], None],
    actor_resolver: Callable[[Request], str],
) -> None:
    def require_rule(http_request: Request, rule_id: str) -> TriggerRuleView:
        try:
            view = service.get_rule(rule_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="trigger rule not found") from None
        project_authorizer(http_request, view.rule.project_id)
        return view

    def require_dispatch(http_request: Request, dispatch_id: str) -> TriggerDispatchView:
        try:
            view = service.get_dispatch(dispatch_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="trigger dispatch not found") from None
        project_authorizer(http_request, view.dispatch.project_id)
        return view

    @router.get(
        "/projects/{project_id}/trigger-rules",
        response_model=tuple[TriggerRuleView, ...],
    )
    def list_trigger_rules(
        project_id: str,
        http_request: Request,
    ) -> tuple[TriggerRuleView, ...]:
        project_authorizer(http_request, project_id)
        try:
            return service.list_rules(project_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None

    @router.post(
        "/projects/{project_id}/trigger-rules",
        response_model=TriggerRuleView,
        status_code=201,
    )
    def create_trigger_rule(
        project_id: str,
        request: TriggerRuleDefinition,
        http_request: Request,
    ) -> TriggerRuleView:
        project_authorizer(http_request, project_id)
        try:
            return service.create_rule(
                project_id,
                request,
                actor_id=actor_resolver(http_request),
            )
        except AssessmentOperationError as exc:
            raise _http_error(exc) from None
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.patch("/trigger-rules/{rule_id}", response_model=TriggerRuleView)
    def update_trigger_rule(
        rule_id: str,
        request: TriggerRuleUpdateRequest,
        http_request: Request,
    ) -> TriggerRuleView:
        require_rule(http_request, rule_id)
        update = request.model_copy(
            update={"actor_id": actor_resolver(http_request)}
        )
        try:
            return service.update_rule(rule_id, update)
        except AssessmentOperationError as exc:
            raise _http_error(exc) from None
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.delete("/trigger-rules/{rule_id}", response_model=TriggerRuleView)
    def archive_trigger_rule(
        rule_id: str,
        http_request: Request,
        request: TriggerRuleArchiveRequest | None = None,
    ) -> TriggerRuleView:
        require_rule(http_request, rule_id)
        payload = (request or TriggerRuleArchiveRequest()).model_copy(
            update={"actor_id": actor_resolver(http_request)}
        )
        try:
            return service.archive_rule(rule_id, payload)
        except AssessmentOperationError as exc:
            raise _http_error(exc) from None

    @router.post(
        "/trigger-rules/{rule_id}:enqueue",
        response_model=TriggerDispatchView,
        status_code=202,
    )
    def enqueue_trigger_rule(
        rule_id: str,
        http_request: Request,
        request: TriggerDispatchCreateRequest | None = None,
    ) -> TriggerDispatchView:
        require_rule(http_request, rule_id)
        payload = (request or TriggerDispatchCreateRequest()).model_copy(
            update={"actor_id": actor_resolver(http_request)}
        )
        try:
            return service.enqueue_rule(rule_id, payload)
        except AssessmentOperationError as exc:
            raise _http_error(exc) from None

    @router.get(
        "/projects/{project_id}/trigger-dispatches",
        response_model=tuple[TriggerDispatchView, ...],
    )
    def list_trigger_dispatches(
        project_id: str,
        http_request: Request,
        status: str = Query(default="", max_length=80),
        rule_id: str = Query(default="", max_length=200),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> tuple[TriggerDispatchView, ...]:
        project_authorizer(http_request, project_id)
        try:
            return service.list_dispatches(
                project_id,
                status=status,
                rule_id=rule_id,
                limit=limit,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None

    @router.get("/trigger-dispatches/{dispatch_id}", response_model=TriggerDispatchView)
    def get_trigger_dispatch(
        dispatch_id: str,
        http_request: Request,
    ) -> TriggerDispatchView:
        return require_dispatch(http_request, dispatch_id)

    @router.post(
        "/trigger-dispatches/{dispatch_id}:confirm",
        response_model=TriggerDispatchView,
    )
    def confirm_trigger_dispatch(
        dispatch_id: str,
        http_request: Request,
        request: TriggerDispatchConfirmRequest | None = None,
    ) -> TriggerDispatchView:
        require_dispatch(http_request, dispatch_id)
        payload = (request or TriggerDispatchConfirmRequest()).model_copy(
            update={"actor_id": actor_resolver(http_request)}
        )
        try:
            return service.confirm_dispatch(dispatch_id, payload)
        except AssessmentOperationError as exc:
            raise _http_error(exc) from None

    @router.post(
        "/trigger-dispatches/{dispatch_id}:cancel",
        response_model=TriggerDispatchView,
    )
    def cancel_trigger_dispatch(
        dispatch_id: str,
        http_request: Request,
        request: TriggerDispatchCancelRequest | None = None,
    ) -> TriggerDispatchView:
        require_dispatch(http_request, dispatch_id)
        payload = (request or TriggerDispatchCancelRequest()).model_copy(
            update={"actor_id": actor_resolver(http_request)}
        )
        try:
            return service.cancel_dispatch(dispatch_id, payload)
        except AssessmentOperationError as exc:
            raise _http_error(exc) from None

    @router.post(
        "/projects/{project_id}/trigger-dispatches:dispatch",
        response_model=TriggerDispatchBatchView,
    )
    def dispatch_project_trigger_queue(
        project_id: str,
        http_request: Request,
        max_batch: int = Query(default=8, ge=1, le=32),
    ) -> TriggerDispatchBatchView:
        project_authorizer(http_request, project_id)
        try:
            return service.dispatch_batch(
                project_id=project_id,
                max_batch=max_batch,
            )
        except AssessmentOperationError as exc:
            raise _http_error(exc) from None


__all__ = ["register_runtime_v3_trigger_routes"]
