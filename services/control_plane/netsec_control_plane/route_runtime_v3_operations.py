"""Product visibility and controls for Runtime V3 sustained operations."""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Query, Request

from agent.runtime import EventStoreError

from .runtime_v3_operation_models import (
    OperationControlRequest,
    OperationResumeRequest,
    OperationSignalRequest,
    SustainedOperationListView,
    SustainedOperationView,
)
from .runtime_v3_operation_views import build_sustained_operation_view


def register_runtime_v3_operation_routes(
    app: Any,
    *,
    manager: Any,
    runtime_store: Any,
    project_authorizer: Callable[[Request, str], None],
) -> APIRouter:
    router = APIRouter(prefix="/runtime-v3", tags=["runtime-v3-operations"])

    def require_project(http_request: Request, project_id: str) -> None:
        project_authorizer(http_request, project_id)

    def operation_snapshot(operation_id: str) -> Any:
        try:
            return manager.sustained_operation(operation_id)
        except EventStoreError as exc:
            raise HTTPException(
                status_code=404,
                detail="sustained operation not found",
            ) from exc

    def authorized_operation(http_request: Request, operation_id: str) -> Any:
        snapshot = operation_snapshot(operation_id)
        require_project(http_request, snapshot.spec.project_id)
        return snapshot

    def operation_view(snapshot: Any) -> SustainedOperationView:
        return build_sustained_operation_view(
            snapshot,
            runtime_store=runtime_store,
        )

    def control_result(call: Callable[[], Any]) -> SustainedOperationView:
        try:
            return operation_view(call())
        except EventStoreError as exc:
            if "unknown sustained operation" in str(exc).casefold():
                raise HTTPException(
                    status_code=404,
                    detail="sustained operation not found",
                ) from exc
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get(
        "/projects/{project_id}/operations",
        response_model=SustainedOperationListView,
    )
    def list_project_operations(
        project_id: str,
        http_request: Request,
        include_terminal: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> SustainedOperationListView:
        require_project(http_request, project_id)
        matching = tuple(
            snapshot
            for snapshot in manager.list_sustained_operations(
                include_terminal=include_terminal,
            )
            if snapshot.spec.project_id == project_id
        )
        snapshots = matching[:limit]
        return SustainedOperationListView(
            project_id=project_id,
            include_terminal=include_terminal,
            operations=tuple(operation_view(snapshot) for snapshot in snapshots),
            total=len(matching),
        )

    @router.get(
        "/operations/{operation_id}",
        response_model=SustainedOperationView,
    )
    def get_operation(
        operation_id: str,
        http_request: Request,
    ) -> SustainedOperationView:
        return operation_view(authorized_operation(http_request, operation_id))

    @router.post(
        "/operations/{operation_id}:pause",
        response_model=SustainedOperationView,
    )
    def pause_operation(
        operation_id: str,
        request: OperationControlRequest,
        http_request: Request,
    ) -> SustainedOperationView:
        authorized_operation(http_request, operation_id)
        return control_result(
            lambda: manager.pause_sustained_operation(
                operation_id,
                reason=request.reason,
            )
        )

    @router.post(
        "/operations/{operation_id}:resume",
        response_model=SustainedOperationView,
    )
    def resume_operation(
        operation_id: str,
        request: OperationResumeRequest,
        http_request: Request,
    ) -> SustainedOperationView:
        authorized_operation(http_request, operation_id)
        return control_result(
            lambda: manager.resume_sustained_operation(
                operation_id,
                max_total_steps=request.max_total_steps,
            )
        )

    @router.post(
        "/operations/{operation_id}:cancel",
        response_model=SustainedOperationView,
    )
    def cancel_operation(
        operation_id: str,
        request: OperationControlRequest,
        http_request: Request,
    ) -> SustainedOperationView:
        authorized_operation(http_request, operation_id)
        return control_result(
            lambda: manager.cancel_sustained_operation(
                operation_id,
                reason=request.reason,
            )
        )

    @router.post(
        "/operations/{operation_id}:signal",
        response_model=SustainedOperationView,
    )
    def signal_operation(
        operation_id: str,
        request: OperationSignalRequest,
        http_request: Request,
    ) -> SustainedOperationView:
        authorized_operation(http_request, operation_id)
        return control_result(
            lambda: manager.signal_sustained_operation(
                operation_id,
                request.signal,
            )
        )

    app.include_router(router)
    return router
