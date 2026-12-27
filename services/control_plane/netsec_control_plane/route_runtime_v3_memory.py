"""Project-scoped Runtime V3 long-term memory read and deletion routes."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from .runtime_v3_memory_models import (
    ProjectMemoryDeleteResponse,
    ProjectMemoryView,
)


def register_runtime_v3_memory_routes(
    router: APIRouter,
    *,
    service: Any,
    project_authorizer: Callable[[Request, str], None],
    actor_resolver: Callable[[Request], str],
) -> None:
    def require_project(request: Request, project_id: str) -> None:
        project_authorizer(request, project_id)

    @router.get(
        "/projects/{project_id}/memory",
        response_model=ProjectMemoryView,
    )
    def get_project_memory(
        project_id: str,
        http_request: Request,
        work_session_id: str = Query(default="", max_length=200),
        layer: str = Query(default="", max_length=160),
        include_deleted: bool = Query(default=False),
        audit_memory_id: str = Query(default="", max_length=160),
        limit: int = Query(default=200, ge=1, le=500),
    ) -> ProjectMemoryView:
        require_project(http_request, project_id)
        layers = tuple(
            item.strip() for item in layer.split(",") if item.strip()
        )
        try:
            return service.project_memory(
                project_id,
                work_session_id=work_session_id,
                layers=layers,
                include_deleted=include_deleted,
                audit_memory_id=audit_memory_id,
                limit=limit,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.delete(
        "/projects/{project_id}/memory/{memory_id}",
        response_model=ProjectMemoryDeleteResponse,
    )
    def delete_project_memory(
        project_id: str,
        memory_id: str,
        http_request: Request,
        reason: str = Query(default="operator_delete", max_length=160),
    ) -> ProjectMemoryDeleteResponse:
        require_project(http_request, project_id)
        try:
            return service.delete_project_memory(
                project_id,
                memory_id,
                actor=actor_resolver(http_request),
                reason=reason,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None


__all__ = ["register_runtime_v3_memory_routes"]
