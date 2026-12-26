"""Product API routes for project-scoped Runtime V3 input materials."""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile

from .runtime_v3_project_material_models import (
    ProjectMaterialArchiveRequest,
    ProjectMaterialFilePreview,
    ProjectMaterialGitCreateRequest,
    ProjectMaterialListResponse,
    ProjectMaterialPreviewResponse,
    ProjectMaterialRecord,
)
from .runtime_v3_project_materials import MAX_MATERIAL_UPLOAD_BYTES, ProjectMaterialService


def register_runtime_v3_project_material_routes(
    router: APIRouter,
    *,
    material_service: ProjectMaterialService | None,
    project_authorizer: Callable[[Request, str], None],
    actor_resolver: Callable[[Request], str],
) -> None:
    def require_service() -> ProjectMaterialService:
        if material_service is None:
            raise HTTPException(
                status_code=503,
                detail="project material service is unavailable",
            )
        return material_service

    @router.get(
        "/projects/{project_id}/materials",
        response_model=ProjectMaterialListResponse,
    )
    def list_project_materials(
        project_id: str,
        http_request: Request,
        include_archived: bool = Query(default=False),
    ) -> ProjectMaterialListResponse:
        project_authorizer(http_request, project_id)
        service = require_service()
        return ProjectMaterialListResponse(
            project_id=project_id,
            materials=service.list_materials(
                project_id,
                include_archived=include_archived,
            ),
        )

    @router.post(
        "/projects/{project_id}/materials:upload",
        response_model=ProjectMaterialRecord,
        status_code=201,
    )
    async def upload_project_material(
        project_id: str,
        http_request: Request,
        file: UploadFile = File(...),
        display_name: str = Form(default="", max_length=200),
        actor_id: str = Form(default="", max_length=160),
    ) -> ProjectMaterialRecord:
        project_authorizer(http_request, project_id)
        service = require_service()
        content = await file.read(MAX_MATERIAL_UPLOAD_BYTES + 1)
        if len(content) > MAX_MATERIAL_UPLOAD_BYTES:
            limit_mib = MAX_MATERIAL_UPLOAD_BYTES // (1024 * 1024)
            raise HTTPException(
                status_code=413,
                detail=f"project material upload exceeds {limit_mib} MiB",
            )
        try:
            return service.install_upload(
                project_id,
                filename=str(file.filename or ""),
                content=content,
                display_name=display_name,
                media_type=str(file.content_type or "application/octet-stream"),
                actor_id=actor_id.strip() or actor_resolver(http_request),
            )
        except ValueError as exc:
            try:
                service.record_upload_failure(
                    project_id,
                    filename=str(file.filename or ""),
                    content=content,
                    display_name=display_name,
                    media_type=str(file.content_type or "application/octet-stream"),
                    error=str(exc),
                    actor_id=actor_id.strip() or actor_resolver(http_request),
                )
            except Exception:  # noqa: BLE001 - preserve the original validation error
                pass
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.get(
        "/projects/{project_id}/materials/{material_id}/preview",
        response_model=ProjectMaterialPreviewResponse,
    )
    def preview_project_material(
        project_id: str,
        material_id: str,
        http_request: Request,
        max_entries: int = Query(default=500, ge=1, le=5000),
        max_depth: int = Query(default=6, ge=0, le=32),
    ) -> ProjectMaterialPreviewResponse:
        project_authorizer(http_request, project_id)
        service = require_service()
        try:
            return service.preview_material(
                project_id,
                material_id,
                max_entries=max_entries,
                max_depth=max_depth,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="project material not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.get(
        "/projects/{project_id}/materials/{material_id}/preview/file",
        response_model=ProjectMaterialFilePreview,
    )
    def preview_project_material_file(
        project_id: str,
        material_id: str,
        http_request: Request,
        path: str = Query(min_length=1, max_length=1000),
    ) -> ProjectMaterialFilePreview:
        project_authorizer(http_request, project_id)
        service = require_service()
        try:
            return service.preview_material_file(project_id, material_id, path)
        except KeyError:
            raise HTTPException(status_code=404, detail="project material not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.post(
        "/projects/{project_id}/materials:git",
        response_model=ProjectMaterialRecord,
        status_code=201,
    )
    def import_project_git_material(
        project_id: str,
        request: ProjectMaterialGitCreateRequest,
        http_request: Request,
    ) -> ProjectMaterialRecord:
        project_authorizer(http_request, project_id)
        service = require_service()
        actor_id = request.actor_id.strip() or actor_resolver(http_request)
        request = request.model_copy(
            update={
                "actor_id": actor_id,
            }
        )
        try:
            return service.install_git_repository(project_id, request)
        except ValueError as exc:
            try:
                service.record_git_failure(project_id, request, error=str(exc))
            except Exception:  # noqa: BLE001 - preserve the original import error
                pass
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.post(
        "/projects/{project_id}/materials/{material_id}:retry",
        response_model=ProjectMaterialRecord,
    )
    def retry_project_material(
        project_id: str,
        material_id: str,
        http_request: Request,
        actor_id: str = Query(default="", max_length=160),
    ) -> ProjectMaterialRecord:
        project_authorizer(http_request, project_id)
        service = require_service()
        try:
            return service.retry_failed_git_material(
                project_id,
                material_id,
                actor_id=actor_id.strip() or actor_resolver(http_request),
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="project material not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.delete(
        "/projects/{project_id}/materials/{material_id}",
        response_model=ProjectMaterialRecord,
    )
    def archive_project_material(
        project_id: str,
        material_id: str,
        http_request: Request,
        actor_id: str = Query(default="", max_length=160),
        reason: str = Query(default="project material archived", max_length=600),
    ) -> ProjectMaterialRecord:
        project_authorizer(http_request, project_id)
        service = require_service()
        request = ProjectMaterialArchiveRequest(
            actor_id=actor_id.strip() or actor_resolver(http_request),
            reason=reason,
        )
        try:
            return service.archive_material(project_id, material_id, request)
        except KeyError:
            raise HTTPException(status_code=404, detail="project material not found") from None


__all__ = ["register_runtime_v3_project_material_routes"]
