"""R2 product API routes over projects, WorkSessions and rebuildable read models."""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Query, Request

from .runtime_v3_product_models import (
    ProjectConfigSnapshot,
    ProjectDossier,
    ProjectReadModel,
    ProjectResourcePolicyUpdateRequest,
    ProjectRunLaunchResponse,
    ProjectWorkSessionCreateRequest,
    ProjectScopeExpansionRequest,
    ProjectTaskListResponse,
    ProjectView,
    WorkSessionCreateRequest,
    WorkSessionKind,
    WorkSessionListResponse,
    WorkSessionRunCreateRequest,
    WorkSessionUpdateRequest,
    WorkSessionView,
)
from .runtime_v3_product_service import RuntimeV3ProductService


def _page(items: tuple[Any, ...], offset: int, limit: int) -> tuple[tuple[Any, ...], int]:
    size = max(1, min(int(limit), 500))
    start = max(0, int(offset))
    return items[start : start + size], size


def register_runtime_v3_product_routes(
    app: Any,
    *,
    service: RuntimeV3ProductService,
    project_authorizer: Callable[[Request, str], None],
    project_lister: Callable[[Request], tuple[str, ...]],
    session_authorizer: Callable[[Request, Any], None],
    run_authorizer: Callable[[Request, str], None],
    actor_resolver: Callable[[Request], str],
) -> APIRouter:
    router = APIRouter(prefix="/runtime-v3", tags=["runtime-v3-product"])

    def require_project(http_request: Request, project_id: str) -> None:
        project_authorizer(http_request, project_id)

    def require_session(http_request: Request, work_session_id: str) -> Any:
        try:
            session = service.get_work_session(work_session_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="work session not found") from None
        session_authorizer(http_request, session)
        return session

    @router.get("/projects", response_model=tuple[ProjectView, ...])
    def list_projects(http_request: Request) -> tuple[ProjectView, ...]:
        views: list[ProjectView] = []
        for project_id in project_lister(http_request):
            try:
                views.append(service.project_view(project_id))
            except KeyError:
                continue
        return tuple(views)

    @router.get("/projects/{project_id}", response_model=ProjectView)
    def get_project(project_id: str, http_request: Request) -> ProjectView:
        require_project(http_request, project_id)
        try:
            return service.project_view(project_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None

    @router.get(
        "/projects/{project_id}/config-snapshots",
        response_model=tuple[ProjectConfigSnapshot, ...],
    )
    def list_project_config_snapshots(
        project_id: str,
        http_request: Request,
        limit: int = Query(default=100, ge=1, le=500),
    ) -> tuple[ProjectConfigSnapshot, ...]:
        require_project(http_request, project_id)
        try:
            return service.config_snapshots(project_id, limit=limit)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None

    @router.post("/projects/{project_id}/scope-roots", response_model=ProjectView)
    def expand_project_scope(
        project_id: str,
        request: ProjectScopeExpansionRequest,
        http_request: Request,
    ) -> ProjectView:
        require_project(http_request, project_id)
        request = request.model_copy(
            update={"actor_id": actor_resolver(http_request)}
        )
        try:
            return service.expand_project_scope(project_id, request)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.put(
        "/projects/{project_id}/resource-policy",
        response_model=ProjectView,
    )
    def update_project_resource_policy(
        project_id: str,
        request: ProjectResourcePolicyUpdateRequest,
        http_request: Request,
    ) -> ProjectView:
        require_project(http_request, project_id)
        request = request.model_copy(
            update={"actor_id": actor_resolver(http_request)}
        )
        try:
            return service.update_resource_policy(project_id, request)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.get(
        "/projects/{project_id}/work-sessions",
        response_model=WorkSessionListResponse,
    )
    def list_project_work_sessions(
        project_id: str,
        http_request: Request,
        kind: WorkSessionKind | None = Query(default=None),
    ) -> WorkSessionListResponse:
        require_project(http_request, project_id)
        try:
            return service.list_work_sessions(project_id=project_id, kind=kind)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None

    @router.post(
        "/projects/{project_id}/work-sessions",
        response_model=WorkSessionView,
        status_code=201,
    )
    def create_project_work_session(
        project_id: str,
        request: ProjectWorkSessionCreateRequest,
        http_request: Request,
    ) -> WorkSessionView:
        require_project(http_request, project_id)
        scoped = WorkSessionCreateRequest(
            project_id=project_id,
            kind=request.kind,
            title=request.title,
            objective=request.objective,
            delivery_contract=request.delivery_contract,
            metadata=request.metadata,
            created_by=actor_resolver(http_request),
        )
        try:
            return service.create_work_session(scoped)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.post(
        "/work-sessions",
        response_model=WorkSessionView,
        status_code=201,
    )
    def create_work_session(
        request: WorkSessionCreateRequest,
        http_request: Request,
    ) -> WorkSessionView:
        if request.project_id:
            require_project(http_request, request.project_id)
        elif request.kind is WorkSessionKind.PROFESSIONAL_TASK:
            raise HTTPException(
                status_code=400,
                detail="professional_task requires an existing project",
            )
        scoped = request.model_copy(
            update={"created_by": actor_resolver(http_request)}
        )
        try:
            return service.create_work_session(scoped)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.get("/work-sessions/{work_session_id}", response_model=WorkSessionView)
    def get_work_session(
        work_session_id: str,
        http_request: Request,
    ) -> WorkSessionView:
        require_session(http_request, work_session_id)
        try:
            return service.get_work_session_view(work_session_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="work session not found") from None

    @router.patch(
        "/work-sessions/{work_session_id}",
        response_model=WorkSessionView,
    )
    def update_work_session(
        work_session_id: str,
        request: WorkSessionUpdateRequest,
        http_request: Request,
    ) -> WorkSessionView:
        require_session(http_request, work_session_id)
        request = request.model_copy(
            update={"actor_id": actor_resolver(http_request)}
        )
        try:
            return service.update_work_session(work_session_id, request)
        except KeyError:
            raise HTTPException(status_code=404, detail="work session not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.post(
        "/work-sessions/{work_session_id}/runs",
        response_model=ProjectRunLaunchResponse,
        status_code=202,
    )
    def start_work_session_run(
        work_session_id: str,
        request: WorkSessionRunCreateRequest,
        http_request: Request,
    ) -> ProjectRunLaunchResponse:
        require_session(http_request, work_session_id)
        request = request.model_copy(
            update={"actor_id": actor_resolver(http_request)}
        )
        if request.project_id:
            require_project(http_request, request.project_id)
        try:
            return service.start_work_session_run(work_session_id, request)
        except KeyError:
            raise HTTPException(status_code=404, detail="project or work session not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.get(
        "/projects/{project_id}/tasks",
        response_model=ProjectTaskListResponse,
    )
    def list_project_tasks(
        project_id: str,
        http_request: Request,
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> ProjectTaskListResponse:
        require_project(http_request, project_id)
        try:
            return service.project_tasks(project_id, offset=offset, limit=limit)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None

    @router.get(
        "/projects/{project_id}/read-model",
        response_model=ProjectReadModel,
    )
    def get_project_read_model(
        project_id: str,
        http_request: Request,
    ) -> ProjectReadModel:
        require_project(http_request, project_id)
        try:
            return service.project_read_model(project_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None

    @router.get("/projects/{project_id}/assets")
    def list_project_assets(
        project_id: str,
        http_request: Request,
        asset_type: str = Query(default="", max_length=80),
        run_id: str = Query(default="", max_length=200),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        require_project(http_request, project_id)
        model = service.project_read_model(project_id)
        rows = tuple(
            item
            for item in model.assets
            if (not asset_type or item.asset_type == asset_type)
            and (not run_id or run_id in item.run_ids)
        )
        page, size = _page(rows, offset, limit)
        return {
            "schema_version": "netsec.runtime_v3_project_assets/1",
            "project_id": project_id,
            "assets": [item.model_dump(mode="json") for item in page],
            "total": len(rows),
            "offset": max(0, offset),
            "limit": size,
        }

    @router.get("/projects/{project_id}/coverage")
    def list_project_coverage(
        project_id: str,
        http_request: Request,
        surface: str = Query(default="", max_length=100),
        run_id: str = Query(default="", max_length=200),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        require_project(http_request, project_id)
        model = service.project_read_model(project_id)
        rows = tuple(
            item
            for item in model.coverage
            if (not surface or item.surface == surface)
            and (not run_id or run_id in item.run_ids)
        )
        page, size = _page(rows, offset, limit)
        return {
            "schema_version": "netsec.runtime_v3_project_coverage/1",
            "project_id": project_id,
            "coverage": [item.model_dump(mode="json") for item in page],
            "total": len(rows),
            "offset": max(0, offset),
            "limit": size,
        }

    @router.get("/projects/{project_id}/findings")
    def list_project_findings(
        project_id: str,
        http_request: Request,
        run_id: str = Query(default="", max_length=200),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        require_project(http_request, project_id)
        model = service.project_read_model(project_id)
        rows = tuple(
            item for item in model.findings if not run_id or item.run_id == run_id
        )
        page, size = _page(rows, offset, limit)
        return {
            "schema_version": "netsec.runtime_v3_project_findings/1",
            "project_id": project_id,
            "findings": [item.model_dump(mode="json") for item in page],
            "total": len(rows),
            "offset": max(0, offset),
            "limit": size,
        }

    @router.get("/projects/{project_id}/reports")
    def list_project_reports(
        project_id: str,
        http_request: Request,
    ) -> dict[str, Any]:
        require_project(http_request, project_id)
        model = service.project_read_model(project_id)
        return {
            "schema_version": "netsec.runtime_v3_project_reports/1",
            "project_id": project_id,
            "reports": [item.model_dump(mode="json") for item in model.reports],
            "delivery_outcomes": [
                item.model_dump(mode="json") for item in model.delivery_outcomes
            ],
            "dossier": model.dossier.model_dump(mode="json"),
        }

    @router.get(
        "/projects/{project_id}/dossier",
        response_model=ProjectDossier,
    )
    def get_project_dossier(
        project_id: str,
        http_request: Request,
    ) -> ProjectDossier:
        require_project(http_request, project_id)
        return service.project_read_model(project_id).dossier

    @router.get("/projects/{project_id}/capability-results")
    def list_project_capability_results(
        project_id: str,
        http_request: Request,
        run_id: str = Query(default="", max_length=200),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        require_project(http_request, project_id)
        results = service.project_capability_results(project_id, run_id=run_id)
        page, size = _page(results, offset, limit)
        return {
            "schema_version": "netsec.runtime_v3_capability_results/1",
            "project_id": project_id,
            "results": [item.model_dump(mode="json") for item in page],
            "total": len(results),
            "offset": max(0, offset),
            "limit": size,
        }

    @router.get("/runs/{run_id}/agent-tree")
    def get_run_agent_tree(
        run_id: str,
        http_request: Request,
    ) -> dict[str, Any]:
        run_authorizer(http_request, run_id)
        try:
            return service.run_agent_tree(run_id).model_dump(mode="json")
        except KeyError:
            raise HTTPException(status_code=404, detail="runtime v3 run not found") from None

    app.include_router(router)
    return router
