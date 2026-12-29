"""R2 product API routes over projects, WorkSessions and rebuildable read models."""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Query, Request

from .runtime_v3_product_models import (
    ProjectConfigSnapshot,
    ProjectCreateRequest,
    ProjectReadModel,
    ProjectResourcePolicyUpdateRequest,
    ProjectResourceOptions,
    ProjectRunLaunchResponse,
    ProjectWorkSessionCreateRequest,
    ProjectScopeExpansionRequest,
    ProjectTaskListResponse,
    ProjectUpdateRequest,
    ProjectView,
    WorkSessionCreateRequest,
    WorkSessionKind,
    WorkSessionListResponse,
    WorkSessionRunCreateRequest,
    WorkSessionUpdateRequest,
    WorkSessionView,
)
from .route_runtime_v3_product_reads import (
    register_runtime_v3_product_read_routes,
)
from .route_runtime_v3_product_lifecycle import (
    register_runtime_v3_collection_lifecycle_routes,
)
from .route_runtime_v3_assessment import register_runtime_v3_assessment_routes
from .route_runtime_v3_project_materials import register_runtime_v3_project_material_routes
from .route_runtime_v3_memory import register_runtime_v3_memory_routes
from .route_runtime_v3_runtime_policy import register_runtime_v3_runtime_policy_routes
from .route_runtime_v3_triggers import register_runtime_v3_trigger_routes
from .runtime_v3_product_service import RuntimeV3ProductService


def register_runtime_v3_product_routes(
    app: Any,
    *,
    service: RuntimeV3ProductService,
    project_authorizer: Callable[[Request, str], None],
    project_lister: Callable[[Request], tuple[str, ...]],
    session_authorizer: Callable[[Request, Any], None],
    run_authorizer: Callable[[Request, str], None],
    actor_resolver: Callable[[Request], str],
    owner_id_resolver: Callable[[Request], str | None],
    material_service: Any | None = None,
    assessment_service: Any | None = None,
    trigger_service: Any | None = None,
    runtime_policy_service: Any | None = None,
    notification_service: Any | None = None,
    memory_service: Any | None = None,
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

    register_runtime_v3_collection_lifecycle_routes(
        router,
        service=service,
        require_project=require_project,
        require_session=require_session,
        actor_resolver=actor_resolver,
    )

    @router.get("/projects", response_model=tuple[ProjectView, ...])
    def list_projects(http_request: Request) -> tuple[ProjectView, ...]:
        return service.list_projects(
            project_ids=project_lister(http_request),
        )

    @router.post("/projects", response_model=ProjectView, status_code=201)
    def create_project(
        request: ProjectCreateRequest,
        http_request: Request,
    ) -> ProjectView:
        try:
            return service.create_project(
                request,
                owner_user_id=owner_id_resolver(http_request),
            )
        except ValueError as exc:
            message = str(exc)
            if "assessment perspective" in message:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "code": "invalid_assessment_focus",
                        "message": message,
                        "details": {},
                    },
                ) from None
            raise HTTPException(
                status_code=409 if "already exists" in message else 400,
                detail=message,
            ) from None

    @router.get("/projects/{project_id}", response_model=ProjectView)
    def get_project(project_id: str, http_request: Request) -> ProjectView:
        require_project(http_request, project_id)
        try:
            return service.project_view(project_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None

    @router.patch("/projects/{project_id}", response_model=ProjectView)
    def update_project(
        project_id: str,
        request: ProjectUpdateRequest,
        http_request: Request,
    ) -> ProjectView:
        require_project(http_request, project_id)
        try:
            return service.update_project(
                project_id,
                request,
                actor_id=actor_resolver(http_request),
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="project not found") from None
        except ValueError as exc:
            if "assessment perspective" in str(exc):
                raise HTTPException(
                    status_code=400,
                    detail={
                        "code": "invalid_assessment_focus",
                        "message": str(exc),
                        "details": {},
                    },
                ) from None
            raise HTTPException(status_code=400, detail=str(exc)) from None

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

    @router.get(
        "/projects/{project_id}/resource-options",
        response_model=ProjectResourceOptions,
    )
    def get_project_resource_options(
        project_id: str,
        http_request: Request,
    ) -> ProjectResourceOptions:
        require_project(http_request, project_id)
        try:
            return service.resource_options(project_id)
        except KeyError:
            raise HTTPException(
                status_code=404,
                detail="project not found",
            ) from None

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
            execution_defaults=request.execution_defaults,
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

    @router.get("/work-sessions", response_model=WorkSessionListResponse)
    def list_work_sessions(
        http_request: Request,
        project_id: str = Query(default="", max_length=200),
        kind: WorkSessionKind | None = Query(default=None),
    ) -> WorkSessionListResponse:
        if project_id:
            require_project(http_request, project_id)
            return service.list_work_sessions(
                project_id=project_id,
                kind=kind,
            )
        visible = []
        for session in service.list_work_sessions(kind=kind).work_sessions:
            try:
                session_authorizer(http_request, session)
            except HTTPException:
                continue
            visible.append(session)
        return WorkSessionListResponse(work_sessions=tuple(visible))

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
        source_kind: str = Query(default="", max_length=80),
        status: str = Query(default="", max_length=80),
        task_type: str = Query(default="", max_length=80),
        continuity_mode: str = Query(default="", max_length=80),
        delivery_mode: str = Query(default="", max_length=80),
        work_session_id: str = Query(default="", max_length=200),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> ProjectTaskListResponse:
        require_project(http_request, project_id)
        try:
            return service.project_tasks(
                project_id,
                offset=offset,
                limit=limit,
                source_kind=source_kind,
                status=status,
                task_type=task_type,
                continuity_mode=continuity_mode,
                delivery_mode=delivery_mode,
                work_session_id=work_session_id,
            )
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

    register_runtime_v3_product_read_routes(
        router,
        service=service,
        project_authorizer=project_authorizer,
        project_lister=project_lister,
        run_authorizer=run_authorizer,
    )

    register_runtime_v3_project_material_routes(
        router,
        material_service=material_service,
        project_authorizer=project_authorizer,
        actor_resolver=actor_resolver,
    )

    if memory_service is not None:
        register_runtime_v3_memory_routes(
            router,
            service=memory_service,
            project_authorizer=project_authorizer,
            actor_resolver=actor_resolver,
        )

    if assessment_service is not None:
        register_runtime_v3_assessment_routes(
            router,
            service=assessment_service,
            project_authorizer=project_authorizer,
            actor_resolver=actor_resolver,
        )

    if trigger_service is not None:
        register_runtime_v3_trigger_routes(
            router,
            service=trigger_service,
            project_authorizer=project_authorizer,
            actor_resolver=actor_resolver,
        )

    if runtime_policy_service is not None:
        register_runtime_v3_runtime_policy_routes(
            router,
            policy_service=runtime_policy_service,
            notification_service=notification_service,
            product_service=service,
            trigger_service=trigger_service,
            actor_resolver=actor_resolver,
        )

    app.include_router(router)
    return router
