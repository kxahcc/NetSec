from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Callable, Mapping

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import StreamingResponse

PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _ensure_runtime_paths() -> None:
    for path in (
        PROJECT_ROOT / "packages" / "contracts",
        PROJECT_ROOT / "services" / "execution",
        PROJECT_ROOT / "services" / "control_plane",
    ):
        value = str(path)
        if value not in sys.path:
            sys.path.insert(0, value)


_ensure_runtime_paths()

from agent.runtime import (  # noqa: E402
    EventStoreError,
    IdempotencyConflict,
    LeaseConflict,
    TaskSolvingError,
    TerminalStateConflict,
)
from .runtime_v3_api_models import (  # noqa: E402
    RuntimeV3ApprovalDecision,
    RuntimeV3AdapterPreflightRequest,
    RuntimeV3AdapterPreflightResponse,
    RuntimeV3CatalogResponse,
    RuntimeV3PackageInstallResponse,
    RuntimeV3RunControlRequest,
    RuntimeV3TaskIntentCancelRequest,
    RuntimeV3TaskSteerRequest,
)
from .runtime_v3_packages import MAX_ARCHIVE_BYTES  # noqa: E402


def create_runtime_v3_router(
    store: Any,
    *,
    catalog_provider: Callable[[str, Request], Any] | None = None,
    approval_decider: Callable[..., Any] | None = None,
    pause_controller: Callable[[str], Any] | None = None,
    resume_controller: Callable[[str], Any] | None = None,
    cancel_controller: Callable[..., Any] | None = None,
    artifact_reader: (
        Callable[[str, str], tuple[bytes, str]]
        | Callable[[str, str], tuple[bytes, str, str]]
        | None
    ) = None,
    package_installer: Callable[[str, str, str, bytes], Mapping[str, object]] | None = None,
    preflight_controller: Callable[[str, str], Mapping[str, Any]] | None = None,
    read_authorizer: Callable[[Request, str], None] | None = None,
    list_authorizer: Callable[[Request, str], bool] | None = None,
    list_filter: Callable[[Request, str, str | None], bool] | None = None,
    control_authorizer: Callable[[Request, str], None] | None = None,
    package_authorizer: Callable[[Request, str], None] | None = None,
) -> APIRouter:
    _ensure_runtime_paths()
    from agent.runtime import (
        RuntimeV3ViewModelProjector,
    )
    router = APIRouter(prefix="/runtime-v3", tags=["runtime-v3"])
    projector = RuntimeV3ViewModelProjector()

    def authorize(
        authorizer: Callable[[Request, str], None] | None,
        http_request: Request | None,
        run_id: str,
    ) -> None:
        if authorizer is not None and http_request is not None:
            authorizer(http_request, run_id)

    def view(
        run_id: str,
        http_request: Request | None = None,
        language: str | None = None,
    ) -> Any:
        authorize(read_authorizer, http_request, run_id)
        try:
            return projector.project(run_id, store, language=language)
        except (KeyError, EventStoreError):
            raise HTTPException(status_code=404, detail="runtime v3 run not found") from None

    @router.get("/runs", response_model=list[dict[str, Any]])
    def list_runtime_v3_runs(
        http_request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        project_id: str | None = Query(default=None, max_length=200),
    ):
        summaries: list[dict[str, Any]] = []
        for row in store.list_runs(limit=limit):
            run_id = str(row["run_id"])
            if list_authorizer is not None and not list_authorizer(http_request, run_id):
                continue
            if list_filter is not None and not list_filter(
                http_request,
                run_id,
                project_id,
            ):
                continue
            try:
                summaries.append(
                    projector.project(run_id, store)
                    .summary.model_dump(mode="json")
                )
            except Exception:  # noqa: BLE001 - one bad projection cannot hide others
                continue
        return summaries

    @router.get(
        "/projects/{project_id}/catalog",
        response_model=RuntimeV3CatalogResponse,
    )
    def get_runtime_v3_catalog(
        project_id: str,
        http_request: Request,
    ) -> Any:
        if catalog_provider is None:
            raise HTTPException(
                status_code=503,
                detail="Runtime V3 catalog is unavailable",
            )
        return catalog_provider(project_id, http_request)

    @router.post(
        "/projects/{project_id}/packages:upload",
        response_model=RuntimeV3PackageInstallResponse,
        status_code=201,
    )
    async def upload_runtime_v3_task_package(
        project_id: str,
        http_request: Request,
        package_name: str = Form(..., min_length=1, max_length=120),
        file: UploadFile = File(...),
    ) -> Any:
        authorize(package_authorizer, http_request, project_id)
        if package_installer is None:
            raise HTTPException(
                status_code=503,
                detail="Runtime V3 task-package installation is unavailable",
            )
        try:
            content = await file.read(MAX_ARCHIVE_BYTES + 1)
        finally:
            await file.close()
        if len(content) > MAX_ARCHIVE_BYTES:
            raise HTTPException(
                status_code=413,
                detail="task package archive exceeds 50 MiB",
            )
        filename = file.filename or "task-package"
        try:
            return await asyncio.to_thread(
                package_installer,
                project_id,
                package_name,
                filename,
                content,
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.post(
        "/projects/{project_id}/adapters:preflight",
        response_model=RuntimeV3AdapterPreflightResponse,
    )
    def preflight_runtime_v3_adapter(
        project_id: str,
        request: RuntimeV3AdapterPreflightRequest,
        http_request: Request,
    ) -> Any:
        authorize(package_authorizer, http_request, project_id)
        if preflight_controller is None:
            raise HTTPException(
                status_code=503,
                detail="Runtime V3 adapter preflight is unavailable",
            )
        try:
            return preflight_controller(project_id, request.adapter_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @router.get("/runs/{run_id}")
    def get_runtime_v3_run(
        run_id: str,
        http_request: Request,
        language: str | None = Query(
            default=None,
            pattern="^(zh-CN|en-US)$",
        ),
    ) -> Any:
        return view(run_id, http_request, language)

    @router.get("/runs/{run_id}/task-board")
    def get_runtime_v3_task_board(
        run_id: str,
        http_request: Request,
    ) -> Any:
        authorize(read_authorizer, http_request, run_id)
        from .runtime_v3_task_board import task_board_view

        try:
            return task_board_view(store, run_id)
        except (KeyError, EventStoreError):
            raise HTTPException(
                status_code=404,
                detail="runtime v3 run not found",
            ) from None

    @router.post("/runs/{run_id}/task-board/steer")
    def steer_runtime_v3_task_board(
        run_id: str,
        request: RuntimeV3TaskSteerRequest,
        http_request: Request,
    ) -> Any:
        authorize(control_authorizer, http_request, run_id)
        if request.scope == "intent" and not request.intent_id:
            raise HTTPException(
                status_code=400,
                detail="intent-scoped steer requires intent_id",
            )
        from .runtime_v3_task_board import steer_task_board

        try:
            return steer_task_board(
                store,
                run_id,
                message=request.message,
                scope=request.scope,
                intent_id=request.intent_id,
                request_id=request.request_id,
            )
        except (TaskSolvingError, IdempotencyConflict) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        except EventStoreError:
            raise HTTPException(
                status_code=404,
                detail="runtime v3 run not found",
            ) from None

    @router.post("/runs/{run_id}/task-board/intents/{intent_id}:cancel")
    def cancel_runtime_v3_task_board_intent(
        run_id: str,
        intent_id: str,
        request: RuntimeV3TaskIntentCancelRequest,
        http_request: Request,
    ) -> Any:
        authorize(control_authorizer, http_request, run_id)
        from .runtime_v3_task_board import cancel_task_board_intent

        try:
            return cancel_task_board_intent(
                store,
                run_id,
                intent_id,
                reason=request.reason,
            )
        except (TaskSolvingError, IdempotencyConflict) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        except EventStoreError:
            raise HTTPException(
                status_code=404,
                detail="runtime v3 run not found",
            ) from None

    @router.post("/runs/{run_id}:pause")
    def pause_runtime_v3_run(
        run_id: str,
        request: RuntimeV3RunControlRequest,
        http_request: Request,
    ) -> Any:
        del request
        authorize(control_authorizer, http_request, run_id)
        if pause_controller is None:
            raise HTTPException(status_code=503, detail="pause authority is unavailable")
        return pause_controller(run_id).model_dump(mode="json")

    @router.post("/runs/{run_id}:resume")
    def resume_runtime_v3_run(
        run_id: str,
        request: RuntimeV3RunControlRequest,
        http_request: Request,
    ) -> Any:
        authorize(control_authorizer, http_request, run_id)
        if resume_controller is None:
            raise HTTPException(status_code=503, detail="resume authority is unavailable")
        try:
            options: dict[str, Any] = {
                "reason": request.reason,
                "max_steps": request.max_steps,
            }
            for field in (
                "max_cost_usd",
                "max_uncached_tokens",
                "max_tool_calls",
                "max_total_tokens",
            ):
                value = getattr(request, field)
                if value is not None:
                    options[field] = value
            return resume_controller(run_id, **options).model_dump(mode="json")
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None

    @router.post("/runs/{run_id}:cancel")
    def cancel_runtime_v3_run(
        run_id: str,
        request: RuntimeV3RunControlRequest,
        http_request: Request,
    ) -> Any:
        authorize(control_authorizer, http_request, run_id)
        if cancel_controller is None:
            raise HTTPException(status_code=503, detail="cancel authority is unavailable")
        try:
            return cancel_controller(run_id, reason=request.reason).model_dump(
                mode="json"
            )
        except (ValueError, LeaseConflict, TerminalStateConflict) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None

    @router.get("/runs/{run_id}/timeline")
    def get_runtime_v3_timeline(
        run_id: str,
        http_request: Request,
        after: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        projected = view(run_id, http_request)
        timeline = tuple(event for event in projected.timeline if event.sequence > after)
        return {
            "run_id": run_id,
            "cursor": projected.summary.revision,
            "events": [event.model_dump(mode="json") for event in timeline],
        }

    @router.get("/runs/{run_id}/stream")
    async def stream_runtime_v3_events(
        run_id: str,
        http_request: Request,
        after: int = Query(default=0, ge=0),
    ) -> StreamingResponse:
        authorize(read_authorizer, http_request, run_id)

        async def event_stream():
            cursor = after
            yield "retry: 2000\n\n"
            while True:
                projected = view(run_id)
                events = [
                    event
                    for event in projected.timeline
                    if event.sequence > cursor
                ]
                for event in events:
                    cursor = event.sequence
                    yield (
                        f"id: {event.sequence}\n"
                        "event: runtime-v3-event\n"
                        f"data: {json.dumps(event.model_dump(mode='json'), ensure_ascii=False)}\n\n"
                    )
                if projected.summary.status in {
                    "succeeded",
                    "partial",
                    "failed",
                    "cancelled",
                }:
                    break
                if not events:
                    yield ": keepalive\n\n"
                await asyncio.sleep(1)

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            },
        )

    @router.get("/runs/{run_id}/evidence")
    def get_runtime_v3_evidence(
        run_id: str,
        http_request: Request,
    ) -> dict[str, Any]:
        projected = view(run_id, http_request)
        return {
            "run_id": run_id,
            "evidence": [item.model_dump(mode="json") for item in projected.evidence],
        }

    @router.get("/runs/{run_id}/artifacts")
    def get_runtime_v3_artifacts(
        run_id: str,
        http_request: Request,
    ) -> dict[str, Any]:
        projected = view(run_id, http_request)
        return {
            "run_id": run_id,
            "artifacts": [item.model_dump(mode="json") for item in projected.artifacts],
        }

    @router.get("/runs/{run_id}/artifacts/{artifact_id}")
    def get_runtime_v3_artifact_content(
        run_id: str,
        artifact_id: str,
        http_request: Request,
    ) -> Response:
        authorize(read_authorizer, http_request, run_id)
        if artifact_reader is None:
            raise HTTPException(status_code=404, detail="artifact not found")
        try:
            loaded = artifact_reader(run_id, artifact_id)
        except (KeyError, FileNotFoundError, OSError, ValueError):
            raise HTTPException(status_code=404, detail="artifact not found") from None
        if len(loaded) == 3:
            content, media_type, filename = loaded
        else:
            content, media_type = loaded
            filename = f"{artifact_id}.bin"
        filename = str(filename).replace('"', "").replace("\r", "").replace("\n", "")
        return Response(
            content=content,
            media_type=media_type or "application/octet-stream",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="{filename or artifact_id}"'
                ),
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/runs/{run_id}/report")
    def get_runtime_v3_report(
        run_id: str,
        http_request: Request,
    ) -> dict[str, Any]:
        projected = view(run_id, http_request)
        return {
            "run_id": run_id,
            "report": projected.report.model_dump(mode="json"),
        }

    @router.post("/runs/{run_id}/approvals/{approval_id}")
    def decide_runtime_v3_approval(
        run_id: str,
        approval_id: str,
        decision: RuntimeV3ApprovalDecision,
        http_request: Request,
    ) -> dict[str, Any]:
        authorize(control_authorizer, http_request, run_id)
        if approval_decider is None:
            raise HTTPException(status_code=503, detail="approval authority is unavailable")
        try:
            result = approval_decider(
                run_id,
                approval_id,
                approved=decision.approved,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="runtime v3 run not found") from None
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        status = str(getattr(result, "status", "") or (
            "approved" if decision.approved else "rejected"
        ))
        return {
            "run_id": run_id,
            "approval_id": approval_id,
            "approved": status == "approved",
            "status": status,
        }

    return router


def register_runtime_v3_routes(
    app: Any,
    *,
    database_path: str,
    artifact_directory: str,
    workspace_directory: str,
    package_directory: str = "",
    project_materials_directory: str = "",
    package_authorizer: Callable[[Request, str], None] | None = None,
    model_config_store: Any,
    mcp_config_store: Any | None = None,
    adapter_registry: Any | None = None,
    skill_registry: Any | None = None,
    memory_port: Any | None = None,
    context_builder: Any | None = None,
    read_authorizer: Callable[[Request, str], None] | None = None,
    list_authorizer: Callable[[Request, str], bool] | None = None,
    list_filter: Callable[[Request, str, str | None], bool] | None = None,
    control_authorizer: Callable[[Request, str], None] | None = None,
    catalog_provider: Callable[[str, Request], Any] | None = None,
    ephemeral_target_manager: Any | None = None,
) -> Any:
    _ensure_runtime_paths()
    from agent.runtime import RuntimeV3SQLiteStore
    from .runtime_v3_adapters import load_runtime_adapter_registry
    from netsec_execution_service import load_execution_environment
    from .runtime_v3_execution import RuntimeV3RunManager
    from .runtime_v3_packages import install_task_package

    store = RuntimeV3SQLiteStore(database_path)
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=artifact_directory,
        workspace_directory=workspace_directory,
        package_directory=package_directory,
        project_materials_directory=project_materials_directory,
        model_status_provider=lambda role: model_config_store.get_role_status(role),
        model_route_status_provider=lambda route, role: model_config_store.get_route_status(
            route,
            role,
        ),
        secret_provider=lambda: model_config_store.secret_environment(),
        default_environment=load_execution_environment(),
        mcp_config_store=mcp_config_store,
        adapter_registry=adapter_registry or load_runtime_adapter_registry(),
        skill_registry=skill_registry,
        memory=memory_port,
        context_builder=context_builder,
        ephemeral_target_manager=ephemeral_target_manager,
    )
    package_installer = None
    if manager.package_directory is not None:
        package_root = manager.package_directory

        def install_package(
            project_id: str,
            package_name: str,
            filename: str,
            content: bytes,
        ) -> Mapping[str, object]:
            return install_task_package(
                package_root,
                package_name=package_name,
                filename=filename,
                content=content,
                project_id=project_id,
                manifest_validator=manager.validate_task_manifest,
            )

        package_installer = install_package
    router = create_runtime_v3_router(
        store,
        catalog_provider=catalog_provider,
        approval_decider=manager.decide_approval,
        pause_controller=manager.pause,
        resume_controller=manager.resume,
        cancel_controller=manager.cancel,
        artifact_reader=manager.artifact_download,
        package_installer=package_installer,
        preflight_controller=manager.preflight_adapter,
        read_authorizer=read_authorizer,
        list_authorizer=list_authorizer,
        list_filter=list_filter,
        control_authorizer=control_authorizer,
        package_authorizer=package_authorizer,
    )
    # The control-plane app already owns a catch-all static route; extending the
    # router directly keeps these exact read-only API paths ahead of that fallback.
    app.router.routes.extend(router.routes)
    return manager
