from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Query, Request

from .runtime_v3_api_models import (
    RuntimeV3ApprovalDecision,
    RuntimeV3EngagementRunCreateRequest,
    RuntimeV3RunRequest,
)


PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _ensure_runtime_paths() -> None:
    for path in (
        PROJECT_ROOT / "packages" / "contracts",
        PROJECT_ROOT / "services" / "agent-framework",
    ):
        value = str(path)
        if value not in sys.path:
            sys.path.insert(0, value)


def create_runtime_v3_router(
    store: Any,
    *,
    run_starter: Callable[[Any], Any] | None = None,
    engagement_run_starter: Callable[[str, Any, Request], Any] | None = None,
    approval_decider: Callable[..., Any] | None = None,
) -> APIRouter:
    _ensure_runtime_paths()
    from netsec_agent_framework.runtime_v3 import (
        EventStoreError,
        RuntimeV3ViewModelProjector,
    )
    router = APIRouter(prefix="/runtime-v3", tags=["runtime-v3"])
    projector = RuntimeV3ViewModelProjector()

    def view(run_id: str) -> Any:
        try:
            return projector.project(run_id, store)
        except (KeyError, EventStoreError):
            raise HTTPException(status_code=404, detail="runtime v3 run not found") from None

    @router.get("/runs", response_model=list[dict[str, Any]])
    def list_runtime_v3_runs(limit: int = Query(default=100, ge=1, le=500)):
        summaries: list[dict[str, Any]] = []
        for row in store.list_runs(limit=limit):
            try:
                summaries.append(
                    projector.project(str(row["run_id"]), store)
                    .summary.model_dump(mode="json")
                )
            except Exception:  # noqa: BLE001 - one bad projection cannot hide others
                continue
        return summaries

    @router.post("/runs", status_code=202)
    def create_runtime_v3_run(request: RuntimeV3RunRequest) -> Any:
        if run_starter is None:
            raise HTTPException(
                status_code=410,
                detail=(
                    "standalone Runtime V3 start is disabled; use the authorized "
                    "engagement run endpoint"
                ),
            )
        try:
            launched = run_starter(request)
            return {"run_id": launched} if isinstance(launched, str) else launched
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None

    @router.post("/engagements/{engagement_id}/runs", status_code=202)
    def create_engagement_runtime_v3_run(
        engagement_id: str,
        request: RuntimeV3EngagementRunCreateRequest,
        http_request: Request,
    ) -> Any:
        if engagement_run_starter is None:
            raise HTTPException(status_code=503, detail="Runtime V3 execution is unavailable")
        return engagement_run_starter(engagement_id, request, http_request)

    @router.get("/runs/{run_id}")
    def get_runtime_v3_run(run_id: str) -> Any:
        return view(run_id)

    @router.get("/runs/{run_id}/timeline")
    def get_runtime_v3_timeline(
        run_id: str,
        after: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        projected = view(run_id)
        timeline = tuple(event for event in projected.timeline if event.sequence > after)
        return {
            "run_id": run_id,
            "cursor": projected.summary.revision,
            "events": [event.model_dump(mode="json") for event in timeline],
        }

    @router.get("/runs/{run_id}/evidence")
    def get_runtime_v3_evidence(run_id: str) -> dict[str, Any]:
        projected = view(run_id)
        return {
            "run_id": run_id,
            "evidence": [item.model_dump(mode="json") for item in projected.evidence],
        }

    @router.get("/runs/{run_id}/artifacts")
    def get_runtime_v3_artifacts(run_id: str) -> dict[str, Any]:
        projected = view(run_id)
        return {
            "run_id": run_id,
            "artifacts": [item.model_dump(mode="json") for item in projected.artifacts],
        }

    @router.get("/runs/{run_id}/report")
    def get_runtime_v3_report(run_id: str) -> dict[str, Any]:
        projected = view(run_id)
        return {
            "run_id": run_id,
            "report": projected.report.model_dump(mode="json"),
        }

    @router.post("/runs/{run_id}/approvals/{approval_id}")
    def decide_runtime_v3_approval(
        run_id: str,
        approval_id: str,
        decision: RuntimeV3ApprovalDecision,
    ) -> dict[str, Any]:
        if approval_decider is None:
            raise HTTPException(status_code=503, detail="approval authority is unavailable")
        try:
            approval_decider(
                run_id,
                approval_id,
                approved=decision.approved,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="runtime v3 run not found") from None
        return {
            "run_id": run_id,
            "approval_id": approval_id,
            "approved": decision.approved,
        }

    @router.get("/compat/runs/{run_id}")
    def get_v2_compatibility_projection(run_id: str) -> dict[str, Any]:
        projected = view(run_id)
        return {
            "schema_version": "netsec.runtime_v3_compat/1",
            "run_id": run_id,
            "status": projected.summary.status.value,
            "summary": projected.summary.model_dump(mode="json"),
            "timeline": [item.model_dump(mode="json") for item in projected.timeline],
            "evidence": [item.model_dump(mode="json") for item in projected.evidence],
            "artifacts": [item.model_dump(mode="json") for item in projected.artifacts],
            "report": projected.report.model_dump(mode="json"),
        }

    @router.get("/engagements/{engagement_id}/host-runs/{run_id}")
    def get_engagement_runtime_v3_run(
        engagement_id: str,
        run_id: str,
    ) -> dict[str, Any]:
        projected = view(run_id)
        return {
            "engagement_id": engagement_id,
            "view": projected.model_dump(mode="json"),
        }

    return router


def register_runtime_v3_routes(
    app: Any,
    *,
    database_path: str,
    artifact_directory: str,
    workspace_directory: str,
    model_config_store: Any,
    run_starter: Callable[[Any], Any] | None = None,
    engagement_run_starter: Callable[[str, Any, Request], Any] | None = None,
) -> Any:
    _ensure_runtime_paths()
    from netsec_agent_framework.runtime_v3 import RuntimeV3SQLiteStore
    from .runtime_v3_execution import RuntimeV3RunManager

    store = RuntimeV3SQLiteStore(database_path)
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=artifact_directory,
        workspace_directory=workspace_directory,
        model_status_provider=lambda role: model_config_store.get_role_status(role),
        secret_provider=lambda: model_config_store.secret_environment(),
    )
    router = create_runtime_v3_router(
        store,
        run_starter=run_starter,
        engagement_run_starter=engagement_run_starter,
        approval_decider=manager.decide_approval,
    )
    # The control-plane app already owns a catch-all static route; extending the
    # router directly keeps these exact read-only API paths ahead of that fallback.
    app.router.routes.extend(router.routes)
    return manager
