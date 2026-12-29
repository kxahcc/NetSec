"""Read-model and evidence-derived projection routes for Runtime V3 projects."""

from __future__ import annotations

from typing import Any, Callable, Literal

from fastapi import APIRouter, HTTPException, Query, Request

from .runtime_v3_analytics_models import ProjectRunAnalyticsView
from .runtime_v3_report_models import (
    ProjectDossierView,
    ReportExportView,
    RunReportDetailView,
)
from .runtime_v3_resource_catalog_models import (
    ProjectResourceMatrixView,
    UnifiedResourceCatalogView,
)
from .runtime_v3_product_service import RuntimeV3ProductService


def _page(
    items: tuple[Any, ...],
    offset: int,
    limit: int,
) -> tuple[tuple[Any, ...], int]:
    size = max(1, min(int(limit), 500))
    start = max(0, int(offset))
    return items[start : start + size], size


def register_runtime_v3_product_read_routes(
    router: APIRouter,
    *,
    service: RuntimeV3ProductService,
    project_authorizer: Callable[[Request, str], None],
    project_lister: Callable[[Request], tuple[str, ...]],
    run_authorizer: Callable[[Request, str], None],
) -> None:
    def require_project(http_request: Request, project_id: str) -> None:
        project_authorizer(http_request, project_id)

    @router.get(
        "/resources/catalog",
        response_model=UnifiedResourceCatalogView,
    )
    def get_unified_resource_catalog(
        http_request: Request,
    ) -> UnifiedResourceCatalogView:
        return service.unified_resource_catalog(
            project_ids=project_lister(http_request),
        )

    @router.get(
        "/projects/{project_id}/resource-matrix",
        response_model=ProjectResourceMatrixView,
    )
    def get_project_resource_matrix(
        project_id: str,
        http_request: Request,
    ) -> ProjectResourceMatrixView:
        require_project(http_request, project_id)
        try:
            return service.project_resource_matrix(project_id)
        except KeyError:
            raise HTTPException(
                status_code=404,
                detail="project not found",
            ) from None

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
        response_model=ProjectDossierView,
    )
    def get_project_dossier(
        project_id: str,
        http_request: Request,
    ) -> ProjectDossierView:
        require_project(http_request, project_id)
        return service.project_dossier_view(project_id)

    @router.get(
        "/projects/{project_id}/reports/{run_id}",
        response_model=RunReportDetailView,
    )
    def get_run_report_detail(
        project_id: str,
        run_id: str,
        http_request: Request,
        language: Literal["zh-CN", "en-US"] | None = Query(default=None),
    ) -> RunReportDetailView:
        require_project(http_request, project_id)
        try:
            return service.run_report_detail(project_id, run_id, language=language)
        except KeyError:
            raise HTTPException(status_code=404, detail="run report not found") from None

    @router.get(
        "/projects/{project_id}/dossier/export",
        response_model=ReportExportView,
    )
    def export_project_dossier(
        project_id: str,
        http_request: Request,
        format: Literal["markdown", "json"] = "markdown",
        language: Literal["zh-CN", "en-US"] = "en-US",
    ) -> ReportExportView:
        require_project(http_request, project_id)
        return service.project_dossier_export(
            project_id,
            format=format,
            language=language,
        )

    @router.get(
        "/projects/{project_id}/reports/{run_id}/export",
        response_model=ReportExportView,
    )
    def export_run_report(
        project_id: str,
        run_id: str,
        http_request: Request,
        format: Literal["markdown", "json"] = "markdown",
        language: Literal["zh-CN", "en-US"] = "en-US",
    ) -> ReportExportView:
        require_project(http_request, project_id)
        try:
            return service.run_report_export(
                project_id,
                run_id,
                format=format,
                language=language,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="run report not found") from None

    @router.get(
        "/projects/{project_id}/analytics",
        response_model=ProjectRunAnalyticsView,
    )
    def get_project_analytics(
        project_id: str,
        http_request: Request,
    ) -> ProjectRunAnalyticsView:
        require_project(http_request, project_id)
        return service.project_run_analytics(project_id)

    @router.get("/projects/{project_id}/capability-results")
    def list_project_capability_results(
        project_id: str,
        http_request: Request,
        run_id: str = Query(default="", max_length=200),
        result_kind: str = Query(default="", max_length=120),
        capability_id: str = Query(default="", max_length=160),
        asset_type: str = Query(default="", max_length=80),
        asset_value: str = Query(default="", max_length=2000),
        offset: int = Query(default=0, ge=0),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        require_project(http_request, project_id)
        results = service.project_capability_results(
            project_id,
            run_id=run_id,
            result_kind=result_kind,
            capability_id=capability_id,
            asset_type=asset_type,
            asset_value=asset_value,
        )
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
            raise HTTPException(
                status_code=404,
                detail="runtime v3 run not found",
            ) from None
