"""Application service for R2 project, WorkSession and read-model operations."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .runtime_v3_product_models import (
    ProjectReadModel,
    ProjectTaskListResponse,
    WorkSessionCreateRequest,
    WorkSessionKind,
    WorkSessionListResponse,
    WorkSessionRecord,
    WorkSessionUpdateRequest,
    WorkSessionView,
)
from .runtime_v3_analytics_models import ProjectRunAnalyticsView
from .runtime_v3_admission import AdmissionLimits, RuntimeV3AdmissionService
from .runtime_v3_defaults import load_runtime_v3_defaults
from .runtime_v3_product_store import RuntimeV3ProductStore
from .runtime_v3_project_read_model import (
    build_project_capability_results,
    build_project_read_model,
    build_project_run_briefs,
    build_run_agent_tree,
    canonical_asset_key,
)
from .runtime_v3_project_analytics import build_project_run_analytics
from .runtime_v3_report_models import (
    ProjectDossierView,
    ReportExportView,
    RunReportDetailView,
)
from .runtime_v3_report_projection import (
    build_project_dossier_view,
    build_run_report_detail,
    render_report_export,
)
from .runtime_v3_project_operations import RuntimeV3ProjectOperationsMixin
from .runtime_v3_product_deletion import RuntimeV3CollectionDeletionMixin
from .runtime_v3_resource_catalog import (
    build_project_resource_matrix,
    collect_unified_resource_catalog,
)
from .runtime_v3_resource_catalog_models import (
    ProjectResourceMatrixView,
    UnifiedResourceCatalogView,
)
from .runtime_v3_resource_inventory import (
    ResourceInventory,
    default_project_resource_policy,
)
from .runtime_v3_work_session_validation import (
    validate_work_session_delivery_contract,
)
from .runtime_v3_work_session_runtime import RuntimeV3WorkSessionRuntimeMixin
from .runtime_v3_work_session_views import (
    attach_latest_run,
    hydrate_work_sessions,
)
from .runtime_v3_model_policy import (
    validate_work_session_execution_defaults,
)


class RuntimeV3ProductService(
    RuntimeV3CollectionDeletionMixin, RuntimeV3ProjectOperationsMixin, RuntimeV3WorkSessionRuntimeMixin
):
    """Own R2 product metadata while leaving Runtime V3 event truth untouched."""

    def __init__(
        self,
        *,
        runtime_store: Any,
        product_store: RuntimeV3ProductStore,
        model_catalog_provider: Callable[[], Any],
        inventory_provider: Callable[[], ResourceInventory] | None = None,
        mcp_config_store: Any | None = None,
        skill_registry: Any | None = None,
        knowledge_catalog_store: Any | None = None,
        project_material_service: Any | None = None,
        admission_service: RuntimeV3AdmissionService | None = None,
        runtime_policy_service: Any | None = None,
        workspace_directory: str | Path | None = None,
        model_config_store: Any | None = None,
    ) -> None:
        self.runtime_store = runtime_store
        self.product_store = product_store
        self.model_catalog_provider = model_catalog_provider
        self.workspace_directory = (
            Path(workspace_directory).resolve() if workspace_directory else None
        )
        self._inventory_provider = inventory_provider
        self.mcp_config_store = mcp_config_store
        self.skill_registry = skill_registry
        self.knowledge_catalog_store = knowledge_catalog_store
        self.project_material_service = project_material_service
        self.runtime_policy_service = runtime_policy_service
        self.model_config_store = model_config_store
        admission_defaults = load_runtime_v3_defaults().admission
        self.admission_service = admission_service or RuntimeV3AdmissionService(
            runtime_store=runtime_store,
            limits=AdmissionLimits(
                max_active_runs_global=admission_defaults.max_active_runs_global,
                max_active_runs_per_project=admission_defaults.max_active_runs_per_project,
                max_active_runs_per_session=admission_defaults.max_active_runs_per_session,
            ),
            limits_provider=(
                runtime_policy_service.admission_limits
                if runtime_policy_service is not None
                else None
            ),
            workspace_directory=workspace_directory,
        )
        if admission_service is not None and runtime_policy_service is not None:
            admission_service.bind_limits_provider(
                runtime_policy_service.admission_limits
            )
        self._start_run: Callable[..., dict[str, Any]] | None = None

    def attach_start_run(
        self,
        start_run: Callable[..., dict[str, Any]],
    ) -> None:
        self._start_run = start_run

    def _validate_delivery_contract(
        self,
        contract: Any | None,
        *,
        project_config: Any | None = None,
        inventory: Any | None = None,
        catalog: Any | None = None,
    ) -> None:
        validate_work_session_delivery_contract(
            contract,
            catalog=catalog or self.model_catalog_provider(),
            inventory=inventory or self.inventory(),
            project_config=project_config,
        )

    def inventory(self) -> ResourceInventory:
        if self._inventory_provider is not None:
            return self._inventory_provider()
        return ResourceInventory.from_catalog(self.model_catalog_provider())

    def unified_resource_catalog(
        self,
        *,
        project_ids: Iterable[str] | None = None,
    ) -> UnifiedResourceCatalogView:
        allowed = set(project_ids) if project_ids is not None else None
        inventory = self.inventory()
        default_policy = default_project_resource_policy(inventory)
        latest_snapshot = getattr(
            self.product_store,
            "latest_config_snapshot",
            None,
        )
        project_pairs: list[tuple[Any, Any]] = []
        for record in self.product_store.list_projects():
            if allowed is not None and record.project_id not in allowed:
                continue
            snapshot = (
                latest_snapshot(record.project_id)
                if callable(latest_snapshot)
                else None
            )
            policy = (
                snapshot.resource_policy
                if snapshot is not None
                else default_policy
            )
            project_pairs.append((record, policy))
        return collect_unified_resource_catalog(
            mcp_config_store=self.mcp_config_store,
            skill_registry=self.skill_registry,
            knowledge_catalog_store=self.knowledge_catalog_store,
            projects=project_pairs,
        )

    def project_resource_matrix(
        self,
        project_id: str,
    ) -> ProjectResourceMatrixView:
        project, config = self.ensure_project(project_id)
        return build_project_resource_matrix(
            project_id,
            project.title or project.scope_snapshot.title,
            config,
            self.inventory(),
        )

    def create_work_session(
        self,
        request: WorkSessionCreateRequest,
    ) -> WorkSessionView:
        config_snapshot_id = ""
        project_config = None
        if request.project_id:
            _project, project_config = self.ensure_project(request.project_id)
            config_snapshot_id = project_config.config_snapshot_id
            validate_work_session_execution_defaults(
                request.execution_defaults,
                project_config=project_config,
                inventory=self.inventory(),
                model_store=self.model_config_store,
            )
        self._validate_delivery_contract(
            request.delivery_contract,
            project_config=project_config,
        )
        record = self.product_store.create_work_session(
            request,
            config_snapshot_id=config_snapshot_id,
        )
        return self.get_work_session_view(record.work_session_id)

    def list_work_sessions(
        self,
        *,
        project_id: str | None = None,
        kind: WorkSessionKind | None = None,
    ) -> WorkSessionListResponse:
        if project_id is not None:
            self.ensure_project(project_id)
        records = self.product_store.list_work_sessions(
            project_id=project_id,
            kind=kind,
        )
        return WorkSessionListResponse(
            work_sessions=hydrate_work_sessions(
                records,
                runtime_store=self.runtime_store,
                product_store=self.product_store,
            )
        )

    def get_work_session(self, work_session_id: str) -> WorkSessionRecord:
        return self.product_store.get_work_session(work_session_id)

    def get_work_session_view(self, work_session_id: str) -> WorkSessionView:
        session = self.product_store.get_work_session(work_session_id)
        versions = self.product_store.get_work_session_versions(work_session_id)
        runs = ()
        if session.project_id:
            all_runs = build_project_run_briefs(
                session.project_id,
                runtime_store=self.runtime_store,
                product_store=self.product_store,
            )
            runs = tuple(
                item for item in all_runs if item.work_session_id == work_session_id
            )
            session = attach_latest_run(session, runs)
        return WorkSessionView(session=session, versions=versions, runs=runs)

    def update_work_session(
        self,
        work_session_id: str,
        request: WorkSessionUpdateRequest,
    ) -> WorkSessionView:
        current = self.product_store.get_work_session(work_session_id)
        if current.status.value == "archived":
            raise ValueError("archived work session is read-only")
        config_snapshot_id = ""
        project_config = None
        if current.project_id:
            _project, project_config = self.ensure_project(current.project_id)
            config_snapshot_id = project_config.config_snapshot_id
        effective_contract = (
            request.delivery_contract
            if request.delivery_contract is not None
            else current.delivery_contract
        )
        if current.kind is WorkSessionKind.PROFESSIONAL_TASK:
            self._validate_delivery_contract(
                effective_contract,
                project_config=project_config,
            )
        if project_config is not None:
            validate_work_session_execution_defaults(
                request.execution_defaults or current.execution_defaults,
                project_config=project_config,
                inventory=self.inventory(),
                model_store=self.model_config_store,
            )
        self.product_store.update_work_session(
            work_session_id,
            request,
            config_snapshot_id=config_snapshot_id,
        )
        return self.get_work_session_view(work_session_id)

    def project_read_model(self, project_id: str) -> ProjectReadModel:
        project, config = self.ensure_project(project_id)
        del project
        return build_project_read_model(
            project_id,
            config,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
        )

    def project_run_analytics(self, project_id: str) -> ProjectRunAnalyticsView:
        self.ensure_project(project_id)
        return build_project_run_analytics(
            project_id,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
        )

    def project_dossier_view(self, project_id: str) -> ProjectDossierView:
        _project, config = self.ensure_project(project_id)
        return build_project_dossier_view(
            project_id,
            config,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
        )

    def run_report_detail(
        self, project_id: str, run_id: str, *, language: str | None = None
    ) -> RunReportDetailView:
        self.ensure_project(project_id)
        return build_run_report_detail(
            project_id,
            run_id,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
            workspace_directory=self.workspace_directory,
            language=language,
        )

    def project_dossier_export(
        self,
        project_id: str,
        *,
        format: str = "markdown",
        language: str = "en-US",
    ) -> ReportExportView:
        return render_report_export(
            self.project_dossier_view(project_id),
            format=format,
            language=language,
        )

    def run_report_export(
        self,
        project_id: str,
        run_id: str,
        *,
        format: str = "markdown",
        language: str = "en-US",
    ) -> ReportExportView:
        return render_report_export(
            self.run_report_detail(project_id, run_id),
            format=format,
            language=language,
        )

    def project_tasks(
        self,
        project_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
        source_kind: str = "",
        status: str = "",
        task_type: str = "",
        continuity_mode: str = "",
        delivery_mode: str = "",
        work_session_id: str = "",
    ) -> ProjectTaskListResponse:
        self.ensure_project(project_id)
        tasks = build_project_run_briefs(
            project_id,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
        )
        tasks = tuple(
            item
            for item in tasks
            if (not source_kind or (item.source_kind or item.work_session_kind) == source_kind)
            and (not status or item.status == status)
            and (not task_type or item.task_type == task_type)
            and (not continuity_mode or item.continuity_mode == continuity_mode)
            and (not delivery_mode or item.delivery_mode == delivery_mode)
            and (not work_session_id or item.work_session_id == work_session_id)
        )
        total = len(tasks)
        start = max(0, int(offset))
        end = start + max(1, min(int(limit), 500))
        return ProjectTaskListResponse(
            project_id=project_id,
            tasks=tasks[start:end],
            total=total,
            offset=start,
            limit=max(1, min(int(limit), 500)),
        )

    def project_capability_results(
        self,
        project_id: str,
        *,
        run_id: str = "",
        result_kind: str = "",
        capability_id: str = "",
        asset_type: str = "",
        asset_value: str = "",
    ) -> tuple[Any, ...]:
        self.ensure_project(project_id)
        results = build_project_capability_results(
            project_id,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
            run_id=run_id,
        )
        kind = str(result_kind or "").strip()
        capability = str(capability_id or "").strip()
        normalized_asset_type = str(asset_type or "").strip().casefold()
        normalized_asset_value = str(asset_value or "").strip()
        if (
            not kind
            and not capability
            and not normalized_asset_type
            and not normalized_asset_value
        ):
            return results

        def matches_asset(item: Any) -> bool:
            if not normalized_asset_type and not normalized_asset_value:
                return True
            for entry in item.assets:
                if (
                    normalized_asset_type
                    and entry.asset_type.casefold() != normalized_asset_type
                ):
                    continue
                if normalized_asset_value and (
                    canonical_asset_key(entry.asset_type, entry.value)
                    != canonical_asset_key(entry.asset_type, normalized_asset_value)
                ):
                    continue
                return True
            return False

        return tuple(
            item
            for item in results
            if (not kind or item.result_kind == kind)
            and (not capability or item.capability_id == capability)
            and matches_asset(item)
        )

    def run_agent_tree(self, run_id: str) -> Any:
        return build_run_agent_tree(run_id, runtime_store=self.runtime_store)
