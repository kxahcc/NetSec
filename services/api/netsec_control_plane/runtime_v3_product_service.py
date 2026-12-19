"""Application service for R2 project, WorkSession and read-model operations."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .runtime_v3_product_models import (
    ProjectReadModel,
    ProjectRunLaunchResponse,
    ProjectTaskListResponse,
    WorkSessionCreateRequest,
    WorkSessionKind,
    WorkSessionListResponse,
    WorkSessionRecord,
    WorkSessionRunCreateRequest,
    WorkSessionUpdateRequest,
    WorkSessionView,
)
from .runtime_v3_product_store import RuntimeV3ProductStore
from .runtime_v3_project_read_model import (
    build_project_capability_results,
    build_project_read_model,
    build_project_run_briefs,
    build_run_agent_tree,
)
from .runtime_v3_project_operations import RuntimeV3ProjectOperationsMixin
from .runtime_v3_resource_policy import ResourceInventory


class RuntimeV3ProductService(RuntimeV3ProjectOperationsMixin):
    """Own R2 product metadata while leaving Runtime V3 event truth untouched."""

    def __init__(
        self,
        *,
        active_store: Any,
        runtime_store: Any,
        product_store: RuntimeV3ProductStore,
        model_catalog_provider: Callable[[], Any],
        inventory_provider: Callable[[], ResourceInventory] | None = None,
    ) -> None:
        self.active_store = active_store
        self.runtime_store = runtime_store
        self.product_store = product_store
        self.model_catalog_provider = model_catalog_provider
        self._inventory_provider = inventory_provider
        self._start_run: Callable[..., dict[str, Any]] | None = None

    def attach_start_run(
        self,
        start_run: Callable[..., dict[str, Any]],
    ) -> None:
        self._start_run = start_run

    def inventory(self) -> ResourceInventory:
        if self._inventory_provider is not None:
            return self._inventory_provider()
        return ResourceInventory.from_catalog(self.model_catalog_provider())

    def create_work_session(
        self,
        request: WorkSessionCreateRequest,
    ) -> WorkSessionView:
        config_snapshot_id = ""
        if request.project_id:
            _engagement, config = self.ensure_project(request.project_id)
            config_snapshot_id = config.config_snapshot_id
        record = self.product_store.create_work_session(
            request,
            config_snapshot_id=config_snapshot_id,
        )
        return self.get_work_session_view(record.work_session_id)

    def ensure_agent_chat_session(
        self,
        *,
        project_id: str,
        title: str,
        objective: str,
        created_by: str,
        conversation_id: str = "",
        mission_id: str = "",
    ) -> WorkSessionRecord:
        """Reuse the Agent Chat session for a legacy conversation identity."""

        _engagement, config = self.ensure_project(project_id)
        if conversation_id:
            for existing in self.product_store.list_work_sessions(
                project_id=project_id,
                kind=WorkSessionKind.AGENT_CHAT,
            ):
                if str(existing.metadata.get("legacy_conversation_id") or "") == conversation_id:
                    return existing
        return self.product_store.create_work_session(
            WorkSessionCreateRequest(
                project_id=project_id,
                kind=WorkSessionKind.AGENT_CHAT,
                title=title,
                objective=objective,
                created_by=created_by,
                metadata={
                    "legacy_conversation_id": conversation_id,
                    "legacy_mission_id": mission_id,
                },
            ),
            config_snapshot_id=config.config_snapshot_id,
        )

    def list_work_sessions(
        self,
        *,
        project_id: str | None = None,
        kind: WorkSessionKind | None = None,
    ) -> WorkSessionListResponse:
        if project_id is not None:
            self.ensure_project(project_id)
        return WorkSessionListResponse(
            work_sessions=self.product_store.list_work_sessions(
                project_id=project_id,
                kind=kind,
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
        return WorkSessionView(session=session, versions=versions, runs=runs)

    def update_work_session(
        self,
        work_session_id: str,
        request: WorkSessionUpdateRequest,
    ) -> WorkSessionView:
        current = self.product_store.get_work_session(work_session_id)
        config_snapshot_id = ""
        if current.project_id:
            _engagement, config = self.ensure_project(current.project_id)
            config_snapshot_id = config.config_snapshot_id
        self.product_store.update_work_session(
            work_session_id,
            request,
            config_snapshot_id=config_snapshot_id,
        )
        return self.get_work_session_view(work_session_id)

    def start_work_session_run(
        self,
        work_session_id: str,
        request: WorkSessionRunCreateRequest,
    ) -> ProjectRunLaunchResponse:
        if self._start_run is None:
            raise RuntimeError("runtime v3 run starter is not attached")
        session = self.product_store.get_work_session(work_session_id)
        project_id = session.project_id or request.project_id.strip()
        if not project_id:
            raise ValueError("agent_chat run requires a confirmed project_id")
        if session.project_id and request.project_id and request.project_id != session.project_id:
            raise ValueError("work session belongs to a different project")
        _engagement, config = self.ensure_project(project_id)
        if not session.project_id:
            session = self.product_store.bind_work_session_project(
                work_session_id,
                project_id,
                config_snapshot_id=config.config_snapshot_id,
                actor_id=request.actor_id,
            )
        contract = session.delivery_contract
        contract_meta = dict(contract.metadata) if contract is not None else {}
        if session.kind is WorkSessionKind.PROFESSIONAL_TASK:
            if request.objective.strip() and request.objective.strip() != session.objective.strip():
                raise ValueError(
                    "professional_task objective is versioned; update the work session instead"
                )
            objective = session.objective.strip()
        else:
            objective = request.objective.strip() or session.objective.strip()
        if not objective:
            raise ValueError("work session run requires an objective")
        task_type = request.task_type.strip() or str(
            (contract.task_type if contract is not None else "")
            or contract_meta.get("task_type")
            or "general"
        )
        capability_packs = request.capability_packs
        environment_profile = request.environment_profile
        preset_id = request.preset_id
        target_context = request.target_context
        continuity_mode = request.continuity_mode
        adapter_id = request.adapter_id
        if contract is not None:
            capability_packs = capability_packs or contract.capability_packs
            environment_profile = environment_profile or contract.environment_profile
            preset_id = preset_id or contract.preset_id
            target_context = target_context or contract.target_context
            continuity_mode = continuity_mode or contract.continuity_mode
            adapter_id = adapter_id or contract.adapter_id
        title = request.title.strip() or session.title or objective[:120]
        metadata = {
            **contract_meta,
            **dict(request.metadata),
            "task_package": (
                contract.task_package
                if contract is not None and contract.task_package
                else str(request.metadata.get("task_package") or "")
            ),
        }
        launched = self._start_run(
            engagement_id=project_id,
            objective=objective,
            target=request.target,
            task_type=task_type,
            scope_targets=(),
            resource_scope_targets=request.resource_scope_targets,
            capability_packs=tuple(capability_packs or ()),
            environment_profile=environment_profile or "",
            adapter_id=adapter_id or "",
            agent_profile_id=request.agent_profile_id,
            agent_role=request.agent_role,
            preset_id=preset_id or "",
            target_context=target_context or "lab",
            continuity_mode=continuity_mode or "single_run",
            mission_id="",
            conversation_id="",
            actor_id=request.actor_id,
            title=title,
            asset_ids=request.asset_ids,
            metadata=metadata,
            work_session_id=work_session_id,
            work_session_version=session.current_version,
            source_kind=session.kind.value,
            delivery_contract=(
                contract.model_dump(mode="json") if contract is not None else None
            ),
        )
        return ProjectRunLaunchResponse(
            project_id=project_id,
            work_session_id=work_session_id,
            work_session_version=session.current_version,
            config_snapshot_id=str(launched["config_snapshot_id"]),
            run_id=str(launched["run_id"]),
            operation_id=str(launched.get("operation_id") or ""),
            task_id=str(launched["task_id"]),
            capability_packs=tuple(launched.get("capability_packs") or ()),
            environment_profile=str(launched.get("environment_profile") or ""),
        )

    def project_read_model(self, project_id: str) -> ProjectReadModel:
        engagement, config = self.ensure_project(project_id)
        del engagement
        return build_project_read_model(
            project_id,
            config,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
        )

    def project_tasks(
        self,
        project_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
    ) -> ProjectTaskListResponse:
        self.ensure_project(project_id)
        tasks = build_project_run_briefs(
            project_id,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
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
    ) -> tuple[Any, ...]:
        self.ensure_project(project_id)
        return build_project_capability_results(
            project_id,
            runtime_store=self.runtime_store,
            product_store=self.product_store,
            run_id=run_id,
        )

    def run_agent_tree(self, run_id: str) -> Any:
        return build_run_agent_tree(run_id, runtime_store=self.runtime_store)
