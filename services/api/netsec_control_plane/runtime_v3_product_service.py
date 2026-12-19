"""Application service for R2 project, WorkSession and read-model operations."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Mapping

from netsec_runtime_v3_contracts import ExecutionEnvironmentSpec

from .runtime_v3_environment import (
    load_runtime_v3_environment_profile,
    load_runtime_v3_environment_profiles,
)
from .runtime_v3_product_models import (
    ProjectConfigSnapshot,
    ProjectReadModel,
    ProjectResourcePolicyUpdateRequest,
    ProjectRunLaunchResponse,
    ProjectScopeExpansionRequest,
    ProjectTaskListResponse,
    ProjectView,
    ResourceSelectionMode,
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
    _project_runs,
    build_project_capability_results,
    build_project_read_model,
    build_project_run_briefs,
    build_run_agent_tree,
)
from .runtime_v3_resource_policy import (
    ResolvedRunResources,
    ResourceInventory,
    default_project_resource_policy,
    resolve_run_resources,
    validate_project_resource_policy,
)


class RuntimeV3ProductService:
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

    def _engagement(self, project_id: str) -> Any:
        try:
            return self.active_store.get_engagement(project_id)
        except Exception as exc:  # noqa: BLE001 - normalize missing project
            raise KeyError(f"unknown project: {project_id}") from exc

    def ensure_project(
        self,
        project_id: str,
    ) -> tuple[Any, ProjectConfigSnapshot]:
        engagement = self._engagement(project_id)
        config = self.product_store.ensure_project_config(
            project_id,
            engagement.scope_snapshot,
            default_policy_factory=lambda: default_project_resource_policy(
                self.inventory()
            ),
            actor_id="platform",
            reason="project configuration initialized",
        )
        return engagement, config

    def project_view(self, project_id: str) -> ProjectView:
        engagement, config = self.ensure_project(project_id)
        runs = _project_runs(project_id, self.runtime_store)
        return ProjectView(
            project_id=project_id,
            engagement_id=project_id,
            title=engagement.scope_snapshot.title,
            owner_user_id=engagement.owner_user_id,
            created_at=engagement.created_at,
            config_snapshot=config,
            work_session_count=len(
                self.product_store.list_work_sessions(project_id=project_id)
            ),
            run_count=len(runs),
        )

    def config_snapshots(
        self,
        project_id: str,
        *,
        limit: int = 100,
    ) -> tuple[ProjectConfigSnapshot, ...]:
        self.ensure_project(project_id)
        return self.product_store.list_config_snapshots(
            project_id, limit=limit
        )

    def update_resource_policy(
        self,
        project_id: str,
        request: ProjectResourcePolicyUpdateRequest,
    ) -> ProjectView:
        engagement, _ = self.ensure_project(project_id)
        validate_project_resource_policy(request.policy, self.inventory())
        self.product_store.append_config_snapshot(
            project_id,
            engagement.scope_snapshot,
            request.policy,
            actor_id=request.actor_id,
            reason=request.reason,
        )
        return self.project_view(project_id)

    def expand_project_scope(
        self,
        project_id: str,
        request: ProjectScopeExpansionRequest,
    ) -> ProjectView:
        engagement, _ = self.ensure_project(project_id)
        existing = set(engagement.scope_snapshot.allowed_roots)
        if set(request.roots) <= existing:
            return self.project_view(project_id)
        updated, _event = self.active_store.append_scope_roots(
            project_id,
            request.roots,
            actor_id=request.actor_id,
            reason=request.reason,
        )
        self.product_store.ensure_project_config(
            project_id,
            updated.scope_snapshot,
            default_policy_factory=lambda: default_project_resource_policy(
                self.inventory()
            ),
            actor_id=request.actor_id,
            reason=request.reason or "project scope expanded",
        )
        return self.project_view(project_id)

    def create_work_session(
        self,
        request: WorkSessionCreateRequest,
    ) -> WorkSessionView:
        if request.project_id:
            self.ensure_project(request.project_id)
        record = self.product_store.create_work_session(request)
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

        self.ensure_project(project_id)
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
            )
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
        if current.project_id:
            self.ensure_project(current.project_id)
        self.product_store.update_work_session(work_session_id, request)
        return self.get_work_session_view(work_session_id)

    def prepare_run_resources(
        self,
        project_id: str,
        *,
        requested_capability_packs: tuple[str, ...] = (),
        requested_environment_profile: str = "",
        direct_environment: ExecutionEnvironmentSpec | Mapping[str, Any] | None = None,
    ) -> tuple[Any, ProjectConfigSnapshot, ResolvedRunResources]:
        engagement, config = self.ensure_project(project_id)
        if direct_environment is not None and requested_environment_profile:
            raise ValueError("provide either environment or environment_profile, not both")
        environment_profile = requested_environment_profile
        if direct_environment is not None:
            direct_spec = (
                direct_environment
                if isinstance(direct_environment, ExecutionEnvironmentSpec)
                else ExecutionEnvironmentSpec.model_validate(direct_environment)
            )
            environment_profile = self._matching_profile_for_environment(
                config.resource_policy.environment_profiles,
                direct_spec,
            )
        resolved = resolve_run_resources(
            config.resource_policy,
            self.inventory(),
            requested_capability_packs=requested_capability_packs,
            requested_environment_profile=environment_profile,
        )
        return engagement, config, resolved

    def _matching_profile_for_environment(
        self,
        selection: Any,
        direct_spec: ExecutionEnvironmentSpec,
    ) -> str:
        inventory = self.inventory()
        if selection.mode is ResourceSelectionMode.NONE:
            raise ValueError("project resource policy enables no execution environment")
        if selection.mode is ResourceSelectionMode.ALL_INSTALLED:
            allowed = set(inventory.environment_profiles)
        else:
            allowed = set(selection.ids) & set(inventory.environment_profiles)
        installed = dict(load_runtime_v3_environment_profiles())
        target = direct_spec.model_dump(mode="json")
        for profile_id in sorted(allowed):
            candidate = installed.get(profile_id)
            if candidate is None:
                candidate = load_runtime_v3_environment_profile(profile_id)
            if candidate.model_dump(mode="json") == target:
                return profile_id
        raise ValueError(
            "direct execution environment must match an enabled project environment profile"
        )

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
        if not session.project_id:
            session = self.product_store.bind_work_session_project(
                work_session_id, project_id
            )
        self.ensure_project(project_id)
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
