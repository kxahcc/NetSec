"""Project lifecycle, immutable configuration and resource selection operations."""

from __future__ import annotations

from typing import Any, Mapping
from uuid import uuid4

from netsec_runtime_v3_contracts import ExecutionEnvironmentSpec

from netsec_execution_service import (
    load_runtime_v3_environment_profile,
    load_runtime_v3_environment_profiles,
)
from .runtime_v3_assessment_registry import validate_assessment_focus
from .runtime_v3_product_models import (
    ProjectConfigSnapshot,
    ProjectCreateRequest,
    ProjectQuotas,
    ProjectRecord,
    ProjectResourcePolicyUpdateRequest,
    ProjectResourceOptionSet,
    ProjectResourceOptions,
    ProjectScopeSnapshot,
    ProjectScopeExpansionRequest,
    ProjectUpdateRequest,
    ProjectView,
    ResourceSelectionMode,
)
from .runtime_v3_project_scope import (
    classify_scope_roots,
    normalize_scope_roots,
)
from .runtime_v3_project_runtime_views import _as_datetime, _project_runs
from .runtime_v3_resource_inventory import (
    default_project_resource_policy,
    validate_project_resource_policy,
)
from .runtime_v3_run_resource_resolution import (
    ResolvedRunResources,
    resolve_run_resources,
)


class RuntimeV3ProjectOperationsMixin:
    """Project-facing operations shared by the product application service."""

    def _project_record(self, project_id: str) -> ProjectRecord:
        try:
            return self.product_store.get_project(project_id)
        except Exception as exc:  # noqa: BLE001 - normalize missing project
            raise KeyError(f"unknown project: {project_id}") from exc

    def ensure_project(
        self,
        project_id: str,
    ) -> tuple[Any, ProjectConfigSnapshot]:
        project = self._project_record(project_id)
        config = self.product_store.ensure_project_config(
            project_id,
            project.scope_snapshot,
            default_policy_factory=lambda: default_project_resource_policy(
                self.inventory()
            ),
            actor_id="platform",
            reason="project configuration initialized",
        )
        return project, config

    def project_view(self, project_id: str) -> ProjectView:
        project, config = self.ensure_project(project_id)
        runs = _project_runs(project_id, self.runtime_store)
        latest_run = (
            max(runs, key=lambda item: str(item[2].get("updated_at") or ""))
            if runs
            else None
        )
        return ProjectView(
            project_id=project_id,
            title=project.scope_snapshot.title,
            owner_user_id=project.owner_user_id,
            created_at=project.created_at,
            config_snapshot=config,
            work_session_count=len(
                self.product_store.list_work_sessions(project_id=project_id)
            ),
            run_count=len(runs),
            last_run_status=str(latest_run[2].get("status") or "") if latest_run else "",
            last_run_at=(
                _as_datetime(latest_run[2].get("updated_at"))
                if latest_run
                else None
            ),
        )

    def create_project(
        self,
        request: ProjectCreateRequest,
        *,
        owner_user_id: str | None = None,
    ) -> ProjectView:
        root_domains, root_urls, cidrs, asns = classify_scope_roots(
            request.targets
        )
        allowed_roots = tuple(
            sorted({*root_domains, *root_urls, *cidrs, *asns})
        )
        if not allowed_roots:
            raise ValueError("project requires at least one authorized target")
        assessment_focus = validate_assessment_focus(
            request.assessment_focus
        )
        project_id = request.project_id.strip() or f"proj_{uuid4().hex}"
        scope_snapshot = ProjectScopeSnapshot(
            snapshot_id=f"scope_{uuid4().hex}",
            project_id=project_id,
            title=request.title,
            allowed_roots=allowed_roots,
            risk_mode=request.risk_mode,
            default_target_context=request.default_target_context,
            default_continuity_mode=request.default_continuity_mode,
            quotas=request.quotas or ProjectQuotas(),
            roe_notes=request.roe_notes,
            objectives=request.objectives,
        )
        try:
            self.product_store.create_project(
                project_id,
                scope_snapshot,
                owner_user_id=owner_user_id,
                resource_policy=default_project_resource_policy(self.inventory()),
                assessment_focus=assessment_focus,
            )
        except ValueError as exc:
            message = str(exc)
            if "already exists" in message:
                raise ValueError("project already exists") from exc
            raise ValueError(message) from exc
        return self.project_view(project_id)

    def list_projects(
        self,
        *,
        owner_user_id: str | None = None,
    ) -> tuple[ProjectView, ...]:
        return tuple(
            self.project_view(record.project_id)
            for record in self.product_store.list_projects(
                owner_user_id=owner_user_id
            )
        )

    def update_project(
        self,
        project_id: str,
        request: ProjectUpdateRequest,
        *,
        actor_id: str = "operator",
    ) -> ProjectView:
        project, config = self.ensure_project(project_id)
        scope = project.scope_snapshot
        added_roots = (
            normalize_scope_roots(request.new_roots)
            if request.new_roots
            else ()
        )
        allowed_roots = tuple(sorted({*scope.allowed_roots, *added_roots}))
        title = request.title if request.title is not None else scope.title
        risk_mode = (
            request.risk_mode if request.risk_mode is not None else scope.risk_mode
        )
        default_target_context = (
            request.default_target_context
            if request.default_target_context is not None
            else scope.default_target_context
        )
        default_continuity_mode = (
            request.default_continuity_mode
            if request.default_continuity_mode is not None
            else scope.default_continuity_mode
        )
        quotas = request.quotas if request.quotas is not None else scope.quotas
        roe_notes = request.roe_notes if request.roe_notes is not None else scope.roe_notes
        objectives = request.objectives if request.objectives is not None else scope.objectives
        effective_focus = (
            config.assessment_focus
            if request.assessment_focus is None
            else validate_assessment_focus(request.assessment_focus)
        )
        scope_changed = not (
            title == scope.title
            and risk_mode == scope.risk_mode
            and default_target_context == scope.default_target_context
            and default_continuity_mode == scope.default_continuity_mode
            and quotas == scope.quotas
            and roe_notes == scope.roe_notes
            and objectives == scope.objectives
            and allowed_roots == scope.allowed_roots
        )
        focus_changed = effective_focus != config.assessment_focus
        if not scope_changed and not focus_changed:
            return self.project_view(project_id)
        reason = request.reason or "project authorization updated"
        if not scope_changed:
            self.product_store.append_config_snapshot(
                project_id,
                scope,
                config.resource_policy,
                assessment_focus=effective_focus,
                actor_id=actor_id,
                reason=reason,
            )
            return self.project_view(project_id)
        updated_scope = ProjectScopeSnapshot(
            snapshot_id=f"scope_{uuid4().hex}",
            project_id=project_id,
            title=title,
            allowed_roots=allowed_roots,
            denied_patterns=scope.denied_patterns,
            risk_mode=risk_mode,
            default_target_context=default_target_context,
            default_continuity_mode=default_continuity_mode,
            quotas=quotas,
            roe_notes=roe_notes,
            objectives=objectives,
        )
        self.product_store.save_project_authorization(
            project_id,
            updated_scope,
            assessment_focus=effective_focus,
            actor_id=actor_id,
            reason=reason,
        )
        return self.project_view(project_id)

    def config_snapshots(
        self,
        project_id: str,
        *,
        limit: int = 100,
    ) -> tuple[ProjectConfigSnapshot, ...]:
        self.ensure_project(project_id)
        return self.product_store.list_config_snapshots(
            project_id,
            limit=limit,
        )

    def resource_options(self, project_id: str) -> ProjectResourceOptions:
        _project, config = self.ensure_project(project_id)
        inventory = self.inventory()
        return ProjectResourceOptions(
            project_id=project_id,
            policy=config.resource_policy,
            options=ProjectResourceOptionSet(
                capability_packs=inventory.capability_packs,
                environment_profiles=inventory.environment_profiles,
                skills=inventory.skills,
                mcp_connectors=inventory.mcp_connectors,
                knowledge_collections=inventory.knowledge_collections,
            ),
            default_capability_packs=inventory.default_capability_packs,
            default_environment_profile=inventory.default_environment_profile,
        )

    def update_resource_policy(
        self,
        project_id: str,
        request: ProjectResourcePolicyUpdateRequest,
    ) -> ProjectView:
        project, _config = self.ensure_project(project_id)
        validate_project_resource_policy(request.policy, self.inventory())
        self.product_store.append_config_snapshot(
            project_id,
            project.scope_snapshot,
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
        roots = normalize_scope_roots(request.roots)
        if not roots:
            raise ValueError(
                "scope expansion requires at least one canonical target"
            )
        project, _config = self.ensure_project(project_id)
        scope = project.scope_snapshot
        existing = set(scope.allowed_roots)
        if set(roots) <= existing:
            return self.project_view(project_id)
        updated_scope = ProjectScopeSnapshot(
            snapshot_id=f"scope_{uuid4().hex}",
            project_id=project_id,
            title=scope.title,
            allowed_roots=tuple(sorted({*existing, *roots})),
            denied_patterns=scope.denied_patterns,
            risk_mode=scope.risk_mode,
            default_target_context=scope.default_target_context,
            default_continuity_mode=scope.default_continuity_mode,
            quotas=scope.quotas,
            roe_notes=scope.roe_notes,
            objectives=scope.objectives,
        )
        self.product_store.save_project_authorization(
            project_id,
            updated_scope,
            actor_id=request.actor_id,
            reason=request.reason or "project scope expanded",
        )
        return self.project_view(project_id)

    def prepare_run_resources(
        self,
        project_id: str,
        *,
        requested_capability_packs: tuple[str, ...] = (),
        requested_environment_profile: str = "",
        direct_environment: ExecutionEnvironmentSpec | Mapping[str, Any] | None = None,
    ) -> tuple[Any, ProjectConfigSnapshot, ResolvedRunResources]:
        project, config = self.ensure_project(project_id)
        if direct_environment is not None and requested_environment_profile:
            raise ValueError(
                "provide either environment or environment_profile, not both"
            )
        environment_profile = requested_environment_profile
        if direct_environment is not None:
            direct_spec = (
                direct_environment
                if isinstance(direct_environment, ExecutionEnvironmentSpec)
                else ExecutionEnvironmentSpec.model_validate(
                    direct_environment
                )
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
        return project, config, resolved

    def _matching_profile_for_environment(
        self,
        selection: Any,
        direct_spec: ExecutionEnvironmentSpec,
    ) -> str:
        inventory = self.inventory()
        if selection.mode is ResourceSelectionMode.NONE:
            raise ValueError(
                "project resource policy enables no execution environment"
            )
        if selection.mode is ResourceSelectionMode.ALL_INSTALLED:
            allowed = set(inventory.environment_profiles)
        else:
            allowed = set(selection.ids) & set(
                inventory.environment_profiles
            )
        installed = dict(load_runtime_v3_environment_profiles())
        target = direct_spec.model_dump(mode="json")
        for profile_id in sorted(allowed):
            candidate = installed.get(profile_id)
            if candidate is None:
                candidate = load_runtime_v3_environment_profile(profile_id)
            if candidate.model_dump(mode="json") == target:
                return profile_id
        raise ValueError(
            "direct execution environment must match an enabled project "
            "environment profile"
        )
