"""Project lifecycle, immutable configuration and resource selection operations."""

from __future__ import annotations

from typing import Any, Mapping
from uuid import uuid4

from netsec_v2_contracts import ContractViolation, LayeredQuotas
from netsec_runtime_v3_contracts import ExecutionEnvironmentSpec

from .engagements import (
    EngagementCreateRequest,
    classify_scope_roots,
    normalize_scope_roots,
)
from .runtime_v3_environment import (
    load_runtime_v3_environment_profile,
    load_runtime_v3_environment_profiles,
)
from .runtime_v3_product_models import (
    ProjectConfigSnapshot,
    ProjectCreateRequest,
    ProjectResourcePolicyUpdateRequest,
    ProjectResourceOptionSet,
    ProjectResourceOptions,
    ProjectScopeExpansionRequest,
    ProjectUpdateRequest,
    ProjectView,
    ResourceSelectionMode,
)
from .runtime_v3_project_runtime_views import _as_datetime, _project_runs
from .runtime_v3_resource_policy import (
    ResolvedRunResources,
    default_project_resource_policy,
    resolve_run_resources,
    validate_project_resource_policy,
)


class RuntimeV3ProjectOperationsMixin:
    """Project-facing operations shared by the product application service."""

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
        latest_run = (
            max(runs, key=lambda item: str(item[2].get("updated_at") or ""))
            if runs
            else None
        )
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
        if not any((root_domains, root_urls, cidrs, asns)):
            raise ValueError("project requires at least one authorized target")
        project_id = request.project_id.strip() or f"eng_{uuid4().hex}"
        engagement_request = EngagementCreateRequest(
            engagement_id=project_id,
            title=request.title,
            root_domains=root_domains,
            root_urls=root_urls,
            cidrs=cidrs,
            asns=asns,
            risk_mode=request.risk_mode,
            quotas=request.quotas or LayeredQuotas(),
            roe_notes=request.roe_notes,
            objectives=request.objectives,
        )
        try:
            self.active_store.create_engagement(
                engagement_request,
                owner_user_id=owner_user_id,
            )
        except ContractViolation as exc:
            message = str(exc)
            if "already exists" in message:
                raise ValueError("project already exists") from exc
            raise ValueError(message) from exc
        self.ensure_project(project_id)
        return self.project_view(project_id)

    def update_project(
        self,
        project_id: str,
        request: ProjectUpdateRequest,
        *,
        actor_id: str = "operator",
    ) -> ProjectView:
        self.ensure_project(project_id)
        new_roots = normalize_scope_roots(request.new_roots)
        updated, event = self.active_store.update_engagement_authorization(
            project_id,
            title=request.title,
            risk_mode=request.risk_mode,
            quotas=request.quotas,
            roe_notes=request.roe_notes,
            objectives=request.objectives,
            add_roots=new_roots,
            actor_id=actor_id,
            reason=request.reason,
        )
        if event is None:
            return self.project_view(project_id)
        self.product_store.ensure_project_config(
            project_id,
            updated.scope_snapshot,
            default_policy_factory=lambda: default_project_resource_policy(
                self.inventory()
            ),
            actor_id=actor_id,
            reason=request.reason or "project authorization updated",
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
        _engagement, config = self.ensure_project(project_id)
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
        roots = normalize_scope_roots(request.roots)
        if not roots:
            raise ValueError(
                "scope expansion requires at least one canonical target"
            )
        engagement, _ = self.ensure_project(project_id)
        existing = set(engagement.scope_snapshot.allowed_roots)
        if set(roots) <= existing:
            return self.project_view(project_id)
        updated, _event = self.active_store.append_scope_roots(
            project_id,
            roots,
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
        return engagement, config, resolved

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
