"""Compose Runtime V3 execution and project product routes."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from fastapi import HTTPException, Request

from netsec_runtime_v3_contracts import AdapterTargetMode, TargetLifecycleMode
from netsec_execution_service import (
    environment_profile_name_for_id,
    load_runtime_v3_environment_profile,
)

from agent.kernel.deliverables import task_requires_user_reports

from .control_plane_errors import ControlPlaneContractError
from .runtime_v3_product_scope import authorize_product_scope
from .runtime_v3_project_scope import normalize_task_resource_scope_targets
from .route_runtime_v3 import register_runtime_v3_routes


logger = logging.getLogger(__name__)


def _installed_skill_ids(skill_registry: Any | None) -> tuple[str, ...]:
    list_skills = getattr(skill_registry, "list_skills", None)
    if not callable(list_skills):
        return ()
    try:
        records = list_skills()
    except Exception:  # noqa: BLE001 - optional global catalog
        return ()
    return tuple(
        sorted(
            {
                str(getattr(record, "name", "") or "").strip()
                for record in records
                if str(getattr(record, "name", "") or "").strip()
            }
        )
    )


def _installed_mcp_ids(mcp_config_store: Any | None) -> tuple[str, ...]:
    response = getattr(mcp_config_store, "response", None)
    if not callable(response):
        return ()
    try:
        connectors = getattr(response(), "connectors", ()) or ()
    except Exception:  # noqa: BLE001 - optional external catalog
        return ()
    return tuple(
        sorted(
            {
                str(getattr(item, "server_id", "") or "").strip()
                for item in connectors
                if bool(getattr(item, "enabled", False))
                and str(getattr(item, "approval_status", "")).casefold()
                == "approved"
                and str(getattr(item, "server_id", "") or "").strip()
            }
        )
    )


def _installed_knowledge_ids(knowledge_catalog_store: Any | None) -> tuple[str, ...]:
    list_catalog = getattr(knowledge_catalog_store, "list_catalog", None)
    if not callable(list_catalog):
        return ()
    try:
        entries = list_catalog()
    except Exception:  # noqa: BLE001 - optional global catalog
        return ()
    ids: set[str] = set()
    for entry in entries:
        source = getattr(entry, "source", None)
        value = str(
            getattr(source, "source_id", "")
            or getattr(entry, "source_id", "")
            or getattr(entry, "id", "")
            or ""
        ).strip()
        if value:
            ids.add(value)
    return tuple(sorted(ids))


def _installed_resource_inventory(
    *,
    manager: Any,
    skill_registry: Any | None,
    mcp_config_store: Any,
    knowledge_catalog_store: Any | None,
) -> Any:
    from netsec_execution_service import load_runtime_v3_environment_profiles
    from .runtime_v3_resource_inventory import ResourceInventory

    profiles = dict(load_runtime_v3_environment_profiles())
    environment_allowed_packs = {
        name: tuple(
            str(item)
            for item in (spec.limits.get("allowed_packs") or ())
            if str(item)
        )
        for name, spec in profiles.items()
        if "allowed_packs" in spec.limits
    }
    return ResourceInventory.from_catalog(
        manager.catalog(),
        skills=_installed_skill_ids(skill_registry),
        mcp_connectors=_installed_mcp_ids(mcp_config_store),
        knowledge_collections=_installed_knowledge_ids(
            knowledge_catalog_store
        ),
        environment_allowed_packs=environment_allowed_packs,
    )


@dataclass(frozen=True)
class RuntimeV3ProductSurface:
    manager: Any
    product_service: Any
    start_runtime_v3_run: Callable[..., dict[str, Any]]
    trigger_service: Any
    runtime_policy_service: Any = None
    notification_service: Any = None


def install_runtime_v3_product_surface(
    app: Any,
    *,
    active_settings: Any,
    model_config_store: Any,
    mcp_config_store: Any,
    skill_registry: Any | None = None,
    knowledge_catalog_store: Any | None = None,
    owner_resolver: Callable[[Request], tuple[str | None, bool]],
    product_store: Any | None = None,
    ephemeral_target_manager: Any | None = None,
    secret_store: Any | None = None,
) -> RuntimeV3ProductSurface:
    store_holder: dict[str, Any] = {}
    service_holder: dict[str, Any] = {}
    manager: Any = None

    def authorize_project(http_request: Request, project_id: str) -> None:
        service = service_holder.get("service")
        if service is None:
            raise HTTPException(status_code=503, detail="project service unavailable")
        owner, is_admin = owner_resolver(http_request)
        try:
            project = service.product_store.get_project(project_id)
        except (KeyError, ValueError):
            raise HTTPException(status_code=404, detail="resource not found") from None
        if not is_admin and project.owner_user_id != owner:
            raise HTTPException(status_code=404, detail="resource not found")

    def authorize_access(http_request: Request, run_id: str) -> None:
        runtime_store = store_holder.get("store")
        if runtime_store is None:
            raise HTTPException(status_code=503, detail="Runtime V3 store unavailable")
        try:
            task = runtime_store.task(run_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="runtime v3 run not found") from None
        project_id = str(
            task.metadata.get("project_id")
            or ""
        )
        if not project_id:
            raise HTTPException(status_code=404, detail="runtime v3 run is not project-scoped")
        authorize_project(http_request, project_id)

    def can_list(http_request: Request, run_id: str) -> bool:
        try:
            authorize_access(http_request, run_id)
        except HTTPException:
            return False
        return True

    def can_list_in_scope(
        http_request: Request,
        run_id: str,
        project_id: str | None,
    ) -> bool:
        if not can_list(http_request, run_id):
            return False
        if not project_id:
            return True
        runtime_store = store_holder.get("store")
        if runtime_store is None:
            return False
        try:
            task = runtime_store.task(run_id)
        except (KeyError, ValueError):
            return False
        return str(
            task.metadata.get("project_id")
            or ""
        ) == project_id

    def list_authorized_projects(http_request: Request) -> tuple[str, ...]:
        service = service_holder.get("service")
        if service is None:
            return ()
        owner, is_admin = owner_resolver(http_request)
        records = service.product_store.list_projects(
            owner_user_id=None if is_admin else owner
        )
        return tuple(record.project_id for record in records)

    def authorize_work_session(http_request: Request, session: Any) -> None:
        project_id = str(getattr(session, "project_id", "") or "")
        if project_id:
            authorize_project(http_request, project_id)
            return
        owner, is_admin = owner_resolver(http_request)
        if not is_admin and owner and str(getattr(session, "created_by", "")) != owner:
            raise HTTPException(status_code=404, detail="resource not found")

    def request_actor(http_request: Request) -> str:
        owner, _is_admin = owner_resolver(http_request)
        return str(owner) if owner else "operator"

    def request_owner_id(http_request: Request) -> str | None:
        owner, _is_admin = owner_resolver(http_request)
        return owner

    def authorized_scope(
        *,
        project: Any,
        requested_targets: tuple[str, ...],
    ) -> tuple[str, tuple[str, ...]]:
        return authorize_product_scope(
            scope_snapshot=project.scope_snapshot,
            requested_targets=requested_targets,
        )

    def start_runtime_v3_run(
        *,
        project_id: str,
        objective: str,
        response_language: str = "auto",
        target: str,
        task_type: str,
        scope_targets: tuple[str, ...],
        resource_scope_targets: tuple[str, ...],
        capability_packs: tuple[str, ...] = (),
        environment: Any | None = None,
        environment_profile: str = "",
        adapter_id: str = "",
        agent_profile_id: str = "",
        agent_role: str = "",
        preset_id: str = "",
        target_context: str = "lab",
        continuity_mode: str = "single_run",
        operation_policy: Any | None = None,
        actor_id: str = "operator",
        title: str = "",
        metadata: dict[str, Any] | None = None,
        work_session_id: str = "",
        work_session_version: int = 0,
        source_kind: str = "",
        delivery_contract: Mapping[str, Any] | None = None,
        max_steps: int = 96,
        model_route: Any | None = None,
        reasoning_effort: str = "",
        memory_policy: Any | None = None,
        session_execution_defaults: Any | None = None,
        max_cost_usd: float | None = None,
        max_uncached_tokens: int | None = None,
        max_tool_calls: int | None = None,
    ) -> dict[str, Any]:
        from .runtime_v3_execution import RuntimeV3RunRequest
        from .runtime_v3_task_admission import adapter_spec_for_id
        from agent.runtime import SustainedOperationPolicy

        service = service_holder.get("service")
        if service is None:
            raise HTTPException(status_code=503, detail="project service unavailable")
        if task_type in {"ctf", "benchmark"} and not adapter_id:
            raise ControlPlaneContractError(
                f"{task_type} execution requires an explicit adapter and evaluator"
            )
        if operation_policy is not None and continuity_mode != "sustained":
            raise ControlPlaneContractError(
                "operation_policy requires continuity_mode=sustained"
            )
        frozen_operation_policy = (
            SustainedOperationPolicy.model_validate(operation_policy)
            if operation_policy is not None
            else None
        )
        adapter_spec = None
        adapter_record = None
        if adapter_id:
            try:
                adapter_spec, adapter_record = adapter_spec_for_id(
                    manager,
                    adapter_id,
                )
            except ValueError as exc:
                raise ControlPlaneContractError(str(exc)) from exc
        if adapter_record is not None and adapter_record.manifest is not None:
            objective = objective or adapter_record.manifest.objective
        if (
            adapter_spec is not None
            and adapter_spec.target_lifecycle is TargetLifecycleMode.EPHEMERAL
            and adapter_spec.environment_id
        ):
            required_profile = environment_profile_name_for_id(
                adapter_spec.environment_id
            )
            requested_profile = str(environment_profile or "").strip()
            if environment is not None:
                if isinstance(environment, Mapping):
                    direct_environment_id = str(
                        environment.get("environment_id") or ""
                    )
                else:
                    direct_environment_id = str(
                        getattr(environment, "environment_id", "") or ""
                    )
                if direct_environment_id != adapter_spec.environment_id:
                    raise ControlPlaneContractError(
                        "adapter requires execution environment "
                        f"{adapter_spec.environment_id!r}"
                    )
            elif requested_profile and requested_profile != required_profile:
                raise ControlPlaneContractError(
                    f"adapter {adapter_id!r} requires environment profile "
                    f"{required_profile!r}"
                )
            elif not requested_profile:
                environment_profile = required_profile
        project, config, resolved_resources = service.prepare_run_resources(
            project_id,
            requested_capability_packs=tuple(
                capability_packs
                or (adapter_spec.capability_packs if adapter_spec is not None else ())
            ),
            requested_environment_profile=environment_profile,
            direct_environment=environment,
        )
        environment = None
        environment_profile = resolved_resources.environment_profile
        capability_packs = resolved_resources.capability_packs
        resolved_model = service.resolve_run_model(
            project_id,
            requested_model_route=model_route,
            requested_reasoning_effort=reasoning_effort,
            session_defaults=session_execution_defaults,
            requested_max_cost_usd=max_cost_usd,
            requested_max_uncached_tokens=max_uncached_tokens,
            requested_max_tool_calls=max_tool_calls,
        )
        resolved_memory = service.resolve_run_memory(
            project_id,
            session_defaults=session_execution_defaults,
            requested=memory_policy,
        )
        model_route = resolved_model.model_route
        reasoning_effort = resolved_model.reasoning_effort
        requested_target = str(target or "").strip()
        requested_scope_targets = tuple(
            str(item).strip() for item in (scope_targets or ()) if str(item).strip()
        )
        if (
            adapter_spec is not None
            and adapter_spec.target_lifecycle is TargetLifecycleMode.EPHEMERAL
        ):
            if requested_target or requested_scope_targets:
                raise ControlPlaneContractError(
                    "ephemeral adapter target is provisioned by the platform and "
                    "does not accept caller target or scope values"
                )
            target, scope_targets = "", ()
        elif adapter_spec is not None and adapter_spec.target_mode is AdapterTargetMode.NONE:
            if requested_target or requested_scope_targets:
                raise ControlPlaneContractError(
                    f"workspace-only adapter {adapter_id!r} does not accept a target"
                )
            target, scope_targets = "", ()
        elif adapter_spec is not None and adapter_spec.target_mode is AdapterTargetMode.FIXED:
            declared_target = adapter_spec.target.strip()
            if requested_target and requested_target.rstrip("/") != declared_target.rstrip("/"):
                raise ControlPlaneContractError(
                    "request target does not match adapter target"
                )
            target, scope_targets = authorized_scope(
                project=project,
                requested_targets=(
                    declared_target,
                    *requested_scope_targets,
                ),
            )
        elif adapter_spec is not None and adapter_spec.target_mode is AdapterTargetMode.DYNAMIC:
            target, scope_targets = authorized_scope(
                project=project,
                requested_targets=requested_scope_targets
                or ((requested_target,) if requested_target else ()),
            )
        else:
            target, scope_targets = authorized_scope(
                project=project,
                requested_targets=requested_scope_targets
                or ((requested_target,) if requested_target else ()),
            )
        try:
            resource_scope_targets = normalize_task_resource_scope_targets(
                project.scope_snapshot.allowed_roots,
                resource_scope_targets,
            )
        except ValueError as exc:
            raise ControlPlaneContractError(str(exc)) from exc
        live_policy = None
        if target_context == "live":
            from .runtime_v3_live_policy import live_context_policy_from_project

            live_policy = live_context_policy_from_project(project)
        operation_id = (
            f"operation-{uuid4().hex}"
            if continuity_mode == "sustained"
            else ""
        )
        run_id = (
            f"{operation_id}-run-001"
            if operation_id
            else manager.new_run_id()
        )
        task_package = str(
            (metadata or {}).get("task_package")
            or (delivery_contract or {}).get("task_package")
            or ""
        )
        if adapter_record is not None:
            task_package = adapter_record.package_name
        run_request = RuntimeV3RunRequest(
            project_id=project_id,
            objective=objective,
            response_language=response_language,
            target=target,
            task_type=task_type,
            scope_targets=scope_targets,
            resource_scope_targets=resource_scope_targets,
            capability_packs=capability_packs,
            agent_profile_id=agent_profile_id,
            agent_role=agent_role,
            preset_id=preset_id,
            target_context=target_context,
            continuity_mode=continuity_mode,
            live_context_policy=live_policy,
            adapter_id=adapter_id,
            environment=environment,
            environment_profile=environment_profile,
            metadata={
                **(metadata or {}),
                "project_id": project_id,
                "work_session_id": work_session_id,
                "work_session_version": int(work_session_version or 0),
                "source_kind": source_kind,
                "require_user_reports": task_requires_user_reports(
                    task_type,
                    source_kind=source_kind,
                ),
                "config_snapshot_id": config.config_snapshot_id,
                "policy_sha256": config.policy_sha256,
                "project_resource_policy": config.resource_policy.model_dump(
                    mode="json"
                ),
                "project_model_policy": config.model_policy.model_dump(
                    mode="json"
                ),
                "allowed_model_routes": [
                    item.model_dump(mode="json")
                    for item in resolved_model.allowed_model_routes
                ],
                "allowed_model_bindings": resolved_model.allowed_model_bindings,
                "available_model_routes": list(
                    resolved_model.available_models
                ),
                "model_selection_source": resolved_model.selection_source,
                "reasoning_selection_source": resolved_model.reasoning_source,
                "project_memory_policy": config.memory_policy.model_dump(
                    mode="json"
                ),
                "resolved_memory_policy": resolved_memory.metadata(),
                "run_budget_policy": {
                    "max_cost_usd": resolved_model.max_cost_usd,
                    "max_uncached_tokens": resolved_model.max_uncached_tokens,
                    "max_tool_calls": resolved_model.max_tool_calls,
                    "sources": resolved_model.budget_sources,
                },
                "project_allowed_pack_ids": list(
                    resolved_resources.allowed_capability_packs
                ),
                "project_allowed_skill_ids": list(
                    resolved_resources.allowed_skill_ids
                ),
                "project_allowed_mcp_connector_ids": list(
                    resolved_resources.allowed_mcp_connector_ids
                ),
                "project_allowed_knowledge_collection_ids": list(
                    resolved_resources.allowed_knowledge_collection_ids
                ),
                "capability_packs_explicit": True,
                "title": title,
                "delivery_contract": dict(delivery_contract or {}),
                "scope_snapshot_id": config.scope_snapshot.snapshot_id,
            },
            task_package=task_package,
            max_steps=max_steps,
            max_cost_usd=resolved_model.max_cost_usd,
            max_uncached_tokens=resolved_model.max_uncached_tokens,
            max_tool_calls=resolved_model.max_tool_calls,
            model_route=model_route,
            reasoning_effort=reasoning_effort,
            memory_policy=resolved_memory.policy,
        )
        manager.validate_request(run_id, run_request)
        with service.admission_service.hold_start():
            service.admission_service.ensure_can_start(
                project_id=project_id,
                work_session_id=work_session_id,
                environment_profile=environment_profile,
            )
            if continuity_mode == "sustained":
                operation = manager.start_sustained(
                    run_request,
                    operation_id=operation_id,
                    project_id=project_id,
                    work_session_id=work_session_id,
                    policy=frozen_operation_policy,
                )
                if not any(run.run_id == run_id for run in operation.runs):
                    raise ValueError(
                        "sustained operation did not reserve the initial run"
                    )
                wait_reason = str(operation.state.wait.reason or "")
                if wait_reason.startswith("run_start_failed"):
                    raise ValueError(
                        "sustained run launch failed: " + wait_reason
                    )
            else:
                manager.start(run_request, run_id=run_id)
        if work_session_id:
            from .runtime_v3_product_models import WorkSessionRunLink, utc_now

            try:
                service.product_store.link_run(
                    WorkSessionRunLink(
                        work_session_id=work_session_id,
                        run_id=run_id,
                        project_id=project_id,
                        source_kind=source_kind or "agent_chat",
                        work_session_version=max(
                            1, int(work_session_version or 1)
                        ),
                        config_snapshot_id=config.config_snapshot_id,
                        created_at=utc_now(),
                    )
                )
            except Exception:  # noqa: BLE001 - metadata remains authoritative
                logger.exception(
                    "failed to index run %s under work session %s",
                    run_id,
                    work_session_id,
                )
        return {
            "run_id": run_id,
            "task_id": manager.store.task(run_id).task_id,
            "operation_id": operation_id,
            "config_snapshot_id": config.config_snapshot_id,
            "policy_sha256": config.policy_sha256,
            "capability_packs": list(capability_packs),
            "environment_profile": environment_profile,
            "work_session_id": work_session_id,
        }

    from agent.runtime import RuntimeV3ContextBuilder
    from .runtime_v3_defaults import load_runtime_v3_defaults

    defaults = load_runtime_v3_defaults()
    context_builder = RuntimeV3ContextBuilder(
        recent_observation_limit=defaults.context.recent_observation_limit,
        evidence_pointer_limit=defaults.context.evidence_pointer_limit,
        summary_chars=defaults.context.summary_chars,
        output_excerpt_chars=defaults.context.output_excerpt_chars,
        memory_record_limit=defaults.context.memory_record_limit,
    )
    memory_port = None
    if active_settings.runtime_v3_memory_enabled:
        from agent.runtime import SQLiteMemoryPort

        memory_port = SQLiteMemoryPort(active_settings.runtime_v3_memory_path)

    def catalog_for_project(
        project_id: str,
        http_request: Request,
    ) -> dict[str, Any]:
        authorize_project(http_request, project_id)
        project = product_store.get_project(project_id)
        scope = project.scope_snapshot
        catalog = manager.catalog(project_id=project_id).model_copy(
            update={
                "default_target_context": scope.default_target_context,
                "default_continuity_mode": scope.default_continuity_mode,
            }
        )
        return catalog.model_dump(mode="json")

    manager = register_runtime_v3_routes(
        app,
        database_path=active_settings.runtime_v3_database_path,
        artifact_directory=active_settings.runtime_v3_artifact_directory,
        workspace_directory=active_settings.runtime_v3_workspace_directory,
        package_directory=active_settings.runtime_v3_package_directory,
        project_materials_directory=active_settings.runtime_v3_project_materials_directory,
        model_config_store=model_config_store,
        mcp_config_store=mcp_config_store,
        skill_registry=skill_registry,
        memory_port=memory_port,
        context_builder=context_builder,
        read_authorizer=authorize_access,
        list_authorizer=can_list,
        list_filter=can_list_in_scope,
        control_authorizer=authorize_access,
        package_authorizer=authorize_project,
        catalog_provider=catalog_for_project,
        ephemeral_target_manager=ephemeral_target_manager,
    )
    store_holder["store"] = manager.store

    from .route_runtime_v3_product import register_runtime_v3_product_routes
    from .runtime_v3_product_service import RuntimeV3ProductService
    from .runtime_v3_project_materials import ProjectMaterialService
    from .runtime_v3_resource_inventory import ResourceInventory
    from .runtime_v3_assessment_service import RuntimeV3AssessmentService

    if product_store is None:
        from .runtime_v3_product_store import RuntimeV3ProductStore

        product_store = RuntimeV3ProductStore(
            active_settings.runtime_v3_database_path
        )

    from .runtime_v3_notification_service import RuntimeV3NotificationService
    from .runtime_v3_memory_service import RuntimeV3MemoryService
    from .runtime_v3_runtime_policy_service import RuntimeV3RuntimePolicyService

    runtime_policy_service = RuntimeV3RuntimePolicyService(
        product_store=product_store,
    )
    notification_service = RuntimeV3NotificationService(
        product_store=product_store,
        runtime_store=manager.store,
        policy_provider=runtime_policy_service.notification_policy,
    )
    runtime_policy_service.add_update_listener(notification_service.trim_to_policy)
    manager.add_terminal_observer(notification_service.notify_terminal)

    def installed_inventory() -> ResourceInventory:
        return _installed_resource_inventory(
            manager=manager,
            skill_registry=skill_registry,
            mcp_config_store=mcp_config_store,
            knowledge_catalog_store=knowledge_catalog_store,
        )

    project_material_service = ProjectMaterialService(
        product_store=product_store,
        material_directory=active_settings.runtime_v3_project_materials_directory,
        secret_store=secret_store,
    )
    product_service = RuntimeV3ProductService(
        runtime_store=manager.store,
        product_store=product_store,
        model_catalog_provider=manager.catalog,
        inventory_provider=installed_inventory,
        mcp_config_store=mcp_config_store,
        skill_registry=skill_registry,
        knowledge_catalog_store=knowledge_catalog_store,
        project_material_service=project_material_service,
        runtime_policy_service=runtime_policy_service,
        workspace_directory=active_settings.runtime_v3_workspace_directory,
        model_config_store=model_config_store,
    )
    service_holder["service"] = product_service
    memory_service = RuntimeV3MemoryService(
        memory_port=memory_port,
        memory_enabled=active_settings.runtime_v3_memory_enabled,
        product_service=product_service,
    )
    manager.attach_admission_service(product_service.admission_service)

    def resolve_project_adapter_admission(
        project_id: str,
        adapter_spec: Any,
    ) -> Mapping[str, Any]:
        required_profile = ""
        if adapter_spec.environment_id:
            try:
                required_profile = environment_profile_name_for_id(
                    adapter_spec.environment_id
                )
            except ValueError as exc:
                return {
                    "environment": None,
                    "environment_error": str(exc),
                    "capability_pack_error": "",
                    "target_scope_error": "",
                }
        try:
            project, _config, base_resources = (
                product_service.prepare_run_resources(
                    project_id,
                    requested_environment_profile=required_profile,
                )
            )
        except ValueError as exc:
            return {
                "environment": None,
                "environment_error": str(exc),
                "capability_pack_error": "",
                "target_scope_error": "",
            }
        environment = load_runtime_v3_environment_profile(
            base_resources.environment_profile
        )
        capability_pack_error = ""
        if adapter_spec.capability_packs:
            try:
                product_service.prepare_run_resources(
                    project_id,
                    requested_capability_packs=tuple(
                        adapter_spec.capability_packs
                    ),
                    requested_environment_profile=(
                        base_resources.environment_profile
                    ),
                )
            except ValueError as exc:
                capability_pack_error = str(exc)
        target_scope_error = ""
        if adapter_spec.target:
            try:
                authorize_product_scope(
                    scope_snapshot=project.scope_snapshot,
                    requested_targets=(adapter_spec.target,),
                )
            except ValueError as exc:
                target_scope_error = str(exc)
        return {
            "environment": environment,
            "environment_profile": base_resources.environment_profile,
            "capability_pack_error": capability_pack_error,
            "target_scope_error": target_scope_error,
        }

    from .runtime_v3_task_admission import attach_project_admission_resolver

    attach_project_admission_resolver(manager, resolve_project_adapter_admission)
    product_service.attach_start_run(start_runtime_v3_run)
    assessment_service = RuntimeV3AssessmentService(
        product_service=product_service,
    )
    service_holder["assessment_service"] = assessment_service
    from .runtime_v3_trigger_service import RuntimeV3TriggerService

    trigger_service = RuntimeV3TriggerService(
        product_service=product_service,
        assessment_service=assessment_service,
        cancel_run=lambda run_id, reason: manager.cancel(
            run_id,
            reason=reason,
        ),
        runtime_policy_service=runtime_policy_service,
    )

    from .runtime_v3_assessment_capability import (
        build_assessment_extra_pack_factory,
    )

    manager.attach_extra_pack_factory(
        build_assessment_extra_pack_factory(assessment_service)
    )
    product_store.sync_run_links(manager.store)
    product_store.sync_work_item_launch_links(manager.store)

    def sync_product_run_links() -> None:
        product_store.sync_run_links(manager.store)
        product_store.sync_work_item_launch_links(manager.store)

    manager.add_maintenance_callback(sync_product_run_links)
    register_runtime_v3_product_routes(
        app,
        service=product_service,
        project_authorizer=authorize_project,
        project_lister=list_authorized_projects,
        session_authorizer=authorize_work_session,
        run_authorizer=authorize_access,
        actor_resolver=request_actor,
        owner_id_resolver=request_owner_id,
        material_service=project_material_service,
        assessment_service=assessment_service,
        trigger_service=trigger_service,
        runtime_policy_service=runtime_policy_service,
        notification_service=notification_service,
        memory_service=memory_service,
    )
    from .route_runtime_v3_operations import register_runtime_v3_operation_routes

    register_runtime_v3_operation_routes(
        app,
        manager=manager,
        runtime_store=manager.store,
        project_authorizer=authorize_project,
    )
    if active_settings.runtime_v3_auto_recover:
        manager.recover_running()
        manager.start_supervisor()
    surface = RuntimeV3ProductSurface(
        manager=manager,
        product_service=product_service,
        start_runtime_v3_run=start_runtime_v3_run,
        trigger_service=trigger_service,
        runtime_policy_service=runtime_policy_service,
        notification_service=notification_service,
    )
    app.state.runtime_v3_product_surface = surface
    return surface
