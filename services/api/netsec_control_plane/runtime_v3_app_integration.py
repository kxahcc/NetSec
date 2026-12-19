from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from fastapi import HTTPException, Request
from netsec_v2_contracts import ContractViolation

from .agent_runtime import AgentRuntimeTaskCreateRequest, task_from_create_request
from .event_emitter import emit_control_plane_event
from .runtime_v3_product_scope import authorize_product_scope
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
    from .runtime_v3_environment import load_runtime_v3_environment_profiles
    from .runtime_v3_resource_policy import ResourceInventory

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
    start_runtime_v3_run: Callable[..., dict[str, str]]


def install_runtime_v3_product_surface(
    app: Any,
    *,
    active_store: Any,
    active_settings: Any,
    model_config_store: Any,
    mcp_config_store: Any,
    skill_registry: Any | None = None,
    knowledge_catalog_store: Any | None = None,
    roe_store: Any | None = None,
    owner_resolver: Callable[[Request], tuple[str, bool]],
    mission_locator: Callable[[str], tuple[str, str, str]],
    conversation_locator: Callable[[str], tuple[str, str, str]],
    stage1_mission_id: Callable[[str], str],
    runtime_conversation_id: Callable[[str, str], str],
) -> RuntimeV3ProductSurface:
    store_holder: dict[str, Any] = {}
    starter_holder: dict[str, Any] = {}
    manager: Any = None

    def authorize_access(http_request: Request, run_id: str) -> None:
        runtime_store = store_holder.get("store")
        if runtime_store is None:
            raise HTTPException(status_code=503, detail="Runtime V3 store unavailable")
        try:
            task = runtime_store.task(run_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="runtime v3 run not found") from None
        engagement_id = str(task.metadata.get("engagement_id") or "")
        if not engagement_id:
            raise HTTPException(status_code=404, detail="runtime v3 run is not engagement-scoped")
        owner, is_admin = owner_resolver(http_request)
        try:
            engagement = active_store.get_engagement(engagement_id)
        except (KeyError, ContractViolation):
            raise HTTPException(status_code=404, detail="runtime v3 run not found") from None
        if not is_admin and engagement.owner_user_id != owner:
            raise HTTPException(status_code=404, detail="runtime v3 run not found")

    def can_list(http_request: Request, run_id: str) -> bool:
        try:
            authorize_access(http_request, run_id)
        except HTTPException:
            return False
        return True

    def can_list_in_scope(
        http_request: Request,
        run_id: str,
        engagement_id: str | None,
    ) -> bool:
        if not can_list(http_request, run_id):
            return False
        if not engagement_id:
            return True
        runtime_store = store_holder.get("store")
        if runtime_store is None:
            return False
        try:
            task = runtime_store.task(run_id)
        except (KeyError, ValueError):
            return False
        return str(task.metadata.get("engagement_id") or "") == engagement_id

    def authorize_engagement(http_request: Request, engagement_id: str) -> None:
        owner, is_admin = owner_resolver(http_request)
        try:
            engagement = active_store.get_engagement(engagement_id)
        except (KeyError, ContractViolation):
            raise HTTPException(status_code=404, detail="resource not found") from None
        if not is_admin and engagement.owner_user_id != owner:
            raise HTTPException(status_code=404, detail="resource not found")

    def list_authorized_projects(http_request: Request) -> tuple[str, ...]:
        owner, is_admin = owner_resolver(http_request)
        records = active_store.list_engagements(
            owner_user_id=None if is_admin else owner
        )
        return tuple(record.engagement_id for record in records)

    def authorize_work_session(http_request: Request, session: Any) -> None:
        project_id = str(getattr(session, "project_id", "") or "")
        if project_id:
            authorize_engagement(http_request, project_id)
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
        engagement_id: str,
        task_type: str,
        requested_targets: tuple[str, ...],
        asset_ids: tuple[str, ...],
    ) -> tuple[str, tuple[str, ...]]:
        return authorize_product_scope(
            active_store=active_store,
            engagement_id=engagement_id,
            task_type=task_type,
            requested_targets=requested_targets,
            asset_ids=asset_ids,
        )

    def start_runtime_v3_run(
        *,
        engagement_id: str,
        objective: str,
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
        mission_id: str,
        conversation_id: str,
        actor_id: str,
        title: str,
        asset_ids: tuple[str, ...] = (),
        metadata: dict[str, Any] | None = None,
        existing_task_id: str = "",
        work_session_id: str = "",
        work_session_version: int = 0,
        source_kind: str = "",
        delivery_contract: Mapping[str, Any] | None = None,
        max_steps: int = 96,
    ) -> dict[str, str]:
        from .runtime_v3_execution import RuntimeV3RunRequest

        if task_type in {"ctf", "benchmark"} and not adapter_id:
            raise ContractViolation(
                f"{task_type} execution requires an explicit adapter and evaluator"
            )
        _engagement, config, resolved_resources = product_service.prepare_run_resources(
            engagement_id,
            requested_capability_packs=tuple(capability_packs or ()),
            requested_environment_profile=environment_profile,
            direct_environment=environment,
        )
        environment = None
        environment_profile = resolved_resources.environment_profile
        capability_packs = resolved_resources.capability_packs
        target, scope_targets = authorized_scope(
            engagement_id=engagement_id,
            task_type=task_type,
            requested_targets=scope_targets or ((target,) if target else ()),
            asset_ids=asset_ids,
        )
        live_policy = None
        if target_context == "live":
            from .runtime_v3_live_policy import live_context_policy_for_engagement

            live_policy = live_context_policy_for_engagement(
                engagement_id,
                active_store=active_store,
                roe_store=roe_store,
            )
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
        task_id = existing_task_id
        start_metadata = {
            "execution_owner": "runtime_v3",
            "runtime_v3_run_id": run_id,
            "runtime_v3_status": "running",
        }
        if task_id:
            emit_control_plane_event(
                active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                mission_id=mission_id,
                conversation_id=conversation_id,
                payload={
                    "task_id": task_id,
                    "update": {
                        "status": "running",
                        "runtime_v3_run_id": run_id,
                        "summary": "Runtime V3 execution started",
                        "metadata": start_metadata,
                    },
                },
            )
        else:
            task = task_from_create_request(
                engagement_id=engagement_id,
                current_phase="runtime_v3",
                request=AgentRuntimeTaskCreateRequest(
                    agent_role="supervisor",
                    status="running",
                    mission_id=mission_id,
                    conversation_id=conversation_id,
                    title=title,
                    objective=objective,
                    phase="runtime_v3",
                    worker_kind="supervisor",
                    priority=100,
                    actor_id=actor_id,
                    metadata={**start_metadata, "selected_asset_ids": list(asset_ids)},
                    runtime_v3_run_id=run_id,
                ),
            )
            task_id = task.task_id
            emit_control_plane_event(
                active_store,
                engagement_id,
                event_type="agent_runtime.task_created",
                actor=actor_id,
                mission_id=mission_id,
                conversation_id=conversation_id,
                run_id=task.host_run_id,
                payload={"task": task.model_dump(mode="json")},
            )
            emit_control_plane_event(
                active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                mission_id=mission_id,
                conversation_id=conversation_id,
                payload={
                    "task_id": task_id,
                    "update": {
                        "status": "running",
                        "runtime_v3_run_id": run_id,
                        "summary": "Runtime V3 execution started",
                        "metadata": start_metadata,
                    },
                },
            )

        def finished(outcome: Any) -> None:
            task_status = (
                "completed" if outcome.status.value == "succeeded"
                else "waiting_user" if outcome.status.value == "paused"
                else "blocked" if outcome.status.value == "partial"
                else "failed"
            )
            emit_control_plane_event(
                active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor="runtime_v3",
                mission_id=mission_id,
                conversation_id=conversation_id,
                payload={
                    "task_id": task_id,
                    "update": {
                        "status": task_status,
                        "runtime_v3_run_id": run_id,
                        "summary": (
                            f"Runtime V3 {outcome.status.value}: {outcome.reason.value}; "
                            f"evidence={outcome.evidence_count}; report={outcome.report_status}"
                        ),
                        "metadata": {
                            "execution_owner": "runtime_v3",
                            "runtime_v3_run_id": run_id,
                            "runtime_v3_status": outcome.status.value,
                            "runtime_v3_reason": outcome.reason.value,
                            "runtime_v3_turn_count": outcome.turn_count,
                            "runtime_v3_evidence_count": outcome.evidence_count,
                            "runtime_v3_report_status": outcome.report_status,
                        },
                    },
                },
            )

        try:
            run_request = RuntimeV3RunRequest(
                engagement_id=engagement_id,
                objective=objective,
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
                max_steps=max_steps,
                live_context_policy=live_policy,
                environment=environment,
                environment_profile=environment_profile,
                adapter_id=adapter_id,
                task_package=str((metadata or {}).get("task_package") or ""),
                metadata={
                    **(metadata or {}),
                    "control_plane_task_id": task_id,
                    "control_plane_mission_id": mission_id,
                    "control_plane_conversation_id": conversation_id,
                    "selected_asset_ids": list(asset_ids),
                    "project_id": engagement_id,
                    "work_session_id": work_session_id,
                    "work_session_version": int(work_session_version or 0),
                    "source_kind": source_kind,
                    "config_snapshot_id": config.config_snapshot_id,
                    "policy_sha256": config.policy_sha256,
                    "project_resource_policy": config.resource_policy.model_dump(
                        mode="json"
                    ),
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
            )
            if continuity_mode == "sustained":
                operation = manager.start_sustained(
                    run_request,
                    operation_id=operation_id,
                    project_id=engagement_id,
                    work_session_id=work_session_id,
                    on_finished=finished,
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
                manager.start(
                    run_request,
                    run_id=run_id,
                    on_finished=finished,
                )
            if work_session_id:
                from .runtime_v3_product_models import (
                    WorkSessionRunLink,
                    utc_now,
                )

                try:
                    product_store.link_run(
                        WorkSessionRunLink(
                            work_session_id=work_session_id,
                            run_id=run_id,
                            project_id=engagement_id,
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
        except Exception as exc:
            emit_control_plane_event(
                active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor="runtime_v3",
                mission_id=mission_id,
                conversation_id=conversation_id,
                payload={
                    "task_id": task_id,
                    "update": {
                        "status": "failed",
                        "summary": f"Runtime V3 launch failed: {type(exc).__name__}: {exc}",
                        "metadata": {
                            "runtime_v3_status": "failed",
                            "runtime_v3_launch_error": str(exc),
                        },
                    },
                },
            )
            raise
        return {
            "run_id": run_id,
            "operation_id": operation_id,
            "task_id": task_id,
            "config_snapshot_id": config.config_snapshot_id,
            "policy_sha256": config.policy_sha256,
            "capability_packs": list(capability_packs),
            "environment_profile": environment_profile,
            "work_session_id": work_session_id,
        }

    def start_engagement_run(
        engagement_id: str,
        request: Any,
        http_request: Request,
    ) -> dict[str, Any]:
        owner, is_admin = owner_resolver(http_request)
        engagement = active_store.get_engagement(engagement_id)
        if not is_admin and engagement.owner_user_id != owner:
            raise HTTPException(status_code=404, detail="resource not found")
        mission_id = request.mission_id or stage1_mission_id(engagement_id)
        conversation_id = request.conversation_id or runtime_conversation_id(
            engagement_id,
            "supervisor",
        )
        if request.mission_id:
            mission_engagement_id, _, _ = mission_locator(request.mission_id)
            if mission_engagement_id != engagement_id:
                raise HTTPException(status_code=404, detail="resource not found")
        if request.conversation_id:
            conversation_engagement_id, _, _ = conversation_locator(request.conversation_id)
            if conversation_engagement_id != engagement_id:
                raise HTTPException(status_code=404, detail="resource not found")
        from .runtime_v3_product_models import WorkSessionKind

        requested_session_id = str(
            getattr(request, "work_session_id", "") or ""
        ).strip()
        if requested_session_id:
            try:
                session = product_service.get_work_session(requested_session_id)
            except KeyError:
                raise HTTPException(
                    status_code=404, detail="work session not found"
                ) from None
            if session.project_id and session.project_id != engagement_id:
                raise HTTPException(
                    status_code=404, detail="work session not found"
                )
            if not session.project_id:
                if session.kind is not WorkSessionKind.AGENT_CHAT:
                    raise HTTPException(
                        status_code=400,
                        detail="professional_task must already belong to the project",
                    )
                _engagement, config = product_service.ensure_project(
                    engagement_id
                )
                session = product_store.bind_work_session_project(
                    session.work_session_id,
                    engagement_id,
                    config_snapshot_id=config.config_snapshot_id,
                    actor_id=request.actor_id,
                )
        else:
            session = product_service.ensure_agent_chat_session(
                project_id=engagement_id,
                title=request.title,
                objective=request.objective,
                created_by=request.actor_id,
                conversation_id=conversation_id,
                mission_id=mission_id,
            )
        contract = session.delivery_contract
        launched = start_runtime_v3_run(
            engagement_id=engagement_id,
            objective=request.objective,
            target="",
            task_type=request.task_type,
            scope_targets=(),
            resource_scope_targets=request.resource_scope_targets,
            capability_packs=request.capability_packs,
            environment=request.environment,
            environment_profile=request.environment_profile,
            adapter_id=request.adapter_id,
            agent_profile_id=request.agent_profile_id,
            agent_role=request.agent_role,
            preset_id=request.preset_id,
            target_context=request.target_context,
            continuity_mode=request.continuity_mode,
            mission_id=mission_id,
            conversation_id=conversation_id,
            actor_id=request.actor_id,
            title=request.title,
            asset_ids=request.asset_ids,
            metadata={
                **request.metadata,
                "max_steps": request.max_steps,
                "task_package": request.task_package,
            },
            work_session_id=session.work_session_id,
            work_session_version=session.current_version,
            source_kind=session.kind.value,
            delivery_contract=(
                contract.model_dump(mode="json") if contract is not None else None
            ),
        )
        return {
            **launched,
            "engagement_id": engagement_id,
            "project_id": engagement_id,
            "mission_id": mission_id,
            "conversation_id": conversation_id,
            "work_session_id": session.work_session_id,
        }

    starter_holder["start"] = start_engagement_run
    from netsec_agent_framework.runtime_v3 import RuntimeV3ContextBuilder
    from .runtime_v3_environment import load_runtime_v3_defaults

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
        from netsec_agent_framework.runtime_v3 import SQLiteMemoryPort

        memory_port = SQLiteMemoryPort(active_settings.runtime_v3_memory_path)

    def catalog_for_engagement(
        engagement_id: str,
        http_request: Request,
    ) -> dict[str, Any]:
        authorize_engagement(http_request, engagement_id)
        return manager.catalog().model_dump(mode="json")

    manager = register_runtime_v3_routes(
        app,
        database_path=active_settings.runtime_v3_database_path,
        artifact_directory=active_settings.runtime_v3_artifact_directory,
        workspace_directory=active_settings.runtime_v3_workspace_directory,
        package_directory=active_settings.runtime_v3_package_directory,
        model_config_store=model_config_store,
        mcp_config_store=mcp_config_store,
        skill_registry=skill_registry,
        memory_port=memory_port,
        context_builder=context_builder,
        read_authorizer=authorize_access,
        list_authorizer=can_list,
        list_filter=can_list_in_scope,
        control_authorizer=authorize_access,
        package_authorizer=authorize_engagement,
        engagement_run_starter=lambda engagement_id, request, http_request: (
            starter_holder["start"](engagement_id, request, http_request)
        ),
        catalog_provider=catalog_for_engagement,
    )
    store_holder["store"] = manager.store
    from .route_runtime_v3_product import register_runtime_v3_product_routes
    from .runtime_v3_product_service import RuntimeV3ProductService
    from .runtime_v3_product_store import RuntimeV3ProductStore
    from .runtime_v3_resource_policy import ResourceInventory

    product_store = RuntimeV3ProductStore(
        active_settings.runtime_v3_database_path
    )

    def installed_inventory() -> ResourceInventory:
        return _installed_resource_inventory(
            manager=manager,
            skill_registry=skill_registry,
            mcp_config_store=mcp_config_store,
            knowledge_catalog_store=knowledge_catalog_store,
        )

    product_service = RuntimeV3ProductService(
        active_store=active_store,
        runtime_store=manager.store,
        product_store=product_store,
        model_catalog_provider=manager.catalog,
        inventory_provider=installed_inventory,
    )
    product_service.attach_start_run(start_runtime_v3_run)
    product_store.sync_run_links(manager.store)

    def sync_product_run_links() -> None:
        product_store.sync_run_links(manager.store)

    manager.add_maintenance_callback(sync_product_run_links)
    register_runtime_v3_product_routes(
        app,
        service=product_service,
        project_authorizer=authorize_engagement,
        project_lister=list_authorized_projects,
        session_authorizer=authorize_work_session,
        run_authorizer=authorize_access,
        actor_resolver=request_actor,
        owner_id_resolver=request_owner_id,
    )
    from .runtime_v3_reconciliation import RuntimeV3ControlPlaneReconciler

    reconciler = RuntimeV3ControlPlaneReconciler(
        runtime_store=manager.store,
        control_store=active_store,
    )
    manager.add_terminal_observer(reconciler.reconcile_run)
    manager.add_maintenance_callback(reconciler.reconcile_all)
    reconciler.reconcile_all()
    if active_settings.runtime_v3_auto_recover:
        manager.recover_running()
        reconciler.reconcile_all()
        manager.start_supervisor()
    return RuntimeV3ProductSurface(
        manager=manager,
        start_runtime_v3_run=start_runtime_v3_run,
    )
