from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request
from netsec_v2_contracts import ContractViolation

from .agent_runtime import AgentRuntimeTaskCreateRequest, task_from_create_request
from .event_emitter import emit_control_plane_event
from .route_runtime_v3 import register_runtime_v3_routes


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
        except KeyError:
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
        except KeyError:
            raise HTTPException(status_code=404, detail="resource not found") from None
        if not is_admin and engagement.owner_user_id != owner:
            raise HTTPException(status_code=404, detail="resource not found")

    def authorized_scope(
        *,
        engagement_id: str,
        task_type: str,
        requested_targets: tuple[str, ...],
        asset_ids: tuple[str, ...],
    ) -> tuple[str, tuple[str, ...]]:
        from netsec_agent_framework.runtime_v3.scope import ScopeEnvelope

        engagement = active_store.get_engagement(engagement_id)
        scope_snapshot = engagement.scope_snapshot
        from .runtime_v3_engagement_scope import expand_engagement_scope_roots

        roots = expand_engagement_scope_roots(
            tuple(str(item) for item in scope_snapshot.allowed_roots if str(item))
        )
        if asset_ids:
            assets = {
                asset.asset_id: asset
                for asset in active_store.list_assets(engagement_id)
            }
            selected = []
            for asset_id in dict.fromkeys(asset_ids):
                asset = assets.get(asset_id)
                if asset is None:
                    raise ContractViolation(
                        f"asset {asset_id} does not belong to engagement {engagement_id}"
                    )
                status = str(getattr(asset.status, "value", asset.status))
                if status != "approved":
                    raise ContractViolation(f"asset {asset_id} is not approved for execution")
                if asset.scope_snapshot_id != scope_snapshot.snapshot_id:
                    raise ContractViolation(
                        f"asset {asset_id} is not bound to the active scope snapshot"
                    )
                selected.append(asset)
            if task_type == "host" and not selected:
                raise ContractViolation("Host execution requires approved target assets")
            values = tuple(dict.fromkeys(str(asset.value) for asset in selected if asset.value))
            if not values:
                raise ContractViolation("approved assets have no executable target values")
            scope_targets = values if task_type == "host" else tuple(dict.fromkeys((*roots, *values)))
            primary = next(
                (
                    str(asset.value)
                    for asset in selected
                    if str(getattr(asset.asset_type, "value", asset.asset_type))
                    in {"service", "url", "root_domain", "ip"}
                ),
                values[0],
            )
            return primary, scope_targets

        if not roots:
            raise ContractViolation("engagement scope has no authorized roots")
        envelope = ScopeEnvelope(roots)
        requested = tuple(dict.fromkeys(item for item in requested_targets if item))
        for requested_target in requested:
            decision = envelope.authorize(requested_target)
            if not decision.allowed:
                raise ContractViolation(
                    f"requested target is outside engagement scope: {requested_target}"
                )
        return (requested[0] if requested else roots[0]), roots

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
    ) -> dict[str, str]:
        from .runtime_v3_execution import RuntimeV3RunRequest

        if task_type in {"ctf", "benchmark"} and not adapter_id:
            raise ContractViolation(
                f"{task_type} execution requires an explicit adapter and evaluator"
            )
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
        run_id = manager.new_run_id()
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
            manager.start(
                RuntimeV3RunRequest(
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
                        "scope_snapshot_id": active_store.get_engagement(
                            engagement_id
                        ).scope_snapshot.snapshot_id,
                    },
                ),
                run_id=run_id,
                on_finished=finished,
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
        return {"run_id": run_id, "task_id": task_id}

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
        )
        return {
            **launched,
            "engagement_id": engagement_id,
            "mission_id": mission_id,
            "conversation_id": conversation_id,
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
