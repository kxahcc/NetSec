from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .mcp_secrets import mirror_secret_store
from .route_hooks import register_hooks_routes
from .route_notifications import register_notifications_routes
from .route_platform import register_platform_routes
from .route_schedules import register_schedules_routes
from .route_secrets import register_secrets_routes


@dataclass(frozen=True)
class GovernanceRouteCallbacks:
    require_admin: Callable[..., Any]
    audit_governance: Callable[..., Any]


@dataclass(frozen=True)
class PlatformFeatureRouteCallbacks:
    require_admin: Callable[..., Any]
    audit_governance: Callable[..., Any]
    agent_worker_status_snapshot: Callable[..., Any]
    apply_operator_intake_amendment: Callable[..., Any]
    tenant_owner_from_request: Callable[..., Any]
    cached_operator_intake_plan: Callable[..., Any]
    current_mission_projection: Callable[..., Any]
    start_runtime_v3_run: Callable[..., Any]


def _mirror_startup_secrets(secret_store: Any) -> None:
    """Repair the encrypted-store/dotenv key chain without blocking startup."""

    try:
        mirror_secret_store(secret_store)
    except Exception as exc:  # noqa: BLE001 - startup must not depend on secrets
        print(
            f"[mcp-secrets] startup mirror skipped: {type(exc).__name__}: {exc}",
            flush=True,
        )


def register_governance_routes(
    app: Any,
    runtime: Any,
    callbacks: GovernanceRouteCallbacks,
) -> None:
    register_hooks_routes(
        app,
        _require_admin=callbacks.require_admin,
        active_hook_registry=runtime.active_hook_registry,
    )
    register_schedules_routes(
        app,
        _audit_governance=callbacks.audit_governance,
        _require_admin=callbacks.require_admin,
        active_schedule_registry=runtime.active_schedule_registry,
        active_store=runtime.active_store,
    )
    register_notifications_routes(
        app,
        _require_admin=callbacks.require_admin,
        active_notification_outbox=runtime.active_notification_outbox,
        active_notification_registry=runtime.active_notification_registry,
    )
    register_secrets_routes(
        app,
        active_secret_store=runtime.active_secret_store,
        active_settings=runtime.active_settings,
        _require_admin=callbacks.require_admin,
        _audit_governance=callbacks.audit_governance,
    )
    _mirror_startup_secrets(runtime.active_secret_store)


def register_platform_feature_routes(
    app: Any,
    runtime: Any,
    callbacks: PlatformFeatureRouteCallbacks,
) -> None:
    register_platform_routes(
        app,
        _agent_worker_status_snapshot=callbacks.agent_worker_status_snapshot,
        _apply_operator_intake_amendment=(
            callbacks.apply_operator_intake_amendment
        ),
        _audit_governance=callbacks.audit_governance,
        _require_admin=callbacks.require_admin,
        _tenant_owner_from_request=callbacks.tenant_owner_from_request,
        active_config_snapshot_store=runtime.active_config_snapshot_store,
        active_knowledge_catalog_store=runtime.active_knowledge_catalog_store,
        active_mcp_connector_store=runtime.active_mcp_connector_store,
        active_model_config_store=runtime.active_model_config_store,
        active_settings=runtime.active_settings,
        active_skill_draft_store=runtime.active_skill_draft_store,
        active_skill_registry=runtime.active_skill_registry,
        active_store=runtime.active_store,
        cached_operator_intake_plan=callbacks.cached_operator_intake_plan,
        current_mission_projection=callbacks.current_mission_projection,
        dns_interaction_server=runtime.dns_interaction_server,
        interaction_server=runtime.interaction_server,
        interaction_store=runtime.interaction_store,
        ldap_interaction_server=runtime.ldap_interaction_server,
        model_stream_lock=runtime.model_stream_lock,
        model_stream_store=runtime.model_stream_store,
        start_runtime_v3_run=callbacks.start_runtime_v3_run,
    )
