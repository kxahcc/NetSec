from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .route_conversations import register_conversations_routes
from .route_cve_intel import register_cve_intel_routes
from .route_evidence_learning import register_evidence_learning_routes
from .route_knowledge import register_knowledge_routes
from .route_mcp_connectors import register_mcp_connectors_routes
from .route_missions import register_missions_routes
from .route_model_provider import register_model_provider_routes
from .route_payloads_learned import register_payloads_learned_routes
from .route_probe_specs import register_probe_specs_routes
from .route_reports import register_reports_routes
from .route_runtime_config import register_runtime_config_routes
from .route_skills import register_skills_routes
from .route_system import register_system_routes


@dataclass(frozen=True)
class AdminRouteCallbacks:
    create_persisted_report_draft: Callable[..., Any]
    load_mission_report_scopes: Callable[..., Any]
    report_lifecycle_projection: Callable[..., Any]
    resolve_report_view: Callable[..., Any]
    tenant_owner_from_request: Callable[..., Any]
    visible_mission_list: Callable[..., Any]
    current_mission_projection: Callable[..., Any]
    current_mission_report: Callable[..., Any]
    current_engagement_report: Callable[..., Any]
    locate_mission: Callable[..., Any]
    update_engagement_skill_selection: Callable[..., Any]
    distill_skill_draft: Callable[..., Any]
    ensure_skill_publication_action_request: Callable[..., Any]
    decide_skill_publication_request: Callable[..., Any]
    current_mission_projection_with_events: Callable[..., Any]
    locate_conversation: Callable[..., Any]
    snapshot_config_before_change: Callable[..., Any]
    runtime_config_snapshot: Callable[..., Any]
    agent_worker_status_snapshot: Callable[..., Any]
    resolve_model_owner: Callable[..., Any]
    report_snapshot_by_id: Callable[..., Any]
    transition_persisted_report: Callable[..., Any]
    require_admin: Callable[..., Any]


def register_admin_routes(
    app: Any,
    runtime: Any,
    callbacks: AdminRouteCallbacks,
) -> None:
    register_missions_routes(
        app,
        _create_persisted_report_draft=callbacks.create_persisted_report_draft,
        _load_mission_report_scopes=callbacks.load_mission_report_scopes,
        _report_lifecycle_projection=callbacks.report_lifecycle_projection,
        _resolve_report_view=callbacks.resolve_report_view,
        _tenant_owner_from_request=callbacks.tenant_owner_from_request,
        _visible_mission_list=callbacks.visible_mission_list,
        active_knowledge_registry=runtime.active_knowledge_registry,
        active_store=runtime.active_store,
        current_mission_projection=callbacks.current_mission_projection,
        current_mission_report=callbacks.current_mission_report,
        locate_mission=callbacks.locate_mission,
        missions_view_cache=runtime.missions_view_cache,
        update_engagement_skill_selection=callbacks.update_engagement_skill_selection,
    )
    register_skills_routes(
        app,
        _distill_skill_draft_from_web_assessment=callbacks.distill_skill_draft,
        _ensure_skill_publication_action_request=(
            callbacks.ensure_skill_publication_action_request
        ),
        active_model_config_store=runtime.active_model_config_store,
        active_skill_draft_store=runtime.active_skill_draft_store,
        active_skill_learning_store=runtime.active_skill_learning_store,
        active_skill_lifecycle_store=runtime.active_skill_lifecycle_store,
        active_skill_registry=runtime.active_skill_registry,
        active_store=runtime.active_store,
        current_mission_projection=callbacks.current_mission_projection,
        decide_action_request=callbacks.decide_skill_publication_request,
    )
    register_conversations_routes(
        app,
        active_store=runtime.active_store,
        conversations_view_cache=runtime.conversations_view_cache,
        current_mission_projection=callbacks.current_mission_projection,
        current_mission_projection_with_events=(
            callbacks.current_mission_projection_with_events
        ),
        locate_conversation=callbacks.locate_conversation,
        missions_view_cache=runtime.missions_view_cache,
    )
    register_runtime_config_routes(
        app,
        _snapshot_config_before_change=callbacks.snapshot_config_before_change,
        active_knowledge_sql_store=runtime.active_knowledge_sql_store,
        active_settings=runtime.active_settings,
        active_system_config_store=runtime.active_system_config_store,
        runtime_config_snapshot=callbacks.runtime_config_snapshot,
    )
    register_system_routes(
        app,
        _agent_worker_status_snapshot=callbacks.agent_worker_status_snapshot,
        active_knowledge_catalog_store=runtime.active_knowledge_catalog_store,
        active_knowledge_embedding_provider=runtime.active_knowledge_embedding_provider,
        active_knowledge_registry=runtime.active_knowledge_registry,
        active_knowledge_sql_store=runtime.active_knowledge_sql_store,
        active_mcp_connector_store=runtime.active_mcp_connector_store,
        active_model_config_store=runtime.active_model_config_store,
        active_settings=runtime.active_settings,
        active_skill_draft_store=runtime.active_skill_draft_store,
        active_skill_registry=runtime.active_skill_registry,
        active_store=runtime.active_store,
        runtime=runtime,
        runtime_config_snapshot=callbacks.runtime_config_snapshot,
    )
    register_knowledge_routes(
        app,
        _tenant_owner_from_request=callbacks.tenant_owner_from_request,
        active_knowledge_catalog_store=runtime.active_knowledge_catalog_store,
        active_knowledge_document_service=runtime.active_knowledge_document_service,
        active_knowledge_online_search_gateway=runtime.active_knowledge_online_search_gateway,
        active_knowledge_refresh_service=runtime.active_knowledge_refresh_service,
        active_knowledge_registry=runtime.active_knowledge_registry,
        active_knowledge_sql_store=runtime.active_knowledge_sql_store,
        active_store=runtime.active_store,
        active_agent_runtime_config_store=runtime.active_agent_runtime_config_store,
        knowledge_maintenance_daemon=runtime.knowledge_maintenance_daemon,
        knowledge_reindex_pending=runtime.knowledge_reindex_pending,
        knowledge_catalog_view_cache=runtime.knowledge_catalog_view_cache,
    )
    register_model_provider_routes(
        app,
        _resolve_model_owner=callbacks.resolve_model_owner,
        _snapshot_config_before_change=callbacks.snapshot_config_before_change,
        active_model_config_store=runtime.active_model_config_store,
    )
    register_reports_routes(
        app,
        _create_persisted_report_draft=callbacks.create_persisted_report_draft,
        _report_lifecycle_projection=callbacks.report_lifecycle_projection,
        _report_snapshot_by_id=callbacks.report_snapshot_by_id,
        _transition_persisted_report=callbacks.transition_persisted_report,
        active_store=runtime.active_store,
        current_engagement_report=callbacks.current_engagement_report,
        current_mission_report=callbacks.current_mission_report,
        conversations_view_cache=runtime.conversations_view_cache,
    )
    register_mcp_connectors_routes(
        app,
        _snapshot_config_before_change=callbacks.snapshot_config_before_change,
        active_knowledge_catalog_store=runtime.active_knowledge_catalog_store,
        active_knowledge_embedding_provider=runtime.active_knowledge_embedding_provider,
        active_knowledge_registry=runtime.active_knowledge_registry,
        active_knowledge_sql_store=runtime.active_knowledge_sql_store,
        active_mcp_connector_prober=runtime.active_mcp_connector_prober,
        active_mcp_connector_store=runtime.active_mcp_connector_store,
        active_mcp_external_tool_caller=runtime.active_mcp_external_tool_caller,
        active_mcp_resource_caller=runtime.active_mcp_resource_caller,
        active_model_config_store=runtime.active_model_config_store,
        active_settings=runtime.active_settings,
        active_skill_registry=runtime.active_skill_registry,
        active_store=runtime.active_store,
    )
    register_cve_intel_routes(
        app,
        _require_admin=callbacks.require_admin,
        active_cve_intel_store=runtime.active_cve_intel_store,
        active_mcp_connector_store=runtime.active_mcp_connector_store,
        active_settings=runtime.active_settings,
        active_store=runtime.active_store,
    )
    register_evidence_learning_routes(
        app,
        _require_admin=callbacks.require_admin,
        active_store=runtime.active_store,
    )
    register_probe_specs_routes(app, _require_admin=callbacks.require_admin)
    register_payloads_learned_routes(app, _require_admin=callbacks.require_admin)
