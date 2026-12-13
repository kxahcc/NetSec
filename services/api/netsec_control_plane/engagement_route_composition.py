from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from fastapi.responses import JSONResponse

from .route_engagements_agent_context import register_engagement_agent_context_routes
from .route_engagements_api_contracts import register_engagement_api_contract_routes
from .route_engagements_assets import register_engagement_asset_routes
from .route_engagements_browser_sessions import register_engagement_browser_session_routes
from .route_engagements_canaries import register_engagement_canary_routes
from .route_engagements_channel_journal import register_engagement_channel_journal_routes
from .route_engagements_conversation_memory import register_engagement_conversation_memory_routes
from .route_engagements_learning import register_engagement_learning_routes
from .route_engagements_misc import register_engagement_misc_routes
from .route_engagements_pocs import register_engagement_poc_routes
from .route_engagements_reports import register_engagement_report_routes
from .route_engagements_roe import register_engagement_roe_routes
from .route_engagements_spa_snapshots import register_engagement_spa_snapshot_routes
from .route_engagements_stage1 import register_engagement_stage1_routes
from .route_engagements_stage_gates import register_engagement_stage_gate_routes
from .route_engagements_test_identities import register_engagement_test_identity_routes
from .route_engagements_web_traffic import register_engagement_web_traffic_routes
from .route_engagements_zap_proxy import register_engagement_zap_proxy_routes


@dataclass(frozen=True)
class EngagementRouteCallbacks:
    memory_item_or_raise: Callable[..., Any]
    distill_skill_draft: Callable[..., Any]
    regenerate_learning_recommendations: Callable[..., Any]
    build_evidence_material_index: Callable[..., Any]
    resolve_report_view: Callable[..., Any]
    current_engagement_conversation_memory: Callable[..., Any]
    current_engagement_readiness: Callable[..., Any]
    current_engagement_report: Callable[..., Any]
    current_engagement_agent_runtime: Callable[..., Any]
    current_mission_projection: Callable[..., Any]
    auto_cve_enrich_web_assessment: Callable[..., Any]
    enqueue_report_writer: Callable[..., Any]
    run_report_writer: Callable[..., Any]
    seed_one_click_root_urls: Callable[..., Any]
    tenant_owner_from_request: Callable[..., Any]
    try_sync_asset_graph_neo4j: Callable[..., Any]
    zap_client: Callable[..., Any]


def register_engagement_feature_routes(
    app: Any,
    runtime: Any,
    callbacks: EngagementRouteCallbacks,
) -> None:
    register_engagement_web_traffic_routes(
        app,
        active_browser_session_store=runtime.active_browser_session_store,
        active_channel_journal_store=runtime.active_channel_journal_store,
        active_store=runtime.active_store,
        active_web_traffic_store=runtime.active_web_traffic_store,
        http_exchange_store=runtime.http_exchange_store,
    )
    register_engagement_conversation_memory_routes(
        app,
        _memory_item_or_raise=callbacks.memory_item_or_raise,
        active_store=runtime.active_store,
        current_engagement_conversation_memory=(
            callbacks.current_engagement_conversation_memory
        ),
    )
    register_engagement_poc_routes(
        app,
        active_canary_store=runtime.active_canary_store,
        active_poc_store=runtime.active_poc_store,
        active_store=runtime.active_store,
    )
    register_engagement_browser_session_routes(
        app,
        active_browser_session_store=runtime.active_browser_session_store,
        active_store=runtime.active_store,
    )
    register_engagement_learning_routes(
        app,
        _distill_skill_draft_from_web_assessment=callbacks.distill_skill_draft,
        _regenerate_learning_recommendations=(
            callbacks.regenerate_learning_recommendations
        ),
        active_learning_loop_store=runtime.active_learning_loop_store,
        active_store=runtime.active_store,
    )
    register_engagement_test_identity_routes(
        app,
        active_store=runtime.active_store,
        active_test_identity_store=runtime.active_test_identity_store,
    )
    register_engagement_roe_routes(
        app,
        active_roe_store=runtime.active_roe_store,
        active_store=runtime.active_store,
    )
    register_engagement_spa_snapshot_routes(
        app,
        active_spa_snapshot_store=runtime.active_spa_snapshot_store,
        active_store=runtime.active_store,
    )
    register_engagement_api_contract_routes(
        app,
        active_api_contract_store=runtime.active_api_contract_store,
        active_channel_journal_store=runtime.active_channel_journal_store,
        active_store=runtime.active_store,
    )
    register_engagement_stage1_routes(
        app,
        active_store=runtime.active_store,
    )
    register_engagement_agent_context_routes(
        app,
        active_knowledge_catalog_store=runtime.active_knowledge_catalog_store,
        active_knowledge_embedding_provider=runtime.active_knowledge_embedding_provider,
        active_knowledge_registry=runtime.active_knowledge_registry,
        active_knowledge_sql_store=runtime.active_knowledge_sql_store,
        active_mcp_connector_store=runtime.active_mcp_connector_store,
        active_model_config_store=runtime.active_model_config_store,
        active_settings=runtime.active_settings,
        active_skill_registry=runtime.active_skill_registry,
        active_store=runtime.active_store,
    )
    register_engagement_channel_journal_routes(
        app,
        _regenerate_learning_recommendations=(
            callbacks.regenerate_learning_recommendations
        ),
        active_channel_journal_store=runtime.active_channel_journal_store,
        active_store=runtime.active_store,
    )
    register_engagement_canary_routes(
        app,
        active_canary_store=runtime.active_canary_store,
        active_store=runtime.active_store,
    )
    register_engagement_stage_gate_routes(
        app,
        active_capability_telemetry_store=runtime.active_capability_telemetry_store,
        active_stage_gate_store=runtime.active_stage_gate_store,
        active_store=runtime.active_store,
    )
    register_engagement_asset_routes(
        app,
        active_knowledge_graph_replica=runtime.active_knowledge_graph_replica,
        active_store=runtime.active_store,
    )
    register_engagement_report_routes(
        app,
        _build_evidence_material_index=callbacks.build_evidence_material_index,
        _resolve_report_view=callbacks.resolve_report_view,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
        current_engagement_readiness=callbacks.current_engagement_readiness,
        current_engagement_report=callbacks.current_engagement_report,
    )
    register_engagement_zap_proxy_routes(
        app,
        _zap_client=callbacks.zap_client,
        active_channel_journal_store=runtime.active_channel_journal_store,
        active_proxy_session_store=runtime.active_proxy_session_store,
        active_store=runtime.active_store,
        http_exchange_store=runtime.http_exchange_store,
    )
    register_engagement_misc_routes(
        app,
        JSONResponse=JSONResponse,
        _auto_cve_enrich_web_assessment=callbacks.auto_cve_enrich_web_assessment,
        _distill_skill_draft_from_web_assessment=callbacks.distill_skill_draft,
        _enqueue_report_writer=callbacks.enqueue_report_writer,
        _run_report_writer=callbacks.run_report_writer,
        _seed_one_click_root_urls=callbacks.seed_one_click_root_urls,
        _tenant_owner_from_request=callbacks.tenant_owner_from_request,
        _try_sync_asset_graph_neo4j=callbacks.try_sync_asset_graph_neo4j,
        active_capability_telemetry_store=runtime.active_capability_telemetry_store,
        active_channel_journal_store=runtime.active_channel_journal_store,
        active_knowledge_catalog_store=runtime.active_knowledge_catalog_store,
        active_knowledge_embedding_provider=runtime.active_knowledge_embedding_provider,
        active_knowledge_registry=runtime.active_knowledge_registry,
        active_knowledge_sql_store=runtime.active_knowledge_sql_store,
        active_mcp_connector_store=runtime.active_mcp_connector_store,
        active_mcp_resource_caller=runtime.active_mcp_resource_caller,
        active_model_config_store=runtime.active_model_config_store,
        active_roe_store=runtime.active_roe_store,
        active_settings=runtime.active_settings,
        active_skill_registry=runtime.active_skill_registry,
        active_store=runtime.active_store,
        active_subagent_consistency_store=runtime.active_subagent_consistency_store,
        analytics_view_cache=runtime.analytics_view_cache,
        channel_graph_view_cache=runtime.channel_graph_view_cache,
        conversations_view_cache=runtime.conversations_view_cache,
        current_engagement_agent_runtime=callbacks.current_engagement_agent_runtime,
        current_mission_projection=callbacks.current_mission_projection,
        engagements_view_cache=runtime.engagements_view_cache,
        daemon_engagements_view_cache=runtime.daemon_engagements_view_cache,
        http_exchange_store=runtime.http_exchange_store,
        missions_view_cache=runtime.missions_view_cache,
        report_writer_single_flight=runtime.report_writer_single_flight,
        report_writer_single_flight_guard=runtime.report_writer_single_flight_guard,
        route_callbacks=runtime.route_callbacks,
        spans_view_cache=runtime.spans_view_cache,
    )
