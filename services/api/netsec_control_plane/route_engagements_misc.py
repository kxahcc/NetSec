from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote, urlparse
from fastapi import Query, Request
from starlette.exceptions import HTTPException as StarletteHTTPException
from netsec_skill_service import SkillStatus
from netsec_knowledge_service import (
    KnowledgeStatus,
)
from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestStatus,
    AssetStatus,
    ContractViolation,
    ToolResourceReadRequest,
    ToolResourceReadResponse,
    require_asset_approved,
    require_quota_available,
)
from netsec_web_intel_agent import (
    LocalPassiveCommandRunner,
    PassiveDiscoveryWorker,
    LocalWebSurfaceCommandRunner,
    WebSurfaceArtifactStore,
    WebSurfaceProbeWorker,
)
from .agent_runtime import (
    AgentRuntimeTaskReleaseRequest,
    task_with_release,
)
from .attack_chains import (
    build_attack_chains_from_events,
)
from .engagements import EngagementCreateRequest
from .engagement_lifecycle import CANCELLED_EVENT, RESTORED_EVENT
from .event_emitter import emit_control_plane_event
from .span_tree import build_span_tree, filter_span_tree
from .mission_identity import (
    graph_thread_id_for,
    stable_product_id,
)
from .mcp_probe import (
    DEFAULT_MCP_PROTOCOL_VERSION,
)
from .resource_reader import read_engagement_resource, resource_read_audit_payload
from .payload_generator import (
    PayloadRequest,
    PayloadResponse,
    generate_payloads,
)
from .secret_scan import (
    SecretScanRequest,
    SecretScanResponse,
    scan_artifact_path,
)
from .roe import (
    RoECreateRequest,
)
from .channel_graph import build_channel_graph
from .channel_projection import canonical_channel_entries
from .subagent_consistency import (
    AgentConsistencyReport,
    check_agent_consistency,
)
from .tool_capabilities import (
    AgentToolCapabilityCatalog,
    AgentToolCatalogRequest,
    build_platform_tool_inventory,
)

from .app_helpers import (
    _active_quotas_for_engagement,
    _append_web_repair_action_candidates,
    _assessment_for_stage2_handoff,
    _asset_target_binding,
    _build_agent_context_response,
    _build_stage2_handoffs,
    _dedupe_preserve_order,
    _engagement_run_analytics_payload,
    _engagement_summary,
    _engagement_worker_pool_switch,
    _evaluate_agent_proposal,
    _find_reusable_action_request,
    _host_target_tool_call_count,
    _langgraph_checkpoint_uri,
    _operator_intake_history_response,
    _purge_engagement_checkpoints,
    _record_web_surface_probe_assessment,
    _skill_summary,
    _stage1_action_lineage,
    _strings_from_any,
    _successful_web_surface_asset_ids,
    engagement_fanout_map,
    build_engagement_agent_tool_catalog,
    time_list_projection,
)
from .app_models import (
    ActionRequestProposalRequest,
    ActionRequestProposalResponse,
    AgentContextRequest,
    AgentProposalEvaluationRequest,
    AgentProposalEvaluationResponse,
    AgentRuntimeDispatchRequest,
    AssetIngestionResponse,
    EngagementDeleteResponse,
    EngagementListResponse,
    EngagementResponse,
    EngagementSummary,
    HandoffPreviewRequest,
    HandoffPreviewResponse,
    ObligationGapRequest,
    OperatorIntakeHistoryResponse,
    PassiveDiscoveryRequest,
    PassiveDiscoveryResponse,
    WebSurfaceProbeRequest,
    WebSurfaceProbeResponse,
    WorkerPoolSwitch,
)

_daemon_summary_cache: dict[str, tuple[str, EngagementSummary]] = {}
_daemon_summary_cache_lock = threading.Lock()


def _events_by_engagement(events: tuple[Any, ...]) -> dict[str, tuple[Any, ...]]:
    grouped: dict[str, tuple[Any, ...]] = {}
    for event in events:
        grouped.setdefault(event.engagement_id, ())
        grouped[event.engagement_id] = (*grouped[event.engagement_id], event)
    return grouped


def _latest_event_by_engagement(events: tuple[Any, ...]) -> dict[str, Any]:
    latest: dict[str, Any] = {}
    for event in events:
        current = latest.get(event.engagement_id)
        if current is None or (event.created_at, event.event_id) > (
            current.created_at,
            current.event_id,
        ):
            latest[event.engagement_id] = event
    return latest


def _lightweight_engagement_summary(
    *,
    record: Any,
    host_runs: tuple[Any, ...],
    renamed_event: Any | None,
    lifecycle_event: Any | None,
    graph_event: Any | None,
) -> EngagementSummary:
    statuses = tuple(
        str(getattr(run.status, "value", run.status) or "") for run in host_runs
    )
    cancelled = (
        lifecycle_event is not None and lifecycle_event.event_type == CANCELLED_EVENT
    )
    running = sum(status == "running" for status in statuses)
    prepared = sum(status == "prepared" for status in statuses)
    graph_payload = (
        graph_event.payload
        if graph_event is not None and isinstance(graph_event.payload, dict)
        else {}
    )
    if cancelled:
        current_phase = "cancelled"
    elif running:
        current_phase = "host_pentest_running"
    elif prepared:
        current_phase = "host_run_start"
    elif host_runs:
        current_phase = "host_run_review"
    else:
        current_phase = str(graph_payload.get("current_phase") or "asset_discovery")

    scope_snapshot = record.scope_snapshot
    if renamed_event is not None:
        payload = (
            renamed_event.payload if isinstance(renamed_event.payload, dict) else {}
        )
        title = str(payload.get("title") or "").strip()
        if title:
            scope_snapshot = scope_snapshot.model_copy(update={"title": title})

    return EngagementSummary(
        engagement_id=record.engagement_id,
        scope_snapshot=scope_snapshot,
        created_at=record.created_at,
        current_phase=current_phase,
        ready_for_handoff=bool(prepared),
        metrics={
            "host_run_count": len(host_runs),
            "running_host_run_count": running,
            "prepared_host_run_count": prepared,
            "succeeded_host_run_count": sum(
                status == "succeeded" for status in statuses
            ),
            "failed_host_run_count": sum(status == "failed" for status in statuses),
            "cancelled_host_run_count": sum(
                status == "cancelled" for status in statuses
            ),
            "latest_graph_run_status": str(graph_payload.get("status") or ""),
            "latest_graph_run_at": (
                graph_event.created_at.isoformat() if graph_event is not None else ""
            ),
        },
        demo_mode=record.demo_mode,
        cancelled=cancelled,
    )


def _external_mcp_skip_reasons(snapshot: dict[str, Any], mcp_store: Any) -> list[str]:
    """Return explicit skip reasons when approved external MCP went unused.

    H-4 requires external MCP either be exercised or carry a skip reason.  When
    an approved+enabled connector exists but its tools produced zero
    ``external_mcp`` calls, this records why local intelligence satisfied the
    need instead of silently counting the MCP surface as "configured but
    unused".
    """

    try:
        response = mcp_store.response()
    except Exception:  # noqa: BLE001 - telemetry must never fail the endpoint.
        return []
    enabled_approved = tuple(
        item
        for item in (response.connectors if hasattr(response, "connectors") else ())
        if bool(getattr(item, "enabled", False))
        and str(getattr(item, "approval_status", "") or "") == "approved"
        and str(getattr(item, "availability", "") or "") == "configured"
    )
    if not enabled_approved:
        return []
    used_sources = set(snapshot.get("by_source") or {})
    if "external_mcp" in used_sources:
        return []
    used_tool_ids = {
        str(row.get("tool_id") or "")
        for row in (snapshot.get("top_tools") or [])
        if isinstance(row, dict)
    }
    if "cve_lookup" in used_tool_ids or any(
        tool_id.startswith("knowledge") for tool_id in used_tool_ids
    ):
        return [
            "external_mcp_not_used: local cve_lookup/knowledge satisfied the "
            "fingerprint-to-CVE and intelligence need for this run"
        ]
    return [
        "external_mcp_not_used: no target-derived CVE/OSINT/GitHub lookups "
        "were required for the produced evidence"
    ]


def _run_passive_discovery_core(
    engagement_id: str,
    request: PassiveDiscoveryRequest,
    *,
    active_store: Any,
) -> PassiveDiscoveryResponse:
    """Run the deterministic passive-discovery pipeline and persist its facts.

    This is the shared implementation behind both the HTTP
    ``/passive-discovery:run`` route and the control-plane's own bootstrap /
    passive-recon worker dispatch, so the two call sites cannot drift.
    """
    record = active_store.get_engagement(engagement_id)
    runner = None if request.profile.dry_run else LocalPassiveCommandRunner()
    discovery_run = PassiveDiscoveryWorker(runner=runner).run(
        record.scope_snapshot, profile=request.profile
    )
    event = emit_control_plane_event(
        active_store,
        engagement_id,
        event_type="passive_discovery.completed",
        actor=request.actor_id,
        payload={
            "discovery_count": len(discovery_run.discoveries),
            "relation_count": len(discovery_run.relations),
            "connector_names": [
                result.connector_name for result in discovery_run.connector_results
            ],
            "planned_commands": [
                command.model_dump(mode="json")
                for command in discovery_run.planned_commands
            ],
            "relations": [
                relation.model_dump(mode="json") for relation in discovery_run.relations
            ],
            "warnings": list(discovery_run.warnings),
            "truncated": discovery_run.truncated,
            "dry_run": request.profile.dry_run,
        },
    )
    ingestion: AssetIngestionResponse | None = None
    if request.ingest_candidates and discovery_run.discoveries:
        ingestion_result = active_store.ingest_discovered_assets(
            engagement_id,
            discovery_run.discoveries,
            actor=request.actor_id,
        )
        ingestion = AssetIngestionResponse(
            engagement_id=ingestion_result.engagement_id,
            assets=ingestion_result.assets,
            boundary_assessments=tuple(
                item.model_dump(mode="json")
                for item in ingestion_result.boundary_assessments
            ),
            event=ingestion_result.event,
        )
    return PassiveDiscoveryResponse(
        engagement_id=engagement_id,
        run=discovery_run,
        ingestion=ingestion,
        event=event,
    )


def _frozen_mission_coverage(
    events: tuple[Any, ...], mission_id: str
) -> dict[str, Any] | None:
    """The last coverage snapshot written for this mission, if it has one.

    A snapshot is written once when the mission's graph run stops for good
    (``mission.coverage_snapshot.recorded``), so the reading a finished mission publishes is
    the reading it had when it finished -- not whatever its sibling lane has recorded since.
    """

    wanted = str(mission_id or "").strip()
    if not wanted:
        return None
    latest: dict[str, Any] | None = None
    for event in events or ():
        if (
            str(getattr(event, "event_type", "") or "")
            != "mission.coverage_snapshot.recorded"
        ):
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        owner = str(payload.get("mission_id") or getattr(event, "mission_id", "") or "")
        if owner == wanted:
            latest = payload
    return latest


def register_engagement_misc_routes(
    app: Any,
    *,
    JSONResponse: Any,
    _auto_cve_enrich_web_assessment: Any,
    _distill_skill_draft_from_web_assessment: Any,
    _enqueue_report_writer: Any,
    _run_report_writer: Any,
    _seed_one_click_root_urls: Any,
    _tenant_owner_from_request: Any,
    _try_sync_asset_graph_neo4j: Any,
    active_capability_telemetry_store: Any,
    active_channel_journal_store: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_mcp_resource_caller: Any,
    active_model_config_store: Any,
    active_roe_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
    active_subagent_consistency_store: Any,
    analytics_view_cache: Any,
    channel_graph_view_cache: Any,
    conversations_view_cache: Any,
    current_engagement_agent_runtime: Any,
    current_mission_projection: Any,
    engagements_view_cache: Any,
    daemon_engagements_view_cache: Any,
    http_exchange_store: Any,
    missions_view_cache: Any,
    report_writer_single_flight: Any,
    report_writer_single_flight_guard: Any,
    spans_view_cache: Any,
    route_callbacks: dict[str, Any] | None = None,
) -> None:
    route_callbacks = route_callbacks if route_callbacks is not None else {}
    worker_pool_switch_cache: dict[str, tuple[float, Any]] = {}
    worker_pool_switch_cache_lock = threading.Lock()
    app.state.worker_pool_switch_cache = worker_pool_switch_cache
    app.state.worker_pool_switch_cache_lock = worker_pool_switch_cache_lock

    def _cached_worker_pool_switch(record: Any) -> Any:
        cache_key = str(record.engagement_id)
        now = time.monotonic()
        with worker_pool_switch_cache_lock:
            cached = worker_pool_switch_cache.get(cache_key)
        if cached is not None and now - cached[0] <= 30.0:
            return cached[1]

        switch = _engagement_worker_pool_switch(record, active_store=active_store)
        if switch is not None:
            with worker_pool_switch_cache_lock:
                worker_pool_switch_cache[cache_key] = (now, switch)
        return switch

    _register_engagement_action_report_routes(
        app,
        JSONResponse=JSONResponse,
        _auto_cve_enrich_web_assessment=_auto_cve_enrich_web_assessment,
        _distill_skill_draft_from_web_assessment=_distill_skill_draft_from_web_assessment,
        _enqueue_report_writer=_enqueue_report_writer,
        _run_report_writer=_run_report_writer,
        _seed_one_click_root_urls=_seed_one_click_root_urls,
        _tenant_owner_from_request=_tenant_owner_from_request,
        _try_sync_asset_graph_neo4j=_try_sync_asset_graph_neo4j,
        active_capability_telemetry_store=active_capability_telemetry_store,
        active_channel_journal_store=active_channel_journal_store,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_mcp_resource_caller=active_mcp_resource_caller,
        active_model_config_store=active_model_config_store,
        active_roe_store=active_roe_store,
        active_settings=active_settings,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        active_subagent_consistency_store=active_subagent_consistency_store,
        analytics_view_cache=analytics_view_cache,
        channel_graph_view_cache=channel_graph_view_cache,
        conversations_view_cache=conversations_view_cache,
        current_engagement_agent_runtime=current_engagement_agent_runtime,
        current_mission_projection=current_mission_projection,
        engagements_view_cache=engagements_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
        http_exchange_store=http_exchange_store,
        missions_view_cache=missions_view_cache,
        report_writer_single_flight=report_writer_single_flight,
        report_writer_single_flight_guard=report_writer_single_flight_guard,
        spans_view_cache=spans_view_cache,
        route_callbacks=route_callbacks,
        worker_pool_switch_cache=worker_pool_switch_cache,
        worker_pool_switch_cache_lock=worker_pool_switch_cache_lock,
        _cached_worker_pool_switch=_cached_worker_pool_switch,
    )
    _register_engagement_collection_routes(
        app,
        JSONResponse=JSONResponse,
        _auto_cve_enrich_web_assessment=_auto_cve_enrich_web_assessment,
        _distill_skill_draft_from_web_assessment=_distill_skill_draft_from_web_assessment,
        _enqueue_report_writer=_enqueue_report_writer,
        _run_report_writer=_run_report_writer,
        _seed_one_click_root_urls=_seed_one_click_root_urls,
        _tenant_owner_from_request=_tenant_owner_from_request,
        _try_sync_asset_graph_neo4j=_try_sync_asset_graph_neo4j,
        active_capability_telemetry_store=active_capability_telemetry_store,
        active_channel_journal_store=active_channel_journal_store,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_mcp_resource_caller=active_mcp_resource_caller,
        active_model_config_store=active_model_config_store,
        active_roe_store=active_roe_store,
        active_settings=active_settings,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        active_subagent_consistency_store=active_subagent_consistency_store,
        analytics_view_cache=analytics_view_cache,
        channel_graph_view_cache=channel_graph_view_cache,
        conversations_view_cache=conversations_view_cache,
        current_engagement_agent_runtime=current_engagement_agent_runtime,
        current_mission_projection=current_mission_projection,
        engagements_view_cache=engagements_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
        http_exchange_store=http_exchange_store,
        missions_view_cache=missions_view_cache,
        report_writer_single_flight=report_writer_single_flight,
        report_writer_single_flight_guard=report_writer_single_flight_guard,
        spans_view_cache=spans_view_cache,
        route_callbacks=route_callbacks,
        worker_pool_switch_cache=worker_pool_switch_cache,
        worker_pool_switch_cache_lock=worker_pool_switch_cache_lock,
        _cached_worker_pool_switch=_cached_worker_pool_switch,
    )
    _register_engagement_resource_routes(
        app,
        JSONResponse=JSONResponse,
        _auto_cve_enrich_web_assessment=_auto_cve_enrich_web_assessment,
        _distill_skill_draft_from_web_assessment=_distill_skill_draft_from_web_assessment,
        _enqueue_report_writer=_enqueue_report_writer,
        _run_report_writer=_run_report_writer,
        _seed_one_click_root_urls=_seed_one_click_root_urls,
        _tenant_owner_from_request=_tenant_owner_from_request,
        _try_sync_asset_graph_neo4j=_try_sync_asset_graph_neo4j,
        active_capability_telemetry_store=active_capability_telemetry_store,
        active_channel_journal_store=active_channel_journal_store,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_mcp_resource_caller=active_mcp_resource_caller,
        active_model_config_store=active_model_config_store,
        active_roe_store=active_roe_store,
        active_settings=active_settings,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        active_subagent_consistency_store=active_subagent_consistency_store,
        analytics_view_cache=analytics_view_cache,
        channel_graph_view_cache=channel_graph_view_cache,
        conversations_view_cache=conversations_view_cache,
        current_engagement_agent_runtime=current_engagement_agent_runtime,
        current_mission_projection=current_mission_projection,
        engagements_view_cache=engagements_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
        http_exchange_store=http_exchange_store,
        missions_view_cache=missions_view_cache,
        report_writer_single_flight=report_writer_single_flight,
        report_writer_single_flight_guard=report_writer_single_flight_guard,
        spans_view_cache=spans_view_cache,
        route_callbacks=route_callbacks,
        worker_pool_switch_cache=worker_pool_switch_cache,
        worker_pool_switch_cache_lock=worker_pool_switch_cache_lock,
        _cached_worker_pool_switch=_cached_worker_pool_switch,
    )
    _register_engagement_analysis_routes(
        app,
        JSONResponse=JSONResponse,
        _auto_cve_enrich_web_assessment=_auto_cve_enrich_web_assessment,
        _distill_skill_draft_from_web_assessment=_distill_skill_draft_from_web_assessment,
        _enqueue_report_writer=_enqueue_report_writer,
        _run_report_writer=_run_report_writer,
        _seed_one_click_root_urls=_seed_one_click_root_urls,
        _tenant_owner_from_request=_tenant_owner_from_request,
        _try_sync_asset_graph_neo4j=_try_sync_asset_graph_neo4j,
        active_capability_telemetry_store=active_capability_telemetry_store,
        active_channel_journal_store=active_channel_journal_store,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_mcp_resource_caller=active_mcp_resource_caller,
        active_model_config_store=active_model_config_store,
        active_roe_store=active_roe_store,
        active_settings=active_settings,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        active_subagent_consistency_store=active_subagent_consistency_store,
        analytics_view_cache=analytics_view_cache,
        channel_graph_view_cache=channel_graph_view_cache,
        conversations_view_cache=conversations_view_cache,
        current_engagement_agent_runtime=current_engagement_agent_runtime,
        current_mission_projection=current_mission_projection,
        engagements_view_cache=engagements_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
        http_exchange_store=http_exchange_store,
        missions_view_cache=missions_view_cache,
        report_writer_single_flight=report_writer_single_flight,
        report_writer_single_flight_guard=report_writer_single_flight_guard,
        spans_view_cache=spans_view_cache,
        route_callbacks=route_callbacks,
        worker_pool_switch_cache=worker_pool_switch_cache,
        worker_pool_switch_cache_lock=worker_pool_switch_cache_lock,
        _cached_worker_pool_switch=_cached_worker_pool_switch,
    )


def _register_engagement_action_report_routes(
    app: Any,
    *,
    JSONResponse: Any,
    _auto_cve_enrich_web_assessment: Any,
    _distill_skill_draft_from_web_assessment: Any,
    _enqueue_report_writer: Any,
    _run_report_writer: Any,
    _seed_one_click_root_urls: Any,
    _tenant_owner_from_request: Any,
    _try_sync_asset_graph_neo4j: Any,
    active_capability_telemetry_store: Any,
    active_channel_journal_store: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_mcp_resource_caller: Any,
    active_model_config_store: Any,
    active_roe_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
    active_subagent_consistency_store: Any,
    analytics_view_cache: Any,
    channel_graph_view_cache: Any,
    conversations_view_cache: Any,
    current_engagement_agent_runtime: Any,
    current_mission_projection: Any,
    engagements_view_cache: Any,
    daemon_engagements_view_cache: Any,
    http_exchange_store: Any,
    missions_view_cache: Any,
    report_writer_single_flight: Any,
    report_writer_single_flight_guard: Any,
    spans_view_cache: Any,
    worker_pool_switch_cache: Any,
    worker_pool_switch_cache_lock: Any,
    _cached_worker_pool_switch: Any,
    route_callbacks: dict[str, Any] | None = None,
) -> None:
    @app.post(
        "/engagements/{engagement_id}/action-requests:propose",
        response_model=ActionRequestProposalResponse,
    )
    def propose_action_request(
        engagement_id: str,
        request: ActionRequestProposalRequest,
    ) -> ActionRequestProposalResponse:
        active_store.get_engagement(engagement_id)
        asset_ids = _dedupe_preserve_order(request.asset_ids)
        if not asset_ids:
            raise ContractViolation(
                "action request proposal requires at least one asset"
            )
        assets = tuple(
            active_store.get_asset(engagement_id, asset_id) for asset_id in asset_ids
        )
        if request.gate_type in {"asset_approval", "scope_amendment"}:
            allowed_ids = tuple(
                asset.asset_id
                for asset in assets
                if asset.status is AssetStatus.CANDIDATE
            )
            if not allowed_ids:
                raise ContractViolation(
                    "asset approval/scope amendment proposal requires at least one candidate asset"
                )
        else:
            for asset in assets:
                require_asset_approved(asset)
            if request.prepare_host_runs:
                _assessment_for_stage2_handoff(active_store, engagement_id, assets)
            allowed_ids = tuple(asset.asset_id for asset in assets)

        projection = current_mission_projection(engagement_id)
        mission_id, conversation_id, graph_run_id = _stage1_action_lineage(
            engagement_id,
            projection=projection,
        )
        existing = _find_reusable_action_request(
            projection.action_requests,
            gate_type=request.gate_type,
            asset_ids=allowed_ids,
            conversation_id=conversation_id,
        )
        if (
            existing is not None
            and request.gate_type == "scope_amendment"
            and set(_strings_from_any(existing.resume_payload.get("scope_roots")))
            != set(request.scope_roots)
        ):
            # A reused scope amendment must present exactly the same new roots;
            # otherwise create a fresh ActionRequest for the new proposal.
            existing = None
        if existing is not None:
            event = emit_control_plane_event(
                active_store,
                engagement_id,
                event_type="action_request.reused",
                actor=request.actor_id,
                mission_id=existing.mission_id,
                conversation_id=existing.conversation_id,
                graph_run_id=existing.graph_run_id,
                payload={
                    "schema_version": "netsec.action_request_proposal/1",
                    "action_request_id": existing.action_request_id,
                    "gate_type": existing.gate_type,
                    "asset_ids": list(allowed_ids),
                    "reason": request.reason,
                },
            )
            return ActionRequestProposalResponse(
                engagement_id=engagement_id,
                action_request=existing,
                event=event,
                existing=True,
            )

        fingerprint = hashlib.sha1(
            json.dumps(
                {
                    "engagement_id": engagement_id,
                    "gate_type": request.gate_type,
                    "asset_ids": list(allowed_ids),
                    "prepare_host_runs": request.prepare_host_runs,
                    "finding_ids": list(request.finding_ids),
                    "risk_mode": request.risk_mode.value if request.risk_mode else "",
                    "skill_refs": list(request.skill_refs),
                    "scope_roots": list(request.scope_roots),
                },
                sort_keys=True,
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()[:16]
        resume_payload: dict[str, Any] = {
            "graph_kind": "control_plane_proposal",
            "node_id": request.gate_type,
            "decision_options": ["approve", "reject"],
            "source_thread_id": graph_thread_id_for(conversation_id),
            "source_checkpoint_namespace": "",
            "proposal_fingerprint": fingerprint,
        }
        if request.gate_type in {"asset_approval", "scope_amendment"}:
            resume_payload.update(
                {
                    "candidate_asset_ids": list(allowed_ids),
                    **(
                        {"scope_roots": list(request.scope_roots)}
                        if request.gate_type == "scope_amendment"
                        else {}
                    ),
                    "approved_asset_ids": [
                        asset.asset_id
                        for asset in active_store.list_assets(engagement_id)
                        if asset.status is AssetStatus.APPROVED
                    ],
                }
            )
        else:
            resume_payload.update(
                {
                    "eligible_asset_ids": list(allowed_ids),
                    "approved_asset_ids": list(allowed_ids),
                    "prepare_host_runs": request.prepare_host_runs,
                    "finding_ids": list(request.finding_ids),
                    "skill_refs": list(request.skill_refs),
                    "risk_mode": request.risk_mode.value if request.risk_mode else None,
                    "model_overrides": request.model_overrides.model_dump(mode="json"),
                    "max_steps": request.max_steps,
                }
            )
        action_request = ActionRequest(
            action_request_id=stable_product_id(
                "action_request",
                graph_run_id,
                request.gate_type,
                fingerprint,
            ),
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            gate_type=request.gate_type,
            risk="operator_gate",
            title=request.title
            or (
                "Approve candidate assets and extend scope"
                if request.gate_type == "scope_amendment"
                else "Approve candidate assets"
                if request.gate_type == "asset_approval"
                else "Confirm Host targets"
            ),
            proposed_action=request.proposed_action
            or (
                (
                    f"Approve {len(allowed_ids)} new candidate asset(s) and add "
                    + ", ".join(request.scope_roots[:5])
                    + " to the authorized scope."
                )
                if request.gate_type == "scope_amendment"
                else f"Approve or reject {len(allowed_ids)} candidate asset(s)."
                if request.gate_type == "asset_approval"
                else f"Confirm {len(allowed_ids)} approved target(s) and prepare isolated Host Mission(s)."
            ),
            target=_asset_target_binding(assets[0]) if len(assets) == 1 else None,
            status=ActionRequestStatus.WAITING_USER,
            resume_payload=resume_payload,
        )
        event = emit_control_plane_event(
            active_store,
            engagement_id,
            event_type="action_request.created",
            actor=request.actor_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            payload={
                "schema_version": "netsec.action_request_proposal/1",
                "source": "web_or_agent_proposal",
                "action_request": action_request.model_dump(mode="json"),
                "asset_ids": list(allowed_ids),
                "reason": request.reason,
            },
        )
        return ActionRequestProposalResponse(
            engagement_id=engagement_id,
            action_request=action_request,
            event=event,
            existing=False,
        )

    # Runtime dispatchers use the same request path as the HTTP endpoint.
    # Keeping the closure reference explicit avoids module-level name leakage.
    route_callbacks["propose_action_request"] = propose_action_request

    @app.get("/engagements/{engagement_id}/http-exchanges")
    def list_engagement_http_exchanges(
        engagement_id: str,
        limit: int = Query(default=50, ge=1, le=300),
    ) -> dict[str, object]:
        active_store.get_engagement(engagement_id)
        return {
            "engagement_id": engagement_id,
            "exchanges": [
                exchange.to_dict()
                for exchange in http_exchange_store.list(engagement_id, limit=limit)
            ],
        }

    @app.post(
        "/engagements/{engagement_id}/report-writer:run",
        response_model=dict,
    )
    def run_report_writer(
        engagement_id: str,
        request: AgentRuntimeDispatchRequest,
        regenerate: bool = Query(False),
    ) -> dict[str, Any]:
        # Single-flight with the direct Host-terminal trigger: the daemon
        # dispatch and the embedded background thread must never generate two
        # report families concurrently for the same project.
        with report_writer_single_flight_guard:
            lock = report_writer_single_flight.setdefault(
                engagement_id, threading.Lock()
            )
        with lock:
            return _run_report_writer(
                engagement_id,
                actor_id=request.actor_id,
                regenerate=regenerate,
                # Mission writers own their results/audit documents at the Host
                # boundary. The project writer produces the cross-mission view;
                # regenerating every mission here duplicated four model calls and
                # held a synchronous maintenance request open for minutes.
                include_missions=False,
            )

    @app.post("/engagements/{engagement_id}/report-writer:enqueue", response_model=dict)
    def enqueue_report_writer(
        engagement_id: str,
        request: AgentRuntimeDispatchRequest,
    ) -> dict[str, Any]:
        """Queue report writing asynchronously (background thread)."""
        _enqueue_report_writer(engagement_id, actor_id=request.actor_id)
        return {
            "schema_version": "netsec.report_writer_enqueue/1",
            "engagement_id": engagement_id,
            "status": "queued",
        }

    @app.get("/engagements/{engagement_id}/tenant")
    def engagement_tenant_owner(
        request: Request,
        engagement_id: str,
    ) -> dict[str, Any]:
        """Return the tenant owner of an engagement for internal services.

        System principals (embedded workers) resolve the task owner's model
        routing through this endpoint; it never exposes secrets or config.
        """
        owner, is_admin = _tenant_owner_from_request(request)
        record = active_store.get_engagement(engagement_id)
        if not is_admin and record.owner_user_id != owner:
            return JSONResponse(
                status_code=404, content={"detail": "resource not found"}
            )
        return {
            "schema_version": "netsec.engagement_tenant/1",
            "engagement_id": engagement_id,
            "owner_user_id": record.owner_user_id,
        }

    @app.get(
        "/engagements/{engagement_id}/operator-intake",
        response_model=OperatorIntakeHistoryResponse,
    )
    def get_operator_intake_history(
        engagement_id: str,
    ) -> OperatorIntakeHistoryResponse:
        active_store.get_engagement(engagement_id)
        return _operator_intake_history_response(
            engagement_id, active_store.list_events(engagement_id)
        )


def _register_engagement_collection_routes(
    app: Any,
    *,
    JSONResponse: Any,
    _auto_cve_enrich_web_assessment: Any,
    _distill_skill_draft_from_web_assessment: Any,
    _enqueue_report_writer: Any,
    _run_report_writer: Any,
    _seed_one_click_root_urls: Any,
    _tenant_owner_from_request: Any,
    _try_sync_asset_graph_neo4j: Any,
    active_capability_telemetry_store: Any,
    active_channel_journal_store: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_mcp_resource_caller: Any,
    active_model_config_store: Any,
    active_roe_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
    active_subagent_consistency_store: Any,
    analytics_view_cache: Any,
    channel_graph_view_cache: Any,
    conversations_view_cache: Any,
    current_engagement_agent_runtime: Any,
    current_mission_projection: Any,
    engagements_view_cache: Any,
    daemon_engagements_view_cache: Any,
    http_exchange_store: Any,
    missions_view_cache: Any,
    report_writer_single_flight: Any,
    report_writer_single_flight_guard: Any,
    spans_view_cache: Any,
    worker_pool_switch_cache: Any,
    worker_pool_switch_cache_lock: Any,
    _cached_worker_pool_switch: Any,
    route_callbacks: dict[str, Any] | None = None,
) -> None:
    @app.get("/engagements", response_model=EngagementListResponse)
    def list_engagements(
        request: Request,
        daemon: bool = Query(default=False),
        lightweight: bool = Query(default=False),
    ) -> EngagementListResponse:
        owner, _is_admin = _tenant_owner_from_request(request)
        if lightweight and not daemon:
            records = active_store.list_engagements(owner_user_id=owner)
            host_runs_by_engagement = _events_by_engagement(
                active_store.list_host_runs_globally()
            )
            renamed_by_engagement = _latest_event_by_engagement(
                active_store.list_events_by_types_globally(("engagement.renamed",))
            )
            lifecycle_by_engagement = _latest_event_by_engagement(
                (
                    *active_store.list_latest_events_by_type_globally(CANCELLED_EVENT),
                    *active_store.list_latest_events_by_type_globally(RESTORED_EVENT),
                )
            )
            graph_by_engagement = _latest_event_by_engagement(
                active_store.list_latest_events_by_type_globally(
                    "agent_framework.graph_run"
                )
            )

            def _build_lightweight_engagement_list() -> EngagementListResponse:
                return EngagementListResponse(
                    engagements=tuple(
                        _lightweight_engagement_summary(
                            record=record,
                            host_runs=host_runs_by_engagement.get(
                                record.engagement_id, ()
                            ),
                            renamed_event=renamed_by_engagement.get(
                                record.engagement_id
                            ),
                            lifecycle_event=lifecycle_by_engagement.get(
                                record.engagement_id
                            ),
                            graph_event=graph_by_engagement.get(record.engagement_id),
                        )
                        for record in records
                    )
                )

            return engagements_view_cache.serve(
                f"engagements:{owner or 'system'}:lightweight",
                _build_lightweight_engagement_list,
            )
        if daemon:
            projection_started = time.monotonic()
            records = active_store.list_engagements(owner_user_id=owner)
            host_runs_by_engagement = _events_by_engagement(
                active_store.list_host_runs_globally()
            )
            batch_signature_reader = getattr(
                active_store, "event_ledger_signatures", None
            )
            if callable(batch_signature_reader):
                ledger_signatures = batch_signature_reader()
            else:
                ledger_signatures = {
                    record.engagement_id: active_store.event_ledger_signature(
                        record.engagement_id
                    )
                    for record in records
                }
            graph_events_by_engagement = _latest_event_by_engagement(
                active_store.list_latest_events_by_type_globally(
                    "agent_framework.graph_run"
                )
            )
            cancelled_events_by_engagement = _latest_event_by_engagement(
                active_store.list_latest_events_by_type_globally(CANCELLED_EVENT)
            )
            worker_pool_events_by_engagement = _latest_event_by_engagement(
                active_store.list_latest_events_by_type_globally(
                    "agent_runtime.worker_pool_configured"
                )
            )
            task_update_events_by_engagement = _latest_event_by_engagement(
                active_store.list_latest_events_by_type_globally(
                    "agent_runtime.task_updated"
                )
            )

            def _explicit_node_recovery(event: Any | None) -> bool:
                if event is None:
                    return False
                payload = event.payload if isinstance(event.payload, dict) else {}
                update = (
                    payload.get("update")
                    if isinstance(payload.get("update"), dict)
                    else {}
                )
                metadata = (
                    update.get("metadata")
                    if isinstance(update.get("metadata"), dict)
                    else {}
                )
                return bool(
                    metadata.get("node_budget_recovery") is True
                    and str(update.get("status") or "") == "ready"
                )

            def _worker_pool_switch(
                record: Any, event: Any | None
            ) -> WorkerPoolSwitch | None:
                if event is None:
                    return WorkerPoolSwitch(
                        enabled=not bool(record.demo_mode),
                        paused=bool(record.demo_mode),
                    )
                payload = event.payload if isinstance(event.payload, dict) else {}
                policy = payload.get("policy")
                if not isinstance(policy, dict):
                    return None
                return WorkerPoolSwitch(
                    enabled=bool(policy.get("enabled", True)),
                    paused=bool(policy.get("paused", False)),
                )

            def _daemon_summary(
                record: Any,
                host_runs: tuple[Any, ...],
                *,
                graph_event: Any | None,
                cancelled_event: Any | None,
                worker_pool_event: Any | None,
                task_update_event: Any | None,
            ) -> EngagementSummary:
                statuses = tuple(
                    str(getattr(run.status, "value", run.status) or "")
                    for run in host_runs
                )
                graph_payload = (
                    graph_event.payload
                    if graph_event is not None and isinstance(graph_event.payload, dict)
                    else {}
                )
                cancelled = (
                    cancelled_event is not None
                    and cancelled_event.event_type == CANCELLED_EVENT
                )
                running = sum(status == "running" for status in statuses)
                prepared = sum(status == "prepared" for status in statuses)
                if cancelled:
                    current_phase = "cancelled"
                elif running:
                    current_phase = "host_pentest_running"
                elif prepared:
                    current_phase = "host_run_start"
                elif host_runs:
                    current_phase = "host_run_review"
                else:
                    current_phase = str(
                        graph_payload.get("current_phase") or "asset_discovery"
                    )
                final_state = (
                    graph_payload.get("final_state")
                    if isinstance(graph_payload.get("final_state"), dict)
                    else {}
                )
                state_metadata = (
                    final_state.get("metadata")
                    if isinstance(final_state.get("metadata"), dict)
                    else {}
                )
                ready_for_handoff = not host_runs and bool(
                    state_metadata.get("stage2_ready_asset_ids")
                )
                explicit_node_recovery = (
                    current_phase == "host_run_review"
                    and _explicit_node_recovery(task_update_event)
                )
                return EngagementSummary(
                    engagement_id=record.engagement_id,
                    scope_snapshot=record.scope_snapshot,
                    created_at=record.created_at,
                    current_phase=current_phase,
                    ready_for_handoff=ready_for_handoff,
                    metrics={
                        "host_run_count": len(host_runs),
                        "running_host_run_count": running,
                        "prepared_host_run_count": prepared,
                        "completed_host_run_count": sum(
                            status == "succeeded" for status in statuses
                        ),
                        "budget_exhausted_host_run_count": sum(
                            status == "budget_exhausted" for status in statuses
                        ),
                        "failed_host_run_count": sum(
                            status == "failed" for status in statuses
                        ),
                        "cancelled_host_run_count": sum(
                            status == "cancelled" for status in statuses
                        ),
                        "terminal_host_run_count": sum(
                            status
                            in {
                                "succeeded",
                                "budget_exhausted",
                                "failed",
                                "cancelled",
                            }
                            for status in statuses
                        ),
                        "latest_graph_run_status": str(
                            graph_payload.get("status") or ""
                        ),
                        "latest_graph_run_at": (
                            graph_event.created_at.isoformat()
                            if graph_event is not None
                            else ""
                        ),
                        "explicit_node_recovery": explicit_node_recovery,
                    },
                    demo_mode=record.demo_mode,
                    cancelled=cancelled,
                    worker_pool=_worker_pool_switch(record, worker_pool_event),
                )

            def _cached_daemon_summary(
                record: Any,
                *,
                host_runs: tuple[Any, ...],
                event_signature: str,
                graph_event: Any | None,
                cancelled_event: Any | None,
                worker_pool_event: Any | None,
                task_update_event: Any | None,
            ) -> EngagementSummary:
                host_signature = "|".join(
                    f"{run.run_id}:{getattr(run.status, 'value', run.status)}"
                    for run in host_runs
                )
                signature = f"{event_signature}|{host_signature}"
                with _daemon_summary_cache_lock:
                    cached = _daemon_summary_cache.get(record.engagement_id)
                    if cached is not None and cached[0] == signature:
                        return cached[1]
                summary = _daemon_summary(
                    record,
                    host_runs,
                    graph_event=graph_event,
                    cancelled_event=cancelled_event,
                    worker_pool_event=worker_pool_event,
                    task_update_event=task_update_event,
                )
                with _daemon_summary_cache_lock:
                    _daemon_summary_cache[record.engagement_id] = (signature, summary)
                    if len(_daemon_summary_cache) > 256:
                        for engagement_id in list(_daemon_summary_cache)[:128]:
                            _daemon_summary_cache.pop(engagement_id, None)
                return summary

            def _build_daemon_engagement_list() -> EngagementListResponse:
                result = EngagementListResponse(
                    engagements=tuple(
                        _cached_daemon_summary(
                            record,
                            host_runs=host_runs_by_engagement.get(
                                record.engagement_id,
                                (),
                            ),
                            event_signature=":".join(
                                str(part)
                                for part in ledger_signatures.get(
                                    record.engagement_id,
                                    (),
                                )
                            ),
                            graph_event=graph_events_by_engagement.get(
                                record.engagement_id
                            ),
                            cancelled_event=cancelled_events_by_engagement.get(
                                record.engagement_id
                            ),
                            worker_pool_event=worker_pool_events_by_engagement.get(
                                record.engagement_id
                            ),
                            task_update_event=task_update_events_by_engagement.get(
                                record.engagement_id
                            ),
                        )
                        for record in records
                    )
                )
                time_list_projection(
                    "engagements-daemon",
                    projection_started,
                    detail=f"engagements={len(result.engagements)}",
                )
                return result

            return daemon_engagements_view_cache.serve(
                f"daemon:{owner or 'system'}",
                _build_daemon_engagement_list,
            )
        # Fixed-key TTL cache: engagement summaries refresh at most every
        # max_age_seconds even while an active run continuously appends events.
        # A mutation-versioned key made every poll rebuild all 14 summaries
        # (~25s) and stalled the whole console. Project create/delete still
        # invalidate the cache explicitly.
        cache_key = f"engagements:{owner or 'system'}"

        def _build_engagement_list() -> EngagementListResponse:
            projection_started = time.monotonic()
            try:
                model_provider = active_model_config_store.get_role_status(
                    "host_pentest"
                )
            except ValueError:
                model_provider = None
            records = active_store.list_engagements(owner_user_id=owner)

            def _build_engagement_summary(record: Any) -> EngagementSummary:
                host_runs = active_store.list_host_runs(record.engagement_id)
                return _engagement_summary(
                    record,
                    assets=active_store.list_assets(record.engagement_id),
                    assessment=active_store.get_web_assessment(record.engagement_id),
                    host_runs=host_runs,
                    model_provider=model_provider,
                    events=active_store.list_recent_events(
                        record.engagement_id, limit=200
                    ),  # summary-only window
                    evidence_events=active_store.list_events_by_types(
                        record.engagement_id,
                        ("host.evidence.judged",),
                    ),
                    lifecycle_events=active_store.list_recent_events(
                        record.engagement_id, limit=40, event_type_prefix="engagement."
                    ),
                    usage_ledger=active_store.list_model_usage(record.engagement_id),
                    tool_call_count=(
                        active_store.count_events(
                            record.engagement_id,
                            "agent_runtime.tool_call_started",
                        )
                        + _host_target_tool_call_count(
                            active_store,
                            engagement_id=record.engagement_id,
                            host_runs=host_runs,
                        )
                    ),
                    # The scheduler's switch travels with the row it already reads, so one poll
                    # costs one list call instead of one list call plus one projection per project.
                    worker_pool=_cached_worker_pool_switch(record),
                )

            summaries = engagement_fanout_map(_build_engagement_summary, records)
            result = EngagementListResponse(engagements=summaries)
            time_list_projection(
                "engagements",
                projection_started,
                detail=f"engagements={len(summaries)}",
            )
            return result

        # Stale-while-revalidate: rebuilding this projection across every project takes 15-18s
        # and the console polls it, so a rebuild *inside* the request is the page stall the
        # operator sees.  A stale view is served at once and refreshed behind the request.
        return engagements_view_cache.serve(cache_key, _build_engagement_list)

    @app.post("/engagements", response_model=EngagementResponse)
    def create_engagement(
        request: Request, body: EngagementCreateRequest
    ) -> EngagementResponse:
        owner, _is_admin = _tenant_owner_from_request(request)
        engagements_view_cache.invalidate()
        daemon_engagements_view_cache.invalidate()
        conversations_view_cache.invalidate()
        missions_view_cache.invalidate()
        record = active_store.create_engagement(body, owner_user_id=owner)
        # RoE is part of the project creation contract: persist an active RoE
        # immediately so authorization exists before any worker advances.
        try:
            active_roe_store.upsert(
                record.engagement_id,
                RoECreateRequest(
                    actor_id="operator",
                    scope_roots=record.scope_snapshot.allowed_roots,
                    denied_patterns=body.denied_patterns,
                    proof_channels=record.scope_snapshot.proof_channels,
                    allowed_methods=body.allowed_methods,
                    destructive_max_score=body.destructive_max_score,
                    allow_authenticated=body.allow_authenticated,
                    allow_canary=body.allow_canary,
                    allow_oob=body.allow_oob,
                    time_window_start=body.time_window_start,
                    time_window_end=body.time_window_end,
                    notes=body.roe_notes,
                ),
            )
        except Exception as exc:  # noqa: BLE001 - scope creation must not fail because RoE persistence did.
            print(
                f"[engagement] RoE persistence failed for {record.engagement_id}: {type(exc).__name__}: {exc}",
                flush=True,
            )
        if body.root_urls:
            _seed_one_click_root_urls(record.engagement_id, body.root_urls)
        return EngagementResponse(
            engagement_id=record.engagement_id,
            scope_snapshot=record.scope_snapshot,
            created_at=record.created_at,
            demo_mode=record.demo_mode,
        )

    @app.post("/engagements/{engagement_id}:rename", response_model=EngagementResponse)
    def rename_engagement(
        engagement_id: str,
        title: str = Query(min_length=1, max_length=200),
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> EngagementResponse:
        if not title.strip():
            raise ContractViolation("engagement title must not be empty")
        engagements_view_cache.invalidate()
        daemon_engagements_view_cache.invalidate()
        missions_view_cache.invalidate()
        record, _event = active_store.rename_engagement(
            engagement_id,
            title,
            actor_id=actor_id,
            reason="rename engagement from Web UI/API",
        )
        return EngagementResponse(
            engagement_id=record.engagement_id,
            scope_snapshot=record.scope_snapshot,
            created_at=record.created_at,
            demo_mode=record.demo_mode,
        )

    @app.delete("/engagements/{engagement_id}", response_model=EngagementDeleteResponse)
    def delete_engagement(
        engagement_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
        reason: str = Query(default="delete engagement from Web UI", max_length=800),
    ) -> EngagementDeleteResponse:
        engagements_view_cache.invalidate()
        daemon_engagements_view_cache.invalidate()
        conversations_view_cache.invalidate()
        missions_view_cache.invalidate()
        active_store.get_engagement(engagement_id)
        cancelled_task_ids: list[str] = []
        try:
            snapshot = current_engagement_agent_runtime(engagement_id)
            terminal_statuses = {"completed", "cancelled", "failed"}
            for task in snapshot.tasks:
                if task.status in terminal_statuses:
                    continue
                cancelled_task_ids.append(task.task_id)
                released_task = task_with_release(
                    task,
                    AgentRuntimeTaskReleaseRequest(
                        lease_id=task.lease.lease_id if task.lease else "",
                        status="cancelled",
                        actor_id=actor_id,
                        reason=reason or "engagement deleted from Web UI",
                        metadata={"engagement_deleted": True, "deleted_by": actor_id},
                    ),
                )
                emit_control_plane_event(
                    active_store,
                    engagement_id,
                    event_type="agent_runtime.task_released",
                    actor=actor_id,
                    run_id=released_task.host_run_id,
                    mission_id=released_task.mission_id,
                    conversation_id=released_task.conversation_id,
                    graph_run_id=released_task.graph_run_id,
                    payload={
                        "task_id": task.task_id,
                        "status": released_task.status,
                        "lease": released_task.lease.model_dump(mode="json")
                        if released_task.lease
                        else None,
                        "reason": f"engagement deleted: {reason}",
                        "metadata": {
                            "engagement_deleted": True,
                            "deleted_by": actor_id,
                        },
                    },
                )
        except ContractViolation:
            # No runtime projection exists yet; deletion proceeds directly.
            pass
        purge_result: dict[str, int] = {}
        try:
            purge_result = _purge_engagement_checkpoints(
                engagement_id,
                _langgraph_checkpoint_uri(active_settings),
            )
        except Exception as exc:  # noqa: BLE001 - checkpoint purge is best-effort.
            emit_control_plane_event(
                active_store,
                engagement_id,
                event_type="engagement.checkpoint_purge_failed",
                actor=actor_id,
                payload={"error": f"{type(exc).__name__}: {exc}"[:1200]},
            )
        result = active_store.delete_engagement(
            engagement_id, actor_id=actor_id, reason=reason
        )
        # Drop this engagement's channel-journal rows immediately: the journal
        # is rewritten in full on every mutation, so orphan rows would slow the
        # next runs down for no benefit.
        try:
            active_channel_journal_store.prune(
                {record.engagement_id for record in active_store.list_engagements()}
            )
        except Exception:  # noqa: BLE001 - cleanup is best-effort
            pass
        return EngagementDeleteResponse(
            engagement_id=engagement_id,
            deleted=result.deleted,
            cancelled_task_ids=tuple(cancelled_task_ids),
            event_count=result.event_count,
            asset_count=result.asset_count,
            approval_count=result.approval_count,
            host_run_count=result.host_run_count,
            web_assessment_count=result.web_assessment_count,
            checkpoint_purge=purge_result,
        )


def _register_engagement_resource_routes(
    app: Any,
    *,
    JSONResponse: Any,
    _auto_cve_enrich_web_assessment: Any,
    _distill_skill_draft_from_web_assessment: Any,
    _enqueue_report_writer: Any,
    _run_report_writer: Any,
    _seed_one_click_root_urls: Any,
    _tenant_owner_from_request: Any,
    _try_sync_asset_graph_neo4j: Any,
    active_capability_telemetry_store: Any,
    active_channel_journal_store: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_mcp_resource_caller: Any,
    active_model_config_store: Any,
    active_roe_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
    active_subagent_consistency_store: Any,
    analytics_view_cache: Any,
    channel_graph_view_cache: Any,
    conversations_view_cache: Any,
    current_engagement_agent_runtime: Any,
    current_mission_projection: Any,
    engagements_view_cache: Any,
    daemon_engagements_view_cache: Any,
    http_exchange_store: Any,
    missions_view_cache: Any,
    report_writer_single_flight: Any,
    report_writer_single_flight_guard: Any,
    spans_view_cache: Any,
    worker_pool_switch_cache: Any,
    worker_pool_switch_cache_lock: Any,
    _cached_worker_pool_switch: Any,
    route_callbacks: dict[str, Any] | None = None,
) -> None:
    @app.post(
        "/engagements/{engagement_id}/agent-tools:inspect",
        response_model=AgentToolCapabilityCatalog,
    )
    def inspect_engagement_agent_tools(
        engagement_id: str,
        request: AgentToolCatalogRequest,
    ) -> AgentToolCapabilityCatalog:
        return build_engagement_agent_tool_catalog(
            engagement_id,
            request,
            store=active_store,
            model_config_store=active_model_config_store,
            tools_path=request.tools_path or active_settings.tools_path,
            mcp_servers_path=request.mcp_servers_path
            or active_mcp_connector_store.catalog_path(),
        )

    @app.post(
        "/engagements/{engagement_id}/resources:read",
        response_model=ToolResourceReadResponse,
    )
    def read_agent_resource(
        engagement_id: str,
        request: ToolResourceReadRequest,
    ) -> ToolResourceReadResponse:
        def _global_virtual_resource_payload(uri: str) -> dict[str, Any] | None:
            """Resolve operator-visible virtual resources advertised to Agents.

            The MCP surface and Agent context both advertise netsec://
            tool-inventory, tool-registration-templates, skills, knowledge and
            run-index.  The worker-side resource_read route must answer these
            with the same control-plane views instead of returning unsupported.
            """

            parsed = urlparse(uri)
            if parsed.scheme != "netsec":
                return None
            route = parsed.netloc
            path_parts = tuple(
                part for part in parsed.path.strip("/").split("/") if part
            )
            if route == "tool-inventory":
                inventory = build_platform_tool_inventory(
                    tools_path=active_settings.tools_path,
                    mcp_servers_path=active_mcp_connector_store.catalog_path(),
                    mcp_runtime_store_path=str(active_mcp_connector_store.config_path),
                )
                return inventory.model_dump(mode="json")
            if route == "tool-registration-templates":
                from agent.core.tool_discovery import (
                    registration_templates_for_available_tools,
                )
                from agent.core.tool_registry import ToolRegistry

                registry = ToolRegistry.from_file(active_settings.tools_path)
                return {
                    "templates": registration_templates_for_available_tools(
                        registry,
                        include_registered=True,
                        require_available=False,
                    ),
                    "policy": (
                        "Known templates may be enabled at runtime through tool_registration_enable. "
                        "Unknown binaries require developer review and must not be executed through raw shell."
                    ),
                }
            if route == "skills":
                skills = [
                    _skill_summary(
                        skill,
                        enabled=active_skill_registry.is_enabled(skill.name),
                    ).model_dump(mode="json")
                    for skill in active_skill_registry.list_skills(
                        statuses=tuple(SkillStatus),
                        include_disabled=True,
                    )
                ]
                return {"skills": skills[:60]}
            if route == "knowledge":
                sources = active_knowledge_registry.list_sources(
                    statuses=tuple(KnowledgeStatus),
                    include_expired=True,
                )
                return {
                    "knowledge": {
                        "source_count": len(sources),
                        "catalog": [
                            {
                                "source_id": source.source_id,
                                "title": source.title,
                                "source_type": source.source_type.value,
                                "status": source.status.value,
                                "trust_level": source.trust_level.value,
                                "ttl_state": source.ttl_state(),
                                "uri": source.uri or "",
                                "summary": source.summary,
                            }
                            for source in sources[:80]
                        ],
                    }
                }
            if route == "run-index":
                runs_root = Path.cwd() / "artifacts" / "runs"
                runs: list[dict[str, Any]] = []
                if runs_root.is_dir():
                    for child in sorted(
                        runs_root.iterdir(),
                        key=lambda item: (item.stat().st_mtime if item.is_dir() else 0),
                        reverse=True,
                    )[:40]:
                        if child.is_dir():
                            runs.append(
                                {
                                    "run_id": child.name,
                                    "path": str(child),
                                    "mtime": datetime.fromtimestamp(
                                        child.stat().st_mtime,
                                        tz=timezone.utc,
                                    ).isoformat(),
                                }
                            )
                return {
                    "output_root": str(runs_root),
                    "run_count": len(runs),
                    "runs": runs,
                }
            if route == "mcp" and not path_parts:
                connectors = active_mcp_connector_store.response().connectors
                callable_connectors = tuple(
                    item
                    for item in connectors
                    if item.availability == "configured"
                    and item.approval_status == "approved"
                )
                return {
                    "status": "listed",
                    "routing": (
                        "External MCP resources are read-only and only available for approved, enabled connectors. "
                        "Use netsec://mcp/<server_id> to list a server catalog and "
                        "netsec://mcp/<server_id>/<urlencoded resource uri> to read one resource."
                    ),
                    "connector_count": len(callable_connectors),
                    "connectors": [
                        {
                            "server_id": item.server_id,
                            "transport": item.transport.value
                            if hasattr(item.transport, "value")
                            else str(item.transport),
                            "risk_level": item.risk_level,
                            "resource_uri": f"netsec://mcp/{item.server_id}",
                            "prompt_hint": item.prompt_hint,
                        }
                        for item in callable_connectors[:40]
                    ],
                }
            if route == "mcp" and path_parts:
                server_id = path_parts[0]
                try:
                    connector = active_mcp_connector_store.get_connector_document(
                        server_id
                    )
                except ValueError as exc:
                    return {
                        "status": "not_found",
                        "server_id": server_id,
                        "error": str(exc),
                    }
                connector_response = active_mcp_connector_store.response()
                connector_status = next(
                    (
                        item
                        for item in connector_response.connectors
                        if item.server_id == server_id
                    ),
                    None,
                )
                if not (
                    connector_status is not None
                    and connector_status.availability == "configured"
                    and connector_status.approval_status == "approved"
                ):
                    return {
                        "status": "blocked",
                        "server_id": server_id,
                        "error": "MCP connector is not approved and enabled; its resources are not callable.",
                    }
                if len(path_parts) == 1:
                    resources = active_mcp_resource_caller.list_resources(
                        connector,
                        timeout_seconds=30.0,
                        protocol_version=DEFAULT_MCP_PROTOCOL_VERSION,
                    )
                    return {
                        "status": "listed",
                        "server_id": server_id,
                        "resource_count": len(resources),
                        "resources": [
                            {
                                "uri": str(item.get("uri") or ""),
                                "name": str(
                                    item.get("name") or item.get("title") or ""
                                ),
                                "mimeType": str(
                                    item.get("mimeType") or item.get("mime_type") or ""
                                ),
                                "description": str(item.get("description") or "")[:300],
                            }
                            for item in resources[:100]
                        ],
                    }
                resource_uri = unquote("/".join(path_parts[1:]))
                result = active_mcp_resource_caller.read_resource(
                    connector,
                    resource_uri,
                    timeout_seconds=30.0,
                    protocol_version=DEFAULT_MCP_PROTOCOL_VERSION,
                    max_chars=4000,
                )
                return {
                    "status": "read",
                    "server_id": server_id,
                    "resource_uri": resource_uri,
                    **result,
                }
            return None

        active_store.get_engagement(engagement_id)
        response = read_engagement_resource(
            active_store,
            engagement_id,
            request,
            workspace_root=Path.cwd(),
            skill_registry=active_skill_registry,
            virtual_resource_loader=_global_virtual_resource_payload,
        )
        emit_control_plane_event(
            active_store,
            engagement_id,
            event_type="agent_runtime.resource_read",
            actor=request.actor_id,
            payload=resource_read_audit_payload(request, response),
        )
        return response

    @app.get("/engagements/{engagement_id}/capability-usage")
    def capability_usage_snapshot(engagement_id: str) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        from agent.core.tool_registry import ToolRegistry

        registered_tool_ids: tuple[str, ...] = ()
        try:
            registered_tool_ids = tuple(
                tool.tool_id
                for tool in ToolRegistry.from_file(active_settings.tools_path).list()
            )
        except Exception:
            registered_tool_ids = ()
        snapshot = active_capability_telemetry_store.snapshot(
            engagement_id,
            channel_entries=active_channel_journal_store.list(engagement_id),
            registered_tool_ids=registered_tool_ids,
        )
        snapshot["mcp_skip_reasons"] = _external_mcp_skip_reasons(
            snapshot,
            active_mcp_connector_store,
        )
        return snapshot

    @app.post(
        "/engagements/{engagement_id}/subagent-consistency:check",
        response_model=AgentConsistencyReport,
    )
    def check_subagent_consistency(
        engagement_id: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> AgentConsistencyReport:
        active_store.get_engagement(engagement_id)
        report = check_agent_consistency(
            active_store.list_events(engagement_id),
            engagement_id=engagement_id,
        )
        active_subagent_consistency_store.record(report)
        emit_control_plane_event(
            active_store,
            engagement_id,
            event_type="subagent_consistency.checked",
            actor=actor_id,
            payload={
                "schema_version": "netsec.subagent_consistency_event/1",
                "report_id": report.report_id,
                "passed": report.passed,
                "checks": [check.model_dump(mode="json") for check in report.checks],
            },
        )
        return report

    @app.get(
        "/engagements/{engagement_id}/subagent-consistency",
        response_model=AgentConsistencyReport,
    )
    def latest_subagent_consistency(engagement_id: str) -> AgentConsistencyReport:
        active_store.get_engagement(engagement_id)
        report = active_subagent_consistency_store.latest(engagement_id)
        if report is None:
            raise ContractViolation("no sub-agent consistency report yet")
        return report

    @app.post(
        "/engagements/{engagement_id}/payloads:generate",
        response_model=PayloadResponse,
    )
    def generate_payloads_endpoint(
        engagement_id: str,
        request: PayloadRequest,
    ) -> PayloadResponse:
        active_store.get_engagement(engagement_id)
        payloads = generate_payloads(
            request.payload_class,
            limit=request.limit,
            encoding=request.encoding,
        )
        return PayloadResponse(
            payload_class=request.payload_class,
            encoding=request.encoding,
            payloads=payloads,
            count=len(payloads),
        )


def _register_engagement_analysis_routes(
    app: Any,
    *,
    JSONResponse: Any,
    _auto_cve_enrich_web_assessment: Any,
    _distill_skill_draft_from_web_assessment: Any,
    _enqueue_report_writer: Any,
    _run_report_writer: Any,
    _seed_one_click_root_urls: Any,
    _tenant_owner_from_request: Any,
    _try_sync_asset_graph_neo4j: Any,
    active_capability_telemetry_store: Any,
    active_channel_journal_store: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_mcp_resource_caller: Any,
    active_model_config_store: Any,
    active_roe_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
    active_subagent_consistency_store: Any,
    analytics_view_cache: Any,
    channel_graph_view_cache: Any,
    conversations_view_cache: Any,
    current_engagement_agent_runtime: Any,
    current_mission_projection: Any,
    engagements_view_cache: Any,
    daemon_engagements_view_cache: Any,
    http_exchange_store: Any,
    missions_view_cache: Any,
    report_writer_single_flight: Any,
    report_writer_single_flight_guard: Any,
    spans_view_cache: Any,
    worker_pool_switch_cache: Any,
    worker_pool_switch_cache_lock: Any,
    _cached_worker_pool_switch: Any,
    route_callbacks: dict[str, Any] | None = None,
) -> None:
    @app.post(
        "/engagements/{engagement_id}/secret-scan:run",
        response_model=SecretScanResponse,
    )
    def secret_scan_run(
        engagement_id: str,
        request: SecretScanRequest,
    ) -> SecretScanResponse:
        active_store.get_engagement(engagement_id)
        target = request.artifact_uri or request.path
        matches = scan_artifact_path(target)
        emit_control_plane_event(
            active_store,
            engagement_id,
            event_type="secret_scan.ran",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.secret_scan_event/1",
                "target": target,
                "match_count": len(matches),
                "secret_types": list(
                    dict.fromkeys(item.secret_type for item in matches)
                ),
            },
        )
        return SecretScanResponse(matches=matches, count=len(matches))

    @app.get("/engagements/{engagement_id}/agent-history")
    def engagement_agent_history(
        engagement_id: str, query: str = "", node: str = "", limit: int = 20
    ) -> dict[str, Any]:
        """What this run has already done, in compact rows, for the Agent and the console.

        The prompt a worker sends is bounded by cost: once it approaches the model's window
        the oldest turns are dropped (``_bound_persisted_turns``), so a long run loses what it
        already tried and what it already proved.  These rows are read from the same recorded
        turns every other reader uses, so looking back costs a read of what already exists
        instead of a second transcript that drifts from the first.
        """

        active_store.get_engagement(engagement_id)
        from .app_helpers import _agent_history_rows

        rows = _agent_history_rows(
            active_store.list_recent_events(engagement_id, limit=5000),
            query=query,
            node=node,
            limit=limit,
        )
        return {"engagement_id": engagement_id, "count": len(rows), "rows": rows}

    @app.get("/engagements/{engagement_id}/obligations")
    def engagement_obligations(
        engagement_id: str, mission_id: str = ""
    ) -> dict[str, Any]:
        """The obligation ledger as a read-only projection (C26/C52).

        Derived from the same recorded events every other reader uses; the console never
        gets a second notion of what the run is working on.

        ``mission_id`` narrows the reading to one mission's own work -- the same scope the
        completion gate uses -- so the console and the gate cannot disagree about what
        "this mission still owes" means.  Empty keeps the engagement-wide reading: both
        lanes of a two-stage flow write into one engagement, and "what is left to do here
        at all" is a real question too, just a different one.
        """

        active_store.get_engagement(engagement_id)
        from .obligation_runtime import events_of_mission, obligation_ledger_from_events
        from .obligation_projection import obligation_projection
        from .recon_ratings import (
            minimal_profile_from_assessment,
            summarize_recon_deliverable,
        )

        all_events = tuple(active_store.list_recent_events(engagement_id, limit=5000))
        events = events_of_mission(all_events, mission_id)
        ledger = obligation_ledger_from_events(events)
        scope = active_store.get_engagement(engagement_id).scope_snapshot
        projection = obligation_projection(
            ledger,
            engagement_id=engagement_id,
            event_count=len(events),
            recon=summarize_recon_deliverable(
                events,
                ledger=ledger,
                entry_roots=getattr(scope, "allowed_roots", ()) or (),
                # Without this the minimal profile is always "all four missing" (see
                # minimal_profile_from_assessment) and a named unit can never reach disposal.
                profile=minimal_profile_from_assessment(
                    active_store.get_web_assessment(engagement_id)
                ),
            ),
        )
        # A mission that has stopped working has a reading of its own, frozen when it stopped:
        # live numbers keep moving as a sibling lane records more, and a completed mission
        # whose coverage changes after the fact is a variance source, not a measurement.
        frozen = _frozen_mission_coverage(all_events, mission_id)
        if frozen:
            return {
                **projection,
                "summary": frozen.get("summary") or projection.get("summary"),
                "frozen": True,
                "frozen_at": str(frozen.get("frozen_at") or ""),
                "frozen_graph_run_id": str(frozen.get("graph_run_id") or ""),
                "frozen_gaps": list(frozen.get("gaps") or ()),
            }
        return projection

    @app.post(
        "/engagements/{engagement_id}/obligations:record-gap",
        response_model=dict,
    )
    def record_obligation_gap(
        engagement_id: str,
        body: ObligationGapRequest,
    ) -> dict[str, Any]:
        """Let the platform record its own named gap on an obligation nobody settled.

        The obligation ledger has exactly one door for terminal states -- the
        ``evidence_judgement_recorded`` event, which the judge reads back -- and until now
        only a role inside the process could walk through it.  So "the run stopped and this
        unit x class was never decided, because X" had no way of being written: measured on
        r25 (2026-09-20), 12 obligations stayed ``pending`` after the pool was retired, with
        no driver and no gap, which is indistinguishable to a reader from work still in
        flight.

        The door is deliberately narrow.  ``ObligationGapRequest`` accepts only
        ``not_attempted`` and ``inconclusive``: whether a class is present is the model's
        and the judge's call, and a platform that could write ``accepted`` here would be
        the platform authoring findings.
        """

        active_store.get_engagement(engagement_id)
        from .agent_framework_bridge import (  # noqa: PLC0415
            _experiments_for_obligation,
            _record_obligation_verdict,
        )
        from .obligations import MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED  # noqa: PLC0415
        from .obligation_runtime import obligation_ledger_from_events  # noqa: PLC0415

        events = tuple(active_store.list_recent_events(engagement_id, limit=5000))
        ledger = obligation_ledger_from_events(events)
        obligation_id = body.obligation_id
        record = ledger.records.get(obligation_id)
        if record is None:
            raise StarletteHTTPException(status_code=404, detail="unknown obligation")
        if getattr(record, "terminal", False):
            raise StarletteHTTPException(
                status_code=409,
                detail="this obligation already has a terminal state",
            )
        # The ledger keeps an unsettled verdict *open* on purpose, so the loop can take a
        # second and third look; the marker is what ends it.  A gap written because nothing
        # will drive the engagement again is exactly the statement that there is no next
        # look, so it carries the marker -- without it the write would succeed and the
        # obligation would stay pending, which is the state this door exists to end.
        missing = [str(item) for item in body.missing if str(item).strip()]
        if MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED not in missing:
            missing.append(MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED)
        written = _record_obligation_verdict(
            store=active_store,
            engagement_id=engagement_id,
            record=record,
            experiments=_experiments_for_obligation(events, obligation_id),
            verdict={
                "decided_by": "platform",
                "status": body.status,
                "reason": body.reason,
                "missing": missing,
                "evidence_refs": [],
                "evidence_shape": "",
            },
            actor=str(body.actor_id or "agent_worker"),
        )
        return {
            "schema_version": "netsec.obligation_gap_recorded/1",
            "engagement_id": engagement_id,
            "obligation_id": obligation_id,
            "status": written.get("status") or body.status,
            "decided_by": "platform",
            "recorded": written.get("recorded", 0),
        }

    @app.get("/engagements/{engagement_id}/channel-graph")
    def channel_graph_snapshot(
        engagement_id: str,
        mission_id: str = Query(default=""),
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        cache_key = f"{engagement_id}:{mission_id}"
        cached = channel_graph_view_cache.get(cache_key)
        if cached is not None:
            return cached
        chains = build_attack_chains_from_events(
            engagement_id=engagement_id,
            events=active_store.list_recent_events(engagement_id, limit=3000),
        )
        channel_entries, _authority = canonical_channel_entries(
            active_store,
            engagement_id,
            journal_store=active_channel_journal_store,
            mission_id=mission_id,
        )
        result = build_channel_graph(
            channel_entries=channel_entries,
            attack_chains=chains,
        )
        channel_graph_view_cache.set(cache_key, result)
        return result

    @app.get("/engagements/{engagement_id}/analytics")
    def engagement_run_analytics(
        engagement_id: str,
        stage: Literal["all", "stage1_asm", "stage2_host"] = "all",
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        cache_key = f"{engagement_id}:{stage}"
        cached = analytics_view_cache.get(cache_key)
        if cached is not None:
            return cached
        payload = _engagement_run_analytics_payload(
            active_store.list_recent_events(engagement_id, limit=5000),
            stage=stage,
            usage_ledger=active_store.list_model_usage(engagement_id),
        )
        analytics_view_cache.set(cache_key, payload)
        return payload

    @app.get("/engagements/{engagement_id}/spans")
    def engagement_span_tree(
        engagement_id: str,
        run_id: str | None = None,
        execution_id: str | None = None,
    ) -> dict[str, Any]:
        active_store.get_engagement(engagement_id)
        cache_key = f"{engagement_id}:{run_id or ''}:{execution_id or ''}"
        cached = spans_view_cache.get(cache_key)
        if cached is not None:
            return cached
        tree = build_span_tree(
            active_store.list_recent_events(engagement_id, limit=3000)
        )
        result = filter_span_tree(
            tree,
            run_id=run_id or "",
            execution_id=execution_id or "",
        )
        spans_view_cache.set(cache_key, result, prune_to=64)
        return result

    @app.post(
        "/engagements/{engagement_id}/agent-proposals:evaluate",
        response_model=AgentProposalEvaluationResponse,
    )
    def evaluate_agent_proposal(
        engagement_id: str,
        request: AgentProposalEvaluationRequest,
    ) -> AgentProposalEvaluationResponse:
        agent_context = _build_agent_context_response(
            engagement_id,
            AgentContextRequest(
                agent_role=request.agent_role,
                asset_ids=request.asset_ids,
                host_run_id=request.host_run_id,
                explicit_goal=request.description
                or "Evaluate the next proposed Agent action before execution.",
                autonomy_mode_override=request.autonomy_mode_override,
                max_knowledge_hits=5,
                include_untrusted_knowledge=True,
                include_expired_knowledge=False,
            ),
            store=active_store,
            model_config_store=active_model_config_store,
            skill_registry=active_skill_registry,
            knowledge_registry=active_knowledge_registry,
            knowledge_sql_store=active_knowledge_sql_store,
            knowledge_embedding_provider=active_knowledge_embedding_provider,
            knowledge_catalog_store=active_knowledge_catalog_store,
            tools_path=active_settings.tools_path,
            mcp_servers_path=active_mcp_connector_store.catalog_path(),
        )
        return _evaluate_agent_proposal(
            engagement_id=engagement_id,
            request=request,
            agent_context=agent_context,
        )

    @app.post(
        "/engagements/{engagement_id}/passive-discovery:run",
        response_model=PassiveDiscoveryResponse,
    )
    def run_passive_discovery(
        engagement_id: str, request: PassiveDiscoveryRequest
    ) -> PassiveDiscoveryResponse:
        response = _run_passive_discovery_core(
            engagement_id,
            request,
            active_store=active_store,
        )
        return response

    @app.post(
        "/engagements/{engagement_id}/web-surface:probe",
        response_model=WebSurfaceProbeResponse,
    )
    def run_web_surface_probe(
        engagement_id: str, request: WebSurfaceProbeRequest
    ) -> WebSurfaceProbeResponse:
        active_store.get_engagement(engagement_id)
        active_quotas = _active_quotas_for_engagement(active_store, engagement_id)
        if active_quotas.http_probe < len(request.asset_ids):
            # An explicit operator probe is an unambiguous intent to cover this
            # asset set; raise the http_probe allowance instead of failing the
            # whole pipeline on a default quota.
            raised_quotas = active_quotas.model_copy(
                update={"http_probe": len(request.asset_ids)}
            )
            active_store.adjust_quotas(
                engagement_id,
                raised_quotas,
                actor_id=request.actor_id,
                reason=(
                    f"operator requested Web surface probe for {len(request.asset_ids)} assets; "
                    "auto-raised http_probe quota from {active_quotas.http_probe}"
                ),
            )
            active_quotas = raised_quotas
        require_quota_available(
            active_quotas, "http_probe", requested=len(request.asset_ids)
        )
        selected_tools = set(request.profile.tool_names)
        naabu_selected = request.profile.include_naabu and (
            not selected_tools or "naabu" in selected_tools
        )
        nmap_selected = request.profile.include_nmap and (
            not selected_tools or "nmap" in selected_tools
        )
        if naabu_selected or nmap_selected:
            require_quota_available(
                active_quotas, "port_scan", requested=len(request.asset_ids)
            )
        assets = tuple(
            active_store.get_asset(engagement_id, asset_id)
            for asset_id in request.asset_ids
        )
        agent_context = _build_agent_context_response(
            engagement_id,
            AgentContextRequest(
                agent_role="web_asset_intelligence",
                asset_ids=request.asset_ids,
                explicit_goal="Run non-destructive Web surface assessment for approved assets",
                include_untrusted_knowledge=True,
                include_expired_knowledge=False,
            ),
            store=active_store,
            model_config_store=active_model_config_store,
            skill_registry=active_skill_registry,
            knowledge_registry=active_knowledge_registry,
            knowledge_sql_store=active_knowledge_sql_store,
            knowledge_embedding_provider=active_knowledge_embedding_provider,
            knowledge_catalog_store=active_knowledge_catalog_store,
            tools_path=active_settings.tools_path,
            mcp_servers_path=active_mcp_connector_store.catalog_path(),
        )
        runner = None if request.profile.dry_run else LocalWebSurfaceCommandRunner()
        artifact_store = None if request.profile.dry_run else WebSurfaceArtifactStore()
        probe_run = WebSurfaceProbeWorker(
            runner=runner, artifact_store=artifact_store
        ).run(
            assets,
            profile=request.profile,
            agent_context=agent_context.model_dump(mode="json"),
        )
        assessed_asset_ids = _successful_web_surface_asset_ids(probe_run)
        assessment, event = _record_web_surface_probe_assessment(
            store=active_store,
            engagement_id=engagement_id,
            requested_asset_ids=request.asset_ids,
            assessed_asset_ids=assessed_asset_ids,
            probe_run=probe_run,
            agent_context=agent_context,
            actor=request.actor_id,
        )
        _append_web_repair_action_candidates(
            store=active_store,
            engagement_id=engagement_id,
            actor="agent_action_planner",
            probe_run=probe_run,
        )
        if not probe_run.dry_run and probe_run.evidence_refs:
            try:
                _distill_skill_draft_from_web_assessment(
                    engagement_id,
                    actor_id="skill_auto_distiller",
                    name=None,
                    title=None,
                    source_run_id=probe_run.run_id,
                    success_level="l3_candidate"
                    if probe_run.candidate_findings
                    else "stage1_candidate",
                    include_host_runs=False,
                    event_type_prefix="skill.auto_draft",
                )
            except ContractViolation:
                pass
        if assessment is not None and (
            assessment.web_surface.technologies or assessment.candidate_findings
        ):
            threading.Thread(
                target=_auto_cve_enrich_web_assessment,
                args=(engagement_id,),
                name=f"cve-enrich-{str(engagement_id)[-10:]}",
                daemon=True,
            ).start()
        _try_sync_asset_graph_neo4j(engagement_id)
        return WebSurfaceProbeResponse(
            engagement_id=engagement_id,
            run=probe_run,
            web_surface=assessment.web_surface,
            relations=assessment.relations,
            event=event,
        )

    route_callbacks["run_web_surface_probe"] = run_web_surface_probe

    @app.post(
        "/engagements/{engagement_id}/handoffs:preview",
        response_model=HandoffPreviewResponse,
    )
    def preview_handoffs(
        engagement_id: str, request: HandoffPreviewRequest
    ) -> HandoffPreviewResponse:
        built = _build_stage2_handoffs(
            active_store,
            engagement_id,
            request,
            model_config_store=active_model_config_store,
        )
        event = emit_control_plane_event(
            active_store,
            engagement_id,
            event_type="handoffs.previewed",
            actor=request.actor_id,
            payload={
                "asset_ids": list(request.asset_ids),
                "handoff_ids": [handoff.handoff_id for handoff in built.handoffs],
                "execution_plan_ids": [plan.run_id for plan in built.execution_plans],
                "model_provider": built.model_provider.model_dump(mode="json"),
            },
        )
        return HandoffPreviewResponse(
            engagement_id=engagement_id,
            target_selection=built.target_selection,
            package=built.package,
            handoffs=built.handoffs,
            execution_plans=built.execution_plans,
            model_provider=built.model_provider,
            event=event,
        )
