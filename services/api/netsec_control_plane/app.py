from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any, Literal, Mapping
from urllib.parse import parse_qs, quote, urlparse
from types import SimpleNamespace
from functools import partial

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware

from agent.core.config import apply_network_context_environment, load_app_config

_KNOWLEDGE_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "knowledge-service"
if str(_KNOWLEDGE_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_KNOWLEDGE_SERVICE_ROOT))
_AGENT_FRAMEWORK_ROOT = Path(__file__).resolve().parents[2] / "agent-framework"
if str(_AGENT_FRAMEWORK_ROOT) not in sys.path:
    sys.path.insert(0, str(_AGENT_FRAMEWORK_ROOT))

from netsec_agent_framework import (
    build_runtime_task_execution_envelope,
    LangGraphExecutionCoreRegistry,
)
from netsec_skill_service import SkillRegistry, SkillStatus
from netsec_skill_service import (
    SkillDistillationInput,
    SkillDistillationRequest,
    SkillDistiller,
    SkillDraftStore,
    SkillLifecycleStore,
    SkillLearningStore,
    SkillQualification,
)
from netsec_knowledge_service import (
    KnowledgeCatalogResponse,
    KnowledgeCatalogStore,
    KnowledgeDocumentIngestionService,
    KnowledgeDocumentSqlStore,
    KnowledgeOnlineSearchGateway,
    KnowledgeMaintenanceDaemon,
    KnowledgeRefreshService,
    KnowledgeRegistry,
    KnowledgeStatus,
    KnowledgeSqlCatalogStore,
    LocalContentAddressedObjectStore,
    Neo4jKnowledgeGraph,
    OpenSearchKnowledgeIndex,
    S3KnowledgeObjectStore,
    embedding_provider_from_config,
    build_langchain_graph_extractor,
    build_langchain_query_rewriter,
    reranker_from_config,
)
from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestStatus,
    AgentEvent,
    AssetType,
    AssetStatus,
    ContractViolation,
    HostRunRecord,
    HostRunStatus,
)
from netsec_v2_contracts import AgentActionCandidateStatus as _AgentActionCandidateStatus

AgentActionCandidateStatus = _AgentActionCandidateStatus
from netsec_web_intel_agent import DiscoveredAsset

from .agent_interrupts import signal_agent_task_interrupt
from .agent_runtime import (
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskReleaseRequest,
    build_agent_runtime_snapshot as _build_agent_runtime_snapshot_impl,
    build_runtime_explicit_tasks as _build_runtime_explicit_tasks_impl,
    task_with_release,
)

build_agent_runtime_snapshot = _build_agent_runtime_snapshot_impl
build_runtime_explicit_tasks = _build_runtime_explicit_tasks_impl
from .interactions import (
    InteractionServer,
    LdapInteractionServer,
    InteractionStore,
)
from .dns_interactions import DnsInteractionServer
from .http_exchanges import HttpExchangeStore
from .coverage_guidance import coverage_gap_guidance
from .event_emitter import emit_control_plane_event
from .host_phase import project_host_run_phase
from .hooks import HookRegistry
from .schedules import ScheduleRegistry
from .notifications import (
    NotificationOutbox,
    NotificationRegistry,
    ensure_default_notification_rules,
)
from .secret_store import SecretStore
from .retention import RetentionPolicy, run_retention
from .config_audit import ConfigSnapshotStore
from .auth import auth_required, auth_role
from .playbooks import PlaybookRegistry


from .host_evidence import (
    collect_evidence_refs,
)
from .project_memory import (
    LocalProjectMemoryStore,
    compact_project_memory_for_prompt,
)
from .model_config import (
    LocalModelConfigStore,
)
from .mission_identity import (
    runtime_conversation_id,
    stable_product_id,
    stage1_mission_id,
)
from .missions import (
    ActionRequestDecisionRequest,
    LIGHTWEIGHT_MISSION_EVENT_TYPES,
    MissionListResponse,
    build_lightweight_mission_list,
)
from .agent_conversations import (
    AgentConversationListResponse,
    build_agent_conversation_summaries_from_lightweight_missions,
)
from .mcp_config import (
    LocalMCPConnectorConfigStore,
)
from .mcp_probe import (
    DefaultMCPConnectorProber,
    MCPConnectorProber,
)
from .mcp_tool_call import (
    DefaultMCPResourceCaller,
    DefaultMCPExternalToolCaller,
    MCPExternalToolCaller,
    MCPResourceCaller,
)
from .operator_intake import (
    OperatorIntakeAmendRequest,
    OperatorIntakeAmendResponse,
    OperatorIntakePlan,
)
from .operator_intake import plan_operator_intake_amendment
from .operator_intake import _initial_discoveries
from .report_lifecycle import (
    REPORT_LIFECYCLE_EVENT_TYPES,
    lifecycle_report_payload,
)
from .runtime_status import (
    build_runtime_metadata,
    control_plane_contract,
)
from .server import ServerSettings, require_safe_bind, resolve_server_settings_paths
from .system_config import (
    LocalSystemConfigStore,
)
from .agent_runtime_config import (
    LocalAgentRuntimeConfigStore,
)
from .subagent_profile_config import (
    LocalSubagentProfileConfigStore,
)
from .test_identities import (
    TestIdentityStore,
)
from .channel_journal import (
    ChannelJournalStore,
)
from .canary_validation import (
    CanaryStore,
)
from .web_traffic import (
    WebTrafficStore,
)
from .poc_contracts import (
    PoCStore,
)
from .browser_sessions import (
    BrowserSessionStore,
)
from .gate_policy import (
    GatePolicy,
)
from .cve_intel import (
    CveIntelStore,
)
from .api_contracts import (
    ApiContractStore,
)
from .proxy_bridge import (
    ProxySessionStore,
)
from .stage_gates import (
    StageGateStore,
)
from .roe import (
    RoEStore,
)
from .capability_telemetry import CapabilityTelemetryStore
from .learning_loop import (
    LearningLoopStore,
)
from .subagent_consistency import (
    AgentConsistencyStore,
)
from .spa_snapshot import (
    SpaSnapshotStore,
)
from .sql_store import create_control_plane_store
from .store import ControlPlaneStore
from .tool_capabilities import (
    build_agent_tool_catalog,
)
from .app_helpers import (
    _ENGAGEMENTS_LIST_CACHE_MAX_AGE_SECONDS,
    _llm_usage_from_ledger,
    _accepted_evidence_ids_from_judgements,
    _build_agent_context_response,
    _build_knowledge_langchain_chat_model,
   _build_llm_intake_router_from_model_config,
    _collect_worker_pool_runners,
    _dedupe_preserve_order,
    _mount_console_entry_redirects,
    _mount_operator_console,
    _require_configured_model_role,
    _runtime_secret_fingerprint,
    _runtime_task_knowledge_enabled,
    _stage1_action_lineage,
    _warmup_context_caches,

)
from .mission_report_projection import (
    _build_evidence_material_index as _build_evidence_material_index,
    _current_mission_projection as _current_mission_projection,
    _live_report_cache as _live_report_cache,
    _live_report_cached as _live_report_cached,
    _live_report_cache_flights as _live_report_cache_flights,
    _live_report_cache_lock as _live_report_cache_lock,
    _mission_projection_cache as _mission_projection_cache,
    _report_writer_dossier as _report_writer_dossier,
    _zh_report_stage_label as _zh_report_stage_label,
    build_current_engagement_agent_runtime as build_current_engagement_agent_runtime,
    build_mission_control_projection as build_mission_control_projection,
    current_engagement_agent_runtime as current_engagement_agent_runtime,
    current_engagement_report as current_engagement_report,
    current_mission_projection as current_mission_projection,
    current_mission_report as current_mission_report,
    locate_mission as locate_mission,
)
from .control_plane_runtime_services import (
    _build_flow_state as _build_flow_state,
    _MAX_HOST_TARGET_INPUT_EVIDENCE_IDS as _MAX_HOST_TARGET_INPUT_EVIDENCE_IDS,
    _REF_SUCCESS_LEVELS as _REF_SUCCESS_LEVELS,
    _agent_worker_status_snapshot as _agent_worker_status_snapshot,
    _auto_cve_enrich_web_assessment as _auto_cve_enrich_web_assessment,
    _compact_conversation_memory_for_prompt as _compact_conversation_memory_for_prompt,
    _deferred_knowledge_reindex_loop as _deferred_knowledge_reindex_loop,
    _host_target_obligations_for_target as _host_target_obligations_for_target,
    _host_target_recorded_evidence_ids as _host_target_recorded_evidence_ids,
    _host_target_response_language as _host_target_response_language,
    _host_target_root_runtime_task as _host_target_root_runtime_task,
    _ledger_has_accepted_deep_claim as _ledger_has_accepted_deep_claim,
    _memory_item_or_raise as _memory_item_or_raise,
    _model_stream_tail as _model_stream_tail,
    _parse_int_query_value as _parse_int_query_value,
    _regenerate_learning_recommendations as _regenerate_learning_recommendations,
    _resolve_model_owner as _resolve_model_owner,
    _runtime_assembly_citation_ref as _runtime_assembly_citation_ref,
    _runtime_session_cockpit_next_action as _runtime_session_cockpit_next_action,
    _runtime_session_cockpit_operations as _runtime_session_cockpit_operations,
    _runtime_task_context_plan_summary as _runtime_task_context_plan_summary,
    _runtime_task_context_role as _runtime_task_context_role,
    _runtime_task_framework_assembly_summary as _runtime_task_framework_assembly_summary,
    _runtime_worker_pool_recovery_recommendations as _runtime_worker_pool_recovery_recommendations,
    _runtime_worker_pool_status as _runtime_worker_pool_status,
    _skill_distiller_success_level as _skill_distiller_success_level,
    _snapshot_config_before_change as _snapshot_config_before_change,
    _tenant_owner_from_request as _tenant_owner_from_request,
    _try_sync_asset_graph_neo4j as _try_sync_asset_graph_neo4j,
    _visible_mission_list as _visible_mission_list,
    _web_surface_bootstrap_lock as _web_surface_bootstrap_lock,
    _zap_client as _zap_client,
    cache_operator_intake_plan as cache_operator_intake_plan,
    cached_operator_intake_plan as cached_operator_intake_plan,
    current_engagement_conversation_memory as current_engagement_conversation_memory,
    current_engagement_readiness as current_engagement_readiness,
    current_mission_projection_with_events as current_mission_projection_with_events,
    locate_conversation as locate_conversation,
    operator_intake_cache_input as operator_intake_cache_input,
    runtime_config_snapshot as runtime_config_snapshot,
)
from .report_writer_service import (
    REPORT_WRITER_COMPONENT_OUTPUT_TOKENS as REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
    REPORT_WRITER_FINDING_MAX as REPORT_WRITER_FINDING_MAX,
    REPORT_WRITER_FINDING_LIMIT as REPORT_WRITER_FINDING_LIMIT,
    _BENCHMARK_ORACLE_CONTRACT_EVENT as _BENCHMARK_ORACLE_CONTRACT_EVENT,
    _BENCHMARK_PROOF_TEXT_LIMIT as _BENCHMARK_PROOF_TEXT_LIMIT,
    _REPORT_NARRATIVE_ATTEMPTS as _REPORT_NARRATIVE_ATTEMPTS,
    _REPORT_WATERMARK_PLUMBING_EVENTS as _REPORT_WATERMARK_PLUMBING_EVENTS,
    _append_report_lifecycle_event as _append_report_lifecycle_event,
    _benchmark_channels as _benchmark_channels,
    _benchmark_closure_enabled as _benchmark_closure_enabled,
    _benchmark_proof_submission as _benchmark_proof_submission,
    _benchmark_proof_text as _benchmark_proof_text,
    _benchmark_record_oracle_contract as _benchmark_record_oracle_contract,
    _benchmark_submission_payload as _benchmark_submission_payload,
    _complete_report_writer_visibility_tasks as _complete_report_writer_visibility_tasks,
    _contract_from_event_payload as _contract_from_event_payload,
    _create_persisted_report_draft as _create_persisted_report_draft,
    _current_open_report_at_source as _current_open_report_at_source,
    _deterministic_report_markdown as _deterministic_report_markdown,
    _enqueue_report_writer as _enqueue_report_writer,
    _finalize_report_writer_draft_if_complete as _finalize_report_writer_draft_if_complete,
    _host_target_report_readiness as _host_target_report_readiness,
    _is_report_maintenance_event as _is_report_maintenance_event,
    _link_project_report_to_host_conversation as _link_project_report_to_host_conversation,
    _load_mission_report_scopes as _load_mission_report_scopes,
    _maybe_auto_report_drafts as _maybe_auto_report_drafts,
    _mission_report_scope_path as _mission_report_scope_path,
    _obligation_close_advisory as _obligation_close_advisory,
    _read_benchmark_artifact as _read_benchmark_artifact,
    _reconcile_interrupted_report_writer_tasks as _reconcile_interrupted_report_writer_tasks,
    _remember_mission_report_scope as _remember_mission_report_scope,
    _report_draft_watermark as _report_draft_watermark,
    _report_draft_watermarks as _report_draft_watermarks,
    _report_lifecycle_projection as _report_lifecycle_projection,
    _report_material_regresses as _report_material_regresses,
    _report_material_signal as _report_material_signal,
    _report_narrative_facts as _report_narrative_facts,
    _report_result_signature as _report_result_signature,
    _report_snapshot_by_id as _report_snapshot_by_id,
    _report_with_full_markdown as _report_with_full_markdown,
    _report_writer_batches as _report_writer_batches,
    _report_writer_findings as _report_writer_findings,
    _report_writer_watermarks as _report_writer_watermarks,
    _resolve_engagement_report_language as _resolve_engagement_report_language,
    _resolve_report_view as _resolve_report_view,
    _run_report_writer as _run_report_writer,
    _supersede_legacy_template_revisions as _supersede_legacy_template_revisions,
    _transition_persisted_report as _transition_persisted_report,
    _with_report_narrative as _with_report_narrative,
    _write_report_markdown as _write_report_markdown,
)
from .report_writer_projection import (
    REPORT_WRITER_CANDIDATE_FINDING_BATCH as REPORT_WRITER_CANDIDATE_FINDING_BATCH,
    REPORT_WRITER_CONFIRMED_FINDING_BATCH as REPORT_WRITER_CONFIRMED_FINDING_BATCH,
    _CVSS31_METRICS_RE as _CVSS31_METRICS_RE,
    _REPORT_WRITER_AUDIT_HEADINGS as _REPORT_WRITER_AUDIT_HEADINGS,
    _REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS as _REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS,
    _REPORT_WRITER_RESULTS_HEADINGS as _REPORT_WRITER_RESULTS_HEADINGS,
    _REPORT_WRITER_STABLE_RULES as _REPORT_WRITER_STABLE_RULES,
    _ReportWriterOutputExhausted as _ReportWriterOutputExhausted,
    _count_finding_entries as _count_finding_entries,
    _count_listed_items as _count_listed_items,
    _coverage_gaps as _coverage_gaps,
    _json_dumps_readable as _json_dumps_readable,
    _readable_audit_dossier as _readable_audit_dossier,
    _readable_results_dossier as _readable_results_dossier,
    _readable_scope as _readable_scope,
    _report_bounded_sentences as _report_bounded_sentences,
    _report_context_readable as _report_context_readable,
    _report_section_body as _report_section_body,
    _report_semantic_gaps as _report_semantic_gaps,
    _report_writer_full_markdown as _report_writer_full_markdown,
    _report_writer_json_object as _report_writer_json_object,
    _report_writer_required_headings as _report_writer_required_headings,
    _sanitize_report_internal_identifiers as _sanitize_report_internal_identifiers,
    _valid_cvss31_vector as _valid_cvss31_vector,
)
from .agent_tool_loop_projection import (
    _agent_tool_loop_turn_records as _agent_tool_loop_turn_records,
    _compact_mapping_for_event as _compact_mapping_for_event,
    _compact_tool_loop_call as _compact_tool_loop_call,
    _compact_tool_loop_message as _compact_tool_loop_message,
    _host_target_tool_loop_turn_records as _host_target_tool_loop_turn_records,
)
from .app_models import (
    ActionRequestProposalRequest,
    AgentContextRequest,
    AgentContextResponse,
    AgentRuntimeSessionCockpitResponse,
    AgentRuntimeWorkerPoolRunnerListResponse,
    SkillDraftDistillationResponse,
    _AppScopedViewCache,
)
from .benchmark_oracle import (
    OracleContract,
    base_url_of,
    contract_from_events,
    discover_oracle_contract,
    evaluate_success_signal,
    load_benchmark_profile,
    merge_contracts,
    probe_verdict,
)
# ---------------------------------------------------------------------------
# Compatibility re-exports: retired.
#
# When the wildcard `from .app_helpers import *` was removed, the private names
# it had leaked were re-exported here by name so callers would not break.  Those
# callers have since been migrated to import from the module that defines the
# name (`scripts/migrate_app_reexport_callers.py` performed the migration), so
# the block is gone and `netsec_control_plane.app` no longer advertises
# app_helpers' private surface as its own.
# ---------------------------------------------------------------------------
from .route_settings import register_settings_routes
from .route_subagent_profiles import register_subagent_profiles_routes
from .route_playbooks import register_playbooks_routes
from .route_project_memory import register_project_memory_routes
from .route_agent_runtime_config import register_agent_runtime_config_routes
from .route_operator_intake import register_operator_intake_routes
from .route_web_intel import register_web_intel_routes
from .route_regression import register_regression_routes
from .route_agent_conversations import register_agent_conversations_routes
from .route_engagement_lifecycle import register_engagement_lifecycle_routes

logger = logging.getLogger("netsec.control_plane")





def _coerce_web_surface_service_observations(
    raw_assessment: dict[str, Any],
    *,
    resolve_asset_id: Any = None,
    resolve_evidence_ref: Any = None,
) -> dict[str, Any]:
    """Coerce model-friendly shapes back into the strict Web assessment contract.

    Models routinely emit ``service_observations`` as plain text lines, put
    advisory evidence ids (strings) into ``evidence_refs`` arrays, and write
    relations as ``{from, relation, to}`` instead of ``AssetRelation``
    objects.  Rejecting the whole assessment on any of these alone would burn
    contract retries and hide otherwise valid coverage; normalize them so the
    rest of the contract can commit.
    """

    if not isinstance(raw_assessment, dict):
        return raw_assessment

    def _contract_refs(value: Any) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for ref in value if isinstance(value, (list, tuple)) else ():
            if isinstance(ref, dict):
                result.append(dict(ref))
                continue
            if resolve_evidence_ref is None:
                continue
            resolved = resolve_evidence_ref(str(ref or "").strip())
            if isinstance(resolved, dict):
                result.append(dict(resolved))
        return result

    surface = raw_assessment.get("web_surface")
    if isinstance(surface, dict):
        observations = surface.get("service_observations")
        if isinstance(observations, list):
            urls = tuple(str(item) for item in surface.get("urls") or () if str(item))
            normalized: list[dict[str, Any]] = []
            for index, item in enumerate(observations):
                if isinstance(item, dict):
                    item = dict(item)
                    refs = item.get("evidence_refs")
                    if isinstance(refs, list):
                        # String entries are advisory evidence ids from the
                        # model; authoritative EvidenceReference records live
                        # at assessment level.  Dropping the strings keeps the
                        # observation valid.
                        item["evidence_refs"] = _contract_refs(refs)
                    normalized.append(item)
                    continue
                text = str(item or "").strip()
                if not text:
                    continue
                normalized.append(
                    {
                        "service_id": f"obs-{index}",
                        "host": "target",
                        "port": None,
                        "service": "http",
                        "scheme": "http",
                        "url": urls[0] if urls else None,
                        "status_code": None,
                        "title": text[:300],
                        "technologies": [],
                        "source_tool": "llm_observation",
                        "evidence_refs": [],
                    }
                )
            surface["service_observations"] = normalized

    findings = raw_assessment.get("candidate_findings")
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            refs = finding.get("evidence_refs")
            if isinstance(refs, list):
                finding["evidence_refs"] = _contract_refs(refs)

    top_level_refs = raw_assessment.get("evidence_refs")
    if isinstance(top_level_refs, list):
        raw_assessment["evidence_refs"] = _contract_refs(top_level_refs)

    relations = raw_assessment.get("relations")
    if isinstance(relations, list):
        normalized_relations: list[dict[str, Any]] = []
        for index, relation in enumerate(relations):
            if not isinstance(relation, dict):
                continue
            normalized = {str(key).strip().lower(): value for key, value in relation.items()}
            src = str(
                normalized.get("from_asset_id")
                or normalized.get("from")
                or normalized.get("source")
                or normalized.get("source_asset")
                or ""
            ).strip()
            dst = str(
                normalized.get("to_asset_id")
                or normalized.get("to")
                or normalized.get("target")
                or normalized.get("target_asset")
                or ""
            ).strip()
            rel_type = str(
                normalized.get("relation_type")
                or normalized.get("relation")
                or normalized.get("type")
                or ""
            ).strip().lower()
            if src and dst and rel_type:
                src_id = resolve_asset_id(src) if resolve_asset_id else ""
                dst_id = resolve_asset_id(dst) if resolve_asset_id else ""
                if not (src_id and dst_id and rel_type):
                    continue
                evidence_refs = normalized.get("evidence_refs")
                normalized_relations.append(
                    {
                        "relation_id": str(
                            normalized.get("relation_id")
                            or stable_product_id(
                                "asset_relation",
                                src_id,
                                dst_id,
                                rel_type,
                            )
                        ),
                        "from_asset_id": src_id,
                        "to_asset_id": dst_id,
                        "relation_type": rel_type,
                        "confidence": float(normalized.get("confidence") or 1.0),
                        # A model may cite advisory evidence ids here.  Relation
                        # identity comes from the asset/type facts, so an
                        # unresolved advisory citation must not erase the edge;
                        # the durable EvidenceReference records stay on the
                        # assessment and are bound separately.
                        "evidence_refs": _contract_refs(evidence_refs),
                    }
                )
            else:
                normalized_relations.append(relation)
        raw_assessment["relations"] = normalized_relations
    return raw_assessment






_passive_discovery_bootstrap_last: dict[str, float] = {}
_PASSIVE_DISCOVERY_RERUN_COOLDOWN_SECONDS = 900.0
_web_surface_probe_last_attempt: dict[str, float] = {}
_web_surface_probe_attempted: dict[str, set[str]] = {}
_web_surface_retry_until: dict[str, float] = {}
_WEB_SURFACE_PROBE_COOLDOWN_SECONDS = 120.0
_WEB_SURFACE_PROBE_CHUNK_SIZE = 50
_graph_continuation_lock = threading.Lock()
_graph_continuation_running: set[str] = set()




























































































































































AgentRuntimeSessionCockpitResponse.model_rebuild()











































































































































































































def _build_knowledge_services(
    *,
    active_settings: ServerSettings,
    active_system_config_store: LocalSystemConfigStore,
    active_model_config_store: LocalModelConfigStore,
    knowledge_registry: KnowledgeRegistry | None,
    knowledge_embedding_provider: Any | None,
    knowledge_online_search_gateway: KnowledgeOnlineSearchGateway | None,
    knowledge_catalog_store: KnowledgeCatalogStore | None,
    enable_background_services: bool,
) -> SimpleNamespace:
    """Build the knowledge/RAG service graph used by this app instance.

    Kept as one factory so the ~150 lines of conditional wiring (vector index,
    search index, graph replica, object storage, document/refresh services) do
    not inflate ``create_app``.
    """
    active_knowledge_online_search_gateway = knowledge_online_search_gateway or KnowledgeOnlineSearchGateway()
    active_knowledge_registry = knowledge_registry or KnowledgeRegistry()
    active_system_environment = active_system_config_store.effective_environment()
    active_knowledge_sql_store = (
        KnowledgeSqlCatalogStore(
            active_settings.database_url,
            ann_algorithm=active_settings.knowledge_vector_index.algorithm,
            hnsw_ef_search=active_settings.knowledge_vector_index.hnsw_ef_search,
            ivfflat_probes=active_settings.knowledge_vector_index.ivfflat_probes,
        )
        if active_settings.database_url
        else None
    )
    active_knowledge_embedding_provider = knowledge_embedding_provider or embedding_provider_from_config(
        active_settings.knowledge_embedding,
        environ={
            **active_system_config_store.effective_environment(),
            **active_model_config_store.effective_environment(),
        },
    )
    active_knowledge_reranker = reranker_from_config(
        active_settings.knowledge_reranker,
        environ=active_system_environment,
    )
    active_knowledge_query_rewriter = None
    active_knowledge_graph_extractor = None
    active_knowledge_llm_model_name = ""
    try:
        knowledge_model_status = active_model_config_store.get_role_status("knowledge")
        if knowledge_model_status.configured and knowledge_model_status.resolved_backend not in {
            "recorded_replay",
            "legacy_openai_compatible",
        }:
            knowledge_chat_model = _build_knowledge_langchain_chat_model(
                knowledge_model_status,
                environ=active_model_config_store.effective_environment(),
            )
            active_knowledge_query_rewriter = build_langchain_query_rewriter(knowledge_chat_model)
            graph_chat_model = _build_knowledge_langchain_chat_model(
                knowledge_model_status,
                environ=active_model_config_store.effective_environment(),
                max_output_tokens=16000,
                request_timeout=240.0,
            )
            active_knowledge_graph_extractor = build_langchain_graph_extractor(
                graph_chat_model,
                batch_mode=False,
            )
            active_knowledge_llm_model_name = knowledge_model_status.model
    except Exception:  # noqa: BLE001 - optional model-backed RAG planners must not prevent control-plane startup.
        # RAG remains available through deterministic retrieval and reviewed
        # graph assertions; readiness exposes the missing model dependency.
        pass
    active_knowledge_search_index = None
    if active_settings.knowledge_search_index.provider != "disabled":
        search_config = active_settings.knowledge_search_index
        active_knowledge_search_index = OpenSearchKnowledgeIndex(
            provider=search_config.provider,
            base_url=search_config.base_url,
            index_name=search_config.index_name,
            username=search_config.username,
            password=active_system_environment.get(search_config.password_env),
            verify_tls=search_config.verify_tls,
            timeout_seconds=search_config.timeout_seconds,
        )
    active_knowledge_graph_replica = None
    if active_settings.knowledge_graph.provider == "neo4j":
        graph_config = active_settings.knowledge_graph
        active_knowledge_graph_replica = Neo4jKnowledgeGraph(
            uri=graph_config.uri,
            database=graph_config.database,
            username=graph_config.username,
            password=active_system_environment.get(graph_config.password_env),
            encrypted=graph_config.encrypted,
            timeout_seconds=graph_config.timeout_seconds,
        )
    active_embedding_secret_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(active_settings.knowledge_embedding.auth_env or "")
    )
    active_reranker_secret_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(active_settings.knowledge_reranker.auth_env or "")
    )
    active_search_index_secret_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(active_settings.knowledge_search_index.password_env)
    )
    active_knowledge_graph_secret_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(active_settings.knowledge_graph.password_env)
    )
    active_object_storage_access_key_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(active_settings.knowledge_object_storage.access_key_env)
    )
    active_object_storage_secret_key_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(active_settings.knowledge_object_storage.secret_key_env)
    )
    active_knowledge_catalog_store = knowledge_catalog_store or KnowledgeCatalogStore(
        registry=active_knowledge_registry,
        sql_store=active_knowledge_sql_store,
        embedding_provider=active_knowledge_embedding_provider,
        embedding_batch_size=active_settings.knowledge_embedding.batch_size,
        search_index=active_knowledge_search_index,
        graph_replica=active_knowledge_graph_replica,
        reranker=active_knowledge_reranker,
        query_rewriter=active_knowledge_query_rewriter,
        query_rewrite_model=active_knowledge_llm_model_name,
    )
    document_sql_catalog = active_knowledge_sql_store or getattr(active_knowledge_catalog_store, "sql_store", None)
    active_knowledge_document_service = None
    active_knowledge_refresh_service = None
    knowledge_maintenance_daemon = None
    if document_sql_catalog is not None:
        object_config = active_settings.knowledge_object_storage
        if object_config.provider == "s3":
            active_knowledge_object_store = S3KnowledgeObjectStore(
                bucket=object_config.bucket,
                prefix=object_config.prefix,
                endpoint_url=object_config.endpoint_url,
                region_name=object_config.region_name,
                access_key_id=active_system_environment.get(object_config.access_key_env),
                secret_access_key=active_system_environment.get(object_config.secret_key_env),
                secure=object_config.secure,
            )
        else:
            object_root = Path(object_config.local_path).expanduser()
            if not object_root.is_absolute():
                object_root = Path(__file__).resolve().parents[3] / object_root
            active_knowledge_object_store = LocalContentAddressedObjectStore(object_root)
        active_knowledge_document_service = KnowledgeDocumentIngestionService(
            object_store=active_knowledge_object_store,
            document_store=KnowledgeDocumentSqlStore(document_sql_catalog.engine),
            catalog_store=active_knowledge_catalog_store,
            graph_extraction_runnable=active_knowledge_graph_extractor,
            graph_extraction_model=active_knowledge_llm_model_name,
        )
        repo_root = Path(__file__).resolve().parents[3]
        inbox_root = Path(active_settings.knowledge_inbox_path).expanduser()
        manifest_path = Path(active_settings.knowledge_inbox_manifest_path).expanduser()
        if not inbox_root.is_absolute():
            inbox_root = repo_root / inbox_root
        if not manifest_path.is_absolute():
            manifest_path = repo_root / manifest_path
        active_knowledge_refresh_service = KnowledgeRefreshService(
            active_knowledge_document_service,
            local_root=inbox_root,
            manifest_path=manifest_path,
        )
        if enable_background_services and active_settings.knowledge_maintenance_enabled:
            knowledge_maintenance_daemon = KnowledgeMaintenanceDaemon(
                active_knowledge_refresh_service,
                interval_seconds=active_settings.knowledge_maintenance_interval_seconds,
            )

    return SimpleNamespace(
        active_knowledge_online_search_gateway=active_knowledge_online_search_gateway,
        active_knowledge_registry=active_knowledge_registry,
        active_system_environment=active_system_environment,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_reranker=active_knowledge_reranker,
        active_knowledge_query_rewriter=active_knowledge_query_rewriter,
        active_knowledge_graph_extractor=active_knowledge_graph_extractor,
        active_knowledge_llm_model_name=active_knowledge_llm_model_name,
        active_knowledge_search_index=active_knowledge_search_index,
        active_knowledge_graph_replica=active_knowledge_graph_replica,
        active_embedding_secret_fingerprint=active_embedding_secret_fingerprint,
        active_reranker_secret_fingerprint=active_reranker_secret_fingerprint,
        active_search_index_secret_fingerprint=active_search_index_secret_fingerprint,
        active_knowledge_graph_secret_fingerprint=active_knowledge_graph_secret_fingerprint,
        active_object_storage_access_key_fingerprint=active_object_storage_access_key_fingerprint,
        active_object_storage_secret_key_fingerprint=active_object_storage_secret_key_fingerprint,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        document_sql_catalog=document_sql_catalog,
        active_knowledge_document_service=active_knowledge_document_service,
        active_knowledge_refresh_service=active_knowledge_refresh_service,
        knowledge_maintenance_daemon=knowledge_maintenance_daemon,
    )


def _build_core_services(
    *,
    settings: ServerSettings | None,
    store: ControlPlaneStore | None,
    skill_learning_store: SkillLearningStore | None,
    skill_registry: SkillRegistry | None,
    skill_draft_store: SkillDraftStore | None,
    skill_lifecycle_store: SkillLifecycleStore | None,
    system_config_store: LocalSystemConfigStore | None,
    project_memory_store: LocalProjectMemoryStore | None,
    model_config_store: LocalModelConfigStore | None,
    mcp_connector_store: LocalMCPConnectorConfigStore | None,
    mcp_connector_prober: MCPConnectorProber | None,
    mcp_external_tool_caller: MCPExternalToolCaller | None,
    mcp_resource_caller: MCPResourceCaller | None,
) -> SimpleNamespace:
    """Build the core stores, caches, gate policies and MCP callers.

    Extracted from ``create_app`` so the ~90 lines of store wiring do not
    inflate the app factory; it returns a namespace consumed by the factory.
    """
    active_settings = resolve_server_settings_paths(settings or ServerSettings())
    require_safe_bind(active_settings)
    active_store = store or create_control_plane_store(active_settings.database_url)
    # Per-app-instance view caches: module-level caches leak responses between
    # independently constructed apps (unit tests, embedded daemons, workers).
    conversations_view_cache = _AppScopedViewCache(max_age_seconds=10.0)
    missions_view_cache = _AppScopedViewCache(max_age_seconds=60.0)
    knowledge_catalog_view_cache = _AppScopedViewCache(max_age_seconds=30.0)
    engagements_view_cache = _AppScopedViewCache(
        max_age_seconds=_ENGAGEMENTS_LIST_CACHE_MAX_AGE_SECONDS
    )
    # The daemon polls more frequently than the console and only needs scheduler
    # facts.  A short stale-while-revalidate window keeps it responsive without
    # reusing the operator list's longer staleness semantics.
    # The daemon polls about every 30 seconds. A 15-second TTL made the cached
    # engagement board rebuild in the background on nearly every poll even when
    # no engagement had changed, which kept a large historical dataset hot on
    # CPU and memory. Keep stale-while-refresh semantics, but space rebuilds at
    # roughly every other daemon poll.
    daemon_engagements_view_cache = _AppScopedViewCache(max_age_seconds=45.0)
    channel_graph_view_cache = _AppScopedViewCache(max_age_seconds=10.0)
    # Report Writer single-flight: the Host terminal path launches generation
    # directly in a background thread (no daemon poll round-trip), and the
    # daemon dispatch is only an idempotent fallback.  The per-engagement lock
    # guarantees two triggers can never both pass the completed-event check and
    # append duplicate reports.
    report_writer_single_flight: dict[str, threading.Lock] = {}
    report_writer_single_flight_guard = threading.Lock()
    analytics_view_cache = _AppScopedViewCache(max_age_seconds=10.0)
    spans_view_cache = _AppScopedViewCache(max_age_seconds=10.0)
    active_skill_learning_store = skill_learning_store or SkillLearningStore()
    active_skill_registry = skill_registry or SkillRegistry()
    active_skill_draft_store = skill_draft_store or SkillDraftStore()
    active_skill_lifecycle_store = skill_lifecycle_store or SkillLifecycleStore(
        registry=active_skill_registry,
        learning_store=active_skill_learning_store,
    )
    active_system_config_store = system_config_store or LocalSystemConfigStore(
        config_path=Path(active_settings.system_config_path),
        secret_path=Path(active_settings.system_secret_path),
        defaults_path=Path(active_settings.runtime_config_path),
    )
    active_agent_runtime_config_store = LocalAgentRuntimeConfigStore(
        active_settings.agent_runtime_config_path
    )
    active_subagent_profile_config_store = LocalSubagentProfileConfigStore(
        active_settings.subagent_profile_config_path
    )
    active_test_identity_store = TestIdentityStore(active_settings.test_identities_path)
    active_channel_journal_store = ChannelJournalStore(active_settings.channel_journal_path)
    # The channel journal is rewritten in full on every tool-loop mutation, so
    # rows for deleted engagements are pure overhead for every later run.
    # Prune them once per process start; deletion also prunes incrementally.
    try:
        active_channel_journal_store.prune(
            {record.engagement_id for record in active_store.list_engagements()}
        )
    except Exception:  # noqa: BLE001 - maintenance must never block startup
        pass
    active_canary_store = CanaryStore(active_settings.canaries_path)
    active_web_traffic_store = WebTrafficStore(active_settings.web_traffic_path)
    active_poc_store = PoCStore(active_settings.poc_contracts_path)
    active_browser_session_store = BrowserSessionStore(active_settings.browser_sessions_path)
    active_cve_intel_store = CveIntelStore(active_settings.cve_intel_path)
    active_stage_gate_store = StageGateStore(active_settings.stage_gates_path)
    active_roe_store = RoEStore(active_settings.roe_path)
    active_capability_telemetry_store = CapabilityTelemetryStore(
        active_settings.capability_telemetry_path
    )
    active_learning_loop_store = LearningLoopStore(active_settings.learning_loop_path)
    active_subagent_consistency_store = AgentConsistencyStore(
        active_settings.subagent_consistency_path
    )
    active_spa_snapshot_store = SpaSnapshotStore(active_settings.spa_snapshots_path)
    active_api_contract_store = ApiContractStore(active_settings.api_contracts_path)
    active_proxy_session_store = ProxySessionStore(active_settings.proxy_sessions_path)
    active_project_memory_store = project_memory_store or LocalProjectMemoryStore(
        active_settings.project_memory_path
    )
    active_secret_store = SecretStore(Path.cwd() / "runtime" / "secrets")
    active_model_config_store = model_config_store or LocalModelConfigStore(
        active_settings.model_defaults,
        config_path=Path(active_settings.model_config_path),
        secret_path=Path(active_settings.model_secret_path),
        secret_store=active_secret_store,
    )
    try:
        active_app_config = load_app_config(active_settings.runtime_config_path)
        apply_network_context_environment(active_app_config, overwrite=False)
        # Local service integrations read their enable/base-url/key from the
        # *environment* (NETSEC_BURP_*, NETSEC_ZAP_*, MSF_RPC_*).  Bridge the
        # encrypted vault and the operator's integration overrides into it once
        # at startup so "configured in the console" and "usable by the adapter"
        # cannot drift apart; the credential routes re-run this on every change.
        try:
            from .local_integrations import (
                INTEGRATION_SECRET_NAMES,
                apply_local_integration_environment,
            )

            startup_secret_values = {}
            for name in INTEGRATION_SECRET_NAMES.values():
                try:
                    startup_secret_values[name] = active_secret_store.get_secret(name)
                except Exception:  # noqa: BLE001 - an absent key is a valid state
                    continue
            apply_local_integration_environment(
                runtime_config_path=active_settings.runtime_config_path,
                secret_values=startup_secret_values,
            )
        except Exception:  # noqa: BLE001 - startup must not fail on an integration bridge
            pass
        active_gate_policy = GatePolicy.from_mapping({
            "human_gate_actions": list(getattr(active_app_config.run, "require_human_gate_for", ()) or ()),
            "open_mode_auto_approve": True,
            "default_timeout_seconds": 600,
        })
    except (FileNotFoundError, ValueError):
        active_gate_policy = GatePolicy()
    active_mcp_connector_store = mcp_connector_store or LocalMCPConnectorConfigStore(
        defaults_path=Path(active_settings.runtime_config_path),
    )
    active_mcp_connector_prober = mcp_connector_prober or DefaultMCPConnectorProber()
    active_mcp_external_tool_caller = mcp_external_tool_caller or DefaultMCPExternalToolCaller()
    active_mcp_resource_caller = mcp_resource_caller or DefaultMCPResourceCaller()

    return SimpleNamespace(
        route_callbacks={},
        active_settings=active_settings,
        active_store=active_store,
        conversations_view_cache=conversations_view_cache,
        missions_view_cache=missions_view_cache,
        knowledge_catalog_view_cache=knowledge_catalog_view_cache,
        engagements_view_cache=engagements_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
        channel_graph_view_cache=channel_graph_view_cache,
        report_writer_single_flight=report_writer_single_flight,
        report_writer_single_flight_guard=report_writer_single_flight_guard,
        analytics_view_cache=analytics_view_cache,
        spans_view_cache=spans_view_cache,
        active_skill_learning_store=active_skill_learning_store,
        active_skill_registry=active_skill_registry,
        active_skill_draft_store=active_skill_draft_store,
        active_skill_lifecycle_store=active_skill_lifecycle_store,
        active_system_config_store=active_system_config_store,
        active_agent_runtime_config_store=active_agent_runtime_config_store,
        active_subagent_profile_config_store=active_subagent_profile_config_store,
        active_test_identity_store=active_test_identity_store,
        active_channel_journal_store=active_channel_journal_store,
        active_canary_store=active_canary_store,
        active_web_traffic_store=active_web_traffic_store,
        active_poc_store=active_poc_store,
        active_browser_session_store=active_browser_session_store,
        active_cve_intel_store=active_cve_intel_store,
        active_stage_gate_store=active_stage_gate_store,
        active_roe_store=active_roe_store,
        active_capability_telemetry_store=active_capability_telemetry_store,
        active_learning_loop_store=active_learning_loop_store,
        active_subagent_consistency_store=active_subagent_consistency_store,
        active_spa_snapshot_store=active_spa_snapshot_store,
        active_api_contract_store=active_api_contract_store,
        active_proxy_session_store=active_proxy_session_store,
        active_project_memory_store=active_project_memory_store,
        active_secret_store=active_secret_store,
        active_model_config_store=active_model_config_store,
        active_app_config=active_app_config,
        active_gate_policy=active_gate_policy,
        active_mcp_connector_store=active_mcp_connector_store,
        active_mcp_connector_prober=active_mcp_connector_prober,
        active_mcp_external_tool_caller=active_mcp_external_tool_caller,
        active_mcp_resource_caller=active_mcp_resource_caller,
    )












# How many finding rows the report writer is asked to describe.
# Rows handed to the report writer in one model call (F90: the ask is batched,
#: so this is a batch size, not a ceiling on how many rows get model text).
#: Hard safety bound on how many rows the facts bundle carries at all (the
#: numbered-facts block is capped at 60 by ``report_self_check``; the row list
#: stops at the same order of magnitude so a pathological run cannot blow up the
#: prompt).  Every row inside this bound is described by the model.


#: How many times the report writer is asked for the narrative in one draft pass.
#: Bounded on purpose: the answer to "the model did not say it" is to ask the model
#: again, and a writer that keeps failing must not turn the platform into the author.





































#: The level a reference states, as the prefix the platform wrote on it.  The refs a
#: distiller task carries were produced by the proof loop with one of these prefixes, so
#: the level is a fact in the data.















_HOST_STAGE_OBJECTIVE_CHANNEL_NODES = frozenset({
    "web_attack_channel_review",
    "web_existence_validation",
    "web_access_validation",
    "l2_hypothesis_generation",
    "l3_safe_validation",
    "poc_strategy_selection",
    "command_primitive_verification",
    "l4_control_validation",
    "l5_impact_validation",
    "host_evidence_judge",
})





def _require_admin() -> None:
    if auth_required() and auth_role() != "admin":
        raise ContractViolation("admin role required")

def _audit_governance(event_type: str, payload: dict[str, Any], *, actor: str = "operator") -> None:
    path = Path.cwd() / "runtime" / "state" / "governance-audit.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(
                {
                    "event_type": event_type,
                    "actor": actor,
                    "payload": payload,
                    "at": datetime.now(timezone.utc).isoformat(),
                },
                ensure_ascii=False,
            )
            + "\n"
        )














def _input_evidence_context_from_refs(
    engagement_id: str,
    input_ids: tuple[str, ...], *, active_store,
) -> dict[str, Any]:
    if not input_ids:
        return {"input_evidence_refs": [], "input_evidence_records": []}
    assessment = active_store.get_web_assessment(engagement_id)
    all_refs = collect_evidence_refs(
        assessment_refs=assessment.evidence_refs if assessment else (),
        host_events=active_store.list_events(engagement_id),
    )
    by_id = {ref.evidence_id: ref for ref in all_refs}
    events = active_store.list_events(engagement_id)
    tool_metadata: dict[str, dict[str, Any]] = {}
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        holders = [payload]
        metadata = payload.get("metadata")
        if isinstance(metadata, dict):
            holders.append(metadata)
        for holder in holders:
            envelopes = holder.get("tool_result_envelopes")
            if not isinstance(envelopes, list):
                continue
            for envelope in envelopes:
                if not isinstance(envelope, dict):
                    continue
                for evidence_ref in envelope.get("evidence_refs") or ():
                    if not isinstance(evidence_ref, dict):
                        continue
                    evidence_id = str(evidence_ref.get("evidence_id") or "").strip()
                    if evidence_id:
                        tool_metadata[evidence_id] = {
                            "tool_id": str(envelope.get("tool_id") or ""),
                            "tool_status": str(envelope.get("status") or ""),
                            "tool_summary": str(envelope.get("summary") or ""),
                            "evidence_level": str(envelope.get("evidence_level") or ""),
                            "key_facts": list(envelope.get("key_facts") or ())[:8],
                        }
    records = []
    for evidence_id in input_ids:
        ref = by_id.get(evidence_id)
        if ref is None:
            records.append({"evidence_id": evidence_id, "status": "unresolved"})
            continue
        record = (
            ref.model_dump(
                mode="json",
                include={
                    "evidence_id",
                    "stage",
                    "evidence_type",
                    "artifact_uri",
                    "artifact_hash",
                    "observed_at",
                    "target_binding",
                },
            )
        )
        record.update(tool_metadata.get(evidence_id, {}))
        records.append(record)
    return {
        "input_evidence_refs": list(input_ids),
        "input_evidence_records": records,
    }



def _merge_host_target_input_evidence_ids(
    existing: tuple[str, ...],
    recorded: tuple[str, ...],
) -> tuple[str, ...]:
    """Keep Host-run evidence first, then fill with the handoff index.

    Stage 1 can already carry dozens of observations.  Appending Host evidence
    behind them and truncating made the run's own exploitation artifacts
    unreachable at replay time, even though the tool loop had just produced
    them.  The prompt still bounds how many refs it shows; this list is the full
    replay index.
    """

    return tuple(
        dict.fromkeys(
            item
            for item in (*recorded, *existing)
            if str(item or "").strip()
        )
    )[:_MAX_HOST_TARGET_INPUT_EVIDENCE_IDS]

def _runtime_task_input_evidence_context(
    engagement_id: str,
    task: AgentRuntimeTask, *, active_store,
) -> dict[str, Any]:
    input_ids = tuple(
        _dedupe_preserve_order(
            str(item).strip()
            for item in task.metadata.get("input_evidence_refs", ())
            if str(item).strip()
        )
    )[:24]
    return _input_evidence_context_from_refs(
        engagement_id,
        input_ids,
        active_store=active_store,
    )


def _coverage_gap_guidance(events: list[Any]) -> dict[str, Any]:
    """Model-facing view of the coverage gaps.

    Delegates to the one shared builder shared with Stage 1 -- both stages need
    "which classes still have no claim, which units nobody judged", and two
    descriptions of that would drift apart.
    """

    return coverage_gap_guidance(events)


def _recorded_channel_terminal_rows(terminal_states: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Rows for the ``channel_terminal_states_recorded`` event, class included.

    The projection already knows each channel's class; the event used to drop it
    and keep only id/state/reason/evidence, so every downstream reader -- audit,
    report, console -- saw channels with no declared class (r12, 2026-09-16:
    ``channel_without_class 7/7``) and repair routing had nothing to route on.
    """

    rows = terminal_states.get("channels") if isinstance(terminal_states, Mapping) else None
    recorded: list[dict[str, Any]] = []
    for row in list(rows or ())[:20]:
        if not isinstance(row, Mapping):
            continue
        recorded.append(
            {
                "channel_id": str(row.get("channel_id") or ""),
                "category": str(row.get("category") or ""),
                "target": str(row.get("target") or "")[:300],
                "terminal_state": str(row.get("terminal_state") or ""),
                "terminal_reason": str(row.get("terminal_reason") or "")[:200],
                "validation_depth": str(row.get("validation_depth") or ""),
                "required_depth": str(row.get("required_depth") or ""),
                "ledger_status": str(row.get("ledger_status") or ""),
                "ledger_record_missing": bool(row.get("ledger_record_missing")),
                "evidence_ref": str(row.get("evidence_ref") or ""),
            }
        )
    return recorded


def _channel_terminal_states_record(
    terminal_states: Mapping[str, Any], *, node_id: str
) -> dict[str, Any]:
    """The durable record of one channel terminal-state reading.

    One builder, so the counters and the capped row list cannot drift apart -- and so the
    record says how many rows it carries and how many it left out.  It used to carry at most
    twenty rows beside a ``channel_count`` of thirty-five with nothing saying so (measured on
    r30, 2026-09-22), and it dropped the two counters the projection computes: how many
    channels nobody adjudicated, and how many carry no class at all.  Those two are the
    difference between "35 channels, all handled" and what actually happened.
    """

    recorded_rows = _recorded_channel_terminal_rows(terminal_states)
    channel_total = int(terminal_states.get("channel_count") or 0)
    return {
        "schema_version": "netsec.host_channel_terminal_states/1",
        "node_id": node_id,
        "channel_count": channel_total,
        "confirmed": int(terminal_states.get("confirmed") or 0),
        "refuted": int(terminal_states.get("refuted") or 0),
        "unresolved": int(terminal_states.get("unresolved") or 0),
        "missing_terminal_state_count": int(
            terminal_states.get("missing_terminal_state_count") or 0
        ),
        "coverage_depth": str(terminal_states.get("coverage_depth") or ""),
        "channels": recorded_rows,
        "channels_recorded": len(recorded_rows),
        "channels_omitted": max(0, channel_total - len(recorded_rows)),
        "channels_registered_unjudged": int(
            terminal_states.get("channels_registered_unjudged") or 0
        ),
        "channels_without_class": int(
            terminal_states.get("channels_without_class") or 0
        ),
    }


def _knowledge_evidence_guidance(events: list[Any]) -> dict[str, Any]:
    """Knowledge the run already retrieved, and what found nothing.

    Review 06 §4.2: retrieval results must reach the contract, and a search that
    returned nothing must be stated instead of being an invisible zero.  The
    guidance is built from recorded facts (the same read model the report uses),
    so the model sees exactly what the deliverables will show.
    """

    try:
        from .knowledge_usage import build_knowledge_usage
    except Exception:  # noqa: BLE001 - guidance must never block a node
        return {}
    usage = build_knowledge_usage(tuple(events))
    if not usage.get("knowledge_tool_call_count"):
        return {}
    return {
        "hit_count": int(usage.get("matched_count") or 0),
        "refs": [str(item) for item in (usage.get("source_ids") or ())][:10],
        "queries": [str(item) for item in (usage.get("queries") or ())][:5],
        "misses": [str(item) for item in (usage.get("misses") or ())][:5],
        "unknown_result_shape": [str(item) for item in (usage.get("unknown_result_shape") or ())][:3],
        "reason": str(usage.get("reason") or ""),
    }
















_TERMINAL_HOST_RUN_STATUSES: frozenset[HostRunStatus] = frozenset(
    {
        HostRunStatus.SUCCEEDED,
        HostRunStatus.FAILED,
        HostRunStatus.CANCELLED,
        HostRunStatus.BUDGET_EXHAUSTED,
    }
)


def _target_bound_evidence_ids(
    assessment: Any,
    *,
    target_asset_ids: set[str],
    target_tokens: set[str],
    host_run_ids: set[str],
) -> tuple[str, ...]:
    """Evidence ids that are bound to an approved target asset or a Host run.

    Unbound or unrelated-target observations must not be able to qualify a
    whole-target Experience Skill.
    """
    if assessment is None:
        return ()
    ids: list[str] = []

    def _collect(refs: Any) -> None:
        for ref in refs or ():
            evidence_id = str(getattr(ref, "evidence_id", "") or "")
            if not evidence_id:
                continue
            binding = getattr(ref, "target_binding", None)
            asset_id = str(getattr(binding, "asset_id", "") or "")
            run_id = str(getattr(binding, "run_id", "") or "")
            domain = str(getattr(binding, "domain", "") or "")
            url = str(getattr(binding, "url", "") or "")
            ip = str(getattr(binding, "ip", "") or "")
            bound = (
                bool(asset_id) and asset_id in target_asset_ids
            ) or (
                bool(run_id) and run_id in host_run_ids
            ) or any(
                token in target_tokens
                for token in (
                    _normalize_target_token(domain),
                    _normalize_target_token(url),
                    _normalize_target_token(ip),
                )
                if token
            )
            if not bound:
                continue
            if evidence_id not in ids:
                ids.append(evidence_id)

    _collect(getattr(assessment, "evidence_refs", ()))
    for finding in getattr(assessment, "candidate_findings", ()) or ():
        _collect(getattr(finding, "evidence_refs", ()))
    return tuple(ids)


def _normalize_target_token(value: str) -> str:
    """Reduce an asset value or evidence binding to a comparable host token."""
    normalized = str(value or "").strip().lower()
    if not normalized:
        return ""
    if "://" in normalized:
        normalized = normalized.split("://", 1)[1]
    normalized = normalized.split("?", 1)[0].split("#", 1)[0]
    if "@" in normalized:
        normalized = normalized.rsplit("@", 1)[-1]
    normalized = normalized.split("/", 1)[0]
    if normalized.startswith("[") and "]" in normalized:
        return normalized[1 : normalized.index("]")]
    return normalized.split(":", 1)[0]


def _target_asset_tokens(assets: tuple[Any, ...]) -> set[str]:
    tokens: set[str] = set()
    for asset in assets:
        for candidate in (getattr(asset, "value", ""), getattr(asset, "normalized_value", "")):
            token = _normalize_target_token(str(candidate or ""))
            if token:
                tokens.add(token)
    return tokens


def _final_report_ids(events: tuple[AgentEvent, ...], engagement_id: str) -> tuple[str, ...]:
    """Report ids that reached the ``final`` lifecycle state for this Engagement."""
    ids: list[str] = []
    for event in events:
        if event.event_type not in REPORT_LIFECYCLE_EVENT_TYPES:
            continue
        lifecycle = event.payload.get("lifecycle") if isinstance(event.payload, dict) else None
        if not isinstance(lifecycle, dict):
            continue
        if str(lifecycle.get("engagement_id") or "") != engagement_id:
            continue
        if str(lifecycle.get("status") or "") != "final":
            continue
        report_id = str(lifecycle.get("report_id") or "")
        if report_id and report_id not in ids:
            ids.append(report_id)
    return tuple(ids)


def _accepted_evidence_ids(
    events: tuple[AgentEvent, ...],
    engagement_id: str,
) -> set[str]:
    """Evidence ids the Evidence Judge accepted, plus ids cited by final reports.

    A whole-target Experience Skill must be distilled from *accepted* evidence,
    not from raw observations.  Judgements arrive on worker reports; the final
    report is the other authoritative promotion surface.
    """
    judgements: list[dict[str, Any]] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        raw = metadata.get("evidence_judgements") or payload.get("evidence_judgements")
        if isinstance(raw, list):
            judgements.extend(item for item in raw if isinstance(item, dict))
    accepted = set(_accepted_evidence_ids_from_judgements(tuple(judgements)))
    for report_id in _final_report_ids(events, engagement_id):
        report = lifecycle_report_payload(events, report_id)
        accepted |= _evidence_ids_in_payload(report)
    return accepted


def _evidence_ids_in_payload(node: Any) -> set[str]:
    """Collect evidence ids referenced anywhere inside a report snapshot."""
    ids: set[str] = set()

    def _walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"evidence_id", "evidence_ref_id"} and isinstance(item, str) and item.strip():
                    ids.add(item.strip())
                elif key == "evidence_refs" and isinstance(item, (list, tuple)):
                    for ref in item:
                        if isinstance(ref, str) and ref.strip():
                            ids.add(ref.strip())
                        elif isinstance(ref, dict) and str(ref.get("evidence_id") or "").strip():
                            ids.add(str(ref["evidence_id"]).strip())
                else:
                    _walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                _walk(item)

    _walk(node)
    return ids


def _host_report_recovery_lineage(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    """Host runs that executed the report-recovery node."""
    lineage: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        node_id = str(
            payload.get("target_phase")
            or payload.get("node_id")
            or payload.get("current_node")
            or ""
        )
        if node_id != "host_report_recovery":
            continue
        run_id = str(event.run_id or payload.get("run_id") or "")
        if run_id and run_id not in lineage:
            lineage.append(run_id)
    return tuple(lineage)


def _engagement_skill_qualification(engagement_id: str, *, runtime: Any) -> SkillQualification:
    """Single control-plane authority for Experience Skill eligibility.

    A stage observation is auditable, but it is not a reusable whole-target
    experience.  Publication requires the complete target workflow: every
    approved target asset covered by the current Web assessment, no Host run
    left active, target-bound evidence lineage, and a final report (or an
    explicit report-recovery lineage).  ASM-only engagements may qualify
    without Host runs; Host runs are never *required*, only bounded when they
    exist.
    """
    assets = runtime.active_store.list_assets(engagement_id)
    approved_assets = tuple(asset for asset in assets if asset.status is AssetStatus.APPROVED)
    assessment = runtime.active_store.get_web_assessment(engagement_id)
    assessed_ids = set(assessment.asset_ids) if assessment is not None else set()
    covered_assets = tuple(
        asset for asset in approved_assets if asset.asset_id in assessed_ids
    )
    host_runs = runtime.active_store.list_host_runs(engagement_id)
    events = runtime.active_store.list_events(engagement_id)
    target_asset_ids = {asset.asset_id for asset in approved_assets}
    host_run_ids = {run.run_id for run in host_runs}
    evidence_lineage = _target_bound_evidence_ids(
        assessment,
        target_asset_ids=target_asset_ids,
        target_tokens=_target_asset_tokens(approved_assets),
        host_run_ids=host_run_ids,
    )
    report_lineage = _final_report_ids(events, engagement_id)
    recovery_lineage = _host_report_recovery_lineage(events)
    accepted_ids = _accepted_evidence_ids(events, engagement_id)
    accepted_lineage = tuple(
        evidence_id for evidence_id in evidence_lineage if evidence_id in accepted_ids
    )
    terminal_run_ids = tuple(
        run.run_id for run in host_runs if run.status in _TERMINAL_HOST_RUN_STATUSES
    )
    active_run_ids = tuple(
        run.run_id for run in host_runs if run.status not in _TERMINAL_HOST_RUN_STATUSES
    )
    graph_run_ids = {
        str(event.graph_run_id) for event in events if getattr(event, "graph_run_id", None)
    }

    reasons: list[str] = []
    if not approved_assets:
        reasons.append("no approved target asset exists yet")
    elif len(covered_assets) != len(approved_assets):
        missing = len(approved_assets) - len(covered_assets)
        reasons.append(f"web assessment does not cover {missing} approved target asset(s)")
    if active_run_ids:
        reasons.append(
            "host run(s) still active: " + ", ".join(active_run_ids[:3])
        )
    if not evidence_lineage:
        reasons.append("no target-bound evidence lineage")
    elif not accepted_lineage:
        reasons.append(
            "no evidence-judge-accepted (or final-report-cited) evidence is bound to the distilled target"
        )
    if not report_lineage and not recovery_lineage:
        reasons.append("no final report or report-recovery lineage")
    if not terminal_run_ids and not recovery_lineage and not graph_run_ids:
        reasons.append("no terminal host run or graph run lineage")

    eligible = not reasons
    return SkillQualification(
        kind="complete_target_experience" if eligible else "stage_candidate",
        status="eligible" if eligible else "blocked",
        reasons=tuple(reasons),
        source_engagement_id=engagement_id,
        covered_asset_ids=tuple(asset.asset_id for asset in covered_assets),
        target_asset_ids=tuple(sorted(target_asset_ids)),
        evidence_lineage=evidence_lineage,
        report_lineage=tuple((*report_lineage, *recovery_lineage)),
        terminal_run_ids=terminal_run_ids,
    )















































#: The structured field each Host node owes before it may be treated as done.  The strict
#: contract lives in ``_target_tool_loop_worker_report_projection``; this mapping exists
#: so the *downgrade* path can name the same debt instead of laundering it away.
_HOST_NODE_CONTRACT_FIELDS: dict[str, str] = {
    "web_attack_channel_review": "work_order_refs",
    "web_existence_validation": "web_existence_refs",
    "web_access_validation": "web_access_refs",
    "l1_service_recheck": "service_finding_refs",
    "l2_hypothesis_generation": "hypothesis_refs",
    "l3_safe_validation": "l3_candidate_refs",
}




_HOST_TERMINAL_BLOCKERS = frozenset({
    "repair_budget_exhausted",
    "coverage_downgraded",
    "poc_strategy_unresolved_terminal",
    "host_runtime_failed",
    "host_runtime_cancelled",
    "host_checkpoint_unavailable",
    "host_checkpoint_resume_requires_operator_decision",
    "host_checkpoint_resume_prepare_failed",
    "high_risk_action_rejected",
    "operator_rejected_or_paused",
    "repair_blocked_or_operator_review",
})









































_HOST_STAGE_NODE_NO_PROGRESS_DOWNGRADE_SECONDS = 600.0


























def _cancel_host_runtime_tasks(
    record: HostRunRecord,
    *,
    actor_id: str,
    reason: str,
    blocker: str = "host_run_cancelled",
    action_request_id: str = "", active_model_config_store, active_store
) -> tuple[str, ...]:
    cancelled: list[str] = []
    snapshot = current_engagement_agent_runtime(record.engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    for task in snapshot.tasks:
        if task.host_run_id != record.run_id or task.status in {"completed", "failed", "cancelled"}:
            continue
        if task.status == "running" or (task.lease is not None and task.lease.status == "active"):
            signal_agent_task_interrupt(
                record.engagement_id,
                task.task_id,
                reason=reason,
            )
        emit_control_plane_event(active_store,
            record.engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            run_id=record.run_id,
            mission_id=task.mission_id,
            conversation_id=task.conversation_id,
            graph_run_id=task.graph_run_id,
            payload={
                "task_id": task.task_id,
                "update": {
                    "status": "cancelled",
                    # A code the console phrases: the blocker above already names why it was
                    # cancelled, so the platform does not need to narrate it in English.
                    "next_action": "host_mission_cancelled",
                    "blockers": [blocker],
                    "metadata": {
                        "host_runtime_start_rejected": blocker == "operator_rejected_host_runtime_start",
                        "host_runtime_start_action_request_id": action_request_id,
                        "cancellation_reason": reason,
                    },
                },
            },
        )
        if task.lease is not None and task.lease.status == "active":
            released_task = task_with_release(
                task,
                AgentRuntimeTaskReleaseRequest(
                    lease_id=task.lease.lease_id,
                    status="cancelled",
                    actor_id=actor_id,
                    reason=reason,
                    metadata={
                        "host_run_cancelled": True,
                        "cancellation_reason": reason,
                    },
                ),
            )
            if released_task.lease is not None:
                active_store.persist_runtime_lease(
                    record.engagement_id,
                    released_task.task_id,
                    released_task.lease,
                )
            emit_control_plane_event(active_store,
                record.engagement_id,
                event_type="agent_runtime.task_released",
                actor=actor_id,
                run_id=record.run_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                payload={
                    "task_id": task.task_id,
                    "status": released_task.status,
                    "lease": released_task.lease.model_dump(mode="json") if released_task.lease else None,
                    "reason": reason,
                    "metadata": {
                        "host_run_cancelled": True,
                        "cancellation_reason": reason,
                    },
                },
            )
        cancelled.append(task.task_id)
    return tuple(cancelled)


def _cancel_superseded_stage1_tasks(
    engagement_id: str,
    *,
    active_model_config_store,
    active_store,
) -> tuple[str, ...]:
    """Supersede Stage 1 enrichment lanes once Stage 2 Host runs are prepared.

    The graph service-status contract marks ``safe_validation`` /
    ``knowledge_retriever`` / ``skill_loader`` / ``attack_correlator`` as
    best-effort enrichment that must not gate the handoff (the deterministic
    web-surface derivation and the Host proof-loop own the real coverage).
    Once Stage 2 starts these host_run-less lanes are no longer claimable and
    would otherwise linger "ready" forever, so they are explicitly superseded.
    ``evidence_judge`` is Stage 2 (after host_pentest) and is left untouched.
    """

    enrichment_kinds = frozenset(
        {
            "web_surface",
            "safe_validation",
            "knowledge_retriever",
            "skill_loader",
            "attack_correlator",
        }
    )
    cancelled: list[str] = []
    try:
        snapshot = current_engagement_agent_runtime(
            engagement_id,
            active_model_config_store=active_model_config_store,
            active_store=active_store,
        )
    except Exception:  # noqa: BLE001 - best-effort cleanup, never block handoff.
        return tuple(cancelled)
    for task in snapshot.tasks:
        if task.host_run_id or task.worker_kind not in enrichment_kinds:
            continue
        if task.status not in {"ready", "planned", "running"}:
            continue
        if task.status == "running":
            signal_agent_task_interrupt(engagement_id, task.task_id)
        # Distinguish "superseded after doing its job" from "never got a chance":
        # a task with no lease/attempt was cancelled before any worker executed it
        # (r11's three validators).  Recording that lets the cockpit and the
        # report say so instead of implying the enrichment ran and was redundant.
        never_executed = not getattr(task, "lease", None) and not getattr(task, "attempt_count", 0)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor="system:stage2_handoff",
            run_id=task.host_run_id,
            mission_id=task.mission_id,
            conversation_id=task.conversation_id,
            graph_run_id=task.graph_run_id,
            payload={
                "task_id": task.task_id,
                "update": {
                    "status": "cancelled",
                    "next_action": (
                        "superseded_by_stage2_before_claim"
                        if never_executed
                        else "superseded_by_stage2"
                    ),
                    "metadata": {
                        "superseded_by_stage2": True,
                        "superseded_without_execution": bool(never_executed),
                    },
                },
            },
        )
        lease = task.lease
        lease_status = (
            str(lease.get("status") or "")
            if isinstance(lease, Mapping)
            else str(getattr(lease, "status", "") or "")
        )
        if lease is not None and lease_status == "active":
            released_task = task_with_release(
                task,
                AgentRuntimeTaskReleaseRequest(
                    status="cancelled",
                    actor_id="system:stage2_handoff",
                    reason="superseded by Stage 2 Host handoff",
                    metadata={
                        "superseded_by_stage2": True,
                        "superseded_without_execution": bool(never_executed),
                    },
                ),
            )
            emit_control_plane_event(
                active_store,
                engagement_id,
                event_type="agent_runtime.task_released",
                actor="system:stage2_handoff",
                run_id=task.host_run_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                payload={
                    "task_id": task.task_id,
                    "status": "cancelled",
                    "lease": (
                        released_task.lease.model_dump(mode="json")
                        if released_task.lease is not None
                        else None
                    ),
                    "reason": "superseded by Stage 2 Host handoff",
                    "metadata": released_task.metadata,
                },
            )
        cancelled.append(task.task_id)
    return tuple(cancelled)


def _complete_host_runtime_start_coordination_tasks(
    record: HostRunRecord,
    *,
    action_request: ActionRequest,
    actor_id: str, active_model_config_store, active_store
) -> tuple[AgentEvent, ...]:
    """Retire the pre-start coordinator after the Host runtime is active.

    The coordinator is a user-facing planning task, not a second Host
    executor.  Leaving it in ``waiting_user`` after its ActionRequest was
    consumed made Cockpit report a false pending gate while the real
    LangGraph/Worker proof-loop was already running.
    """

    updated: list[AgentEvent] = []
    snapshot = current_engagement_agent_runtime(record.engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    for task in snapshot.tasks:
        if task.host_run_id != record.run_id or task.worker_kind != "host_pentest":
            continue
        if task.metadata.get("source") == "host_stage_langgraph_materializer":
            continue
        requires_start = bool(task.metadata.get("requires_explicit_host_runtime_start"))
        has_start_blocker = "host_runtime_start_required" in set(task.blockers)
        is_planned_node = task.status == "planned"
        if not (requires_start or has_start_blocker or is_planned_node):
            continue
        # The coordination task is the persistent Host target run agent.
        # After runtime start it stays ready and the target-loop checkpoint
        # owns its status/current phase; it never completes as a shell.
        next_status = "ready"
        updated.append(
            emit_control_plane_event(active_store,
                record.engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                run_id=record.run_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "status": next_status,
                        "next_action": "continue_host_target_loop",
                        "blockers": [],
                        "metadata": {
                            "requires_explicit_host_runtime_start": False,
                            "host_runtime_started": True,
                            "host_runtime_start_action_request_id": action_request.action_request_id,
                        },
                    },
                },
            )
        )
    return tuple(updated)




























_L2_WEB_CATEGORY_TOKENS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sql_injection", ("sqli", "sql injection")),
    ("command_injection", ("command injection", "rce", "exec")),
    ("xss", ("xss", "cross-site scripting")),
    ("path_traversal", ("file inclusion", "lfi", "path traversal")),
    ("file_upload", ("file upload", "upload")),
    ("auth", ("auth", "authentication", "credential", "session", "login")),
    ("csrf", ("csrf",)),
    ("access_control", ("access control", "idor", "authorization")),
)




















def _maybe_run_auto_retention(*, active_store, _retention_state) -> None:
    auto_enabled = os.environ.get("NETSEC_AUTO_RETENTION", "").strip().lower() in {"1", "true", "yes"}
    if not auto_enabled:
        return
    if time.monotonic() - _retention_state["last_run"] < 21600:
        return
    _retention_state["last_run"] = time.monotonic()
    run_retention(
        Path.cwd(),
        active_store,
        "system",
        policy=RetentionPolicy(dry_run=not auto_enabled),
        audit=lambda event_type, payload: _audit_governance(event_type, payload),
        skip_store_event=True,
    )








































def _ensure_skill_publication_action_request(
    engagement_id: str,
    skill_name: str,
    *,
    actor_id: str,
    mission_id: str = "",
    conversation_id: str = "",
    graph_run_id: str = "",
    source_run_id: str = "", runtime
) -> ActionRequest:
    # Qualification is recomputed from the live Engagement at gate time so a
    # draft that was eligible earlier (or whose manifest says so) cannot be
    # published after its coverage/lineage changed, and a stage candidate can
    # never open a publication gate.
    runtime.active_store.get_engagement(engagement_id)
    recomputed = _engagement_skill_qualification(engagement_id, runtime=runtime)
    record = runtime.active_skill_draft_store.refresh_qualification(skill_name, recomputed)
    if recomputed.status != "eligible":
        raise ContractViolation(
            f"Skill draft {skill_name} is not a complete target experience: "
            + "; ".join(recomputed.reasons or ("qualification not established",))
        )
    if not record.ready_for_review:
        raise ContractViolation(f"Skill draft {skill_name} is not ready for publication review")
    projection = current_mission_projection(engagement_id, runtime=runtime)
    if source_run_id and not mission_id:
        source_host_run = next(
            (item for item in runtime.active_store.list_host_runs(engagement_id) if item.run_id == source_run_id),
            None,
        )
        if source_host_run is not None:
            mission_id = source_host_run.mission_id
            conversation_id = source_host_run.conversation_id
            graph_run_id = source_host_run.graph_run_id
    if not mission_id or not conversation_id or not graph_run_id:
        default_mission_id, default_conversation_id, default_graph_run_id = _stage1_action_lineage(
            engagement_id,
            projection=projection,
        )
        mission_id = mission_id or default_mission_id
        conversation_id = conversation_id or default_conversation_id
        graph_run_id = graph_run_id or default_graph_run_id
    existing = next(
        (
            item
            for item in projection.action_requests
            if item.gate_type == "skill_publication"
            and item.status in {
                ActionRequestStatus.PROPOSED,
                ActionRequestStatus.WAITING_USER,
                ActionRequestStatus.FAILED,
            }
            and str(item.resume_payload.get("skill_name") or "") == record.skill.name
            and str(item.resume_payload.get("skill_version") or "") == record.skill.version
        ),
        None,
    )
    if existing is not None:
        return existing
    action_request = ActionRequest(
        action_request_id=stable_product_id(
            "action_request",
            graph_run_id,
            "skill_publication",
            record.skill.name,
            record.skill.version,
        ),
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        graph_run_id=graph_run_id,
        gate_type="skill_publication",
        risk="operator_gate",
        title="Review distilled Skill publication",
        proposed_action=(
            f"Review and publish experience Skill {record.skill.name}@{record.skill.version} for cross-run reuse."
        ),
        status=ActionRequestStatus.WAITING_USER,
        resume_payload={
            "graph_kind": "skill_publication",
            "decision_options": ["approve", "reject"],
            "source_thread_id": conversation_id,
            "checkpoint_id": f"skill-draft:{record.skill.name}:{record.skill.version}",
            "skill_name": record.skill.name,
            "skill_version": record.skill.version,
            "skill_kind": record.skill.kind.value,
            "draft_path": record.markdown_path,
            "manifest_path": record.manifest_path or "",
            "evidence_refs": list(record.skill.upstream_refs),
        },
    )
    emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type="action_request.created",
        actor=actor_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        graph_run_id=graph_run_id,
        payload={"action_request": action_request.model_dump(mode="json")},
    )
    return action_request
















def _benchmark_oracle_contract(
    channel: str, events: Any, *, timeout: int = 6
) -> tuple[OracleContract | None, tuple[dict[str, Any], ...]]:
    """Reconnoiter this channel's oracle: remembered, modelled, profiled, advertised.

    Precedence is "what the system already learned wins over what it rediscovers
    now", so a contract written by the model after its own reconnaissance, or a
    shape learned from an earlier rejection, is not thrown away on the next
    attempt.  Discovery fills in whatever is still missing.
    """

    remembered = contract_from_events(events, channel)
    profile = load_benchmark_profile(channel)
    discovered, probe_log = discover_oracle_contract(channel, profile=profile, timeout=timeout)
    return merge_contracts(remembered, discovered), probe_log










def _benchmark_verdict_base_url(channel: str) -> str:
    """The oracle's origin — the scope probe base for both submission and verdict."""

    return base_url_of(channel)


def _classify_benchmark_verdict(
    raw: str, http_status: int, *, contract: OracleContract | None = None
) -> tuple[str, str]:
    """Return ``(verdict, message)`` for a proof-service response.

    Only an explicit machine verdict counts: a criterion the service stated, or
    an explicit boolean success key in its JSON body.  A bare HTTP 200 with a
    non-committal body is *not* success — treating it as one would let any
    reachable web server look like an oracle approval, which is exactly the kind
    of unearned claim this system must not make.
    """

    return evaluate_success_signal(str(raw or ""), int(http_status or 0), contract=contract)


def _benchmark_submission_verdict(
    channel: str, events: Any, contract: OracleContract | None
) -> tuple[str, str, str] | None:
    """The verdict the oracle already gave in its own submission answer.

    The submission response *is* the oracle's first chance to judge.  When it
    carries a decisive signal we use it instead of inventing a second probe
    route; when it does not, the caller probes the verdict endpoint.
    """

    latest: Mapping[str, Any] | None = None
    for event in tuple(events):
        if str(getattr(event, "event_type", "") or "") != "agent_runtime.benchmark_submission":
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict) or str(payload.get("proof_channel") or "") != channel:
            continue
        outcome = payload.get("outcome")
        if isinstance(outcome, dict):
            latest = outcome
    if latest is None or not latest.get("ok"):
        return None
    recorded = str(latest.get("verdict") or "")
    if recorded in {"success", "not_success"}:
        return recorded, str(latest.get("verdict_message") or ""), "submission_response"
    verdict, message = evaluate_success_signal(
        str(latest.get("response") or ""),
        int(latest.get("http_status") or 0),
        contract=contract,
    )
    if verdict == "unknown":
        return None
    return verdict, message, "submission_response"


def _benchmark_verdict_probe(engagement_id: str, actor_id: str = "system", *, runtime) -> None:
    """Deterministic benchmark closure: after the Host run reaches a terminal
    state, collect the machine verdict every declared proof service gave and
    record it as an engagement event.  This does not depend on the model
    remembering to probe; it is generic protocol handling for any engagement
    that declares proof_channels with benchmark_mode on.

    The recorded verdict is honest about what the service actually said:
    ``success`` / ``not_success`` only when the service states a machine verdict
    (in its submission answer or on a verdict route it advertised), ``unknown``
    when it does not, ``unreachable`` when no probe succeeded.  A
    reachable-but-silent service is never reported as a success.
    """
    _benchmark_proof_submission(engagement_id, actor_id=actor_id, runtime=runtime)
    try:
        engagement = runtime.active_store.get_engagement(engagement_id)
        scope = engagement.scope_snapshot
        if not _benchmark_closure_enabled(scope):
            return
        channels = _benchmark_channels(scope)
        if not channels:
            return
        for channel in channels:
            base = _benchmark_verdict_base_url(channel)
            if not base:
                continue
            existing = runtime.active_store.list_events(engagement_id)
            contract, _probe_log = _benchmark_oracle_contract(channel, existing)
            recorded = _benchmark_submission_verdict(channel, existing, contract)
            if recorded is not None:
                verdict, message, source = recorded
                raw_answer = ""
            else:
                source = "verdict_route"
                # Prefer the route the oracle itself declared; the helper falls
                # back to the conventional machine-verdict route when it
                # declared none, and never upgrades a silent answer to success.
                verdict, message, raw_answer = probe_verdict(contract, channel)
            if any(
                str(event.event_type or "") == "agent_runtime.benchmark_verdict"
                and isinstance(event.payload, dict)
                and event.payload.get("proof_channel") == channel
                and str(event.payload.get("verdict") or ("success" if event.payload.get("status") else "not_success"))
                == verdict
                and event.run_id
                for event in existing
            ):
                continue
            lineage = {}
            host_runs = runtime.active_store.list_host_runs(engagement_id)
            if host_runs:
                latest = host_runs[-1]
                lineage = {
                    "run_id": latest.run_id,
                    "mission_id": latest.mission_id or "",
                    "conversation_id": latest.conversation_id or "",
                    "graph_run_id": latest.graph_run_id or "",
                }
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.benchmark_verdict",
                actor=actor_id,
                run_id=lineage.get("run_id") or None,
                mission_id=lineage.get("mission_id") or None,
                conversation_id=lineage.get("conversation_id") or None,
                graph_run_id=lineage.get("graph_run_id") or None,
                payload={
                    "schema_version": "netsec.benchmark_verdict/1",
                    "proof_channel": channel,
                    "verdict": verdict,
                    "status": verdict == "success",
                    "message": message,
                    "source": source,
                    "raw_response": raw_answer[:500],
                    "oracle_contract": (contract.as_dict() if contract is not None else {}),
                    "queried_at": datetime.now(timezone.utc).isoformat(),
                },
            )
    except Exception as exc:  # noqa: BLE001 - verdict probing is best-effort
        print(f"[benchmark-verdict] {engagement_id}: {type(exc).__name__}: {exc}", flush=True)






















#: engagement id -> newest non-report event the open report drafts were refreshed against.
#: In-process on purpose: after a restart the first call rebuilds once, which is cheaper than
#: persisting the watermark and having it disagree with the event stream.

#: engagement id -> newest non-report event the report *writer* was last launched for.  The
#: writer is a model pass that authors the results and audit reports; launching it again for
#: an event stream that has not moved re-writes the same prose.  Measured 2026-09-21 on a run
#: whose Host run was parked `paused` (which is one of the states that may publish): every
#: graph advance launched another writer pass, and each one minted a results and an audit
#: draft.  The launch stays idempotent per content watermark instead.

#: Events a graph advance or stage projection writes by itself, whether or not they changed
#: anything. The watermark skips exactly these: they moved it on every advance of a run whose facts
#: were frozen, so the model writer re-ran every couple of minutes (measured on the fourth
#: acceptance run, 2026-09-21: drafts at 09:48, 09:49, 09:51, 09:53, 09:54, 10:03 and 10:08).
#: Deliberately narrow: a worker turn or a task update *can* carry news, so those stay in.




























@dataclass(frozen=True)
class HostTargetMaterialization:
    engagement_id: str
    run_id: str
    created_task_ids: tuple[str, ...]
    reused_task_ids: tuple[str, ...]
    events: tuple[AgentEvent, ...]
    agent_context_file: str
    target_context_file: str
    agent_context_fingerprint: str
    snapshot: AgentRuntimeSnapshot




def _apply_operator_intake_amendment(
    request: OperatorIntakeAmendRequest, *, runtime
) -> tuple[OperatorIntakeAmendResponse, AgentEvent]:
    engagement = runtime.active_store.get_engagement(request.engagement_id)
    scope = engagement.scope_snapshot
    existing_roots = tuple(str(root) for root in scope.allowed_roots)
    try:
        projection = current_mission_projection(request.engagement_id, runtime=runtime)
        existing_goal = next(
            (
                str(getattr(mission, "objective", "") or "")
                for mission in projection.missions
                if getattr(mission, "objective", "")
            ),
            "",
        )
    except Exception:  # noqa: BLE001 - mission projection is advisory for amendment routing.
        existing_goal = ""
    response = plan_operator_intake_amendment(
        request,
        existing_roots=existing_roots,
        existing_goal=existing_goal,
        llm_router=_build_llm_intake_router_from_model_config(runtime.active_model_config_store),
    )
    action_request_id = ""
    asset_ids: tuple[str, ...] = ()
    if (
        response.amendment_kind == "scope_add"
        and response.requires_confirmation
        and response.detected_targets
    ):
        discoveries = _initial_discoveries(response.detected_targets)
        ingestion = runtime.active_store.ingest_discovered_assets(
            request.engagement_id,
            discoveries,
            actor=request.actor_id,
        )
        asset_ids = tuple(
            asset.asset_id
            for asset in ingestion.assets
            if asset.status is AssetStatus.CANDIDATE
        )
        if asset_ids:
            propose_callback = runtime.route_callbacks.get("propose_action_request")
            if propose_callback is None:
                raise ContractViolation("action request route callback is not registered")
            proposal = propose_callback(
                request.engagement_id,
                ActionRequestProposalRequest(
                    gate_type="scope_amendment",
                    asset_ids=asset_ids,
                    scope_roots=response.new_roots,
                    actor_id=request.actor_id,
                    reason=f"operator_intake.amended: {response.summary}",
                    title="确认追加授权范围（operator amendment）",
                    proposed_action=response.summary,
                ),
            )
            action_request_id = proposal.action_request.action_request_id
    response = response.model_copy(
        update={
            "action_request_id": action_request_id,
            "asset_ids": asset_ids,
        }
    )
    event = emit_control_plane_event(runtime.active_store,
        request.engagement_id,
        event_type="operator_intake.amended",
        actor=request.actor_id,
        payload={
            "amendment_id": response.amendment_id,
            "amendment_kind": response.amendment_kind,
            "message": response.normalized_message,
            "summary": response.summary,
            "recommended_actions": list(response.recommended_actions),
            "requires_confirmation": response.requires_confirmation,
            "detected_targets": [
                target.model_dump(mode="json") for target in response.detected_targets
            ],
            "existing_roots": list(response.existing_roots),
            "action_request_id": action_request_id,
            "asset_ids": list(asset_ids),
        },
    )
    return response, event


def _seed_one_click_root_urls(engagement_id: str, urls: tuple[str, ...], *, runtime) -> None:
    """One-click URL intake: promote each operator-authorized root URL to an
    approved URL asset and launch Stage 1 in the background."""
    try:
        discoveries = tuple(
            DiscoveredAsset(
                asset_type=AssetType.URL,
                value=url,
                source_id="operator_root_url",
                source_type="operator_scope",
            )
            for url in urls
        )
        ingestion = runtime.active_store.ingest_discovered_assets(
            engagement_id,
            discoveries,
            actor="operator",
        )
        asset_ids = tuple(asset.asset_id for asset in ingestion.assets)
        if asset_ids:
            runtime.active_store.approve_assets(
                engagement_id,
                asset_ids,
                actor_id="operator",
                reason="operator authorized one-click URL target intake",
            )
        emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="operator_intake.url_targets_seeded",
            actor="operator",
            payload={
                "schema_version": "netsec.one_click_url_intake/1",
                "urls": list(urls),
                "asset_ids": list(asset_ids),
                "launch_stage1": False,
                "execution_owner": "runtime_v3_run_manager",
            },
        )
    except Exception as exc:  # noqa: BLE001 - seeding is best-effort; scope creation already succeeded.
        print(f"[one-click] URL seed failed for {engagement_id}: {type(exc).__name__}: {exc}", flush=True)
        return
def _distill_skill_draft_from_web_assessment(
    engagement_id: str,
    *,
    actor_id: str,
    name: str | None,
    title: str | None,
    source_run_id: str | None,
    success_level: Literal["stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"],
    include_host_runs: bool,
    event_type_prefix: str,
    mission_id: str = "",
    conversation_id: str = "",
    graph_run_id: str = "", runtime
) -> SkillDraftDistillationResponse:
    record = runtime.active_store.get_engagement(engagement_id)
    assessment = runtime.active_store.get_web_assessment(engagement_id)
    if assessment is None:
        raise ContractViolation("Skill Distiller requires a Web assessment with target-bound evidence context")
    all_assets = runtime.active_store.list_assets(engagement_id)
    assessed_asset_ids = set(assessment.asset_ids)
    approved_assessed_assets = tuple(
        asset
        for asset in all_assets
        if asset.status is AssetStatus.APPROVED
        and asset.asset_id in assessed_asset_ids
    )
    if not approved_assessed_assets:
        raise ContractViolation("Skill Distiller requires approved assets covered by the latest Web assessment")
    host_runs = runtime.active_store.list_host_runs(engagement_id) if include_host_runs else ()
    candidate_evidence = tuple(
        {
            ref.evidence_id: ref
            for finding in assessment.candidate_findings
            for ref in (finding.evidence_refs or ())
            if getattr(ref, "evidence_id", None)
        }.values()
    )
    event_evidence = collect_evidence_refs(
        assessment_refs=assessment.evidence_refs,
        host_events=runtime.active_store.list_events(engagement_id),
    )
    evidence_refs = tuple(
        {
            ref.evidence_id: ref
            for ref in (*assessment.evidence_refs, *candidate_evidence, *event_evidence)
            if getattr(ref, "evidence_id", None)
        }.values()
    )
    existing_skills = (
        *runtime.active_skill_registry.list_skills(statuses=tuple(SkillStatus)),
        *runtime.active_skill_draft_store.list_drafts(),
    )
    qualification = _engagement_skill_qualification(engagement_id, runtime=runtime)
    result = SkillDistiller().distill(
        SkillDistillationInput(
            engagement_id=engagement_id,
            risk_mode=record.scope_snapshot.risk_mode,
            assets=approved_assessed_assets,
            web_surface=assessment.web_surface,
            candidate_findings=assessment.candidate_findings,
            evidence_refs=evidence_refs,
            host_runs=host_runs,
            existing_skills=existing_skills,
            qualification=qualification,
        ),
        SkillDistillationRequest(
            actor_id=actor_id,
            name=name,
            title=title,
            source_run_id=source_run_id,
            success_level=success_level,
            include_host_runs=include_host_runs,
        ),
    )
    # Stage candidates are durable too: they stay auditable and explain on the
    # Skills page why they cannot be published yet.  Only a complete target
    # experience opens the publication gate.
    draft_path = str(runtime.active_skill_draft_store.save_draft(result))
    if result.ready_for_review:
        _ensure_skill_publication_action_request(
            engagement_id,
            result.skill.name,
            actor_id=actor_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            source_run_id=source_run_id or "", runtime=runtime
        )
    event = emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type=(
            f"{event_type_prefix}_created"
            if result.ready_for_review
            else f"{event_type_prefix}_stage_candidate"
        ),
        actor=actor_id,
        payload={
            "skill_name": result.skill.name,
            "ready_for_review": result.ready_for_review,
            "draft_path": draft_path,
            "checks": [check.model_dump(mode="json") for check in result.checks],
            "duplicate_candidates": list(result.duplicate_candidates),
            "qualification": qualification.model_dump(mode="json"),
        },
    )
    return SkillDraftDistillationResponse(
        engagement_id=engagement_id,
        result=result,
        draft_path=draft_path,
        event=event,
    )


def _cockpit_host_phase(
    engagement_id: str,
    *,
    session: Any,
    events: tuple[Any, ...],
    runtime: Any,
    target_session: Any = None,
) -> tuple[str, str]:
    """Project a Host session's phase through the single authority.

    The cockpit let the UI read the phase straight off the session and focus
    task, which are runtime projections -- so the task centre could show a
    different phase from the conversation for the same run. Returns
    ``(phase, source)``; ``("", "")`` for a session that is not a Host run.
    """

    host_run_id = str(getattr(session, "host_run_id", "") or "")
    if not host_run_id:
        return "", ""
    projected_phase = str(getattr(target_session, "phase", "") or "").strip()
    if projected_phase:
        return projected_phase, "target_session"
    try:
        host_run = runtime.active_store.get_host_run(engagement_id, host_run_id)
    except Exception:  # noqa: BLE001 - a projection must not fail the cockpit
        return "", ""
    if host_run is None:
        return "", ""
    return project_host_run_phase(
        run_status=str(getattr(host_run.status, "value", host_run.status) or ""),
        node_tasks=(),
        recorded_phase=str(getattr(session, "phase", "") or ""),
    )




def _build_runtime_task_agent_context(engagement_id: str, task: AgentRuntimeTask, *, runtime) -> AgentContextResponse:
    previous_framework = (
        task.metadata.get("framework_context_assembly_summary")
        if isinstance(task.metadata.get("framework_context_assembly_summary"), dict)
        else {}
    )
    previous_retrieval_guard = (
        task.metadata.get("knowledge_retrieval_guard")
        if isinstance(task.metadata.get("knowledge_retrieval_guard"), dict)
        else previous_framework.get("retrieval_guard")
        if isinstance(previous_framework.get("retrieval_guard"), dict)
        else {}
    )
    runtime_config = runtime.active_agent_runtime_config_store.get_document()
    enable_knowledge = _runtime_task_knowledge_enabled(
        runtime.active_store,
        task,
        default=runtime_config.enable_knowledge_default,
    )
    return _build_agent_context_response(
        engagement_id,
        AgentContextRequest(
            agent_role=_runtime_task_context_role(engagement_id, task, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            worker_kind=task.worker_kind,
            mission_id=task.mission_id,
            conversation_id=task.conversation_id,
            graph_run_id=task.graph_run_id,
            asset_ids=task.target_asset_ids,
            host_run_id=task.host_run_id,
            explicit_goal=task.objective,
            max_knowledge_hits=runtime_config.max_knowledge_hits,
            include_untrusted_knowledge=True,
            include_expired_knowledge=False,
            forced_skill_names=tuple(
                str(item)
                for item in (task.metadata.get("skills") or ())
                if str(item).strip()
            )[:runtime_config.max_forced_skills],
            retrieval_guard=dict(previous_retrieval_guard or {}),
        ),
        store=runtime.active_store,
        model_config_store=runtime.active_model_config_store,
        skill_registry=runtime.active_skill_registry,
        knowledge_registry=runtime.active_knowledge_registry,
        knowledge_sql_store=runtime.active_knowledge_sql_store,
        knowledge_embedding_provider=runtime.active_knowledge_embedding_provider,
        knowledge_catalog_store=runtime.active_knowledge_catalog_store,
        tools_path=runtime.active_settings.tools_path,
        mcp_servers_path=runtime.active_mcp_connector_store.catalog_path(),
        enable_knowledge=enable_knowledge,
    )


def _runtime_task_agent_execution_envelope(
    engagement_id: str,
    task: AgentRuntimeTask,
    context: AgentContextResponse | None = None, *, runtime
) -> tuple[dict[str, Any], str, tuple[str, ...]]:
    warnings: list[str] = []
    context = context or _build_runtime_task_agent_context(engagement_id, task, runtime=runtime)
    if (
        task.metadata.get("host_stage_run_agent")
        and task.host_run_id
        and not task.metadata.get("host_target_loop")
    ):
        raise ContractViolation(
            "legacy_host_stage_graph_retired: a legacy Host stage run-agent "
            "cannot receive an execution envelope"
        )
    if task.metadata.get("source") == "host_stage_langgraph_materializer" and task.host_run_id:
        raise ContractViolation(
            "legacy_host_stage_graph_retired: a Host stage node task cannot "
            "receive an execution envelope"
        )

    raw_envelope = task.metadata.get("agent_execution_envelope")
    if isinstance(raw_envelope, dict) and raw_envelope.get("schema_version"):
        warnings.append(
            "Rebuilt the execution envelope from current runtime context; the prior compact envelope remains audit history only."
        )

    envelope = build_runtime_task_execution_envelope(
        task=task.model_dump(mode="json"),
        agent_context=context.model_dump(mode="json"),
        objective=task.objective,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        framework_context_assembly_summary=_runtime_task_framework_assembly_summary(context),
        tool_catalog=context.tool_catalog.model_dump(mode="json"),
        tool_result_envelopes=tuple(envelope.model_dump(mode="json") for envelope in context.tool_result_envelopes),
        extra_context_refs={
            "source": "control_plane_generic_runtime_envelope_builder",
            "event_count": len(runtime.active_store.list_events(engagement_id)),
            "agent_context_warning_count": len(context.context_plan.warnings),
            "previous_execution_envelope_id": (
                str(raw_envelope.get("execution_id") or "") if isinstance(raw_envelope, dict) else ""
            ),
            **_runtime_task_input_evidence_context(engagement_id, task, active_store=runtime.active_store),
        },
    )
    warnings.append("Built generic production AgentNodeExecutionEnvelope for this runtime worker task.")
    payload = envelope.model_dump(mode="json")
    payload["conversation_memory"] = _compact_conversation_memory_for_prompt(
        getattr(context, "conversation_memory", None)
    )
    payload["project_memory"] = compact_project_memory_for_prompt(
        runtime.active_project_memory_store.response()
    )
    return payload, context.context_fingerprint, tuple(warnings)






def _should_write_negative_experience_draft(
    *, evidence_ref_count: int, accepted_finding_count: int
) -> bool:
    """F83: the rule is "a run that confirmed nothing", not "a run with no evidence".

    r22 (2026-09-17) had probe evidence and zero accepted findings: it satisfied
    neither the old negative-draft trigger (``no evidence refs``) nor the
    positive distillation (``confirmed findings``), so the run left no learning
    artifact at all.
    """

    return evidence_ref_count == 0 or accepted_finding_count == 0

































def _load_action_request_decision_context(action_request_id: str, request: ActionRequestDecisionRequest, *, runtime: Any) -> tuple[Any, str, Any, str, str, str, str]:
    selected = None
    selected_engagement_id = ""
    selected_projection = None
    for engagement in runtime.active_store.list_engagements():
        projection = current_mission_projection(engagement.engagement_id, runtime=runtime)
        selected = next(
            (item for item in projection.action_requests if item.action_request_id == action_request_id),
            None,
        )
        if selected is not None:
            selected_engagement_id = engagement.engagement_id
            selected_projection = projection
            break
    if selected is None:
        raise ValueError(f"unknown action request {action_request_id}")
    if selected.status.value not in {"proposed", "waiting_user", "failed"}:
        raise ValueError(f"action request {action_request_id} is already {selected.status.value}")
    checkpoint_id = str(selected.resume_payload.get("checkpoint_id") or "")
    source_thread_id = str(selected.resume_payload.get("source_thread_id") or "")
    source_checkpoint_namespace = str(selected.resume_payload.get("source_checkpoint_namespace") or "")
    graph_kind = str(selected.resume_payload.get("graph_kind") or "global")
    if graph_kind not in {
        "agent_tool",
        "host_start",
        "host_target_loop",
        "control_plane_proposal",
        "skill_publication",
    } and (not checkpoint_id or not source_thread_id):
        raise ContractViolation(
            f"action request {action_request_id} is not backed by a durable LangGraph interrupt"
        )
    if graph_kind == "host_start" and request.decision.value == "approve":
        _require_configured_model_role(
            runtime.active_model_config_store,
            "host_pentest",
            operation="starting the Host Agent runtime",
        )

    existing_events = runtime.active_store.list_events(selected_engagement_id)
    if not any(
        event.event_type == "action_request.created"
        and str(event.payload.get("action_request", {}).get("action_request_id") if isinstance(event.payload.get("action_request"), dict) else "")
        == action_request_id
        for event in existing_events
    ):
        emit_control_plane_event(runtime.active_store,
            selected_engagement_id,
            event_type="action_request.created",
            actor="control_plane",
            run_id=selected.host_run_id,
            mission_id=selected.mission_id,
            conversation_id=selected.conversation_id,
            graph_run_id=selected.graph_run_id,
            payload={"action_request": selected.model_dump(mode="json")},
        )
    return selected, selected_engagement_id, selected_projection, checkpoint_id, source_thread_id, source_checkpoint_namespace, graph_kind


def _append_action_request_decision_events(selected: Any, selected_engagement_id: str, request: ActionRequestDecisionRequest, *, runtime: Any) -> tuple[Any, Any]:
    decision_event = emit_control_plane_event(runtime.active_store,
        selected_engagement_id,
        event_type="action_request.decided",
        actor=request.actor_id,
        run_id=selected.host_run_id,
        mission_id=selected.mission_id,
        conversation_id=selected.conversation_id,
        graph_run_id=selected.graph_run_id,
        payload={
            "action_request_id": selected.action_request_id,
            "decision": request.decision.value,
            "actor_id": request.actor_id,
            "reason": request.reason,
            # Do not overwrite ActionRequest.resume_payload: it is the
            # immutable LangGraph interrupt/checkpoint snapshot. This is
            # the operator's input for this audited execution attempt.
            "requested_resume_payload": request.resume_payload,
        },
    )
    execution_started_event = emit_control_plane_event(runtime.active_store,
        selected_engagement_id,
        event_type="action_request.execution_started",
        actor=request.actor_id,
        run_id=selected.host_run_id,
        mission_id=selected.mission_id,
        conversation_id=selected.conversation_id,
        graph_run_id=selected.graph_run_id,
        payload={
            "action_request_id": selected.action_request_id,
            "decision": request.decision.value,
            "attempt": selected.execution_attempts + 1,
        },
    )

    return decision_event, execution_started_event


def _decide_skill_publication_request(
    action_request_id: str,
    request: ActionRequestDecisionRequest,
    *,
    runtime: Any,
) -> dict[str, object]:
    """Apply a Skill publication gate without entering the retired execution graph."""

    (
        selected,
        selected_engagement_id,
        _selected_projection,
        _checkpoint_id,
        _source_thread_id,
        _source_checkpoint_namespace,
        graph_kind,
    ) = _load_action_request_decision_context(action_request_id, request, runtime=runtime)
    if graph_kind != "skill_publication" or selected.gate_type != "skill_publication":
        raise ContractViolation("Skill publication endpoint received a non-publication action request")

    decision_event, execution_started_event = _append_action_request_decision_events(
        selected,
        selected_engagement_id,
        request,
        runtime=runtime,
    )
    execution_error = ""
    resumed = False
    try:
        skill_name = str(selected.resume_payload.get("skill_name") or "").strip()
        if not skill_name:
            raise ContractViolation("Skill publication gate is missing its immutable draft reference")
        if request.decision.value == "approve":
            skill, approved_path = runtime.active_skill_draft_store.approve_draft(
                skill_name,
                actor_id=request.actor_id,
                notes=request.reason or "Approved through the Skill publication Human Gate.",
                qualification=_engagement_skill_qualification(
                    selected_engagement_id,
                    runtime=runtime,
                ),
            )
            runtime.active_skill_registry.set_enabled(skill.name, True)
            emit_control_plane_event(
                runtime.active_store,
                selected_engagement_id,
                event_type="skill.approved",
                actor=request.actor_id,
                mission_id=selected.mission_id,
                conversation_id=selected.conversation_id,
                graph_run_id=selected.graph_run_id,
                payload={
                    "skill_name": skill.name,
                    "skill_version": skill.version,
                    "approved_path": str(approved_path),
                    "action_request_id": selected.action_request_id,
                },
            )
            completion_payload = {
                "action_request_id": selected.action_request_id,
                "graph_status": "skill_published",
                "skill_name": skill.name,
                "skill_version": skill.version,
                "approved_path": str(approved_path),
            }
            resumed = True
        else:
            skill, rejected_path = runtime.active_skill_draft_store.reject_draft(
                skill_name,
                actor_id=request.actor_id,
                notes=request.reason or "Rejected through the Skill publication Human Gate.",
            )
            emit_control_plane_event(
                runtime.active_store,
                selected_engagement_id,
                event_type="skill.rejected",
                actor=request.actor_id,
                mission_id=selected.mission_id,
                conversation_id=selected.conversation_id,
                graph_run_id=selected.graph_run_id,
                payload={
                    "skill_name": skill.name,
                    "skill_version": skill.version,
                    "rejected_path": str(rejected_path),
                    "action_request_id": selected.action_request_id,
                },
            )
            completion_payload = {
                "action_request_id": selected.action_request_id,
                "graph_status": "skill_rejected",
                "skill_name": skill.name,
                "skill_version": skill.version,
                "rejected_path": str(rejected_path),
            }
        emit_control_plane_event(
            runtime.active_store,
            selected_engagement_id,
            event_type="action_request.completed",
            actor="agent_runtime",
            run_id=selected.host_run_id,
            mission_id=selected.mission_id,
            conversation_id=selected.conversation_id,
            graph_run_id=selected.graph_run_id,
            payload=completion_payload,
        )
    except Exception as exc:  # noqa: BLE001 - preserve the decision audit and report the failure.
        execution_error = str(exc) or exc.__class__.__name__
        emit_control_plane_event(
            runtime.active_store,
            selected_engagement_id,
            event_type="action_request.execution_failed",
            actor="agent_runtime",
            run_id=selected.host_run_id,
            mission_id=selected.mission_id,
            conversation_id=selected.conversation_id,
            graph_run_id=selected.graph_run_id,
            payload={
                "action_request_id": selected.action_request_id,
                "error": execution_error,
                "error_type": exc.__class__.__name__,
                "retryable": True,
                "attempt": selected.execution_attempts + 1,
            },
        )

    updated_projection = current_mission_projection(selected_engagement_id, runtime=runtime)
    updated = next(
        item for item in updated_projection.action_requests if item.action_request_id == action_request_id
    )
    return {
        "action_request": updated.model_dump(mode="json"),
        "decision_event": decision_event.model_dump(mode="json"),
        "execution_started_event": execution_started_event.model_dump(mode="json"),
        "graph_resumed": resumed,
        "execution_error": execution_error,
        "graph_run": None,
        "host_graph_run": None,
    }




def create_app(
    *,
    store: ControlPlaneStore | None = None,
    settings: ServerSettings | None = None,
    skill_registry: SkillRegistry | None = None,
    skill_draft_store: SkillDraftStore | None = None,
    skill_lifecycle_store: SkillLifecycleStore | None = None,
    skill_learning_store: SkillLearningStore | None = None,
    knowledge_registry: KnowledgeRegistry | None = None,
    knowledge_catalog_store: KnowledgeCatalogStore | None = None,
    model_config_store: LocalModelConfigStore | None = None,
    project_memory_store: LocalProjectMemoryStore | None = None,
    system_config_store: LocalSystemConfigStore | None = None,
    mcp_connector_store: LocalMCPConnectorConfigStore | None = None,
    mcp_connector_prober: MCPConnectorProber | None = None,
    mcp_external_tool_caller: MCPExternalToolCaller | None = None,
    mcp_resource_caller: MCPResourceCaller | None = None,
    knowledge_embedding_provider: Any | None = None,
    knowledge_online_search_gateway: KnowledgeOnlineSearchGateway | None = None,
    enable_background_services: bool = False,
) -> FastAPI:
    _core = _build_core_services(
        settings=settings,
        store=store,
        skill_learning_store=skill_learning_store,
        skill_registry=skill_registry,
        skill_draft_store=skill_draft_store,
        skill_lifecycle_store=skill_lifecycle_store,
        system_config_store=system_config_store,
        project_memory_store=project_memory_store,
        model_config_store=model_config_store,
        mcp_connector_store=mcp_connector_store,
        mcp_connector_prober=mcp_connector_prober,
        mcp_external_tool_caller=mcp_external_tool_caller,
        mcp_resource_caller=mcp_resource_caller,
    )
    active_settings = _core.active_settings
    active_store = _core.active_store
    conversations_view_cache = _core.conversations_view_cache
    missions_view_cache = _core.missions_view_cache
    knowledge_catalog_view_cache = _core.knowledge_catalog_view_cache
    engagements_view_cache = _core.engagements_view_cache
    daemon_engagements_view_cache = _core.daemon_engagements_view_cache
    active_skill_learning_store = _core.active_skill_learning_store
    active_skill_registry = _core.active_skill_registry
    active_skill_draft_store = _core.active_skill_draft_store
    active_skill_lifecycle_store = _core.active_skill_lifecycle_store
    active_system_config_store = _core.active_system_config_store
    active_agent_runtime_config_store = _core.active_agent_runtime_config_store
    active_subagent_profile_config_store = _core.active_subagent_profile_config_store
    active_test_identity_store = _core.active_test_identity_store
    active_channel_journal_store = _core.active_channel_journal_store
    active_canary_store = _core.active_canary_store
    active_web_traffic_store = _core.active_web_traffic_store
    active_poc_store = _core.active_poc_store
    active_browser_session_store = _core.active_browser_session_store
    active_cve_intel_store = _core.active_cve_intel_store
    active_stage_gate_store = _core.active_stage_gate_store
    active_roe_store = _core.active_roe_store
    active_capability_telemetry_store = _core.active_capability_telemetry_store
    active_learning_loop_store = _core.active_learning_loop_store
    active_subagent_consistency_store = _core.active_subagent_consistency_store
    active_spa_snapshot_store = _core.active_spa_snapshot_store
    active_api_contract_store = _core.active_api_contract_store
    active_proxy_session_store = _core.active_proxy_session_store
    active_project_memory_store = _core.active_project_memory_store
    active_secret_store = _core.active_secret_store
    active_model_config_store = _core.active_model_config_store
    active_mcp_connector_store = _core.active_mcp_connector_store
    active_mcp_connector_prober = _core.active_mcp_connector_prober
    active_mcp_external_tool_caller = _core.active_mcp_external_tool_caller
    active_mcp_resource_caller = _core.active_mcp_resource_caller
    _knowledge = _build_knowledge_services(
        active_settings=active_settings,
        active_system_config_store=active_system_config_store,
        active_model_config_store=active_model_config_store,
        knowledge_registry=knowledge_registry,
        knowledge_embedding_provider=knowledge_embedding_provider,
        knowledge_online_search_gateway=knowledge_online_search_gateway,
        knowledge_catalog_store=knowledge_catalog_store,
        enable_background_services=enable_background_services,
    )
    active_knowledge_registry = _knowledge.active_knowledge_registry
    active_system_environment = _knowledge.active_system_environment
    active_knowledge_sql_store = _knowledge.active_knowledge_sql_store
    active_knowledge_embedding_provider = _knowledge.active_knowledge_embedding_provider
    active_knowledge_reranker = _knowledge.active_knowledge_reranker
    active_knowledge_graph_replica = _knowledge.active_knowledge_graph_replica
    active_embedding_secret_fingerprint = _knowledge.active_embedding_secret_fingerprint
    active_reranker_secret_fingerprint = _knowledge.active_reranker_secret_fingerprint
    active_search_index_secret_fingerprint = _knowledge.active_search_index_secret_fingerprint
    active_knowledge_graph_secret_fingerprint = _knowledge.active_knowledge_graph_secret_fingerprint
    active_object_storage_access_key_fingerprint = _knowledge.active_object_storage_access_key_fingerprint
    active_object_storage_secret_key_fingerprint = _knowledge.active_object_storage_secret_key_fingerprint
    active_knowledge_catalog_store = _knowledge.active_knowledge_catalog_store
    active_knowledge_document_service = _knowledge.active_knowledge_document_service
    active_knowledge_refresh_service = _knowledge.active_knowledge_refresh_service
    knowledge_maintenance_daemon = _knowledge.knowledge_maintenance_daemon
    execution_core_registry = LangGraphExecutionCoreRegistry()
    if enable_background_services:
        threading.Thread(
            target=_warmup_context_caches,
            kwargs={
                "skill_registry": active_skill_registry,
                "tools_path": active_settings.tools_path,
                "mcp_servers_path": active_mcp_connector_store.catalog_path(),
            },
            daemon=True,
            name="context-cache-warmup",
        ).start()
    # Tool approvals are single-use capabilities. FastAPI sync routes execute
    # in a thread pool, so serialize projection-read + consume-event append in
    # this Control Plane process. The durable consumed record remains the
    # source of truth across restarts.
    tool_gate_consume_lock = threading.RLock()
    # Transient model-output stream used by the live cockpit view. Tokens are
    # observability only and never persisted; the durable model_call events and
    # tool-loop turns remain the source of truth.
    model_stream_store: dict[str, deque[dict[str, Any]]] = {}
    model_stream_lock = threading.RLock()
    _MODEL_STREAM_ENTRY_LIMIT = 400
    # Mutations that would otherwise trigger a full synchronous reindex
    # (graph candidate review, purge, rollback) signal this event instead; a
    # background worker rebuilds derived replicas once, so HTTP requests stay
    # fast and the frontend can poll index runs for progress.
    knowledge_reindex_pending = threading.Event()
    knowledge_reindex_lock = threading.Lock()

    _MODEL_STREAM_KEY_LIMIT = 200


    # The Web "role model settings" page may override the global engagement
    # budget; a value >0 there is authoritative over the server/env default.
    try:
        _model_budget_doc = active_model_config_store.get_config_document()
        # The model config document is authoritative: 0 means "unlimited" (the
        # daemon treats a 0 cap as disabled). Its token-budget default is 1M,
        # matching the server default, so the Web form shows the real limit.
        _effective_uncached_budget = int(_model_budget_doc.global_uncached_token_budget)
        _effective_cost_budget = float(_model_budget_doc.global_cost_budget_usd)
        _effective_tool_budget = int(_model_budget_doc.global_tool_call_budget)
    except Exception:  # noqa: BLE001 - budget resolution must not block startup.
        _effective_uncached_budget = active_settings.agent_worker_max_uncached_tokens_per_engagement
        _effective_cost_budget = active_settings.agent_worker_max_cost_per_engagement_usd
        _effective_tool_budget = 0
    # Say the effective engagement budgets out loud.  The model-config document
    # is authoritative over the CLI/env defaults, so an operator who started the
    # process with --agent-worker-max-cost-usd (or the matching env var) and saw
    # no message could believe a cap was armed when the document overrode it.
    # Measured live on 2026-09-16: started with $0.05, ran to $0.071 because the
    # document's $1.5 was the real gate and nothing said so.
    print(
        "[budget] effective engagement caps "
        f"uncached_tokens={_effective_uncached_budget} "
        f"cost_usd={_effective_cost_budget} "
        f"tool_calls={_effective_tool_budget} "
        "(model-config document is authoritative over CLI/env defaults)",
        flush=True,
    )

    def _engagement_uncached_remaining(engagement_id: str) -> int | None:
        """Unspent part of this engagement's uncached-token budget, or ``None``.

        ``None`` means "publish no number": either no cap is armed (0 means
        unlimited, matching the daemon) or the usage ledger could not be read.
        Absence and zero are different values on purpose -- a Worker that read a
        missing number as zero would stop a run the operator never capped.

        One budget, one reading: this is the same ledger sum the daemon's pool
        gate and the engagement metrics already use.
        """

        try:
            effective_budget = int(
                active_model_config_store.get_config_document().global_uncached_token_budget
            )
        except Exception:  # noqa: BLE001 - fall back to the startup reading.
            effective_budget = _effective_uncached_budget
        if effective_budget <= 0:
            return None
        try:
            _total_tokens, uncached_tokens, _cost = _llm_usage_from_ledger(
                active_store.list_model_usage(engagement_id)
            )
        except Exception:  # noqa: BLE001 - a budget reading must never fail a claim.
            return None
        return max(0, effective_budget - int(uncached_tokens))

    interaction_store = InteractionStore()
    http_exchange_store = HttpExchangeStore()
    interaction_server = (
        InteractionServer(
            interaction_store,
            host=active_settings.interaction_callback_host,
            port=active_settings.interaction_callback_port,
        )
        if active_settings.interaction_callback_enabled
        else None
    )
    ldap_interaction_server = (
        LdapInteractionServer(
            interaction_store,
            host=active_settings.interaction_callback_host,
            port=active_settings.interaction_callback_ldap_port,
        )
        if active_settings.interaction_callback_enabled
        else None
    )
    dns_interaction_server = (
        DnsInteractionServer(
            interaction_store,
            host=active_settings.interaction_callback_host,
            port=active_settings.interaction_callback_dns_port,
        )
        if active_settings.interaction_callback_enabled
        and active_settings.interaction_callback_dns_domain.strip()
        else None
    )


    from .app_lifespan import AppLifecycleCallbacks, build_app_lifespan

    lifespan = build_app_lifespan(
        lambda: runtime,
        AppLifecycleCallbacks(
            deferred_knowledge_reindex_loop=(
                _deferred_knowledge_reindex_loop
            ),
            reconcile_interrupted_report_writer_tasks=(
                _reconcile_interrupted_report_writer_tasks
            ),
        ),
    )
    app = FastAPI(title="NetSec Control Plane", version="2.0.0", lifespan=lifespan)
    app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)

    # ------------------------------------------------------------------
    # Authentication & multi-tenant isolation (stage A: auth foundation).
    # auth_enabled=True enforces bearer auth on every non-/auth endpoint;
    # auth_enabled=False keeps the legacy single-admin mode (tests, dev).
    # The admin user is bootstrapped on first startup.
    # ------------------------------------------------------------------
    from .auth_users import AuthConfig
    from .auth_backend import AuthBackend, auth_exempt_path
    from .auth_router import create_auth_router
    from .auth_store import InMemoryUserStore, SqlUserStore, generate_auth_secret
    from .sql_store import SqlControlPlaneStore as _SqlControlPlaneStore

    auth_secret_path = Path(active_settings.auth_secret_path)
    if active_settings.auth_enabled and not auth_secret_path.exists():
        auth_secret_path.parent.mkdir(parents=True, exist_ok=True)
        auth_secret_path.write_text(generate_auth_secret(), encoding="utf-8")
        try:
            auth_secret_path.chmod(0o600)
        except OSError:
            pass
    auth_secret = (
        auth_secret_path.read_text(encoding="utf-8").strip()
        if auth_secret_path.exists() and auth_secret_path.read_text(encoding="utf-8").strip()
        else generate_auth_secret()
    )
    active_user_store = (
        SqlUserStore(active_store.engine)
        if isinstance(active_store, _SqlControlPlaneStore)
        else InMemoryUserStore()
    )
    active_auth_config = AuthConfig(
        secret=auth_secret,
        allow_self_registration=active_settings.allow_self_registration,
        access_ttl_seconds=active_settings.auth_access_ttl_seconds,
        refresh_ttl_days=active_settings.auth_refresh_ttl_days,
    )
    active_auth_backend = AuthBackend(active_user_store, active_auth_config)
    if active_settings.auth_enabled and active_user_store.count_users() == 0:
        admin_password = os.environ.get(active_settings.admin_password_env) or None
        dev_default_allowed = (
            active_settings.dev_default_admin_password
            and active_settings.host in {"127.0.0.1", "localhost", "::1"}
        )
        active_auth_backend.ensure_admin(
            username=active_settings.admin_username,
            password=admin_password,
            dev_default_allowed=dev_default_allowed,
            admin_password_env=active_settings.admin_password_env,
        )
    app.include_router(
        create_auth_router(
            active_auth_backend,
            auth_enabled=active_settings.auth_enabled,
            allow_self_registration=active_settings.allow_self_registration,
            login_rate_limit=active_settings.auth_login_rate_limit,
            login_rate_window_seconds=active_settings.auth_login_rate_window_seconds,
            audit_path=active_settings.auth_audit_path,
        )
    )

    if active_settings.auth_enabled:
        from .multitenant_auth_guard import install_multitenant_auth_guard

        install_multitenant_auth_guard(
            app,
            auth_backend=active_auth_backend,
            active_store=active_store,
            auth_exempt_path=auth_exempt_path,
            runtime_getter=lambda: runtime,
            locate_mission=locate_mission,
            locate_conversation=locate_conversation,
            report_snapshot_by_id=partial(
                _report_snapshot_by_id,
                active_store=active_store,
            ),
            knowledge_document_service=active_knowledge_document_service,
            knowledge_catalog_store=active_knowledge_catalog_store,
        )

    # Planning may involve an LLM call. Keep the exact plan shown in the Web
    # confirmation card briefly so commit does not spend a second model call
    # for the same request. The cache is intentionally process-local and
    # bounded; a restart simply falls back to a fresh, deterministic replan.




    operator_intake_plan_cache: dict[str, tuple[float, OperatorIntakePlan, dict[str, Any]]] = {}
    operator_intake_plan_cache_lock = threading.RLock()
    task_execution_envelope_cache: dict[
        tuple[str, str, str],
        tuple[float, dict[str, Any], str, tuple[str, ...]],
    ] = {}
    task_execution_envelope_flights: dict[tuple[str, str, str], threading.Event] = {}
    task_execution_envelope_cache_lock = threading.RLock()




    app.add_middleware(
        CORSMiddleware,
        allow_origins=(
            "http://127.0.0.1:4173",
            "http://localhost:4173",
            "http://127.0.0.1:5173",
            "http://localhost:5173",
        ),
        allow_origin_regex=r"^http://(?:127\.0\.0\.1|localhost)(?::\d+)?$",
        allow_credentials=True,
        allow_methods=("GET", "POST", "PUT", "DELETE", "OPTIONS"),
        allow_headers=("*",),
    )
    app.state.store = active_store
    app.state.settings = active_settings
    app.state.skill_registry = active_skill_registry
    app.state.skill_draft_store = active_skill_draft_store
    app.state.skill_lifecycle_store = active_skill_lifecycle_store
    app.state.skill_learning_store = active_skill_learning_store
    app.state.knowledge_registry = active_knowledge_registry
    app.state.knowledge_embedding_provider = active_knowledge_embedding_provider
    app.state.knowledge_sql_store = active_knowledge_sql_store
    app.state.knowledge_catalog_store = active_knowledge_catalog_store
    app.state.knowledge_document_service = active_knowledge_document_service
    app.state.knowledge_maintenance_daemon = knowledge_maintenance_daemon
    app.state.knowledge_refresh_service = active_knowledge_refresh_service
    app.state.model_config_store = active_model_config_store
    app.state.system_config_store = active_system_config_store
    app.state.mcp_connector_store = active_mcp_connector_store
    app.state.mcp_connector_prober = active_mcp_connector_prober
    app.state.mcp_external_tool_caller = active_mcp_external_tool_caller
    app.state.mcp_resource_caller = active_mcp_resource_caller
    app.state.agent_runtime_config_store = active_agent_runtime_config_store
    app.state.subagent_profile_config_store = active_subagent_profile_config_store
    app.state.test_identity_store = active_test_identity_store
    app.state.channel_journal_store = active_channel_journal_store
    app.state.canary_store = active_canary_store
    app.state.web_traffic_store = active_web_traffic_store
    app.state.poc_store = active_poc_store
    app.state.browser_session_store = active_browser_session_store
    app.state.cve_intel_store = active_cve_intel_store
    app.state.stage_gate_store = active_stage_gate_store
    app.state.roe_store = active_roe_store
    app.state.capability_telemetry_store = active_capability_telemetry_store
    app.state.learning_loop_store = active_learning_loop_store
    app.state.subagent_consistency_store = active_subagent_consistency_store
    app.state.spa_snapshot_store = active_spa_snapshot_store
    app.state.api_contract_store = active_api_contract_store
    app.state.proxy_session_store = active_proxy_session_store
    _mount_operator_console(app)
    # Cancelling or restoring a project: the decision is an event, and cancelling also stops
    # every conversation of that project (one reusable pause rule, not a second copy).
    register_engagement_lifecycle_routes(
        app,
        active_store=active_store,
        invalidate_engagements_view=engagements_view_cache.invalidate,
    )

    if enable_background_services:
        # Warm the expensive system-status stages in the background. The stage
        # cache is single-flight per label, so the first request shares the same
        # build instead of racing a duplicate filesystem scan.
        def _warm_expensive_projections() -> None:
            # The global mission list is the Task Center's first paint.  Its
            # cold build fans out over every historical engagement (measured
            # 13.8s on this deployment), while cached reads are single-digit
            # milliseconds.  Warm it after the port opens, not before yield, so
            # health remains responsive and the console does not pay the cold
            # build on its first request.
            try:
                records = active_store.list_engagements()
                # Report and evidence are the operator's first result views.
                # Warm them before the historical mission-list fan-out, which
                # can take tens of seconds on large deployments.
                report_warmer = getattr(app.state, "warm_report_views", None)
                if callable(report_warmer):
                    try:
                        report_warmer(records)
                    except Exception:  # noqa: BLE001 - a warm-up must never be fatal
                        pass

                def _build_mission_view() -> MissionListResponse:
                    events_by_engagement: dict[str, tuple[Any, ...]] = {}
                    lightweight_events = (
                        *active_store.list_events_by_types_globally(
                            LIGHTWEIGHT_MISSION_EVENT_TYPES
                        ),
                        *active_store.list_latest_events_by_type_globally(
                            "agent_framework.graph_run"
                        ),
                    )
                    for event in lightweight_events:
                        events_by_engagement.setdefault(event.engagement_id, ())
                        events_by_engagement[event.engagement_id] = (
                            *events_by_engagement[event.engagement_id],
                            event,
                        )
                    host_runs_by_engagement: dict[str, tuple[Any, ...]] = {}
                    for host_run in active_store.list_host_runs_globally():
                        host_runs_by_engagement.setdefault(host_run.engagement_id, ())
                        host_runs_by_engagement[host_run.engagement_id] = (
                            *host_runs_by_engagement[host_run.engagement_id],
                            host_run,
                        )
                    missions = tuple(
                        mission
                        for record in records
                        for mission in build_lightweight_mission_list(
                            engagement=record,
                            host_runs=host_runs_by_engagement.get(record.engagement_id, ()),
                            events=events_by_engagement.get(record.engagement_id, ()),
                        )
                    )
                    return MissionListResponse(
                        missions=tuple(
                            sorted(
                                missions,
                                key=lambda item: (item.updated_at, item.created_at),
                                reverse=True,
                            )
                        )
                    )

                mission_view = _build_mission_view()
                missions_view_cache.set(
                    "missions:system:lightweight",
                    mission_view,
                )
                conversations_view_cache.set(
                    "conversations:system:lightweight",
                    AgentConversationListResponse(
                        conversations=(
                            build_agent_conversation_summaries_from_lightweight_missions(
                                mission_view.missions
                            )
                        )
                    ),
                )
            except Exception:  # noqa: BLE001 - warm-up must never be fatal
                pass
            # Seed the Knowledge view before the heavier system-status stages.
            # A cold console request otherwise competes with tool/MCP/database
            # scans and pays their latency even though the catalog itself is cached.
            try:
                knowledge_entries = active_knowledge_catalog_store.list_catalog(
                    statuses=tuple(KnowledgeStatus),
                    include_expired=True,
                )
                knowledge_catalog_view_cache.set(
                    "knowledge:system:1:1",
                    KnowledgeCatalogResponse(entries=knowledge_entries),
                )
            except Exception:  # noqa: BLE001 - warm-up must never be fatal
                pass
            status_warmer = getattr(app.state, "system_status_warm", None)
            if callable(status_warmer):
                try:
                    status_warmer()
                except Exception:  # noqa: BLE001 - a warm-up must never be fatal
                    pass
            # The system-status warmer above already populates the knowledge
            # catalog stage. Do not scan and parse the same YAML corpus a second
            # time here; measured on the 39-project deployment, that duplicate
            # scan plus reconciliation added roughly another eight seconds.
            # Per-engagement mission and conversation projections are no longer
            # warmed at startup. Rebuilding every historical project before the
            # port opened made restarts take tens of seconds and consumed the
            # same workers that live requests needed; those list routes already
            # serve stale values and refresh in the background once a cache
            # exists.
            try:
                build_agent_tool_catalog(
                    agent_role="host_pentest",
                    current_phase="host_validation",
                    tools_path=active_settings.tools_path,
                    mcp_servers_path=active_mcp_connector_store.catalog_path(),
                    max_tools=64,
                )
            except Exception:  # noqa: BLE001 - never fatal
                pass

        app.state.warm_cold_start = _warm_expensive_projections
































































































    from .exception_handlers import install_exception_handlers

    install_exception_handlers(app)




    register_settings_routes(
        app,
    )






























































































    from .engagement_websocket import register_engagement_event_websocket

    register_engagement_event_websocket(app, lambda: runtime)











































































































































































































    _asset_graph_sync_cooldown: dict[str, float] = {}




    _cve_enrichment_inflight: set[str] = set()














    class _WorkerPoolPreflightInProcessClient:
        def __init__(self, target_engagement_id: str) -> None:
            self.target_engagement_id = target_engagement_id
            self.encoded_engagement_id = quote(target_engagement_id, safe="")

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            raise RuntimeError("worker-pool service preflight is read-only")

        def get_json(self, path: str) -> dict[str, Any]:
            if path == "/health":
                return {
                    "schema_version": "netsec.control_plane_health/2",
                    **control_plane_contract().model_dump(mode="json"),
                    "build": build_runtime_metadata(),
                    "status": "ok",
                    "host": active_settings.host,
                    "port": active_settings.port,
                    "store": type(active_store).__name__,
                }
            worker_pool_path = f"/engagements/{self.encoded_engagement_id}/agent-runtime/worker-pool"
            if path == worker_pool_path:
                return _runtime_worker_pool_status(self.target_engagement_id, active_model_config_store=active_model_config_store, active_store=active_store).model_dump(mode="json")
            if path == f"/engagements/{self.encoded_engagement_id}/agent-context/preflight":
                return _build_agent_context_response(
                    self.target_engagement_id,
                    AgentContextRequest(
                        agent_role="auto",
                        explicit_goal="Read-only Agent Context preflight for Worker Pool service startup.",
                        max_knowledge_hits=1,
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
                ).model_dump(mode="json")
            if path.startswith(f"{worker_pool_path}/runners"):
                parsed = urlparse(path)
                params = parse_qs(parsed.query)
                stale_after_seconds = _parse_int_query_value(params.get("stale_after_seconds"), default=120, minimum=5, maximum=86400)
                limit = _parse_int_query_value(params.get("limit"), default=20, minimum=1, maximum=200)
                runners = _collect_worker_pool_runners(
                    active_store.list_events(self.target_engagement_id),
                    stale_after_seconds=stale_after_seconds,
                    limit=limit,
                )
                return AgentRuntimeWorkerPoolRunnerListResponse(
                    engagement_id=self.target_engagement_id,
                    runners=runners,
                    metrics={
                        "runner_count": len(runners),
                        "online_runner_count": sum(1 for runner in runners if runner.online),
                        "stale_runner_count": sum(1 for runner in runners if not runner.online),
                        "error_runner_count": sum(1 for runner in runners if runner.status == "error"),
                    },
                    stale_after_seconds=stale_after_seconds,
                ).model_dump(mode="json")
            raise RuntimeError(f"unsupported worker-pool preflight path: {path}")






















    _runtime_task_light_cache: dict[str, tuple[float, AgentRuntimeTask]] = {}












































































































    # ------------------------------------------------------------------
    # Stage I: governance & support (hooks, schedules, workers,
    # notifications, secrets, retention, config audit, playbooks,
    # regression suite, auth)
    # ------------------------------------------------------------------
    active_hook_registry = HookRegistry(Path.cwd() / "runtime" / "state" / "hooks.json")
    active_schedule_registry = ScheduleRegistry(Path.cwd() / "runtime" / "state" / "schedules.json")
    active_notification_registry = NotificationRegistry(
        Path.cwd() / "runtime" / "state" / "notifications.json"
    )
    active_notification_outbox = NotificationOutbox(
        Path.cwd() / "runtime" / "state" / "notifications-outbox.jsonl"
    )
    active_config_snapshot_store = ConfigSnapshotStore(
        Path.cwd() / "runtime" / "state" / "config-snapshots"
    )
    active_playbook_registry = PlaybookRegistry(
        Path.cwd() / "configs" / "playbooks.json",
        Path.cwd() / "runtime" / "state" / "playbooks.json",
    )
    for key, value in (
        ("hook_registry", active_hook_registry),
        ("schedule_registry", active_schedule_registry),
        ("notification_registry", active_notification_registry),
        ("notification_outbox", active_notification_outbox),
        ("secret_store", active_secret_store),
        ("config_snapshot_store", active_config_snapshot_store),
        ("playbook_registry", active_playbook_registry),
    ):
        setattr(app.state, key, value)
    ensure_default_notification_rules(active_notification_registry)
    _retention_state: dict[str, float] = {"last_run": 0.0}
    graph_continuation_executor = ThreadPoolExecutor(
        max_workers=1,
        thread_name_prefix="netsec-control-plane-graph-continuation",
    )
    graph_continuation_in_flight: set[tuple[str, str]] = set()
    control_plane_worker_in_flight: set[tuple[str, str]] = set()
    control_plane_worker_stop = threading.Event()
    control_plane_worker_client = None
    control_plane_execution_enabled = enable_background_services
    graph_continuation_lock = threading.RLock()

    # Single runtime dependency object shared by the route/worker closures.
    # It collapses the ~20 active_* singletons plus the non-active create_app
    # locals (locks, caches, daemons, app) into one explicit dependency, so
    # migrated closures only need a single `runtime` parameter.
    runtime = SimpleNamespace()
    runtime.__dict__.update(_core.__dict__)
    runtime.__dict__.update(_knowledge.__dict__)
    runtime.execution_core_registry = execution_core_registry
    runtime.active_auth_backend = active_auth_backend
    runtime.active_hook_registry = active_hook_registry
    runtime.active_schedule_registry = active_schedule_registry
    runtime.active_notification_outbox = active_notification_outbox
    runtime.active_notification_registry = active_notification_registry
    runtime.interaction_server = interaction_server
    runtime.ldap_interaction_server = ldap_interaction_server
    runtime.dns_interaction_server = dns_interaction_server
    runtime.interaction_store = interaction_store
    runtime.active_config_snapshot_store = active_config_snapshot_store
    runtime.app = app
    app.state.runtime = runtime
    runtime.model_stream_lock = model_stream_lock
    runtime.model_stream_store = model_stream_store
    runtime.knowledge_reindex_pending = knowledge_reindex_pending
    runtime.knowledge_reindex_lock = knowledge_reindex_lock
    runtime.task_execution_envelope_cache = task_execution_envelope_cache
    runtime.task_execution_envelope_cache_lock = task_execution_envelope_cache_lock
    runtime.task_execution_envelope_flights = task_execution_envelope_flights
    runtime._asset_graph_sync_cooldown = _asset_graph_sync_cooldown
    runtime._retention_state = _retention_state
    runtime._MODEL_STREAM_ENTRY_LIMIT = _MODEL_STREAM_ENTRY_LIMIT
    runtime._MODEL_STREAM_KEY_LIMIT = _MODEL_STREAM_KEY_LIMIT
    runtime.tool_gate_consume_lock = tool_gate_consume_lock
    runtime.graph_continuation_executor = graph_continuation_executor
    runtime.graph_continuation_in_flight = graph_continuation_in_flight
    runtime.control_plane_worker_in_flight = control_plane_worker_in_flight
    runtime.control_plane_worker_stop = control_plane_worker_stop
    runtime.control_plane_worker_client = control_plane_worker_client
    runtime.control_plane_execution_enabled = control_plane_execution_enabled
    runtime.graph_continuation_lock = graph_continuation_lock

    from .platform_route_composition import (
        GovernanceRouteCallbacks,
        PlatformFeatureRouteCallbacks,
        register_governance_routes,
        register_platform_feature_routes,
    )

    register_governance_routes(
        app,
        runtime,
        GovernanceRouteCallbacks(
            require_admin=_require_admin,
            audit_governance=_audit_governance,
        ),
    )

    from .governance_auth import install_governance_auth_middleware

    install_governance_auth_middleware(
        app,
        active_settings=runtime.active_settings,
    )

    from .admin_route_composition import AdminRouteCallbacks, register_admin_routes
    from .route_skills import select_engagement_skills

    runtime_config_snapshot_callback = partial(
        runtime_config_snapshot,
        active_embedding_secret_fingerprint=active_embedding_secret_fingerprint,
        active_knowledge_document_service=active_knowledge_document_service,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_graph_secret_fingerprint=active_knowledge_graph_secret_fingerprint,
        active_knowledge_reranker=active_knowledge_reranker,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_object_storage_access_key_fingerprint=active_object_storage_access_key_fingerprint,
        active_object_storage_secret_key_fingerprint=active_object_storage_secret_key_fingerprint,
        active_reranker_secret_fingerprint=active_reranker_secret_fingerprint,
        active_search_index_secret_fingerprint=active_search_index_secret_fingerprint,
        active_settings=active_settings,
        active_store=active_store,
        active_system_config_store=active_system_config_store,
        active_system_environment=active_system_environment,
    )
    register_admin_routes(
        app,
        runtime,
        AdminRouteCallbacks(
            create_persisted_report_draft=partial(
                _create_persisted_report_draft,
                active_model_config_store=active_model_config_store,
                active_settings=active_settings,
                active_store=active_store,
            ),
            load_mission_report_scopes=_load_mission_report_scopes,
            report_lifecycle_projection=_report_lifecycle_projection,
            resolve_report_view=partial(_resolve_report_view, active_store=active_store),
            tenant_owner_from_request=partial(
                _tenant_owner_from_request,
                active_auth_backend=active_auth_backend,
                active_settings=active_settings,
            ),
            visible_mission_list=partial(_visible_mission_list, runtime=runtime),
            current_mission_projection=partial(current_mission_projection, runtime=runtime),
            current_mission_report=partial(current_mission_report, runtime=runtime),
            current_engagement_report=partial(current_engagement_report, runtime=runtime),
            locate_mission=partial(locate_mission, runtime=runtime),
            update_engagement_skill_selection=partial(
                select_engagement_skills,
                active_store=active_store,
                active_skill_registry=active_skill_registry,
                current_mission_projection=partial(
                    current_mission_projection,
                    runtime=runtime,
                ),
            ),
            distill_skill_draft=partial(
                _distill_skill_draft_from_web_assessment,
                runtime=runtime,
            ),
            ensure_skill_publication_action_request=partial(
                _ensure_skill_publication_action_request,
                runtime=runtime,
            ),
            decide_skill_publication_request=partial(
                _decide_skill_publication_request,
                runtime=runtime,
            ),
            current_mission_projection_with_events=partial(
                current_mission_projection_with_events,
                active_model_config_store=active_model_config_store,
                active_store=active_store,
                conversations_view_cache=conversations_view_cache,
                missions_view_cache=missions_view_cache,
                engagements_view_cache=engagements_view_cache,
                daemon_engagements_view_cache=daemon_engagements_view_cache,
            ),
            locate_conversation=partial(locate_conversation, runtime=runtime),
            snapshot_config_before_change=partial(
                _snapshot_config_before_change,
                active_config_snapshot_store=active_config_snapshot_store,
            ),
            runtime_config_snapshot=runtime_config_snapshot_callback,
            agent_worker_status_snapshot=partial(
                _agent_worker_status_snapshot,
                active_model_config_store=active_model_config_store,
            ),
            resolve_model_owner=partial(
                _resolve_model_owner,
                active_auth_backend=active_auth_backend,
                active_settings=active_settings,
            ),
            report_snapshot_by_id=_report_snapshot_by_id,
            transition_persisted_report=partial(
                _transition_persisted_report,
                active_settings=active_settings,
                active_store=active_store,
            ),
            require_admin=_require_admin,
        ),
    )
    from .runtime_v3_app_integration import install_runtime_v3_product_surface

    runtime_v3_surface = install_runtime_v3_product_surface(
        app,
        active_store=active_store,
        active_settings=active_settings,
        model_config_store=active_model_config_store,
        mcp_config_store=active_mcp_connector_store,
        owner_resolver=lambda http_request: _tenant_owner_from_request(
            http_request,
            active_auth_backend=active_auth_backend,
            active_settings=active_settings,
        ),
        mission_locator=lambda mission_id: locate_mission(
            mission_id,
            runtime=runtime,
        ),
        conversation_locator=lambda conversation_id: locate_conversation(
            conversation_id,
            runtime=runtime,
        ),
        stage1_mission_id=stage1_mission_id,
        runtime_conversation_id=runtime_conversation_id,
    )
    register_subagent_profiles_routes(
        app,
        _snapshot_config_before_change=partial(_snapshot_config_before_change, active_config_snapshot_store=active_config_snapshot_store),
        active_subagent_profile_config_store=active_subagent_profile_config_store,
    )

    register_playbooks_routes(
        app,
        active_playbook_registry=active_playbook_registry,
        active_store=active_store,
    )

    register_project_memory_routes(
        app,
        active_project_memory_store=active_project_memory_store,
    )

    register_agent_runtime_config_routes(
        app,
        _snapshot_config_before_change=partial(_snapshot_config_before_change, active_config_snapshot_store=active_config_snapshot_store),
        active_agent_runtime_config_store=active_agent_runtime_config_store,
    )

    register_operator_intake_routes(
        app,
        _model_stream_tail=partial(_model_stream_tail, model_stream_lock=model_stream_lock, model_stream_store=model_stream_store),
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_model_config_store=active_model_config_store,
        active_skill_registry=active_skill_registry,
        cache_operator_intake_plan=partial(cache_operator_intake_plan, operator_intake_plan_cache=operator_intake_plan_cache, operator_intake_plan_cache_lock=operator_intake_plan_cache_lock),
        model_stream_lock=model_stream_lock,
        model_stream_store=model_stream_store,
    )

    register_web_intel_routes(
        app,
    )

    register_regression_routes(
        app,
        _audit_governance=_audit_governance,
        _require_admin=_require_admin,
        active_store=active_store,
    )

    register_agent_conversations_routes(
        app,
        _tenant_owner_from_request=partial(_tenant_owner_from_request, active_auth_backend=active_auth_backend, active_settings=active_settings),
        active_store=active_store,
        conversations_view_cache=conversations_view_cache,
        current_mission_projection=partial(current_mission_projection, runtime=runtime),
    )

    from .engagement_route_composition import (
        EngagementRouteCallbacks,
        register_engagement_feature_routes,
    )

    runtime.http_exchange_store = http_exchange_store
    register_engagement_feature_routes(
        app,
        runtime,
        EngagementRouteCallbacks(
            memory_item_or_raise=partial(
                _memory_item_or_raise,
                active_knowledge_embedding_provider=active_knowledge_embedding_provider,
                active_store=active_store,
            ),
            distill_skill_draft=partial(
                _distill_skill_draft_from_web_assessment,
                runtime=runtime,
            ),
            regenerate_learning_recommendations=partial(
                _regenerate_learning_recommendations,
                active_channel_journal_store=active_channel_journal_store,
                active_learning_loop_store=active_learning_loop_store,
                active_store=active_store,
            ),
            build_evidence_material_index=_build_evidence_material_index,
            resolve_report_view=partial(_resolve_report_view, active_store=active_store),
            current_engagement_conversation_memory=partial(
                current_engagement_conversation_memory,
                active_knowledge_embedding_provider=active_knowledge_embedding_provider,
                active_store=active_store,
            ),
            current_engagement_readiness=partial(
                current_engagement_readiness,
                active_knowledge_catalog_store=active_knowledge_catalog_store,
                active_knowledge_sql_store=active_knowledge_sql_store,
                active_mcp_connector_store=active_mcp_connector_store,
                active_model_config_store=active_model_config_store,
                active_settings=active_settings,
                active_skill_draft_store=active_skill_draft_store,
                active_skill_registry=active_skill_registry,
                active_store=active_store,
            ),
            current_engagement_report=partial(current_engagement_report, runtime=runtime),
            current_engagement_agent_runtime=partial(
                current_engagement_agent_runtime,
                active_model_config_store=active_model_config_store,
                active_store=active_store,
            ),
            current_mission_projection=partial(current_mission_projection, runtime=runtime),
            auto_cve_enrich_web_assessment=partial(
                _auto_cve_enrich_web_assessment,
                active_mcp_connector_store=active_mcp_connector_store,
                active_settings=active_settings,
                active_store=active_store,
                _cve_enrichment_inflight=_cve_enrichment_inflight,
            ),
            enqueue_report_writer=partial(_enqueue_report_writer, runtime=runtime),
            run_report_writer=partial(_run_report_writer, runtime=runtime),
            seed_one_click_root_urls=partial(_seed_one_click_root_urls, runtime=runtime),
            tenant_owner_from_request=partial(
                _tenant_owner_from_request,
                active_auth_backend=active_auth_backend,
                active_settings=active_settings,
            ),
            try_sync_asset_graph_neo4j=partial(
                _try_sync_asset_graph_neo4j,
                active_knowledge_graph_replica=active_knowledge_graph_replica,
                active_store=active_store,
                _asset_graph_sync_cooldown=_asset_graph_sync_cooldown,
            ),
            zap_client=partial(_zap_client, active_settings=active_settings),
        ),
    )
    register_platform_feature_routes(
        app,
        runtime,
        PlatformFeatureRouteCallbacks(
            require_admin=_require_admin,
            audit_governance=_audit_governance,
            agent_worker_status_snapshot=partial(
                _agent_worker_status_snapshot,
                active_model_config_store=active_model_config_store,
            ),
            apply_operator_intake_amendment=partial(
                _apply_operator_intake_amendment,
                runtime=runtime,
            ),
            tenant_owner_from_request=partial(
                _tenant_owner_from_request,
                active_auth_backend=active_auth_backend,
                active_settings=active_settings,
            ),
            cached_operator_intake_plan=partial(
                cached_operator_intake_plan,
                operator_intake_plan_cache=operator_intake_plan_cache,
                operator_intake_plan_cache_lock=operator_intake_plan_cache_lock,
            ),
            current_mission_projection=partial(
                current_mission_projection,
                runtime=runtime,
            ),
            start_runtime_v3_run=runtime_v3_surface.start_runtime_v3_run,
        ),
    )
    # Registered last on purpose: the console's own entry paths (`/host`, `/reports`, …)
    # have to reach the mount that serves it, and nothing registered here may shadow an
    # API route that was added earlier.
    _mount_console_entry_redirects(app)
    return app



























































































































































































































































































































































































































































































































































# G28: incrementally maintained explicit-task projection (read-model).  Keyed
# by engagement; the watermark is the last applied event id.  Snapshot
# rebuilds replay only events after the watermark instead of the full history.




# Claims are computed from an event-sourced snapshot and then committed by
# appending a lease event.  Without serialization two concurrent claimers can
# select the same task from the same snapshot.  A per-engagement process lock
# makes claim-next and scheduler-tick atomic for the single-node control plane
# (multi-node coordination is tracked as G54).
