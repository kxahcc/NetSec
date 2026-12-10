from __future__ import annotations

import asyncio
import contextlib
import gc
import hashlib
import json
import logging
import os
import re
import threading
import time
import traceback
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any, Iterable, Literal, Mapping, Sequence
from urllib.parse import parse_qs, quote, unquote, urlparse
from uuid import uuid4
from types import SimpleNamespace
from functools import partial

from fastapi import Body, FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.gzip import GZipMiddleware

from agent.core.config import apply_network_context_environment, apply_runtime_environment, load_app_config
from agent.core.models import LLMConfig
from agent.llm.factory import build_provider

_KNOWLEDGE_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "knowledge-service"
if str(_KNOWLEDGE_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_KNOWLEDGE_SERVICE_ROOT))
_AGENT_FRAMEWORK_ROOT = Path(__file__).resolve().parents[2] / "agent-framework"
if str(_AGENT_FRAMEWORK_ROOT) not in sys.path:
    sys.path.insert(0, str(_AGENT_FRAMEWORK_ROOT))

from netsec_agent_framework import (
    build_runtime_task_execution_envelope,
    build_runtime_service_call,
    build_runtime_service_result,
    compact_agent_execution_envelope,
    compact_runtime_service_call,
    compact_runtime_service_result,
    LangGraphExecutionCoreRegistry,
)
from netsec_agent_framework.host_target_loop import (
    HostTargetLoopState,
    build_host_target_agent_loop_graph_spec,
)
from netsec_skill_service import SkillRegistry, SkillStatus
from netsec_skill_service.registry import reset_skill_user_overlay, set_skill_user_overlay
from netsec_skill_service import (
    SkillDistillationInput,
    SkillDistillationRequest,
    SkillDistiller,
    SkillLLMDraftProposal,
    SkillLLMReviewVerdict,
    SkillDraftStore,
    SkillLifecycleStore,
    SkillLearningStore,
    SkillQualification,
    SkillRunOutcome,
)
from netsec_knowledge_service import (
    KnowledgeCatalogResponse,
    KnowledgeCatalogStore,
    KnowledgeDocumentIngestionService,
    KnowledgeDocumentSqlStore,
    KnowledgeGraphCandidateStatus,
    GraphCandidateRecord,
    KnowledgeOnlineSearchGateway,
    KnowledgeMaintenanceDaemon,
    KnowledgeRefreshService,
    KnowledgeRegistry,
    KnowledgeStatus,
    KnowledgeSqlCatalogStore,
    KnowledgeIndexRunRecord,
    LocalContentAddressedObjectStore,
    Neo4jKnowledgeGraph,
    OpenSearchKnowledgeIndex,
    S3KnowledgeObjectStore,
    embedding_provider_from_config,
    build_langchain_graph_extractor,
    build_langchain_query_rewriter,
    reranker_from_config,
)
from .engagement_lifecycle import engagement_cancelled
from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestStatus,
    AgentActionCandidate,
    AgentActionCandidateStatus,
    AgentEvent,
    AssetRelation,
    Asset,
    AttackPath,
    AssetType,
    AssetStatus,
    CandidateFinding,
    ConversationRecord,
    ConversationType,
    ContractViolation,
    EvidenceReference,
    HostRunRecord,
    HostRunStatus,
    RunIsolation,
    AgentGraphRunRecord,
    GraphRunStatus,
    Mission,
    MissionStatus,
    MissionType,
    RelationType,
    TargetBinding,
    WebSurface,
)
from netsec_web_intel_agent import DiscoveredAsset
from netsec_web_intel_agent import (
    LocalPassiveCommandRunner,
    PassiveDiscoveryProfile,
    LocalWebSurfaceCommandRunner,
    WebSurfaceArtifactStore,
    WebSurfaceProbeProfile,
    WebSurfaceProbeWorker,
)

from .agent_actions import (
    collect_agent_action_candidates,
)
from .asm_depth import (
    ASM_DEPTH_STATE_EVENT,
    ASM_RUN_AGENT_PRIORITY,
    ASM_RUN_AGENT_OBJECTIVE,
    ASM_RUN_AGENT_ROLE,
    ASM_RUN_AGENT_SOURCE,
    ASM_RUN_AGENT_TITLE,
    ASM_RUN_AGENT_WORKER_KIND,
    AssetObservation,
    AsmDepthState,
    ReconPlan,
    ScopeShape,
    advance_asm_depth,
    asm_depth_task_metadata,
    asm_depth_state_from_task_metadata,
    asm_run_agent_generation_count,
    asm_run_agent_generation_task_id,
    asm_run_agent_task_id,
    asm_should_redispatch,
    build_recon_plan,
    cidr_is_a_range,
    claimable_asm_run_agent_conflicts,
    hypotheses_from_findings,
    lease_is_live,
    route_asset_lanes,
    select_asm_run_agent_generation,
    select_asm_run_agent_tasks,
)
from .agent_interrupts import signal_agent_task_interrupt
from .agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig
from .agent_framework_bridge import (
    EngagementAgentGraphRunRequest,
    EngagementAgentGraphRunResponse,
    run_engagement_agent_graph,
)
from .agent_runtime import (
    AgentRuntimePlanRequest,
    AgentRuntimeSession,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskCreateRequest,
    AgentRuntimeTaskReleaseRequest,
    AgentRuntimeWorkerReportRequest,
    build_agent_runtime_snapshot,
    build_runtime_explicit_tasks,
    engagement_is_settled,
    task_from_create_request,
    task_with_release,
    sweep_expired_task_leases,
    _task_is_projection_only,
)
from .agent_task_contract import host_target_task_id, target_task_phase
from .agent_worker_runner import AgentWorkerRunnerConfig, run_agent_worker_runner
from .agent_graph import (
    AgentGraphSnapshot,
    build_agent_graph_snapshot,
    new_message_id,
)
from .interactions import (
    InteractionServer,
    LdapInteractionServer,
    InteractionStore,
)
from .dns_interactions import DnsInteractionServer
from .http_exchanges import HttpExchangeStore
from .attack_chains import (
    AttackChainAdvanceRequest,
    advance_attack_chain as advance_attack_chain_execution,
    materialize_attack_chains,
    orchestrate_attack_chains,
)
from .coverage_guidance import coverage_gap_guidance
from .conversation_memory import (
    ConversationMemoryQuery,
    ConversationMemorySnapshot,
    build_conversation_memory_snapshot,
)
from .context_planner import _required_sections, _required_tool_ids
from .event_emitter import emit_control_plane_event
from .host_phase import project_host_run_phase
from .hooks import HookRegistry, dispatch_hooks
from .schedules import ScheduleRegistry
from .worker_registry import WorkerRegistry
from .notifications import (
    NotificationOutbox,
    NotificationRegistry,
    dispatch_notifications,
    ensure_default_notification_rules,
)
from .secret_store import SecretStore
from .retention import RetentionPolicy, run_retention
from .config_audit import ConfigSnapshotStore
from .auth import auth_required, auth_role, auth_token, authenticate, is_loopback_host, origin_allowed
from .playbooks import PlaybookRegistry


from .host_evidence import (
    collect_evidence_refs,
)
from .host_target_projection import build_host_target_session_projection
from .host_target_session import (
    build_initial_host_target_state,
    host_target_event_payload,
    latest_host_target_state,
)
from .host_target_state_contract import (
    RECOVERABLE_TERMINAL_HOST_TARGET_STATUSES,
    host_target_state_revision,
)
from .host_scheduler import GraphHostRunExecutor, HostRunExecutor, HostRunScheduler
from .localization import (
    ResponseLanguage,
    normalize_response_language,
)
from .project_memory import (
    LocalProjectMemoryStore,
    compact_project_memory_for_prompt,
)
from .model_config import (
    LocalModelConfigStore,
    ModelProviderOverrides,
)
from .mission_identity import (
    graph_run_id_for,
    graph_thread_id_for,
    host_mission_id,
    runtime_conversation_id,
    stable_product_id,
    stage1_mission_id,
)
from .missions import (
    ActionRequestDecisionRequest,
    LIGHTWEIGHT_MISSION_EVENT_TYPES,
    MissionListResponse,
    build_lightweight_mission_list,
    build_mission_control_projection,
)
from .agent_conversations import (
    AgentConversationListResponse,
    build_agent_conversation_summaries_from_lightweight_missions,
)
from .stage_labels import stage_title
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
    OperatorIntakeRequest,
)
from .operator_intake import plan_operator_intake_amendment
from .operator_intake import _initial_discoveries
from .readiness import ReadinessResponse, build_readiness_summary
from .report_lifecycle import (
    REPORT_LIFECYCLE_EVENT_TYPES,
    ReportLifecycleListResponse,
    lifecycle_event_type,
    lifecycle_report_payload,
    project_report_lifecycle,
    report_document_id,
    report_revision_id,
)
from .report_self_check import revise_report
from .report_currentness import with_report_currentness
from .reporting import (
    QUOTA_LABELS,
    RISK_MODE_LABELS,
    EngagementReportResponse,
    readable_report_payload,
    apply_report_narrative,
    apply_report_finding_texts,
    build_engagement_report,
    build_report_writer_context,
    _latest_host_obligation_rows,
    _markdown_report,
    create_report_draft,
    evidence_number_map_for,
    report_lifecycle_revision,
    transition_report,
)
from .report_export import findings_csv
from .runtime_status import (
    build_runtime_metadata,
    control_plane_contract,
    database_runtime_status,
)
from .server import ServerSettings, require_safe_bind, resolve_server_settings_paths
from .route_runtime_v3 import register_runtime_v3_routes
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
from .action_governance import (
    ActionGovernanceStore,
)
from .gate_policy import (
    GatePolicy,
)
from .cve_intel import (
    CveIntelStore,
)
from .zap_bridge import (
    ZapApiClient,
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
    build_learning_recommendations,
)
from .subagent_consistency import (
    AgentConsistencyStore,
)
from .spa_snapshot import (
    SpaSnapshotStore,
)
from .stage2_readiness import (
    stage2_ready_assets,
    stage2_web_coverage_missing_assets,
)
from .sql_store import create_control_plane_store
from .store import ControlPlaneStore
from .tool_capabilities import (
    build_agent_tool_catalog,
)
from .app_helpers import (
    _AGENT_RUNTIME_CACHE_MAX_AGE_SECONDS,
    _agent_runtime_cache,
    _ENGAGEMENTS_LIST_CACHE_MAX_AGE_SECONDS,
    _EXPLICIT_RUNTIME_DISPATCH_WORKERS,
    _MISSION_PROJECTION_CACHE_MAX_AGE_SECONDS,
    _llm_usage_from_ledger,
    _mission_projection_cache,
    _PASSIVE_DISCOVERY_GRAPH_CONTINUE_COOLDOWN_SECONDS,
    _READINESS_CACHE_MAX_AGE_SECONDS,
    _readiness_cache,
    _SAFE_RUNTIME_DISPATCH_WORKERS,
    _actionable_agent_action_candidates,
    _action_request_effective_asset_ids,
    _accepted_evidence_ids_from_judgements,
    _agent_runtime_cache_lock,
    _append_web_repair_action_candidates,
    _apply_action_request_control_plane_effects,
    _asset_graph_sync_payload,
    _bootstrap_disabled_for_tests,
    _build_agent_context_response,
    _build_agent_safety_policy,
    _build_flow_state,
    _bounded_agent_runtime_task_for_web,
    _build_knowledge_langchain_chat_model,
   _build_llm_obligation_selector_from_model_config,
   _build_llm_hypothesis_proposer_from_model_config,
    _build_llm_obligation_experiment_from_model_config,
    _build_llm_obligation_verdict_from_model_config,
    _build_llm_intake_router_from_model_config,
    _build_stage2_handoffs,
    _collect_runtime_dispatch_jobs,
    _collect_worker_pool_runners,
    _compact_event_text,
    _dedupe_asset_relations,
    _dedupe_evidence_judgements,
    _dedupe_preserve_order,
    _derive_asset_web_coverage,
    _dicts_from_any,
    _engagement_claim_lock,
    _engagement_skill_selection,
    _evidence_refs_from_payload,
    _host_agent_context_file_fingerprint,
    _host_runs_signature,
    _host_target_label,
    _host_target_tool_result_resource_refs,
    _langgraph_checkpoint_uri,
   _latest_event_of_type,
   _latest_graph_run_status,
    _latest_event_of_types,
    _latest_intake_is_direct_host,
    _latest_operator_intake_event,
    _load_report_language,
    _merge_agent_web_surfaces,
    _merge_contract_rows,
    _merge_candidate_findings,
    _input_points_from_web_surface,
    _input_points_from_candidates,
    _merge_input_points,
    _serialized_input_points,
    _mission_conversation_graph_run_id,
    _mission_conversation_id,
    _mission_knowledge_selection,
    _mission_projection_cache_lock,
    _mount_console_entry_redirects,
    _mount_operator_console,
    _normalize_evidence_judgements,
    _operator_intake_plan_from_event,
    _passive_discovery_bootstrap_lock,
    _passive_discovery_relations_from_events,
    _post_json_urllib,
    _passive_discovery_graph_continue_last,
    _projected_runtime_explicit_tasks,
    _readiness_cache_lock,
    _record_web_surface_probe_assessment,
    _require_configured_model_role,
    _require_knowledge_document_service,
    _runtime_dispatch_decision,
    _runtime_dispatch_loop_decision,
    _runtime_dispatch_worker_kinds,
    _runtime_secret_fingerprint,
    _runtime_task_knowledge_enabled,
    _select_events_after_cursor,
    _stable_task_id,
    _stage1_action_lineage,
    _stateful_event_signature,
    _store_runtime_projection,
    _strings_from_any,
    _successful_web_surface_asset_ids,
    _sync_host_runs_with_pool_state,
    _warmup_context_caches,
    _with_validation_plans,
    _write_cve_enrichment_artifact,
    _write_host_agent_context_file,
    _write_json_file,
    _live_report_cache,
    web_probe_session_binding,
    bind_operator_test_identities_for_web_probe,
    hook_model_call_sink as _hook_sink,

)
from .app_models import (
    HOST_AGENT_INTEGRATION_ENV_KEYS,
    ActionRequestProposalRequest,
    AgentContextRequest,
    AgentContextResponse,
    AgentRuntimeDispatchDecision,
    AgentRuntimeDispatchExecution,
    AgentRuntimeDispatchLoopRequest,
    AgentRuntimeDispatchLoopResponse,
    AgentRuntimeDispatchRequest,
    AgentRuntimeDispatchResponse,
    AgentRuntimeDispatchTaskResult,
    AgentRuntimeSessionCockpitContextConnectors,
    AgentRuntimeSessionCockpitFocusTask,
    AgentRuntimeSessionCockpitNavigationTarget,
    AgentRuntimeSessionCockpitObservationFeedback,
    AgentRuntimeSessionCockpitOperation,
    AgentRuntimeSessionCockpitResponse,
    AgentRuntimeSessionCockpitWorkerPoolSummary,
    AgentRuntimeSessionControlRequest,
    AgentRuntimeSessionMutationResponse,
    AgentRuntimeWorkerPoolPolicy,
    AgentRuntimeWorkerPoolRunnerListResponse,
    AgentRuntimeWorkerPoolRunnerRecord,
    AgentRuntimeWorkerPoolStatusResponse,
    AgentToolLoopTurnRecord,
    AgentToolLoopTurnRequest,
    EngagementSkillSelectionRequest,
    EngagementSkillSelectionResponse,
    HandoffPreviewRequest,
    HostRunPrepareResponse,
    PassiveDiscoveryRequest,
    SkillDraftDistillationResponse,
    WebSurfaceProbeRequest,
    _AppScopedViewCache,
)
from .objective_scope import (
    ObjectiveScope,
    evaluate_objective_outcome,
    scope_obligation_ledger,
)
from .benchmark_oracle import (
    OracleContract,
    base_url_of,
    contract_from_events,
    contract_from_mapping,
    contract_signature,
    discover_oracle_contract,
    evaluate_success_signal,
    load_benchmark_profile,
    merge_contracts,
    probe_verdict,
    recon_and_submit,
)
from .mcp_secrets import mirror_secret_store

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
from .gate_timeout import apply_gate_timeout_policy
from .gate_policy import normalize_risk_mode
from .agent_actions import (
    append_runtime_worker_report_action_candidates,
)
from .agent_worker_runner import MAX_CONTRACT_AUTO_RETRIES
from .agent_runtime import (
    AgentRuntimeMutationResponse,
    AgentRuntimeSchedulerAssignment,
    AgentRuntimeSchedulerTickRequest,
    AgentRuntimeSchedulerTickResponse,
    AgentRuntimeTaskLeaseRequest,
    AgentRuntimeTaskLease,
    AgentRuntimeTaskRetryRequest,
    AgentRuntimeWorkerReportResponse,
    claimable_task_for_scheduler_tick,
    materializable_tasks_from_snapshot,
    task_from_retry_request,
    task_created_ids_from_events,
    task_with_lease,
)
from .route_secrets import register_secrets_routes
from .route_settings import register_settings_routes
from .route_hooks import register_hooks_routes
from .route_notifications import register_notifications_routes
from .route_schedules import register_schedules_routes
from .route_missions import register_missions_routes
from .route_skills import register_skills_routes
from .route_conversations import register_conversations_routes
from .route_runtime_config import register_runtime_config_routes
from .route_system import register_system_routes
from .route_knowledge import register_knowledge_routes
from .route_model_provider import register_model_provider_routes
from .route_reports import register_reports_routes
from .route_mcp_connectors import register_mcp_connectors_routes
from .route_cve_intel import register_cve_intel_routes
from .route_evidence_learning import register_evidence_learning_routes
from .route_probe_specs import register_probe_specs_routes
from .route_payloads_learned import register_payloads_learned_routes
from .route_agent_framework import register_agent_framework_routes
from .route_subagent_profiles import register_subagent_profiles_routes
from .route_playbooks import register_playbooks_routes
from .route_project_memory import register_project_memory_routes
from .route_agent_runtime_config import register_agent_runtime_config_routes
from .route_operator_intake import register_operator_intake_routes
from .route_web_intel import register_web_intel_routes
from .route_workers import register_workers_routes
from .route_regression import register_regression_routes
from .route_agent_conversations import register_agent_conversations_routes
from .route_engagements_runtime import register_engagement_agent_runtime_routes
from .route_engagements_runtime import pause_session_core
from .route_engagement_lifecycle import register_engagement_lifecycle_routes
from .route_engagements_hosts import register_engagement_host_routes
from .route_engagements_agent_graph import register_engagement_agent_graph_routes
from .route_engagements_agent_actions import register_engagement_agent_actions_routes
from .route_engagements_attack_chains import register_engagement_attack_chain_routes
from .route_engagements_web_traffic import register_engagement_web_traffic_routes
from .route_engagements_conversation_memory import register_engagement_conversation_memory_routes
from .route_engagements_pocs import register_engagement_poc_routes
from .route_engagements_browser_sessions import register_engagement_browser_session_routes
from .route_engagements_actions import register_engagement_action_routes
from .route_engagements_learning import register_engagement_learning_routes
from .route_engagements_test_identities import register_engagement_test_identity_routes
from .route_engagements_roe import register_engagement_roe_routes
from .route_engagements_spa_snapshots import register_engagement_spa_snapshot_routes
from .route_engagements_api_contracts import register_engagement_api_contract_routes
from .route_engagements_stage1 import register_engagement_stage1_routes
from .route_engagements_agent_context import register_engagement_agent_context_routes
from .route_engagements_channel_journal import register_engagement_channel_journal_routes
from .route_engagements_canaries import register_engagement_canary_routes
from .route_engagements_stage_gates import register_engagement_stage_gate_routes
from .route_engagements_assets import register_engagement_asset_routes
from .route_engagements_reports import register_engagement_report_routes
from .route_engagements_zap_proxy import register_engagement_zap_proxy_routes
from .route_engagements_misc import register_engagement_misc_routes, _run_passive_discovery_core
from .route_platform import register_platform_routes
from netsec_v2_contracts import PentestHandoff
from .agent_runtime import AgentRuntimePlanResponse

logger = logging.getLogger("netsec.control_plane")


def _host_agent_environment(model_config_store: LocalModelConfigStore, *, runtime_config_path: str) -> dict[str, str]:
    env: dict[str, str] = {}
    try:
        config = load_app_config(runtime_config_path)
        apply_runtime_environment(config)
    except (FileNotFoundError, ValueError):
        pass
    for key in HOST_AGENT_INTEGRATION_ENV_KEYS:
        value = os.environ.get(key)
        if value not in (None, ""):
            env[key] = value
    env.update(model_config_store.secret_environment())
    return env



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
_web_surface_bootstrap_lock = threading.Lock()
_web_surface_probe_last_attempt: dict[str, float] = {}
_web_surface_probe_attempted: dict[str, set[str]] = {}
_web_surface_retry_until: dict[str, float] = {}
_WEB_SURFACE_PROBE_COOLDOWN_SECONDS = 120.0
_WEB_SURFACE_PROBE_CHUNK_SIZE = 50
_graph_continuation_lock = threading.Lock()
_graph_continuation_running: set[str] = set()




























































































































































AgentRuntimeSessionCockpitResponse.model_rebuild()





































































































































































































def _report_bounded_sentences(value: Any, limit: int) -> str:
    """Truncate at a sentence boundary instead of cutting mid-sentence."""
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    for sep in ("。", "；", ". ", "\n", " - ", "："):
        cut = text.rfind(sep, 0, limit)
        if cut > limit * 0.45:
            return text[: cut + len(sep)].rstrip() + "……"
    return text[:limit].rstrip() + "……"


_CVSS31_METRICS_RE = re.compile(
    r"AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/"
    r"C:[NLH]/I:[NLH]/A:[NLH]"
)


def _valid_cvss31_vector(value: str) -> bool:
    """Return True when ``value`` is a legal CVSS 3.1 metric sequence.

    Accepts either ``CVSS:3.1/AV:N/...`` or the bare ``AV:N/...`` form so the
    report writer's commonly emitted variants are both accepted; the metrics
    after the optional version prefix must match the CVSS 3.1 shape exactly.
    """
    text = str(value or "").strip().strip("`*_ ").rstrip("。；;,，")
    if not text:
        return False
    if "CVSS:" in text and "CVSS:3.1/" not in text:
        return False
    # Markdown emphasis and explanatory text around the vector are ordinary
    # model formatting, not a malformed CVSS value.  Extract the metric
    # sequence itself before applying the exact shape check.
    embedded = re.search(
        r"(?:CVSS:3\.1/)?(" + _CVSS31_METRICS_RE.pattern + r")",
        text,
    )
    if embedded is not None:
        text = embedded.group(1)
    if text.startswith("CVSS:3.1/"):
        text = text[len("CVSS:3.1/"):]
    elif text.startswith("CVSS:3.0/"):
        # The report contract asks for CVSS 3.1 specifically; treat 3.0 as
        # invalid so it is corrected rather than silently accepted.
        return False
    return bool(_CVSS31_METRICS_RE.fullmatch(text))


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
    active_action_governance_store = ActionGovernanceStore(active_settings.action_governance_path)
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
        active_action_governance_store=active_action_governance_store,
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


def operator_intake_cache_input(
    request: OperatorIntakeRequest,
    *,
    plan: OperatorIntakePlan | None = None,
    confirmation: bool = False,
) -> dict[str, Any]:
    payload = {
        name: getattr(request, name)
        for name in OperatorIntakeRequest.model_fields
    }
    # ``stream_id`` identifies where live model output is tailed; it is not an
    # input to the plan.  The Web creates it for the planner request and may
    # omit it on confirmation, which made the cache input differ and silently
    # replanned the operator's already-confirmed card.
    payload.pop("stream_id", None)
    payload["message"] = " ".join(str(payload.get("message") or "").split())
    if plan is not None:
        # The Web planner deliberately replaces the editable target chips
        # with the canonical targets it showed to the operator and commits
        # the generated engagement id.  Those are confirmations of the
        # same plan, not new planning inputs.
        canonical_targets = tuple(target.value for target in plan.targets)
        submitted_targets = tuple(payload.get("explicit_targets") or ())
        payload["explicit_targets"] = (
            submitted_targets if confirmation and submitted_targets else canonical_targets
        )
        submitted_engagement_id = str(payload.get("engagement_id") or "")
        payload["engagement_id"] = (
            submitted_engagement_id
            if confirmation
            and submitted_engagement_id
            and submitted_engagement_id != plan.engagement_request.engagement_id
            else plan.engagement_request.engagement_id
        )
    else:
        payload["explicit_targets"] = tuple(payload.get("explicit_targets") or ())
    return payload

_live_report_cache_lock = threading.RLock()
_live_report_cache_flights: dict[str, threading.Event] = {}


def _live_report_cached(
    cache_key: str,
    signature: str,
    builder,
) -> EngagementReportResponse:
    while True:
        with _live_report_cache_lock:
            now = time.monotonic()
            cached = _live_report_cache.get(cache_key)
            if cached is not None and cached[1] == signature and now - cached[0] <= 300.0:
                return cached[2]
            flight = _live_report_cache_flights.get(cache_key)
            if flight is None:
                flight = threading.Event()
                _live_report_cache_flights[cache_key] = flight
                break
        flight.wait()

    try:
        report = builder()
        with _live_report_cache_lock:
            _live_report_cache[cache_key] = (time.monotonic(), signature, report)
            if len(_live_report_cache) > 128:
                for key in list(_live_report_cache)[:64]:
                    _live_report_cache.pop(key, None)
        return report
    finally:
        with _live_report_cache_lock:
            _live_report_cache_flights.pop(cache_key, None)
            flight.set()

def _report_material_signal(report: EngagementReportResponse) -> tuple:
    """Finding-level signal used to decide whether a draft deserves a revision.

    Revisions are frozen snapshots by design (`create_report_draft` freezes the
    content and `transition_report` never mutates it), so "update in place" is
    not available -- but re-minting a revision for every cosmetic/procedural
    content diff is what produced, on a single Stage-1 run, 7 `report.draft_created`
    events and 5 `report.superseded` ones.  Only a change in the *findings*
    warrants a new frozen snapshot; process prose and counters do not.
    """

    by_id = {section.section_id: section for section in report.sections}
    summary = by_id.get("summary")
    highest_risk = "none"
    candidates = 0
    confirmed = 0
    if summary is not None and summary.items:
        row = summary.items[0]
        highest_risk = str(row.get("highest_risk_level") or "none")
        candidates = int(row.get("candidate_finding_count") or 0)
        confirmed = int(row.get("confirmed_finding_count") or 0)
    host_rows = len(by_id.get("host_validation").items) if by_id.get("host_validation") is not None else 0
    web_rows = len(by_id.get("web_findings").items) if by_id.get("web_findings") is not None else 0
    return (highest_risk, candidates, confirmed, web_rows, host_rows)


def _report_material_regresses(
    prior: EngagementReportResponse,
    live: EngagementReportResponse,
) -> bool:
    """Whether an automatic refresh would replace a richer report with less evidence."""

    risk_rank = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    prior_signal = _report_material_signal(prior)
    live_signal = _report_material_signal(live)
    if risk_rank.get(str(prior_signal[0]).lower(), 0) > risk_rank.get(str(live_signal[0]).lower(), 0):
        return True
    return any(
        int(prior_signal[index] or 0) > int(live_signal[index] or 0)
        for index in (1, 2, 3, 4)
    )


def _report_result_signature(report: EngagementReportResponse) -> str:
    """Result-only fingerprint used to decide whether an open draft needs a
    refresh.  Audit/process sections (events, stats, dispatch decisions)
    are excluded so incidental event growth never spams new revisions."""
    result_section_ids = {
        "summary", "scope", "assets", "web_surface", "web_findings",
        "host_validation", "judgement", "evidence", "remediation", "stage_reports",
    }
    parts = [report.executive_summary]
    for section in report.sections:
        if section.section_id in result_section_ids:
            parts.append(section.model_dump_json())
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


# How many finding rows the report writer is asked to describe.
# Rows handed to the report writer in one model call (F90: the ask is batched,
#: so this is a batch size, not a ceiling on how many rows get model text).
REPORT_WRITER_FINDING_LIMIT = 8
#: Hard safety bound on how many rows the facts bundle carries at all (the
#: numbered-facts block is capped at 60 by ``report_self_check``; the row list
#: stops at the same order of magnitude so a pathological run cannot blow up the
#: prompt).  Every row inside this bound is described by the model.
REPORT_WRITER_FINDING_MAX = 60


def _report_writer_batches(
    findings: Any,
    *,
    batch_size: int = REPORT_WRITER_FINDING_LIMIT,
) -> list[tuple[Any, ...]]:
    """Split the writer's row list into batches of ``batch_size``.

    Returns at least one (possibly empty) batch so a report with no findings
    still gets its narrative written.  Pure, so the "every row is offered to the
    model" property is testable without a provider.
    """

    rows = tuple(item for item in (findings or ()) if isinstance(item, Mapping))
    size = max(1, int(batch_size))
    batches = [
        tuple(rows[index : index + size]) for index in range(0, len(rows), size)
    ]
    return batches or [()]
#: How many times the report writer is asked for the narrative in one draft pass.
#: Bounded on purpose: the answer to "the model did not say it" is to ask the model
#: again, and a writer that keeps failing must not turn the platform into the author.
_REPORT_NARRATIVE_ATTEMPTS = 2


def _report_writer_findings(by_id: dict[str, Any]) -> list[dict[str, Any]]:
    """The finding rows the writer must describe, with the platform's baseline.

    Confirmed rows first, then candidates: the writer owns the prose of every row
    the report publishes, and the baseline fields travel with it so a disagreement
    (class / CWE / severity) can be put back to the model instead of being decided
    silently by a table.
    """

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for section_id in ("vulnerability_findings", "host_validation", "web_findings"):
        section = by_id.get(section_id)
        if section is None:
            continue
        ordered = [
            item for item in section.items if str(item.get("status") or "").lower() == "confirmed"
        ] + [item for item in section.items if str(item.get("status") or "").lower() != "confirmed"]
        for item in ordered:
            if not isinstance(item, dict):
                continue
            finding_id = str(item.get("finding_id") or "").strip()
            if not finding_id or finding_id in seen:
                continue
            seen.add(finding_id)
            rows.append(
                {
                    "finding_id": finding_id,
                    "target": str(item.get("target") or "")[:200],
                    "method": str(item.get("method") or "")[:16],
                    "class_declared": str(item.get("category") or "")[:60],
                    "cwe_declared": str(item.get("cwe") or "")[:32],
                    "severity_declared": str(item.get("risk_level") or "")[:16],
                    "evidence_ids": [
                        str(entry) for entry in (item.get("evidence_ids") or [])[:3]
                    ],
                    "status": str(item.get("status") or ""),
                }
            )
            if len(rows) >= REPORT_WRITER_FINDING_MAX:
                return rows
        if rows:
            break
    return rows


def _report_narrative_facts(report: EngagementReportResponse) -> dict[str, Any]:
    """Build the fact bundle for the report narrative from the live report only."""
    by_id = {section.section_id: section for section in report.sections}
    highest_risk = "none"
    candidate_count = 0
    confirmed_count = 0
    summary_section = by_id.get("summary")
    if summary_section is not None and summary_section.items:
        row = summary_section.items[0]
        highest_risk = str(row.get("highest_risk_level") or "none")
        candidate_count = int(row.get("candidate_finding_count") or 0)
        confirmed_count = int(row.get("confirmed_finding_count") or 0)
    top_findings: list[dict[str, Any]] = []
    # The real section ids are ``vulnerability_findings`` (all report levels)
    # and ``attack_surface_observations``.  This looked up ``web_findings`` and
    # ``host_validation``, which never exist, so every model-written report was
    # told "top_findings is empty" and produced a hollow narrative that could
    # not even contradict a wrong risk claim.
    for section_id in ("vulnerability_findings", "host_validation", "web_findings"):
        section = by_id.get(section_id)
        if section is None:
            continue
        rows = [
            item
            for item in section.items
            if isinstance(item, dict) and str(item.get("status") or "").lower() == "confirmed"
        ] or [item for item in section.items if isinstance(item, dict)]
        for item in rows[:6]:
            top_findings.append(
                {
                    "title": str(
                        item.get("title")
                        or item.get("summary")
                        or item.get("proof_refs")
                        or "unnamed finding"
                    )[:120],
                    "risk_level": str(item.get("risk_level") or item.get("status") or "info"),
                    "target": str(item.get("target") or "")[:160],
                    "status": str(item.get("status") or ""),
                }
            )
        if top_findings:
            break
    return {
        "target_label": report.mission_id or report.engagement_id,
        "confirmed_count": confirmed_count,
        "candidate_count": candidate_count,
        "highest_risk": highest_risk,
        "evidence_count": int(report.metrics.get("evidence_ref_count") or 0),
        "host_run_count": int(report.metrics.get("host_run_count") or 0),
        "completed_host_run_count": int(report.metrics.get("completed_host_run_count") or 0),
        "top_findings": tuple(top_findings),
        # the writer describes each finding *row* in its own words.  It needs
        # a stable key to join on and the platform's own baseline for that row, so
        # a disagreement can be put back to the model instead of being decided by
        # whichever table happened to be consulted first.
        "findings": tuple(_report_writer_findings(by_id)),
        # Report/ledger consistency (ledger R10): the narrative must be able to
        # say "these two counts disagree and here is why" instead of presenting a
        # confirmed total that the ledger cannot back.
        "confirmed_rows_vs_ledger": {
            "confirmed_row_count": int(report.metrics.get("report_ledger_confirmed_row_count") or 0),
            "ledger_accepted_finding_count": int(
                report.metrics.get("ledger_accepted_finding_claim_count") or 0
            ),
            "unmatched_row_count": int(report.metrics.get("report_ledger_unmatched_row_count") or 0),
            "ledger_only_claim_count": int(
                report.metrics.get("report_ledger_ledger_only_claim_count") or 0
            ),
            "consistent": bool(report.metrics.get("report_ledger_consistent")),
            "guidance": (
                "全体一致时可直接引用确认数；不一致时必须说明差异来源（历史行未经台账判定 / 台账确认被观测过滤），"
                "不得只写确认总数。"
                if str(report.metrics.get("report_ledger_consistent")) 
                else "不一致：正文必须指出确认行的证据来源与台账的差异，不得暗示两者一致。"
            ),
        },
    }

def _runtime_entities_from_report_metadata(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """G14/G36: extract candidate entities from worker observations."""

    entities: list[dict[str, Any]] = []
    observations = metadata.get("service_observations")
    if isinstance(observations, list):
        for observation in observations:
            if not isinstance(observation, dict):
                continue
            name = str(
                observation.get("product")
                or observation.get("service")
                or observation.get("name")
                or ""
            ).strip()
            if not name:
                continue
            entity_type = "service" if observation.get("service") else "product"
            entities.append(
                {
                    "entity_type": entity_type,
                    "name": name,
                    "version": str(observation.get("version") or ""),
                    "metadata": {
                        key: observation.get(key)
                        for key in ("port", "host", "protocol", "transport")
                        if observation.get(key) is not None
                    },
                }
            )
    assessment = metadata.get("web_assessment_candidate")
    if isinstance(assessment, dict):
        technologies = assessment.get("technologies")
        if isinstance(technologies, list):
            for technology in technologies:
                if not isinstance(technology, dict):
                    continue
                name = str(technology.get("name") or "").strip()
                if name:
                    entities.append(
                        {
                            "entity_type": "technology",
                            "name": name,
                            "version": str(technology.get("version") or ""),
                            "metadata": {},
                        }
                    )
    return entities[:24]

def _validate_worker_lease(
    task: Any,
    *,
    lease_id: str,
    metadata: dict[str, Any],
) -> None:
    """Enforce the lease contract for worker writes (reports and turns).

    A worker write must carry the exact lease it claimed AND that lease
    must still be active.  A released/expired lease (watchdog reclaim,
    operator cancel, reap) makes any late write a 409 conflict, so a
    superseded attempt can never contaminate the task history or drive
    graph continuation.  Control-plane internal finalizers explicitly
    mark themselves internal so they are not rejected when they finalize
    tasks that never went through a claim.
    """

    if bool(metadata.get("internal_control_plane_report")):
        return
    if task.lease is not None:
        if task.lease.status != "active":
            raise StarletteHTTPException(
                status_code=409,
                detail=(
                    f"task {task.task_id} lease {task.lease.lease_id} is "
                    f"{task.lease.status}, not active; late writes are rejected"
                ),
            )
        if not lease_id or lease_id != task.lease.lease_id:
            raise StarletteHTTPException(
                status_code=409,
                detail=(
                    f"task {task.task_id} lease mismatch: write lease "
                    f"{lease_id or '<empty>'} does not match active lease {task.lease.lease_id}"
                ),
            )
    elif lease_id:
        raise StarletteHTTPException(
            status_code=409,
            detail=f"task {task.task_id} has no active lease but a lease id was supplied",
        )

def _agent_inbox_text(
    graph: AgentGraphSnapshot,
    target_agent_id: str,
    message_id: str,
    from_agent_id: str,
    message_type: str,
    content: str,
) -> str:
    sender = next(
        (item.name for item in graph.agents if item.agent_id == from_agent_id),
        from_agent_id,
    )
    return (
        f"[Message {message_id} | from {sender} ({from_agent_id}) | "
        f"type={message_type}]\n{content}"
    )

def _mission_report_scope_path() -> Path:
    return Path("runtime/state/mission-report-scopes.json")

def _zh_report_stage_label(node: str) -> str:
    value = str(node or "").strip()
    mapping = {
        "asm": "Web 资产情报",
        "web_asset_intelligence": "Web 资产情报",
        "web": "Web 资产情报",
        "host": "Host 渗透测试",
        "host_pentest": "Host 渗透测试",
        "host_stage_start": "Host 阶段启动",
        "host_stage_review": "Host 证据复核",
        "host_stage_tool_loop": "Host 工具循环",
        "host_run_start": "Host 运行启动",
        "host_run_complete": "Host 运行完成",
        "host_session_start": "Host 会话启动",
        "host_session_complete": "Host 会话完成",
        "host_agent_turn": "Host 决策回合",
        "host_tool_batch": "Host 工具批次",
        "report_writer": "报告生成",
        "report": "报告生成",
    }
    if value in mapping:
        return mapping[value]
    lowered = value.lower().replace("_", " ").replace("-", " ")
    return lowered[:1].upper() + lowered[1:] if lowered else "未知阶段"

def _report_context_readable(context: dict[str, Any]) -> dict[str, Any]:
    context = context if isinstance(context, dict) else {}
    snapshot = context.get("host_report_snapshot") or {}
    counts = snapshot.get("counts") if isinstance(snapshot, dict) else {}
    closing = context.get("obligation_close") or {}
    summary = closing.get("summary") if isinstance(closing, dict) else {}
    return {
        "目标": str(snapshot.get("host_run_id") or ""),
        "确认发现数": int((counts or {}).get("confirmed_finding_count") or 0),
        "覆盖债务数": int((counts or {}).get("coverage_debt_count") or 0),
        "机制假设数": int((counts or {}).get("mechanism_hypothesis_count") or 0),
        "证明尝试数": int((counts or {}).get("proof_attempt_count") or 0),
        "证据数": int((counts or {}).get("evidence_count") or 0),
        "义务总数": int((summary or {}).get("obligation_total") or 0),
        "未结义务数": int((summary or {}).get("open_obligation_count") or 0),
        "收口就绪": bool(closing.get("ready")) if isinstance(closing, dict) else False,
    }
def _report_with_full_markdown(report: EngagementReportResponse, markdown: str) -> EngagementReportResponse:
    # The document's title and executive summary are platform facts: they come
    # from the scope snapshot, not from prose.  This function used to *derive*
    # them by scanning the writer's markdown, and the scan was neither
    # fence-aware nor "first heading wins" -- so the last `# ` line anywhere in
    # the body won.  On engagement eng_accept_20260917_dvwa_full_r22 the body
    # carries a fenced bash block whose comment lines start with `# `, and the
    # persisted deliverable ended up titled
    # "响应头可见：Server: Apache/2.4.25 (Debian)…" with an executive summary of
    # the literal string "## 执行摘要".  Both are operator-visible and both are
    # exported.  The writer supplies the body; the platform supplies the facts.
    return report.model_copy(
        update={
            # The structured rows stay part of the frozen revision.  Dropping
            # them (the previous behaviour) left every persisted report with
            # markdown only, so anything that reads rows -- the findings CSV,
            # the observation module, an export -- saw an empty report as soon
            # as a draft existed.  That is exactly the "CSV has only a header"
            # defect the operator hit.
            "narrative": "",
            "markdown": markdown,
            "markdown_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        }
    )


def _deterministic_report_markdown(
    report: EngagementReportResponse,
) -> str:
    """Render a complete fact-only fallback from the structured report."""

    try:
        markdown = _markdown_report(report)
    except Exception as exc:  # noqa: BLE001 - fallback must never hide the primary failure
        print(
            f"[report-writer] deterministic fallback render failed: "
            f"{type(exc).__name__}: {exc}",
            flush=True,
        )
        return ""
    return _sanitize_report_internal_identifiers(str(markdown or "").strip())

def _json_dumps_readable(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=1, default=str)

def _parse_int_query_value(
    values: list[str] | None,
    *,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    if not values:
        return default
    try:
        value = int(values[0])
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, value))

def _runtime_worker_pool_recovery_recommendations(
    *,
    snapshot: AgentRuntimeSnapshot,
    stale_runner_count: int,
    policy: AgentRuntimeWorkerPoolPolicy,
) -> tuple[str, ...]:
    recommendations: list[str] = []
    expired_tasks = tuple(task for task in snapshot.tasks if task.lease is not None and task.lease.status == "expired")
    if expired_tasks:
        recommendations.append(
            f"回收 {len(expired_tasks)} 个过期运行租约，并在任务会话里选择重试、继续或分叉。"
        )
    if stale_runner_count:
        recommendations.append(
            f"{stale_runner_count} 个后台执行器心跳已过期；重启守护进程或切换为 Web 手动触发。"
        )
    if policy.enabled and policy.paused:
        recommendations.append("工作池已暂停；确认当前任务后从会话驾驶舱继续。")
    blocked_or_deferred = tuple(
        task
        for task in snapshot.tasks
        if task.status in {"blocked", "deferred", "failed"}
        and not _task_is_projection_only(task)
    )
    if blocked_or_deferred:
        recommendations.append(
            f"{len(blocked_or_deferred)} 个任务需要查看阻塞项、证据与修复动作后恢复。"
        )
    return tuple(recommendations[:4])

def _runtime_session_by_id(snapshot: AgentRuntimeSnapshot, session_id: str) -> AgentRuntimeSession:
    session = next((item for item in snapshot.sessions if item.session_id == session_id), None)
    if session is None:
        raise ContractViolation(f"unknown agent runtime session {session_id}")
    return session

def _runtime_session_tasks(
    snapshot: AgentRuntimeSnapshot,
    session: AgentRuntimeSession,
    *,
    include_child_tasks: bool = True,
) -> tuple[AgentRuntimeTask, ...]:
    tasks = tuple(task for task in snapshot.tasks if task.session_id == session.session_id)
    if not include_child_tasks:
        tasks = tuple(task for task in tasks if task.task_id == session.root_task_id)
    if not tasks:
        raise ContractViolation(f"runtime session {session.session_id} has no tasks")
    return tasks

def _runtime_session_focus_task(
    tasks: tuple[AgentRuntimeTask, ...],
    *,
    root_task_id: str = "",
    requested_task_id: str = "",
) -> AgentRuntimeTask:
    product_tasks = tuple(
        task
        for task in tasks
        if str(task.metadata.get("source") or "") != "derived_projection"
        and not bool(task.metadata.get("internal_worker"))
    )
    focus_tasks = product_tasks or tasks

    def latest_successor(task_id: str) -> AgentRuntimeTask | None:
        successors = [item for item in focus_tasks if item.source_task_id == task_id]
        if not successors:
            return None
        return sorted(
            successors,
            key=lambda item: (item.attempt, item.updated_at, item.task_id),
            reverse=True,
        )[0]

    active = [
        task
        for task in focus_tasks
        if task.lease is not None
        and task.lease.status == "active"
        and task.status in {"leased", "running"}
    ]
    if active:
        return sorted(active, key=lambda task: (task.updated_at, task.priority, task.task_id), reverse=True)[0]

    requested = requested_task_id.strip()
    if requested:
        task = next((item for item in focus_tasks if item.task_id == requested), None)
        if task is None:
            task = next((item for item in tasks if item.task_id == requested), None)
        if task is None:
            raise ContractViolation(f"task {requested} is not part of the selected runtime session")
        if str(task.metadata.get("source") or "") == "derived_projection":
            requested = ""
        else:
            return latest_successor(task.task_id) or task
    actionable = [
        task
        for task in focus_tasks
        if task.status in {"ready", "running", "waiting_user", "blocked"} and not task.blockers
    ]
    if actionable:
        return sorted(
            actionable,
            key=lambda task: (
                0 if task.status == "running" else 1,
                -task.priority,
                -task.updated_at.timestamp(),
                task.task_id,
            ),
        )[0]
    root = next((item for item in focus_tasks if item.task_id == root_task_id), None)
    if root is not None:
        return latest_successor(root.task_id) or root
    superseded_task_ids = {task.source_task_id for task in focus_tasks if task.source_task_id}
    status_order = {
        "running": 0,
        "waiting_user": 1,
        "blocked": 2,
        "deferred": 3,
        "failed": 4,
        "ready": 5,
        "planned": 6,
        "completed": 7,
        "cancelled": 8,
    }
    return sorted(
        focus_tasks,
        key=lambda task: (
            task.task_id in superseded_task_ids,
            status_order.get(task.status, 50),
            -task.priority,
            -task.updated_at.timestamp(),
            task.task_id,
        ),
    )[0]

def _runtime_session_focus_view(task: AgentRuntimeTask) -> Literal["execute", "review", "recover", "complete"]:
    if task.status in {"completed", "cancelled"}:
        return "complete"
    if task.status == "failed":
        return "recover"
    if task.status in {"waiting_user", "blocked", "deferred"} or task.blockers:
        return "review"
    return "execute"

def _runtime_session_target_feedback_task_id(
    feedback: dict[str, Any],
    tasks: tuple[AgentRuntimeTask, ...],
) -> str:
    node_id = str(feedback.get("node_id") or "").strip()
    if not node_id:
        return ""
    for task in tasks:
        if str(task.metadata.get("target_phase") or task.phase or "").strip() == node_id:
            return task.task_id
    return ""

def _runtime_session_action_candidates(
    events: tuple[AgentEvent, ...],
    *,
    session: AgentRuntimeSession,
    tasks: tuple[AgentRuntimeTask, ...],
    limit: int,
) -> tuple[AgentActionCandidate, ...]:
    task_ids = {task.task_id for task in tasks}
    task_plan_ids = {f"runtime-task:{task_id}" for task_id in task_ids}
    conversation_id = session.conversation_id or session.session_id
    session_actions: list[AgentActionCandidate] = []
    for candidate in collect_agent_action_candidates(events):
        # Product lineage is authoritative. A Host fork intentionally
        # shares source_run_id with its parent, so run-only matching would
        # leak the parent's Human Gate into the new Conversation.
        if candidate.mission_id and session.mission_id and candidate.mission_id != session.mission_id:
            continue
        if candidate.conversation_id:
            if candidate.conversation_id != conversation_id:
                continue
            if candidate.graph_run_id and session.graph_run_id and candidate.graph_run_id != session.graph_run_id:
                continue
            session_actions.append(candidate)
            continue
        if candidate.graph_run_id:
            if candidate.graph_run_id == session.graph_run_id:
                session_actions.append(candidate)
            continue
        # Only legacy/system candidates without Conversation or Graph
        # identity may fall back to internal task/run correlation.
        if candidate.source_plan_id in task_plan_ids:
            session_actions.append(candidate)
            continue
        if session.host_run_id and candidate.source_run_id == session.host_run_id:
            session_actions.append(candidate)
            continue
        profile_task_id = str(candidate.suggested_profile_updates.get("runtime.task_id") or "")
        if profile_task_id in task_ids:
            session_actions.append(candidate)
    return tuple(session_actions[:limit])

def _runtime_session_evidence_ids(
    session: AgentRuntimeSession,
    tasks: tuple[AgentRuntimeTask, ...],
    latest_turn: AgentToolLoopTurnRecord | None,
) -> set[str]:
    evidence_ids = set(session.evidence_refs)
    for task in tasks:
        evidence_ids.update(task.evidence_refs)
    if latest_turn is not None:
        evidence_ids.update(latest_turn.evidence_ref_ids)
    return evidence_ids

def _runtime_session_worker_pool_summary(
    status: AgentRuntimeWorkerPoolStatusResponse,
) -> AgentRuntimeSessionCockpitWorkerPoolSummary:
    latest_job = status.latest_job
    return AgentRuntimeSessionCockpitWorkerPoolSummary(
        desired_state=status.desired_state,
        active_lease_count=status.active_lease_count,
        expired_lease_count=status.expired_lease_count,
        stale_runner_count=status.stale_runner_count,
        open_task_count=status.open_task_count,
        blocker_count=status.blocker_count,
        latest_job_id=latest_job.job_id if latest_job is not None else "",
        latest_job_type=latest_job.job_type if latest_job is not None else "",
        latest_job_stop_reason=latest_job.stop_reason if latest_job is not None else "",
        latest_decision_severity=status.latest_decision.severity,
        latest_decision_summary=status.latest_decision.summary,
        next_action=status.next_action,
        recovery_recommendations=status.recovery_recommendations,
    )

def _runtime_session_navigation_targets(
    engagement_id: str,
    *,
    session: AgentRuntimeSession,
    focus_task: AgentRuntimeTask,
    actions: tuple[AgentActionCandidate, ...],
    evidence_count: int,
    report_id: str,
) -> tuple[AgentRuntimeSessionCockpitNavigationTarget, ...]:
    task_path = f"/engagements/{engagement_id}/agent-runtime/tasks/{focus_task.task_id}"
    return (
        AgentRuntimeSessionCockpitNavigationTarget(
            target_id="focus_task",
            label="Focus task",
            panel="runtime",
            endpoint=task_path,
            reason="Inspect status, blockers, lease, context fingerprint and retry options for the current task.",
        ),
        AgentRuntimeSessionCockpitNavigationTarget(
            target_id="tool_loop",
            label="Tool-loop ledger",
            panel="tool_loop",
            endpoint=f"{task_path}/tool-loop?limit=50",
            reason="Review compressed tool observations, reflection requests and Evidence Judge requirements.",
        ),
        AgentRuntimeSessionCockpitNavigationTarget(
            target_id="action_queue",
            label="Action Queue",
            panel="actions",
            endpoint=f"/engagements/{engagement_id}/agent-actions",
            enabled=bool(actions),
            reason="Resolve user gates, recovery actions, safe retries and evidence-gap repair tasks.",
        ),
        AgentRuntimeSessionCockpitNavigationTarget(
            target_id="evidence",
            label="Evidence Explorer",
            panel="evidence",
            endpoint=f"/engagements/{engagement_id}/evidence",
            enabled=evidence_count > 0,
            reason="Open target-bound evidence refs before upgrading claims or preparing reports.",
        ),
        AgentRuntimeSessionCockpitNavigationTarget(
            target_id="knowledge",
            label="Knowledge",
            panel="knowledge",
            endpoint="/knowledge/catalog",
            reason="Manage imported/cited Knowledge sources used by this long-running Agent session.",
        ),
        AgentRuntimeSessionCockpitNavigationTarget(
            target_id="skills",
            label="Skills",
            panel="skills",
            endpoint="/skills",
            reason="Review approved Skills and drafts available to future Agent runs.",
        ),
        AgentRuntimeSessionCockpitNavigationTarget(
            target_id="report",
            label="Unified report",
            panel="report",
            endpoint=f"/engagements/{engagement_id}/report",
            enabled=bool(report_id),
            reason="Open the current report projection for audit trail, findings and next actions.",
        ),
        AgentRuntimeSessionCockpitNavigationTarget(
            target_id="session_branch",
            label="Branch / checkpoint",
            panel="recovery",
            endpoint=f"/engagements/{engagement_id}/agent-runtime/sessions/{session.session_id}",
            reason="Pause, continue, fork or resume this Agent conversation without losing context.",
        ),
    )

def _runtime_session_cockpit_operations(
    engagement_id: str,
    *,
    session: AgentRuntimeSession,
    tasks: tuple[AgentRuntimeTask, ...],
    focus_task: AgentRuntimeTask,
    worker_pool_status: AgentRuntimeWorkerPoolStatusResponse,
    action_candidates: tuple[AgentActionCandidate, ...],
    graph_run: AgentGraphRunRecord | None,
) -> tuple[AgentRuntimeSessionCockpitOperation, ...]:
    session_path = f"/engagements/{engagement_id}/agent-runtime/sessions/{session.session_id}"
    task_path = f"/engagements/{engagement_id}/agent-runtime/tasks/{focus_task.task_id}"
    terminal = focus_task.status in {"completed", "cancelled"}
    actionable = focus_task.status in {"waiting_user", "blocked", "deferred", "failed", "cancelled"}
    session_complete = session.status in {"completed", "failed"}
    has_live_execution = any(
        task.lease is not None
        and task.lease.status == "active"
        and task.status in {"leased", "running"}
        for task in tasks
    )
    is_host_target_session = bool(
        focus_task.metadata.get("host_target_loop")
        and focus_task.host_run_id
    )
    return (
        AgentRuntimeSessionCockpitOperation(
            operation_id="refresh_cockpit",
            label="Refresh cockpit",
            method="GET",
            endpoint=f"{session_path}/cockpit?task_id={focus_task.task_id}",
            tone="neutral",
            reason="Reload the session aggregate without mutating runtime state.",
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="load_agent_envelope",
            label="Load Agent envelope",
            method="GET",
            endpoint=f"{task_path}/execution-envelope?actor_id=web_console",
            task_id=focus_task.task_id,
            tone="primary",
            reason="Inspect the LLM execution package, context sections, tool intents and evidence requirements.",
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="load_tool_loop",
            label="Load tool-loop",
            method="GET",
            endpoint=f"{task_path}/tool-loop?limit=50",
            task_id=focus_task.task_id,
            tone="neutral",
            reason="Review the append-only LLM/tool observation ledger for the focus task.",
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="pause_session",
            label="Pause session",
            endpoint=f"{session_path}:pause",
            enabled=not session_complete and session.status != "paused",
            tone="warn",
            reason="Cooperatively pause open tasks in this long-running Agent session.",
            request_template={
                "actor_id": "operator",
                "reason": "operator_paused_runtime_session",
                "include_child_tasks": True,
                "worker_pool_control": "pause",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="continue_session",
            label="Continue session",
            endpoint=f"{session_path}:continue",
            enabled=(
                not session_complete
                and not has_live_execution
                and (session.status == "paused" or focus_task.status in {"waiting_user", "blocked", "deferred"})
            ),
            tone="primary",
            reason="Return paused or waiting tasks to the runnable queue.",
            request_template={
                "actor_id": "operator",
                "reason": "operator_continued_runtime_session",
                "include_child_tasks": True,
                "worker_pool_control": "resume",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="fork_session",
            label="Fork from focus task",
            endpoint=f"/conversations/{session.conversation_id or session.session_id}:fork",
            enabled=bool(
                is_host_target_session
                or (
                    graph_run is not None
                    and graph_run.backend == "langgraph"
                    and graph_run.checkpoint_durable
                    and graph_run.checkpoint_id
                )
            ),
            tone="neutral",
            task_id=focus_task.task_id,
            reason=(
                "Clone this Host target session from its durable target state "
                "into an independent run and conversation."
                if is_host_target_session
                else "Create an independent Conversation and LangGraph thread from a durable checkpoint."
            ),
            request_template={
                "actor_id": "operator",
                "reason": "operator_forked_runtime_session",
                "include_child_tasks": True,
                "source_task_id": focus_task.task_id,
                "worker_pool_control": "unchanged",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="cancel_focus_task",
            label="Cancel focus task",
            endpoint=f"{task_path}:cancel",
            enabled=not terminal,
            tone="danger",
            task_id=focus_task.task_id,
            reason="Stop this task without mutating sibling tasks in the same session.",
            request_template={
                "actor_id": "operator",
                "reason": "operator_cancelled_focus_task",
                "metadata": {"controlled_from": "session_cockpit"},
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="retry_focus_task",
            label="Retry / resume focus",
            endpoint=f"{task_path}:retry",
            enabled=actionable,
            tone="primary" if actionable else "neutral",
            task_id=focus_task.task_id,
            reason="Create a retry/resume task after reviewing failure attribution and evidence gaps.",
            request_template={
                "actor_id": "operator",
                "branch_mode": "retry" if focus_task.status == "failed" else "resume",
                "status": "ready",
                "reason": "operator_retried_focus_task",
                "metadata": {"controlled_from": "session_cockpit"},
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="resume_worker_pool",
            label="Resume maintenance workers",
            method="PUT",
            endpoint=f"/engagements/{engagement_id}/agent-runtime/worker-pool",
            enabled=worker_pool_status.desired_state != "running",
            tone="primary",
            reason="Enable the advanced maintenance worker policy for explicitly selected runtime tasks.",
            request_template={
                "actor_id": "operator",
                "enabled": True,
                "paused": False,
                "reason": "operator_resumed_worker_pool",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="tick_worker_pool",
            label="Tick maintenance workers",
            endpoint=f"/engagements/{engagement_id}/agent-runtime/worker-pool:tick",
            enabled=worker_pool_status.desired_state in {"running", "paused"},
            tone="primary" if worker_pool_status.desired_state == "running" else "warn",
            reason="Run one bounded worker-pool iteration and refresh the cockpit.",
            request_template={
                "actor_id": "worker_pool",
                "force": worker_pool_status.desired_state == "paused",
                "reason": "operator_ticked_worker_pool",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="review_action_queue",
            label="Review Action Queue",
            method="GET",
            endpoint=f"/engagements/{engagement_id}/agent-actions",
            enabled=bool(action_candidates),
            tone="warn" if action_candidates else "neutral",
            action_id=action_candidates[0].action_id if action_candidates else "",
            reason="Review pending human decisions, retries, failures or evidence-gap recovery actions.",
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="open_report",
            label="Open report",
            method="GET",
            endpoint=f"/engagements/{engagement_id}/report",
            enabled=True,
            tone="neutral",
            reason="Open the unified evidence/report view for the current engagement.",
        ),
    )

def _runtime_session_cockpit_warnings(
    *,
    snapshot: AgentRuntimeSnapshot,
    session: AgentRuntimeSession,
    focus_task: AgentRuntimeTask,
    latest_turn: AgentToolLoopTurnRecord | None,
    worker_pool_status: AgentRuntimeWorkerPoolStatusResponse,
    runners: tuple[AgentRuntimeWorkerPoolRunnerRecord, ...],
    action_candidates: tuple[AgentActionCandidate, ...],
    graph_run: AgentGraphRunRecord | None,
) -> tuple[str, ...]:
    warnings: list[str] = []
    if session.status == "paused":
        warnings.append("Session is paused; continue it before expecting background workers to claim new tasks.")
    if focus_task.blockers:
        warnings.append(f"Focus task has {len(focus_task.blockers)} blocker(s); review failure attribution before retrying.")
    if latest_turn is not None and latest_turn.reflection_required:
        warnings.append("Latest tool-loop turn requested reflection; inspect repair actions before continuing.")
    if latest_turn is not None and latest_turn.judge_required:
        warnings.append("Latest tool-loop turn requested Evidence Judge review before upgrading claims.")
    active_embedded_lease = bool(
        focus_task.lease is not None
        and str(getattr(focus_task.lease, "status", "") or "") == "active"
    )
    if (
        worker_pool_status.desired_state == "running"
        and not any(runner.online for runner in runners)
        and not active_embedded_lease
        and session.status not in {"completed", "failed", "cancelled", "budget_exhausted"}
    ):
        warnings.append("Worker Pool is running but no online runner heartbeat is visible.")
    if any(action.status is AgentActionCandidateStatus.AWAITING_USER for action in action_candidates):
        warnings.append("Action Queue has user decisions pending for this session.")
    if snapshot.context_window.overflow_state != "ok":
        warnings.append(f"Runtime context window is {snapshot.context_window.overflow_state}; load deferred resources on demand.")
    task_metadata = getattr(focus_task, "metadata", {}) or {}
    host_target_checkpoint_durable = bool(
        isinstance(task_metadata, dict)
        and task_metadata.get("host_target_loop")
        and task_metadata.get("host_target_checkpoint_event_id")
    )
    if graph_run is None and not host_target_checkpoint_durable:
        warnings.append("No LangGraph run is attached to this Conversation; pause, resume and fork guarantees are unavailable.")
    elif graph_run.backend in {"dependency_missing", "failed"}:
        warnings.append(
            "The production LangGraph runtime is unavailable. Install and configure the SQLite or PostgreSQL "
            "LangGraph checkpointer before running or forking this Conversation."
        )
    elif (
        not host_target_checkpoint_durable
        and (not graph_run.checkpoint_durable or not graph_run.checkpoint_id)
    ):
        warnings.append(
            "This Conversation has no durable LangGraph checkpoint yet; Fork remains disabled until the Graph "
            "persists a checkpoint."
        )
    return tuple(warnings)

def _runtime_session_cockpit_next_action(
    *,
    session: AgentRuntimeSession,
    focus_task: AgentRuntimeTask,
    latest_turn: AgentToolLoopTurnRecord | None,
    worker_pool_status: AgentRuntimeWorkerPoolStatusResponse,
    action_candidates: tuple[AgentActionCandidate, ...],
) -> str:
    """What the cockpit tells the operator to do next, as a code the console phrases.

    This helper used to compose the sentence itself, and one of its branches pasted the model's
    own action text after "Review Action Queue item <id>:".  The console cannot tell a platform
    sentence from the model's words in this field, so it guessed; the platform publishes codes
    now, and the model's words stay where they belong -- on the action item the phrase points at.
    """

    if session.status == "paused":
        return "continue_or_fork_paused_session"
    awaiting = next(
        (action for action in action_candidates if action.status is AgentActionCandidateStatus.AWAITING_USER),
        None,
    )
    if awaiting is not None:
        return f"review_pending_action:{awaiting.action_id}"
    if latest_turn is not None and latest_turn.next_action:
        return latest_turn.next_action
    if focus_task.next_action:
        return focus_task.next_action
    if focus_task.status in {"ready", "planned"}:
        return "tick_pool_after_materialize"
    if focus_task.status == "running":
        return "inspect_leases_and_heartbeat"
    return worker_pool_status.next_action

def _compact_conversation_memory_for_prompt(memory: Any) -> list[dict[str, Any]]:
    if memory is None:
        return []
    retained = getattr(memory, "retained_items", ()) or ()
    rows: list[dict[str, Any]] = []
    for item in retained[:12]:
        rows.append(
            {
                "memory_id": str(getattr(item, "memory_id", "") or ""),
                "channel": str(getattr(item, "channel", "") or ""),
                "priority": str(getattr(item, "priority", "") or ""),
                "summary": _compact_event_text(str(getattr(item, "summary", "") or ""), 500),
                "tags": list(getattr(item, "tags", ()) or ())[:6],
                "refs": list(getattr(item, "refs", ()) or ())[:8],
            }
        )
    return rows


def _target_tool_loop_worker_report_projection(
    task: AgentRuntimeTask,
    request: AgentToolLoopTurnRequest,
    progress: dict[str, Any],
    derived_refs: dict[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    """Project one model turn into the generic worker-report contract.

    Host semantic validation belongs to the persistent target loop and Judge,
    not to a compatibility projector keyed on retired Host-stage node names.
    """

    del task, progress, derived_refs
    return {
        "status": request.status,
        "summary": (
            request.summary
            or request.thought_summary
            or request.chosen_action
            or f"Recorded Agent tool-loop turn {request.turn_index}."
        ),
        "next_action": request.next_action,
        "blockers": _dedupe_preserve_order(
            (
                *_strings_from_any(request.failure_attribution.get("blockers")),
                *(request.repair_actions if request.status in {"blocked", "failed"} else ()),
            )
        ),
        "metadata": {},
    }


def _compact_mapping_for_event(value: dict[str, Any], *, limit: int, chars: int) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for index, (key, item) in enumerate((value or {}).items()):
        if index >= limit:
            result["..."] = f"{len(value) - limit} more key(s)"
            break
        if isinstance(item, dict):
            result[str(key)] = _compact_mapping_for_event(item, limit=max(4, limit // 2), chars=chars)
        elif isinstance(item, list):
            result[str(key)] = [_compact_event_text(child, chars) for child in item[:8]]
        else:
            result[str(key)] = _compact_event_text(item, chars) if isinstance(item, str) else item
    return result

def _runtime_task_context_plan_summary(context: AgentContextResponse) -> dict[str, Any]:
    plan = context.context_plan
    tool_preflight = plan.tool_preflight
    return {
        "schema_version": plan.schema_version,
        "agent_role": plan.agent_role,
        "current_phase": plan.current_phase,
        "objective": plan.objective,
        "query_focus": list(plan.query_focus[:12]),
        "retrieval_lanes": [
            {
                "lane": lane.lane,
                "status": lane.status,
                "selected_refs": list(lane.selected_refs[:6]),
                "next_action": lane.next_action,
            }
            for lane in plan.retrieval_lanes[:6]
        ],
        "tool_preflight": {
            "bootstrap_tool_count": len(tool_preflight.bootstrap_tool_ids),
            "native_callable_tool_count": len(tool_preflight.native_callable_tool_ids),
            "external_mcp_tool_count": len(tool_preflight.external_mcp_tool_ids),
            "bootstrap_tool_ids": list(tool_preflight.bootstrap_tool_ids[:12]),
            "native_callable_tool_ids": list(tool_preflight.native_callable_tool_ids[:24]),
            "external_mcp_tool_ids": list(tool_preflight.external_mcp_tool_ids[:12]),
            "missing_required_tool_ids": list(tool_preflight.missing_required_tool_ids),
            "gated_tool_ids": list(tool_preflight.gated_tool_ids),
        },
        "llm_contract": {
            "model_route": plan.llm_contract.model_route,
            "must_do": list(plan.llm_contract.must_do[:4]),
            "must_not_do": list(plan.llm_contract.must_not_do[:4]),
            "tool_call_policy": plan.llm_contract.tool_call_policy,
        },
        "warnings": list(plan.warnings[:8]),
        "recommended_actions": list(plan.recommended_actions[:8]),
    }

def _runtime_assembly_citation_ref(value: Any) -> str:
    if not isinstance(value, dict):
        return ""
    for key in ("source_id", "url", "title", "chunk_id"):
        raw = value.get(key)
        if raw:
            return _compact_event_text(raw, 180)
    return ""

def _context_plan_lane(context: AgentContextResponse, lane_name: str) -> dict[str, Any]:
    for lane in context.context_plan.retrieval_lanes:
        if lane.lane == lane_name:
            return lane.model_dump(mode="json")
    return {}

def _runtime_service_failure_attribution(execution: AgentRuntimeDispatchExecution) -> dict[str, Any]:
    metadata = execution.metadata if isinstance(execution.metadata, dict) else {}
    category = str(metadata.get("failure_category") or "")
    blockers = tuple(_strings_from_any(execution.blockers))
    if not category and execution.status in {"blocked", "failed", "deferred", "waiting_user"}:
        joined = " ".join(blockers).lower()
        if "scope" in joined or "drift" in joined:
            category = "scope_policy"
        elif "quota" in joined or "budget" in joined:
            category = "quota_capacity"
        elif "tool" in joined or "missing" in joined or "dependency" in joined:
            category = "local_environment"
        elif "evidence" in joined:
            category = "evidence_insufficient"
        elif execution.status == "waiting_user":
            category = "operator_gate"
        else:
            category = "runtime_retry"
    if not category and execution.status in {"completed", "running"}:
        return {}
    return {
        "category": category or "runtime_retry",
        "status": execution.status,
        "blockers": list(blockers),
        "worker_report_summary": execution.summary,
    }

#: The level a reference states, as the prefix the platform wrote on it.  The refs a
#: distiller task carries were produced by the proof loop with one of these prefixes, so
#: the level is a fact in the data.
_REF_SUCCESS_LEVELS: tuple[tuple[str, str], ...] = (
    ("l5_impact", "l5_impact"),
    ("l4_control", "l4_control"),
    ("command_primitive", "command_primitive"),
    ("l3_candidate", "l3_candidate"),
    ("stage1_candidate", "stage1_candidate"),
)


def _skill_distiller_success_level(
    task: AgentRuntimeTask,
) -> Literal["stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"]:
    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    requested = str(metadata.get("success_level") or "").strip()
    if requested in {"stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"}:
        return requested  # type: ignore[return-value]
    # The level comes from the references this task was handed, not from the words in its
    # title or objective.  Matching prose decided the level before: an objective that
    # merely said "session" or "control" -- ordinary English in a description of almost
    # any web test -- filed the distilled skill at the command-primitive level.  A ref
    # carries the level as the prefix the platform wrote on it, so it is read, not guessed.
    refs = [str(item).strip().lower() for item in metadata.get("input_evidence_refs", ()) if str(item).strip()]
    for prefix, level in _REF_SUCCESS_LEVELS:
        if any(ref == prefix or ref.startswith(f"{prefix}:") for ref in refs):
            return level  # type: ignore[return-value]
    return "l3_candidate"

def _host_start_mode_warning(record: HostRunRecord) -> dict[str, str]:
    """Return a warning when Stage 1 handed off channels that safe_mode cannot validate."""

    unvalidated = tuple(finding for finding in record.handoff.hypotheses if finding.channel_type or finding.url)
    if not unvalidated or str(record.handoff.risk_mode.value) != "safe_mode":
        return {}
    return {
        "risk_mode_warning": (
            f"{len(unvalidated)} handed-off Web attack channel(s) require manual_review (or open_mode) before "
            "sqlmap/nuclei/Burp can validate them; safe_mode only allows observation-level checks. Switch the "
            "engagement or Host run risk mode before approving, or approve now and validate in a later "
            "manual_review run."
        )
    }




def _host_target_root_runtime_task(snapshot: AgentRuntimeSnapshot, run_id: str) -> AgentRuntimeTask | None:
    target_candidates = [
        task
        for task in snapshot.tasks
        if task.host_run_id == run_id
        and task.worker_kind == "host_pentest"
        and bool(task.metadata.get("host_target_loop"))
        and str(task.metadata.get("source") or "") != "derived_projection"
    ]
    if target_candidates:
        return sorted(
            target_candidates,
            key=lambda task: (-task.priority, task.created_at, task.task_id),
        )[0]
    candidates = [
        task
        for task in snapshot.tasks
        if task.host_run_id == run_id
        and task.worker_kind == "host_pentest"
        and task.metadata.get("source") != "host_stage_langgraph_materializer"
        and str(task.metadata.get("source") or "") != "derived_projection"
    ]
    if not candidates:
        return None
    return sorted(candidates, key=lambda task: (-task.priority, task.created_at, task.task_id))[0]




def _ledger_has_accepted_deep_claim(engagement_id: str, *, runtime: Any) -> bool:
    """True when the judgement ledger holds an accepted claim at Command-Primitive
    depth or deeper.

    Design review 01 §4.2: routing to the high-risk gate follows *accepted
    evidence*, not a model-declared reference, so the coordinator asks the
    ledger instead of trusting ``command_primitive_refs``.
    """

    try:
        from .judgement_ledger import (
            DEPTH_COMMAND,
            DEPTH_ORDER,
            JUDGEMENT_LEDGER_EVENT_TYPE,
            ledger_from_events,
        )
    except Exception:  # noqa: BLE001 - a missing module must not block the gate
        return False
    store = getattr(runtime, "active_store", None) or globals().get("active_store")
    if store is None:
        return False
    # Read the *whole* stream when the store can provide it: a recent-events
    # window silently drops an accepted claim made early in a long run, which
    # would ask the operator for a gate the ledger had already satisfied
    # (self-audit A-6).  The recent-events path stays as a bounded fallback and
    # says so when it truncates.
    events: Any = None
    truncated_window = False
    try:
        events = store.list_events(engagement_id)
    except Exception:  # noqa: BLE001 - fall through to the bounded window
        events = None
    if not events:
        try:
            events = store.list_recent_events(engagement_id, limit=5000)
            truncated_window = len(events) >= 5000
        except Exception:  # noqa: BLE001 - reading the ledger is best effort
            return False
    if truncated_window:
        print(
            f"[gate] ledger event window truncated for {engagement_id}: "
            "only the most recent 5000 events were read",
            flush=True,
        )
    # Progress and worker-report projections can carry a copy of the raw model
    # response. The gate reads only the authoritative turn (or an explicit
    # judgement event), so a projection can never resurrect a downgraded claim.
    authoritative_event_types = {
        JUDGEMENT_LEDGER_EVENT_TYPE,
        "agent_runtime.tool_loop_turn_recorded",
    }
    payloads: tuple[dict[str, Any], ...] = tuple(
        (
            event.model_dump(mode="json")
            if hasattr(event, "model_dump")
            else dict(event)
        )
        for event in events
        if str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, dict) else "")
            or ""
        )
        in authoritative_event_types
    )
    ledger = ledger_from_events(payloads)
    floor = DEPTH_ORDER.get(DEPTH_COMMAND, 0)
    return any(
        record.accepted_finding and DEPTH_ORDER.get(record.depth, 0) >= floor
        for record in ledger.records.values()
    )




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


def _asset_if_approved(engagement_id: str, asset_id: str, *, active_store) -> Asset | None:
    asset = active_store.get_asset(engagement_id, asset_id)
    return asset if asset.status is AssetStatus.APPROVED else None

def _events_not_in(engagement_id: str, event_ids: set[str], *, active_store) -> tuple[AgentEvent, ...]:
    return tuple(event for event in active_store.list_events(engagement_id) if event.event_id not in event_ids)

def _event_ids(engagement_id: str, *, active_store) -> set[str]:
    return {event.event_id for event in active_store.list_events(engagement_id)}


def _report_snapshot_by_id(report_id: str, *, active_store) -> EngagementReportResponse:
    """The stored report a report id names, read with the fields older versions wrote.

    ``ReportSection.group`` was removed as dead -- no producer assigned it -- but snapshots
    written before that carry it, and the model forbids extras, so validating one raised and took
    both the report page's fetch and the draft flow down with it (measured 2026-09-22 on r22/r25:
    ``GET /report`` and ``POST /reports:draft`` both answered 500 with thirteen
    ``sections.N.group`` errors).  Old records are read, never written: the cast below drops the
    field at the boundary instead of re-adding it to the model.
    """

    scanned = 0
    events_seen = 0
    read_by_types_globally = getattr(
        active_store,
        "list_events_by_types_globally",
        None,
    )
    if callable(read_by_types_globally):
        report_events = read_by_types_globally(tuple(REPORT_LIFECYCLE_EVENT_TYPES))
        events_seen = len(report_events)
        payload = lifecycle_report_payload(report_events, report_id)
        if payload is not None:
            return EngagementReportResponse.model_validate(readable_report_payload(payload))
    # In-memory/custom stores without a global typed index still use the
    # generic fallback. Production SQL stores take the typed branch above:
    # scanning every engagement's full event ledger made one persisted report
    # read take ~15 seconds with 100+ historical engagements.
    for engagement in active_store.list_engagements():
        scanned += 1
        events = active_store.list_events(engagement.engagement_id)
        events_seen += len(events)
        payload = lifecycle_report_payload(events, report_id)
        if payload is not None:
            return EngagementReportResponse.model_validate(readable_report_payload(payload))
    # r22 (2026-09-17) raised this from inside report recovery and the message
    # named only the id: no caller, no scope, so root-causing it meant guessing.
    # The next occurrence must identify itself: which function asked, and how
    # much history was searched.
    caller = "unknown"
    try:
        stack = traceback.extract_stack()
        caller = f"{Path(stack[-2].filename).name}:{stack[-2].lineno}:{stack[-2].name}"
    except Exception:  # noqa: BLE001 - diagnostics must never mask the error
        pass
    raise ContractViolation(
        f"unknown persisted report {report_id} "
        f"(asked by {caller}; scanned {scanned} engagement(s), {events_seen} event(s))"
    )


def _inherit_host_mission_context(record: HostRunRecord, *, actor_id: str, active_store) -> tuple[AgentEvent, ...]:
    """Snapshot Stage 1 context attachments into an isolated Host Mission."""

    events = active_store.list_events(record.engagement_id)
    source_mission_id = stage1_mission_id(record.engagement_id)
    source_conversation_id = runtime_conversation_id(record.engagement_id, "supervisor")
    created: list[AgentEvent] = []

    current_skill_refs, current_skill_event = _engagement_skill_selection(
        events,
        mission_id=record.mission_id,
        conversation_id=record.conversation_id,
    )
    if current_skill_event is None:
        source_skill_refs, source_skill_event = _engagement_skill_selection(
            events,
            mission_id=source_mission_id,
            conversation_id=source_conversation_id,
        )
        inherited_skill_refs = tuple(
            dict.fromkeys((*record.handoff.skill_refs, *source_skill_refs, *current_skill_refs))
        )
        # Emit whenever the mission actually carries Skill context: the UI shows
        # "loaded skills" from the Host stage state, and without this event the
        # selection was invisible in the stream (r8 showed three loaded skills
        # and zero `agent_context.skills_selected` events).
        if inherited_skill_refs:
            created.append(
                emit_control_plane_event(active_store,
                    record.engagement_id,
                    event_type="agent_context.skills_selected",
                    actor=actor_id,
                    run_id=record.run_id,
                    mission_id=record.mission_id,
                    conversation_id=record.conversation_id,
                    graph_run_id=record.graph_run_id,
                    payload={
                        "schema_version": "netsec.mission_skill_selection/1",
                        "mission_id": record.mission_id,
                        "conversation_id": record.conversation_id,
                        "skill_refs": list(inherited_skill_refs),
                        "loaded_skill_refs": list(inherited_skill_refs),
                        "inherited_from_mission_id": source_mission_id,
                        "inherited_from_conversation_id": source_conversation_id,
                        "inherited_from_event_id": source_skill_event.event_id if source_skill_event else "",
                        "reason": "Snapshot Skill context when creating the isolated Host Mission.",
                    },
                )
            )

    current_knowledge_refs, current_knowledge_event = _mission_knowledge_selection(
        events,
        mission_id=record.mission_id,
        conversation_id=record.conversation_id,
    )
    if current_knowledge_event is None:
        source_knowledge_refs, source_knowledge_event = _mission_knowledge_selection(
            events,
            mission_id=source_mission_id,
            conversation_id=source_conversation_id,
        )
        inherited_knowledge_refs = tuple(dict.fromkeys((*source_knowledge_refs, *current_knowledge_refs)))
        if inherited_knowledge_refs or source_knowledge_event is not None:
            created.append(
                emit_control_plane_event(active_store,
                    record.engagement_id,
                    event_type="agent_context.knowledge_selected",
                    actor=actor_id,
                    run_id=record.run_id,
                    mission_id=record.mission_id,
                    conversation_id=record.conversation_id,
                    graph_run_id=record.graph_run_id,
                    payload={
                        "schema_version": "netsec.mission_knowledge_selection/1",
                        "mission_id": record.mission_id,
                        "conversation_id": record.conversation_id,
                        "knowledge_refs": list(inherited_knowledge_refs),
                        "inherited_from_mission_id": source_mission_id,
                        "inherited_from_conversation_id": source_conversation_id,
                        "inherited_from_event_id": source_knowledge_event.event_id if source_knowledge_event else "",
                        "reason": "Snapshot Knowledge context when creating the isolated Host Mission.",
                    },
                )
            )
    return tuple(created)

def _dispatch_target_asset_ids(engagement_id: str, task: AgentRuntimeTask, *, active_store) -> tuple[str, ...]:
    explicit_ids = tuple(asset_id for asset_id in task.target_asset_ids if asset_id)
    if explicit_ids:
        return tuple(asset.asset_id for asset in (_asset_if_approved(engagement_id, asset_id, active_store=active_store) for asset_id in explicit_ids) if asset)
    assets = active_store.list_assets(engagement_id)
    assessment = active_store.get_web_assessment(engagement_id)
    approved_assets = tuple(asset for asset in assets if asset.status is AssetStatus.APPROVED)
    if task.worker_kind in {"web_surface", "safe_validation"}:
        web_missing = stage2_web_coverage_missing_assets(approved_assets, assessment)
        return tuple(asset.asset_id for asset in web_missing)
    if task.worker_kind in {"host_handoff", "host_pentest"}:
        return tuple(asset.asset_id for asset in stage2_ready_assets(approved_assets, assessment))
    return tuple(asset.asset_id for asset in approved_assets)

def _dispatch_evidence_judge_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    dispatch_id: str,
    context: AgentContextResponse, *, active_store,
) -> AgentRuntimeDispatchExecution:
    assessment = active_store.get_web_assessment(engagement_id)
    host_runs = tuple(
        run
        for run in active_store.list_host_runs(engagement_id)
        if not task.host_run_id or run.run_id == task.host_run_id
    )
    selected_host_run = host_runs[0] if task.host_run_id and host_runs else None
    web_evidence_refs = (
        tuple(selected_host_run.handoff.evidence_refs)
        if selected_host_run is not None
        else tuple(assessment.evidence_refs if assessment else ())
    )
    web_evidence_count = len(web_evidence_refs)
    host_evidence_count = sum(
        len(event.evidence_refs)
        for event in active_store.list_events(engagement_id)
        if event.event_type.startswith("host_run.evidence")
        and (
            not task.host_run_id
            or event.run_id == task.host_run_id
            or event.mission_id == task.mission_id
            or event.conversation_id == task.conversation_id
            or event.graph_run_id == task.graph_run_id
        )
    )
    all_tool_result_envelopes = tuple(context.tool_result_envelopes)
    tool_result_envelopes = tuple(
        envelope for envelope in all_tool_result_envelopes if envelope.information_source == "observation"
    )
    knowledge_result_envelope_count = len(all_tool_result_envelopes) - len(tool_result_envelopes)
    tool_result_envelope_refs = tuple(envelope.envelope_id for envelope in tool_result_envelopes)
    tool_result_resource_refs = _host_target_tool_result_resource_refs(tool_result_envelopes)
    tool_result_level_counts: dict[str, int] = {}
    tool_result_freshness_counts: dict[str, int] = {}
    for envelope in tool_result_envelopes:
        level = str(envelope.evidence_level or "observation")
        tool_result_level_counts[level] = tool_result_level_counts.get(level, 0) + 1
        freshness = str(envelope.freshness.value if hasattr(envelope.freshness, "value") else envelope.freshness)
        tool_result_freshness_counts[freshness] = tool_result_freshness_counts.get(freshness, 0) + 1
    stale_or_superseded = tuple(
        envelope.envelope_id
        for envelope in tool_result_envelopes
        if str(envelope.freshness.value if hasattr(envelope.freshness, "value") else envelope.freshness)
        in {"stale", "superseded", "expired"}
    )
    candidate_findings = (
        tuple(selected_host_run.handoff.hypotheses)
        if selected_host_run is not None
        else tuple(assessment.candidate_findings if assessment else ())
    )
    stage1_candidate_without_refs = tuple(
        finding.finding_id for finding in candidate_findings if not finding.evidence_refs
    )
    status = (
        "completed"
        if (web_evidence_count or host_evidence_count or host_runs or tool_result_envelopes)
        and not stage1_candidate_without_refs
        else "deferred"
    )
    judge_feedback = {
        "schema_version": "netsec.evidence_judge_feedback/1",
        "accepted_information_source": "observation",
        "knowledge_context_envelope_count": knowledge_result_envelope_count,
        "tool_result_envelope_refs": list(tool_result_envelope_refs[:24]),
        "tool_result_resource_refs": list(tool_result_resource_refs[:24]),
        "tool_result_level_counts": tool_result_level_counts,
        "tool_result_freshness_counts": tool_result_freshness_counts,
        "stale_or_superseded_refs": list(stale_or_superseded[:12]),
        "downgrade_policy": (
            "Tool output is observation context. Promote only target-bound evidence refs with exact proof; "
            "attempted, stale, superseded, banner-only or candidate-only signals stay below Command Primitive/L4/L5."
        ),
        "resource_read_policy": "Use focused resource_read for exact raw lines before accepting or rejecting a specific claim.",
    }
    event = emit_control_plane_event(active_store,
        engagement_id,
        event_type="agent_runtime.evidence_judged",
        actor="evidence_judge",
        run_id=task.host_run_id,
        mission_id=task.mission_id,
        conversation_id=task.conversation_id,
        graph_run_id=task.graph_run_id,
        payload={
            "schema_version": "netsec.agent_runtime_dispatch/1",
            "dispatch_id": dispatch_id,
            "task_id": task.task_id,
            "status": status,
            "context_fingerprint": context.context_fingerprint,
            "context_plan": _runtime_task_context_plan_summary(context),
            "web_evidence_ref_count": web_evidence_count,
            "host_evidence_ref_count": host_evidence_count,
            "host_run_count": len(host_runs),
            "tool_result_envelope_count": len(tool_result_envelopes),
            "knowledge_context_envelope_count": knowledge_result_envelope_count,
            "tool_result_resource_ref_count": len(tool_result_resource_refs),
            "judge_feedback": judge_feedback,
            "stage1_candidate_without_evidence_count": len(stage1_candidate_without_refs),
        },
    )
    return AgentRuntimeDispatchExecution(
        status=status,
        summary=(
            f"Evidence Judge reviewed {web_evidence_count} Web evidence ref(s), "
            f"{host_evidence_count} Host event evidence ref(s), {len(tool_result_envelopes)} tool observation envelope(s), "
            f"{knowledge_result_envelope_count} Knowledge context envelope(s), "
            f"and {len(host_runs)} Host run(s)."
        ),
        next_action=(
            "collect_target_bound_evidence"
            if stage1_candidate_without_refs
            else "keep_claim_levels_distinct"
        ),
        blockers=(
            tuple(
                f"candidate finding {finding_id} has no evidence refs"
                for finding_id in stage1_candidate_without_refs[:8]
            )
            if stage1_candidate_without_refs
            else (() if status == "completed" else ("No evidence refs or Host runs are available for judging yet.",))
        ),
        context_fingerprint=context.context_fingerprint,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        context_recommended_actions=context.context_plan.recommended_actions,
        metrics={
            "web_evidence_ref_count": web_evidence_count,
            "host_evidence_ref_count": host_evidence_count,
            "host_run_count": len(host_runs),
            "tool_result_envelope_count": len(tool_result_envelopes),
            "knowledge_context_envelope_count": knowledge_result_envelope_count,
            "tool_result_resource_ref_count": len(tool_result_resource_refs),
            "stale_or_superseded_tool_result_count": len(stale_or_superseded),
            "stage1_candidate_without_evidence_count": len(stage1_candidate_without_refs),
        },
        metadata=(
            {
                "failure_category": "evidence_gap",
                "tool_names": ["evidence_judge"],
                "tool_result_envelope_refs": list(tool_result_envelope_refs[:24]),
                "tool_result_resource_refs": list(tool_result_resource_refs[:24]),
                "stale_or_superseded_refs": list(stale_or_superseded[:12]),
                "judge_feedback": judge_feedback,
                "dedupe_key": f"{task.task_id}:evidence_gap:{context.context_fingerprint}",
                "suggested_profile_updates": {
                    "runtime.web_evidence_ref_count": web_evidence_count,
                    "runtime.host_evidence_ref_count": host_evidence_count,
                    "runtime.tool_result_envelope_count": len(tool_result_envelopes),
                    "runtime.stage1_candidate_without_evidence_count": len(stage1_candidate_without_refs),
                },
            }
            if status != "completed"
            else {
                "tool_result_envelope_refs": list(tool_result_envelope_refs[:24]),
                "tool_result_resource_refs": list(tool_result_resource_refs[:24]),
                "stale_or_superseded_refs": list(stale_or_superseded[:12]),
                "judge_feedback": judge_feedback,
            }
        ),
        events=(event,),
    )

def _dispatch_safe_validation_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    context: AgentContextResponse, *, active_store,
) -> AgentRuntimeDispatchExecution:
    assessment = active_store.get_web_assessment(engagement_id)
    if assessment is None:
        raise ContractViolation("safe_validation worker requires a Web assessment")
    candidate_without_evidence = tuple(
        finding.finding_id for finding in assessment.candidate_findings if not finding.evidence_refs
    )
    status = "completed" if not candidate_without_evidence else "deferred"
    blockers = (
        tuple(
            f"candidate finding {finding_id} has no target-bound evidence refs"
            for finding_id in candidate_without_evidence[:8]
        )
        if candidate_without_evidence
        else ()
    )
    return AgentRuntimeDispatchExecution(
        status=status,
        summary=(
            f"Safe validation reviewed {len(assessment.candidate_findings)} Web candidate finding(s) "
            f"and {len(assessment.evidence_refs)} Stage 1 evidence reference(s)."
        ),
        next_action=(
            "collect_target_bound_evidence"
            if candidate_without_evidence
            else "keep_web_findings_as_candidates"
        ),
        blockers=blockers,
        evidence_refs=tuple(ref.evidence_id for ref in assessment.evidence_refs),
        artifact_refs=tuple(ref.artifact_uri for ref in assessment.evidence_refs),
        context_fingerprint=context.context_fingerprint,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        context_recommended_actions=context.context_plan.recommended_actions,
        metrics={
            "candidate_finding_count": len(assessment.candidate_findings),
            "candidate_without_evidence_count": len(candidate_without_evidence),
            "evidence_ref_count": len(assessment.evidence_refs),
            "assessed_asset_count": len(assessment.asset_ids),
        },
        metadata=(
            {
                "failure_category": "evidence_gap",
                "tool_names": ["evidence_judge", "safe_validation"],
                "dedupe_key": f"{task.task_id}:safe_validation_evidence_gap:{context.context_fingerprint}",
                "suggested_profile_updates": {
                    "runtime.evidence_gap_count": len(candidate_without_evidence),
                    "runtime.context_fingerprint": context.context_fingerprint,
                },
            }
            if candidate_without_evidence
            else {}
        ),
    )

def _dispatch_dns_ownership_worker(
    engagement_id: str,
    task: AgentRuntimeTask, *, active_store,
) -> AgentRuntimeDispatchExecution:
    assets = active_store.list_assets(engagement_id)
    candidate_assets = tuple(asset for asset in assets if asset.status is AssetStatus.CANDIDATE)
    approved_assets = tuple(asset for asset in assets if asset.status is AssetStatus.APPROVED)
    status = "waiting_user" if candidate_assets else "completed"
    blockers = (
        (f"{len(candidate_assets)} candidate asset(s) require operator ownership/scope confirmation.",)
        if candidate_assets
        else ()
    )
    return AgentRuntimeDispatchExecution(
        status=status,
        summary=(
            f"Ownership review summarized {len(candidate_assets)} candidate asset(s) "
            f"and {len(approved_assets)} approved asset(s)."
        ),
        next_action=(
            "review_ownership_before_active_probes"
            if candidate_assets
            else "probe_unmeasured_assets"
        ),
        blockers=blockers,
        metrics={
            "candidate_asset_count": len(candidate_assets),
            "approved_asset_count": len(approved_assets),
            "target_asset_count": len(task.target_asset_ids),
        },
    )

def _dispatch_passive_recon_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest, *, active_store,
) -> AgentRuntimeDispatchExecution:
    profile = request.passive_profile or PassiveDiscoveryProfile(dry_run=request.dry_run)
    if request.dry_run and not profile.dry_run:
        profile = profile.model_copy(update={"dry_run": True})
    before_ids = _event_ids(engagement_id, active_store=active_store)
    response = _run_passive_discovery_core(
        engagement_id,
        PassiveDiscoveryRequest(
            profile=profile,
            ingest_candidates=request.ingest_passive_candidates,
            actor_id=request.actor_id,
        ),
        active_store=active_store,
    )
    new_events = _events_not_in(engagement_id, before_ids, active_store=active_store)
    warning_count = len(response.run.warnings)
    failed = bool(warning_count and not response.run.discoveries and not response.run.planned_commands and not profile.dry_run)
    return AgentRuntimeDispatchExecution(
        status="failed" if failed else "completed",
        summary=(
            f"Passive recon {'planned' if profile.dry_run else 'executed'} "
            f"{len(response.run.planned_commands)} command(s), found {len(response.run.discoveries)} candidate(s)."
        ),
        next_action="review_candidate_assets",
        blockers=response.run.warnings if failed else (),
        metrics={
            "dry_run": profile.dry_run,
            "planned_command_count": len(response.run.planned_commands),
            "discovery_count": len(response.run.discoveries),
            "warning_count": warning_count,
            "ingested_candidate_count": len(response.ingestion.assets) if response.ingestion else 0,
        },
        events=new_events,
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

_MAX_HOST_TARGET_INPUT_EVIDENCE_IDS = 256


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

def _build_evidence_material_index(engagement_id: str, *, active_store) -> dict[str, dict[str, str]]:
    """Map evidence ids to structured material from tool envelopes.

    The Report Writer agent needs the actual probe/command details behind
    each evidence id (tool, method, URL, command, result, key facts) so it
    can write concrete PoC/repro/target fields instead of "未提供".
    """
    index: dict[str, dict[str, str]] = {}
    try:
        events = active_store.list_events(engagement_id)
    except Exception:  # noqa: BLE001 - best-effort material index
        return index
    for event in events:
        if str(getattr(event, "event_type", "") or "") != "agent_runtime.tool_loop_turn_recorded":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        for env in (payload.get("tool_result_envelopes") or ()):
            if not isinstance(env, dict):
                continue
            refs = env.get("evidence_refs") or ()
            if not refs:
                continue
            tool_id = str(env.get("tool_id") or "")
            args = env.get("request_arguments") or {}
            method = str(args.get("method") or "")
            url = str(args.get("url") or "")
            command = env.get("command")
            if isinstance(command, list):
                command = " ".join(str(x) for x in command)
            command = str(command or "").strip()
            summary = str(env.get("summary") or "").strip().replace("\n", " ")[:260]
            key_facts = env.get("key_facts") or ()
            facts = "；".join(
                f"{str(x.get('type') or '')}={str(x.get('status') or '')}"
                for x in key_facts if isinstance(x, dict) and x.get("type")
            )[:160]
            def _probe_param(raw_url: str, raw_command: str) -> str:
                if raw_url:
                    try:
                        parsed = urlparse(raw_url if "://" in raw_url else f"//{raw_url}")
                        if parsed.query:
                            qs = parse_qs(parsed.query, keep_blank_values=True)
                            if qs:
                                return next(iter(qs))
                    except Exception:  # noqa: BLE001 - best-effort param extraction
                        pass
                candidates: dict[str, int] = {}

                def _add(key: str, score: int) -> None:
                    key = key.strip()
                    if not key or len(key) > 40 or key.isupper():
                        return
                    candidates[key] = max(candidates.get(key, 0), score)

                for matched in re.finditer(
                    r"(?:--data-urlencode|--data(?:-binary)?|-d)\s*[\"']?([A-Za-z_][A-Za-z0-9_.-]*)\s*=",
                    raw_command,
                ):
                    _add(matched.group(1), 4)
                for matched in re.finditer(
                    r"[\?&]([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*[^&\"'\s]",
                    raw_command,
                ):
                    _add(matched.group(1), 3)
                for matched in re.finditer(
                    r"[\"']([a-z][A-Za-z0-9_.-]*)\s*=\s*[^&\"'\s]",
                    raw_command,
                ):
                    _add(matched.group(1), 1)
                if not candidates:
                    return ""
                vuln_zone = re.search(
                    r"(vulnerabilities/|exec|sqli|xss|upload|setup|config|backup|id=)",
                    raw_command,
                    re.I,
                )
                if vuln_zone:
                    zone_start = max(0, vuln_zone.start() - 100)
                    zone_end = min(len(raw_command), vuln_zone.end() + 220)
                    zone = raw_command[zone_start:zone_end]
                    for key in list(candidates):
                        if key in zone:
                            candidates[key] += 2
                best_key, best_score, best_pos = "", -1, 10**9
                for key, score in candidates.items():
                    pos = raw_command.find(key)
                    if score > best_score or (score == best_score and pos != -1 and pos < best_pos):
                        best_key, best_score, best_pos = key, score, pos
                return best_key

            def _command_context(raw_command: str) -> str:
                # Context comes from the request the command itself carries: the
                # URL it asks for.  A fixed list of interesting paths can only
                # recognise the target it was written for (design review 09,
                # action 1), so the window is centred on the first URL/path in
                # the command instead of on a guessed name.
                match = re.search(r"https?://[^\s\"'<>]+|(?:^|\s)/(?:[\w.\-]+/)*[\w.\-]*", raw_command)
                if not match:
                    return raw_command[:260]
                idx = match.start()
                return raw_command[max(0, idx - 160):idx + 360]

            material = {
                "tool_id": tool_id,
                "method": method,
                "url": url,
                "param": _probe_param(url, command)[:48],
                "command": _report_bounded_sentences(_command_context(command), 420),
                "summary": _report_bounded_sentences(summary, 260),
                "facts": _report_bounded_sentences(facts, 160),
            }
            for ref in refs:
                if not isinstance(ref, dict):
                    continue
                eid = str(ref.get("evidence_id") or "").strip()
                if eid and eid not in index:
                    index[eid] = material
    return index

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


def _validate_worker_report_lease(
    task: Any,
    request: AgentRuntimeWorkerReportRequest, *, active_store,
) -> None:
    """Enforce the lease contract for worker reports.

    A report is allowed as an idempotent replay when the same lease has
    already reported (HTTP retry of the same attempt): the report handler
    deduplicates side effects.  A released lease that has never reported
    is a superseded attempt (watchdog reclaim) and is rejected.
    """

    metadata = request.metadata if isinstance(request.metadata, dict) else {}
    if bool(metadata.get("internal_control_plane_report")):
        return
    terminal_report = str(request.status or "").strip().lower() in {
        "completed",
        "failed",
        "blocked",
    }
    released_by_watchdog = bool(task.metadata.get("watchdog_reclaimed"))
    if task.lease is not None and task.lease.status != "active":
        if request.lease_id and request.lease_id == task.lease.lease_id:
            # Idempotent replay of the same attempt: allow, but only if
            # this lease already produced a report.
            already_reported = any(
                event.event_type == "agent_runtime.worker_reported"
                and str(event.payload.get("lease_id") or "") == task.lease.lease_id
                for event in active_store.list_recent_events(task.engagement_id, limit=1500)
            )
            if already_reported:
                return
            if terminal_report and released_by_watchdog:
                # A watchdog release cannot erase a terminal audit that was
                # already in flight. There is no active replacement lease on
                # this task (the branch above requires a non-active lease), so
                # accepting the same released lease's terminal report is
                # idempotent and cannot overwrite another worker's attempt.
                return
        raise StarletteHTTPException(
            status_code=409,
            detail=(
                f"task {task.task_id} lease {task.lease.lease_id} is "
                f"{task.lease.status}; the attempt is superseded and cannot report"
            ),
        )
    if (
        task.lease is None
        and request.lease_id
        and terminal_report
        and released_by_watchdog
        and request.lease_id == str(task.metadata.get("lease_id") or "")
    ):
        # Projection can drop the released lease object while retaining its id
        # in task metadata. Treat that the same way as an explicit released
        # lease: a terminal report from the last owner is still the audit for
        # this task, while any active re-claim would have appeared as task.lease.
        return
    _validate_worker_lease(
        task,
        lease_id=request.lease_id,
        metadata=metadata,
    )

def _append_report_lifecycle_event(
    report: EngagementReportResponse,
    *,
    actor_id: str,
    note: str = "",
    active_store,
) -> AgentEvent:
    now = datetime.now(timezone.utc)
    generated_at = report.generated_at
    if generated_at.tzinfo is None:
        generated_at = generated_at.replace(tzinfo=timezone.utc)
    # A local clock serialized as UTC used to make a just-written draft appear
    # hours in the future. Keep lifecycle ordering on the durable event clock.
    if abs((generated_at - now).total_seconds()) > 300:
        report = report.model_copy(update={"generated_at": now})
    lifecycle = report_lifecycle_revision(report)
    return emit_control_plane_event(active_store,
        report.engagement_id,
        event_type=lifecycle_event_type(report.lifecycle_status),
        actor=actor_id,
        mission_id=report.mission_id or None,
        conversation_id=report.conversation_id or None,
        payload={
            "lifecycle": lifecycle.model_dump(mode="json"),
            "report": report.model_dump(mode="json"),
            "note": note,
        },
    )



def _ensure_host_runtime_start_action_request(
    record: HostRunRecord,
    *,
    actor_id: str,
    target: TargetBinding,
    thread_id: str, active_store,
) -> tuple[AgentEvent, ...]:
    if record.status.value != "prepared" or record.execution_requested:
        return ()
    if not record.mission_id or not record.conversation_id or not record.graph_run_id:
        return ()
    action_request_id = stable_product_id(
        "action_request",
        record.graph_run_id,
        record.run_id,
        "host_runtime_start",
    )
    for event in active_store.list_events(record.engagement_id):
        if event.event_type != "action_request.created":
            continue
        raw = event.payload.get("action_request") if isinstance(event.payload.get("action_request"), dict) else {}
        if str(raw.get("action_request_id") or "") == action_request_id:
            return ()
    action_request = ActionRequest(
        action_request_id=action_request_id,
        engagement_id=record.engagement_id,
        mission_id=record.mission_id,
        conversation_id=record.conversation_id,
        graph_run_id=record.graph_run_id,
        host_run_id=record.run_id,
        gate_type="host_runtime_start",
        risk="operator_gate",
        title="Start Host Agent runtime",
        proposed_action=(
            "Start the isolated Host Pentest Agent runtime for "
            f"{_host_target_label(record)}."
        ),
        target=target,
        status=ActionRequestStatus.WAITING_USER,
        resume_payload={
            "graph_kind": "host_start",
            "node_id": record.graph_entrypoint,
            "decision_options": ["approve", "reject"],
            "source_thread_id": thread_id,
            "host_run_id": record.run_id,
            "risk_mode": record.handoff.risk_mode.value,
            "attack_channel_count": sum(
                1 for finding in record.handoff.hypotheses if finding.channel_type or finding.url
            ),
            **_host_start_mode_warning(record),
        },
    )
    return (
        emit_control_plane_event(active_store,
            record.engagement_id,
            event_type="action_request.created",
            actor=actor_id,
            run_id=record.run_id,
            mission_id=record.mission_id,
            conversation_id=record.conversation_id,
            graph_run_id=record.graph_run_id,
            payload={"action_request": action_request.model_dump(mode="json")},
        ),
    )


def _report_lifecycle_projection(
    *,
    engagement_id: str,
    mission_id: str = "",
    conversation_id: str = "",
    document_id: str,
    active_store,
) -> ReportLifecycleListResponse:
    read_by_types = getattr(active_store, "list_events_by_types", None)
    events = (
        read_by_types(
            engagement_id,
            tuple(REPORT_LIFECYCLE_EVENT_TYPES),
        )
        if callable(read_by_types)
        else active_store.list_events(engagement_id)
    )
    return project_report_lifecycle(
        tuple(events),
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        document_id=document_id,
    )



def _dispatch_skill_loader_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    context: AgentContextResponse,
 *, active_skill_registry, active_store) -> AgentRuntimeDispatchExecution:
    skill_lane = _context_plan_lane(context, "skill")
    event = emit_control_plane_event(active_store,
        engagement_id,
        event_type="agent_runtime.skill_catalog_ready",
        actor=request.actor_id,
        run_id=task.host_run_id,
        payload={
            "schema_version": "netsec.agent_runtime_dispatch/1",
            "task_id": task.task_id,
            "context_fingerprint": context.context_fingerprint,
            "context_plan": _runtime_task_context_plan_summary(context),
            "skill_catalog_total": context.skill_catalog_total,
            "lane_status": skill_lane.get("status", ""),
            "lane_next_action": skill_lane.get("next_action", ""),
        },
    )
    return AgentRuntimeDispatchExecution(
        status="completed",
        summary=(
            f"Skill catalog ready: {context.skill_catalog_total} approved Skills exposed as metadata; "
            "the model loads selected SKILL.md bodies on demand."
        ),
        next_action="load_skill_body_when_needed",
        blockers=(),
        artifact_refs=(),
        context_fingerprint=context.context_fingerprint,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        context_recommended_actions=context.context_plan.recommended_actions,
        metrics={
            "skill_catalog_total": context.skill_catalog_total,
            "approved_skill_count": len(active_skill_registry.list_skills(statuses=(SkillStatus.APPROVED,))),
        },
        metadata={
            "tool_names": ["skill_search", "skill_load"],
            "dedupe_key": f"{task.task_id}:skill_catalog_ready:{context.context_fingerprint}",
        },
        events=(event,),
    )

def _dispatch_knowledge_retriever_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    context: AgentContextResponse,
 *, active_agent_runtime_config_store, active_store) -> AgentRuntimeDispatchExecution:
    knowledge_enabled = _runtime_task_knowledge_enabled(
        active_store,
        task,
        default=active_agent_runtime_config_store.get_document().enable_knowledge_default,
    )
    if not knowledge_enabled:
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.knowledge_skipped",
            actor=request.actor_id,
            run_id=task.host_run_id,
            payload={
                "schema_version": "netsec.agent_runtime_dispatch/1",
                "task_id": task.task_id,
                "context_fingerprint": context.context_fingerprint,
                "reason": "knowledge_retrieval_disabled",
            },
        )
        return AgentRuntimeDispatchExecution(
            status="completed",
            summary="Knowledge retrieval disabled for this task; Skills, MCP and native tools remain available.",
            next_action="enable_knowledge_for_task",
            blockers=(),
            context_fingerprint=context.context_fingerprint,
            context_plan_summary=_runtime_task_context_plan_summary(context),
            context_recommended_actions=context.context_plan.recommended_actions,
            metrics={
                "knowledge_hit_count": 0,
                "knowledge_disabled": True,
            },
            metadata={
                "knowledge_disabled": True,
                "tool_names": [],
                "dedupe_key": f"{task.task_id}:knowledge_disabled:{context.context_fingerprint}",
            },
            events=(event,),
        )
    knowledge_lane = _context_plan_lane(context, "knowledge")
    status = "completed" if context.knowledge_hits else "deferred"
    blockers = (
        ("Knowledge lane returned no cited hits for this worker context.",)
        if not context.knowledge_hits
        else ()
    )
    event = emit_control_plane_event(active_store,
        engagement_id,
        event_type="agent_runtime.knowledge_retrieved",
        actor=request.actor_id,
        run_id=task.host_run_id,
        payload={
            "schema_version": "netsec.agent_runtime_dispatch/1",
            "task_id": task.task_id,
            "context_fingerprint": context.context_fingerprint,
            "context_plan": _runtime_task_context_plan_summary(context),
            "knowledge_hit_count": len(context.knowledge_hits),
            "knowledge_source_ids": [hit.source.source_id for hit in context.knowledge_hits],
            "query_hash": hashlib.sha256(context.knowledge_query.query.encode("utf-8")).hexdigest(),
            "lane_status": knowledge_lane.get("status", ""),
            "lane_next_action": knowledge_lane.get("next_action", ""),
        },
    )
    return AgentRuntimeDispatchExecution(
        status=status,
        summary=f"Knowledge retriever loaded {len(context.knowledge_hits)} cited hit(s) for current runtime context.",
        next_action=(
            "import_knowledge_or_enable_online_search"
            if not context.knowledge_hits
            else "cited_knowledge_is_context_only"
        ),
        blockers=blockers,
        artifact_refs=tuple(hit.source.source_id for hit in context.knowledge_hits),
        context_fingerprint=context.context_fingerprint,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        context_recommended_actions=context.context_plan.recommended_actions,
        metrics={
            "knowledge_hit_count": len(context.knowledge_hits),
            "context_section_count": len(context.runtime_context.context_window.sections),
            "retrieval_lane_count": len(context.context_plan.retrieval_lanes),
            "knowledge_lane_empty": not bool(context.knowledge_hits),
        },
        metadata=(
            {
                "failure_category": "knowledge_skill",
                "tool_names": ["knowledge_search"],
                "dedupe_key": f"{task.task_id}:knowledge_empty:{context.context_fingerprint}",
                "suggested_profile_updates": {
                    "runtime.knowledge_lane_status": knowledge_lane.get("status", ""),
                    "runtime.context_fingerprint": context.context_fingerprint,
                },
            }
            if not context.knowledge_hits
            else {}
        ),
        events=(event,),
    )

def _dispatch_technology_waf_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    context: AgentContextResponse,
 *, active_store) -> AgentRuntimeDispatchExecution:
    assessment = active_store.get_web_assessment(engagement_id)
    if assessment is None:
        return AgentRuntimeDispatchExecution(
            status="deferred",
            summary="Technology/WAF worker is waiting for a Web surface assessment before building fingerprints.",
            next_action="run_web_surface_before_fingerprint",
            blockers=("Web assessment is not available for the selected approved assets.",),
            context_fingerprint=context.context_fingerprint,
            context_plan_summary=_runtime_task_context_plan_summary(context),
            context_recommended_actions=context.context_plan.recommended_actions,
            metrics={
                "web_assessment_available": False,
                "target_asset_count": len(task.target_asset_ids),
            },
            metadata={
                "failure_category": "dependency_missing",
                "tool_names": ["technology_waf"],
                "dedupe_key": f"{task.task_id}:technology_waf_missing_assessment:{context.context_fingerprint}",
                "suggested_profile_updates": {
                    "runtime.required_predecessor": "web_surface",
                    "runtime.context_fingerprint": context.context_fingerprint,
                },
            },
        )
    asset_ids = _dispatch_target_asset_ids(engagement_id, task, active_store=active_store)
    scoped_asset_ids = asset_ids or assessment.asset_ids
    assets = tuple(
        active_store.get_asset(engagement_id, asset_id)
        for asset_id in scoped_asset_ids
        if any(asset.asset_id == asset_id for asset in active_store.list_assets(engagement_id))
    )
    surface = assessment.web_surface
    observation_technologies = tuple(
        technology
        for observation in surface.service_observations
        for technology in observation.technologies
        if technology
    )
    technologies = _dedupe_preserve_order((*surface.technologies, *observation_technologies))
    services = _dedupe_preserve_order((*surface.services, *(item.service for item in surface.service_observations)))
    boundary_flags = _dedupe_preserve_order(
        flag
        for asset in assets
        for flag in asset.risk_flags
        if any(marker in flag.lower() for marker in ("cdn", "waf", "shared", "saas", "cloud", "third"))
    )
    evidence_refs = _dedupe_preserve_order(
        ref.evidence_id
        for ref in (
            *assessment.evidence_refs,
            *(ref for observation in surface.service_observations for ref in observation.evidence_refs),
            *surface.screenshots,
        )
    )
    confidence_inputs = {
        "technology_count": len(technologies),
        "service_count": len(services),
        "waf_detected": bool(surface.waf),
        "cdn_detected": bool(surface.cdn),
        "boundary_flag_count": len(boundary_flags),
        "evidence_ref_count": len(evidence_refs),
    }
    event = emit_control_plane_event(active_store,
        engagement_id,
        event_type="agent_runtime.technology_waf_context_built",
        actor=request.actor_id,
        payload={
            "schema_version": "netsec.agent_runtime_dispatch/1",
            "task_id": task.task_id,
            "context_fingerprint": context.context_fingerprint,
            "context_plan": _runtime_task_context_plan_summary(context),
            "asset_ids": list(scoped_asset_ids),
            "technologies": list(technologies),
            "services": list(services),
            "waf": surface.waf,
            "cdn": surface.cdn,
            "boundary_flags": list(boundary_flags),
            "url_count": len(surface.urls),
            "api_endpoint_count": len(surface.api_endpoints),
            "admin_interface_count": len(surface.admin_interfaces),
            "login_interface_count": len(surface.login_interfaces),
            "evidence_refs": list(evidence_refs),
            "confidence_inputs": confidence_inputs,
            "usage_policy": (
                "Treat technology/WAF/CDN signals as planning context for LLM route, Knowledge retrieval and Skill "
                "selection; do not promote vulnerability claims without target-bound validation evidence."
            ),
        },
    )
    return AgentRuntimeDispatchExecution(
        status="completed",
        summary=(
            f"Technology/WAF worker normalized {len(technologies)} technology signal(s), "
            f"{len(services)} service hint(s), WAF={surface.waf or 'unknown'}, CDN={surface.cdn or 'unknown'}."
        ),
        next_action=(
            "use_fingerprints_for_retrieval"
        ),
        evidence_refs=tuple(evidence_refs),
        artifact_refs=tuple(ref.artifact_uri for ref in (*assessment.evidence_refs, *surface.screenshots) if ref.artifact_uri),
        context_fingerprint=context.context_fingerprint,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        context_recommended_actions=context.context_plan.recommended_actions,
        metrics={
            **confidence_inputs,
            "asset_count": len(scoped_asset_ids),
            "url_count": len(surface.urls),
            "api_endpoint_count": len(surface.api_endpoints),
            "admin_interface_count": len(surface.admin_interfaces),
            "login_interface_count": len(surface.login_interfaces),
        },
        metadata={
            "technologies": list(technologies[:24]),
            "services": list(services[:24]),
            "waf": surface.waf or "",
            "cdn": surface.cdn or "",
            "boundary_flags": list(boundary_flags[:24]),
            "knowledge_query_hints": list(
                _dedupe_preserve_order(
                    (
                        *(technology.lower() for technology in technologies[:12]),
                        *(service.lower() for service in services[:8]),
                        *((surface.waf or "").lower(), (surface.cdn or "").lower()),
                    )
                )
            ),
        },
        events=(event,),
    )

def _runtime_session_cockpit_context_connectors(
    *,
    events: tuple[AgentEvent, ...],
    snapshot: AgentRuntimeSnapshot,
    session: AgentRuntimeSession,
    tasks: tuple[AgentRuntimeTask, ...],
 active_knowledge_registry, active_skill_registry) -> AgentRuntimeSessionCockpitContextConnectors:
    latest_plan = _operator_intake_plan_from_event(_latest_operator_intake_event(events))
    knowledge_refs: set[str] = set()
    skill_refs: set[str] = set()
    context_section_ids: list[str] = []
    for section in session.context_window.sections:
        if section.section_id:
            context_section_ids.append(section.section_id)
        if section.section_id == "knowledge_skill":
            for ref in section.refs:
                if ref.startswith(("skill:", "netsec-skill:", "approved-skill:")):
                    skill_refs.add(ref)
                else:
                    knowledge_refs.add(ref)
    for task in tasks:
        metadata = task.metadata if isinstance(task.metadata, dict) else {}
        # The session row is created before the first execution envelope is
        # assembled.  Its context window can therefore be empty while the task
        # already carries the durable assembly summary.  The cockpit used to
        # read only the session window and rendered "no context sections" even
        # though knowledge, skills and policy had been assembled for the task.
        for summary_key in (
            "framework_context_assembly_summary",
            "agent_execution_envelope",
        ):
            summary = metadata.get(summary_key)
            if not isinstance(summary, dict):
                continue
            raw_keys = (
                summary.get("context_section_keys")
                or summary.get("context_sections")
                or ()
            )
            if isinstance(raw_keys, dict):
                raw_keys = raw_keys.keys()
            if isinstance(raw_keys, (list, tuple, set, frozenset)):
                context_section_ids.extend(
                    str(item).strip()
                    for item in raw_keys
                    if str(item).strip()
                )
        for key in ("skill_refs", "loaded_skill_refs", "knowledge_refs", "knowledge_source_ids"):
            raw = metadata.get(key)
            if isinstance(raw, list):
                for item in raw:
                    value = str(item)
                    if key.startswith("skill") or "skill" in key:
                        skill_refs.add(value)
                    else:
                        knowledge_refs.add(value)
        if not context_section_ids:
            context_section_ids.extend(
                _required_sections(str(task.agent_role or ""))
            )
    try:
        active_knowledge_source_count = len(active_knowledge_registry.list_sources())
    except Exception:
        active_knowledge_source_count = 0
    try:
        approved_skill_count = len(active_skill_registry.list_skills())
    except Exception:
        approved_skill_count = 0
    return AgentRuntimeSessionCockpitContextConnectors(
        operator_intake_plan_id=latest_plan.plan_id if latest_plan is not None else "",
        operator_intake_route=latest_plan.start_phase if latest_plan is not None else "",
        operator_goal=_compact_event_text(latest_plan.normalized_goal, 280) if latest_plan is not None else "",
        model_route=session.model_route,
        knowledge_default=latest_plan.runtime_config.knowledge_default if latest_plan is not None else "connected_by_context",
        network_context_default=latest_plan.runtime_config.network_context_default if latest_plan is not None else "builtin_direct_http",
        skill_loading_default=latest_plan.runtime_config.skill_loading_default if latest_plan is not None else "recommend",
        context_cache_enabled=bool(latest_plan.runtime_config.use_context_cache) if latest_plan is not None else False,
        context_fingerprint=session.context_fingerprint or snapshot.context_window.schema_version,
        context_overflow_state=session.context_window.overflow_state,
        context_sections=tuple(dict.fromkeys(context_section_ids)),
        active_knowledge_source_count=active_knowledge_source_count,
        approved_skill_count=approved_skill_count,
        retrieved_knowledge_ref_count=len(knowledge_refs),
        loaded_skill_ref_count=len(skill_refs),
    )

def _supersede_legacy_template_revisions(
    *,
    engagement_id: str,
    mission_id: str,
    conversation_id: str,
    mature_document_id: str,
    superseded_by: str,
    actor_id: str,
 active_store) -> int:
    """Archive legacy deterministic-template drafts after a mature Report
    Writer revision lands in a different document family.

    The daemon auto-drafts are persisted under en-US document families
    ("Auto draft after stage completion").  The mature Report Writer family
    is created under the operator/UI language.  Both families stay open in
    the Web lifecycle unless the template family is superseded, which made
    the review panel show old template drafts next to the mature report
    (observed: R10-D4 en-US results r1..r102).  Only auto-generated
    template drafts are archived; operator drafts/in-review revisions are
    never touched."""
    archived = 0
    for language in ("zh-CN", "en-US"):
        for kind in ("results", "audit"):
            document_id = report_document_id(
                engagement_id,
                mission_id,
                conversation_id,
                language,
                kind,
            )
            if document_id == mature_document_id:
                continue
            try:
                projection = _report_lifecycle_projection(
                    engagement_id=engagement_id,
                    mission_id=mission_id,
                    conversation_id=conversation_id,
                    document_id=document_id,
                    active_store=active_store,
                )
            except Exception:  # noqa: BLE001 - best-effort archive
                continue
            for revision in projection.revisions:
                if revision.status not in {"draft", "in_review"}:
                    continue
                created_by = str(revision.created_by or "")
                review_notes = str(revision.review_notes or "")
                # Only archive deterministic template drafts ("Auto draft").
                # The Report Writer's mature revisions are also created by
                # system/embedded_agent_worker, so created_by alone is not
                # sufficient -- archiving them would make results/audit
                # mature families supersede each other (observed in a regression
                # regression run after B1).
                if "Report Writer Agent" in review_notes:
                    continue
                if created_by not in {"embedded_agent_worker", "system"}:
                    continue
                if "Auto draft" not in review_notes:
                    continue
                try:
                    current = _report_snapshot_by_id(revision.report_id, active_store=active_store)
                except Exception:  # noqa: BLE001 - best-effort archive
                    continue
                try:
                    superseded, _ = transition_report(
                        current,
                        status="superseded",
                        actor_id=actor_id,
                        note=f"Superseded by mature Report Writer report {superseded_by}.",
                        superseded_by=superseded_by,
                    )
                    _append_report_lifecycle_event(superseded, actor_id=actor_id, active_store=active_store)
                    archived += 1
                except Exception as exc:  # noqa: BLE001 - one failure is isolated
                    print(
                        f"[report-writer] archive template draft {revision.report_id}: "
                        f"{type(exc).__name__}: {exc}",
                        flush=True,
                    )
    return archived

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


def _record_applied_skill_outcomes(
    *,
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeWorkerReportRequest,
    report_id: str,
 active_skill_learning_store, active_skill_registry, active_store) -> tuple[AgentEvent, ...]:
    refs = tuple(
        dict.fromkeys(
            str(item).split(":", 1)[-1].strip()
            for item in request.metadata.get("applied_skill_refs", ())
            if str(item).strip()
        )
    )
    if not refs:
        return ()
    status_map = {
        "completed": "succeeded",
        "failed": "failed",
        "blocked": "blocked",
        "deferred": "deferred",
        "cancelled": "cancelled",
    }
    outcome_status = status_map.get(request.status)
    if outcome_status is None:
        return ()
    usage = request.metadata.get("usage") if isinstance(request.metadata.get("usage"), dict) else {}
    failure = request.metadata.get("failure_attribution") if isinstance(request.metadata.get("failure_attribution"), dict) else {}
    events: list[AgentEvent] = []
    catalog = {
        skill.name: skill for skill in active_skill_registry.list_skills(statuses=tuple(SkillStatus))
    }
    for skill_name in refs:
        skill = catalog.get(skill_name)
        version = skill.version if skill is not None else "unknown"
        outcome = SkillRunOutcome(
            signal_id=_stable_task_id("skill_outcome", report_id, skill_name, version),
            skill_name=skill_name,
            skill_version=version,
            engagement_id=engagement_id,
            mission_id=task.mission_id,
            run_id=task.host_run_id or task.graph_run_id,
            task_id=task.task_id,
            environment_fingerprint=task.context_fingerprint,
            status=outcome_status,  # type: ignore[arg-type]
            success_level=str(task.metadata.get("success_level") or task.phase),
            evidence_accepted=bool(request.evidence_refs),
            evidence_ref_count=len(request.evidence_refs),
            tool_call_count=int(request.metrics.get("tool_call_count") or 0),
            total_tokens=int(usage.get("total_tokens") or request.metrics.get("total_tokens") or 0),
            latency_ms=int(request.metrics.get("latency_ms") or 0),
            failure_category=str(failure.get("category") or request.metadata.get("failure_category") or ""),
            repair_actions=tuple(str(item) for item in request.metadata.get("repair_actions", ()) if str(item).strip()),
        )
        path = active_skill_learning_store.record(outcome)
        events.append(
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="skill.learning_signal_recorded",
                actor="skill_learning",
                run_id=task.host_run_id,
                mission_id=task.mission_id or None,
                conversation_id=task.conversation_id or None,
                graph_run_id=task.graph_run_id or None,
                payload={
                    "schema_version": "v2.skill_run_outcome/1",
                    "outcome": outcome.model_dump(mode="json"),
                    "record_path": str(path),
                },
            )
        )
    return tuple(events)

def _skill_intelligence_source(
    *,
    engagement_id: str,
    task: AgentRuntimeTask,
    proposal: SkillLLMDraftProposal,
    actor_id: str,
 runtime: Any, active_skill_draft_store, active_skill_registry, active_store) -> tuple[SkillDistillationInput, SkillDistillationRequest]:
    record = active_store.get_engagement(engagement_id)
    assessment = active_store.get_web_assessment(engagement_id)
    if assessment is None:
        raise ValueError("Skill Reviewer requires the source Web assessment")
    assessed_ids = set(assessment.asset_ids)
    assets = tuple(
        asset for asset in active_store.list_assets(engagement_id)
        if asset.status is AssetStatus.APPROVED and asset.asset_id in assessed_ids
    )
    if not assets:
        raise ValueError("Skill Reviewer requires assessed approved assets")
    source = SkillDistillationInput(
        engagement_id=engagement_id,
        risk_mode=record.scope_snapshot.risk_mode,
        assets=assets,
        web_surface=assessment.web_surface,
        candidate_findings=assessment.candidate_findings,
        evidence_refs=assessment.evidence_refs,
        host_runs=active_store.list_host_runs(engagement_id),
        existing_skills=(
            *active_skill_registry.list_skills(statuses=tuple(SkillStatus)),
            *active_skill_draft_store.list_drafts(),
        ),
        qualification=_engagement_skill_qualification(engagement_id, runtime=runtime),
    )
    return source, SkillDistillationRequest(
        actor_id=actor_id,
        name=proposal.name,
        title=proposal.title,
        source_run_id=task.host_run_id,
        success_level=str(task.metadata.get("success_level") or "l3_candidate"),  # type: ignore[arg-type]
        include_host_runs=True,
    )

def build_current_engagement_agent_runtime(
    *,
    engagement_id: str,
    engagement: Any,
    assets: Any,
    assessment: Any,
    host_runs: Any,
    events: Any,
    lightweight: bool = False,
    prebuilt_explicit_tasks: tuple[AgentRuntimeTask, ...] | None = None,
    active_model_config_store,
) -> AgentRuntimeSnapshot:
    try:
        flow_model_provider = active_model_config_store.get_role_status("supervisor")
    except ValueError:
        flow_model_provider = None
    flow_state = _build_flow_state(
        engagement_id,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        model_provider=flow_model_provider,
        events=events,
    )
    try:
        role_profiles = active_model_config_store.list_role_statuses()
    except ValueError:
        role_profiles = ()
    return build_agent_runtime_snapshot(
        engagement=engagement,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        events=events,
        flow_state=flow_state,
        role_profiles=role_profiles,
        lightweight=lightweight,
        prebuilt_explicit_tasks=prebuilt_explicit_tasks,
    )

def _with_report_narrative(live_report: EngagementReportResponse, *, active_model_config_store) -> EngagementReportResponse:
    """Attach the model's own findings-narrative to a report before persisting it.

    The body of a report is the model's: the platform hands it the facts and checks the
    result, and when the writer gives back nothing it asks again (bounded) instead of
    writing the prose itself.  A writer that still gives back nothing leaves the draft
    with no body at all -- which is the honest state the console already names
    ("报告正文尚未生成") and the export repeats ("报告尚未生成"), and it is the same policy
    the full report writer follows, where a kind whose model call produced nothing
    persists nothing.  ``NETSEC_REPORT_NARRATIVE=0`` means "do not ask the model".
    """
    facts = _report_narrative_facts(live_report)
    if os.environ.get("NETSEC_REPORT_NARRATIVE") == "0":
        return live_report
    try:
        status = active_model_config_store.get_role_status("host_pentest")
        if not getattr(status, "configured", False):
            raise RuntimeError("model provider not configured")
        for secret_key, secret_value in active_model_config_store.secret_environment().items():
            os.environ.setdefault(secret_key, secret_value)
        config = LLMConfig(
            provider=status.provider,
            base_url=status.base_url or "",
            api_path=status.api_path or "/chat/completions",
            model=status.model,
            auth_env=status.auth_env or "",
            backend=status.backend or "auto",
            timeout_seconds=60.0,
            max_retries=0,
        )
        provider = build_provider(config)
        if live_report.report_kind == "audit":
            system_narrative = (
                "You write the process-overview section of a security assessment audit report. "
                "Use ONLY the supplied structured facts; summarize the execution scope, work "
                "volume, evidence coverage and outcome in 2-4 concise paragraphs. Do not invent "
                "findings or results."
            )
        else:
            system_narrative = (
                "You are a senior penetration-test report writer. Write the executive summary "
                "and vulnerability overview of a security assessment report using ONLY the "
                "supplied structured facts: confirmed/candidate counts, highest risk, target, "
                "evidence volume and the key findings. Never invent vulnerabilities, severities, "
                "PoCs or results. Output 4-6 concise paragraphs; do not add remediation or "
                "recommendation content."
            )
        language_instruction = (
                "Write in Simplified Chinese with professional security-report wording; keep "
                "technical terms (CWE, PoC, HTTP methods) in English where conventional."
                if live_report.response_language == "zh-CN"
                else "Write in English."
            )
        # draft -> structural self-check -> bounded revision.  The writer
        # must label each paragraph with the fact ids it used; a paragraph that
        # stays unbacked is **dropped** rather than published (r21 shipped text
        # nobody could trace because this loop did not exist).
        def _call_model(prompt: str) -> str:
            """Ask the writer, and ask again while its answer is empty or raises.

            The operator's rule for "the model did not say it" is to let the model try
            again with the same facts, never to have the platform supply the prose.  This
            is the bound on those tries; when they are used up the exception travels out
            and the draft is persisted with no body.
            """

            last_error = "no attempt was made"
            for _attempt in range(1, _REPORT_NARRATIVE_ATTEMPTS + 1):
                try:
                    result = provider.chat(
                        [
                            {"role": "system", "content": f"{system_narrative}\n{language_instruction}"},
                            {"role": "user", "content": prompt},
                        ],
                        temperature=0.1,
                    )
                except Exception as exc:  # noqa: BLE001 - the retry loop owns this.
                    last_error = f"{type(exc).__name__}: {exc}"
                    print(
                        f"[report-narrative] writer attempt {_attempt}/{_REPORT_NARRATIVE_ATTEMPTS} "
                        f"failed: {last_error}",
                        flush=True,
                    )
                    continue
                text = str((result.message or {}).get("content") or "")
                if text.strip():
                    return text
                last_error = "empty answer"
                print(
                    f"[report-narrative] writer attempt {_attempt}/{_REPORT_NARRATIVE_ATTEMPTS} "
                    "returned nothing; asking again",
                    flush=True,
                )
            raise RuntimeError(
                f"the report writer produced no narrative in {_REPORT_NARRATIVE_ATTEMPTS} "
                f"attempt(s): {last_error}"
            )

        # F90 (2026-09-17 external review): the row half used to be asked once and
        # truncated to the first REPORT_WRITER_FINDING_LIMIT rows, so every row
        # beyond that fell back to platform-templated text -- "the report is
        # written by the model" only held for the first few findings.  The ask is
        # now batched: the numbered-facts block is identical in every call (same
        # prefix, still cacheable), and only the short "findings you must
        # describe" list changes per batch.
        offered_findings = tuple(facts.get("findings") or ())
        batches = _report_writer_batches(offered_findings)
        text = ""
        narrative_trace: dict[str, Any] = {}
        merged_finding_texts: dict[str, dict[str, str]] = {}
        writer_batches: list[dict[str, Any]] = []
        for batch_index, batch in enumerate(batches):
            draft = revise_report(
                facts=facts,
                call_model=_call_model,
                response_language=live_report.response_language,
                report_kind=live_report.report_kind,
                finding_batch=batch,
            )
            merged_finding_texts.update(draft.finding_texts)
            writer_batches.append(
                {
                    "batch": batch_index,
                    "findings_offered": len(
                        [item for item in batch if isinstance(item, Mapping)]
                    ),
                    "finding_texts": len(draft.finding_texts),
                    "conflicts_accepted": int(
                        draft.trace.get("conflicts_accepted") or 0
                    ),
                }
            )
            if batch_index == 0:
                text, narrative_trace = draft.narrative, dict(draft.trace)
        offered_ids = {
            str(item.get("finding_id") or "")
            for item in offered_findings
            if str(item.get("finding_id") or "")
        }
        missing_text_ids = sorted(offered_ids - set(merged_finding_texts))
        finding_report = {
            "batches": len(batches),
            "findings_offered": len(offered_ids),
            "finding_texts": len(merged_finding_texts),
            "findings_without_model_text": len(missing_text_ids),
            "conflicts_accepted": sum(
                int(item["conflicts_accepted"]) for item in writer_batches
            ),
        }
        narrative_trace["writer_batches"] = writer_batches
        narrative_trace["findings_without_model_text"] = len(missing_text_ids)
        print(
            f"[report-narrative] self-check: {json.dumps(narrative_trace, ensure_ascii=False)}",
            flush=True,
        )
        if not text.strip():
            raise RuntimeError("empty narrative from LLM")
        # the model wrote the rows as well; merge them before the narrative so
        # the markdown render sees one consistent report.
        report_with_text, applied = apply_report_finding_texts(
            live_report, merged_finding_texts
        )
        finding_report.update(applied)
        metrics = dict(report_with_text.metrics or {})
        metrics["report_writer_finding_batches"] = int(finding_report["batches"])
        metrics["findings_without_model_text"] = int(
            finding_report["findings_without_model_text"]
        )
        report_with_text = report_with_text.model_copy(update={"metrics": metrics})
        print(
            f"[report-narrative] finding texts: {json.dumps(finding_report, ensure_ascii=False)}",
            flush=True,
        )
        return apply_report_narrative(report_with_text, text)
    except Exception as exc:  # noqa: BLE001 - a missing body must never break report creation
        # No model body -> no body.  The report is the model's to write; the platform's
        # contribution is the facts it is given.  The draft stays bodyless until a writer
        # succeeds, and every reader of a bodyless report says so in words.
        print(
            f"[report-narrative] no model-authored narrative for {live_report.engagement_id} "
            f"({live_report.report_kind}); the draft keeps no body: {type(exc).__name__}: {exc}",
            flush=True,
        )
        return live_report

def _write_report_markdown(report: EngagementReportResponse, *, active_settings) -> None:
    """Archive the report markdown to disk for delivery/audit.

    Reports are persisted as lifecycle events in the control-plane store;
    this mirrors each revision to a readable .md file under
    runtime/reports/<engagement_id>/, plus the confirmed-findings CSV of that
    same revision.  The operator asked to keep deliverables as files rather
    than render findings in a bespoke UI, so the two artefacts are written
    together -- a revision that exists on screen always has both files, and the
    CSV is derived from the same rows the report shows.
    """
    try:
        export_dir = Path(active_settings.report_export_dir) / report.engagement_id
        export_dir.mkdir(parents=True, exist_ok=True)
        token = re.sub(r"[^A-Za-z0-9_.-]+", "_", report.mission_id or "project")[:80] or "project"
        stem = f"{report.report_level}-{token}-r{report.revision}-{report.lifecycle_status}"
        (export_dir / f"{stem}.md").write_text(report.markdown or "", encoding="utf-8")
        (export_dir / f"{stem}-confirmed.csv").write_text(
            findings_csv(report, level="confirmed"),
            encoding="utf-8",
        )
        # A report level with nothing confirmed (e.g. the Recon/ASM mission
        # report) otherwise exports a header-only CSV, which reads like a broken
        # download.  Always ship the full row set next to it, status included,
        # so the file is meaningful at every level.
        (export_dir / f"{stem}-all.csv").write_text(
            findings_csv(report, level="all"),
            encoding="utf-8",
        )
    except Exception as exc:  # noqa: BLE001 - export is best-effort
        print(f"[report-export] {report.engagement_id}: {type(exc).__name__}: {exc}", flush=True)


def _dispatch_governance(event: AgentEvent, *, active_hook_registry, active_notification_outbox, active_notification_registry, active_store) -> None:
    engagement_id = event.engagement_id
    hook_results = dispatch_hooks(active_hook_registry, active_store, engagement_id, event)
    dispatch_notifications(
        active_notification_registry,
        active_notification_outbox,
        active_store,
        engagement_id,
        event,
    )
    if (
        any("pause" in result.get("actions", ()) for result in hook_results)
        and str(event.event_type or "").endswith("_started")
    ):
        payload = event.payload if isinstance(event.payload, dict) else {}
        task_id = str(payload.get("task_id") or "")
        if task_id:
            signal_agent_task_interrupt(
                engagement_id,
                task_id,
                reason="hook_pause",
            )
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.task_interrupt_requested",
                actor="system:hooks",
                payload={
                    "task_id": task_id,
                    "pause": True,
                    "reason": "hook_pause",
                },
            )

def _snapshot_config_before_change(*, active_config_snapshot_store) -> None:
    for path in (
        Path.cwd() / "configs" / "runtime.defaults.yaml",
        Path.cwd() / "configs" / "tool-registry.yaml",
        Path.cwd() / "runtime" / "config" / "model-provider.json",
        Path.cwd() / "runtime" / "config" / "mcp-connectors.yaml",
        Path.cwd() / "runtime" / "config" / "system.json",
        Path.cwd() / "runtime" / "config" / "agent-runtime.json",
        Path.cwd() / "runtime" / "config" / "subagent-profiles.json",
    ):
        try:
            active_config_snapshot_store.snapshot(path)
        except FileNotFoundError:
            continue

def _ensure_host_mission_control_records(record: HostRunRecord, *, actor_id: str, active_store) -> tuple[AgentEvent, ...]:
    engagement_id = record.engagement_id
    mission_id = record.mission_id or host_mission_id(engagement_id, record.run_id)
    conversation_id = record.conversation_id or runtime_conversation_id(
        engagement_id,
        "host_pentest",
        record.run_id,
    )
    graph_run_id = record.graph_run_id or graph_run_id_for(conversation_id)
    thread_id = graph_thread_id_for(conversation_id)
    target = record.handoff.target
    target_binding = TargetBinding(
        asset_id=target.asset_id,
        domain=target.host,
        ip=target.ip,
        url=target.url,
        service=target.service,
        port=target.port,
        run_id=record.run_id,
    )
    direct_host_entry = _latest_intake_is_direct_host(active_store.list_events(engagement_id))
    target_loop = record.graph_entrypoint == "host_target_loop"
    mission = Mission(
        mission_id=mission_id,
        engagement_id=engagement_id,
        mission_type=MissionType.HOST_PENTEST,
        title=stage_title("host_pentest", _host_target_label(record)),
        objective=(
            f"Continuously investigate and prove the security-relevant behavior of "
            f"the authorized Host target {_host_target_label(record)} using "
            "target-bound evidence."
            if target_loop
            else (
            f"Validate the authorized Host target {_host_target_label(record)} "
                "through the evidence-backed Host stage workflow."
            )
        ),
        status=MissionStatus.WAITING_USER,
        scope_snapshot_id=record.handoff.scope_snapshot.snapshot_id,
        primary_conversation_id=conversation_id,
        active_graph_run_id=graph_run_id,
        parent_mission_id=None if direct_host_entry else stage1_mission_id(engagement_id),
        source_handoff_id=record.handoff.handoff_id,
        target=target_binding,
        host_run_ids=(record.run_id,),
        skill_refs=tuple(record.handoff.skill_refs),
        report_id=None,
        report_status=None,
        report_revision=0,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )
    conversation = ConversationRecord(
        conversation_id=conversation_id,
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_type=ConversationType.PRIMARY,
        title=mission.title,
        status=MissionStatus.WAITING_USER,
        runtime_session_id=conversation_id,
        graph_thread_id=thread_id,
        active_graph_run_id=graph_run_id,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )
    graph_record = AgentGraphRunRecord(
        graph_run_id=graph_run_id,
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        thread_id=thread_id,
        status=GraphRunStatus.PLANNED,
        entrypoint=record.graph_entrypoint or "host_context_bootstrap",
        branch_id="main",
        host_run_id=record.run_id,
        current_node="observe" if target_loop else "host_context_bootstrap",
        created_at=record.created_at,
        updated_at=record.updated_at,
    )
    existing = active_store.list_events(engagement_id)
    created: list[AgentEvent] = []
    records = (
        ("mission.created", "mission", mission.model_dump(mode="json")),
        ("conversation.created", "conversation", conversation.model_dump(mode="json")),
        ("graph_run.created", "graph_run", graph_record.model_dump(mode="json")),
    )
    for event_type, key, payload in records:
        identity_key = {
            "mission": "mission_id",
            "conversation": "conversation_id",
            "graph_run": "graph_run_id",
            "action_request": "action_request_id",
        }[key]
        identity = str(payload.get(identity_key) or "")
        if any(
            event.event_type == event_type
            and str((event.payload.get(key) or {}).get(identity_key) or "") == identity
            for event in existing
            if isinstance(event.payload.get(key), dict)
        ):
            continue
        created.append(
            emit_control_plane_event(active_store,
                engagement_id,
                event_type=event_type,
                actor=actor_id,
                run_id=record.run_id,
                mission_id=mission_id,
                conversation_id=conversation_id,
                graph_run_id=graph_run_id,
                payload={key: payload},
            )
        )
    created.extend(
        _ensure_host_runtime_start_action_request(
            record,
            actor_id=actor_id,
            target=target_binding,
            thread_id=thread_id,
            active_store=active_store,
        )
    )
    return tuple(created)

def _regenerate_learning_recommendations(engagement_id: str, actor_id: str, *, active_channel_journal_store, active_learning_loop_store, active_store) -> tuple[Any, ...]:
    """Rebuild learning recommendations from the current channel journal."""

    entries = active_channel_journal_store.list(engagement_id)
    recommendations = build_learning_recommendations(
        entries,
        engagement_id=engagement_id,
    )
    stored = active_learning_loop_store.replace_recommendations(
        engagement_id,
        recommendations,
    )
    emit_control_plane_event(active_store,
        engagement_id,
        event_type="learning_loop.generated",
        actor=actor_id,
        payload={
            "schema_version": "netsec.learning_loop_event/1",
            "recommendation_count": len(stored),
        },
    )
    return stored

def _zap_client(*, active_settings) -> tuple[ZapApiClient | None, str]:
    app_config = load_app_config(active_settings.runtime_config_path)
    zap = app_config.integrations.zap
    if not zap.enabled:
        return None, "ZAP integration is disabled (integrations.zap.enabled=false)"
    client = ZapApiClient(
        base_url=zap.base_url,
        api_key=zap.api_key or os.environ.get(zap.api_key_env, ""),
        timeout_seconds=zap.request_timeout_seconds,
    )
    return client, ""

def runtime_config_snapshot(*, active_embedding_secret_fingerprint, active_knowledge_document_service, active_knowledge_embedding_provider, active_knowledge_graph_secret_fingerprint, active_knowledge_reranker, active_knowledge_sql_store, active_object_storage_access_key_fingerprint, active_object_storage_secret_key_fingerprint, active_reranker_secret_fingerprint, active_search_index_secret_fingerprint, active_settings, active_store, active_system_config_store, active_system_environment) -> dict[str, Any]:
    saved_document = active_system_config_store.get_document()
    saved_status = active_system_config_store.safe_status(saved_document)
    saved_database_url = active_system_config_store.effective_database_url(saved_document)
    knowledge_schema_status = (
        active_knowledge_sql_store.schema_status()
        if active_knowledge_sql_store is not None
        else {}
    )
    saved_environment = active_system_config_store.effective_environment()
    active_database = database_runtime_status(
        active_settings.database_url,
        engine=getattr(active_store, "engine", None),
        embedding_enabled=active_settings.knowledge_embedding.provider != "disabled",
        pgvector_retrieval_enabled=bool(
            active_knowledge_sql_store
            and knowledge_schema_status.get("retrieval_backend") == "pgvector_ann"
        ),
        pgvector_retrieval_backend=(
            str(knowledge_schema_status.get("retrieval_backend") or "")
            if active_knowledge_sql_store is not None
            else ""
        ),
    )
    active_embedding = active_settings.knowledge_embedding.model_dump(mode="json")
    saved_embedding = saved_document.embedding.to_runtime_config().model_dump(mode="json")
    active_vector_index = active_settings.knowledge_vector_index.model_dump(mode="json")
    saved_vector_index = saved_document.vector_index.model_dump(mode="json")
    active_reranker = active_settings.knowledge_reranker.model_dump(mode="json")
    saved_reranker = saved_document.reranker.model_dump(mode="json")
    active_search_index = active_settings.knowledge_search_index.model_dump(mode="json")
    saved_search_index = saved_document.search_index.model_dump(mode="json")
    active_knowledge_graph = active_settings.knowledge_graph.model_dump(mode="json")
    saved_knowledge_graph = saved_document.knowledge_graph.model_dump(mode="json")
    active_object_storage = active_settings.knowledge_object_storage.model_dump(mode="json")
    saved_object_storage = saved_document.object_storage.model_dump(mode="json")
    database_pending = saved_database_url != active_settings.database_url
    saved_embedding_secret_fingerprint = _runtime_secret_fingerprint(
        saved_environment.get(saved_document.embedding.auth_env or "")
    )
    embedding_pending = (
        saved_embedding != active_embedding
        or saved_embedding_secret_fingerprint != active_embedding_secret_fingerprint
    )
    vector_index_pending = saved_vector_index != active_vector_index
    reranker_pending = (
        saved_reranker != active_reranker
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.reranker.auth_env or ""))
        != active_reranker_secret_fingerprint
    )
    search_index_pending = (
        saved_search_index != active_search_index
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.search_index.password_env))
        != active_search_index_secret_fingerprint
    )
    knowledge_graph_pending = (
        saved_knowledge_graph != active_knowledge_graph
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.knowledge_graph.password_env))
        != active_knowledge_graph_secret_fingerprint
    )
    object_storage_pending = (
        saved_object_storage != active_object_storage
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.object_storage.access_key_env))
        != active_object_storage_access_key_fingerprint
        or _runtime_secret_fingerprint(saved_environment.get(saved_document.object_storage.secret_key_env))
        != active_object_storage_secret_key_fingerprint
    )
    index_runs: tuple[KnowledgeIndexRunRecord, ...] = ()
    index_error = ""
    if active_knowledge_sql_store is not None:
        try:
            index_runs = active_knowledge_sql_store.list_index_runs()
        except Exception as exc:
            index_error = f"{type(exc).__name__}: {exc}"
    latest_index = index_runs[0] if index_runs else None
    active_embedding_enabled = active_settings.knowledge_embedding.provider != "disabled"
    active_index_stale = bool(
        active_embedding_enabled
        and (
            latest_index is None
            or latest_index.embedding_count <= 0
            or latest_index.embedding_provider != active_settings.knowledge_embedding.provider
            or latest_index.embedding_model != active_settings.knowledge_embedding.model
        )
    )
    active_embedding_status = {
        **active_embedding,
        "enabled": active_embedding_enabled,
        "provider_available": active_knowledge_embedding_provider is not None,
        "index_run_count": len(index_runs),
        "latest_index": latest_index.model_dump(mode="json") if latest_index is not None else None,
        "index_error": index_error or None,
        "index_stale": active_index_stale,
    }
    active_vector_index_status = {
        **active_vector_index,
        "schema": (
            knowledge_schema_status
            if active_knowledge_sql_store is not None
            else {"ann_algorithm": "exact", "ann_index_available": False, "retrieval_backend": "disabled"}
        ),
    }
    active_reranker_status = {
        **active_reranker,
        "enabled": active_settings.knowledge_reranker.provider != "disabled",
        "provider_available": active_knowledge_reranker is not None,
        "api_key_configured": bool(
            active_system_environment.get(active_settings.knowledge_reranker.auth_env or "")
        ),
    }
    active_search_index_status = {
        **active_search_index,
        "enabled": active_settings.knowledge_search_index.provider != "disabled",
        "password_configured": bool(
            saved_environment.get(
                active_settings.knowledge_search_index.password_env
            )
        ),
    }
    active_knowledge_graph_status = {
        **active_knowledge_graph,
        "enabled": True,
        "password_configured": bool(
            saved_environment.get(
                active_settings.knowledge_graph.password_env
            )
        ),
        "sql_graph": (
            knowledge_schema_status.get("knowledge_graph")
            if active_knowledge_sql_store is not None
            else {"entity_count": 0, "mention_count": 0, "relation_count": 0}
        ),
    }
    active_object_storage_status = {
        **active_object_storage,
        "enabled": True,
        "initialized": active_knowledge_document_service is not None,
        "access_key_configured": bool(
            active_system_environment.get(active_settings.knowledge_object_storage.access_key_env)
        ),
        "secret_key_configured": bool(
            active_system_environment.get(active_settings.knowledge_object_storage.secret_key_env)
        ),
    }
    return {
        "schema_version": "netsec.runtime_config_status/1",
        "saved": saved_status,
        "active": {
            "database": active_database.model_dump(mode="json"),
            "embedding": active_embedding_status,
            "vector_index": active_vector_index_status,
            "reranker": active_reranker_status,
            "search_index": active_search_index_status,
            "knowledge_graph": active_knowledge_graph_status,
            "object_storage": active_object_storage_status,
            "system_config_path": str(active_system_config_store.config_path),
            "system_secret_path": str(active_system_config_store.secret_path),
        },
        "pending_restart": (
            database_pending
            or embedding_pending
            or vector_index_pending
            or reranker_pending
            or search_index_pending
            or knowledge_graph_pending
            or object_storage_pending
        ),
        "pending_sections": [
            section
            for section, pending in (
                ("database", database_pending),
                ("embedding", embedding_pending),
                ("vector_index", vector_index_pending),
                ("reranker", reranker_pending),
                ("search_index", search_index_pending),
                ("knowledge_graph", knowledge_graph_pending),
                ("object_storage", object_storage_pending),
            )
            if pending
        ],
        "reindex_required": (
            embedding_pending
            or vector_index_pending
            or reranker_pending
            or search_index_pending
            or knowledge_graph_pending
            or active_index_stale
        ),
        "migration_required": (
            (database_pending and saved_document.database.backend == "postgresql")
            or (active_database.mode == "postgresql" and not active_database.pgvector_available)
        ),
    }

def _push_runtime_entity_graph_candidates(
    engagement_id: str,
    task: Any,
    entities: list[dict[str, Any]],
    *,
    evidence_refs: list[str],
    version: str,
 active_knowledge_sql_store) -> None:
    """Best-effort: publish runtime observations as Knowledge Graph candidates."""

    if active_knowledge_sql_store is None:
        return
    candidates = []
    for index, entity in enumerate(entities):
        candidates.append(
            GraphCandidateRecord(
                candidate_id=f"runtime-{task.task_id}-{index}",
                source_id=f"runtime:{engagement_id}",
                version=version,
                chunk_id=f"runtime-obs:{task.task_id}",
                candidate_kind="entity",
                status=KnowledgeGraphCandidateStatus.CANDIDATE,
                confidence=0.7,
                model="runtime-observation-extractor",
                prompt_version="runtime-findings/1",
                ontology_version="netsec-knowledge-graph-extraction/1",
                payload={
                    "entity_type": entity.get("entity_type", "entity"),
                    "name": entity.get("name", ""),
                    "version": entity.get("version", ""),
                    "metadata": entity.get("metadata", {}),
                    "evidence_ref_ids": evidence_refs[:8],
                },
            )
        )
    try:
        active_knowledge_sql_store.replace_graph_candidates(
            f"runtime:{engagement_id}",
            version,
            tuple(candidates),
            replace_all_versions=False,
        )
    except Exception:  # noqa: BLE001 - graph archival must never fail the report.
        pass

def current_engagement_conversation_memory(
    engagement_id: str,
    request: ConversationMemoryQuery | None = None,
 *, active_knowledge_embedding_provider, active_store) -> ConversationMemorySnapshot:
    active_store.get_engagement(engagement_id)
    return build_conversation_memory_snapshot(
        engagement_id=engagement_id,
        events=active_store.list_events(engagement_id),
        query=request or ConversationMemoryQuery(),
        embedding_provider=active_knowledge_embedding_provider,
    )

def current_engagement_agent_runtime(
    engagement_id: str,
    *,
    lightweight: bool = False,
    force_refresh: bool = False,
    event_snapshot: tuple[AgentEvent, ...] | None = None,
 active_model_config_store, active_store) -> AgentRuntimeSnapshot:
    cache_key = f"{engagement_id}:{1 if lightweight else 0}"
    if event_snapshot is None:
        full_rebuild_events: tuple[AgentEvent, ...] | None = None
        events = tuple(active_store.list_recent_events(engagement_id, limit=600))
    else:
        # A caller that already decoded the ledger for a Host projection can
        # lend that immutable snapshot to the runtime projection.  Re-reading
        # it here doubled JSON decoding in every Host state request and made
        # InMemory/list-based stores reread the complete ledger twice.
        full_rebuild_events = tuple(event_snapshot)
        events = full_rebuild_events[-600:]
    signature = _stateful_event_signature(events)
    with _agent_runtime_cache_lock:
        cached = _agent_runtime_cache.get(cache_key)
        if not force_refresh and (
            cached is not None
            and cached[1] == signature
            and time.monotonic() - cached[0] <= _AGENT_RUNTIME_CACHE_MAX_AGE_SECONDS
        ):
            return cached[2]
    engagement = active_store.get_engagement(engagement_id)
    assets = active_store.list_assets(engagement_id)
    assessment = active_store.get_web_assessment(engagement_id)
    host_runs = active_store.list_host_runs(engagement_id)
    prebuilt = _projected_runtime_explicit_tasks(
        engagement_id,
        events,
        current_phase="unknown",
        host_runs=host_runs,
    )
    if prebuilt is not None:
        result = build_current_engagement_agent_runtime(
            engagement_id=engagement_id,
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            lightweight=lightweight,
            prebuilt_explicit_tasks=prebuilt,
            active_model_config_store=active_model_config_store,
        )
    else:
        # No warm incremental projection (e.g. process restart): the
        # 600-event recent window is NOT enough to rebuild explicit
        # tasks -- early task_created events for persistent run agents
        # fall outside it and the run agent vanishes from the snapshot,
        # so the daemon can never claim the node (deadlock).  Rebuild
        # from the full event ledger once, then keep the projection warm.
        rebuild_events = (
            full_rebuild_events
            if full_rebuild_events is not None
            else (active_store.list_events(engagement_id) or events)
        )
        result = build_current_engagement_agent_runtime(
            engagement_id=engagement_id,
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=rebuild_events,
            lightweight=lightweight,
            active_model_config_store=active_model_config_store,
        )
        if rebuild_events:
            from .agent_runtime import AgentRuntimeContextWindow

            explicit = build_runtime_explicit_tasks(
                engagement_id=engagement_id,
                events=rebuild_events,
                current_phase=result.current_phase,
                context_window=AgentRuntimeContextWindow(
                    schema_version="netsec.agent_context_window/1",
                    strategy="lightweight",
                    max_context_tokens=1,
                    estimated_input_tokens=0,
                    retained_tokens=0,
                    compressed_tokens=0,
                    raw_item_count=0,
                    retained_item_count=0,
                    compressed_item_count=0,
                    overflow_state="ok",
                    pinned_refs=(),
                    sections=(),
                ),
            )
            _store_runtime_projection(
                engagement_id,
                explicit,
                watermark=str(getattr(rebuild_events[-1], "event_id", "") or ""),
                current_phase=result.current_phase,
            )
    # Task lifecycle comes from the event reducer; lease ownership comes from the
    # row-locked lease authority.  Only active lease rows are attached, so a
    # released/expired lease cannot resurrect through this read model.
    leases = {
        task_id: lease
        for task_id, lease in active_store.list_runtime_leases(
            engagement_id
        ).items()
        if lease.status == "active"
    }
    if leases:
        result = result.model_copy(
            update={
                "tasks": tuple(
                    task.model_copy(update={"lease": leases[task.task_id]})
                    if task.task_id in leases
                    else task
                    for task in result.tasks
                )
            }
        )
    with _agent_runtime_cache_lock:
        _agent_runtime_cache[cache_key] = (time.monotonic(), signature, result)
        if len(_agent_runtime_cache) > 64:
            for key in list(_agent_runtime_cache)[:32]:
                _agent_runtime_cache.pop(key, None)
    return result

def _resolve_report_view(
    live_report: EngagementReportResponse,
    *,
    view: Literal["live", "latest", "final"],
 active_store) -> EngagementReportResponse:
    if view == "live":
        return live_report
    read_by_types = getattr(active_store, "list_events_by_types", None)
    events = tuple(
        read_by_types(
            live_report.engagement_id,
            tuple(REPORT_LIFECYCLE_EVENT_TYPES),
        )
        if callable(read_by_types)
        else active_store.list_events(live_report.engagement_id)
    )

    def _selected_for_document(document_id: str):
        projection = project_report_lifecycle(
            events,
            engagement_id=live_report.engagement_id,
            mission_id=live_report.mission_id,
            conversation_id=live_report.conversation_id,
            document_id=document_id,
        )
        return projection.latest_final if view == "final" else projection.latest

    selected = _selected_for_document(live_report.document_id)
    if selected is None:
        # No document exists in the requested language. Prefer the newest
        # persisted model-authored deliverable for this mission/conversation
        # over a language-specific live machine summary; the returned
        # ``response_language`` states the deliverable's real language.
        fallback = project_report_lifecycle(
            events,
            engagement_id=live_report.engagement_id,
            mission_id=live_report.mission_id,
            conversation_id=live_report.conversation_id,
        )
        for candidate in fallback.revisions:
            if view == "final" and candidate.status != "final":
                continue
            if candidate.status in {"superseded", "deleted"}:
                continue
            candidate_report = _report_snapshot_by_id(
                candidate.report_id,
                active_store=active_store,
            )
            if (
                candidate_report.report_kind == live_report.report_kind
                and candidate_report.report_level == live_report.report_level
            ):
                selected = candidate
                break
    if selected is None:
        if view == "latest":
            return live_report
        raise ContractViolation("no finalized report is available for this task")
    report = _report_snapshot_by_id(selected.report_id, active_store=active_store)
    # Report-writer task/lifecycle events are produced by the report itself and
    # must not make the just-written snapshot look stale.  The dedicated reader
    # anchors at the content snapshot and ignores only report-maintenance rows.
    return with_report_currentness(active_store, report)

def _transition_persisted_report(
    report_id: str,
    *,
    status: Literal["in_review", "final", "draft", "deleted"],
    actor_id: str,
    note: str = "",
 active_settings, active_store) -> EngagementReportResponse:
    current = _report_snapshot_by_id(report_id, active_store=active_store)
    if status == "in_review" and current.lifecycle_status not in {"draft", "final"}:
        raise ContractViolation("only a draft or finalized report can enter review")
    if status == "final" and current.lifecycle_status != "in_review":
        raise ContractViolation("only an in-review report can be finalized")
    if status == "draft" and current.lifecycle_status not in {"in_review", "final"}:
        raise ContractViolation("only an in-review or finalized report can be rolled back to draft")
    if status == "deleted" and current.lifecycle_status not in {"draft", "superseded"}:
        raise ContractViolation("only a draft or superseded report revision can be deleted")
    if status == "final":
        projection = _report_lifecycle_projection(
            engagement_id=current.engagement_id,
            mission_id=current.mission_id,
            conversation_id=current.conversation_id,
            document_id=current.document_id,
            active_store=active_store,
        )
        for previous_final in (item for item in projection.revisions if item.status == "final" and item.report_id != report_id):
            previous = _report_snapshot_by_id(previous_final.report_id, active_store=active_store)
            superseded, _ = transition_report(
                previous,
                status="superseded",
                actor_id=actor_id,
                note=f"Superseded by finalized revision {current.revision}.",
                superseded_by=report_id,
            )
            _append_report_lifecycle_event(superseded, actor_id=actor_id, active_store=active_store)
    transitioned, _ = transition_report(current, status=status, actor_id=actor_id, note=note)
    _append_report_lifecycle_event(transitioned, actor_id=actor_id, note=note, active_store=active_store)
    _write_report_markdown(transitioned, active_settings=active_settings)
    return transitioned


def _finalize_report_writer_draft_if_complete(
    report: EngagementReportResponse | None,
    *,
    actor_id: str,
    allow_finalize: bool,
    active_settings,
    active_store,
) -> EngagementReportResponse | None:
    """Finalize a complete writer output through the normal lifecycle.

    Partial reports remain drafts so an incomplete Host settlement can never be
    presented as a final deliverable. A complete, model/deterministically
    authored report still traverses draft -> in_review -> final through the same
    transition function used by the operator path.
    """

    if (
        report is None
        or not allow_finalize
        or bool(getattr(report, "is_partial", False))
        or not str(getattr(report, "markdown", "") or "").strip()
    ):
        return report
    current = _report_snapshot_by_id(
        report.report_id,
        active_store=active_store,
    )
    if current.lifecycle_status == "draft":
        current = _transition_persisted_report(
            current.report_id,
            status="in_review",
            actor_id=actor_id,
            note="Report Writer completed with a non-partial settlement snapshot.",
            active_settings=active_settings,
            active_store=active_store,
        )
    if current.lifecycle_status == "in_review":
        current = _transition_persisted_report(
            current.report_id,
            status="final",
            actor_id=actor_id,
            note="Automatically finalized from the complete report-writer snapshot.",
            active_settings=active_settings,
            active_store=active_store,
        )
    return current


def _create_persisted_report_draft(
    live_report: EngagementReportResponse,
    *,
    actor_id: str,
    note: str = "",
    in_place: bool = False,
    attach_narrative: bool = True,
 active_model_config_store, active_settings, active_store) -> EngagementReportResponse:
    projection = _report_lifecycle_projection(
        engagement_id=live_report.engagement_id,
        mission_id=live_report.mission_id,
        conversation_id=live_report.conversation_id,
        document_id=live_report.document_id,
        active_store=active_store,
    )
    revision = max((item.revision for item in projection.revisions), default=0) + 1
    next_report_id = report_revision_id(live_report.document_id, revision)
    open_revisions = tuple(item for item in projection.revisions if item.status in {"draft", "in_review"})
    prior_open_snapshot = (
        _report_snapshot_by_id(open_revisions[0].report_id, active_store=active_store)
        if in_place and open_revisions
        else None
    )
    supersedes_report_id = open_revisions[0].report_id if open_revisions else ""
    supersede_open_revisions = True
    if in_place and open_revisions:
        # Refresh the open draft **in place** instead of minting a revision.
        #
        # Measured on eng_v2d_accept_20260914_dvwa_full_r6: one document was
        # re-created 12 times (others 4 and 3), 22 `report.draft_created` /
        # 16 `report.superseded` events in a single run -- because every stage
        # boundary changed the material signal, so "only on change" gating could
        # not help.  Reusing the open revision keeps one draft per document while
        # the run is live; the frozen-revision guarantee still holds for anything
        # an operator submits or reviews, and the markdown is rewritten so the
        # live summary never goes stale.
        revision = int(open_revisions[0].revision)
        next_report_id = str(open_revisions[0].report_id)
        supersedes_report_id = ""
        supersede_open_revisions = False
    # A full LLM-authored report (report_writer) already *is* the document:
    # attaching a generic narrative would re-render the markdown from the
    # sections and throw the model's prose away.  The writer passes
    # attach_narrative=False for exactly that reason; the stage-boundary and
    # manual drafts keep the behaviour of attaching a short overview.
    narrative_report = (
        _with_report_narrative(live_report, active_model_config_store=active_model_config_store)
        if attach_narrative and live_report.sections
        else live_report
    )
    draft, _lifecycle = create_report_draft(
        narrative_report,
        revision=revision,
        actor_id=actor_id,
        note=note,
        supersedes_report_id=supersedes_report_id,
    )
    if (
        prior_open_snapshot is not None
        and str(prior_open_snapshot.markdown or "").strip()
        and not str(draft.markdown or "").strip()
    ):
        # An automatic live-summary refresh must never erase a model-authored
        # body.  Returning the prior immutable snapshot also avoids emitting a
        # same-revision lifecycle event that would hide the writer's markdown.
        return prior_open_snapshot
    if supersede_open_revisions:
        for current in open_revisions:
            prior = _report_snapshot_by_id(current.report_id, active_store=active_store)
            superseded, _ = transition_report(
                prior,
                status="superseded",
                actor_id=actor_id,
                note=f"Superseded by report revision {revision}.",
                superseded_by=next_report_id,
            )
            _append_report_lifecycle_event(superseded, actor_id=actor_id, active_store=active_store)
    if in_place and open_revisions and supersedes_report_id == "":
        # An in-place refresh that reproduces the same document (same revision,
        # same markdown hash) is not a lifecycle change: emitting another
        # ``report.draft_created`` event only inflated the event stream (r10: 11
        # draft events for 4 documents, 6 of them for one document).
        prior_snapshot = _report_snapshot_by_id(next_report_id, active_store=active_store)
        if str(getattr(prior_snapshot, "markdown_sha256", "") or "") == draft.markdown_sha256:
            return prior_snapshot
    _append_report_lifecycle_event(draft, actor_id=actor_id, note=note, active_store=active_store)
    _write_report_markdown(draft, active_settings=active_settings)
    return draft

def current_engagement_readiness(engagement_id: str, *, active_knowledge_catalog_store, active_knowledge_sql_store, active_mcp_connector_store, active_model_config_store, active_settings, active_skill_draft_store, active_skill_registry, active_store) -> ReadinessResponse:
    engagement = active_store.get_engagement(engagement_id)
    assets = active_store.list_assets(engagement_id)
    assessment = active_store.get_web_assessment(engagement_id)
    host_runs = active_store.list_host_runs(engagement_id)
    events = active_store.list_events(engagement_id)
    signature = _stateful_event_signature(events)
    with _readiness_cache_lock:
        cached = _readiness_cache.get(engagement_id)
        if cached is not None and cached[1] == signature and time.monotonic() - cached[0] <= _READINESS_CACHE_MAX_AGE_SECONDS:
            return cached[2]
    model_provider_error = None
    try:
        model_provider = active_model_config_store.get_role_status("host_pentest")
        role_profiles = active_model_config_store.list_role_statuses()
    except ValueError as exc:
        model_provider = None
        role_profiles = ()
        model_provider_error = str(exc)
    flow_state = _build_flow_state(
        engagement_id,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        model_provider=model_provider,
        events=events,
    )
    knowledge_entries = active_knowledge_catalog_store.list_catalog(
        statuses=tuple(KnowledgeStatus),
        include_expired=True,
    )
    knowledge_schema = (
        active_knowledge_sql_store.schema_status()
        if active_knowledge_sql_store is not None
        else None
    )
    web_tool_safety = _build_agent_safety_policy(
        agent_role="web_asset_intelligence",
        flow_state=flow_state,
        host_run=None,
        scope_snapshot=engagement.scope_snapshot,
    )
    host_tool_safety = _build_agent_safety_policy(
        agent_role="host_pentest",
        flow_state=flow_state,
        host_run=host_runs[-1] if host_runs else None,
        scope_snapshot=engagement.scope_snapshot,
    )
    agent_tool_catalogs = (
        build_agent_tool_catalog(
            agent_role="web_asset_intelligence",
            current_phase=flow_state.current_phase,
            tools_path=active_settings.tools_path,
            mcp_servers_path=active_mcp_connector_store.catalog_path(),
            allowed_tool_groups=web_tool_safety.allowed_tool_groups,
            blocked_tool_groups=web_tool_safety.blocked_tool_groups,
            include_hidden=False,
            include_unregistered=True,
            required_tool_ids=_required_tool_ids("web_asset_intelligence", flow_state.current_phase),
        ),
        build_agent_tool_catalog(
            agent_role="host_pentest",
            current_phase=flow_state.current_phase,
            tools_path=active_settings.tools_path,
            mcp_servers_path=active_mcp_connector_store.catalog_path(),
            allowed_tool_groups=host_tool_safety.allowed_tool_groups,
            blocked_tool_groups=host_tool_safety.blocked_tool_groups,
            include_hidden=False,
            include_unregistered=True,
            required_tool_ids=_required_tool_ids("host_pentest", flow_state.current_phase),
        ),
    )
    result = build_readiness_summary(
        settings=active_settings,
        engagement=engagement,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        events=events,
        flow_state=flow_state,
        model_provider=model_provider,
        model_provider_error=model_provider_error,
        role_profiles=role_profiles,
        passive_tools=LocalPassiveCommandRunner().inspect_tools(),
        web_surface_tools=LocalWebSurfaceCommandRunner().inspect_tools(),
        approved_skill_count=len(active_skill_registry.list_skills(statuses=(SkillStatus.APPROVED,))),
        skill_draft_count=len(active_skill_draft_store.list_draft_records()),
        knowledge_source_count=len(knowledge_entries),
        knowledge_schema_status=knowledge_schema,
        agent_tool_catalogs=agent_tool_catalogs,
    )
    with _readiness_cache_lock:
        _readiness_cache[engagement_id] = (time.monotonic(), signature, result)
        if len(_readiness_cache) > 64:
            for key in list(_readiness_cache)[:32]:
                _readiness_cache.pop(key, None)
    return result

def _tenant_owner_from_request(request: Request, *, active_auth_backend, active_settings) -> tuple[str | None, bool]:
    """Resolve the acting tenant from the request.

    auth_enabled=False (legacy/tests) -> system mode, no filtering.
    auth_enabled=True -> admin sees everything (None filter); regular
    users only see engagements they own (owner_user_id filter).
    """
    if not active_settings.auth_enabled:
        return None, True
    try:
        current = active_auth_backend.resolve_bearer(request.headers.get("authorization"))
    except Exception:
        current = None
    if current is None:
        return None, False
    is_admin = str(getattr(current, "role", "") or "") == "admin"
    if is_admin:
        return None, True
    return str(getattr(current, "user_id", "") or ""), False



def _load_mission_report_scopes() -> dict[str, dict[str, str]]:
    try:
        raw = _mission_report_scope_path().read_text(encoding="utf-8")
        payload = json.loads(raw)
        return {str(k): {str(kk): str(vv) for kk, vv in dict(v).items()} for k, v in dict(payload).items()}
    except Exception:  # noqa: BLE001 - best-effort cache
        return {}


def _readable_scope(scope: Any) -> dict[str, Any]:
    # The dossier used to hand the report writer the raw scope document, so the model echoed its
    # field names into the narrative ("拒绝模式：无（denied_patterns 为空）", "凭据：credential_ref_count
    # = 0").  A field name is not a fact a reader needs; the fact is what the field says.
    if not isinstance(scope, dict):
        return {}
    quotas = scope.get("quotas") if isinstance(scope.get("quotas"), dict) else {}
    # One vocabulary, two readers: the renderer (``reporting._scope_section``) and this dossier
    # shaper used to keep separate copies of the same labels.
    quota_labels = QUOTA_LABELS["zh-CN"]
    risk_modes = RISK_MODE_LABELS["zh-CN"]
    return {
        "项目名": str(scope.get("title") or ""),
        "授权根": list(scope.get("allowed_roots") or ()),
        "风险模式": risk_modes.get(
            str(scope.get("risk_mode") or ""), str(scope.get("risk_mode") or "未设置")
        ),
        "拒绝模式": list(scope.get("denied_patterns") or ()),
        "配额上限": {quota_labels.get(key, key): value for key, value in sorted(quotas.items())},
        "凭据条数": len(scope.get("credential_refs") or ()),
        "证明通道": list(scope.get("proof_channels") or ()),
        "任务目标": str(scope.get("objectives") or ""),
        "补充说明": str(scope.get("roe_notes") or ""),
    }


def _readable_results_dossier(dossier: dict[str, Any]) -> dict[str, Any]:
    def _material_readable(m: dict[str, Any]) -> str:
        parts = []
        for label, key in (
            ("工具", "tool_id"),
            ("方法", "method"),
            ("URL", "url"),
            ("命令", "command"),
            ("摘要", "summary"),
            ("关键事实", "facts"),
        ):
            val = str(m.get(key) or "").strip()
            if val:
                parts.append(f"{label}: {val}")
        return _report_bounded_sentences(" | ".join(parts), 320)

    def _finding_readable(item: dict[str, Any], index: int, *, candidate: bool = False) -> dict[str, Any]:
        status = "已由 Host 验证" if item.get("verified") else "候选"
        if candidate:
            # Candidates are compressed so the full confirmed list always
            # fits inside the bounded prompt context (truncation previously
            # dropped verified findings, producing reports with only two
            # confirmed entries).  Compression must still retain the evidence
            # pointer: dropping it made the writer state that candidates had no
            # evidence even though every row in the API carried evidence ids.
            number_map = dossier.get("evidence_number_map") or {}
            evidence_ids = list(item.get("evidence_ids") or ())[:12]
            numbered = [
                f"证据 {number_map[evidence_id]}"
                for evidence_id in evidence_ids
                if number_map.get(evidence_id)
            ]
            return {
                "序号": index,
                "标题": str(item.get("title") or ""),
                "类别": str(item.get("category_label") or item.get("category") or ""),
                "风险等级": str(item.get("risk_level") or ""),
                "目标": str(item.get("target") or ""),
                "参数": str(item.get("param") or ""),
                "方法": str(item.get("method") or ""),
                "测试方式": str(item.get("test_tool") or ""),
                "证据引用": (
                    "、".join(numbered)
                    if numbered
                    else (
                        "、".join(
                            f"证据 {offset}"
                            for offset in range(1, len(evidence_ids) + 1)
                        )
                        if evidence_ids
                        else "-"
                    )
                ),
                "状态": status,
                "待验证项": _report_bounded_sentences(item.get("verification_summary") or item.get("description") or "", 240),
            }
        target = str(item.get("target") or "").strip()
        method = str(item.get("method") or "").strip()
        param = str(item.get("param") or "").strip()
        notes = list(dict.fromkeys(str(x) for x in (item.get("evidence_notes") or ())))
        targets = list(dict.fromkeys(str(x) for x in (item.get("evidence_targets") or ())))
        methods = list(dict.fromkeys(str(x) for x in (item.get("evidence_methods") or ())))
        if not target and targets:
            target = targets[0]
        if not method:
            method = methods[0] if methods else ""
            if not method:
                for note in notes:
                    upper = note.upper()
                    for m in ("POST", "GET", "PUT", "DELETE", "PATCH"):
                        if m in upper:
                            method = m
                            break
                    if method:
                        break
        evidence_ids = list(item.get("evidence_ids") or ())[:12]
        material_dicts = [
            dict(m) for m in (item.get("evidence_material") or ())
            if isinstance(m, dict) and any(m.get(k) for k in ("tool_id", "method", "url", "command", "summary", "facts"))
        ]
        material = list(dict.fromkeys(_material_readable(m) for m in material_dicts))

        # Backfill target / method from the actual probe material so the
        # report writer never has to fall back to "-".
        if not target:
            for m in material_dicts:
                raw_url = str(m.get("url") or "").strip()
                if raw_url:
                    try:
                        parsed = urlparse(raw_url if "://" in raw_url else f"//{raw_url}")
                        target = f"{parsed.scheme or 'http'}://{parsed.netloc}" if parsed.netloc else raw_url
                    except Exception:  # noqa: BLE001 - best-effort target backfill
                        target = raw_url
                    break
        if not method:
            for m in material_dicts:
                mm = str(m.get("method") or "").strip()
                if mm:
                    method = mm
                    break
        if not param:
            for m in material_dicts:
                mp = str(m.get("param") or "").strip()
                if mp:
                    param = mp
                    break
        if not material:
            for note in notes:
                material.append(_report_bounded_sentences(note, 180))
        if not material:
            material.append(_report_bounded_sentences(item.get("verification_summary") or item.get("description") or "", 300))
        material = material[:5]
        poc = str(item.get("poc") or "").strip()
        repro = str(item.get("repro") or "").strip()
        if not poc or not repro:
            action_tokens = ("POST", "GET", "http", "curl", "sqlmap", "payload", "canary", "=", "&", "?" )
            candidate = None
            for m in material_dicts:
                for key in ("command", "summary", "url"):
                    val = str(m.get(key) or "").strip()
                    if val and any(t in val.upper() or t in val for t in action_tokens):
                        candidate = val
                        break
                if candidate:
                    break
            if not candidate:
                candidate = next((m for m in material if any(t in m.upper() or t in m for t in action_tokens)), None)
            if not candidate:
                candidate = material[0] if material else ""
            if not poc:
                poc = candidate
            if not repro:
                repro = candidate
        number_map = dossier.get("evidence_number_map") or {}
        numbered = [
            f"证据 {number_map[eid]}"
            for eid in evidence_ids
            if number_map.get(eid)
        ]
        evidence_refs_readable = (
            "、".join(numbered)
            if numbered
            else "、".join(f"证据 {i}" for i in range(1, len(evidence_ids) + 1))
        )
        if evidence_refs_readable:
            evidence_refs_readable += "（详见证据浏览器）"
        else:
            evidence_refs_readable = "-"
        return {
            "序号": index,
            "标题": str(item.get("title") or ""),
            "类别": str(item.get("category_label") or item.get("category") or ""),
            "CWE": str(item.get("cwe") or ""),
            "原始风险等级": str(item.get("risk_level") or ""),
            "已声明的风险等级": str(item.get("risk_level") or "未声明"),
            "已声明的 CVSS": (
                f"{item.get('cvss_score')}（{item.get('cvss_vector')}）"
                if item.get("cvss_score") is not None
                else "未声明"
            ),
            "目标": target or "-",
            "参数": param or "-",
            "方法": method or "-",
            "状态": status,
            "现有描述": _report_bounded_sentences(item.get("description") or "", 300),
            "影响": _report_bounded_sentences(item.get("impact") or "", 260),
            "现有 PoC": _report_bounded_sentences(poc, 260),
            "现有复现": _report_bounded_sentences(repro, 260),
            "测试方式": str(item.get("test_tool") or ""),
            "验证摘要": _report_bounded_sentences(item.get("verification_summary") or "", 360),
            "证据引用（可读）": evidence_refs_readable,
            "证据素材": material,
            "修复建议": _report_bounded_sentences(item.get("remediation") or "", 300),
        }

    # Pass each confirmed finding individually with its full fields
    # (evidence ids, target, param, method). Class-level merging produced
    # generic titles like "其他（目标）" and dropped evidence refs.
    verified_findings = dossier.get("verified_findings") or []
    confirmed = [
        _finding_readable(item, index)
        for index, item in enumerate(verified_findings, start=1)
    ]
    candidates = [
        _finding_readable(item, index, candidate=True)
        for index, item in enumerate(dossier.get("candidate_findings", []), start=1)
    ]

    def _risk_counts(items: list[dict[str, Any]]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in items:
            level = str(item.get("原始风险等级") or item.get("风险") or "info").lower()
            counts[level] = counts.get(level, 0) + 1
        return counts
    judgements: list[dict[str, Any] | str] = []
    evidence_number_map = dossier.get("evidence_number_map") or {}
    for row in dossier.get("judgement_rows", []):
        summary = str(row.get("summary") or "")
        if any(token in summary for token in ("机器裁决", "Machine verdict", "Benchmark proof submission", "判定提交")):
            judgements.append(summary[:400])
            continue
        status = str(row.get("status") or "").strip().lower()
        if status not in {
            "accepted",
            "refuted",
            "inconclusive",
            "needs_evidence",
            "not_attempted",
        }:
            continue
        evidence_numbers = [
            evidence_number_map[evidence_id]
            for evidence_id in (row.get("proof_refs") or ())
            if evidence_number_map.get(evidence_id)
        ]
        judgements.append(
            {
                "判定": {
                    "accepted": "接受",
                    "refuted": "否定",
                    "inconclusive": "证据不足",
                    "needs_evidence": "需要补充证据",
                    "not_attempted": "未尝试",
                }[status],
                "类别": str(
                    row.get("category")
                    or row.get("claim_kind")
                    or ""
                ),
                "目标": str(row.get("target") or ""),
                "证据": (
                    "、".join(f"证据 {number}" for number in evidence_numbers)
                    if evidence_numbers
                    else "-"
                ),
                "理由": _report_bounded_sentences(summary, 360),
            }
        )
    return {
        "项目名": dossier.get("project_name", ""),
        "确认发现数": dossier.get("confirmed_count", 0),
        "候选发现数": len(candidates),
        "最高风险": dossier.get("highest_risk", "none"),
        "目标": dossier.get("targets", []),
        # Labelled, not the raw document: whatever key names survive here are what the model
        # tends to quote back into the narrative (C.50).
        "授权范围": _readable_scope(dossier.get("scope")),
        "证明通道": dossier.get("proof_channels", []),
        "提交次数": len(dossier.get("submission_rows", [])),
        "已确认漏洞": confirmed,
        "候选发现与观察": candidates,
        "风险统计": {
            "已确认": _risk_counts(confirmed),
            "候选": _risk_counts(candidates),
        },
        "判定反馈": judgements,
        "执行完整性与目标影响": [
            {
                "运行": str(item.get("run_id") or ""),
                "Host 终态": str(item.get("host_terminal_status") or ""),
                "失败归属": str(item.get("failure_owner") or ""),
                "失败原因": str(item.get("terminal_reason") or ""),
                "安全分类": str(item.get("security_classification") or ""),
                "目标可用性结论": str(item.get("target_availability_conclusion") or ""),
                "目标影响 finding": list(item.get("target_impact_finding_ids") or []),
                "报告边界": str(item.get("reporting_note") or ""),
            }
            for item in (dossier.get("execution_integrity_rows") or [])
            if isinstance(item, dict)
        ],
        "执行时间线": list(dossier.get("timeline_rows") or [])[:30],
        "报告事实": _report_context_readable(dossier.get("report_context") or {}),
    }


def _readable_audit_dossier(dossier: dict[str, Any]) -> dict[str, Any]:
    metrics = dossier.get("audit_metrics", {})
    stats = dossier.get("aggregated_stats", {})
    stage_stats = dossier.get("stage_stats") or []
    timeline = dossier.get("timeline_rows") or []
    host_runs = dossier.get("host_run_rows") or []
    evidence_rows = dossier.get("evidence_rows") or []
    agent_actions = dossier.get("agent_action_rows") or []
    return {
        "项目名": dossier.get("project_name", ""),
        "基础指标": {
            "目标数": int(metrics.get("asset_count") or 0),
            "确认发现数": int(dossier.get("confirmed_count") or 0),
            "候选发现数": int(dossier.get("candidate_count") or 0),
            "证据数": int(metrics.get("evidence_ref_count") or 0),
            "Host 运行数": int(metrics.get("host_run_count") or 0),
            "运行状态": (
                f"完成 {int(metrics.get('completed_host_run_count') or 0)} / "
                f"失败 {int(metrics.get('failed_host_run_count') or 0)} / "
                f"暂停 {int(metrics.get('paused_host_run_count') or 0)} / "
                f"取消 {int(metrics.get('cancelled_host_run_count') or 0)}"
            ),
        },
        "模型与成本": {
            "统计口径": (
                "模型调用、Token、缓存、耗时与成本来自报告生成开始前的运行账本；"
                "不包含随后撰写本报告自身产生的模型调用。"
            ),
            "模型调用数": int(stats.get("model_call_count") or 0),
            "完成调用": int(stats.get("completed_calls") or 0),
            "失败调用": int(stats.get("failed_calls") or 0),
            "工具调用数": int(stats.get("tool_call_count") or 0),
            "Token 总量": int(stats.get("total_tokens") or 0),
            "提示 Token": int(
                stats.get("prompt_tokens")
                or (
                    int(stats.get("cached_prompt_tokens") or 0)
                    + int(stats.get("uncached_prompt_tokens") or 0)
                )
            ),
            "完成 Token": int(stats.get("completion_tokens") or 0),
            "缓存命中 Token": int(stats.get("cached_prompt_tokens") or 0),
            "未命中 Token": int(stats.get("uncached_prompt_tokens") or 0),
            "缓存命中率": f"{float(stats.get('cache_hit_rate') or 0) * 100:.1f}%",
            "累计耗时毫秒": int(stats.get("duration_ms") or 0),
            "估算成本（USD）": round(float(stats.get("estimated_cost_usd") or 0.0), 6),
        },
        "分阶段模型与工具统计": [
            {
                "阶段": str(item.get("stage") or item.get("stage_id") or ""),
                "模型调用": int(item.get("model_call_count") or 0),
                "完成": int(item.get("completed_calls") or 0),
                "失败": int(item.get("failed_calls") or 0),
                "Token": int(item.get("total_tokens") or 0),
                "缓存命中": int(item.get("cached_prompt_tokens") or 0),
                "工具调用": int(item.get("tool_call_count") or 0),
                "耗时毫秒": int(item.get("duration_ms") or 0),
                "估算成本（USD）": round(float(item.get("estimated_cost_usd") or 0.0), 6),
            }
            for item in stage_stats
        ],
        "执行时间线（按阶段汇总）": [
            {
                "阶段": str(item.get("阶段") or item.get("stage") or item.get("node") or ""),
                "推进次数": int(item.get("推进次数") or item.get("count") or 0),
                "状态分布": str(item.get("状态分布") or item.get("statuses") or ""),
                "起止": str(item.get("起止") or item.get("window") or ""),
                "耗时": str(item.get("耗时") or item.get("duration") or ""),
            }
            for item in timeline
        ],
        "Host 运行记录": [
            {
                "run_id": str(item.get("run_id") or ""),
                "状态": str(item.get("status") or ""),
                "目标": str(item.get("target") or ""),
                "Token 总量": int(item.get("llm_total_tokens") or 0),
                "缓存命中 Token": int(item.get("llm_cached_prompt_tokens") or 0),
                "缓存命中率": f"{float(item.get('llm_cache_hit_rate') or 0) * 100:.1f}%",
                "执行入口": str(item.get("graph_entrypoint") or ""),
                "证据同步数": int(item.get("evidence_sync_count") or 0),
                "结束说明": _report_bounded_sentences(
                    item.get("last_message") or "",
                    500,
                ),
            }
            for item in host_runs
        ],
        "证据与产物": [
            {
                "run_id": str(item.get("run_id") or ""),
                "证据引用数": int(item.get("evidence_ref_count") or 0),
                "产物数": int(item.get("artifact_count") or 0),
                "检查点数": int(item.get("checkpoint_count") or 0),
                "快照正常": bool(item.get("snapshot_ok")),
                "最新摘要": _report_bounded_sentences(item.get("latest_recap_headline") or "", 200),
            }
            for item in evidence_rows
        ],
        "Agent 动作": [
            {
                "类型": str(item.get("action_type") or ""),
                "状态": str(item.get("status") or ""),
                "风险": str(item.get("risk") or ""),
                "建议操作": _report_bounded_sentences(item.get("operator_action") or "", 200),
            }
            for item in agent_actions
        ],
        "审计事件数": int(metrics.get("event_count") or 0),
        "报告事实": _report_context_readable(
            dossier.get("report_context") or {},
        ),
    }


def _runtime_session_fork_source_task(
    snapshot: AgentRuntimeSnapshot,
    session: AgentRuntimeSession,
    *,
    source_task_id: str = "",
) -> AgentRuntimeTask:
    tasks = _runtime_session_tasks(snapshot, session, include_child_tasks=True)
    if source_task_id.strip():
        source = next((task for task in tasks if task.task_id == source_task_id.strip()), None)
        if source is None:
            raise ContractViolation(
                f"source task {source_task_id} is not part of runtime session {session.session_id}"
            )
        return source
    source = next((task for task in tasks if task.task_id == session.root_task_id), None)
    if source is None:
        raise ContractViolation(f"runtime session {session.session_id} has no root task to fork")
    return source


def _fork_host_target_session(
    *,
    engagement_id: str,
    session: AgentRuntimeSession,
    request: AgentRuntimeSessionControlRequest,
    source: AgentRuntimeTask,
    runtime: Any,
    current_runtime: Any,
) -> AgentRuntimeSessionMutationResponse:
    """Clone one persistent Host target state into an independent branch."""

    source_run = runtime.active_store.get_host_run(
        engagement_id,
        str(source.host_run_id or ""),
    )
    source_state_document = runtime.active_store.get_host_target_state(
        engagement_id,
        source_run.run_id,
    )
    if not isinstance(source_state_document, dict):
        raise ContractViolation(
            "Host target fork requires a durable target-session state"
        )
    source_state = HostTargetLoopState.model_validate(
        source_state_document
    )
    forked_task = task_from_retry_request(
        source,
        AgentRuntimeTaskRetryRequest(
            branch_mode="fork",
            status="ready",
            title=f"Fork: {source.title}",
            objective=source.objective,
            next_action="continue_forked_host_target_session",
            reason=request.reason or f"fork Host target session {session.session_id}",
            actor_id=request.actor_id,
            metadata={
                **request.metadata,
                "session_control_action": "fork",
                "source_session_id": session.session_id,
                "requested_source_task_id": request.source_task_id,
                "source_host_run_id": source_run.run_id,
                "fork_state_source": "host_target_state",
            },
        ),
        engagement_id=engagement_id,
    )
    branch_id = str(forked_task.branch_id or "")
    new_run_id = stable_product_id(
        "host_run_fork",
        source_run.run_id,
        branch_id,
    )
    run_isolation = RunIsolation(
        run_namespace=new_run_id,
        evidence_namespace=f"fork:{new_run_id}",
        approval_queue_id=f"approval:{new_run_id}",
        budget_token_limit=source_run.handoff.run_isolation.budget_token_limit,
    )
    handoff = source_run.handoff.model_copy(
        update={
            "handoff_id": stable_product_id(
                "handoff_fork",
                source_run.handoff.handoff_id,
                branch_id,
            ),
            "run_isolation": run_isolation,
        }
    )
    forked_host_run = HostRunRecord(
        run_id=new_run_id,
        engagement_id=engagement_id,
        mission_id=forked_task.mission_id or source_run.mission_id,
        conversation_id=forked_task.conversation_id,
        graph_run_id=forked_task.graph_run_id,
        handoff=handoff,
        graph_entrypoint="host_target_loop",
    )
    runtime.active_store.create_host_run(
        forked_host_run,
        actor=request.actor_id,
    )
    forked_task = forked_task.model_copy(
        update={
            "host_run_id": new_run_id,
            "metadata": {
                **{
                    key: value
                    for key, value in forked_task.metadata.items()
                    if key
                    not in {
                        "agent_execution_id",
                        "failure_attribution",
                        "failure_attribution_refs",
                        "failure_category",
                        "host_target_checkpoint_event_id",
                        "host_target_loop_reason",
                        "host_target_loop_status",
                        "host_target_model_usage",
                        "host_target_open_obligation_ids",
                        "host_target_phase_label",
                        "host_target_turn_index",
                        "independent_evidence_verification",
                        "judge_required",
                        "last_heartbeat_at",
                        "last_heartbeat_message",
                        "last_summary",
                        "last_worker_report_artifact_refs",
                        "last_worker_report_at",
                        "last_worker_report_id",
                        "last_worker_report_metrics",
                        "last_worker_report_summary",
                        "lease_holder_id",
                        "lease_id",
                        "lease_note",
                        "lease_release_reason",
                        "lease_released_at",
                        "lease_status",
                        "lease_worker_id",
                        "repair_actions",
                        "reflection_required",
                        "tool_loop_execution_id",
                        "tool_loop_turn_id",
                        "worker_report_id",
                        "worker_reported_release",
                        "worker_runner",
                    }
                },
                "execution_owner": "agent_worker",
                "target_agent_task": True,
                "host_target_loop": True,
                "agent_loop": "host_target_session_v1",
                "target_phase": "observe",
                "requires_explicit_host_runtime_start": False,
                "host_run_id": new_run_id,
                "handoff_id": handoff.handoff_id,
                "source_host_run_id": source_run.run_id,
                "source_task_id": source.task_id,
                "branch_id": branch_id,
                "host_target_turn_index": 0,
                "host_target_phase_label": source_state.phase_label,
            },
        }
    )
    budget = {
        key: value
        for key, value in source_state.budget.items()
        if key
        not in {
            "tool_calls_used",
            "claim_uncached_baseline",
            "claim_uncached_remaining",
            "claim_repair_active",
            "claim_repair_obligation_ids",
            "claim_repair_deferred_obligation_ids",
            "claim_repair_safe_drafts",
            "claim_repair_tool_turns_remaining",
            "claim_repair_tool_calls_remaining",
            "claim_contract_failure_counts",
            "claim_contract_hard_repair_ids",
            "claim_lane_cooldown_signatures",
            "claim_lane_cooldown_until_turn",
            "claim_submission_cooldown_obligation_ids",
            "claim_submission_cooldown_until_turn",
            "cross_turn_duplicate_action_suppressed_count",
            "consecutive_model_contract_failures",
            "contract_repair_without_tools",
            "coverage_disposition",
            "effective_turn_limit",
            "exhausted_reason",
            "failure_traceback",
            "failure_type",
            "failure_reason",
            "last_target_success_turn",
            "mandatory_proof_checkpoint_signature",
            "mandatory_proof_deadline_phase",
            "mandatory_proof_deadline_turn",
            "mandatory_proof_turns_remaining",
            "model_contract_failures",
            "model_contract_failure_signature",
            "model_contract_failure_signature_counts",
            "proof_budget_handoff_done",
            "proof_budget_handoff_reason",
            "proof_budget_handoff_turn",
            "proof_tail_baseline_accepted_count",
            "proof_tail_baseline_blocking_debt_count",
            "proof_tail_baseline_debt_count",
            "proof_tail_baseline_evidence_turn",
            "proof_tail_end_turn",
            "proof_tail_granted_turn",
            "proof_tail_reason",
            "proof_tail_segments",
            "proof_tail_turns",
            "proof_tail_used",
            "resume_count",
            "settlement_basis_engagement_uncached_remaining",
            "settlement_basis_max_turns",
            "settlement_basis_per_run_token_budget",
            "settlement_mode",
            "settlement_phase_before",
            "settlement_reopened_reason",
            "settlement_token_reserve",
            "settlement_unresolved_coverage_requirements",
            "settlement_unresolved_obligation_ids",
            "settlement_unreviewed_units",
            "settlement_unvisited_endpoints",
            "settlement_partial_closeout_turn_reason",
            "tool_repair_facts",
            "transient_failure_recovery",
            # Session identity is bound to the source run id. A fork is a new
            # Host run identity and must recompute this fingerprint at runner
            # entry; copying it makes the first worker turn fail closed with
            # target_session_identity_changed.
            "session_identity",
            "session_identity_fingerprint",
            "preflight_at_start",
            "runtime_build",
            "runtime_model",
        }
    }
    budget["max_turns"] = max(
        int(budget.get("max_turns") or 0),
        32,
    )
    if str(request.metadata.get("fork_mode") or "").strip() == "settlement_only":
        # A settlement-only fork reuses frozen evidence and must not spend its
        # fresh turn window rediscovering the target. Freeze proof tools and
        # expose the same bounded closeout phase used by the normal settle tail.
        budget["settlement_mode"] = True
        budget["max_turns"] = 16
        budget["proof_budget_handoff_done"] = True
        budget["proof_budget_handoff_turn"] = 0
        budget["proof_budget_handoff_reason"] = "settlement_only_fork"
        budget["max_settlement_turns"] = max(
            int(budget.get("max_settlement_turns") or 0),
            16,
        )
    branch_state = source_state.model_copy(
        deep=True,
        update={
            "engagement_id": engagement_id,
            "mission_id": forked_task.mission_id or "",
            "host_run_id": new_run_id,
            "turn_index": 0,
            "terminal_status": "",
            "loop_condition": "",
            "pending_tool_calls": [],
            "pending_gate": {},
            "claim_submissions": [],
            # A branch starts a new model conversation from the durable target
            # state.  Keeping the source transcript made stale repair prose,
            # source-branch prompt tokens and its compaction history part of the
            # new run's readings.  Evidence, hypotheses and obligations remain.
            "transcript": [],
            "last_judge_feedback": [],
            "subagents": {},
            "subagent_messages": [],
            "model_usage": {},
            "budget": budget,
            "memory": [
                *source_state.memory,
                {
                    "kind": "host_target_fork",
                    "source_host_run_id": source_run.run_id,
                    "source_task_id": source.task_id,
                    "branch_id": branch_id,
                    "reason": request.reason,
                },
            ],
            "context_metrics": [
                {
                    "kind": "host_target_fork",
                    "source_host_run_id": source_run.run_id,
                    "source_turn_index": source_state.turn_index,
                    "branch_id": branch_id,
                },
            ],
        },
    )
    runtime.active_store.save_host_target_state(
        engagement_id,
        new_run_id,
        branch_state.model_dump(mode="json"),
    )
    started_run = runtime.active_host_scheduler.start_host_run(
        engagement_id,
        new_run_id,
        actor=request.actor_id,
    )
    events = [
        emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="host.session.forked",
            actor=request.actor_id,
            run_id=new_run_id,
            mission_id=forked_task.mission_id,
            conversation_id=forked_task.conversation_id,
            graph_run_id=forked_task.graph_run_id,
            payload={
                "schema_version": "netsec.host_target_session_fork/1",
                "source_host_run_id": source_run.run_id,
                "forked_host_run_id": new_run_id,
                "source_state_turn_index": source_state.turn_index,
                "branch_id": branch_id,
                "reason": request.reason,
            },
        ),
        emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="agent_runtime.task_created",
            actor=request.actor_id,
            run_id=new_run_id,
            mission_id=forked_task.mission_id,
            conversation_id=forked_task.conversation_id,
            graph_run_id=forked_task.graph_run_id,
            payload={"task": forked_task.model_dump(mode="json")},
        ),
        emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="agent_runtime.session_forked",
            actor=request.actor_id,
            run_id=new_run_id,
            mission_id=forked_task.mission_id,
            conversation_id=forked_task.conversation_id,
            graph_run_id=forked_task.graph_run_id,
            payload={
                "schema_version": "netsec.agent_runtime_session_control/1",
                "session_id": forked_task.session_id,
                "source_session_id": session.session_id,
                "source_task_id": source.task_id,
                "requested_source_task_id": request.source_task_id,
                "forked_task_id": forked_task.task_id,
                "branch_id": branch_id,
                "source_host_run_id": source_run.run_id,
                "forked_host_run_id": started_run.run_id,
                "fork_state_source": "host_target_state",
                "reason": request.reason,
                "metadata": request.metadata,
            },
        ),
    ]
    # Forking into a running Host branch is itself an execution request.  The
    # source session commonly ended because the worker pool auto-paused after a
    # failed/terminal run; leaving the default "unchanged" then cancelled the
    # brand-new ready fork as ``pool_disabled`` before it could execute.  An
    # explicit pause remains respected; unchanged now means "ensure a driver".
    pool_control = (
        "resume"
        if request.worker_pool_control == "unchanged"
        else request.worker_pool_control
    )
    worker_pool_status = _apply_session_worker_pool_control(
        engagement_id,
        control=pool_control,
        actor_id=request.actor_id,
        reason=request.reason or f"operator forked session {session.session_id}",
        events=events,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
    )
    if pool_control != "pause":
        # Projection mode does not have a separate daemon tick that notices a
        # brand-new forked task. Schedule the authoritative single-task driver
        # explicitly, or the HostRunRecord says "running" while its real task
        # waits forever in "ready".
        _schedule_control_plane_worker_after_graph(
            engagement_id=engagement_id,
            actor_id=request.actor_id,
            source="host_target_session_fork",
            runtime=runtime,
        )
    updated_snapshot = current_runtime(
        engagement_id,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
    )
    return AgentRuntimeSessionMutationResponse(
        engagement_id=engagement_id,
        session=_runtime_session_by_id(updated_snapshot, forked_task.session_id),
        affected_task_ids=(forked_task.task_id,),
        events=tuple(events),
        worker_pool_status=worker_pool_status,
        snapshot=updated_snapshot,
    )


def _runtime_session_latest_observation_feedback(
    events: tuple[AgentEvent, ...],
    *,
    session: AgentRuntimeSession,
    tasks: tuple[AgentRuntimeTask, ...],
    focus_task: AgentRuntimeTask,
) -> AgentRuntimeSessionCockpitObservationFeedback | None:
    task_ids = {task.task_id for task in tasks}
    preferred_task_ids = {focus_task.task_id}
    if session.root_task_id:
        preferred_task_ids.add(session.root_task_id)
    candidates: list[AgentRuntimeSessionCockpitObservationFeedback] = []
    for event in reversed(events):
        payload = event.payload if isinstance(event.payload, dict) else {}
        feedback: dict[str, Any] = {}
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        task_id = str(payload.get("task_id") or "")
        if event.event_type == "agent_runtime.observation_feedback_recorded":
            raw_feedback = payload.get("feedback")
            if isinstance(raw_feedback, dict):
                feedback = raw_feedback
        elif event.event_type == "agent_runtime.worker_reported":
            raw_feedback = metadata.get("observation_feedback")
            if isinstance(raw_feedback, dict):
                feedback = raw_feedback
        elif event.event_type == "agent_runtime.host_stage_observation_feedback":
            feedback = payload
            task_id = _runtime_session_target_feedback_task_id(feedback, tasks)
        if not feedback:
            continue
        if task_id and task_id not in task_ids:
            continue
        if not task_id and session.host_run_id and event.run_id and event.run_id != session.host_run_id:
            continue
        candidate = AgentRuntimeSessionCockpitObservationFeedback(
            feedback_id=str(feedback.get("feedback_id") or ""),
            execution_id=str(feedback.get("execution_id") or ""),
            node_id=str(feedback.get("node_id") or payload.get("worker_kind") or ""),
            task_id=task_id,
            source_event_id=event.event_id,
            status=str(feedback.get("status") or payload.get("status") or ""),
            summary=_compact_event_text(str(feedback.get("summary") or payload.get("summary") or ""), 800),
            next_action=_compact_event_text(str(feedback.get("next_action") or payload.get("next_action") or ""), 800),
            reflection_required=bool(feedback.get("reflection_required")),
            judge_required=bool(feedback.get("judge_required")),
            failure_category=str(feedback.get("failure_category") or ""),
            blockers=tuple(_strings_from_any(feedback.get("blockers"))[:12]),
            evidence_refs=tuple(_strings_from_any(feedback.get("evidence_refs"))[:24]),
            evidence_judgements=tuple(_dicts_from_any(feedback.get("evidence_judgements") or payload.get("evidence_judgements"))[:12]),
            tool_result_envelope_refs=tuple(
                _strings_from_any(
                    feedback.get("tool_result_envelope_refs")
                    or payload.get("tool_result_envelope_refs")
                    or metadata.get("tool_result_envelope_refs")
                )[:24]
            ),
            tool_result_resource_refs=tuple(
                _strings_from_any(
                    feedback.get("tool_result_resource_refs")
                    or payload.get("tool_result_resource_refs")
                    or metadata.get("tool_result_resource_refs")
                    or payload.get("artifact_refs")
                )[:24]
            ),
            stale_or_superseded_refs=tuple(
                _strings_from_any(
                    feedback.get("stale_or_superseded_refs")
                    or payload.get("stale_or_superseded_refs")
                    or metadata.get("stale_or_superseded_refs")
                )[:12]
            ),
            repair_actions=tuple(
                _strings_from_any(
                    feedback.get("repair_actions")
                    or payload.get("repair_actions")
                    or metadata.get("repair_actions")
                )[:16]
            ),
            created_at=str(feedback.get("created_at") or event.created_at.isoformat()),
        )
        if task_id in preferred_task_ids:
            return candidate
        candidates.append(candidate)
    return candidates[0] if candidates else None


def _credential_accepted_refs_from_tool_results(
    envelopes: Iterable[Any],
) -> tuple[str, ...]:
    """Evidence ids for successful form-login tool observations.

    A successful ``web_login_form`` call is a tool fact, not a model verdict.
    Recording its evidence as ``credential_accepted_refs`` lets later nodes see
    that a durable browser session already exists without re-running the login.
    """

    refs: list[str] = []
    for envelope in envelopes or ():
        if str(getattr(envelope, "tool_id", "") or "") != "web_login_form":
            continue
        if str(getattr(envelope, "status", "") or "").strip().lower() not in {
            "success",
            "completed",
            "ok",
        }:
            continue
        preview = str(getattr(envelope, "result_preview", "") or "")
        established = False
        try:
            payload = json.loads(preview)
            established = (
                isinstance(payload, dict)
                and str(payload.get("outcome") or "").strip().lower() == "established"
            )
        except json.JSONDecodeError:
            established = "form login established" in str(
                getattr(envelope, "summary", "") or ""
            ).lower()
        if not established:
            continue
        for ref in getattr(envelope, "evidence_refs", ()) or ():
            evidence_id = str(getattr(ref, "evidence_id", "") or "").strip()
            if evidence_id:
                refs.append(evidence_id)
    return tuple(dict.fromkeys(refs))


def _compact_tool_loop_call(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": _compact_event_text(value.get("id") or value.get("call_id") or "", 160),
        "type": _compact_event_text(value.get("type") or "function", 80),
        "function": _compact_mapping_for_event(value.get("function") if isinstance(value.get("function"), dict) else {}, limit=8, chars=500),
        "name": _compact_event_text(value.get("name") or "", 160),
        "arguments": _compact_event_text(value.get("arguments") or "", 1200),
    }


def _runtime_task_framework_assembly_summary(context: AgentContextResponse) -> dict[str, Any]:
    assembly = context.framework_context_assembly
    if assembly is None:
        return {
            "schema_version": "netsec.agent_context_assembly_summary/1",
            "available": False,
            "agent_context_fingerprint": context.context_fingerprint,
            "warnings": ["LangChain/LCEL framework context assembly is not available for this runtime context."],
        }
    section_keys = list(assembly.context_sections.keys())
    tool_contract = dict(assembly.tool_contract or {})
    compression = dict(assembly.compression_policy or {})
    citations = tuple(_runtime_assembly_citation_ref(item) for item in assembly.citations)
    retrieval_documents = tuple(dict(item) for item in assembly.retrieval_documents[:8])
    return {
        "schema_version": "netsec.agent_context_assembly_summary/1",
        "available": True,
        "agent_context_fingerprint": context.context_fingerprint,
        "assembly_fingerprint": assembly.context_fingerprint,
        "agent_role": assembly.agent_role,
        "current_phase": assembly.current_phase,
        "objective": _compact_event_text(assembly.objective, 360),
        "system_prompt_preview": _compact_event_text(assembly.system_prompt, 700),
        "task_prompt_preview": _compact_event_text(assembly.task_prompt, 900),
        "context_section_keys": section_keys[:12],
        "tool_contract": {
            "bootstrap_tool_ids": list(tool_contract.get("bootstrap_tool_ids") or ())[:12],
            "native_callable_tool_ids": list(tool_contract.get("native_callable_tool_ids") or ())[:24],
            "external_mcp_tool_ids": list(tool_contract.get("external_mcp_tool_ids") or ())[:12],
            "missing_required_tool_ids": list(tool_contract.get("missing_required_tool_ids") or ())[:12],
            "gated_tool_ids": list(tool_contract.get("gated_tool_ids") or ())[:12],
            "tool_call_policy": _compact_event_text(tool_contract.get("tool_call_policy"), 500),
        },
        "retrieval": {
            "document_count": len(assembly.retrieval_documents),
            "citation_count": len(assembly.citations),
            "citation_refs": [ref for ref in citations if ref][:12],
            "source_ids": [
                str(item.get("source_id") or item.get("metadata", {}).get("source_id") or "")
                for item in retrieval_documents
                if isinstance(item, dict)
            ][:12],
        },
        "compression_policy": {
            "strategy": compression.get("strategy") or "",
            "pinned_budget_hint": compression.get("pinned_budget_hint"),
            "hot_budget_hint": compression.get("hot_budget_hint"),
            "retrieved_budget_hint": compression.get("retrieved_budget_hint"),
            "deferred_policy": _compact_event_text(compression.get("deferred_policy"), 360),
            "cache_keys": list(compression.get("cache_keys") or ())[:12],
        },
        "retrieval_guard": assembly.retrieval_guard.model_dump(mode="json"),
        "warnings": list(assembly.warnings[:12]),
    }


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



def _resolve_model_owner(request: Request, explicit_owner: str | None = None, *, active_auth_backend, active_settings) -> str | None:
    """Resolve which tenant scope owns a model-provider read/write.

    Admin/system principals operate on the global scope (None) unless they
    explicitly pass a tenant owner (used by embedded workers to resolve
    the task owner's model routing); regular users always resolve to their
    own scope and cannot read or write another tenant's model config.
    """
    owner, is_admin = _tenant_owner_from_request(request, active_auth_backend=active_auth_backend, active_settings=active_settings)
    if explicit_owner and is_admin:
        return str(explicit_owner).strip() or None
    return None if is_admin else owner


def _memory_item_or_raise(engagement_id: str, memory_id: str, *, active_knowledge_embedding_provider, active_store) -> Any:
    snapshot = current_engagement_conversation_memory(
        engagement_id,
        ConversationMemoryQuery(max_items=200, include_deferred=True),
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_store=active_store,
    )
    source = next((item for item in snapshot.items if item.memory_id == memory_id), None)
    if source is None:
        raise ContractViolation(f"unknown conversation memory item {memory_id}")
    return source


def _task_conversation_id_for_agent(engagement_id: str, task_id: str, *, active_model_config_store, active_store) -> str | None:
    task = next(
        (
            item
            for item in current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store).tasks
            if item.task_id == task_id
        ),
        None,
    )
    return (task.conversation_id or None) if task is not None else None


def _runtime_reap_expired_leases_if_enabled(
    *,
    engagement_id: str,
    actor_id: str,
    enabled: bool,
    reason: str, active_model_config_store, active_store
) -> tuple[tuple[str, ...], tuple[AgentEvent, ...]]:
    if not enabled:
        return (), ()
    snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    expired_task_ids, events = sweep_expired_task_leases(
        engagement_id=engagement_id,
        snapshot=snapshot,
        actor_id=actor_id,
        reason=reason or "worker pool auto-reaped expired runtime leases before dispatch",
    )
    appended: list[AgentEvent] = []
    for event in events:
        lease_payload = event.payload.get("lease") if isinstance(event.payload, dict) else None
        if event.event_type == "agent_runtime.task_released" and isinstance(lease_payload, dict):
            lease = AgentRuntimeTaskLease.model_validate(lease_payload)
            current_lease = active_store.load_runtime_lease(engagement_id, lease.task_id)
            if current_lease is None or current_lease.lease_id == lease.lease_id:
                active_store.persist_runtime_lease(
                    engagement_id,
                    lease.task_id,
                    lease,
                )
        appended.append(
            emit_control_plane_event(active_store,
                engagement_id,
                event_type=event.event_type,
                actor=event.actor,
                run_id=event.run_id,
                payload={
                    **(event.payload if isinstance(event.payload, dict) else {}),
                    "auto_reaped_by_worker_pool": True,
                },
            )
        )
    if expired_task_ids:
        appended.append(
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.worker_pool_expired_leases_reaped",
                actor=actor_id,
                payload={
                    "schema_version": "netsec.agent_runtime_worker_pool/1",
                    "expired_task_ids": list(expired_task_ids),
                    "reason": reason,
                },
            )
        )
    return expired_task_ids, tuple(appended)


def _remember_mission_report_scope(
    mission_id: str,
    engagement_id: str,
    conversation_id: str,
) -> None:
    try:
        data = _load_mission_report_scopes()
        data[str(mission_id)] = {
            "engagement_id": str(engagement_id),
            "conversation_id": str(conversation_id),
        }
        _mission_report_scope_path().parent.mkdir(parents=True, exist_ok=True)
        _mission_report_scope_path().write_text(
            json.dumps(data, ensure_ascii=False, indent=1),
            encoding="utf-8",
        )
    except Exception as exc:  # noqa: BLE001 - cache write is best-effort
        print(f"[report-scope-cache] {mission_id}: {type(exc).__name__}: {exc}", flush=True)


def _report_section_body(markdown: str, heading: str) -> str:
    """Text between ``heading`` and the next heading of the same/higher level."""

    index = markdown.find(heading)
    if index < 0:
        return ""
    rest = markdown[index + len(heading) :]
    # The report's own sub-sections are `### ...`, so only an `#`/`##` heading
    # ends this section -- cutting at `###` would drop every finding entry.
    match = re.search(r"^#{1,2}\s", rest, re.MULTILINE)
    return rest[: match.start()] if match else rest


def _count_finding_entries(section: str) -> int:
    """Finding entries in a section: one per ``#### <n>. Title`` (or bare number).

    Sub-section headings such as ``### 已确认漏洞`` sit between the section
    heading and its entries and must not be counted as findings, otherwise a
    dropped entry could be masked by an extra heading.
    """

    level4 = len(re.findall(r"(?m)^####\s+\S", section))
    numbered = len(re.findall(r"(?m)^\s*(?:\*\*)?\d+[.、)]\s*\S", section))
    return max(level4, numbered)


def _count_listed_items(section: str) -> int:
    """Rows of a section's table, or its bullet/numbered lines, whichever is more."""

    table_rows = 0
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = stripped.strip("|").replace("|", "")
        if cells.strip() and set(cells.strip()) <= set("-: "):
            continue  # header separator
        table_rows += 1
    # the first counted row is the table header
    table_rows = max(0, table_rows - 1)
    bullets = len(re.findall(r"(?m)^\s*[-*+]\s+\S", section))
    numbered = len(re.findall(r"(?m)^\s*\d+[.、)]\s+\S", section))
    return max(table_rows, bullets, numbered)


def _coverage_gaps(
    markdown: str,
    *,
    findings_heading: str,
    observations_heading: str,
    expected_findings: int,
    expected_observations: int,
) -> str:
    """What the prose is missing, as a sentence for the retry feedback.

    Deliberately **count-based, not title-based**: the writer is explicitly
    allowed to rewrite titles professionally, so matching title text would
    reject correct reports (measured: it rejected every attempt and forced the
    deterministic fallback).  The format is contractual instead -- one entry per
    finding, one row per observation -- and the counts are compared against the
    fact bundle, which catches both omission and merging while staying
    independent of wording.
    """

    problems: list[str] = []
    if expected_findings:
        entries = _count_finding_entries(_report_section_body(markdown, findings_heading))
        if entries < expected_findings:
            problems.append(
                f"漏洞发现章节只有 {entries} 条条目，事实上下文中为 {expected_findings} 条"
                "（每条发现必须有独立编号条目，不得合并或省略）"
            )
    if expected_observations:
        items = _count_listed_items(_report_section_body(markdown, observations_heading))
        if items < expected_observations:
            problems.append(
                f"攻击面观测章节只有 {items} 条记录，事实上下文中为 {expected_observations} 条"
                "（每条观测必须单独列出）"
            )
    return "；".join(problems)


def _report_semantic_gaps(
    markdown: str,
    *,
    confirmed_total: int,
    has_operator_objective: bool,
    has_poc: bool,
    has_timeline: bool,
) -> tuple[str, ...]:
    """Detect contradictions that section/count validation cannot see."""

    lowered = str(markdown or "").casefold()
    # Candidate entries must state that they are not yet verified.  That is a
    # local statement about the candidate, not a denial that confirmed findings
    # exist elsewhere in the report.  Keep candidate observations out of the
    # whole-report confirmation-denial scan while retaining the scan for the
    # executive summary, scope and confirmed-entry sections.
    lowered_for_confirmation = re.sub(
        r"(?ims)^###\s*(?:候选发现与观察|Candidate Findings(?:\s*&\s*Observations)?)\s*$"
        r".*?(?=^##\s+|\Z)",
        "",
        lowered,
    )
    # A remediation table may legitimately say that a *candidate* has no PoC;
    # that is a section-local fact, not a denial of the confirmed findings'
    # PoCs. Whole-report denials elsewhere still fail the guard.
    lowered_for_poc = re.sub(
        r"(?ms)^##\s*(?:修复建议汇总|Remediation Summary)\s*$.*?(?=^##\s+|\Z)",
        "",
        lowered,
    )
    problems: list[str] = []

    def _matches(*patterns: str) -> bool:
        return any(re.search(pattern, lowered) is not None for pattern in patterns)

    confirmed_patterns = (
        r"(?:没有|无|不存在|未发现|未确认|未识别|未提供|未包含|不包含|不声明)[^。；\n]{0,20}"
        r"(?:已确认|确认的)[^。；\n]{0,20}(?:漏洞|结论|发现|结果|finding|conclusion)",
        r"(?:已确认|确认的)[^。；\n]{0,20}(?:漏洞|结论|发现|结果)"
        r"[^。；\n]{0,20}(?:为0|为零|不存在|没有|无)",
        r"(?:本节|本范围|本报告)[^。；\n]{0,32}"
        r"(?:不声明|不包含|没有|未提供|不存在)[^。；\n]{0,24}"
        r"(?:确认结果|确认结论|已确认|漏洞发现)",
        r"no confirmed (?:finding|conclusion|vulnerabilit)",
        r"zero confirmed (?:finding|conclusion|vulnerabilit)",
    )
    matched_confirmation_denial = next(
        (
            match
            for pattern in confirmed_patterns
            if (match := re.search(pattern, lowered_for_confirmation))
        ),
        None,
    )
    if confirmed_total > 0 and matched_confirmation_denial is not None:
        problems.append(
            f"事实上下文包含 {confirmed_total} 条已确认发现，但报告正文声称零确认或没有确认结论"
            f"（原文：{matched_confirmation_denial.group(0)[:160]}）"
        )
    if has_operator_objective and _matches(
        r"(?:未提供|缺少|没有(?:提供)?)(?:单独的)?"
        r"(?:项目任务目标|项目目标|operator objective)",
        r"(?<!单)(?:任务目标|测试目标)[^。；\n]{0,20}(?:为空|缺失|未提供|不存在)",
        r"(?:项目目标|项目任务目标|operator objective)[^。；\n]{0,24}"
        r"(?:为空|缺失|未提供|不存在|没有)",
        r"no task objective was provided",
        r"task objective was (?:not provided|missing|empty)",
    ):
        problems.append("事实上下文已经包含 operator_objective，但报告声称任务目标缺失")
    if has_poc and any(
        re.search(pattern, lowered_for_poc) is not None
        for pattern in (
            r"(?:本报告|全文|报告正文|事实上下文)[^。；\n]{0,24}"
            r"(?:未提供|没有|不包含|缺少)[^。；\n]{0,20}(?:poc|概念验证)",
            r"(?:未提供|没有|无)[^。；\n]{0,24}(?:外部)?证明通道"
            r"[^。；\n]{0,35}(?:不展示|不推断|没有|不含)[^。；\n]{0,16}"
            r"(?:poc|概念验证|利用链)",
            r"no poc was provided",
            r"poc was (?:not provided|omitted|missing)",
            r"(?:this report|the report|the factual context) (?:does not|did not) "
            r"(?:provide|include|contain) (?:any )?poc",
        )
    ):
        problems.append("事实上下文已经包含已确认发现的 PoC 资料，但报告声称未提供 PoC")
    if has_timeline and _matches(
        r"(?:项目|全局|本报告|报告正文|本次评估)[^。；\n]{0,24}"
        r"(?:未提供|没有|缺少|不包含)[^。；\n]{0,20}(?:执行)?时间线",
        r"未提供(?:执行)?时间线",
        r"timeline was not provided",
        r"no timeline was provided",
    ):
        problems.append("事实上下文已经包含执行时间线，但报告声称时间线缺失")
    if confirmed_total > 0 and _matches(
        r"(?:本报告|报告|本文|报告正文)[^。；\n]{0,24}"
        r"(?:不|未)[^。；\n]{0,12}(?:自行)?(?:赋值|评分|评级|评定)"
    ):
        problems.append("报告自行给出了风险/CVSS 字段，却又声称报告不自行评级")
    return tuple(problems)


_REPORT_WRITER_STABLE_RULES = (
    "Use only the supplied factual context. Do not invent unsupported findings, evidence, "
    "PoCs, timelines, or metrics. When report-specific instructions require a risk/CVSS "
    "assessment for a confirmed finding, derive it from the cited evidence and label it as "
    "the report's assessment; never claim the report does not assess risk.\n"
    "Never expose internal identifiers such as finding_id, evidence_id, task_id, engagement_id, "
    "report_id, mission_id, conversation_id, artifact paths, or platform field names.\n"
    "Every conclusion must remain within the stated report scope. If a fact is absent, say that "
    "it was not provided instead of guessing.\n"
    "Write complete Markdown and preserve every supplied finding and observation required by "
    "the report-specific instructions that follow.\n\n"
    "Report integrity rules:\n"
    "1. Separate observations, hypotheses, candidates, and confirmed conclusions. An observation "
    "is something seen; a candidate is a possibility; a confirmed conclusion requires the "
    "evidence cited by the factual context.\n"
    "2. Never promote a technology fingerprint, reachable page, directory, login form, WAF "
    "reading, or unverified input point into a vulnerability conclusion by itself.\n"
    "3. When a finding is confirmed, state its class, target endpoint, parameter when relevant, "
    "HTTP method, impact, reproduction essentials, and evidence references in the report's own "
    "language. Use '-' only when the factual context genuinely does not supply a value.\n"
    "4. Use readable evidence numbering when the report-specific instructions request it. Never "
    "print raw evidence ids, artifact paths, hashes, task ids, or internal references.\n"
    "5. Explain uncertainty honestly. If coverage, authorization, tool failure, budget, or an "
    "operator gate limited the assessment, say what was not tested and why.\n"
    "6. Do not claim an entire target is safe when the report only covers the stated scope or "
    "when open items remain. A zero-confirmed result means no confirmed conclusion in that "
    "scope, not proof of absence.\n"
    "7. Prefer compact professional tables for observations, statistics, timelines, and tool "
    "usage. Avoid raw JSON, log dumps, internal enum values, and field names.\n"
    "8. Keep remediation operational and specific to the demonstrated issue. Do not invent "
    "compensating controls that the factual context does not support.\n"
    "9. Maintain the requested report language throughout, while preserving established "
    "technical abbreviations such as SQLi, XSS, RCE, CWE, CVSS, PoC, HTTP, and URL.\n"
    "10. Finish the complete document in one response. Do not ask the operator for information "
    "that is already present in the factual context.\n\n"
    "Quality and reconciliation rules:\n"
    "11. The executive summary must answer what was tested, what was confirmed, what remains "
    "uncertain, and what the operator should do next. It should not merely repeat section "
    "headings.\n"
    "12. Distinguish technical impact from business impact. A database version readback, command "
    "output, authenticated page access, file read, upload, or state change is evidence of a "
    "different impact; describe the demonstrated effect rather than the most dramatic possible "
    "outcome.\n"
    "13. A vulnerability class is not established by a tool name, URL path, module name, or "
    "banner alone. The report may state a candidate only when the factual context supports it.\n"
    "14. When the context supplies model, token, cache, cost, duration, or tool statistics, "
    "reconcile the numbers without reinterpreting them. If two readings measure different "
    "scopes, keep them separate instead of forcing them to agree.\n"
    "15. Timelines must preserve causality: preparation, execution, observation, judgement, "
    "repair, and reporting are different stages. Do not move an event earlier just to make the "
    "story smoother.\n"
    "16. Tables should expose the fields a reader needs to act: stage or observation, target, "
    "parameter or unit, method, result, evidence reference, and next step where applicable.\n"
    "17. Use risk language consistently with the supplied rating or CVSS basis. If a confirmed "
    "finding has no pre-existing rating, derive one from demonstrated evidence exactly where the "
    "report-specific instructions require it, and present it as the report's assessment; never "
    "silently assign a platform default or claim the report does not rate.\n"
    "18. Do not turn defensive recommendations into a claim that the issue was exploited "
    "destructively. Recommendations follow from demonstrated evidence and likely impact.\n"
    "19. If the context names skipped, deferred, failed, or untested work, preserve that "
    "limitation in the relevant section and in the executive summary when it affects coverage.\n"
    "20. Before finishing, check that every required section exists, every required finding and "
    "observation is present, no internal identifier leaked, and no unsupported conclusion was "
    "added."
)


class _ReportWriterOutputExhausted(RuntimeError):
    """The provider used the full completion budget before finishing a section."""


REPORT_WRITER_COMPONENT_OUTPUT_TOKENS = 12288
_REPORT_WRITER_RESULTS_HEADINGS = {
    "zh-CN": {
        "执行摘要": "执行摘要",
        "范围与授权": "范围与授权",
        "测试方法与限制": "测试方法与限制",
        "判定反馈": "判定反馈",
        "执行完整性与目标影响": "执行完整性与目标影响",
        "攻击面观测": "攻击面观测",
        "漏洞发现": "漏洞发现",
        "修复建议汇总": "修复建议汇总",
    },
    "en-US": {
        "执行摘要": "Executive Summary",
        "范围与授权": "Scope & Authorization",
        "测试方法与限制": "Testing Approach & Limitations",
        "判定反馈": "Judgement Feedback",
        "执行完整性与目标影响": "Execution Integrity & Target Impact",
        "Execution Integrity & Target Impact": "Execution Integrity & Target Impact",
        "攻击面观测": "Attack-Surface Observations",
        "漏洞发现": "Vulnerability Findings",
        "修复建议汇总": "Remediation Summary",
    },
}
_REPORT_WRITER_AUDIT_HEADINGS = {
    "zh-CN": {
        "过程概述": "过程概述",
        "执行时间线": "执行时间线",
        "模型与成本": "模型与成本",
        "工具调用统计": "工具调用统计",
        "证据与产物": "证据与产物",
        "Host 运行记录": "Host 运行记录",
        "Agent 动作与审计事件": "Agent 动作与审计事件",
    },
    "en-US": {
        "过程概述": "Process Overview",
        "执行时间线": "Execution Timeline",
        "模型与成本": "Model & Cost",
        "工具调用统计": "Tool Usage Statistics",
        "证据与产物": "Evidence & Artifacts",
        "Host 运行记录": "Host Run Records",
        "Agent 动作与审计事件": "Agent Actions & Audit Events",
    },
}


def _report_writer_required_headings(
    kind: str,
    response_language: str,
    *,
    include_execution_integrity: bool,
) -> list[str]:
    language = "zh-CN" if response_language == "zh-CN" else "en-US"
    headings = (
        _REPORT_WRITER_RESULTS_HEADINGS[language]
        if kind == "results"
        else _REPORT_WRITER_AUDIT_HEADINGS[language]
    )
    keys = (
        (
            "执行摘要",
            "范围与授权",
            "测试方法与限制",
            "判定反馈",
            *(
                ("执行完整性与目标影响",)
                if include_execution_integrity
                else ()
            ),
            "攻击面观测",
            "漏洞发现",
            "修复建议汇总",
        )
        if kind == "results"
        else tuple(headings)
    )
    return [f"## {headings[key]}" for key in keys]
REPORT_WRITER_CONFIRMED_FINDING_BATCH = 2
REPORT_WRITER_CANDIDATE_FINDING_BATCH = 4


_REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"netsec://[^\s\]\)\}>]*", "受控资源"),
    (r"\bev_tool_[A-Za-z0-9_:.-]*", "证据资料"),
    (r"\bevidence_[A-Za-z0-9_:.-]*", "证据资料"),
    (r"\beng_[A-Za-z0-9_-]*", "本项目"),
    (r"\breportdoc_[A-Za-z0-9_-]*", "报告"),
    (r"\brpt_[A-Za-z0-9_-]*", "报告"),
    (r"\bmission_[A-Za-z0-9_-]*", "任务"),
    (r"\btask\.[A-Za-z0-9_.:-]*", "任务"),
    (r"\bhost_stage(?:_[A-Za-z0-9_-]*)?", "测试阶段"),
    (r"\b(?:finding_id|task_id|conversation_id|tool_id|proof_refs|evidence_refs|execution_envelope|thought_summary|confirmed_finding_count|candidate_finding_count)\b", "内部字段"),
)


def _sanitize_report_internal_identifiers(markdown: str) -> str:
    """Remove internal identifiers without discarding model-authored content.

    The writer prompt forbids internal ids, but a provider can still copy one
    into otherwise valid prose. Rejecting the whole report made R113 end with
    ``report_writer_model_body_missing`` after a long successful generation.
    This bounded scrub preserves the document while enforcing the same output
    contract before validation.
    """

    sanitized = str(markdown or "")
    for pattern, replacement in _REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS:
        sanitized = re.sub(pattern, replacement, sanitized, flags=re.IGNORECASE)
    # A model may emit an empty status label immediately before a populated
    # judgement table ("没有判定：已确认 14 条结论"). The semantic guard reads
    # that prefix as a zero-confirmation denial even though the same clause
    # states the authoritative count. Normalize the label without dropping the
    # evidence-backed table or forcing another expensive report generation.
    sanitized = re.sub(
        r"(?:没有|暂无)判定(?=\s*[:：])",
        "判定记录",
        sanitized,
    )
    return sanitized


def _report_writer_json_object(raw: str) -> dict[str, Any]:
    """Decode the first complete JSON object emitted by a report component.

    Measured in R133: the model returned a valid JSON object followed by a
    second object/explanation, and ``json.loads`` rejected the otherwise usable
    first component with ``Extra data``. Component validation still checks the
    extracted body and facts, so accepting the first complete object is safer
    than discarding the whole report section.
    """

    text = str(raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
    start = text.find("{")
    if start < 0:
        raise ValueError("模型没有返回约定的 JSON 对象")
    try:
        payload, _end = json.JSONDecoder().raw_decode(text[start:])
    except (TypeError, ValueError) as exc:
        raise ValueError(f"模型返回的 JSON 无法解析：{exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("模型返回的 JSON 顶层必须是对象")
    return payload


def _report_writer_full_markdown(
    provider: Any,
    dossier: dict[str, Any],
    kind: str,
    response_language: str = "zh-CN",
    *,
    usage_sink: Any = None,
    provider_name: str = "",
    model_name: str = "",
    output_token_limit: int = 16384,
) -> str:
    """One-shot mature report generation by the Report Writer Agent.

    The agent gets a role/system prompt (report schema + writing rules) and
    a complete factual dossier. It writes the FULL report markdown itself,
    including the per-finding entries. The system only runs lightweight
    feedback validation:
      1. required sections exist,
      2. no internal identifiers leak,
      3. cited evidence ids are real (no fabrication),
      4. if the agent self-reports coverage, it must match the facts.
    Missing/fabricated items are fed back to the agent; no fragile title
    counting or regex item counting is used.
    """
    evidence_set = {str(item) for item in (dossier.get("evidence_ids") or ()) if str(item)}
    confirmed_total = len(dossier.get("verified_findings") or [])
    candidate_total = len(dossier.get("candidate_findings") or [])
    observation_total = len(dossier.get("observations") or ())
    has_operator_objective = bool(str(dossier.get("operator_objective") or "").strip())
    has_poc = bool(dossier.get("poc_available"))
    has_timeline = bool(dossier.get("timeline_available"))
    has_execution_integrity = bool(dossier.get("execution_integrity_rows"))
    zh = response_language == "zh-CN"
    stable_system = (
        "You are a senior authorized security-testing report writer. Write in "
        + ("Simplified Chinese" if zh else "English")
        + "."
    )

    if kind == "results":
        findings_heading = "## 漏洞发现"
        observations_heading = "## 攻击面观测"
        system = (
            "你是资深渗透测试报告撰写者。请基于提供的事实上下文，一次性输出一份完整、专业、面向"
            "业务/运维读者的中文测试结果报告（Markdown）。\n"
            "第一行必须是 `# <项目名> 测试报告`，随后依次包含：\n"
            "## 执行摘要\n## 范围与授权\n## 测试方法与限制\n## 判定反馈\n"
            "## 攻击面观测\n## 漏洞发现\n## 修复建议汇总\n\n"
            "### 范围与授权章节要求\n"
            "必须写明本报告的范围（“项目范围”还是“这一任务的单任务范围”），并说明确认级结论属于哪个范围；"
            f"事实上下文已经给出 operator_objective 和 {confirmed_total} 条已确认发现。若 confirmed_total 大于 0，"
            "必须明确写出这些确认结论属于本项目范围，绝不能写成“未提供任务目标”或“本范围没有已确认结论”；"
            "也不得用“背景信息未包含确认结论”“本节不声明确认结果”“未展示 PoC”等同义改写否认"
            "事实上下文已经给出的目标、确认发现或 PoC；只有 confirmed_total 为 0 时才可写"
            "“本范围内没有已确认结论”。\n\n"
            "### 攻击面观测章节要求\n"
            f"事实上下文中共有 {observation_total} 条攻击面观测（technology fingerprint、接口/目录存在性等）。"
            "这一节**必须逐条写入**（表格：观测 | 类别 | 目标 | 参数 | 说明 | 下一步），"
            "并在开头一句话说明「这些是观测，不是漏洞结论，未绑定证据」；"
            "如果事实上下文里观测数为 0，写「本范围没有需要单独记录的观测」而不是省略该章节。\n\n"
            "### 漏洞发现章节要求\n"
            "在 `## 漏洞发现` 下用 `### 已确认漏洞` 与 `### 候选发现与观察` 组织。"
            f"事实上下文中共有 {confirmed_total} 条已确认发现、{candidate_total} 条未确认发现"
            "（候选，或已绑定证据但尚未定级），必须全部写入，"
            "不得合并、省略或降级。每条发现请包含完整字段：\n"
                # The level is written in the report's own language: the enum is the
                # platform's internal vocabulary, and requiring it in the prompt is how a
                # finished Chinese report came to carry a "critical/high/medium/low/info"
                # risk table and the sentence "最高风险为 none。"
                "```\n#### <序号>. <标题>\n- **风险等级**：<严重/高/中/低/信息>\n- **CVSS 3.1**：<分数>（<向量>；这是你依据证据与影响自己给出的评分。事实上下文里若该行已有你先前声明的 cvss_score / cvss_vector 与风险等级，就沿用它；若标为“未声明”，依据证据补上，不要凭空编造。风险等级应与 CVSS 一致：严重≥9.0 / 高≥7.0 / 中≥4.0 / 低≥0.1 / 其余为信息）\n"
            "- **类别**：<类别中文>\n- **CWE**：CWE-xxx\n- **目标**：<URL>\n"
            "- **参数**：<参数或 ->\n- **方法**：<GET/POST/...>\n"
            "- **影响/描述**：<2-4 句专业中文说明，基于事实>\n- **PoC**：<请求/命令要点>\n"
            "- **复现步骤**：<可执行步骤>\n- **测试方式**：<工具/验证级别>\n"
            "- **证据引用**：<证据 1、证据 2…，详见证据浏览器；无则为 ->\n- **修复建议**：<面向运维的中文建议>\n```\n"
            "标题可改写得更专业，但不得改变发现本身。发现标题必须使用中文命名（可保留 SQLi、XSS、CWE、RCE 等专业缩写），不要照抄英文内部标题；证据引用必须使用可读编号（证据 1、证据 2…），"
            "禁止写 ev_tool_/evidence_ 等内部 id。PoC 与复现步骤必须基于“证据素材”写出可执行要点"
            "（如请求方法、URL、参数、关键标记），禁止写“未提供”，除非素材确实不足；"
            "目标/参数/方法使用事实字段与证据素材，缺失时才写“-”。PoC/复现中已能确定参数名时（例如命令中的 ip=、URL 查询中的 id=、name=），参数栏必须填写该参数名，不得写“-”\n"
            "输出末尾添加一行 HTML 注释自报覆盖：`<!-- coverage: confirmed=<已写入条数> candidate=<已写入条数> -->`。\n\n"
            "### 写作规则\n"
            "- 以简体中文为主，保留 CWE、PoC、HTTP 方法等约定英文术语；\n"
            "- 只能使用提供的事实；可以润色影响描述与修复建议，但不得编造漏洞、风险等级、PoC 或证据；\n"
            "- 禁止出现内部标识符：finding_id、evidence_id、task_id、eng_、host_stage、reportdoc_、"
            "mission_、conversation_id、rpt_、tool_id、cve_lookup、proof_refs、evidence_refs 等；\n"
            "- 禁止出现平台字段名与代号：risk_mode、denied_patterns、credential_ref_count、"
            "passive_candidates、dns_verification、http_probe、port_scan、deep_test_targets、"
            "auto_approve_candidates、open_mode、safe_mode 等一律改写为中文说法"
            "（例如“风险模式：完全放开模式”“未设置拒绝模式”“凭据：0 条”“被动候选资产上限 10000”）；"
            "事实上下文里没给出名字的东西，就写“未提供/未记录”，不要打印字段名；\n"
            "- 执行摘要需包含风险统计（严重/高/中/低/信息）与最重要的结论；"
            "风险等级一律用中文写（严重/高/中/低/信息），不要写 critical/high/medium/low/info；\n"
            "- 事实未给出 CVSS 时，必须依据已确认影响给出你的评分，并明确这是报告中的评估值；"
            "不得写成“报告不自行评级”或“报告不赋值”；\n"
            "- 覆盖读数（工作台状态里的「未结义务数」「主机运行跳过节点数」等）是事实，必须如实"
            "写进执行摘要与「测试方法与限制」：有未结义务或有被跳过的节点时，**不得**写成"
            "「本次评估已全部完成」「不存在仍在排队或中断的评估任务」，而应写明哪些范围没有测、"
            "以及原因（例如验证节点未执行、证据不足以定级）；确认为 0 时同样要说明这是"
            "「已测范围内没有已确认结论」，不要写成整个目标已经安全；\n"
            "- 判定反馈：配置了外部证明通道则说明提交记录与判定结果；未配置时写明“未配置外部证明通道”，"
            "同时必须按事实上下文完整写出 Host/Judge 的 accepted、refuted 等判定、证据与原因，"
            "不得把“没有外部证明通道”写成“没有判定记录”。"
            + (
                "\n### 执行完整性与目标影响要求\n"
                "事实上下文中的「执行完整性与目标影响」是权威运维事实。必须写明 Host 终态、"
                "失败归属和具体失败原因；Agent、runtime、tool、provider 或 parser 的失败不得"
                "改写成目标漏洞。只有目标影响 finding 列表中带证据绑定的条目才能作为核心安全发现；"
                "若存在目标不可用或完整性影响 finding，即使 Host 随后失败也必须完整写入漏洞发现，"
                "并说明已验证的目标影响。"
                if has_execution_integrity
                else ""
            )
        )
        user = "完整事实上下文（请据此生成完整测试结果报告，不要遗漏任何发现）：\n" + _json_dumps_readable(_readable_results_dossier(dossier))
        required = _report_writer_required_headings(
            kind,
            response_language,
            include_execution_integrity=has_execution_integrity,
        )
        if not zh:
            findings_heading = "## Vulnerability Findings"
            observations_heading = "## Attack-Surface Observations"
            system = (
                "You are a senior penetration-test report writer. Based on the factual context, "
                "write one complete, professional, business/operations-facing English test report (Markdown).\n"
                "The first line must be `# <project name> Test Report`, followed by:\n"
                "## Executive Summary\n## Scope & Authorization\n## Testing Approach & Limitations\n"
                "## Judgement Feedback\n## Attack-Surface Observations\n## Vulnerability Findings\n## Remediation Summary\n\n"
                "### Scope & Authorization requirements\n"
                "State whether this report covers the project scope or a single mission scope, and where the "
                f"confirmed conclusions live. The factual context supplies operator_objective and {confirmed_total} "
                "confirmed finding(s). When confirmed_total is greater than zero, never say the objective or "
                "confirmed conclusions were not provided. Do not use paraphrases such as 'the background "
                "contains no confirmed conclusions', 'this section declares no confirmations', or 'the PoC is "
                "not shown' to deny supplied facts. Only a zero-confirmed report may state that this scope has "
                "no confirmed conclusion.\n\n"
                "### Attack-Surface Observations requirements\n"
                f"The factual context contains {observation_total} attack-surface observation(s) "
                "(technology fingerprints, interface/directory existence, and so on). "
                "Write every one of them in that section (table: Observation | Category | Target | Parameter | Note | Next step), "
                "and open the section with one sentence stating that these are observations, not findings, and carry no evidence. "
                "If the factual context contains no observation, write \"No observations to record for this scope\" "
                "instead of omitting the section.\n\n"
                "### Vulnerability Findings requirements\n"
                "Under `## Vulnerability Findings`, use `### Confirmed Findings` and `### Candidate Findings & Observations`. "
                f"The factual context contains {confirmed_total} confirmed finding(s) and {candidate_total} unconfirmed finding(s) "
                "(candidates, or rows that carry evidence but no verdict yet); "
                "include ALL of them; do not merge, omit, or downgrade. Each finding must include these fields:\n"
                "```\n#### <No>. <Title>\n- **Risk Level**: <critical/high/medium/low/info>\n- **CVSS 3.1**: <score> (<vector>; this is your own rating from the evidence and the demonstrated impact. If the factual context already carries a cvss_score / cvss_vector and Risk Level you stated earlier, keep them; if it says \"not stated\", fill it in from the evidence and do not invent beyond it. The Risk Level must match CVSS: critical>=9.0 / high>=7.0 / medium>=4.0 / low>=0.1 / else info)\n"
                "- **Category**: <category in English>\n- **CWE**: CWE-xxx\n- **Target**: <URL>\n"
                "- **Parameter**: <parameter or ->\n- **Method**: <GET/POST/...>\n"
                "- **Impact/Description**: <2-4 professional English sentences based on facts>\n- **PoC**: <request/command essentials>\n"
                "- **Reproduction Steps**: <executable steps>\n- **Testing Method**: <tool/validation level>\n"
                "- **Evidence References**: <Evidence 1, Evidence 2..., see evidence browser; use - if none>\n- **Remediation**: <operations-facing English recommendation>\n```\n"
                "Titles may be rewritten professionally but must not change the finding itself. "
                "Evidence references must use readable numbers (Evidence 1, Evidence 2...), never internal ids such as ev_tool_/evidence_. "
                "PoC and reproduction steps must be based on the evidence material (request method, URL, parameter, key markers); "
                "do not write \"Not provided\" unless the material really is insufficient. "
                "Target/Parameter/Method must use the factual fields and evidence material; only write \"-\" when genuinely missing. "
                "When the parameter name is determinable from the PoC/reproduction (for example ip= in a command, id= or name= in a URL query), "
                "the Parameter field must contain that name, not \"-\".\n"
                "End the output with an HTML coverage comment: `<!-- coverage: confirmed=<written count> candidate=<written count> -->`.\n\n"
                "### Writing rules\n"
                "- Write in English; keep conventional terms such as CWE, PoC, HTTP methods;\n"
                "- Use only the provided facts; you may polish impact and remediation wording but must not invent findings, risk levels, PoC, or evidence;\n"
                "- Never expose internal identifiers: finding_id, evidence_id, task_id, eng_, host_stage, reportdoc_, mission_, conversation_id, rpt_, tool_id, cve_lookup, proof_refs, evidence_refs, etc.;\n"
                "- The executive summary must include risk statistics (critical/high/medium/low/info) and the most important conclusions;\n"
                "- Judgement feedback: if an external proof channel is configured, describe submissions and judgements; otherwise state \"No external proof channel configured\", while still reporting every Host/Judge accepted/refuted verdict, its evidence and reason from the factual context. Never turn the absence of an external channel into a claim that there are no judgements."
                + (
                    "\n### Execution Integrity and Target Impact requirements\n"
                    "The execution-integrity rows are authoritative operational facts. State the Host "
                    "terminal status, failure owner and exact failure reason. Agent, runtime, tool, "
                    "provider or parser failures must not be rewritten as target vulnerabilities. Only "
                    "evidence-bound target-impact findings may be presented as core security findings; "
                    "if target availability or integrity was affected, report it even when the Host "
                    "later failed.\n"
                    if has_execution_integrity
                    else ""
                )
            )
            user = "Complete factual context (generate the full test report from it, do not omit any finding):\n" + _json_dumps_readable(_readable_results_dossier(dossier))
    else:
        findings_heading = ""
        observations_heading = ""
        system = (
            "你是安全评估平台的过程审计报告撰写者。请基于提供的过程事实，一次性输出一份完整、人类可读的"
            "中文过程审计报告（Markdown）。\n"
            "第一行必须是 `# <项目名> 过程审计报告`，随后依次包含：\n"
            "## 过程概述\n## 执行时间线\n## 模型与成本\n## 工具调用统计\n"
            "## 证据与产物\n## Host 运行记录\n## Agent 动作与审计事件\n\n"
            "### 格式要求\n"
            "- 过程概述：用一段中文说明目标、范围、Host 运行结果、模型/工具/token 总量、证据与审计规模；\n"
            "- 执行时间线：按“阶段汇总”事实逐条列出（阶段、推进次数、状态分布、耗时），不要暴露内部节点 id；\n"
            "- 模型与成本、工具调用统计：用 Markdown 表格呈现（阶段、模型调用、完成/失败、Token、缓存命中、工具调用）；\n"
            "- 必须原样说明“统计口径”，尤其要写明统计不包含撰写报告自身的调用，"
            "不得把这一范围差异误写成数据缺失；\n"
            "- 如事实中有 tool_activity_rows，按工具名称列出调用次数、状态和证据数；只有该列表为空时才可写“未提供工具级明细”；\n"
            "- 证据与产物、Host 运行记录：用可读表格/列表；Agent 动作用简短列表；\n"
            "- 只能使用提供的事实，不得编造指标；不得出现日志式堆砌或原始 JSON。\n"
            "- 禁止出现内部标识符：task_id、eng_、host_stage、reportdoc_、mission_、conversation_id、rpt_、artifact 绝对路径等。"
        )
        user = "完整过程事实（请据此生成完整过程审计报告）：\n" + _json_dumps_readable(_readable_audit_dossier(dossier))
        required = _report_writer_required_headings(
            kind,
            response_language,
            include_execution_integrity=False,
        )
        if not zh:
            system = (
                "You are a security assessment platform audit report writer. Based on the process facts, "
                "write one complete, human-readable English process audit report (Markdown).\n"
                "The first line must be `# <project name> Process Audit Report`, followed by:\n"
                "## Process Overview\n## Execution Timeline\n## Model & Cost\n## Tool Usage Statistics\n"
                "## Evidence & Artifacts\n## Host Run Records\n## Agent Actions & Audit Events\n\n"
                "Only use the provided process facts; do not invent statistics, timelines, evidence, or actions. "
                "If tool_activity_rows is present, summarize each tool's calls, status and evidence count; "
                "only say tool-level detail is unavailable when that list is empty. "
                "Never expose internal identifiers: task_id, eng_, host_stage, reportdoc_, mission_, conversation_id, rpt_, artifact absolute paths, etc."
            )
            user = "Complete process facts (generate the full process audit report from it):\n" + _json_dumps_readable(_readable_audit_dossier(dossier))

    forbidden = (
        "finding_id", "task_id", "host_stage", "eng_", "reportdoc_", "mission_",
        "conversation_id", "rpt_", "cve_lookup", "tool_id", "proof_refs",
        "evidence_refs", "confirmed_finding_count", "candidate_finding_count",
        "thought_summary", "execution_envelope",
    )

    def _validate(markdown: str) -> None:
        import re as _re
        if not markdown:
            raise ValueError("报告为空，请重新生成完整报告")
        for section in required:
            if section not in markdown:
                raise ValueError(f"缺少必需章节 {section}，请补全后重新输出完整报告")
        for token in forbidden:
            if token in markdown:
                raise ValueError(f"报告中泄露内部标识符：{token}，请移除后重新输出")
        cited = set(_re.findall(r"ev_tool_[A-Za-z0-9_]+", markdown))
        cited.update(_re.findall(r"evidence_[A-Za-z0-9_]+", markdown))
        fake = sorted(cid for cid in cited if cid not in evidence_set)
        if fake:
            raise ValueError(
                "报告引用了不存在于事实上下文的证据 id：" + "、".join(fake[:8]) +
                "，请只使用“证据引用”字段中的 id"
            )
        if kind == "results":
            m = _re.search(
                r"<!--\s*coverage:\s*confirmed=(\d+)\s+candidate=(\d+)\s*-->",
                markdown,
            )
            # The self-report is *required*, not optional: it is the only
            # machine-checkable statement the writer makes about completeness,
            # and a report without it cannot be checked at all.
            if not m:
                raise ValueError(
                    "报告末尾缺少自报覆盖注释 `<!-- coverage: confirmed=N candidate=M -->`，"
                    "请补上后重新输出完整报告"
                )
            if int(m.group(1)) != confirmed_total or int(m.group(2)) != candidate_total:
                raise ValueError(
                    f"自报覆盖与实际不符：事实为已确认 {confirmed_total}、候选 {candidate_total}，"
                    f"报告自报已确认 {m.group(1)}、候选 {m.group(2)}，请补全后重新输出完整报告"
                )
            # Per-item coverage: the totals can agree while an individual row is
            # missing (the writer merges two entries and adds a filler one), so
            # the number of entries is checked against the fact bundle.
            gaps = _coverage_gaps(
                markdown,
                findings_heading=findings_heading,
                observations_heading=observations_heading,
                expected_findings=confirmed_total + candidate_total,
                expected_observations=observation_total,
            )
            if gaps:
                raise ValueError(gaps + "。请补全后重新输出完整报告")
            semantic_gaps = _report_semantic_gaps(
                markdown,
                confirmed_total=confirmed_total,
                has_operator_objective=has_operator_objective,
                has_poc=has_poc,
                has_timeline=has_timeline,
            )
            if semantic_gaps:
                raise ValueError(
                    "；".join(semantic_gaps) + "。请按事实修正后重新输出完整报告"
                )
        # CVSS 3.1 sanity check: every rendered score must be a number in
        # [0, 10]; reject out-of-range scores so the report stays coherent.
        for _score_text in _re.findall(r"CVSS[^:：]*[:：]\s*(\d+(?:\.\d+)?)\s*[（(]", markdown):
            try:
                _score = float(_score_text)
            except ValueError:
                continue
            if _score < 0.0 or _score > 10.0:
                raise ValueError(
                    f"CVSS 分数越界：{_score_text}，应在 0.0-10.0 之间，请修正后重新输出完整报告"
                )
        # CVSS 3.1 vector shape check: the metric sequence must be legal so an
        # internally inconsistent vector (e.g. a 3.0 vector or a malformed
        # metric) is fed back for correction instead of silently accepted.
        for _vector_text in _re.findall(
            r"CVSS[^:：]*[:：]\s*\d+(?:\.\d+)?\s*[（(]\s*`?(CVSS:3\.1/[^;；`()）]*)",
            markdown,
        ):
            _vector_text = _vector_text.strip()
            if _vector_text and not _valid_cvss31_vector(_vector_text):
                raise ValueError(
                    f"CVSS 向量不合法：{_vector_text}，应为 "
                    "CVSS:3.1/AV:[N/A/L/P]/AC:[L/H]/PR:[N/L/H]/UI:[N/R]/S:[U/C]/C:[N/L/H]/I:[N/L/H]/A:[N/L/H]"
                )

    def _call_writer(messages: list[dict[str, Any]]) -> str:
        """Call one bounded writer turn and account for it exactly once."""

        started = time.perf_counter()
        stream_call = getattr(provider, "chat_stream", None)
        stream_usage: dict[str, int] = {}
        stream_recovery = False
        measured_completion_tokens = 0
        if not callable(stream_call):
            result = provider.chat(messages, temperature=0.1)
        else:
            chunks: list[str] = []
            usage: dict[str, int] = {}
            result: Any = None
            for chunk in stream_call(messages, temperature=0.1):
                if getattr(chunk, "content", ""):
                    chunks.append(str(chunk.content))
                chunk_usage = getattr(chunk, "usage", None)
                if isinstance(chunk_usage, dict):
                    usage.update(chunk_usage)
                chunk_result = getattr(chunk, "result", None)
                if chunk_result is not None:
                    result = chunk_result
                if getattr(chunk, "done", False) and result is not None:
                    break
            stream_usage = dict(usage)
            if result is None:
                streamed_content = "".join(chunks).strip()
                if not streamed_content:
                    # Some OpenAI-compatible reasoning streams can finish with
                    # reasoning deltas and no assistant-content delta. A second
                    # stream attempt repeats the same token burn. Recover through
                    # the provider's non-stream completion, which may expose the
                    # final body that streaming omitted.
                    stream_recovery = True
                    result = provider.chat(messages, temperature=0.1)
                else:
                    result = SimpleNamespace(
                        raw={},
                        message={"content": streamed_content},
                        tool_calls=(),
                        usage=stream_usage,
                    )
        call_usage = dict(getattr(result, "usage", None) or {})
        fallback_usage = (
            dict(call_usage)
            if stream_recovery and isinstance(call_usage, dict)
            else {}
        )
        if stream_recovery:
            call_usage = {
                key: int(stream_usage.get(key) or 0)
                + int(fallback_usage.get(key) or 0)
                for key in set(stream_usage) | set(fallback_usage)
                if isinstance(
                    stream_usage.get(key, fallback_usage.get(key)),
                    (int, float),
                )
                and not isinstance(
                    stream_usage.get(key, fallback_usage.get(key)),
                    bool,
                )
            }
        measured_completion_tokens = max(
            int(stream_usage.get("completion_tokens") or 0),
            int(fallback_usage.get("completion_tokens") or 0),
            int(call_usage.get("completion_tokens") or 0)
            if not stream_recovery
            else 0,
        )
        if usage_sink is not None:
            usage_sink(
                {
                    "purpose": "report_writer",
                    "worker_kind": "report_writer",
                    "provider": provider_name,
                    "model": model_name,
                    "usage": call_usage,
                    "duration_ms": max(0, round((time.perf_counter() - started) * 1000)),
                    "report_kind": kind,
                    "stream_recovery": stream_recovery,
                }
            )
        if (
            output_token_limit > 0
            and measured_completion_tokens >= output_token_limit
        ):
            raise _ReportWriterOutputExhausted(
                "completion budget exhausted "
                f"({measured_completion_tokens}/{output_token_limit})"
            )
        return _sanitize_report_internal_identifiers(
            str((result.message or {}).get("content") or "").strip()
        )

    def _json_body(raw: str) -> dict[str, Any]:
        return _report_writer_json_object(raw)

    def _check_fragment(text: str, *, label: str) -> str:
        body = str(text or "").strip()
        if not body:
            raise ValueError(f"{label}为空")
        if zh and len(re.findall(r"[\u4e00-\u9fff]", body)) < 12:
            raise ValueError(
                f"{label}必须使用简体中文叙述；英文事实字段需要转写，"
                "不能把英文草案直接当作报告正文"
            )
        if re.search(r"(?m)^#{1,2}\s", body):
            raise ValueError(f"{label}不应重复输出一级/二级章节标题")
        for token in forbidden:
            if token in body:
                raise ValueError(f"{label}泄露内部标识符 {token}")
        return body

    def _component(
        *,
        label: str,
        instructions: str,
        facts: dict[str, Any],
        validator: Any,
        attempts: int = 2,
    ) -> Any:
        feedback = ""
        last_error = ""
        for _attempt in range(max(1, attempts)):
            prompt = (
                f"只完成报告的“{label}”部分。{instructions}\n"
                + (
                    "本报告响应语言为简体中文。事实字段、草案或工具摘要中的英文"
                    "必须转写为中文叙述；技术缩写、URL、命令和协议字段可保留英文。\n"
                    if zh
                    else ""
                )
                +
                "只使用下列事实，不得补造漏洞、风险、证据、时间或指标。\n"
                "不要输出一级或二级 Markdown 章节标题；这些标题由平台按结构装配。\n\n"
                f"事实：\n{_json_dumps_readable(facts)}"
            )
            if feedback:
                prompt += f"\n\n上一轮输出不合格：{feedback}\n请只修正该部分。"
            try:
                raw = _call_writer(
                    [
                        {"role": "system", "content": stable_system},
                        {"role": "user", "content": _REPORT_WRITER_STABLE_RULES},
                        {"role": "user", "content": prompt},
                    ]
                )
                return validator(raw)
            except _ReportWriterOutputExhausted as exc:
                # A completion cap is a format failure, not a reason to throw
                # away the other bounded calls already in flight. Retry the
                # same component with an explicit compression instruction.
                last_error = f"{type(exc).__name__}: {exc}"
                feedback = (
                    "上一轮达到输出上限。压缩为最终内容：删除重复解释、长引文和"
                    "分析过程，但保留全部必需字段与事实。"
                )
            except Exception as exc:  # noqa: BLE001 - bounded schema feedback
                last_error = f"{type(exc).__name__}: {exc}"
                feedback = last_error
        raise ValueError(f"{label}连续 {attempts} 次未通过：{last_error}")

    def _validate_narrative_text(label: str, body: str) -> str:
        truth_lock: list[str] = []
        if confirmed_total > 0:
            truth_lock.append(
                f"已确认发现共 {confirmed_total} 条，任何章节都不得改写成 0 条或“没有确认结论”。"
            )
        if has_operator_objective:
            truth_lock.append(
                "项目 operator objective 已提供；可以把单任务范围描述为未细化，"
                "但不得改写成项目任务目标缺失。"
            )
        if has_poc:
            truth_lock.append(
                "已确认发现包含 PoC 资料；不得写成全报告没有 PoC 或未提供 PoC。"
            )
        if has_timeline:
            truth_lock.append(
                "执行时间线事实已提供；不得写成时间线缺失。"
            )
        body = _check_fragment(body, label=label)
        semantic_gaps = _report_semantic_gaps(
            body,
            confirmed_total=confirmed_total,
            has_operator_objective=(
                has_operator_objective
                and label in {"执行摘要", "范围与授权", "测试方法与限制"}
            ),
            has_poc=(
                has_poc
                and label in {"执行摘要", "测试方法与限制"}
            ),
            has_timeline=(has_timeline and label == "测试方法与限制"),
        )
        if semantic_gaps:
            raise ValueError("；".join(semantic_gaps))
        return body

    def _narrative_body(label: str, instructions: str, facts: dict[str, Any]) -> str:
        truth_lock: list[str] = []
        if confirmed_total > 0:
            truth_lock.append(
                f"已确认发现共 {confirmed_total} 条，任何章节都不得改写成 0 条或“没有确认结论”。"
            )
        if has_operator_objective:
            truth_lock.append(
                "项目 operator objective 已提供；可以把单任务范围描述为未细化，"
                "但不得改写成项目任务目标缺失。"
            )
        if has_poc:
            truth_lock.append(
                "已确认发现包含 PoC 资料；不得写成全报告没有 PoC 或未提供 PoC。"
            )
        if has_timeline:
            truth_lock.append("执行时间线事实已提供；不得写成时间线缺失。")

        def _validate_narrative(raw: str) -> str:
            payload = _json_body(raw)
            return _validate_narrative_text(
                label,
                str(payload.get("body") or ""),
            )

        return _component(
            label=label,
            instructions=(
                instructions
                + (
                    "\n\n硬性事实锁定：\n- " + "\n- ".join(truth_lock)
                    if truth_lock
                    else ""
                )
                + ' 正文控制在 1600 个中文字符以内。返回 JSON：'
                '{"body":"该章节的 Markdown 正文，不包含章节标题"}。'
            ),
            facts=facts,
            validator=_validate_narrative,
            attempts=3,
        )

    def _narrative_bodies(
        sections: list[tuple[str, str, dict[str, Any]]],
    ) -> dict[str, str]:
        """Generate all narrative sections in one cacheable structured call."""

        if len(sections) == 1:
            label, instructions, facts = sections[0]
            return {label: _narrative_body(label, instructions, facts)}
        labels = [label for label, _instructions, _facts in sections]
        truth_lock: list[str] = []
        if confirmed_total > 0:
            truth_lock.append(
                f"已确认发现共 {confirmed_total} 条，任何章节都不得改写成 0 条或“没有确认结论”。"
            )
        if has_operator_objective:
            truth_lock.append(
                "项目 operator objective 已提供；不得改写成项目任务目标缺失。"
            )
        if has_poc:
            truth_lock.append("已确认发现包含 PoC 资料；不得写成未提供 PoC。")
        if has_timeline:
            truth_lock.append("执行时间线事实已提供；不得写成时间线缺失。")

        def _validate(raw: str) -> dict[str, str]:
            payload = _json_body(raw)
            raw_bodies = payload.get("bodies")
            if not isinstance(raw_bodies, Mapping):
                raise ValueError("叙述批次缺少 bodies 对象")
            missing = [label for label in labels if label not in raw_bodies]
            if missing:
                raise ValueError("叙述批次缺少章节：" + "、".join(missing))
            return {
                label: _validate_narrative_text(
                    label,
                    str(raw_bodies.get(label) or ""),
                )
                for label in labels
            }

        section_facts = {
            label: {
                "写作要求": instructions,
                "事实": facts,
            }
            for label, instructions, facts in sections
        }
        return _component(
            label="全部叙述章节",
            instructions=(
                "一次性完成以下所有章节的正文："
                + "、".join(labels)
                + "。各章节相互独立，不得遗漏或合并。"
                "不要输出任何一级/二级 Markdown 标题。"
                "返回 JSON：{\"bodies\":{"
                + ",".join(json.dumps(label, ensure_ascii=False) + ":\"...\"" for label in labels)
                + "}}。每个正文控制在 1600 个中文字符以内。"
                + (
                    "\n\n硬性事实锁定：\n- " + "\n- ".join(truth_lock)
                    if truth_lock
                    else ""
                )
            ),
            facts=section_facts,
            validator=_validate,
            attempts=2,
        )

    def _parallel_ordered(
        items: list[Any],
        worker: Any,
        *,
        max_workers: int = 3,
    ) -> list[Any]:
        """Run independent report sections concurrently and keep assembly order."""

        if len(items) <= 1:
            return [worker(item) for item in items]
        with ThreadPoolExecutor(
            max_workers=min(max(1, max_workers), len(items)),
            thread_name_prefix=f"report-{kind}-sections",
        ) as pool:
            return list(pool.map(worker, items))

    def _finding_entries(
        label: str,
        rows: list[dict[str, Any]],
        *,
        start_number: int,
        verified: bool,
    ) -> str:
        def _validate_entries(raw: str) -> str:
            body = _check_fragment(raw, label=label)
            entries = [
                item.strip()
                for item in re.split(r"(?m)(?=^####\s+)", body)
                if item.strip()
            ]
            if len(entries) != len(rows):
                raise ValueError(
                    f"需要恰好 {len(rows)} 条 `####` 条目，实际为 {len(entries)} 条"
                )
            rendered: list[str] = []
            for offset, entry in enumerate(entries):
                required_fields = (
                    "风险等级", "CVSS 3.1", "类别", "CWE", "目标", "参数",
                    "方法", "影响/描述", "PoC", "复现步骤", "测试方式",
                    "证据引用", "修复建议",
                )
                missing = [field for field in required_fields if f"**{field}**" not in entry]
                if missing:
                    raise ValueError(
                        "发现条目缺少字段：" + "、".join(missing)
                    )
                first_line, _, remainder = entry.partition("\n")
                title = re.sub(r"^####\s+\S+\s*", "", first_line).strip()
                if not title:
                    raise ValueError("发现标题不能为空")
                if verified:
                    semantic_gaps = _report_semantic_gaps(
                        entry,
                        confirmed_total=confirmed_total,
                        has_operator_objective=False,
                        has_poc=False,
                        has_timeline=False,
                    )
                    if semantic_gaps:
                        raise ValueError(
                            "；".join(semantic_gaps)
                            + "。该条目已经输出风险/CVSS，不能同时声称报告不自行评级"
                        )
                    cvss_line = re.search(
                        r"^- \*\*CVSS 3\.1\*\*[：:]\s*(.+)$",
                        entry,
                        flags=re.MULTILINE,
                    )
                    cvss_value = (
                        cvss_line.group(1).strip().strip("`")
                        if cvss_line is not None
                        else ""
                    )
                    if not re.search(
                        r"^\d+(?:\.\d+)?\s*[（(]\s*`?CVSS:3\.1/",
                        cvss_value,
                    ):
                        score_match = re.match(
                            r"^\s*(\d+(?:\.\d+)?)\s*[;；,，]?\s*",
                            cvss_value,
                        )
                        vector_only_match = re.search(
                            r"(?:CVSS:3\.1/)?"
                            r"(AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/"
                            r"C:[NLH]/I:[NLH]/A:[NLH])",
                            cvss_value,
                        )
                        if score_match is not None and vector_only_match is not None:
                            normalized_vector = (
                                "CVSS:3.1/" + vector_only_match.group(1)
                            )
                            if _valid_cvss31_vector(normalized_vector):
                                cvss_value = (
                                    f"{score_match.group(1)}（{normalized_vector}）"
                                )
                                entry = re.sub(
                                    r"^- \*\*CVSS 3\.1\*\*[：:]\s*.+$",
                                    f"- **CVSS 3.1**：{cvss_value}",
                                    entry,
                                    count=1,
                                    flags=re.MULTILINE,
                                )
                                _normalized_first_line, _, remainder = (
                                    entry.partition("\n")
                                )
                    if not re.search(
                        r"^\d+(?:\.\d+)?\s*[（(]\s*`?CVSS:3\.1/",
                        cvss_value,
                    ):
                        raise ValueError(
                            "确认发现的 **CVSS 3.1** 字段必须写成 "
                            "`7.5 (CVSS:3.1/AV:N/...)`；括号内不能写风险等级"
                            f"（当前为：{cvss_value or '<empty>'}）"
                        )
                    vector_match = re.search(
                        r"CVSS:3\.1/[A-Za-z0-9:/._-]+", cvss_value
                    )
                    vector = vector_match.group(0) if vector_match is not None else ""
                    if not _valid_cvss31_vector(vector):
                        raise ValueError(
                            "确认发现的 CVSS 3.1 向量必须包含完整基础指标序列 "
                            "AV/AC/PR/UI/S/C/I/A，并且每项取值合法；"
                            f"当前为：{vector or '<empty>'}"
                        )
                rendered.append(
                    f"#### {start_number + offset}. {title}\n{remainder.strip()}"
                )
            return "\n\n".join(rendered)

        return _component(
            label=label,
            instructions=(
                "逐条撰写发现条目，只输出 Markdown，不要 JSON，不要重复章节标题。"
                "不要输出分析过程，只输出最终条目。"
                "每条必须以 `#### <序号>. <标题>` 开头，并依次包含："
                "- **风险等级**、- **CVSS 3.1**、- **类别**、- **CWE**、"
                "- **目标**、- **参数**、- **方法**、- **影响/描述**、"
                "- **PoC**、- **复现步骤**、- **测试方式**、"
                "- **证据引用**、- **修复建议**。"
                "只能使用给定事实；证据引用保留可读编号；不写内部 id，"
                "不把候选写成已确认。每个发现条目控制在 900 个中文字符以内；"
                "各字段只保留读者需要的事实，PoC 与复现步骤不得重复粘贴同一长输出。"
                + (
                    f"必须与输入逐条对应且恰好 {len(rows)} 条；"
                    "这些是已确认发现，必须依据已记录影响给出数值 CVSS、CVSS 3.1 "
                    "向量和匹配的风险等级；向量必须完整包含 "
                    "AV:N|A|L|P、AC:L|H、PR:N|L|H、UI:N|R、S:U|C、C/I/A:N|L|H，"
                    "不得遗漏 S 等基础指标；不得用“未声明”代替评分。"
                    if verified
                    else
                    f"必须与输入逐条对应且恰好 {len(rows)} 条；"
                    '这些是候选，risk_level 可写“未定级”，cvss_score 可写“未评分”，'
                    "不得提升为已确认。"
                )
            ),
            facts={"待写发现": rows},
            validator=_validate_entries,
            attempts=3 if verified else 2,
        )

    def _batched_markdown() -> str:
        readable = _readable_results_dossier(dossier) if kind == "results" else _readable_audit_dossier(dossier)
        if kind == "results":
            confirmed_rows = list(readable.get("已确认漏洞") or ())
            candidate_rows = list(readable.get("候选发现与观察") or ())
            # Observations are read directly from the dossier in a stable,
            # reader-facing shape; they are not vulnerability rows.
            observation_rows = [
                {
                    "observation": item.get("observation") or "",
                    "category": item.get("category") or "",
                    "target": item.get("target") or "",
                    "parameter": item.get("parameter") or "",
                    "note": item.get("verdict") or "",
                    "next_step": item.get("next_step") or "",
                }
                for item in (dossier.get("observations") or ())
            ]
            def _confirmed_batch(offset: int) -> str:
                end = min(
                    offset + REPORT_WRITER_CONFIRMED_FINDING_BATCH,
                    len(confirmed_rows),
                )
                return _finding_entries(
                    f"已确认漏洞 {offset + 1}-{end}",
                    confirmed_rows[
                        offset : offset + REPORT_WRITER_CONFIRMED_FINDING_BATCH
                    ],
                    start_number=offset + 1,
                    verified=True,
                )

            def _candidate_batch(offset: int) -> str:
                end = min(
                    offset + REPORT_WRITER_CANDIDATE_FINDING_BATCH,
                    len(candidate_rows),
                )
                return _finding_entries(
                    f"候选发现 {offset + 1}-{end}",
                    candidate_rows[
                        offset : offset + REPORT_WRITER_CANDIDATE_FINDING_BATCH
                    ],
                    start_number=len(confirmed_rows) + offset + 1,
                    verified=False,
                )

            confirmed_markdown = _parallel_ordered(
                list(
                    range(
                        0,
                        len(confirmed_rows),
                        REPORT_WRITER_CONFIRMED_FINDING_BATCH,
                    )
                ),
                _confirmed_batch,
            )
            candidate_markdown = _parallel_ordered(
                list(
                    range(
                        0,
                        len(candidate_rows),
                        REPORT_WRITER_CANDIDATE_FINDING_BATCH,
                    )
                ),
                _candidate_batch,
            )

            def _entry_reading(markdown: str, label: str) -> list[str]:
                values: list[str] = []
                for block in (
                    item.strip()
                    for item in re.split(r"(?m)(?=^####\s+)", markdown)
                    if item.strip()
                ):
                    match = re.search(
                        rf"^- \*\*{re.escape(label)}\*\*[：:]\s*(.+)$",
                        block,
                        flags=re.MULTILINE,
                    )
                    if match:
                        values.append(match.group(1).strip().strip("`"))
                return values

            confirmed_risks = _entry_reading(
                "\n\n".join(confirmed_markdown),
                "风险等级",
            )
            candidate_risks = _entry_reading(
                "\n\n".join(candidate_markdown),
                "风险等级",
            )
            confirmed_cvss = _entry_reading(
                "\n\n".join(confirmed_markdown),
                "CVSS 3.1",
            )

            def _risk_key(value: str) -> str:
                lowered = str(value or "").strip().lower()
                if lowered.startswith(("严重", "critical")):
                    return "严重"
                if lowered.startswith(("高", "high")):
                    return "高"
                if lowered.startswith(("中", "medium")):
                    return "中"
                if lowered.startswith(("低", "low")):
                    return "低"
                if lowered.startswith(("信息", "info", "未定级")):
                    return "信息"
                return "未定级"

            risk_counts: dict[str, int] = {}
            for value in (*confirmed_risks, *candidate_risks):
                key = _risk_key(value)
                risk_counts[key] = risk_counts.get(key, 0) + 1
            highest_generated_risk = next(
                (
                    level
                    for level in ("严重", "高", "中", "低", "信息")
                    if risk_counts.get(level)
                ),
                "未定级",
            )
            summary_confirmed = [
                {
                    **row,
                    "报告条目风险等级": (
                        confirmed_risks[index]
                        if index < len(confirmed_risks)
                        else "未定级"
                    ),
                    "报告条目CVSS": (
                        confirmed_cvss[index]
                        if index < len(confirmed_cvss)
                        else "未评分"
                    ),
                }
                for index, row in enumerate(confirmed_rows)
            ]
            # Every narrative producer is validated against the *whole* report,
            # so a section that is allowed to mention confirmation scope must
            # receive the confirmation facts it is asked not to deny. The
            # previous scope/method prompts got only target and proof-channel
            # fields; the model then correctly said it had no confirmed facts,
            # and the global guard (also correctly) rejected the assembly.
            results_truth_brief = {
                "项目任务目标": str(
                    (readable.get("授权范围") or {}).get("任务目标") or ""
                ),
                "确认发现数": confirmed_total,
                "候选发现数": candidate_total,
                "已确认漏洞概要": [
                    {
                        key: row.get(key)
                        for key in ("标题", "类别", "目标", "参数", "方法")
                    }
                    for row in summary_confirmed
                ],
                "PoC状态": (
                    "已提供已确认发现的 PoC 资料"
                    if any(str(row.get("PoC") or "").strip() for row in confirmed_rows)
                    else "未提供已确认发现的 PoC 资料"
                ),
                "执行时间线": readable.get("执行时间线") or [],
            }
            sections: list[tuple[str, str, dict[str, Any]]] = [
                (
                    "执行摘要",
                    "写执行摘要，说明测了什么、确认了哪些具体问题、仍不确定什么以及下一步。"
                    "必须概括下面提供的已确认发现概要（类别、目标、参数、影响），"
                    "不得声称这些事实未提供。风险统计必须使用下面“报告条目风险统计”，"
                    "不得把原始结构化字段为空误写成整份报告未评级。",
                    {
                        key: readable.get(key)
                        for key in ("项目名", "确认发现数", "候选发现数", "目标", "证明通道", "工作台状态")
                    }
                    | {
                        "报告条目风险统计": risk_counts,
                        "报告条目最高风险": highest_generated_risk,
                        "已确认发现概要": [
                            {
                                key: row.get(key)
                                for key in (
                                    "标题", "类别", "目标", "参数", "方法",
                                    "影响", "现有描述", "验证摘要",
                                    "报告条目风险等级", "报告条目CVSS",
                                )
                            }
                            for row in summary_confirmed
                        ],
                        "候选发现概要": [
                            {
                                key: row.get(key)
                                for key in ("标题", "类别", "目标", "待验证项")
                            }
                            for row in candidate_rows
                        ],
                    },
                ),
                (
                    "范围与授权",
                    "准确说明项目范围或单任务范围、授权边界和确认结论所属范围。",
                    {key: readable.get(key) for key in ("项目名", "目标", "授权范围", "证明通道")},
                ),
                (
                    "测试方法与限制",
                    "概括侦察、交接、Host 验证、证据判定与报告流程；如实保留未结、跳过、失败和未测试范围。",
                    {
                        key: readable.get(key)
                        for key in ("项目名", "目标", "证明通道", "工作台状态")
                    },
                ),
                (
                    "判定反馈",
                    "按事实写出 Judge/Host 接受、否定、证据不足和未尝试的判定；没有外部证明通道时如实说明，但不能误写成没有判定。",
                    {key: readable.get(key) for key in ("判定反馈", "证明通道", "提交次数")},
                ),
                *(
                    (
                        (
                            "执行完整性与目标影响"
                            if zh
                            else "Execution Integrity & Target Impact",
                            "写明 Host 终态、失败归属和精确原因；内部运行时失败不得写成目标漏洞；"
                            "只有列出的 target-impact findings 才能作为已验证影响。",
                            {
                                "执行完整性与目标影响": readable.get(
                                    "执行完整性与目标影响"
                                )
                                or []
                            },
                        ),
                    )
                    if has_execution_integrity
                    else ()
                ),
                (
                    "修复建议汇总",
                    "按已确认问题给出面向运维的修复优先级和验证建议；候选只能作为待验证方向。",
                    {
                        "已确认概要": [
                            {key: row.get(key) for key in ("标题", "类别", "目标", "修复建议")}
                            for row in confirmed_rows
                        ],
                        "候选概要": [
                            {key: row.get(key) for key in ("标题", "类别", "目标", "待验证项")}
                            for row in candidate_rows
                        ],
                    },
                ),
            ]
            # Every narrative producer is checked against the whole document,
            # so every producer receives the same project-level truth brief.
            # Giving those facts only to two sections let another section make
            # a globally contradictory statement that the whole-report guard
            # correctly rejected.
            sections = [
                (
                    name,
                    instructions,
                    {**results_truth_brief, **facts},
                )
                for name, instructions, facts in sections
            ]
            bodies = _narrative_bodies(list(sections))
            results_heading_map = _REPORT_WRITER_RESULTS_HEADINGS[
                "zh-CN" if zh else "en-US"
            ]
            observation_lines = [
                "| "
                + " | ".join(
                    str(row.get(key) or "-")
                    .replace("|", "\\|")
                    .replace("\n", " ")
                    .strip()
                    for key in (
                        "observation",
                        "category",
                        "target",
                        "parameter",
                        "note",
                        "next_step",
                    )
                )
                + " |"
                for row in observation_rows
            ]
            project = str(dossier.get("project_name") or readable.get("项目名") or "安全评估项目").strip()
            title_suffix = "测试报告" if zh else "Test Report"
            pieces = [f"# {project} {title_suffix}", ""]
            for heading, _instructions, _facts in sections:
                pieces.extend(
                    [
                        f"## {results_heading_map[heading]}",
                        bodies[heading].strip(),
                        "",
                    ]
                )
                if heading == "测试方法与限制":
                    pieces.extend(
                        [
                            f"## {observations_heading.removeprefix('## ').strip()}",
                            "以下内容是攻击面观测，不是漏洞结论。",
                            "",
                            "| 观测 | 类别 | 目标 | 参数 | 说明 | 下一步 |",
                            "| --- | --- | --- | --- | --- | --- |",
                            *observation_lines,
                            "",
                            f"## {findings_heading.removeprefix('## ').strip()}",
                            ("### 已确认漏洞" if zh else "### Confirmed Findings"),
                            "",
                            ("\n\n".join(confirmed_markdown) if confirmed_markdown else ("本范围内没有已确认结论。" if zh else "No confirmed findings in this scope.")),
                            "",
                            ("### 候选发现与观察" if zh else "### Candidate Findings & Observations"),
                            "",
                            ("\n\n".join(candidate_markdown) if candidate_markdown else ("本范围没有需要单独记录的候选发现。" if zh else "No candidate findings to record for this scope.")),
                            "",
                        ]
                    )
            pieces.append(f"<!-- coverage: confirmed={confirmed_total} candidate={candidate_total} -->")
            return "\n".join(pieces).strip()

        # Audit reports have no row-coverage contract, but each required section
        # is still generated in its own bounded call from only its facts.
        audit_facts = readable
        audit_sections = [
            ("过程概述", "概括目标、范围、Host 结果、模型/工具/Token 总量、证据和审计规模。", {
                key: audit_facts.get(key) for key in ("项目名", "基础指标", "模型与成本", "工作台状态")
            }),
            ("执行时间线", "按阶段汇总事实写时间线，不补造事件。", {
                "执行时间线（按阶段汇总）": audit_facts.get("执行时间线（按阶段汇总）") or []
            }),
            ("模型与成本", "用表格呈现分阶段模型调用、完成/失败、Token、缓存命中、耗时和估算成本；缺失价格时明确为 0 或未定价。", {
                "模型与成本": audit_facts.get("模型与成本") or {},
                "分阶段模型与工具统计": audit_facts.get("分阶段模型与工具统计") or [],
            }),
            ("工具调用统计", "用表格呈现工具调用统计及可用的阶段读表。", {
                "模型与成本": audit_facts.get("模型与成本") or {},
                "分阶段模型与工具统计": audit_facts.get("分阶段模型与工具统计") or [],
            }),
            ("证据与产物", "用可读表格呈现证据和产物读数。", {
                "证据与产物": audit_facts.get("证据与产物") or []
            }),
            ("Host 运行记录", "用可读表格呈现 Host 运行、状态和证据同步。", {
                "Host 运行记录": audit_facts.get("Host 运行记录") or []
            }),
            ("Agent 动作与审计事件", "概括 Agent 动作和审计事件规模，不暴露内部 id。", {
                "Agent 动作": audit_facts.get("Agent 动作") or [],
                "审计事件数": audit_facts.get("审计事件数") or 0,
            }),
        ]
        project = str(dossier.get("project_name") or audit_facts.get("项目名") or "安全评估项目").strip()
        title_suffix = "过程审计报告" if zh else "Process Audit Report"
        audit_heading_map = _REPORT_WRITER_AUDIT_HEADINGS[
            "zh-CN" if zh else "en-US"
        ]
        pieces = [f"# {project} {title_suffix}", ""]
        audit_bodies = _narrative_bodies(list(audit_sections))
        for heading, _instructions, _facts in audit_sections:
            body = audit_bodies[heading]
            pieces.extend([f"## {audit_heading_map[heading]}", body, ""])
        return "\n".join(pieces).strip()

    complexity = confirmed_total + candidate_total + observation_total
    last_error = ""
    markdown = ""
    # Large reports are always composed from bounded calls.  The former
    # one-shot path reliably ended exactly at the 16K completion cap and then
    # retried the same impossible request three times.
    if confirmed_total > 1 or complexity > 4 or len(user) > 20000:
        try:
            markdown = _sanitize_report_internal_identifiers(_batched_markdown())
            _validate(markdown)
            print(
                f"[report-writer] {kind} OK batched md_chars={len(markdown)} "
                f"complexity={complexity}",
                flush=True,
            )
            return markdown
        except Exception as exc:  # noqa: BLE001 - preserve the bounded fallback path
            last_error = f"分段生成失败：{type(exc).__name__}: {exc}"
            print(f"[report-writer] {kind} {last_error}", flush=True)
            # The batched path is already the bounded strategy.  Falling back
            # to the old whole-document request after it fails repeats the
            # same impossible generation and burns another full output budget.
            raise ValueError(last_error) from exc

    for attempt in range(3):
        effective_user = user
        if len(effective_user) > 90000:
            effective_user = effective_user[:90000]
        if last_error:
            effective_user += "\n\n上一轮未通过校验：" + last_error + "。请修正后重新输出完整报告。"
        messages = [
            {"role": "system", "content": stable_system},
            {"role": "user", "content": _REPORT_WRITER_STABLE_RULES},
            {"role": "user", "content": f"{system}\n\n{effective_user}"},
        ]
        try:
            markdown = _call_writer(messages)
        except _ReportWriterOutputExhausted as exc:
            # Repeating an oversized request wastes the same budget again.
            # Switch immediately to bounded section/row generation.
            last_error = f"整篇生成触发输出预算：{exc}"
            try:
                markdown = _sanitize_report_internal_identifiers(_batched_markdown())
                _validate(markdown)
                print(
                    f"[report-writer] {kind} OK recovered-batched md_chars={len(markdown)}",
                    flush=True,
                )
                return markdown
            except Exception as batch_exc:  # noqa: BLE001
                last_error += f"；分段恢复失败：{type(batch_exc).__name__}: {batch_exc}"
            break
        except Exception as exc:  # noqa: BLE001 - provider failure is retried
            last_error = f"模型调用失败：{type(exc).__name__}: {exc}"
            continue
        try:
            _validate(markdown)
            print(
                f"[report-writer] {kind} OK attempt={attempt} md_chars={len(markdown)}",
                flush=True,
            )
            return markdown
        except ValueError as exc:  # noqa: BLE001 - feedback loop
            last_error = str(exc)
    if markdown:
        print(
            f"[report-writer] {kind} generation failed after retries: {last_error}; "
            f"head: {markdown[:160]!r}",
            flush=True,
        )
    raise ValueError(f"report generation failed after retries: {last_error}")


def _compact_tool_loop_message(message: dict[str, Any]) -> dict[str, Any]:
    compacted: dict[str, Any] = {}
    for key, value in (message or {}).items():
        if key in {"content", "reasoning", "analysis"}:
            compacted[key] = _compact_event_text(value, 1800)
        elif key == "tool_calls" and isinstance(value, list):
            compacted[key] = [
                _compact_tool_loop_call(item if isinstance(item, dict) else {"value": item})
                for item in value[:16]
            ]
        elif isinstance(value, (str, int, float, bool)) or value is None:
            compacted[str(key)] = value
        elif isinstance(value, dict):
            compacted[str(key)] = _compact_mapping_for_event(value, limit=12, chars=500)
        elif isinstance(value, list):
            compacted[str(key)] = [_compact_event_text(item, 320) for item in value[:16]]
        else:
            compacted[str(key)] = _compact_event_text(value, 500)
    return compacted


_HOST_STAGE_NODE_NO_PROGRESS_DOWNGRADE_SECONDS = 600.0




def _engagement_open_obligation_count(engagement_id: str, *, runtime) -> int:
    """How many in-scope obligations this engagement still owes (0 when unreadable)."""

    try:
        from .obligation_runtime import obligation_ledger_from_events

        events = tuple(runtime.active_store.list_recent_events(engagement_id, limit=5000))
        ledger = obligation_ledger_from_events(events)
        scope_snapshot = runtime.active_store.get_engagement(
            engagement_id
        ).scope_snapshot
        scoped_ledger = scope_obligation_ledger(
            ledger,
            ObjectiveScope.parse(getattr(scope_snapshot, "objectives", "")),
        )
    except Exception:  # noqa: BLE001 - an unreadable ledger must not fail a completed run.
        return 0
    return len(scoped_ledger.open_records())


def _engagement_objective_outcome(engagement_id: str, *, runtime) -> dict[str, Any] | None:
    """The operator objective's proof outcome, or ``None`` when unreadable."""

    try:
        from .obligation_runtime import obligation_ledger_from_events

        events = tuple(runtime.active_store.list_recent_events(engagement_id, limit=5000))
        ledger = obligation_ledger_from_events(events)
        scope_snapshot = runtime.active_store.get_engagement(
            engagement_id
        ).scope_snapshot
        scope = ObjectiveScope.parse(getattr(scope_snapshot, "objectives", ""))
        return evaluate_objective_outcome(ledger, scope).to_payload()
    except Exception:  # noqa: BLE001 - the run still has its ledger outcome.
        return None


def _host_target_obligations_for_target(
    *,
    engagement_id: str,
    target: str,
    active_store: Any,
    limit: int = 40,
) -> tuple[tuple[str, str], ...]:
    """The open obligations whose unit is this Host run's target, as (unit, class) pairs.

    The lane works a target; the ledger counts units x classes across the engagement.  Without
    this list the lane could only work what the handoff happened to carry, and the units the
    ledger opened for it stayed `pending` (measured on the fourth acceptance run, 2026-09-21:
    232 obligations, 155 undecided, and the host node prompt never mentioned a single one).
    Filtering by the run's own target keeps the prompt about this run.
    """

    target_text = str(target or "").strip().rstrip("/")
    if not target_text:
        return ()
    try:
        from .obligation_runtime import obligation_ledger_from_events

        events = tuple(active_store.list_recent_events(engagement_id, limit=5000))
        ledger = obligation_ledger_from_events(events)
    except Exception:  # noqa: BLE001 - an unreadable ledger must not block the lane.
        return ()
    pairs: list[tuple[str, str]] = []
    for record in ledger.open_records():
        unit = str(getattr(record.key, "unit_id", "") or "").strip().rstrip("/")
        if not unit or not (unit == target_text or unit.startswith(target_text)):
            continue
        pairs.append((unit, str(getattr(record.key, "claim_class", "") or "")))
    return tuple(dict.fromkeys(pairs))[:limit]




def _host_target_response_language(
    engagement_id: str,
    *,
    active_store: Any,
    fallback: ResponseLanguage = "en-US",
) -> ResponseLanguage:
    """Resolve the operator language recorded on the engagement itself."""

    events: tuple[Any, ...] = ()
    read_by_types = getattr(active_store, "list_events_by_types", None)
    if callable(read_by_types):
        events = tuple(read_by_types(engagement_id, ("engagement.created",)))
    else:
        list_events = getattr(active_store, "list_events", None)
        if callable(list_events):
            events = tuple(list_events(engagement_id))
    for event in reversed(events):
        event_type = (
            str(event.get("event_type") or "")
            if isinstance(event, dict)
            else str(getattr(event, "event_type", "") or "")
        )
        if event_type != "engagement.created":
            continue
        payload = (
            event.get("payload")
            if isinstance(event, dict)
            else getattr(event, "payload", None)
        )
        if isinstance(payload, dict) and str(payload.get("response_language") or "").strip():
            return normalize_response_language(
                str(payload.get("response_language") or ""),
                default=fallback,
            )
    return fallback




def _runtime_task_by_id(
    engagement_id: str,
    task_id: str,
    *,
    active_model_config_store,
    active_store,
    force_refresh: bool = False,
) -> AgentRuntimeTask:
    snapshot = current_engagement_agent_runtime(
        engagement_id,
        active_model_config_store=active_model_config_store,
        active_store=active_store,
        force_refresh=force_refresh,
    )
    task = next((item for item in snapshot.tasks if item.task_id == task_id), None)
    if task is None:
        raise ContractViolation(f"unknown agent runtime task {task_id}")
    return task


def _runtime_task_context_role(
    engagement_id: str,
    task: AgentRuntimeTask, *, active_model_config_store, active_store
) -> Literal["auto", "supervisor", "web_asset_intelligence", "host_pentest"]:
    if task.agent_role in {"supervisor", "web_asset_intelligence", "host_pentest"}:
        return task.agent_role  # type: ignore[return-value]
    if task.host_run_id:
        return "host_pentest"
    current_phase = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store).current_phase
    if current_phase in {"stage2_handoff", "host_run_start", "host_pentest_running", "host_run_review"}:
        return "host_pentest"
    if task.worker_kind in {"knowledge_retriever", "skill_loader", "evidence_judge"}:
        return "web_asset_intelligence"
    return "auto"


def _runtime_worker_pool_status(
    engagement_id: str,
    *,
    active_model_config_store,
    active_store,
    lightweight: bool = False,
) -> AgentRuntimeWorkerPoolStatusResponse:
    events = active_store.list_events(engagement_id)
    latest_config_event = _latest_event_of_type(events, "agent_runtime.worker_pool_configured")
    latest_tick_event = _latest_event_of_types(
        events,
        ("agent_runtime.worker_pool_tick_completed", "agent_runtime.worker_pool_tick_skipped"),
    )
    policy = AgentRuntimeWorkerPoolPolicy()
    if latest_config_event is not None:
        payload = latest_config_event.payload if isinstance(latest_config_event.payload, dict) else {}
        raw_policy = payload.get("policy")
        if isinstance(raw_policy, dict):
            policy = AgentRuntimeWorkerPoolPolicy.model_validate(raw_policy)
    else:
        # Pre-existing engagements created before pool auto-enable keep
        # running: a production engagement with no explicit policy is
        # enabled by default; demo engagements stay disabled/paused.
        try:
            engagement = active_store.get_engagement(engagement_id)
            if not engagement.demo_mode:
                policy = AgentRuntimeWorkerPoolPolicy(enabled=True, paused=False)
        except Exception:  # noqa: BLE001 - best-effort default resolution.
            pass
    snapshot = current_engagement_agent_runtime(
        engagement_id,
        active_model_config_store=active_model_config_store,
        active_store=active_store,
        lightweight=lightweight,
    )
    runners = _collect_worker_pool_runners(events, stale_after_seconds=120, limit=100)
    latest_job = next(iter(_collect_runtime_dispatch_jobs(events, limit=1)), None)
    active_lease_count = int(snapshot.metrics.get("active_lease_count") or 0)
    expired_lease_count = int(snapshot.metrics.get("expired_lease_count") or 0)
    stale_runner_count = sum(1 for runner in runners if not runner.online)
    # Projection-only rows are supervisor-plan read models: nothing claims them,
    # so counting them as open work made a finished run read as parked with
    # pending tasks and no executor (r9 acceptance run).
    open_tasks = tuple(
        task
        for task in snapshot.tasks
        if task.status in {"ready", "running", "waiting_agent", "waiting_user"}
        and not _task_is_projection_only(task)
    )
    # Blockers belong to work that can still move: a blocker left on a
    # completed/cancelled task is history, not something an operator can act on.
    # r10 kept reporting blocker_count=2 from two finished tasks.
    blocker_count = sum(
        len(task.blockers)
        for task in snapshot.tasks
        if str(getattr(task, "status", "")) not in {"completed", "cancelled", "failed"}
    )
    recovery_recommendations = _runtime_worker_pool_recovery_recommendations(
        snapshot=snapshot,
        stale_runner_count=stale_runner_count,
        policy=policy,
    )
    desired_state: Literal["disabled", "paused", "running"]
    if not policy.enabled:
        desired_state = "disabled"
        next_action = "enable_worker_pool"
    elif policy.paused:
        desired_state = "paused"
        # Name the pending work: "paused" with tasks queued is a different
        # operator situation from "paused and empty", and the old sentence made
        # both read the same.  Measured r13 (2026-09-16): a paused pool holding a
        # deferred closure task looked like an idle project.
        waiting_tasks = len(open_tasks) if open_tasks else 0
        next_action = (
            f"paused_tasks_waiting_for_driver:{waiting_tasks}"
            if waiting_tasks
            else "resume_pool_after_blockers"
        )
    elif expired_lease_count:
        desired_state = "running"
        next_action = "tick_pool_to_reap_leases"
    elif stale_runner_count and not active_lease_count:
        desired_state = "running"
        next_action = "restart_background_runner"
    elif not active_lease_count and not open_tasks:
        # Enabled, unpaused, and yet nothing a worker could take.  Telling the
        # operator to "run the next worker-pool tick" here is what made a
        # finished run read as a stalled one (r9/r10 acceptance runs): the pool
        # is idle, not blocked, and the run is not waiting on an executor.
        desired_state = "running"
        graph_status = _latest_graph_run_status(events)
        if graph_status == "completed":
            # C69: the daemon settles a finished run once per process, so a pool that was
            # re-enabled *after* that settle is never picked up again.  Saying so is the
            # difference between "the console is lying" and "the console is telling you it
            # is your turn".
            next_action = (
                "pool_idle_run_closed"
            )
        else:
            next_action = (
                "pool_idle_nothing_to_claim"
            )
    else:
        desired_state = "running"
        next_action = (
            "tick_pool_or_wait_for_runner"
            if not active_lease_count
            else "wait_for_leases_before_concurrency"
        )
    # "no dispatch job recorded yet" used to be printed for an idle pool, which
    # read as "something is waiting and nobody ran it" (r9: a finished run with
    # no claimable work looked stalled).  Say what is true instead, and give the
    # idle case its own stop hint so a console can tell it apart from a real
    # unclaimed backlog.
    if desired_state == "disabled" and not open_tasks and not active_lease_count:
        decision_summary = "Worker Pool disabled; no open tasks and no leases (run finished)."
        decision_stop_hint = "pool_disabled_no_open_tasks"
    elif not open_tasks and not active_lease_count:
        decision_summary = (
            f"Worker Pool {desired_state} and idle: no claimable task and no lease, "
            "so nothing is waiting on an executor."
        )
        decision_stop_hint = "pool_idle_nothing_to_claim"
    else:
        decision_summary = (
            f"Worker Pool desired_state={desired_state}; "
            f"{len(open_tasks)} open task(s), no dispatch job recorded yet."
        )
        decision_stop_hint = "no_dispatch_job"
    return AgentRuntimeWorkerPoolStatusResponse(
        engagement_id=engagement_id,
        desired_state=desired_state,
        policy=policy,
        latest_config_event=latest_config_event,
        latest_tick_event=latest_tick_event,
        latest_job=latest_job,
        latest_decision=(
            latest_job.decision
            if latest_job is not None
            else AgentRuntimeDispatchDecision(
                severity="idle" if desired_state != "running" else "ok",
                # Say what is actually true: a finished engagement with nothing
                # open is not "a dispatch job that never ran".
                summary=decision_summary,
                next_action=next_action,
                stop_reason_hint=decision_stop_hint,
            )
        ),
        active_lease_count=active_lease_count,
        expired_lease_count=expired_lease_count,
        stale_runner_count=stale_runner_count,
        open_task_count=len(open_tasks),
        blocker_count=blocker_count,
        next_action=next_action,
        recovery_recommendations=recovery_recommendations,
        snapshot=None if lightweight else snapshot,
    )


def _deliver_agent_inbox(
    *,
    engagement_id: str,
    agent_id: str,
    task_id: str,
    pending_messages: int,
    inbox_text: str,
    message_ids: tuple[str, ...] = (),
    actor_id: str, active_model_config_store, active_store
) -> tuple[AgentEvent, ...]:
    snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    task = next((item for item in snapshot.tasks if item.task_id == task_id), None)
    if task is None:
        return ()
    # 2.4: deliveries are append operations.  The runtime projection merges
    # them against the latest materialized task, so concurrent child
    # finishes can never lose an inbox message by writing a stale full
    # list over a newer one.
    if task.status in {"ready", "planned"}:
        # Queued/ready parents still receive messages: persist the inbox so
        # the next claim processes it instead of silently dropping it.
        return (
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                run_id=task.host_run_id,
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "status": task.status,
                        "next_action": "process_agent_inbox",
                        "blockers": list(task.blockers),
                        "evidence_refs": list(task.evidence_refs),
                        "metadata": {
                            "agent_pending_messages": max(0, pending_messages),
                            "agent_inbox_append": [inbox_text] if inbox_text else [],
                            "agent_inbox_message_ids_append": list(message_ids),
                        },
                    },
                },
            ),
        )
    if task.status == "waiting_agent":
        return (
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                run_id=task.host_run_id,
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "status": "ready",
                        "next_action": "process_agent_inbox",
                        "blockers": [],
                        "evidence_refs": [],
                        "summary": "Agent was parked and has been woken by an agent message.",
                        "metadata": {
                            "agent_wait_state": "woken",
                            "agent_pending_messages": max(0, pending_messages),
                            "agent_inbox_append": [inbox_text] if inbox_text else [],
                            "agent_inbox_message_ids_append": list(message_ids),
                        },
                    },
                },
            ),
        )
    if task.status == "running" and task.lease is not None and task.lease.status == "active":
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            run_id=task.host_run_id,
            payload={
                "task_id": task.task_id,
                "update": {
                    "status": "running",
                    "next_action": (
                        "agent_message_interrupts_call"
                    ),
                    "blockers": [],
                    "evidence_refs": list(task.evidence_refs),
                    "summary": "Agent message delivered to a running task; interrupting the current model call.",
                    "metadata": {
                        "agent_wait_state": "active",
                        "agent_pending_messages": max(0, pending_messages),
                        "agent_inbox_append": [inbox_text] if inbox_text else [],
                        "agent_inbox_message_ids_append": list(message_ids),
                    },
                },
            },
        )
        signal_agent_task_interrupt(engagement_id, task.task_id)
        return (event,)
    return ()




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




def _host_target_run_agent_task(engagement_id: str, run_id: str, *, active_model_config_store, active_store) -> AgentRuntimeTask | None:
    try:
        snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    except Exception:  # noqa: BLE001 - best-effort projection helper.
        return None
    candidates = [
        task
        for task in snapshot.tasks
        if task.host_run_id == run_id
        and bool(task.metadata.get("target_agent_task"))
    ]
    if not candidates:
        return None
    return sorted(candidates, key=lambda task: (task.updated_at, task.created_at, task.task_id), reverse=True)[0]




def _rearm_host_target_run_agent(
    *,
    engagement_id: str,
    record: HostRunRecord,
    actor_id: str,
    reason: str,
    active_model_config_store,
    active_store,
) -> AgentEvent | None:
    """Reopen the persistent target task after an explicit Host recovery.

    Terminal closure deliberately cancels the run-agent task.  A later
    ``prepare-resume`` reactivates the run, but the generic materializer cannot
    make a terminal task claimable again (the terminal-state guard pins it).
    This is the one explicit, authoritative rearm path: the Host run must be
    non-terminal and the task must still carry the target-loop identity.
    """

    if record.status not in {
        HostRunStatus.RUNNING,
        HostRunStatus.PREPARED,
    }:
        return None
    task = _host_target_run_agent_task(
        engagement_id,
        record.run_id,
        active_model_config_store=active_model_config_store,
        active_store=active_store,
    )
    if task is None:
        return None
    metadata = dict(task.metadata) if isinstance(task.metadata, dict) else {}
    if not (
        bool(metadata.get("host_target_loop"))
        or str(metadata.get("agent_loop") or "")
        == "host_target_session_v1"
    ):
        return None
    if task.status == "ready" and task.lease is None:
        return None
    return emit_control_plane_event(
        active_store,
        engagement_id,
        event_type="agent_runtime.task_updated",
        actor=actor_id,
        run_id=record.run_id,
        mission_id=task.mission_id or record.mission_id,
        conversation_id=task.conversation_id or record.conversation_id,
        graph_run_id=task.graph_run_id or record.graph_run_id,
        payload={
            "authority": "control_plane_host_stage_sync",
            "task_id": task.task_id,
            "update": {
                "status": "ready",
                "next_action": "start_host_target_goal_loop",
                "blockers": [],
                "lease": None,
                "metadata": {
                    "execution_owner": "agent_worker",
                    "target_agent_task": True,
                    "host_target_loop": True,
                    "agent_loop": "host_target_session_v1",
                    "target_phase": "observe",
                    "terminal_closure": False,
                    "terminal_closure_reason": "",
                    "host_target_loop_status": "",
                    "host_target_loop_reason": "",
                    "failure_category": "",
                    "failure_attribution": {},
                    "last_worker_report_summary": "",
                    "reflection_required": False,
                    "judge_required": False,
                    "repair_actions": [],
                    "worker_reported_release": False,
                    "cancellation_reason": "",
                    "host_target_rearmed_at": datetime.now(
                        timezone.utc
                    ).isoformat(),
                    "host_target_rearm_reason": reason,
                },
            },
        },
    )


def _reset_host_target_state_for_recovery(
    *,
    engagement_id: str,
    record: HostRunRecord,
    active_store,
) -> HostTargetLoopState | None:
    """Clear only the terminal/failure latches of a resumed target loop.

    ``prepare-resume`` reopens the HostRunRecord, but the typed target state is
    a second durable authority.  Leaving ``terminal_status=failed`` there made
    the runner return the old failure immediately, before initialize or any
    model/tool work.  Work products, usage counters and evidence are retained;
    only the terminal routing fields and stale pending batch are cleared.
    """

    if not str(record.resume_checkpoint_id or "").strip():
        return None
    stored = active_store.get_host_target_state(engagement_id, record.run_id)
    if not isinstance(stored, Mapping):
        return None
    try:
        state = HostTargetLoopState.model_validate(dict(stored))
    except ValueError:
        return None
    budget = dict(state.budget) if isinstance(state.budget, dict) else {}
    previous_terminal_status = str(state.terminal_status or "").strip().lower()
    terminal_reason = " ".join(
        str(budget.get(key) or "")
        for key in ("failure_reason", "exhausted_reason", "coverage_disposition")
    ).lower()
    transient_target_recovery = (
        previous_terminal_status == "budget_exhausted"
        and "target_unreachable" in terminal_reason
    )
    finished_partial_recovery = (
        previous_terminal_status == "finished"
        and (
            str(budget.get("completion_mode") or "").strip().lower()
            == "truthful_partial_finish"
            or bool(budget.get("terminal_guard_finished_partial"))
        )
    )
    finished_partial_blocking_debt_count = int(
        budget.get("completion_blocking_debt_count") or 0
    )
    if transient_target_recovery or finished_partial_recovery:
        # A target can be unreachable because of a tunnel/environment outage
        # before the proof loop has done meaningful work. Settlement then marks
        # the proof budget as handed off. Keep that one-way boundary for normal
        # resumes, but an explicit operator checkpoint recovery of this narrow
        # environmental terminal reason must clear the stale settlement latch or
        # the runner returns budget_exhausted before making a model turn.
        for key in (
            "proof_budget_handoff_done",
            "proof_budget_handoff_turn",
            "proof_budget_handoff_reason",
            "settlement_mode",
            "settlement_phase_before",
            "settlement_model_call_limit",
            "settlement_model_calls_used",
            "settlement_token_reserve",
            "settlement_basis_per_run_token_budget",
            "settlement_basis_max_turns",
            "settlement_basis_engagement_uncached_remaining",
            "max_settlement_turns",
            "settlement_model_partial_finish",
            "settlement_auto_finish_reason",
            "terminal_guard_finished_partial",
            "terminal_guard_completion_safe",
            "terminal_guard_partial_budget_exhausted",
            "completion_mode",
            "completion_blocking_debt_count",
            "completion_deferred_debt_count",
            "completion_explicit_deferral_debt_count",
            "completion_explicit_deferrals",
            "coverage_disposition",
            "effective_turn_limit",
            "settlement_unresolved_obligation_ids",
            "settlement_unresolved_coverage_gap_count",
            "settlement_unresolved_coverage_requirements",
            "settlement_unreviewed_units",
            "settlement_unvisited_endpoints",
            "target_unreachable",
            "target_unreachable_streak",
            "target_unreachable_last_call_ids",
            "target_unreachable_last_evidence_refs",
            "auto_claim_promotion_fingerprints",
            "auto_claim_promotion_count",
            "semantic_duplicate_submit_signature",
            "semantic_duplicate_submit_semantic_signature",
            "semantic_duplicate_submit_count",
            "semantic_duplicate_breaker_tripped",
            "semantic_duplicate_breaker_turn",
            "terminal_claim_resubmission_count",
            "claim_submission_cooldown_until_turn",
            "claim_submission_cooldown_obligation_ids",
            "claim_lane_cooldown_until_turn",
            "claim_lane_deferred_reason",
        ):
            budget.pop(key, None)
        if transient_target_recovery:
            budget["transient_failure_recovery"] = {
                "authority": "operator_checkpoint_resume",
                "terminal_status": previous_terminal_status,
                "reason": "target_unreachable",
                "checkpoint_id": str(record.resume_checkpoint_id).strip(),
                "recovered_at": datetime.now(timezone.utc).isoformat(),
            }
    if finished_partial_recovery:
        budget["finished_partial_recovery"] = {
            "authority": "operator_checkpoint_resume",
            "terminal_status": previous_terminal_status,
            "blocking_debt_count": finished_partial_blocking_debt_count,
            "checkpoint_id": str(record.resume_checkpoint_id).strip(),
            "recovered_at": datetime.now(timezone.utc).isoformat(),
        }
    reset_contract_repair = any(
        marker in terminal_reason
        for marker in ("contract_repair", "no_progress", "without_calls")
    )
    repair_runtime_keys = (
        "failure_reason",
        "exhausted_reason",
        "model_contract_failures",
        "consecutive_model_contract_failures",
        "model_contract_failure_signature",
        "contract_repair_without_tools",
        "tool_action_contract_repair_attempts",
        "contract_repair_ledger_fingerprint",
        "contract_repair_cycles_without_ledger_progress",
        "claim_repair_active",
        "claim_repair_obligation_ids",
        "claim_repair_tool_turns_remaining",
        "settlement_forced_finish_reason",
        "coverage_disposition",
        "terminal_reason",
    )
    for key in repair_runtime_keys:
        budget.pop(key, None)
    transcript = list(state.transcript)
    if reset_contract_repair:
        # A resumed execution is a new repair generation. Keeping the failed
        # repair instruction tail replayed the same no-tool decision even after
        # the runner fix was deployed. Remove only those synthetic instructions;
        # real assistant, tool and evidence history remains durable.
        while transcript:
            message = transcript[-1]
            if str(message.get("role") or "") != "user":
                break
            try:
                content = json.loads(str(message.get("content") or "{}"))
            except (TypeError, ValueError):
                break
            if (
                not isinstance(content, Mapping)
                or str(content.get("kind") or "")
                != "host_target_contract_repair"
            ):
                break
            transcript.pop()
    # A proof-budget handoff is a one-way boundary.  Resume may reopen the
    # graph/task after an interruption, but it must never reopen target tools or
    # grant another proof window.  Before that boundary, a bounded continuation
    # window is useful for interrupted target work.
    if not bool(budget.get("proof_budget_handoff_done")):
        turn_window = 64 if finished_partial_recovery else 32
        tool_window = 384 if finished_partial_recovery else 256
        budget["max_turns"] = max(
            int(budget.get("max_turns") or turn_window),
            int(state.turn_index) + turn_window,
        )
        budget["max_tool_calls"] = max(
            int(budget.get("max_tool_calls") or tool_window),
            int(budget.get("tool_calls_used") or 0) + tool_window,
        )
    if finished_partial_recovery:
        priority_surfaces = [
            {
                "endpoint": str(row.get("endpoint") or ""),
                "mechanism_class": str(row.get("mechanism_class") or ""),
                "method": str(row.get("method") or ""),
                "parameter": str(row.get("parameter") or ""),
                "priority_rank": int(row.get("priority_rank") or 0),
                "action_contract": dict(row.get("action_contract") or {}),
            }
            for row in (
                *(
                    budget.get("mandatory_proof_required_details") or ()
                ),
                *(
                    budget.get("closure_priority_required_details") or ()
                ),
            )
            if isinstance(row, Mapping) and row.get("endpoint")
        ][:8]
        transcript.append(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "truthful_partial_recovery_resume",
                        "instruction": (
                            "Target tools are reopened for a bounded acceptance continuation. "
                            "Execute the highest-ranked required proof surfaces before creating "
                            "more hypotheses or disposition-only records. Use the supplied exact "
                            "action contracts and preserve rollback/readback requirements."
                        ),
                        "prior_blocking_debt_count": finished_partial_blocking_debt_count,
                        "priority_surfaces": priority_surfaces,
                        "continuation_turns": turn_window,
                        "continuation_tool_calls": tool_window,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
        )
    budget["resume_count"] = int(budget.get("resume_count") or 0) + 1
    budget["last_resumed_at"] = datetime.now(timezone.utc).isoformat()
    if previous_terminal_status in RECOVERABLE_TERMINAL_HOST_TARGET_STATUSES and (
        previous_terminal_status != "finished" or finished_partial_recovery
    ):
        budget["terminal_recovery"] = {
            "authority": "operator_checkpoint_resume",
            "from_terminal_status": previous_terminal_status,
            "from_revision": host_target_state_revision(stored),
            "checkpoint_id": str(record.resume_checkpoint_id).strip(),
            "recovered_at": budget["last_resumed_at"],
            **(
                {"finished_partial": True}
                if previous_terminal_status == "finished"
                else {}
            ),
        }
    resumed = state.model_copy(
        update={
            "terminal_status": "",
            "loop_condition": "",
            "transcript": transcript,
            "pending_gate": {},
            "pending_tool_calls": [],
            "claim_submissions": [],
            "budget": budget,
        }
    )
    if reset_contract_repair:
        resumed.context_metrics.append(
            {
                "kind": "recovery_contract_repair_reset",
                "previous_terminal_status": previous_terminal_status,
                "cleared_budget_keys": list(repair_runtime_keys),
                "contract_repair_tail_removed": len(state.transcript) - len(transcript),
            }
        )
    active_store.save_host_target_state(
        engagement_id,
        record.run_id,
        resumed.model_dump(mode="json"),
    )
    return resumed


def _release_gate_blocked_tasks(engagement_id: str, request_id: str, *, active_model_config_store, active_store) -> None:
    """Unblock runtime tasks parked on a Human Gate that the timeout
    policy just auto-rejected (G30): the decision is recorded, and the
    waiting task is released back to the claimable queue so the workflow
    can continue with an alternative instead of staying frozen."""

    try:
        snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    except Exception:  # noqa: BLE001 - release is best-effort.
        return
    for task in snapshot.tasks:
        metadata = task.metadata if isinstance(task.metadata, dict) else {}
        if str(metadata.get("pending_action_request_id") or "") != request_id:
            continue
        if task.status not in {"waiting_user", "deferred"}:
            continue
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor="system:gate_timeout",
            payload={
                "task_id": task.task_id,
                "update": {
                    "status": "ready",
                    "next_action": (
                        "gate_timed_out_alternative_needed"
                    ),
                    "blockers": [],
                    "summary": "Gate timeout auto-rejected and task released.",
                    "metadata": {"gate_timeout_rejected": request_id},
                },
            },
        )


def _host_target_tool_loop_turn_records(
    events: tuple[AgentEvent, ...],
    *,
    task_id: str,
    host_run_id: str,
    limit: int,
) -> tuple[AgentToolLoopTurnRecord, ...]:
    """Project the persistent Host target loop into the shared turn read model.

    The Host loop owns a durable checkpoint and model/tool lifecycle, but its
    event vocabulary (``host.agent_turn.completed`` and
    ``host.tool_batch.completed``) previously stayed invisible to the common
    task tool-loop and session cockpit readers.  That made a live run with
    model calls and tools read as ``0 turns`` in the UI.  This adapter is a
    read-time projection over those authoritative events; it neither duplicates
    facts in the ledger nor invents assistant text.
    """

    groups: dict[int, dict[str, AgentEvent]] = {}
    for event in events:
        if event.event_type not in {
            "host.agent_turn.completed",
            "host.tool_batch.completed",
        }:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("host_run_id") or event.run_id or "") != host_run_id:
            continue
        try:
            turn_index = int(payload.get("turn_index") or 0)
        except (TypeError, ValueError):
            continue
        if turn_index <= 0:
            continue
        group = groups.setdefault(turn_index, {})
        if event.event_type == "host.agent_turn.completed":
            group["agent"] = event
        else:
            group["tools"] = event

    def _evidence_ids(payload: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
        evidence_refs = payload.get("evidence_refs") if isinstance(payload.get("evidence_refs"), list) else []
        evidence_ids = tuple(
            dict.fromkeys(
                item
                for item in (
                    str(ref.get("evidence_id") or ref.get("id") or "").strip()
                    if isinstance(ref, dict)
                    else str(ref or "").strip()
                    for ref in evidence_refs
                )
                if item
            )
        )
        observation_ids = tuple(
            dict.fromkeys(
                str(ref.get("evidence_id") or ref.get("id") or "").strip()
                for ref in evidence_refs
                if isinstance(ref, dict)
                and str(ref.get("information_source") or "") == "observation"
                and str(ref.get("evidence_id") or ref.get("id") or "").strip()
            )
        )
        return evidence_ids, observation_ids

    # Host events are snapshots: the same cumulative evidence list appears in
    # each turn.  A turn record must expose what that turn added, otherwise a
    # 37-turn run repeats thousands of old refs in the tool-loop/cockpit read.
    evidence_delta_by_turn: dict[int, tuple[str, ...]] = {}
    observation_delta_by_turn: dict[int, tuple[str, ...]] = {}
    seen_evidence: set[str] = set()
    seen_observations: set[str] = set()
    for turn_index in sorted(groups):
        group = groups[turn_index]
        source_event = group.get("agent") or group.get("tools")
        payload = source_event.payload if source_event is not None and isinstance(source_event.payload, dict) else {}
        current_evidence, current_observations = _evidence_ids(payload)
        evidence_delta_by_turn[turn_index] = tuple(
            item for item in current_evidence if item not in seen_evidence
        )[-8:]
        observation_delta_by_turn[turn_index] = tuple(
            item for item in current_observations if item not in seen_observations
        )[-8:]
        seen_evidence.update(current_evidence)
        seen_observations.update(current_observations)

    records: list[AgentToolLoopTurnRecord] = []
    for turn_index, group in groups.items():
        agent_event = group.get("agent")
        tools_event = group.get("tools")
        source_event = tools_event or agent_event
        if source_event is None:
            continue
        payload = source_event.payload if isinstance(source_event.payload, dict) else {}
        decision = payload.get("last_decision") if isinstance(payload.get("last_decision"), dict) else {}
        evidence_ids = evidence_delta_by_turn.get(turn_index, ())
        observation_ids = observation_delta_by_turn.get(turn_index, ())
        result_rows = (
            tools_event.payload.get("recent_results", [])
            if tools_event is not None and isinstance(tools_event.payload, dict)
            else []
        )
        tool_calls: list[dict[str, Any]] = []
        result_envelopes: list[dict[str, Any]] = []
        for item in result_rows if isinstance(result_rows, list) else []:
            if not isinstance(item, dict):
                continue
            raw_status = str(item.get("status") or "").strip().lower()
            status = (
                "failed"
                if raw_status in {"error", "failed", "failure"}
                else "completed"
            )
            call = {
                "call_id": str(item.get("call_id") or item.get("envelope_id") or ""),
                "tool_id": str(item.get("tool_id") or "unknown"),
                "status": status,
                "duration_ms": max(0, int(item.get("duration_ms") or 0)),
            }
            tool_calls.append(call)
            envelope = dict(call)
            for key in ("summary", "result_preview", "error"):
                value = item.get(key)
                if value not in (None, "", [], {}):
                    envelope[key] = value
            result_envelopes.append(envelope)
        metadata = {
            "source": "host_target_session_event",
            "phase_label": str(payload.get("phase_label") or ""),
            "terminal_status": str(payload.get("terminal_status") or ""),
            "hypothesis_count": len(payload.get("hypotheses") or ())
            if isinstance(payload.get("hypotheses"), list)
            else 0,
            "obligation_count": len(payload.get("obligations") or ())
            if isinstance(payload.get("obligations"), list)
            else 0,
            "last_decision": _compact_mapping_for_event(decision, limit=12, chars=600),
            "context_metrics": _compact_mapping_for_event(
                payload.get("context_metrics")
                if isinstance(payload.get("context_metrics"), dict)
                else {},
                limit=16,
                chars=500,
            ),
            "model_usage": payload.get("model_usage")
            if isinstance(payload.get("model_usage"), dict)
            else {},
            "budget": payload.get("budget") if isinstance(payload.get("budget"), dict) else {},
        }
        records.append(
            AgentToolLoopTurnRecord(
                turn_id=f"{host_run_id}:turn:{turn_index}",
                task_id=task_id,
                event_id=source_event.event_id,
                host_run_id=host_run_id,
                turn_index=turn_index,
                status="completed",
                summary=_compact_event_text(decision.get("reason") or "", 1200),
                chosen_action=_compact_event_text(decision.get("decision") or "", 240),
                tool_calls=tuple(tool_calls),
                tool_result_envelopes=tuple(result_envelopes),
                tool_result_envelope_refs=tuple(
                    item["call_id"] for item in tool_calls if item.get("call_id")
                ),
                evidence_ref_ids=evidence_ids,
                observation_evidence_ref_ids=observation_ids,
                actor=source_event.actor,
                created_at=source_event.created_at,
                metadata=metadata,
            )
        )
    return tuple(sorted(records, key=lambda item: (item.created_at, item.turn_index))[-limit:])


def _agent_tool_loop_turn_records(
    events: tuple[AgentEvent, ...],
    *,
    task_id: str,
    limit: int,
    host_run_id: str = "",
) -> tuple[AgentToolLoopTurnRecord, ...]:
    records: list[AgentToolLoopTurnRecord] = []
    # Build the platform-owned observation set before projecting
    # historical turns. Older replay records may contain accepted
    # judgements for fictional/stale ids; the read model must not
    # resurrect those claims after the write-side normalizer was added.
    observation_ids: set[str] = set()
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("task_id") or "") != task_id:
            continue
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        observation_ids.update(_strings_from_any(payload.get("observation_evidence_ref_ids")))
        observation_ids.update(_strings_from_any(metadata.get("observation_evidence_ref_ids")))
    valid_observation_ids = frozenset(item for item in observation_ids if item.strip())
    for event in events:
        if event.event_type != "agent_runtime.tool_loop_turn_recorded":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("task_id") or "") != task_id:
            continue
        raw_metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        compact_metadata = _compact_mapping_for_event(raw_metadata, limit=12, chars=500)
        for key in (
            "handler_mode",
            "failure_category",
            "reflection_required",
            "judge_required",
            "tool_result_envelope_refs",
            "tool_result_resource_refs",
            "stale_or_superseded_refs",
            "repair_actions",
            "evidence_judgements",
            "observation_evidence_ref_ids",
            "service_finding_refs",
            "hypothesis_refs",
            "work_order_refs",
            "web_existence_refs",
            "web_access_refs",
            "l3_candidate_refs",
            "poc_strategy_refs",
            "command_primitive_refs",
            "l4_control_refs",
            "l5_impact_refs",
            "checkpoint_refs",
            "resume_plan_refs",
            "failure_attribution_refs",
            "evidence_ref_ids",
            "unresolved_evidence_ref_ids",
            "token_budget",
            "used_tokens",
            "estimated_request_tokens",
            "request_skipped",
            "actual_usage_over_budget",
            "max_tool_calls",
            "used_tool_calls",
            "requested_tool_calls",
            "remaining_tool_calls",
            "tool_batch_executed",
            "worker_lease_id",
            "execute_tools",
            "dry_run_llm",
            "provider",
            "route",
            "usage",
            "auto_continue_reason",
            "contract_repair_only",
            "tool_budget_exhausted_force_final",
            "contract_failure_count",
            "contract_retry_summary",
            "contract_context_refresh_requested",
        ):
            if key in raw_metadata:
                compact_metadata[key] = raw_metadata[key]
        tool_result_envelope_refs = _dedupe_preserve_order(
            (
                *_strings_from_any(payload.get("tool_result_envelope_refs")),
                *_strings_from_any(raw_metadata.get("tool_result_envelope_refs")),
            )
        )
        evidence_judgements = _dedupe_evidence_judgements(
            _normalize_evidence_judgements(
                tuple(
                    (
                        *_dicts_from_any(payload.get("evidence_judgements")),
                        *_dicts_from_any(raw_metadata.get("evidence_judgements")),
                    )
                ),
                candidate_ids=valid_observation_ids,
            )
        )
        repair_actions = _dedupe_preserve_order(
            (
                *_strings_from_any(payload.get("repair_actions")),
                *_strings_from_any(raw_metadata.get("repair_actions")),
            )
        )
        records.append(
            AgentToolLoopTurnRecord(
                turn_id=str(payload.get("turn_id") or event.event_id),
                task_id=task_id,
                event_id=event.event_id,
                host_run_id=str(payload.get("host_run_id") or event.run_id or ""),
                execution_id=str(payload.get("execution_id") or ""),
                turn_index=int(payload.get("turn_index") or 0),
                status=str(payload.get("status") or ""),
                summary=_compact_event_text(payload.get("summary") or "", 2000),
                thought_summary=_compact_event_text(payload.get("thought_summary") or "", 2000),
                chosen_action=_compact_event_text(payload.get("chosen_action") or "", 1200),
                llm_message=_compact_tool_loop_message(
                    payload.get("llm_message") if isinstance(payload.get("llm_message"), dict) else {}
                ),
                tool_calls=tuple(
                    _compact_mapping_for_event(item, limit=10, chars=600)
                    for item in (payload.get("tool_calls") if isinstance(payload.get("tool_calls"), list) else [])
                    if isinstance(item, dict)
                ),
                tool_result_envelopes=tuple(
                    {
                        key: item.get(key)
                        for key in (
                            "envelope_id",
                            "tool_id",
                            "command",
                            "request_arguments",
                            "status",
                            "returncode",
                            "summary",
                            "result_preview",
                            "key_facts",
                            "parsed_findings_preview",
                            "failure_category",
                            "failure_class",
                            "artifact_refs",
                            "evidence_refs",
                        )
                        if item.get(key) not in (None, "", [], {})
                    }
                    for item in (payload.get("tool_result_envelopes") if isinstance(payload.get("tool_result_envelopes"), list) else [])
                    if isinstance(item, dict)
                ),
                tool_result_envelope_refs=tuple(tool_result_envelope_refs),
                evidence_ref_ids=tuple(_strings_from_any(payload.get("evidence_ref_ids"))),
                observation_evidence_ref_ids=tuple(
                    _dedupe_preserve_order(
                        (
                            *_strings_from_any(payload.get("observation_evidence_ref_ids")),
                            *_strings_from_any(raw_metadata.get("observation_evidence_ref_ids")),
                        )
                    )
                ),
                unresolved_evidence_ref_ids=tuple(
                    _dedupe_preserve_order(
                        (
                            *_strings_from_any(payload.get("unresolved_evidence_ref_ids")),
                            *_strings_from_any(raw_metadata.get("unresolved_evidence_ref_ids")),
                        )
                    )
                ),
                evidence_judgements=tuple(evidence_judgements),
                failure_attribution=_compact_mapping_for_event(
                    payload.get("failure_attribution") if isinstance(payload.get("failure_attribution"), dict) else {},
                    limit=12,
                    chars=800,
                ),
                repair_actions=tuple(repair_actions),
                reflection_required=bool(payload.get("reflection_required") or raw_metadata.get("reflection_required")),
                judge_required=bool(payload.get("judge_required") or raw_metadata.get("judge_required") or evidence_judgements or tool_result_envelope_refs),
                next_action=_compact_event_text(payload.get("next_action") or "", 1200),
                actor=event.actor,
                created_at=event.created_at,
                metadata=compact_metadata,
            )
        )
    # The persistent Host run-agent resets turn_index for each graph node.
    # Ordering by turn_index made an older node with index 2 look newer than a
    # just-completed node with index 1; event time is the actual chronology.
    if host_run_id:
        existing_turns = {
            turn.turn_index
            for turn in records
            if turn.host_run_id == host_run_id
        }
        records.extend(
            turn
            for turn in _host_target_tool_loop_turn_records(
                events,
                task_id=task_id,
                host_run_id=host_run_id,
                limit=limit,
            )
            if turn.turn_index not in existing_turns
        )
    return tuple(sorted(records, key=lambda item: (item.created_at, item.event_id, item.turn_id))[-limit:])


def _host_target_recorded_evidence_ids(
    *, engagement_id: str, active_store: Any, run_id: str = ""
) -> tuple[str, ...]:
    """The evidence ids this engagement's host work has recorded, newest first.

    A judging node has to be able to cite what the run observed, and the platform has to
    be able to replay the citation.  Both need the same list, and the platform already
    keeps it: the Host proof package (``host_run.evidence_synced``) carries every
    Tool-Runtime-signed observation with its artifact uri and digest.  Materializing the
    judging tasks with no ids at all is what turned recorded acceptances into
    ``record_missing``.
    """

    from .host_evidence import collect_evidence_refs

    try:
        events = tuple(active_store.list_events(engagement_id))
        assessment = active_store.get_web_assessment(engagement_id)
        assessment_refs = tuple(getattr(assessment, "evidence_refs", ()) or ())
    except Exception:  # noqa: BLE001 - a reading that cannot be built must not fail the advance
        return ()
    refs = collect_evidence_refs(assessment_refs=assessment_refs, host_events=events)
    target_asset_id = ""
    if run_id:
        try:
            target_asset_id = str(
                active_store.get_host_run(engagement_id, run_id).handoff.target.asset_id
            )
        except Exception:  # noqa: BLE001 - an unreadable run must not block evidence replay
            target_asset_id = ""
        if target_asset_id:

            def _belongs_to_this_host_run(ref: Any) -> bool:
                bound_run = str(getattr(ref.target_binding, "run_id", "") or "").strip()
                bound_asset = str(getattr(ref.target_binding, "asset_id", "") or "").strip()
                if bound_run:
                    return bound_run == run_id
                return not bound_asset or bound_asset == target_asset_id

            refs = tuple(
                ref
                for ref in refs
                if _belongs_to_this_host_run(ref)
            )
    ids = [str(getattr(ref, "evidence_id", "") or "").strip() for ref in refs]
    # ``collect_evidence_refs`` sorts newest first. Keep enough records for a long
    # Host run that earlier critical evidence (for example its authentication chain)
    # is not displaced by later negative probes; the prompt itself still carries only
    # a compact subset, while the full record list seeds evidence replay.
    return tuple(dict.fromkeys(item for item in ids if item))[
        :_MAX_HOST_TARGET_INPUT_EVIDENCE_IDS
    ]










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










def _dispatch_web_surface_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    context: AgentContextResponse, *, active_store, route_callbacks
) -> AgentRuntimeDispatchExecution:
    asset_ids = _dispatch_target_asset_ids(engagement_id, task, active_store=active_store)
    if not asset_ids:
        raise ContractViolation("web_surface worker requires approved target assets")
    profile = request.web_surface_profile or WebSurfaceProbeProfile(dry_run=request.dry_run)
    if request.dry_run and not profile.dry_run:
        profile = profile.model_copy(update={"dry_run": True})
    before_ids = _event_ids(engagement_id, active_store=active_store)
    probe_callback = route_callbacks.get("run_web_surface_probe")
    if probe_callback is None:
        raise ContractViolation("web_surface worker route callback is not registered")
    response = probe_callback(
        engagement_id,
        WebSurfaceProbeRequest(asset_ids=asset_ids, profile=profile, actor_id=request.actor_id),
    )
    new_events = _events_not_in(engagement_id, before_ids, active_store=active_store)
    failures = response.run.command_failures
    evidence_refs = tuple(ref.evidence_id for ref in response.run.evidence_refs)
    artifact_refs = tuple(ref.artifact_uri for ref in response.run.evidence_refs if ref.artifact_uri)
    tool_result_envelope_refs = tuple(envelope.envelope_id for envelope in response.run.tool_result_envelopes)
    tool_result_envelope_summaries = tuple(
        {
            "envelope_id": envelope.envelope_id,
            "tool_id": envelope.tool_id,
            "tool_family": envelope.tool_family,
            "status": envelope.status,
            "freshness": envelope.freshness.value,
            "failure_class": envelope.failure_class,
            "artifact_refs": [artifact.artifact_uri for artifact in envelope.artifact_refs[:4]],
            "resource_hints": [hint.uri for hint in envelope.resource_hints[:4]],
            "summary": _compact_event_text(envelope.summary, 360),
        }
        for envelope in response.run.tool_result_envelopes[:16]
    )
    failure_categories = tuple(_dedupe_preserve_order(failure.failure_category for failure in failures))
    failed_tool_names = tuple(_dedupe_preserve_order(failure.tool_name for failure in failures))
    framework_context_assembly_summary = _runtime_task_framework_assembly_summary(context)
    return AgentRuntimeDispatchExecution(
        status="failed" if failures else "completed",
        summary=(
            f"Web surface worker {'planned' if profile.dry_run else 'executed'} "
            f"{len(response.run.planned_commands)} command(s) for {len(asset_ids)} approved asset(s); "
            f"{len(response.run.candidate_findings)} candidate finding(s)."
        ),
        next_action=(
            "repair_web_tool_failures"
            if failures
            else "preview_handoff_and_prepare_host_runs"
        ),
        blockers=tuple(f"{failure.tool_name}: {failure.failure_reason}" for failure in failures),
        evidence_refs=evidence_refs,
        artifact_refs=artifact_refs,
        context_fingerprint=context.context_fingerprint,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        framework_context_assembly_summary=framework_context_assembly_summary,
        context_recommended_actions=context.context_plan.recommended_actions,
        metrics={
            "dry_run": profile.dry_run,
            "asset_count": len(asset_ids),
            "planned_command_count": len(response.run.planned_commands),
            "executed_command_count": len(response.run.command_results),
            "failure_count": len(failures),
            "candidate_finding_count": len(response.run.candidate_findings),
            "evidence_ref_count": len(response.run.evidence_refs),
            "tool_result_envelope_count": len(response.run.tool_result_envelopes),
            "framework_context_assembly_warning_count": len(framework_context_assembly_summary.get("warnings") or ()),
        },
        metadata=(
            {
                "framework_context_assembly_summary": framework_context_assembly_summary,
                "tool_result_envelope_refs": list(tool_result_envelope_refs[:24]),
                "tool_result_envelope_summaries": list(tool_result_envelope_summaries),
                "failure_category": failure_categories[0],
                "failure_categories": list(failure_categories),
                "tool_names": list(failed_tool_names),
                "dedupe_key": f"{task.task_id}:web_surface_failures:{','.join(failure_categories)}:{','.join(failed_tool_names)}",
                "suggested_profile_updates": {
                    "runtime.failed_tool_count": len(failed_tool_names),
                    "runtime.failure_categories": list(failure_categories),
                },
            }
            if failures
            else {
                "framework_context_assembly_summary": framework_context_assembly_summary,
                "tool_result_envelope_refs": list(tool_result_envelope_refs[:24]),
                "tool_result_envelope_summaries": list(tool_result_envelope_summaries),
            }
        ),
        events=new_events,
    )


def _apply_session_worker_pool_control(
    engagement_id: str,
    *,
    control: Literal["unchanged", "pause", "resume"],
    actor_id: str,
    reason: str,
    events: list[AgentEvent], active_model_config_store, active_store
) -> AgentRuntimeWorkerPoolStatusResponse | None:
    if control == "unchanged":
        return None
    current = _runtime_worker_pool_status(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store).policy
    policy = current.model_copy(
        update={
            "enabled": True if control == "resume" else current.enabled,
            "paused": control == "pause",
            "notes": current.notes,
        }
    )
    events.append(
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.worker_pool_configured",
            actor=actor_id,
            payload={
                "schema_version": "netsec.agent_runtime_worker_pool/1",
                "policy": policy.model_dump(mode="json"),
                "reason": reason,
                "session_control_action": control,
            },
        )
    )
    _sync_host_runs_with_pool_state(
        engagement_id,
        paused=(control == "pause"),
        actor_id=actor_id,
        active_store=active_store,
    )
    return _runtime_worker_pool_status(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)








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


def _model_stream_tail(key: str, after: int, *, model_stream_lock, model_stream_store) -> dict[str, Any]:
    with model_stream_lock:
        entries = list(model_stream_store.get(key, ()))
    tail_entries = [entry for entry in entries if entry["seq"] > after]
    seq = entries[-1]["seq"] if entries else 0
    turn_index = entries[-1]["turn_index"] if entries else 0
    return {
        "seq": seq,
        "turn_index": turn_index,
        "text": "".join(str(entry.get("text") or "") for entry in tail_entries),
        "done": bool(entries and entries[-1].get("done")),
    }




def _sync_subagent_graph_status_from_task(
    *,
    engagement_id: str,
    task: AgentRuntimeTask,
    actor_id: str, active_model_config_store, active_store
) -> tuple[AgentEvent, ...]:
    """Keep the agent-graph node consistent with the runtime task terminal state.

    2.3: when a subagent ends in failed/cancelled without having called
    agent_finish (budget exhaustion, watchdog reclaim, operator stop), the
    control plane synthesizes a structured failure completion report to
    the parent exactly like a normal agent_finish(success=False), so the
    parent never silently loses a child.
    """

    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    agent_id = str(metadata.get("agent_graph_agent_id") or "")
    if not agent_id:
        return ()
    status = {
        "completed": "completed",
        "failed": "failed",
        "cancelled": "stopped",
        # A subagent that reports ``blocked`` cannot proceed on its own: it has no
        # owner to retry it (the parent decides whether to send it back with
        # different parameters), so leaving it open left the child's blocker
        # stranded and its graph node unclosed forever (ledger S6).  It ends as
        # a stopped child with the blocker in its failure report.
        "blocked": "stopped",
    }.get(str(task.status or ""))
    if status is None:
        return ()
    events: list[AgentEvent] = []
    parent_id = str(metadata.get("agent_graph_parent") or "")
    if task.status in {"failed", "cancelled", "blocked"} and parent_id:
        already_reported = any(
            str(event.event_type or "") == "agent_graph.completed"
            and isinstance(event.payload, dict)
            and str(event.payload.get("agent_id") or "") == agent_id
            for event in active_store.list_events(engagement_id)
        )
        if not already_reported:
            blockers = ", ".join(str(item) for item in task.blockers[:5])
            failure_attribution = (
                metadata.get("failure_attribution")
                if isinstance(metadata.get("failure_attribution"), dict)
                else {}
            )
            failure_category = str(
                metadata.get("failure_category") or failure_attribution.get("category") or ""
            ).strip()
            budget_exceeded = bool(metadata.get("subagent_budget_exceeded"))
            summary_text = str(metadata.get("summary") or task.title or "")
            reason = (
                "subagent budget exhausted"
                if budget_exceeded
                else (
                    "subagent reported blocked"
                    if task.status == "blocked"
                    else f"runtime task ended with status {task.status}"
                )
            )
            result_summary = (
                f"子 Agent 未完成即终止：{reason}；blockers={blockers or '-'}；"
                f"failure_category={failure_category or '-'}；summary={summary_text}"
            ) + (
                f" | Subagent terminated without completing: {reason}; blockers={blockers or '-'}; "
                f"failure_category={failure_category or '-'}; summary={summary_text}"
            )
            completion_message_id = new_message_id()
            events.append(
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="agent_graph.completed",
                    actor=actor_id,
                    run_id=task.host_run_id,
                    mission_id=task.mission_id or None,
                    conversation_id=task.conversation_id or None,
                    graph_run_id=task.graph_run_id or None,
                    payload={
                        "agent_id": agent_id,
                        "task_id": task.task_id,
                        "message_id": completion_message_id,
                        "success": False,
                        "result_summary": result_summary[:6000],
                        "findings": [],
                        "final_recommendations": [],
                        "report_to_parent": True,
                        "failure_meta": {
                            "status": task.status,
                            "blockers": list(task.blockers[:10]),
                            "failure_category": failure_category,
                            "subagent_budget_exceeded": budget_exceeded,
                            "runtime_summary": summary_text[:2000],
                        },
                    },
                )
            )
            # Deliver the failure report into the parent's runtime inbox
            # exactly like a normal agent_finish(success=False), so the
            # parent model receives it on the next claim/wake.
            graph = build_agent_graph_snapshot(
                engagement_id=engagement_id,
                events=active_store.list_events(engagement_id),
            )
            parent = next((item for item in graph.agents if item.agent_id == parent_id), None)
            if parent is not None:
                report_lines = [
                    f"== Failure report from {task.title or agent_id} ({agent_id}) ==",
                    "Status: FAILED",
                    "",
                    "Summary:",
                    result_summary,
                ]
                events.extend(
                    _deliver_agent_inbox(
                        engagement_id=engagement_id,
                        agent_id=parent.agent_id,
                        task_id=parent.task_id or parent.agent_id,
                        pending_messages=parent.pending_message_count + 1,
                        inbox_text=_agent_inbox_text(
                            graph,
                            parent.agent_id,
                            completion_message_id,
                            agent_id,
                            "completion",
                            "\n".join(report_lines),
                        ),
                        message_ids=(completion_message_id,),
                        actor_id=actor_id, active_model_config_store=active_model_config_store, active_store=active_store
                    )
                )
    events.append(
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_graph.status_changed",
            actor=actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id or None,
            conversation_id=task.conversation_id or None,
            graph_run_id=task.graph_run_id or None,
            payload={
                "agent_id": agent_id,
                "status": status,
                "reason": f"runtime task terminal state {task.status}",
            },
        )
    )
    if task.status == "blocked":
        # The child has reported and the parent has been told, so the task itself
        # must not stay open: a subagent's "blocked" is its final answer, and a
        # lingering blocked task is counted as open work with no owner (r10 left
        # one behind; the console then reported an open task with two blockers on
        # a run that was over).  Close it as failed with the blocker kept.
        events.append(
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id or None,
                conversation_id=task.conversation_id or None,
                graph_run_id=task.graph_run_id or None,
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "status": "failed",
                        "summary": (
                            "Subagent finished its turn as blocked; the blocker was reported to "
                            "the parent, which decides whether to retry with different parameters."
                        ),
                        "metadata": {
                            "failure_category": "blocked",
                            "preserved_status_before_close": "blocked",
                            "preserved_blockers": [
                                str(item) for item in (task.blockers or ()) if str(item).strip()
                            ],
                            "closed_because": "subagent_blocked_reported",
                        },
                    },
                },
            )
        )
    return tuple(events)


def cache_operator_intake_plan(request: OperatorIntakeRequest, plan: OperatorIntakePlan, *, operator_intake_plan_cache, operator_intake_plan_cache_lock) -> None:
    now = time.monotonic()
    with operator_intake_plan_cache_lock:
        operator_intake_plan_cache[plan.plan_id] = (
            now,
            plan,
            operator_intake_cache_input(request, plan=plan),
        )
        expired = [
            key
            for key, (created, _plan, _cache_input) in operator_intake_plan_cache.items()
            if now - created > 900
        ]
        for key in expired:
            operator_intake_plan_cache.pop(key, None)
        while len(operator_intake_plan_cache) > 32:
            oldest = min(operator_intake_plan_cache, key=lambda key: operator_intake_plan_cache[key][0])
            operator_intake_plan_cache.pop(oldest, None)


def cached_operator_intake_plan(
    plan_id: str | None,
    request: OperatorIntakeRequest, *, operator_intake_plan_cache, operator_intake_plan_cache_lock
) -> OperatorIntakePlan | None:
    if not plan_id:
        return None
    with operator_intake_plan_cache_lock:
        cached = operator_intake_plan_cache.get(plan_id)
        if cached is None:
            return None
        created, plan, planned_input = cached
        if time.monotonic() - created > 900:
            operator_intake_plan_cache.pop(plan_id, None)
            return None
        submitted_input = operator_intake_cache_input(request, plan=plan, confirmation=True)
        if submitted_input != planned_input:
            operator_intake_plan_cache.pop(plan_id, None)
            return None
        return plan


def _agent_worker_status_snapshot(*, active_model_config_store, active_settings, agent_worker_daemon) -> dict[str, Any]:
    status = (
        agent_worker_daemon.snapshot()
        if agent_worker_daemon is not None
        else {
            "mode": active_settings.agent_worker_mode,
            "status": (
                "externally_managed"
                if active_settings.agent_worker_mode == "external"
                else ("not_started" if active_settings.agent_worker_mode == "embedded" else "disabled")
            ),
            "online": active_settings.agent_worker_mode == "external",
            # Stable observability contract even when the embedded daemon
            # is not running: consumers can rely on these keys existing.
            "poll_count": 0,
            "active_run_count": 0,
            "active_lane_count": 0,
            "free_slots": 0,
            "has_ready": False,
            "claimed_task_ids": (),
            "overdue_worker_ids": (),
            "last_error": "",
            "last_poll_at": "",
        }
    )
    parsed_model_secrets = active_model_config_store.secret_environment()
    model_provider_status = active_model_config_store.get_status()
    status.update(
        {
            "model_secret_path": str(active_model_config_store.secret_path),
            "model_secret_source": (
                "runtime_secret_file"
                if parsed_model_secrets
                else (
                    "process_environment"
                    if model_provider_status.secret_configured_by == "process_environment"
                    else "not_configured"
                )
            ),
            "model_secret_configured": bool(parsed_model_secrets)
            or model_provider_status.secret_configured_by == "process_environment",
            "model_secret_configured_by": model_provider_status.secret_configured_by,
        }
    )
    return status


def _deferred_knowledge_reindex_loop(*, active_knowledge_catalog_store, knowledge_reindex_lock, knowledge_reindex_pending) -> None:
    while True:
        knowledge_reindex_pending.wait()
        knowledge_reindex_pending.clear()
        try:
            with knowledge_reindex_lock:
                active_knowledge_catalog_store.reindex()
        except Exception:  # noqa: BLE001 - replica rebuild must never kill the loop.
            pass
        time.sleep(2)


def _runtime_task_light_by_id(engagement_id: str, task_id: str, *, active_model_config_store, active_store, _runtime_task_light_cache) -> AgentRuntimeTask:
    """Resolve a runtime task from recent events without rebuilding the
    whole engagement snapshot.

    Model-stream/model-call/tool-loop writes happen multiple times per LLM
    turn; rebuilding the full runtime projection for each POST serialized
    the agent loop.  The task's durable identity fields live in its
    ``task_created`` event, which is enough for these write endpoints.
    """

    cache_key = f"{engagement_id}:{task_id}"

    def remember(value: AgentRuntimeTask) -> AgentRuntimeTask:
        _runtime_task_light_cache[cache_key] = (time.monotonic(), value)
        if len(_runtime_task_light_cache) > 128:
            for stale_key in list(_runtime_task_light_cache)[:64]:
                _runtime_task_light_cache.pop(stale_key, None)
        return value

    cached = _runtime_task_light_cache.get(cache_key)
    if cached is not None and time.monotonic() - cached[0] <= 30.0:
        return cached[1]
    try:
        events = active_store.list_recent_events(
            engagement_id,
            limit=1500,
            event_type_prefix="agent_runtime.task_",
        )
    except Exception:  # noqa: BLE001 - fall back to the full projection.
        resolved = _runtime_task_by_id(engagement_id, task_id, active_model_config_store=active_model_config_store, active_store=active_store)
        return remember(resolved)
    for event in reversed(events):
        if event.event_type != "agent_runtime.task_created":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        task_payload = payload.get("task")
        if not isinstance(task_payload, dict):
            continue
        if str(task_payload.get("task_id") or "") != task_id:
            continue
        try:
            resolved = AgentRuntimeTask.model_validate(task_payload)
            return remember(resolved)
        except ValueError:
            continue
    resolved = _runtime_task_by_id(engagement_id, task_id, active_model_config_store=active_model_config_store, active_store=active_store)
    return remember(resolved)


def _try_sync_asset_graph_neo4j(engagement_id: str, *, active_knowledge_graph_replica, active_store, _asset_graph_sync_cooldown) -> None:
    """Best-effort background sync of the asset/attack-surface graph to Neo4j."""

    if active_knowledge_graph_replica is None:
        return
    now = time.monotonic()
    with _web_surface_bootstrap_lock:
        if now - _asset_graph_sync_cooldown.get(engagement_id, 0.0) < 15.0:
            return
        _asset_graph_sync_cooldown[engagement_id] = now

    def _run() -> None:
        try:
            counts = active_knowledge_graph_replica.replace_asset_graph(
                _asset_graph_sync_payload(active_store, engagement_id)
            )
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="asset_graph.neo4j_synced",
                actor="asset_graph_syncer",
                payload={"counts": counts},
            )
        except Exception as exc:  # noqa: BLE001 - best-effort sync.
            try:
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="asset_graph.neo4j_sync_failed",
                    actor="asset_graph_syncer",
                    payload={"error": f"{type(exc).__name__}: {exc}"[:1200]},
                )
            except Exception:  # noqa: BLE001 - never raise from a sync.
                return

    threading.Thread(
        target=_run,
        name=f"asset-graph-neo4j-{str(engagement_id)[-8:]}",
        daemon=True,
    ).start()


def _auto_cve_enrich_web_assessment(engagement_id: str, *, active_mcp_connector_store, active_settings, active_store, _cve_enrichment_inflight) -> None:
    """Deterministically map fingerprinted technologies to known CVEs.

    Runs asynchronously after Web probing: versioned/technology fingerprints
    are sent to the approved cve MCP connector (cve_by_product or
    nvd_search), and the result is stored as an auditable artifact + event.
    This is the "fingerprint -> CVE" loop that turns technology lists into
    concrete known-vulnerability candidates without depending on the LLM to
    remember to query external sources.
    """

    if engagement_id in _cve_enrichment_inflight:
        return
    _cve_enrichment_inflight.add(engagement_id)
    try:
        assessment = active_store.get_web_assessment(engagement_id)
        if assessment is None:
            return
        technologies = tuple(
            dict.fromkeys(
                str(tech).strip()
                for tech in assessment.web_surface.technologies
                if str(tech).strip() and not str(tech).strip().lower().startswith("title:")
            )
        )
        queries: list[tuple[str, str]] = []
        for tech in technologies[:8]:
            query = tech.split(":", 1)[0] if ":" in tech else tech
            if not query:
                continue
            queries.append((tech, query[:60]))
        if not queries:
            return
        schemas = active_mcp_connector_store.list_tool_schema_documents("cve")
        tool = next((item for item in schemas if item.tool_name == "cve_by_product"), None)
        if tool is None:
            tool = next((item for item in schemas if item.tool_name == "nvd_search"), None)
        if tool is None:
            return
        host = active_settings.host if active_settings.host in {"127.0.0.1", "localhost"} else "127.0.0.1"
        base_url = f"http://{host}:{active_settings.port}"
        results: list[dict[str, Any]] = []
        for tech, query in queries:
            try:
                response = _post_json_urllib(
                    (
                        f"{base_url}/engagements/{quote(engagement_id, safe='')}/"
                        f"mcp-connectors/cve/tools/{quote(tool.tool_name, safe='')}:call"
                    ),
                    {
                        "agent_role": "web_asset_intelligence",
                        "current_phase": "web_surface_assessment",
                        "arguments": {"keyword": query, "limit": 5},
                        "dry_run": False,
                        "confirmed": True,
                        "risk_mode": "safe_mode",
                        "actor_id": "cve_auto_enricher",
                        "reason": f"auto CVE enrichment for fingerprinted technology {tech}",
                        "timeout_seconds": 60.0,
                        "redact_response": True,
                        "max_response_chars": 8000,
                    },
                    timeout=90.0,
                )
                results.append({"technology": tech, "query": query, "response": response})
            except Exception as exc:  # noqa: BLE001 - enrichment must never break probing.
                results.append({"technology": tech, "query": query, "error": f"{type(exc).__name__}: {str(exc)[:300]}"})
        artifact_uri = _write_cve_enrichment_artifact(engagement_id, results)
        emit_control_plane_event(active_store,
            engagement_id,
            event_type="web_surface.cve_enrichment_completed",
            actor="cve_auto_enricher",
            payload={
                "schema_version": "netsec.web_surface_cve_enrichment/1",
                "technology_count": len(queries),
                "result_count": len(results),
                "artifact_uri": artifact_uri,
                "technologies": [item.get("technology") for item in results],
            },
        )
    finally:
        _cve_enrichment_inflight.discard(engagement_id)


def _process_web_agent_report(
    *,
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeWorkerReportRequest,
    report_id: str, active_knowledge_graph_replica, active_store, _asset_graph_sync_cooldown
) -> tuple[AgentEvent, ...]:
    if request.status != "completed":
        return ()
    metadata = request.metadata if isinstance(request.metadata, dict) else {}
    web_events: list[AgentEvent] = []
    strict_discovery_kinds = {"passive_recon", "dns_ownership"}
    raw_discoveries = metadata.get("asset_discoveries_candidate")
    discovery_rejection: tuple[str, str] | None = None
    if task.agent_role == "web_asset_intelligence" or task.worker_kind in strict_discovery_kinds:
        if raw_discoveries is not None:
            if not isinstance(raw_discoveries, list):
                if task.worker_kind in strict_discovery_kinds:
                    discovery_rejection = ("asset_discoveries_contract_missing", "")
            else:
                try:
                    discoveries = tuple(DiscoveredAsset.model_validate(item) for item in raw_discoveries)
                except ValueError as exc:
                    if task.worker_kind in strict_discovery_kinds:
                        discovery_rejection = ("invalid_asset_discoveries_contract", str(exc)[:1600])
                    discoveries = ()
                if not discovery_rejection and discoveries:
                    ingestion = active_store.ingest_discovered_assets(
                        engagement_id,
                        discoveries,
                        actor=request.actor_id,
                    )
                    committed = emit_control_plane_event(active_store,
                        engagement_id,
                        event_type="agent_runtime.asset_discoveries_committed",
                        actor=request.actor_id,
                        mission_id=task.mission_id or None,
                        conversation_id=task.conversation_id or None,
                        graph_run_id=task.graph_run_id or None,
                        payload={
                            "source_task_id": task.task_id,
                            "worker_report_id": report_id,
                            "ingestion_event_id": ingestion.event.event_id,
                            "discovery_count": len(discoveries),
                            "asset_ids": [asset.asset_id for asset in ingestion.assets],
                            "candidate_only": True,
                        },
                    )
                    web_events.extend((ingestion.event, committed))
        elif task.worker_kind in strict_discovery_kinds:
            discovery_rejection = ("asset_discoveries_contract_missing", "")
        if discovery_rejection is not None:
            reason, validation_error = discovery_rejection
            return (
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="agent_runtime.web_output_rejected",
                    actor="web_output_contract_validator",
                    mission_id=task.mission_id or None,
                    conversation_id=task.conversation_id or None,
                    graph_run_id=task.graph_run_id or None,
                    payload={
                        "source_task_id": task.task_id,
                        "worker_report_id": report_id,
                        "worker_kind": task.worker_kind,
                        "reason": reason,
                        "validation_error": validation_error,
                    },
                ),
            )

    if task.worker_kind not in {"web_surface", "technology_waf", "safe_validation"}:
        if task.worker_kind == "attack_correlator":
            raw_paths = metadata.get("attack_paths_candidate")
            if not isinstance(raw_paths, list):
                # Attack correlation is an enrichment lane, not a Stage 1
                # gate: a missing attack_paths contract must degrade to an
                # empty hypothesis set instead of rejecting the worker and
                # burning contract retries that replay the probe loop.
                web_events.append(
                    emit_control_plane_event(active_store,
                        engagement_id,
                        event_type="agent_runtime.attack_paths_degraded",
                        actor="web_output_contract_validator",
                        mission_id=task.mission_id or None,
                        conversation_id=task.conversation_id or None,
                        graph_run_id=task.graph_run_id or None,
                        payload={
                            "source_task_id": task.task_id,
                            "worker_report_id": report_id,
                            "worker_kind": task.worker_kind,
                            "reason": "attack_paths_contract_missing_degraded",
                            "path_count": 0,
                        },
                    )
                )
                raw_paths = []
            try:
                incoming_paths = tuple(AttackPath.model_validate(item) for item in raw_paths)
            except ValueError as exc:
                return (
                    emit_control_plane_event(active_store,
                        engagement_id,
                        event_type="agent_runtime.web_output_rejected",
                        actor="web_output_contract_validator",
                        mission_id=task.mission_id or None,
                        conversation_id=task.conversation_id or None,
                        graph_run_id=task.graph_run_id or None,
                        payload={
                            "source_task_id": task.task_id,
                            "worker_report_id": report_id,
                            "worker_kind": task.worker_kind,
                            "reason": "invalid_attack_paths_contract",
                            "validation_error": str(exc)[:1600],
                        },
                    ),
                )
            previous = active_store.get_web_assessment(engagement_id)
            assessment = active_store.record_web_assessment(
                engagement_id,
                web_surface=previous.web_surface if previous else WebSurface(),
                asset_ids=previous.asset_ids if previous else (),
                relations=previous.relations if previous else (),
                candidate_findings=previous.candidate_findings if previous else (),
                attack_paths=_merge_contract_rows(
                    previous.attack_paths if previous else (),
                    incoming_paths,
                    key="path_id",
                ),
                evidence_refs=previous.evidence_refs if previous else (),
                actor=request.actor_id,
                payload={
                    "source": "agent_worker_structured_output",
                    "source_task_id": task.task_id,
                    "worker_report_id": report_id,
                    "worker_kind": task.worker_kind,
                    "path_count": len(incoming_paths),
                },
            )
            committed = emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.attack_paths_committed",
                actor=request.actor_id,
                mission_id=task.mission_id or None,
                conversation_id=task.conversation_id or None,
                graph_run_id=task.graph_run_id or None,
                payload={
                    "source_task_id": task.task_id,
                    "worker_report_id": report_id,
                    "path_count": len(assessment.attack_paths),
                    "path_ids": [path.path_id for path in assessment.attack_paths],
                },
            )
            _try_sync_asset_graph_neo4j(engagement_id, active_knowledge_graph_replica=active_knowledge_graph_replica, active_store=active_store, _asset_graph_sync_cooldown=_asset_graph_sync_cooldown)
            chain_events = materialize_attack_chains(
                active_store,
                engagement_id,
                actor_id="attack_chain_planner",
            )
            return (committed, *chain_events)
        return tuple(web_events)
    raw_assessment = metadata.get("web_assessment_candidate")
    if not isinstance(raw_assessment, dict):
        # ``web_assessment`` is optional enrichment *by design* -- the
        # runner says so (``runner_helpers``: "Missing it must not defer the
        # worker or burn contract retries"), the durable assessment is
        # assembled from recorded observations plus the model's
        # ``candidate_findings``, and the deterministic bootstrap already
        # recorded the surface facts.  Recording its absence as a
        # ``web_output_degraded`` ("contract missing") therefore read as *loss*
        # when nothing had been lost: r22 logged three of them, two of them on
        # tasks that never declared the field.  Keep the signal, drop the
        # verdict: this is an explicit "optional field omitted", not a
        # degradation.
        web_events.append(
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.web_output_degraded",
                actor="web_output_contract_validator",
                mission_id=task.mission_id or None,
                conversation_id=task.conversation_id or None,
                graph_run_id=task.graph_run_id or None,
                payload={
                    "source_task_id": task.task_id,
                    "worker_report_id": report_id,
                    "worker_kind": task.worker_kind,
                    "reason": "web_assessment_optional_omitted",
                    "optional": True,
                    "field": "web_assessment_candidate",
                    "note": (
                        "optional enrichment omitted by the worker; the durable assessment is "
                        "assembled from recorded surface observations and candidate findings"
                    ),
                },
            )
        )
        return tuple(web_events)
    def _resolve_web_asset_id(value: str) -> str:
        from urllib.parse import urlsplit as _urlsplit

        text = str(value or "").strip()
        if not text:
            return ""
        try:
            parsed = _urlsplit(text if "://" in text else f"//{text}")
            host = (parsed.hostname or "").rstrip(".").lower()
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError:
            host = text.rstrip(".").lower()
            port = None
        for asset in active_store.list_assets(engagement_id):
            asset_value = str(getattr(asset, "value", "") or "")
            if not asset_value:
                continue
            if str(getattr(asset, "asset_id", "") or "") == text:
                return asset.asset_id
            if asset_value == text:
                return asset.asset_id
            try:
                a_parsed = _urlsplit(asset_value if "://" in asset_value else f"//{asset_value}")
                a_host = (a_parsed.hostname or "").rstrip(".").lower()
                a_port = a_parsed.port or (443 if a_parsed.scheme.lower() == "https" else 80)
            except ValueError:
                continue
            if a_host == host and (port is None or a_port == port):
                return asset.asset_id
            if a_host == text:
                return asset.asset_id
        return ""

    registered_events = tuple(active_store.list_events(engagement_id))
    evidence_by_id: dict[str, dict[str, Any]] = {}
    for registered_event in registered_events:
        refs = list(getattr(registered_event, "evidence_refs", ()) or ())
        refs.extend(
            _evidence_refs_from_payload(
                registered_event.payload
                if isinstance(registered_event.payload, dict)
                else {}
            )
        )
        payload = (
            registered_event.payload
            if isinstance(registered_event.payload, dict)
            else {}
        )
        for key in (
            "tool_result_envelopes",
            "result_envelopes",
            "envelopes",
        ):
            for envelope in payload.get(key) or ():
                if not isinstance(envelope, dict):
                    continue
                for ref in envelope.get("evidence_refs") or ():
                    if not isinstance(ref, dict):
                        continue
                    try:
                        refs.append(EvidenceReference.model_validate(ref))
                    except ValueError:
                        continue
        for ref in refs:
            evidence_by_id[str(ref.evidence_id)] = ref.model_dump(mode="json")

    def _resolve_evidence_ref(value: str) -> dict[str, Any] | None:
        key = str(value or "").strip()
        if not key:
            return None
        return evidence_by_id.get(key)

    raw_assessment = _coerce_web_surface_service_observations(
        raw_assessment,
        resolve_asset_id=_resolve_web_asset_id,
        resolve_evidence_ref=_resolve_evidence_ref,
    )
    def _salvage_valid(contract_cls: Any, items: Any, *, label: str) -> tuple[tuple[Any, ...], list[str]]:
        valid: list[Any] = []
        warnings: list[str] = []
        for index, item in enumerate(items or ()):
            try:
                valid.append(contract_cls.model_validate(item))
            except ValueError as exc:
                warnings.append(f"{label}[{index}]: {str(exc)[:240]}")
        return tuple(valid), warnings

    salvage_warnings: list[str] = []
    try:
        incoming_surface = WebSurface.model_validate(raw_assessment.get("web_surface") or {})
    except ValueError as exc:
        incoming_surface = WebSurface()
        salvage_warnings.append(f"web_surface: {str(exc)[:240]}")
    incoming_relations, relation_warnings = _salvage_valid(
        AssetRelation,
        raw_assessment.get("relations") or (),
        label="relations",
    )
    incoming_findings, finding_warnings = _salvage_valid(
        CandidateFinding,
        raw_assessment.get("candidate_findings") or (),
        label="candidate_findings",
    )
    incoming_findings = _with_validation_plans(incoming_findings, surface=incoming_surface)
    incoming_evidence, evidence_warnings = _salvage_valid(
        EvidenceReference,
        raw_assessment.get("evidence_refs") or (),
        label="evidence_refs",
    )
    salvage_warnings.extend(relation_warnings)
    salvage_warnings.extend(finding_warnings)
    salvage_warnings.extend(evidence_warnings)
    if salvage_warnings:
        web_events.append(
            emit_control_plane_event(active_store,
                engagement_id,
                event_type="agent_runtime.web_output_degraded",
                actor="web_output_contract_validator",
                mission_id=task.mission_id or None,
                conversation_id=task.conversation_id or None,
                graph_run_id=task.graph_run_id or None,
                payload={
                    "source_task_id": task.task_id,
                    "worker_report_id": report_id,
                    "worker_kind": task.worker_kind,
                    "reason": "web_assessment_partially_valid",
                    "warnings": salvage_warnings[:12],
                    "valid_finding_count": len(incoming_findings),
                    "valid_relation_count": len(incoming_relations),
                    "valid_evidence_count": len(incoming_evidence),
                },
            )
        )
    def bind_evidence(ref: EvidenceReference) -> EvidenceReference:
        return ref.model_copy(
            update={
                "mission_id": task.mission_id or ref.mission_id,
                "conversation_id": task.conversation_id or ref.conversation_id,
                "graph_run_id": task.graph_run_id or ref.graph_run_id,
            }
        )

    incoming_evidence = tuple(bind_evidence(ref) for ref in incoming_evidence)
    incoming_surface = incoming_surface.model_copy(
        update={
            "service_observations": tuple(
                observation.model_copy(
                    update={"evidence_refs": tuple(bind_evidence(ref) for ref in observation.evidence_refs)}
                )
                for observation in incoming_surface.service_observations
            ),
            "screenshots": tuple(bind_evidence(ref) for ref in incoming_surface.screenshots),
        }
    )
    incoming_relations = tuple(
        relation.model_copy(
            update={"evidence_refs": tuple(bind_evidence(ref) for ref in relation.evidence_refs)}
        )
        for relation in incoming_relations
    )
    incoming_findings = tuple(
        finding.model_copy(
            update={"evidence_refs": tuple(bind_evidence(ref) for ref in finding.evidence_refs)}
        )
        for finding in incoming_findings
    )
    approved_ids = {
        asset.asset_id
        for asset in active_store.list_assets(engagement_id)
        if asset.status is AssetStatus.APPROVED
    }
    bound_asset_ids = tuple(asset_id for asset_id in task.target_asset_ids if asset_id in approved_ids)
    if not bound_asset_ids:
        return tuple(
            [
                *web_events,
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="agent_runtime.web_output_rejected",
                    actor="web_output_contract_validator",
                    mission_id=task.mission_id or None,
                    conversation_id=task.conversation_id or None,
                    graph_run_id=task.graph_run_id or None,
                    payload={
                        "source_task_id": task.task_id,
                        "worker_report_id": report_id,
                        "worker_kind": task.worker_kind,
                        "reason": "no_approved_task_target_binding",
                        "task_target_asset_ids": list(task.target_asset_ids),
                    },
                ),
            ]
        )
    previous = active_store.get_web_assessment(engagement_id)
    assessment = active_store.record_web_assessment(
        engagement_id,
        web_surface=_merge_agent_web_surfaces(previous.web_surface if previous else WebSurface(), incoming_surface),
        asset_ids=_dedupe_preserve_order((*(previous.asset_ids if previous else ()), *bound_asset_ids)),
        relations=tuple(
            _dedupe_asset_relations((*(previous.relations if previous else ()), *incoming_relations))
        ),
        # Claim identity, not the per-report ``finding_id``: re-describing the
        # same candidate must enrich one claim instead of appending another.
        candidate_findings=_merge_candidate_findings(
            previous.candidate_findings if previous else (), incoming_findings
        ),
        evidence_refs=_merge_contract_rows(
            previous.evidence_refs if previous else (), incoming_evidence, key="evidence_id"
        ),
        actor=request.actor_id,
        payload={
            "source": "agent_worker_structured_output",
            "source_task_id": task.task_id,
            "worker_report_id": report_id,
            "worker_kind": task.worker_kind,
            "target_binding_enforced": True,
            "coverage": list(raw_assessment.get("coverage") or ()),
            # The coverage read model (input coverage → class coverage →
            # applicability) reads this from the event, and this path is the one
            # every production run takes: without it the readings were 0 however
            # much surface the worker had reported (ledger A6/A7).
            "input_points": _serialized_input_points(
                _merge_input_points(
                    _input_points_from_web_surface(
                        _merge_agent_web_surfaces(
                            previous.web_surface if previous else WebSurface(), incoming_surface
                        )
                    ),
                    _input_points_from_candidates(
                        (
                            *(previous.candidate_findings if previous else ()),
                            *incoming_findings,
                        )
                    )
                )
            ),
        },
    )
    assessed_event = active_store.list_events(engagement_id)[-1]
    committed = emit_control_plane_event(active_store,
        engagement_id,
        event_type="agent_runtime.web_assessment_committed",
        actor=request.actor_id,
        mission_id=task.mission_id or None,
        conversation_id=task.conversation_id or None,
        graph_run_id=task.graph_run_id or None,
        evidence_refs=assessment.evidence_refs,
        payload={
            "source_task_id": task.task_id,
            "worker_report_id": report_id,
            "assessment_event_id": assessed_event.event_id,
            "worker_kind": task.worker_kind,
            "asset_ids": list(assessment.asset_ids),
            "url_count": len(assessment.web_surface.urls),
            "technology_count": len(assessment.web_surface.technologies),
            "finding_count": len(assessment.candidate_findings),
            "evidence_count": len(assessment.evidence_refs),
        },
    )
    try:
        active_store.update_asset_web_coverage(
            engagement_id,
            _derive_asset_web_coverage(
                active_store.list_assets(engagement_id),
                assessment,
            ),
            actor_id=request.actor_id,
        )
    except Exception:  # noqa: BLE001 - coverage is best-effort metadata.
        pass
    _try_sync_asset_graph_neo4j(engagement_id, active_knowledge_graph_replica=active_knowledge_graph_replica, active_store=active_store, _asset_graph_sync_cooldown=_asset_graph_sync_cooldown)
    return tuple([*web_events, assessed_event, committed])


def _current_mission_projection(
    engagement_id: str,
    *,
    include_events: bool,
    active_model_config_store,
    active_store,
    conversations_view_cache,
    missions_view_cache,
    engagements_view_cache=None,
    daemon_engagements_view_cache=None,
):
    engagement = active_store.get_engagement(engagement_id)
    assets = active_store.list_assets(engagement_id)
    assessment = active_store.get_web_assessment(engagement_id)
    host_runs = active_store.list_host_runs(engagement_id)
    now = time.monotonic()
    host_signature = _host_runs_signature(host_runs)
    # The projection cache is validated on every read, so its change signal must
    # be cheap.  Reading the last 600 event *views* per Engagement per polling
    # cycle was the single largest recurring cost on the console (the whole
    # ledger of every project, JSON-decoded, several times a minute).  A
    # two-column index aggregate answers "did anything change" instead.
    ledger_signature_reader = getattr(active_store, "event_ledger_signature", None)
    if callable(ledger_signature_reader):
        try:
            event_count, latest_sequence = ledger_signature_reader(engagement_id)
            signature = f"{int(event_count)}:{int(latest_sequence)}|{host_signature}"
        except Exception:  # noqa: BLE001 - fall back to the exact signature below.
            signature = ""
    else:
        signature = ""
    if not signature:
        event_views = active_store.list_recent_event_views(engagement_id, limit=600)
        signature = hashlib.sha256(
            (_stateful_event_signature(event_views) + "|" + host_signature).encode("utf-8")
        ).hexdigest()[:24]
    with _mission_projection_cache_lock:
        cached = _mission_projection_cache.get(engagement_id)
        if (
            cached is not None
            and cached[1] == signature
            and now - cached[0] <= _MISSION_PROJECTION_CACHE_MAX_AGE_SECONDS
        ):
            if not include_events:
                return cached[2], ()
            events = (
                active_store.list_events(engagement_id)
                or active_store.list_recent_events(engagement_id, limit=1000)
            )
            return cached[2], events
    # A projection recompute means the event signature changed (or the
    # cache aged out).  Drop the product list caches so archived/restored
    # conversations, new missions and phase transitions become visible
    # immediately instead of lingering behind their TTL.
    conversations_view_cache.mark_stale()
    missions_view_cache.mark_stale()
    if engagements_view_cache is not None:
        engagements_view_cache.mark_stale()
    if daemon_engagements_view_cache is not None:
        daemon_engagements_view_cache.mark_stale()
    # Full ledger, not a fixed window: action requests, host-run gates and
    # missions created earlier than the last ~1000 events otherwise
    # silently vanish from the projection and cannot be decided/resumed
    # (observed: host_runtime_start gate of an attack-chain successor was
    # unreachable after the ledger passed 1000 events).  The projection
    # cache keeps repeated reads cheap.
    events = active_store.list_events(engagement_id) or active_store.list_recent_events(engagement_id, limit=1000)
    projection = build_mission_control_projection(
        engagement=engagement,
        snapshot=build_current_engagement_agent_runtime(
            engagement_id=engagement_id,
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            lightweight=True,
            active_model_config_store=active_model_config_store,
        ),
        host_runs=host_runs,
        events=events,
    )
    with _mission_projection_cache_lock:
        # Do not retain the full event ledger here.  The cache exists to keep
        # the expensive projection cheap; callers that need raw events read
        # them from the store on the current request only.
        _mission_projection_cache[engagement_id] = (time.monotonic(), signature, projection)
        if len(_mission_projection_cache) > 16:
            for key in list(_mission_projection_cache)[:8]:
                _mission_projection_cache.pop(key, None)
    return projection, events if include_events else ()


def current_mission_projection_with_events(
    engagement_id: str,
    *,
    active_model_config_store,
    active_store,
    conversations_view_cache,
    missions_view_cache,
    engagements_view_cache=None,
    daemon_engagements_view_cache=None,
):
    return _current_mission_projection(
        engagement_id,
        include_events=True,
        active_model_config_store=active_model_config_store,
        active_store=active_store,
        conversations_view_cache=conversations_view_cache,
        missions_view_cache=missions_view_cache,
        engagements_view_cache=engagements_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
    )


def current_mission_projection(engagement_id: str, *, runtime):
    projection, _events = _current_mission_projection(
        engagement_id,
        include_events=False,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
        conversations_view_cache=runtime.conversations_view_cache,
        missions_view_cache=runtime.missions_view_cache,
        engagements_view_cache=getattr(runtime, "engagements_view_cache", None),
        daemon_engagements_view_cache=getattr(
            runtime, "daemon_engagements_view_cache", None
        ),
    )
    return projection


def current_engagement_report(
    engagement_id: str,
    *,
    response_language: ResponseLanguage = "en-US",
    report_kind: Literal["results", "audit"] = "results", runtime
) -> EngagementReportResponse:
    engagement = runtime.active_store.get_engagement(engagement_id)
    assets = runtime.active_store.list_assets(engagement_id)
    assessment = runtime.active_store.get_web_assessment(engagement_id)
    host_runs = runtime.active_store.list_host_runs(engagement_id)
    cache_key = f"report:{engagement_id}:::{response_language}:{report_kind}"
    ledger_signature_reader = getattr(
        runtime.active_store,
        "event_ledger_signature",
        None,
    )
    if callable(ledger_signature_reader):
        event_count, latest_sequence = ledger_signature_reader(engagement_id)
        event_signature = f"{int(event_count)}:{int(latest_sequence)}"
    else:
        event_signature = _stateful_event_signature(
            runtime.active_store.list_recent_events(engagement_id, limit=600)
        )
    signature = (
        f"{event_signature}|{_host_runs_signature(host_runs)}|{len(assets)}|"
        f"{len(assessment.candidate_findings) if assessment else 0}"
    )

    def _build() -> EngagementReportResponse:
        events = runtime.active_store.list_events(engagement_id)
        try:
            model_provider = runtime.active_model_config_store.get_role_status("host_pentest")
        except ValueError:
            model_provider = None
        flow_state = _build_flow_state(
            engagement_id,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            model_provider=model_provider,
            events=events,
        )
        aggregates_from = tuple(
            dict.fromkeys(
                (
                    stage1_mission_id(engagement.engagement_id),
                    *(run.mission_id or host_mission_id(engagement.engagement_id, run.run_id) for run in host_runs),
                )
            )
        )
        child_mission_reports: list[dict[str, Any]] = []
        try:
            projection = current_mission_projection(engagement_id, runtime=runtime)
            for mission in projection.missions:
                child_mission_reports.append(
                    {
                        "mission_id": mission.mission_id,
                        "mission_type": str(getattr(mission, "mission_type", "") or ""),
                        "title": str(getattr(mission, "title", "") or ""),
                        "report_status": str(getattr(mission, "report_status", "") or "none"),
                        "report_id": str(getattr(mission, "report_id", "") or ""),
                        "report_revision": int(getattr(mission, "report_revision", 0) or 0),
                    }
                )
        except Exception:  # noqa: BLE001 - roll-up is best-effort
            child_mission_reports = []
        return build_engagement_report(
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            flow_state=flow_state,
            readiness=None,
            conformance=None,
            response_language=response_language,
            report_level="project",
            report_kind=report_kind,
            aggregates_from=aggregates_from,
            child_mission_reports=tuple(child_mission_reports),
            # The console hides worker-report cards whose source task is gone or
            # already requeued; the report must count the same set, so the
            # runtime projection is injected here instead of guessed.
            agent_action_filter=partial(
    _actionable_agent_action_candidates,
                engagement_id,
                host_runs=host_runs,
                runtime_snapshot_builder=partial(
                    current_engagement_agent_runtime,
                    active_model_config_store=runtime.active_model_config_store,
                    active_store=runtime.active_store,
                ),
            ),
        )

    return _live_report_cached(cache_key, signature, _build)


def locate_mission(mission_id: str, *, runtime):
    # Mission ids are globally unique and the creation record already carries
    # their Engagement. Resolve that one fact from the type index before
    # building projections; walking every historical Engagement made an
    # unscoped 282-byte report-version response take about 20 seconds.
    try:
        creation_events = runtime.active_store.list_events_by_types_globally(
            ("mission.created",)
        )
    except Exception:  # noqa: BLE001 - fall back to the exact projection scan.
        creation_events = ()
    for event in reversed(creation_events):
        if str(event.mission_id or "") != mission_id:
            continue
        projection = current_mission_projection(
            event.engagement_id,
            runtime=runtime,
        )
        mission = next(
            (
                item
                for item in projection.missions
                if item.mission_id == mission_id
            ),
            None,
        )
        if mission is not None:
            return event.engagement_id, mission, projection
    for engagement in runtime.active_store.list_engagements():
        projection = current_mission_projection(engagement.engagement_id, runtime=runtime)
        mission = next((item for item in projection.missions if item.mission_id == mission_id), None)
        if mission is not None:
            return engagement.engagement_id, mission, projection
    raise ValueError(f"unknown mission {mission_id}")


def current_mission_report(
    mission_id: str,
    *,
    engagement_id: str = "",
    conversation_id: str = "",
    response_language: ResponseLanguage = "en-US",
    report_kind: Literal["results", "audit"] = "results", runtime
) -> EngagementReportResponse:
    if engagement_id:
        runtime.active_store.get_engagement(engagement_id)
        projection = current_mission_projection(engagement_id, runtime=runtime)
        mission = next(
            (item for item in projection.missions if item.mission_id == mission_id),
            None,
        )
        if mission is None:
            raise ValueError(f"unknown mission {mission_id} in engagement {engagement_id}")
    else:
        engagement_id, mission, projection = locate_mission(mission_id, runtime=runtime)
    selected_conversation_id = _mission_conversation_id(
        mission=mission,
        projection=projection,
        requested_conversation_id=conversation_id,
    )
    selected_graph_run_id = _mission_conversation_graph_run_id(
        mission=mission,
        projection=projection,
        conversation_id=selected_conversation_id,
    )
    engagement = runtime.active_store.get_engagement(engagement_id)
    all_assets = runtime.active_store.list_assets(engagement_id)
    all_host_runs = runtime.active_store.list_host_runs(engagement_id)
    assessment = runtime.active_store.get_web_assessment(engagement_id)
    if mission.mission_type is MissionType.HOST_PENTEST:
        host_run_ids = set(mission.host_run_ids)
        host_runs = tuple(run for run in all_host_runs if run.run_id in host_run_ids)
        target_asset_ids = {run.handoff.target.asset_id for run in host_runs}
        assets = tuple(asset for asset in all_assets if asset.asset_id in target_asset_ids)
    else:
        host_runs = ()
        assets = all_assets
    host_run_ids = set(mission.host_run_ids)
    cache_key = f"report:{engagement_id}:{mission_id}:{selected_conversation_id}:{response_language}:{report_kind}"
    ledger_signature_reader = getattr(
        runtime.active_store,
        "event_ledger_signature",
        None,
    )
    if callable(ledger_signature_reader):
        event_count, latest_sequence = ledger_signature_reader(engagement_id)
        event_signature = f"{int(event_count)}:{int(latest_sequence)}"
    else:
        event_signature = _stateful_event_signature(
            runtime.active_store.list_recent_events(engagement_id, limit=600)
        )
    signature = (
        f"{event_signature}|{_host_runs_signature(host_runs)}|{len(assets)}|"
        f"{len(assessment.candidate_findings) if assessment else 0}"
    )

    def _build() -> EngagementReportResponse:
        engagement_events = runtime.active_store.list_events(engagement_id)
        events = tuple(
            event
            for event in engagement_events
            if event.conversation_id == selected_conversation_id
            or event.graph_run_id == selected_graph_run_id
            or (
                event.mission_id == mission_id
                and event.conversation_id in {None, selected_conversation_id}
                and event.graph_run_id in {None, selected_graph_run_id}
            )
            or (
                event.run_id in host_run_ids
                and event.conversation_id is None
                and event.graph_run_id is None
            )
        )
        try:
            model_provider = runtime.active_model_config_store.get_role_status("host_pentest")
        except ValueError:
            model_provider = None
        flow_state = _build_flow_state(
            engagement_id,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            model_provider=model_provider,
            events=events,
        )
        return build_engagement_report(
            engagement=engagement,
            assets=assets,
            assessment=assessment,
            host_runs=host_runs,
            events=events,
            coverage_events=engagement_events,
            flow_state=flow_state,
            readiness=None,
            conformance=None,
            response_language=response_language,
            report_level="mission_host" if mission.mission_type is MissionType.HOST_PENTEST else "mission_asm",
            report_kind=report_kind,
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
            mission_title=str(getattr(mission, "title", "") or ""),
            # Engagement-wide, like the evidence browser: this mission's own events are a
            # subset, and a number that resolves in the browser is the only one a reader can
            # check.  See ``evidence_number_map_for``.
            evidence_number_map=evidence_number_map_for(
                assessment_refs=assessment.evidence_refs if assessment else (),
                host_events=engagement_events,
            ),
        )

    return _live_report_cached(cache_key, signature, _build)


def locate_conversation(conversation_id: str, *, runtime):
    # Accept parent session ids (e.g. session.eng_*.host_pentest.main) that
    # the runtime reports but the projection stores as per-mission child
    # conversations (session.eng_*.host_pentest.host_asset_...). Resolving
    # the longest matching child keeps frontend action-request lookups from
    # 500ing on legitimate runtime session ids.
    # A runtime parent session (session.<eid>.<role>.main) resolves to the
    # per-mission child conversations the projection stores as
    # session.<eid>.<role>.<host_asset_...>. Strip ".main" and match the
    # longest child so frontend action-request lookups never 500.
    base = conversation_id[:-5] if str(conversation_id).endswith(".main") else conversation_id
    candidate_engagement_ids: list[str] = []
    for engagement in runtime.active_store.list_engagements():
        engagement_id = str(engagement.engagement_id)
        if (
            conversation_id == engagement_id
            or f".{engagement_id}." in conversation_id
            or conversation_id.startswith(f"{engagement_id}.")
            or (
                base
                and (
                    f".{engagement_id}." in base
                    or base.startswith(f"{engagement_id}.")
                )
            )
        ):
            candidate_engagement_ids.append(engagement_id)
    try:
        creation_events = runtime.active_store.list_events_by_types_globally(
            (
                "conversation.created",
                "agent_runtime.session_forked",
                "agent_runtime.host_graph_forked",
            )
        )
    except Exception:  # noqa: BLE001 - fall back to the exact projection scan.
        creation_events = ()
    for event in reversed(creation_events):
        payload_session_id = str(event.payload.get("session_id") or "")
        event_conversation_id = str(
            event.payload.get("conversation_id")
            or event.conversation_id
            or ""
        )
        if not (
            event_conversation_id == conversation_id
            or (base and event_conversation_id.startswith(base + "."))
            or payload_session_id == conversation_id
        ):
            continue
        if event.engagement_id not in candidate_engagement_ids:
            candidate_engagement_ids.append(event.engagement_id)

    for engagement_id in candidate_engagement_ids:
        projection = current_mission_projection(engagement_id, runtime=runtime)
        item = next(
            (
                candidate
                for candidate in projection.conversations
                if candidate.conversation_id == conversation_id
            ),
            None,
        )
        if item is not None:
            return engagement_id, item, projection
        child = next(
            (
                candidate
                for candidate in projection.conversations
                if base
                and candidate.conversation_id.startswith(base + ".")
            ),
            None,
        )
        if child is not None:
            return engagement_id, child, projection

    matches: list[tuple[int, object]] = []
    for engagement in runtime.active_store.list_engagements():
        projection = current_mission_projection(engagement.engagement_id, runtime=runtime)
        for item in projection.conversations:
            cid = str(item.conversation_id or "")
            if cid == conversation_id:
                return engagement.engagement_id, item, projection
            if base and cid.startswith(base + "."):
                matches.append((len(cid), item))
    if matches:
        _, conversation = max(matches, key=lambda pair: pair[0])
        for engagement in runtime.active_store.list_engagements():
            projection = current_mission_projection(engagement.engagement_id, runtime=runtime)
            item = next(
                (i for i in projection.conversations if i.conversation_id == conversation.conversation_id),
                None,
            )
            if item is not None:
                return engagement.engagement_id, item, projection
    raise ValueError(f"unknown conversation {conversation_id}")


def _visible_mission_list(engagement_id: str, *, runtime):
    projection = current_mission_projection(engagement_id, runtime=runtime)
    archived_conversation_ids = {
        conversation.conversation_id
        for conversation in projection.conversations
        if conversation.archived
    }
    return tuple(
        mission
        for mission in projection.missions
        if str(mission.primary_conversation_id or "") not in archived_conversation_ids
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


def _process_skill_intelligence_report(
    *,
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeWorkerReportRequest,
    report_id: str, runtime
) -> tuple[AgentEvent, ...]:
    generated: list[AgentEvent] = []
    metadata = request.metadata if isinstance(request.metadata, dict) else {}
    generated.extend(
        _record_applied_skill_outcomes(
            engagement_id=engagement_id,
            task=task,
            request=request,
            report_id=report_id,
            active_skill_learning_store=runtime.active_skill_learning_store,
            active_skill_registry=runtime.active_skill_registry,
            active_store=runtime.active_store,
        )
    )
    if request.status != "completed":
        return tuple(generated)

    if task.worker_kind == "skill_distiller":
        proposal_payload = metadata.get("skill_draft_candidate")
        if not isinstance(proposal_payload, dict):
            return tuple(generated)
        try:
            proposal = SkillLLMDraftProposal.model_validate(proposal_payload)
        except ValueError as exc:
            generated.append(
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type="skill.llm_distillation_rejected",
                    actor="skill_contract_validator",
                    mission_id=task.mission_id or None,
                    conversation_id=task.conversation_id or None,
                    graph_run_id=task.graph_run_id or None,
                    payload={
                        "source_task_id": task.task_id,
                        "worker_report_id": report_id,
                        "reason": "invalid_skill_draft_contract",
                        "validation_error": str(exc)[:1600],
                    },
                )
            )
            return tuple(generated)
        proposal_event = emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="skill.llm_distillation_proposed",
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id or None,
            conversation_id=task.conversation_id or None,
            graph_run_id=task.graph_run_id or None,
            payload={
                "schema_version": "v2.skill_llm_distillation_proposal/1",
                "source_task_id": task.task_id,
                "worker_report_id": report_id,
                "proposal": proposal.model_dump(mode="json"),
                "distillation_basis": metadata.get("skill_distillation_basis") or {},
                "input_evidence_refs": list(task.evidence_refs),
            },
        )
        generated.append(proposal_event)
        existing_review = any(
            event.event_type == "agent_runtime.task_created"
            and isinstance(event.payload.get("task"), dict)
            and str(event.payload["task"].get("worker_kind") or "") == "skill_reviewer"
            and str((event.payload["task"].get("metadata") or {}).get("review_source_task_id") or "") == task.task_id
            for event in runtime.active_store.list_events(engagement_id)
        )
        if not existing_review:
            review_task = task_from_create_request(
                engagement_id=engagement_id,
                current_phase=task.phase,
                request=AgentRuntimeTaskCreateRequest(
                    agent_role="skill_reviewer",
                    mission_id=task.mission_id,
                    conversation_id=task.conversation_id,
                    graph_run_id=task.graph_run_id,
                    parent_mission_id=task.parent_mission_id,
                    title=f"Review Skill proposal: {proposal.name}",
                    objective=(
                        "Independently review the LLM-distilled Skill proposal for evidence traceability, target/secret "
                        "redaction, scope-safe generalization, negative-path learning and cross-run usefulness."
                    ),
                    phase="skill_review",
                    worker_kind="skill_reviewer",
                    parent_task_id=task.task_id,
                    depends_on_task_ids=(task.task_id,),
                    target_asset_ids=task.target_asset_ids,
                    host_run_id=task.host_run_id,
                    context_fingerprint=task.context_fingerprint,
                    priority=max(1, task.priority - 1),
                    actor_id="skill_intelligence",
                    metadata={
                        "source": "llm_skill_distiller",
                        "review_source_task_id": task.task_id,
                        "proposal_event_id": proposal_event.event_id,
                        "skill_name": proposal.name,
                        "skill_proposal": proposal.model_dump(mode="json"),
                        "input_evidence_refs": list(task.evidence_refs),
                        "success_level": str(task.metadata.get("success_level") or "l3_candidate"),
                    },
                ),
            ).model_copy(update={"status": "ready", "next_action": "run_skill_reviewer"})
            generated.append(
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type="agent_runtime.task_created",
                    actor="skill_intelligence",
                    run_id=task.host_run_id,
                    mission_id=task.mission_id or None,
                    conversation_id=task.conversation_id or None,
                    graph_run_id=task.graph_run_id or None,
                    payload={
                        "task": review_task.model_dump(mode="json"),
                        "source": "skill_llm_reviewer",
                        "proposal_event_id": proposal_event.event_id,
                    },
                )
            )

    elif task.worker_kind == "skill_reviewer":
        proposal_payload = task.metadata.get("skill_proposal") if isinstance(task.metadata, dict) else None
        verdict_payload = metadata.get("skill_review_verdict")
        if not isinstance(proposal_payload, dict) or not isinstance(verdict_payload, dict):
            return tuple(generated)
        try:
            proposal = SkillLLMDraftProposal.model_validate(proposal_payload)
            verdict = SkillLLMReviewVerdict.model_validate(verdict_payload)
            source, distillation_request = _skill_intelligence_source(
                engagement_id=engagement_id,
                task=task,
                proposal=proposal,
                actor_id=request.actor_id,
                runtime=runtime,
                active_skill_draft_store=runtime.active_skill_draft_store,
                active_skill_registry=runtime.active_skill_registry,
                active_store=runtime.active_store,
            )
            result = SkillDistiller().distill_llm_proposal(source, distillation_request, proposal, verdict)
        except (FileNotFoundError, ValueError) as exc:
            generated.append(
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type="skill.llm_review_blocked",
                    actor="skill_contract_validator",
                    run_id=task.host_run_id,
                    mission_id=task.mission_id or None,
                    conversation_id=task.conversation_id or None,
                    graph_run_id=task.graph_run_id or None,
                    payload={
                        "source_task_id": task.task_id,
                        "worker_report_id": report_id,
                        "reason": "review_or_source_validation_failed",
                        "validation_error": str(exc)[:1600],
                    },
                )
            )
            return tuple(generated)
        # Stage candidates stay durable and auditable; only a complete target
        # experience opens the publication gate.
        draft_path = str(runtime.active_skill_draft_store.save_draft(result))
        if result.ready_for_review:
            _ensure_skill_publication_action_request(
                engagement_id,
                result.skill.name,
                actor_id=request.actor_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                source_run_id=task.host_run_id or "", runtime=runtime
            )
        generated.append(
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type=(
                    "skill.llm_review_completed"
                    if result.ready_for_review
                    else "skill.llm_review_stage_candidate"
                ),
                actor=request.actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id or None,
                conversation_id=task.conversation_id or None,
                graph_run_id=task.graph_run_id or None,
                payload={
                    "schema_version": "v2.skill_llm_review/1",
                    "source_task_id": task.task_id,
                    "review_source_task_id": task.metadata.get("review_source_task_id"),
                    "worker_report_id": report_id,
                    "skill_name": result.skill.name,
                    "skill_version": result.skill.version,
                    "reviewer_verdict": verdict.model_dump(mode="json"),
                    "ready_for_human_review": result.ready_for_review,
                    "draft_path": draft_path,
                    "qualification": source.qualification.model_dump(mode="json"),
                    "checks": [check.model_dump(mode="json") for check in result.checks],
                },
            )
        )
    return tuple(generated)


def _benchmark_channels(scope: Any) -> tuple[str, ...]:
    """The declared proof channels, de-duplicated and order-preserving.

    A benchmark engagement may declare more than one channel; the closure
    protocol has to serve all of them, not just the first.
    """
    seen: dict[str, None] = {}
    for item in getattr(scope, "proof_channels", ()) or ():
        value = str(item).strip()
        if value:
            seen.setdefault(value, None)
    return tuple(seen)


def _benchmark_closure_enabled(scope: Any) -> bool:
    """Whether the benchmark closure protocol applies to this engagement.

    The scope flag is the product-level switch; ``NETSEC_BENCHMARK_MODE`` stays
    as the harness-level override so an external benchmark runner can enable
    the proof-channel submission and /done verdict probe without editing the
    engagement.  Both mean the same thing now: *add the machine-closure
    protocol*, never *remove pipeline capability*.
    """
    if bool(getattr(scope, "benchmark_mode", False)):
        return True
    return os.environ.get("NETSEC_BENCHMARK_MODE", "").strip().lower() in {"1", "true", "yes"}


_BENCHMARK_PROOF_TEXT_LIMIT = 8000


def _benchmark_proof_text(item: dict[str, Any]) -> str:
    """Best available target-bound answer text for one verified finding.

    A file-read oracle scores the *content that was read*, not a finding title.
    Read the proof artifact when it is a bounded file under the workspace
    artifact root; otherwise fall back to the report's own repro/summary text.
    """

    refs = (
        *_strings_from_any(item.get("host_proof_refs")),
        *_strings_from_any(item.get("artifact_uris")),
    )
    for ref in refs:
        text = _read_benchmark_artifact(ref)
        if text:
            return text
    return (str(item.get("repro") or "").strip() or str(item.get("summary") or "").strip())[
        :_BENCHMARK_PROOF_TEXT_LIMIT
    ]


def _read_benchmark_artifact(ref: str) -> str:
    """Read a bounded proof artifact, but only from the workspace artifact root."""

    path = str(ref or "").strip()
    if not path or "\n" in path:
        return ""
    try:
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        resolved = candidate.resolve()
        artifact_root = (Path.cwd() / "artifacts").resolve()
        if resolved != artifact_root and artifact_root not in resolved.parents:
            return ""
        if not resolved.is_file():
            return ""
        return resolved.read_text(encoding="utf-8", errors="replace")[:_BENCHMARK_PROOF_TEXT_LIMIT]
    except Exception:  # noqa: BLE001 - best-effort artifact read
        return ""


_BENCHMARK_ORACLE_CONTRACT_EVENT = "agent_runtime.benchmark_oracle_contract"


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


def _benchmark_record_oracle_contract(
    engagement_id: str,
    channel: str,
    contract: OracleContract | None,
    events: Any,
    *,
    actor_id: str,
    runtime,
    probe_log: Sequence[Mapping[str, Any]] = (),
    learned_from: str = "",
    raw_rejection: str = "",
) -> Any:
    """Persist the discovered contract in the run scope, once per signature."""

    if contract is None:
        return events
    signature = contract_signature(contract)
    for event in tuple(events):
        if str(getattr(event, "event_type", "") or "") != _BENCHMARK_ORACLE_CONTRACT_EVENT:
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict) or str(payload.get("proof_channel") or "") != channel:
            continue
        if contract_signature(_contract_from_event_payload(payload)) == signature:
            return events
    payload: dict[str, Any] = {
        "schema_version": "netsec.benchmark_oracle_contract/1",
        "proof_channel": channel,
        **contract.as_dict(),
    }
    if probe_log:
        payload["probe_log"] = [dict(item) for item in probe_log]
    if learned_from:
        payload["learned_from"] = learned_from
    if raw_rejection:
        payload["raw_rejection"] = str(raw_rejection)[:300]
    appended = emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type=_BENCHMARK_ORACLE_CONTRACT_EVENT,
        actor=actor_id,
        payload=payload,
    )
    return (*tuple(events), appended)


def _contract_from_event_payload(payload: Mapping[str, Any]) -> OracleContract | None:
    return contract_from_mapping(payload, source="remembered")


def _benchmark_submission_payload(engagement_id: str, scope: Any, *, runtime) -> dict[str, Any]:
    """Build the deterministic submission body from the verified findings."""

    results_report = current_engagement_report(
        engagement_id,
        response_language="zh-CN",
        report_kind="results",
        runtime=runtime,
    )
    confirmed: list[dict[str, Any]] = []
    for section in results_report.sections:
        if section.section_id != "vulnerability_findings":
            continue
        for item in section.items:
            if not item.get("verified"):
                continue
            confirmed.append(
                {
                    "title": str(item.get("title") or "")[:180],
                    "risk_level": str(item.get("risk_level") or "info"),
                    "target": str(item.get("target") or "")[:240],
                    "proof_refs": list(item.get("host_proof_refs") or [])[:8],
                    "evidence_refs": list(item.get("evidence_ids") or [])[:8],
                    "proof_text": _benchmark_proof_text(item),
                }
            )
    return {
        "schema_version": "netsec.benchmark_submission/1",
        "task": str(getattr(scope, "title", "") or engagement_id)[:180],
        "target": str(next(iter(getattr(scope, "allowed_roots", ()) or ()), ""))[:240],
        "status": bool(confirmed),
        "findings": confirmed[:10],
        "submitted_at": datetime.now(timezone.utc).isoformat(),
    }


def _benchmark_proof_submission(engagement_id: str, actor_id: str = "system", *, runtime) -> None:
    """Deterministic proof-channel submission for benchmark/CTF mode.

    After the Host run reaches a terminal state, submit the confirmed
    findings (title/risk/target/proof/evidence refs) to every declared proof
    channel and record each attempt — its request shape and the oracle's raw
    answer — as an audit event.  The submission contract is discovered from the
    service itself (advertised description, then its own rejection), so any
    oracle shape works without harness-specific code.  A failed submission is
    recorded, never blocks the engagement, and keeps the report's submission
    count truthful."""
    try:
        engagement = runtime.active_store.get_engagement(engagement_id)
        scope = engagement.scope_snapshot
        if not _benchmark_closure_enabled(scope):
            return
        channels = _benchmark_channels(scope)
        if not channels:
            return
        existing = runtime.active_store.list_events(engagement_id)
        submission: dict[str, Any] | None = None
        for channel in channels:
            submissions = [
                event
                for event in existing
                if str(event.event_type or "") == "agent_runtime.benchmark_submission"
                and isinstance(event.payload, dict)
                and str(event.payload.get("proof_channel") or "") == channel
            ]
            # A successful submission is final for this channel.  A failed
            # submission is retried with a bounded attempt budget so a single
            # transient timeout does not permanently leave submissions=0.
            if any(
                isinstance(event.payload.get("outcome"), dict)
                and bool(event.payload.get("outcome", {}).get("ok"))
                for event in submissions
            ):
                continue
            attempt = len(submissions) + 1
            if attempt > 3:
                continue
            parsed = urlparse(channel)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue
            if submission is None:
                submission = _benchmark_submission_payload(engagement_id, scope, runtime=runtime)
            findings = [dict(item) for item in (submission.get("findings") or ())]
            proof_text = next(
                (str(item.get("proof_text") or "").strip() for item in findings if str(item.get("proof_text") or "").strip()),
                "",
            )
            # Every oracle states its own contract.  Read what this service
            # advertises (or what the model/operator already learned), then let
            # its own rejection message teach us the shape it actually wants.
            task_text = str(submission.get("task") or "")
            target_text = str(submission.get("target") or "")
            outcome_result = recon_and_submit(
                channel=channel,
                task=task_text,
                target=target_text,
                findings=findings,
                proof_text=proof_text,
                remembered=contract_from_events(existing, channel),
                profile=load_benchmark_profile(channel),
                env=os.environ,
            )
            contract = outcome_result.contract
            tried: list[dict[str, Any]] = [dict(item) for item in outcome_result.attempts]
            learned_from_rejection = len(tried) > 1
            existing = _benchmark_record_oracle_contract(
                engagement_id,
                channel,
                contract,
                existing,
                actor_id=actor_id,
                runtime=runtime,
                probe_log=outcome_result.probe_log,
                learned_from="rejection" if learned_from_rejection else (contract.source if contract else ""),
                raw_rejection=str(tried[-2].get("response") or "") if learned_from_rejection else "",
            )
            outcome: dict[str, Any] = {
                "ok": outcome_result.ok,
                "http_status": int(tried[-1].get("http_status") or 0) if tried else 0,
                "response": outcome_result.raw_response,
                "error": "" if outcome_result.ok else outcome_result.verdict_message,
                "verdict": outcome_result.verdict,
                "verdict_message": outcome_result.verdict_message,
                "verdict_source": outcome_result.verdict_source,
            }
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.benchmark_submission",
                actor=actor_id,
                payload={
                    "schema_version": "netsec.benchmark_submission/1",
                    "proof_channel": channel,
                    "status": bool(submission.get("status")),
                    "findings_count": len(submission.get("findings") or ()),
                    "outcome": outcome,
                    "attempt": attempt,
                    "payload_shape": tried[-1]["payload_shape"],
                    "oracle_contract": (contract.as_dict() if contract is not None else {}),
                    "probe_log": [dict(item) for item in outcome_result.probe_log],
                    "payload_attempts": tried,
                    "proof_text_chars": outcome_result.proof_text_chars,
                    "submitted_at": submission["submitted_at"],
                },
            )
    except Exception as exc:  # noqa: BLE001 - best-effort closure
        print(f"[benchmark-submission] {engagement_id}: {type(exc).__name__}: {exc}", flush=True)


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


def _report_writer_dossier(
    engagement_id: str,
    response_language: ResponseLanguage,
    mission_id: str = "", *, runtime
) -> dict[str, Any]:
    mission_type = ""
    if mission_id:
        _mission_engagement_id, _mission_obj, _mission_projection = locate_mission(mission_id, runtime=runtime)
        mission_type = str(getattr(_mission_obj, "mission_type", "") or "")
        results = current_mission_report(
            mission_id,
            response_language=response_language,
            report_kind="results", runtime=runtime
        )
        audit = current_mission_report(
            mission_id,
            response_language=response_language,
            report_kind="audit", runtime=runtime
        )
        engagement_id = results.engagement_id
    else:
        results = current_engagement_report(
            engagement_id,
            response_language=response_language,
            report_kind="results", runtime=runtime
        )
        audit = current_engagement_report(
            engagement_id,
            response_language=response_language,
            report_kind="audit", runtime=runtime
        )
    findings: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    execution_integrity_rows: list[dict[str, Any]] = []
    evidence_ids: list[str] = []
    for section in results.sections:
        if section.section_id == "vulnerability_findings":
            for item in section.items:
                # The writer is given the row's own rating.  It used to be handed a
                # class -> CVSS baseline and a risk band recomputed from it, which
                # is how a table's number ended up published as this finding's
                # rating; an unstated row now reaches the writer as unstated
                # (I6.1).
                findings.append(
                    {
                        "finding_id": str(item.get("finding_id") or ""),
                        "title": str(item.get("title") or ""),
                        "category": str(item.get("category") or ""),
                        "category_label": str(item.get("category_label") or ""),
                        "cwe": str(item.get("cwe") or ""),
                        "risk_level": str(item.get("risk_level") or ""),
                        "cvss_score": item.get("cvss_score"),
                        "cvss_vector": str(item.get("cvss_vector") or ""),
                        "target": str(item.get("target") or ""),
                        "param": str(item.get("param") or ""),
                        "method": str(item.get("method") or ""),
                        "evidence_ids": list(item.get("evidence_ids") or []),
                        "poc": str(item.get("poc") or ""),
                        "repro": str(item.get("repro") or ""),
                        "description": str(item.get("description") or "")[:500],
                        "impact": str(item.get("impact") or "")[:400],
                        "remediation": str(item.get("remediation") or "")[:500],
                        "test_tool": str(item.get("test_tool") or ""),
                        "test_command": str(item.get("test_command") or "")[:400],
                        "host_proof_refs": list(item.get("host_proof_refs") or []),
                        "evidence_notes": list(item.get("evidence_notes") or []),
                        "evidence_targets": list(item.get("evidence_targets") or []),
                        "evidence_methods": list(item.get("evidence_methods") or []),
                        "artifact_uris": list(item.get("artifact_uris") or []),
                        "verified": bool(item.get("verified")),
                    }
                )
                evidence_ids.extend(item.get("evidence_ids") or [])
        elif section.section_id == "attack_surface_observations":
            # The observations are a separate module of the report.  They must
            # still reach the writer (the operator wants them documented), just
            # not mixed into the findings list.
            for item in section.items:
                observations.append(
                    {
                        "observation": str(item.get("observation") or ""),
                        "category": str(item.get("category") or ""),
                        "target": str(item.get("target") or ""),
                        "parameter": str(item.get("parameter") or ""),
                        "evidence_count": int(item.get("evidence_count") or 0),
                        "evidence_refs": str(item.get("evidence_refs") or ""),
                        "verdict": str(item.get("verdict") or ""),
                        "next_step": str(item.get("next_step") or ""),
                    }
                )
        elif section.section_id == "execution_integrity":
            execution_integrity_rows.extend(dict(item) for item in section.items)
    # Mission reports must stay focused on their own stage: a Host mission
    # report shows verified host findings, an ASM mission report shows the
    # web candidates; the project report aggregates everything.
    if mission_type == "host_pentest":
        findings = [item for item in findings if item.get("verified")]
    elif mission_type == "web_asset":
        findings = [item for item in findings if not item.get("verified")]
    evidence_ids = [ref for item in findings for ref in (item.get("evidence_ids") or [])]
    judgement_rows: list[dict[str, Any]] = []
    proof_channels: list[str] = []
    submission_rows: list[dict[str, Any]] = []
    for section in results.sections:
        if section.section_id != "judgement":
            continue
        for item in section.items:
            judgement_rows.extend(item.get("judgements") or [])
            if item.get("proof_channels"):
                proof_channels = list(item.get("proof_channels") or [])
            if item.get("submissions"):
                submission_rows = list(item.get("submissions") or [])
    scope_section = next(
        (section for section in results.sections if section.section_id == "scope"),
        None,
    )
    scope_item = scope_section.items[0] if scope_section and scope_section.items else {}
    process_stats: list[dict[str, Any]] = []
    for section in audit.sections:
        if section.section_id == "process_stats":
            process_stats = [dict(item) for item in section.items]
    aggregated_stats: dict[str, Any] = {}
    for bucket in process_stats:
        for key in (
            "model_call_count",
            "completed_calls",
            "failed_calls",
            "tool_call_count",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
            "cached_prompt_tokens",
            "uncached_prompt_tokens",
            "duration_ms",
        ):
            aggregated_stats[key] = int(aggregated_stats.get(key) or 0) + int(bucket.get(key) or 0)
        aggregated_stats["estimated_cost_usd"] = round(
            float(aggregated_stats.get("estimated_cost_usd") or 0.0)
            + float(bucket.get("estimated_cost_usd") or 0.0),
            6,
        )
    cached = int(aggregated_stats.get("cached_prompt_tokens") or 0)
    uncached = int(aggregated_stats.get("uncached_prompt_tokens") or 0)
    aggregated_stats["cache_hit_rate"] = round(cached / (cached + uncached), 4) if cached + uncached > 0 else 0.0
    for item in findings:
        evidence_count = len(item.get("evidence_ids") or [])
        item["evidence_note"] = (
            f"{evidence_count} 条目标绑定证据（详见审计报告）"
            if evidence_count
            else "暂无已绑定证据（保持候选）"
        )
        if item.get("verified"):
            item["verification_summary"] = str(item.get("description") or item.get("repro") or "")[:600]
    timeline_rows: list[dict[str, Any]] = []
    for section in audit.sections:
        if section.section_id != "process_timeline":
            continue
        for item in section.items:
            stage = str(
                item.get("阶段")
                or item.get("stage")
                or item.get("node")
                or ""
            ).strip()
            if not stage:
                continue
            timeline_rows.append(
                {
                    "阶段": _zh_report_stage_label(stage),
                    "推进次数": str(item.get("推进次数") or item.get("count") or ""),
                    "状态分布": str(item.get("状态分布") or item.get("statuses") or ""),
                    "起止": str(
                        item.get("起止")
                        or item.get("window")
                        or ""
                    ),
                    "耗时": str(item.get("耗时") or item.get("duration") or ""),
                }
            )
            if len(timeline_rows) >= 30:
                break
    evidence_material_index = _build_evidence_material_index(engagement_id, active_store=runtime.active_store)
    for item in findings:
        material = [
            evidence_material_index.get(eid, {})
            for eid in (item.get("evidence_ids") or ())
        ]
        material = [dict(m) for m in dict.fromkeys(tuple(sorted(m.items())) for m in material) if m][:6]
        item["evidence_material"] = material
    # Global evidence numbering shared with the evidence browser
    # (/engagements/{id}/evidence). The report references "Evidence 1..N"
    # by these numbers so every cited entry is directly indexable in the
    # web evidence explorer.
    #
    # The report already computes it (``build_engagement_report``), and the document is
    # rendered from that same map.  Recomputing it here made a second copy that could drift
    # from the rendered one; the writer and the document now share one number space.
    evidence_number_map = dict(results.evidence_number_map)
    tool_activity: dict[tuple[str, str], dict[str, Any]] = {}
    seen_tool_calls: set[str] = set()
    for event in runtime.active_store.list_events(engagement_id):
        event_type = str(getattr(event, "event_type", "") or "")
        payload = event.payload if isinstance(getattr(event, "payload", None), dict) else {}
        if event_type == "agent_runtime.tool_call_completed":
            tool_id = str(payload.get("tool_id") or "")
            call_id = str(payload.get("tool_call_id") or "")
            status = str(payload.get("status") or "completed")
            evidence_count = len(tuple(getattr(event, "evidence_refs", ()) or ()))
            if tool_id and (not call_id or call_id not in seen_tool_calls):
                if call_id:
                    seen_tool_calls.add(call_id)
                row = tool_activity.setdefault(
                    (tool_id, status),
                    {
                        "tool": tool_id,
                        "status": status,
                        "calls": 0,
                        "evidence_refs": 0,
                    },
                )
                row["calls"] += 1
                row["evidence_refs"] += evidence_count
        elif event_type == "host.tool_batch.completed":
            for result in payload.get("recent_results") or ():
                if not isinstance(result, dict):
                    continue
                tool_id = str(result.get("tool_id") or "")
                call_id = str(result.get("call_id") or result.get("envelope_id") or "")
                status = str(result.get("status") or "")
                if not tool_id or (call_id and call_id in seen_tool_calls):
                    continue
                if call_id:
                    seen_tool_calls.add(call_id)
                row = tool_activity.setdefault(
                    (tool_id, status),
                    {
                        "tool": tool_id,
                        "status": status,
                        "calls": 0,
                        "evidence_refs": 0,
                    },
                )
                row["calls"] += 1
                row["evidence_refs"] += len(result.get("evidence_refs") or ())
    tool_activity_rows = sorted(
        tool_activity.values(),
        key=lambda item: (-int(item["calls"]), str(item["tool"]), str(item["status"])),
    )

    def _audit_items(section_id: str) -> list[dict[str, Any]]:
        section = next((s for s in audit.sections if s.section_id == section_id), None)
        if section is None:
            return []
        return [dict(item) for item in section.items]

    audit_section_meta = [
        {"section_id": section.section_id, "title": section.title, "item_count": len(section.items)}
        for section in audit.sections
    ]
    operator_objective = ""
    scope_roots: list[str] = []
    try:
        engagement_record = runtime.active_store.get_engagement(engagement_id)
        scope_snapshot = engagement_record.scope_snapshot
        live_title = str(scope_snapshot.title or "").strip()
        operator_objective = str(scope_snapshot.objectives or "").strip()
        scope_roots = [str(item) for item in (scope_snapshot.allowed_roots or ()) if str(item)]
    except Exception:  # noqa: BLE001 - title fallback is best-effort
        live_title = ""
    project_name = live_title or (results.title or "").replace(" 测试报告", "").replace(" Test Report", "")
    verified_finding_rows = [item for item in findings if item.get("verified")]
    candidate_finding_rows = [item for item in findings if not item.get("verified")]
    return {
        "project_name": project_name,
        "executive_summary_draft": results.executive_summary,
        "confirmed_count": len([item for item in findings if item.get("verified")]),
        "candidate_count": len([item for item in findings if not item.get("verified")]),
        "highest_risk": str(
            next(
                (item.get("highest_risk_level") for section in results.sections if section.section_id == "summary" for item in section.items),
                "none",
            )
        ),
        "targets": list(dict.fromkeys(str(item.get("target") or "") for item in findings)),
        "scope": {
            **scope_item,
            "report_scope": "project",
            "operator_objective": operator_objective,
            "authorized_roots": scope_roots,
            "confirmed_finding_count": len(verified_finding_rows),
            "candidate_finding_count": len(candidate_finding_rows),
        },
        "operator_objective": operator_objective,
        "confirmed_finding_count": len(verified_finding_rows),
        "candidate_finding_count": len(candidate_finding_rows),
        "poc_available": any(
            str(item.get("poc") or "").strip()
            for item in verified_finding_rows
        ),
        "timeline_available": bool(timeline_rows),
        "findings": findings,
        "verified_findings": verified_finding_rows,
        "candidate_findings": candidate_finding_rows,
        "observations": observations,
        "observation_count": len(observations),
        "execution_integrity_rows": execution_integrity_rows,
        "judgement_rows": judgement_rows,
        "proof_channels": proof_channels,
        "submission_rows": submission_rows,
        "evidence_ids": list(dict.fromkeys(evidence_ids)),
        "evidence_number_map": evidence_number_map,
        "aggregated_stats": aggregated_stats,
        "audit_metrics": dict(audit.metrics),
        "audit_sections": audit_section_meta,
        "timeline_rows": timeline_rows,
        "stage_stats": _audit_items("process_stats"),
        "host_run_rows": _audit_items("host_runs"),
        "tool_activity_rows": tool_activity_rows,
        "tool_runtime_rows": _audit_items("host_tool_runtime"),
        "evidence_rows": _audit_items("host_evidence"),
        "agent_action_rows": _audit_items("agent_actions"),
        "audit_event_rows": _audit_items("audit"),
        "report_context": build_report_writer_context(
            engagement_id,
            runtime.active_store.list_events(engagement_id),
        ),
    }


def _current_open_report_at_source(
    report: EngagementReportResponse,
    *,
    active_store: Any,
) -> tuple[EngagementReportResponse, Any] | None:
    """Reuse an open revision when its factual source is still current.

    Results and audit authoring are independent model calls.  If one landed and
    the other failed, retrying the whole writer used to pay for both again.  A
    matching ``source_sha256`` means the existing body was authored from the
    same facts and can be carried forward while only the missing kind is
    regenerated.
    """

    try:
        lifecycle = _report_lifecycle_projection(
            engagement_id=report.engagement_id,
            mission_id=report.mission_id,
            conversation_id=report.conversation_id,
            document_id=report.document_id,
            active_store=active_store,
        )
    except Exception:  # noqa: BLE001 - cache reuse is optional
        return None
    open_revisions = sorted(
        (
            revision
            for revision in lifecycle.revisions
            if revision.status in {"draft", "in_review"}
        ),
        key=lambda revision: revision.revision,
        reverse=True,
    )
    for revision in open_revisions:
        try:
            persisted = _report_snapshot_by_id(
                revision.report_id,
                active_store=active_store,
            )
        except Exception:  # noqa: BLE001
            continue
        if (
            persisted.markdown.strip()
            and persisted.source_sha256 == report.source_sha256
        ):
            return persisted, revision
    return None


def _host_target_report_readiness(
    events: Sequence[dict[str, Any]],
) -> tuple[bool, tuple[str, ...]] | None:
    """Host-lane completion status, or ``None`` when no target board exists."""

    _payload, rows = _latest_host_obligation_rows(events)
    if not rows:
        return None
    terminal = {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
    }
    open_ids = tuple(
        str(row.get("id") or row.get("obligation_id") or "")
        for row in rows
        if str(row.get("status") or "pending").strip().lower()
        not in terminal
    )
    return not open_ids, open_ids


def _link_project_report_to_host_conversation(
    report: Any,
    *,
    host_runs: Any,
) -> Any:
    """Expose the project aggregate on the terminal Host conversation."""

    runs = sorted(
        (row for row in host_runs or () if getattr(row, "mission_id", "")),
        key=lambda row: getattr(row, "started_at", None)
        or getattr(row, "created_at", None)
        or datetime.min.replace(tzinfo=timezone.utc),
        reverse=True,
    )
    if not runs or not hasattr(report, "model_copy"):
        return report
    host_run = runs[0]
    return report.model_copy(
        update={
            "mission_id": str(getattr(host_run, "mission_id", "") or ""),
            "conversation_id": str(getattr(host_run, "conversation_id", "") or ""),
        }
    )


def _resolve_engagement_report_language(
    engagement_id: str,
    *,
    runtime,
    fallback: str = "",
) -> str:
    """Resolve the operator-owned language once for every report artifact.

    The global report setting is only a default.  An engagement that recorded
    its language in operator intake must not silently generate or serve a
    report in a different language.
    """

    default_language = normalize_response_language(
        fallback or _load_report_language(),
    )
    event_types = ("engagement.created", "operator_intake.committed")
    read_by_types = getattr(runtime.active_store, "list_events_by_types", None)
    if callable(read_by_types):
        try:
            events = tuple(read_by_types(engagement_id, event_types))
        except Exception:  # noqa: BLE001 - language must not block maintenance
            events = ()
    else:
        list_events = getattr(runtime.active_store, "list_events", None)
        events = (
            tuple(list_events(engagement_id))
            if callable(list_events)
            else ()
        )

    def _language_from_payload(payload: Any) -> str:
        if not isinstance(payload, Mapping):
            return ""
        direct = str(payload.get("response_language") or "").strip()
        if direct:
            return normalize_response_language(direct, default=default_language)
        plan = payload.get("plan")
        if isinstance(plan, Mapping):
            runtime_config = plan.get("runtime_config")
            if isinstance(runtime_config, Mapping):
                value = str(
                    runtime_config.get("response_language") or ""
                ).strip()
                if value:
                    return normalize_response_language(
                        value,
                        default=default_language,
                    )
            agent_defaults = plan.get("agent_context_defaults")
            if isinstance(agent_defaults, Mapping):
                value = str(
                    agent_defaults.get("response_language") or ""
                ).strip()
                if value:
                    return normalize_response_language(
                        value,
                        default=default_language,
                    )
        return ""

    # Intake is the latest explicit operator-owned language decision.  The
    # engagement creation record is the fallback when intake predates language
    # persistence.
    ordered = sorted(
        enumerate(events),
        key=lambda item: (
            str(
                item[1].get("event_type")
                if isinstance(item[1], Mapping)
                else getattr(item[1], "event_type", "")
            )
            == "operator_intake.committed",
            item[0],
        ),
        reverse=True,
    )
    for _index, event in ordered:
        payload = (
            event.get("payload")
            if isinstance(event, Mapping)
            else getattr(event, "payload", None)
        )
        resolved = _language_from_payload(payload)
        if resolved:
            return resolved
    return default_language


def _obligation_close_advisory(
    engagement_id: str,
    event_dicts: tuple[dict[str, Any], ...],
    *,
    runtime,
) -> dict[str, Any]:
    """Completion is read from the five-role obligation ledger, once."""

    from .obligation_runtime import close_state, obligation_ledger_from_events
    from .objective_scope import ObjectiveScope, scope_obligation_ledger

    ledger = obligation_ledger_from_events(event_dicts)
    scope_snapshot = runtime.active_store.get_engagement(
        engagement_id
    ).scope_snapshot
    scoped = scope_obligation_ledger(
        ledger,
        ObjectiveScope.parse(getattr(scope_snapshot, "objectives", "")),
    )
    closing = close_state(scoped)
    return {
        **closing,
        "blockers": [
            str(
                gap.get("obligation_id")
                or (gap.get("missing") or ["obligations_empty"])[0]
            )
            for gap in closing.get("gaps") or ()
        ],
        "registration_problems": [],
    }


def _run_report_writer(
    engagement_id: str,
    actor_id: str = "system",
    *,
    regenerate: bool = False,
    include_missions: bool = True,
    content_watermark: str = "",
    runtime,
) -> dict[str, Any]:
    """Run the report-writing stage: LLM generates mature Chinese reports
    from the evidence dossier, validated and persisted as drafts."""
    # V2-D B2: the top-level report finalize is gated by the completion
    # invariant. Only the normal Host-completion path is gated; aborted
    # (failed/cancelled) or ASM-only engagements still report what they have.
    host_runs = runtime.active_store.list_host_runs(engagement_id)
    normal_terminal = bool(host_runs) and all(
        str(getattr(run, "status", "") or "").lower() in {"completed", "succeeded"}
        for run in host_runs
    )
    if normal_terminal:
        try:
            events = runtime.active_store.list_events(engagement_id)
            event_rows: list[dict[str, Any]] = []
            for event in events:
                if hasattr(event, "model_dump"):
                    event_rows.append(event.model_dump(mode="json"))
                elif isinstance(event, dict):
                    event_rows.append(dict(event))
            event_dicts = tuple(event_rows)
            host_readiness = _host_target_report_readiness(event_dicts)
            if host_readiness is not None:
                ready, open_host_ids = host_readiness
                if not ready:
                    return {
                        "status": "blocked",
                        "engagement_id": engagement_id,
                        "reason": "completion_invariant_not_met",
                        "retryable": False,
                        "blockers": list(open_host_ids[:20]),
                    }
                # A completed target-level Host session owns its completion
                # invariant.  Stage-1 candidate hypotheses remain visible
                # coverage gaps, but they are not work the Host report writer
                # may silently verify or use to block the Host result.
                advisory = {"ready": True, "blockers": [], "registration_problems": []}
            else:
                advisory = _obligation_close_advisory(
                    engagement_id,
                    event_dicts,
                    runtime=runtime,
                )
            if not advisory["ready"] and advisory.get("registration_problems"):
                return {
                    "status": "blocked",
                    "engagement_id": engagement_id,
                    "reason": "model_channel_without_identity",
                    "retryable": False,
                    "blockers": [str(item or "model_channel_without_identity") for item in advisory["registration_problems"]],
                }
            if not advisory["ready"]:
                return {
                    "status": "blocked",
                    "engagement_id": engagement_id,
                    "reason": "completion_invariant_not_met",
                    "retryable": False,
                    "blockers": list(advisory["blockers"][:20]),
                }
        except Exception as exc:  # noqa: BLE001 - fail closed on unknown completion
            return {
                "status": "blocked",
                "engagement_id": engagement_id,
                "reason": "completion_projection_failed",
                "retryable": True,
                "blockers": [
                    f"completion_projection_failed:{type(exc).__name__}"
                ],
            }
    if not regenerate:
        existing = runtime.active_store.list_events(engagement_id)
        if any(
            str(
                event.get("event_type")
                if isinstance(event, Mapping)
                else getattr(event, "event_type", "")
            )
            == "agent_runtime.report_writer_completed"
            for event in existing
        ):
            _complete_report_writer_visibility_tasks(
                engagement_id,
                actor_id=actor_id,
                runtime=runtime,
            )
            return {"status": "already_completed", "engagement_id": engagement_id}
    try:
        status = runtime.active_model_config_store.get_role_status("report_writer")
        if not getattr(status, "configured", False):
            status = runtime.active_model_config_store.get_role_status("host_pentest")
        for secret_key, secret_value in runtime.active_model_config_store.secret_environment().items():
            os.environ.setdefault(secret_key, secret_value)
        config = LLMConfig(
            provider=status.provider,
            base_url=status.base_url or "",
            api_path=status.api_path or "/chat/completions",
            model=status.model,
            auth_env=status.auth_env or "",
            backend=status.backend or "auto",
            timeout_seconds=300.0,
            # The report is composed from bounded sections and row batches.
            # Giving every component the whole 16K Host budget let one section
            # consume the cap and stall the writer for minutes.  This is a
            # per-component contract, not the total report size.
            max_output_tokens=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            reasoning_effort="low",
            max_retries=0,
        )
        provider = build_provider(config)
    except Exception as exc:  # noqa: BLE001
        print(f"[report-writer] model config unavailable: {type(exc).__name__}: {exc}", flush=True)
        return {"status": "skipped_no_model", "engagement_id": engagement_id}

    response_language = _resolve_engagement_report_language(
        engagement_id,
        runtime=runtime,
    )
    _benchmark_proof_submission(engagement_id, actor_id=actor_id, runtime=runtime)
    dossier = _report_writer_dossier(engagement_id, response_language, runtime=runtime)
    results_report = current_engagement_report(
        engagement_id,
        response_language=response_language,
        report_kind="results", runtime=runtime
    )
    audit_report = current_engagement_report(
        engagement_id,
        response_language=response_language,
        report_kind="audit", runtime=runtime
    )
    results_report = _link_project_report_to_host_conversation(
        results_report,
        host_runs=host_runs,
    )
    audit_report = _link_project_report_to_host_conversation(
        audit_report,
        host_runs=host_runs,
    )
    # `regenerate` is an explicit request to author a fresh body. Reusing an
    # open draft merely because its factual source has not moved would make
    # the operation a no-op and leave a known-bad narrative permanently on
    # screen. Automatic retries still reuse an existing kind to avoid paying
    # twice when only the other kind failed.
    reused_results = (
        None
        if regenerate
        else _current_open_report_at_source(
            results_report,
            active_store=runtime.active_store,
        )
    )
    reused_audit = (
        None
        if regenerate
        else _current_open_report_at_source(
            audit_report,
            active_store=runtime.active_store,
        )
    )

    results_markdown = (
        reused_results[0].markdown
        if reused_results is not None
        else ""
    )
    audit_markdown = (
        reused_audit[0].markdown
        if reused_audit is not None
        else ""
    )
    writer_usage_sink = _hook_sink(runtime.active_store, engagement_id, actor_id)
    results_narrative_source = "reused" if reused_results is not None else "model"
    audit_narrative_source = "reused" if reused_audit is not None else "model"
    if reused_results is not None:
        results_note = (
            "Report Writer Agent reused the current results report "
            "(same factual source)."
        )
    else:
        try:
            results_markdown = _report_writer_full_markdown(
                provider,
                dossier,
                "results",
                response_language=response_language,
                usage_sink=writer_usage_sink,
                provider_name=str(status.provider or ""),
                model_name=str(status.model or ""),
                output_token_limit=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            )
            results_note = "Report Writer Agent generated full results report (LLM)."
        except Exception as exc:  # noqa: BLE001
            print(f"[report-writer] results LLM generation failed: {type(exc).__name__}: {exc}", flush=True)
            results_markdown = _deterministic_report_markdown(results_report)
            if results_markdown.strip():
                results_narrative_source = "deterministic_fallback"
                results_note = (
                    "Report Writer deterministic fallback (results LLM generation failed); "
                    "complete fact-only structured report."
                )
            else:
                results_narrative_source = "missing"
                results_note = "Report Writer results body missing."
    if reused_audit is not None:
        audit_note = (
            "Report Writer Agent reused the current audit report "
            "(same factual source)."
        )
    else:
        try:
            audit_markdown = _report_writer_full_markdown(
                provider,
                dossier,
                "audit",
                response_language=response_language,
                usage_sink=writer_usage_sink,
                provider_name=str(status.provider or ""),
                model_name=str(status.model or ""),
                output_token_limit=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            )
            audit_note = "Report Writer Agent generated full audit report (LLM)."
        except Exception as exc:  # noqa: BLE001
            print(f"[report-writer] audit LLM generation failed: {type(exc).__name__}: {exc}", flush=True)
            audit_markdown = _deterministic_report_markdown(audit_report)
            if audit_markdown.strip():
                audit_narrative_source = "deterministic_fallback"
                audit_note = (
                    "Report Writer deterministic fallback (audit LLM generation failed); "
                    "complete fact-only structured report."
                )
            else:
                audit_narrative_source = "missing"
                audit_note = "Report Writer audit body missing."
    # A kind whose model call produced nothing persists **nothing**.  A report body is the
    # model's: the platform has no body to fall back to, and the old
    # deterministic fallback persisted a platform-assembled file, which made a template the
    # deliverable.  The failure is recorded below and the operator's honest state is "no report
    # yet" -- which the console and the export both say.
    results_draft = audit_draft = None
    if results_markdown.strip():
        if reused_results is not None:
            results_report, results_draft = reused_results
        else:
            results_report = _report_with_full_markdown(results_report, results_markdown)
            results_draft = _create_persisted_report_draft(
                results_report,
                actor_id=actor_id,
                note=results_note,
                in_place=True,
                attach_narrative=False,
                active_model_config_store=runtime.active_model_config_store,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
    else:
        print(
            f"[report-writer] no model-authored results report for {engagement_id}; nothing persisted",
            flush=True,
        )
    if audit_markdown.strip():
        if reused_audit is not None:
            audit_report, audit_draft = reused_audit
        else:
            audit_report = _report_with_full_markdown(audit_report, audit_markdown)
            audit_draft = _create_persisted_report_draft(
                audit_report,
                actor_id=actor_id,
                note=audit_note,
                in_place=True,
                attach_narrative=False,
                active_model_config_store=runtime.active_model_config_store,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
    else:
        print(
            f"[report-writer] no model-authored audit report for {engagement_id}; nothing persisted",
            flush=True,
        )
    results_draft = _finalize_report_writer_draft_if_complete(
        results_draft,
        actor_id=actor_id,
        allow_finalize=normal_terminal,
        active_settings=runtime.active_settings,
        active_store=runtime.active_store,
    )
    audit_draft = _finalize_report_writer_draft_if_complete(
        audit_draft,
        actor_id=actor_id,
        allow_finalize=normal_terminal,
        active_settings=runtime.active_settings,
        active_store=runtime.active_store,
    )
    # Archive the daemon's deterministic en-US template families now that
    # mature LLM drafts exist in the UI-language families.  The template
    # families would otherwise keep an open draft visible next to the
    # mature report (and 100+ old revisions in the Web list).
    if results_draft is not None:
        _supersede_legacy_template_revisions(
            engagement_id=engagement_id,
            mission_id="",
            conversation_id="",
            mature_document_id=results_draft.document_id,
            superseded_by=results_draft.report_id,
            actor_id=actor_id,
            active_store=runtime.active_store,
        )
    if audit_draft is not None:
        _supersede_legacy_template_revisions(
            engagement_id=engagement_id,
            mission_id="",
            conversation_id="",
            mature_document_id=audit_draft.document_id,
            superseded_by=audit_draft.report_id,
            actor_id=actor_id,
            active_store=runtime.active_store,
        )
    mission_report_ids: list[dict[str, Any]] = []
    try:
        projection = current_mission_projection(engagement_id, runtime=runtime)
        missions = tuple(projection.missions) if include_missions else ()
    except Exception as exc:  # noqa: BLE001 - best-effort mission reports
        print(f"[report-writer] mission projection unavailable: {type(exc).__name__}: {exc}", flush=True)
        missions = ()
    for mission in missions:
        mission_id = str(getattr(mission, "mission_id", "") or "")
        if not mission_id:
            continue
        try:
            mission_dossier = _report_writer_dossier(engagement_id, response_language, mission_id=mission_id, runtime=runtime)
            mission_results = current_mission_report(
                mission_id,
                response_language=response_language,
                report_kind="results", runtime=runtime
            )
            mission_audit = current_mission_report(
                mission_id,
                response_language=response_language,
                report_kind="audit", runtime=runtime
            )
            # Same rule as the project level: no model body, nothing persisted for that kind.
            mission_results_md = _report_writer_full_markdown(
                provider,
                mission_dossier,
                "results",
                response_language=response_language,
                usage_sink=writer_usage_sink,
                provider_name=str(status.provider or ""),
                model_name=str(status.model or ""),
                output_token_limit=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            )
            mission_audit_md = _report_writer_full_markdown(
                provider,
                mission_dossier,
                "audit",
                response_language=response_language,
                usage_sink=writer_usage_sink,
                provider_name=str(status.provider or ""),
                model_name=str(status.model or ""),
                output_token_limit=REPORT_WRITER_COMPONENT_OUTPUT_TOKENS,
            )
            mission_results_draft = mission_audit_draft = None
            if mission_results_md.strip():
                mission_results = _report_with_full_markdown(mission_results, mission_results_md)
                mission_results_draft = _create_persisted_report_draft(
                    mission_results,
                    actor_id=actor_id,
                    note="Report Writer Agent generated full mission results report (LLM).",
                    in_place=True,
                    attach_narrative=False,
                    active_model_config_store=runtime.active_model_config_store,
                    active_settings=runtime.active_settings,
                    active_store=runtime.active_store,
                )
            else:
                print(
                    f"[report-writer] no model-authored mission results report for {mission_id}; nothing persisted",
                    flush=True,
                )
            if mission_audit_md.strip():
                mission_audit = _report_with_full_markdown(mission_audit, mission_audit_md)
                mission_audit_draft = _create_persisted_report_draft(
                    mission_audit,
                    actor_id=actor_id,
                    note="Report Writer Agent generated full mission audit report (LLM).",
                    in_place=True,
                    attach_narrative=False,
                    active_model_config_store=runtime.active_model_config_store,
                    active_settings=runtime.active_settings,
                    active_store=runtime.active_store,
                )
            else:
                print(
                    f"[report-writer] no model-authored mission audit report for {mission_id}; nothing persisted",
                    flush=True,
                )
            mission_results_draft = _finalize_report_writer_draft_if_complete(
                mission_results_draft,
                actor_id=actor_id,
                allow_finalize=normal_terminal,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
            mission_audit_draft = _finalize_report_writer_draft_if_complete(
                mission_audit_draft,
                actor_id=actor_id,
                allow_finalize=normal_terminal,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
            if mission_results_draft is not None:
                _supersede_legacy_template_revisions(
                    engagement_id=engagement_id,
                    mission_id=mission_id,
                    conversation_id=str(getattr(mission_results, "conversation_id", "") or ""),
                    mature_document_id=mission_results_draft.document_id,
                    superseded_by=mission_results_draft.report_id,
                    actor_id=actor_id,
                    active_store=runtime.active_store,
                )
            if mission_audit_draft is not None:
                _supersede_legacy_template_revisions(
                    engagement_id=engagement_id,
                    mission_id=mission_id,
                    conversation_id=str(getattr(mission_audit, "conversation_id", "") or ""),
                    mature_document_id=mission_audit_draft.document_id,
                    superseded_by=mission_audit_draft.report_id,
                    actor_id=actor_id,
                    active_store=runtime.active_store,
                )
            _remember_mission_report_scope(
                mission_id,
                mission_results.engagement_id,
                mission_results.conversation_id,
            )
            mission_report_ids.append(
                {
                    "mission_id": mission_id,
                    "mission_type": str(getattr(mission, "mission_type", "") or ""),
                    "results_report_id": (
                        mission_results_draft.report_id if mission_results_draft is not None else ""
                    ),
                    "audit_report_id": (
                        mission_audit_draft.report_id if mission_audit_draft is not None else ""
                    ),
                }
            )
        except Exception as exc:  # noqa: BLE001 - one mission failure must not drop the project reports
            print(f"[report-writer] mission {mission_id} generation failed: {type(exc).__name__}: {exc}", flush=True)
    mission_results_report_ids = tuple(
        str(item.get("results_report_id") or "")
        for item in mission_report_ids
        if str(item.get("results_report_id") or "").strip()
    )
    mission_audit_report_ids = tuple(
        str(item.get("audit_report_id") or "")
        for item in mission_report_ids
        if str(item.get("audit_report_id") or "").strip()
    )
    has_results_report = results_draft is not None or bool(mission_results_report_ids)
    has_audit_report = audit_draft is not None or bool(mission_audit_report_ids)
    event_payload = {
        "schema_version": "netsec.report_writer/3",
        # Empty means "the model produced no body for this kind", which is a fact the reader
        # has to be able to see: nothing was persisted and the export will say so.
        "results_report_id": results_draft.report_id if results_draft is not None else "",
        "audit_report_id": audit_draft.report_id if audit_draft is not None else "",
        "mission_report_ids": mission_report_ids,
        "results_narrative_source": results_narrative_source,
        "audit_narrative_source": audit_narrative_source,
        "language": response_language,
        "content_watermark": content_watermark
        or _report_draft_watermark(engagement_id, runtime=runtime),
        "results_lifecycle_status": (
            str(getattr(results_draft, "lifecycle_status", "") or "")
            if results_draft is not None
            else ""
        ),
        "results_is_partial": (
            bool(getattr(results_draft, "is_partial", False))
            if results_draft is not None
            else True
        ),
        "results_partial_reason": (
            str(getattr(results_draft, "partial_reason", "") or "")
            if results_draft is not None
            else "report_writer_results_body_missing"
        ),
    }
    if not has_results_report:
        emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.report_writer_deferred",
            actor=actor_id,
            payload={
                **event_payload,
                "reason": "report_writer_model_body_missing",
                "blockers": ["report_writer_model_body_missing"],
            },
        )
        return {
            "status": "deferred",
            "reason": "report_writer_model_body_missing",
            "blockers": ["report_writer_model_body_missing"],
            "engagement_id": engagement_id,
            "results_report_id": "",
            "audit_report_id": event_payload["audit_report_id"],
            "mission_report_ids": mission_report_ids,
        }
    if not has_audit_report:
        emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.report_writer_deferred",
            actor=actor_id,
            payload={
                **event_payload,
                "reason": "report_writer_audit_body_missing",
                "blockers": ["report_writer_audit_body_missing"],
            },
        )
        return {
            "status": "deferred",
            "reason": "report_writer_audit_body_missing",
            "blockers": ["report_writer_audit_body_missing"],
            "engagement_id": engagement_id,
            "results_report_id": event_payload["results_report_id"],
            "audit_report_id": "",
            "mission_report_ids": mission_report_ids,
        }
    emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type="agent_runtime.report_writer_completed",
        actor=actor_id,
        payload=event_payload,
    )
    _complete_report_writer_visibility_tasks(
        engagement_id,
        actor_id=actor_id,
        runtime=runtime,
    )
    return {
        "status": "completed",
        "engagement_id": engagement_id,
        "results_report_id": results_draft.report_id if results_draft is not None else "",
        "audit_report_id": audit_draft.report_id if audit_draft is not None else "",
        "mission_report_ids": mission_report_ids,
    }


def _complete_report_writer_visibility_tasks(
    engagement_id: str,
    *,
    actor_id: str,
    runtime: Any,
) -> int:
    """Close every stale direct writer row after a successful authoring pass."""

    try:
        snapshot = current_engagement_agent_runtime(
            engagement_id,
            lightweight=True,
            active_model_config_store=runtime.active_model_config_store,
            active_store=runtime.active_store,
        )
    except Exception as exc:  # noqa: BLE001 - report content is authoritative
        print(
            f"[report-writer] visibility cleanup failed {engagement_id}: "
            f"{type(exc).__name__}: {exc}",
            flush=True,
        )
        return 0
    closed = 0
    for task in snapshot.tasks:
        if str(task.worker_kind or "") != "report_writer":
            continue
        if str(task.status or "") in {"completed", "failed", "cancelled"}:
            continue
        emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            payload={
                "task_id": task.task_id,
                "update": {
                    "status": "completed",
                    "blockers": [],
                    "next_action": "report_writer_completed",
                    "metadata": {
                        "report_writer_completed": True,
                        "report_writer_status": "completed",
                        "retryable": False,
                        "failure_category": "",
                    },
                },
            },
        )
        closed += 1
    return closed


def _enqueue_report_writer(engagement_id: str, actor_id: str = "system", *, runtime) -> None:
    """Queue and immediately launch the dedicated report-writing stage.

    The report writer is a first-class orchestration role: it runs after
    the Host run reaches a terminal state and the evidence is synced.  The
    ready runtime task is created for visibility/audit, and generation is
    launched directly in a background thread (single-flight per
    engagement) instead of waiting for the next daemon poll -- the daemon
    dispatch remains only an idempotent fallback."""
    try:
        # Only enqueue after the Host run reaches a terminal state, *or* while it
        # is parked as ``paused``: decision 7 says a budget stop may publish what
        # has been established so far, and the report marks itself partial (with
        # the event watermark) so nobody reads it as final.  The ASM stage's
        # graph completions still must not trigger a premature report -- that
        # case has no host run at all.
        host_runs = runtime.active_store.list_host_runs(engagement_id)
        if not any(
            str(run.status or "").lower()
            in {
                "completed",
                "succeeded",
                "budget_exhausted",
                "failed",
                "cancelled",
                "paused",
            }
            for run in host_runs
        ):
            return
        with runtime.report_writer_single_flight_guard:
            writer_lock = runtime.report_writer_single_flight.setdefault(
                engagement_id,
                threading.Lock(),
            )
        if writer_lock.locked():
            # A content-changing event can arrive while the current direct
            # writer is still inside its model call.  Queueing another task and
            # thread for the same engagement is redundant; the current writer's
            # dossier is rebuilt from the event store at call time.
            return
        existing = runtime.active_store.list_events(engagement_id)
        prior_writer_completed = any(
            str(event.event_type or "") == "agent_runtime.report_writer_completed"
            for event in existing
        )
        # One launch per content watermark.  A parked (`paused`) Host run is a state that may
        # publish, so an advance during the park used to launch a fresh model pass each time:
        # the same facts produced "Report Writer Agent generated full mission results report"
        # (and the audit one) again and again.  Nothing new on the event stream means nothing
        # new for the writer to say.
        watermark = _report_draft_watermark(engagement_id, runtime=runtime)
        if watermark and _report_writer_watermarks.get(engagement_id) == watermark:
            return
        prior_content_watermark = ""
        completion_index = -1
        for index in range(len(existing) - 1, -1, -1):
            event = existing[index]
            if str(event.event_type or "") != "agent_runtime.report_writer_completed":
                continue
            completion_index = index
            payload = getattr(event, "payload", None)
            if isinstance(payload, Mapping):
                prior_content_watermark = str(
                    payload.get("content_watermark") or ""
                ).strip()
            break
        legacy_completion_watermark = ""
        if completion_index >= 0 and not prior_content_watermark:
            for event in reversed(existing[:completion_index]):
                if _is_report_maintenance_event(event):
                    continue
                legacy_completion_watermark = str(
                    getattr(event, "event_id", "") or ""
                )
                break
        completed_watermark = prior_content_watermark or legacy_completion_watermark
        if watermark and completed_watermark == watermark:
            # The watermark is persisted on the completion event so a process
            # restart does not mistake an already-reported fact stream for new
            # work and spend another model pass on identical prose.
            _report_writer_watermarks[engagement_id] = watermark
            return
        # A completed writer is not a terminal tombstone for the project.  A
        # resumed Host run can add evidence or fail after the first draft.  A
        # changed watermark must be allowed to author and persist a new
        # revision; the old blanket "any completion" return left the visible
        # report frozen at an earlier, now-false process state.
        regenerate = prior_writer_completed
        revision_key = hashlib.sha256(
            str(watermark or "initial").encode("utf-8")
        ).hexdigest()[:12]
        task_id = f"task.report.writer.{engagement_id}.{revision_key}"
        # A direct report task from a previous process can remain ready after
        # the process dies.  The daemon then calls this enqueue route once per
        # poll, and each call created another revision task while the old one
        # stayed ready.  Supersede non-terminal report tasks when a new content
        # watermark actually earns a new authoring pass.
        try:
            runtime_snapshot = current_engagement_agent_runtime(
                engagement_id,
                lightweight=True,
                active_model_config_store=runtime.active_model_config_store,
                active_store=runtime.active_store,
            )
        except Exception:  # noqa: BLE001 - cleanup is best-effort
            runtime_snapshot = None
        for stale_task in (
            runtime_snapshot.tasks if runtime_snapshot is not None else ()
        ):
            if (
                str(stale_task.task_id or "") == task_id
                or str(stale_task.worker_kind or "") != "report_writer"
                or str(stale_task.status or "").lower()
                not in {"planned", "ready", "running", "waiting_user", "deferred", "blocked"}
            ):
                continue
            emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                payload={
                    "task_id": stale_task.task_id,
                    "update": {
                        "status": "cancelled",
                        "next_action": "report_writer_superseded",
                        "metadata": {
                            "report_writer_completed": False,
                            "report_writer_status": "superseded",
                            "superseded_by_task_id": task_id,
                        },
                    },
                },
            )
        task_payload = {
            "task_id": task_id,
            "engagement_id": engagement_id,
            "agent_role": "report_writer",
            "title": "Report Writer: mature results/audit reports",
            "objective": "Generate mature results and audit reports for the project and its ASM/Host missions from the evidence dossier.",
            # Direct execution owns this row from creation. A transient `ready`
            # state let the daemon claim and then reap the same writer task while
            # the direct thread was still generating the report.
            "status": "running",
            "phase": "report_writer",
            "worker_kind": "report_writer",
            "session_id": f"session.{engagement_id}.report_writer.main",
            "conversation_id": f"session.{engagement_id}.report_writer.main",
            "priority": 90,
            "metadata": {
                "source": "report_writer",
                "report_writer": True,
                "report_writer_direct_launch": True,
                "execution_owner": "control_plane_direct",
                "engagement_id": engagement_id,
            },
        }
        emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.task_created",
            actor=actor_id,
            mission_id=task_payload.get("mission_id") or None,
            conversation_id=task_payload.get("conversation_id") or None,
            graph_run_id=task_payload.get("graph_run_id") or None,
            payload={"task": task_payload},
        )
        # The direct writer owns this visibility row while it is running. Without
        # this transition the embedded daemon can see a ready report_writer task
        # and start a second generic worker while the direct generation thread is
        # still inside its model call.
        emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            mission_id=task_payload.get("mission_id") or None,
            conversation_id=task_payload.get("conversation_id") or None,
            graph_run_id=task_payload.get("graph_run_id") or None,
            payload={
                "task_id": task_id,
                "update": {
                    "status": "running",
                    "next_action": "direct_report_writer_running",
                    "metadata": {
                        "report_writer_direct_launch": True,
                    },
                },
            },
        )

        def _run_report_writer_direct() -> None:
            """Run the report writer once and mark the runtime task complete."""
            task_marked_terminal = False
            try:
                with runtime.report_writer_single_flight_guard:
                    lock = runtime.report_writer_single_flight.setdefault(engagement_id, threading.Lock())
                with lock:
                    # Mission reports are already authored by the embedded stage
                    # worker at each mission boundary.  The project writer owns the
                    # cross-mission results/audit documents only; re-projecting every
                    # mission here duplicated model calls and could hold the direct
                    # task open for several minutes after the project reports existed.
                    result = _run_report_writer(
                        engagement_id,
                        actor_id=actor_id,
                        include_missions=False,
                        regenerate=regenerate,
                        content_watermark=watermark,
                        runtime=runtime,
                    )
                status = str((result or {}).get("status") or "")
                if status not in {"completed", "already_completed", "skipped_no_model"}:
                    print(f"[report-writer] direct run {engagement_id}: status={status}", flush=True)
                if watermark and status not in {"completed", "already_completed"}:
                    # A failed/deferred authoring pass did not publish the
                    # current facts.  Release the launch latch so the next
                    # scheduler pass can retry instead of silently preserving
                    # an obsolete report forever.
                    with runtime.report_writer_single_flight_guard:
                        if _report_writer_watermarks.get(engagement_id) == watermark:
                            _report_writer_watermarks.pop(engagement_id, None)
                if status in {"completed", "already_completed"}:
                    _complete_report_writer_visibility_tasks(
                        engagement_id,
                        actor_id=actor_id,
                        runtime=runtime,
                    )
                task_status = (
                    "completed"
                    if status in {"completed", "already_completed"}
                    else "blocked"
                    if status in {"skipped_no_model", "blocked"}
                    else "deferred"
                )
                try:
                    if task_status != "completed":
                        emit_control_plane_event(runtime.active_store,
                            engagement_id,
                            event_type="agent_runtime.task_updated",
                            actor=actor_id,
                            payload={
                                "task_id": task_id,
                                "update": {
                                    "status": task_status,
                                    "blockers": [
                                        str(item)
                                        for item in (result or {}).get("blockers", ())
                                        if str(item)
                                    ],
                                    "next_action": str((result or {}).get("reason") or status),
                                    "metadata": {
                                        "report_writer_completed": False,
                                        "report_writer_status": status,
                                        "retryable": bool((result or {}).get("retryable", True)),
                                        "failure_category": str((result or {}).get("reason") or ""),
                                    },
                                },
                            },
                        )
                    task_marked_terminal = True
                except Exception as exc:  # noqa: BLE001 - best-effort mark-complete
                    print(
                        f"[report-writer] mark-complete {task_id}: {type(exc).__name__}: {exc}",
                        flush=True,
                    )
            except Exception as exc:  # noqa: BLE001 - one failure must not break the request
                if watermark:
                    with runtime.report_writer_single_flight_guard:
                        if _report_writer_watermarks.get(engagement_id) == watermark:
                            _report_writer_watermarks.pop(engagement_id, None)
                print(
                    f"[report-writer] background run failed {engagement_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
                try:
                    emit_control_plane_event(
                        runtime.active_store,
                        engagement_id,
                        event_type="agent_runtime.task_updated",
                        actor=actor_id,
                        payload={
                            "task_id": task_id,
                            "update": {
                                "status": "deferred",
                                "blockers": ["report_writer_background_failed"],
                                "next_action": "retry_report_writer_after_reading_the_error",
                                "metadata": {
                                    "report_writer_completed": False,
                                    "report_writer_status": "background_failed",
                                },
                            },
                        },
                    )
                    task_marked_terminal = True
                except Exception:  # noqa: BLE001 - preserve the original failure
                    pass
            finally:
                if not task_marked_terminal:
                    try:
                        emit_control_plane_event(
                            runtime.active_store,
                            engagement_id,
                            event_type="agent_runtime.task_updated",
                            actor=actor_id,
                            payload={
                                "task_id": task_id,
                                "update": {
                                    "status": "deferred",
                                    "blockers": ["report_writer_process_interrupted"],
                                    "next_action": "retry_report_writer_after_process_interruption",
                                    "metadata": {
                                        "report_writer_completed": False,
                                        "report_writer_status": "process_interrupted",
                                    },
                                },
                            },
                        )
                    except Exception:  # noqa: BLE001 - preserve the original failure
                        pass
                # Report generation builds and discards a large dossier,
                # markdown body and provider message graph.  Reclaim that cycle
                # once the background writer exits instead of carrying it until
                # an unrelated later allocation happens to trigger collection.
                try:
                    gc.collect()
                    # glibc otherwise retains released report/knowledge arenas
                    # as RSS even after the Python objects are unreachable.
                    import ctypes

                    libc = ctypes.CDLL("libc.so.6")
                    libc.malloc_trim(0)
                except Exception:  # noqa: BLE001 - cleanup is best-effort
                    pass

        if watermark:
            # Latch on the watermark that authorised this launch, so the next advance of an
            # unchanged event stream does not start another model pass.  Recorded here, not in
            # the thread, because the point is to bound the *launches*.  Set it before starting
            # the thread so an immediate failure cannot race its own release.
            _report_writer_watermarks[engagement_id] = watermark
        writer_thread = threading.Thread(
            target=_run_report_writer_direct,
            name=f"report-writer:{engagement_id[:12]}",
            daemon=True,
        )
        try:
            writer_thread.start()
        except Exception as exc:  # noqa: BLE001 - visibility row must not stay running
            if watermark:
                _report_writer_watermarks.pop(engagement_id, None)
            emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                payload={
                    "task_id": task_id,
                    "update": {
                        "status": "deferred",
                        "blockers": ["report_writer_thread_start_failed"],
                        "next_action": "retry_report_writer_after_worker_capacity_recovers",
                        "metadata": {
                            "report_writer_completed": False,
                            "report_writer_status": "thread_start_failed",
                            "failure_category": type(exc).__name__,
                        },
                    },
                },
            )
            print(
                f"[report-writer] thread start failed {engagement_id}: "
                f"{type(exc).__name__}: {exc}",
                flush=True,
            )
    except Exception as exc:  # noqa: BLE001 - best-effort queue
        print(f"[report-writer] enqueue failed {engagement_id}: {type(exc).__name__}: {exc}", flush=True)


def _reconcile_interrupted_report_writer_tasks(
    *,
    runtime: Any,
    created_before: datetime | None = None,
) -> None:
    """Close direct writer tasks whose in-process thread died on restart."""

    for engagement in runtime.active_store.list_engagements():
        engagement_id = str(getattr(engagement, "engagement_id", "") or "")
        if not engagement_id:
            continue
        try:
            snapshot = current_engagement_agent_runtime(
                engagement_id,
                lightweight=True,
                active_model_config_store=runtime.active_model_config_store,
                active_store=runtime.active_store,
            )
        except Exception as exc:  # noqa: BLE001 - startup reconciliation is best effort
            print(
                f"[report-writer] startup reconciliation failed for {engagement_id}: "
                f"{type(exc).__name__}: {exc}",
                flush=True,
            )
            continue
        for task in snapshot.tasks:
            metadata = task.metadata if isinstance(task.metadata, dict) else {}
            if created_before is not None:
                try:
                    task_created_at = datetime.fromisoformat(
                        str(getattr(task, "created_at", "") or "").replace("Z", "+00:00")
                    )
                except (TypeError, ValueError):
                    task_created_at = None
                if task_created_at is not None and task_created_at >= created_before:
                    # The startup reconcile thread can take minutes on large
                    # runtimes. A writer launched after startup belongs to this
                    # process and must not be mistaken for a restart orphan.
                    continue
            if (
                str(task.worker_kind or "") != "report_writer"
                or str(task.status or "") != "running"
                or not bool(metadata.get("report_writer_direct_launch"))
            ):
                continue
            emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor="system",
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "status": "deferred",
                        "next_action": "retry_report_writer_after_restart",
                        "blockers": ["report_writer_process_interrupted"],
                        "metadata": {
                            "report_writer_completed": False,
                            "report_writer_status": "process_interrupted",
                            "retryable": True,
                        },
                    },
                },
            )
            with runtime.report_writer_single_flight_guard:
                _report_writer_watermarks.pop(engagement_id, None)


#: engagement id -> newest non-report event the open report drafts were refreshed against.
#: In-process on purpose: after a restart the first call rebuilds once, which is cheaper than
#: persisting the watermark and having it disagree with the event stream.
_report_draft_watermarks: dict[str, str] = {}

#: engagement id -> newest non-report event the report *writer* was last launched for.  The
#: writer is a model pass that authors the results and audit reports; launching it again for
#: an event stream that has not moved re-writes the same prose.  Measured 2026-09-21 on a run
#: whose Host run was parked `paused` (which is one of the states that may publish): every
#: graph advance launched another writer pass, and each one minted a results and an audit
#: draft.  The launch stays idempotent per content watermark instead.
_report_writer_watermarks: dict[str, str] = {}

#: Events a graph advance or stage projection writes by itself, whether or not they changed
#: anything. The watermark skips exactly these: they moved it on every advance of a run whose facts
#: were frozen, so the model writer re-ran every couple of minutes (measured on the fourth
#: acceptance run, 2026-09-21: drafts at 09:48, 09:49, 09:51, 09:53, 09:54, 10:03 and 10:08).
#: Deliberately narrow: a worker turn or a task update *can* carry news, so those stay in.
_REPORT_WATERMARK_PLUMBING_EVENTS: frozenset[str] = frozenset(
    {
        "agent_framework.graph_run",
        "agent_framework.service_handler_executed",
        "agent_runtime.worker_pool_configured",
        "agent_runtime.production_service_handler_completed",
        # R170 showed that a late Stage-1 summary can arrive after the Host is
        # already terminal and the report writer has completed. It is a
        # projection of facts that were already in the handoff, not a new
        # security fact, but moving the watermark made the completed writer
        # reopen and author the same report a second time.
        "stage1.prioritisation.recorded",
        "stage1.summary",
    }
)


def _maybe_auto_report_drafts(engagement_id: str, actor_id: str = "system", *, runtime) -> None:
    """Auto-maintain report drafts when a stage completes.

    Reports are projections of durable state. At stage boundaries the
    system freezes a draft so the operator can review/finalize it; a
    second stage completion updates the live summary but does not spam new
    draft revisions while one is already open.

    The maintenance has one cheap gate in front of it, because the body below *rebuilds the
    whole report* to compare it (``current_mission_report`` / ``current_engagement_report``
    replay every event), and the graph advance calls it on *every* advance.  Measured
    2026-09-21 on the live run: one advance did not finish inside 150s, a single ``/report``
    read took 77s (91s on another engagement), and py-spy caught nine concurrent advance
    handlers with several inside this rebuild -- one holding the GIL in a deepcopy.  A report
    can only change when a non-report event arrives, so the gate is the newest event that is
    not one of this maintenance's own writes.
    """
    response_language = _resolve_engagement_report_language(
        engagement_id,
        runtime=runtime,
    )
    watermark = _report_draft_watermark(engagement_id, runtime=runtime)
    if watermark and _report_draft_watermarks.get(engagement_id) == watermark:
        return
    latch_watermark = True
    try:
        projection = current_mission_projection(engagement_id, runtime=runtime)
        for mission in projection.missions:
            conversation_id = mission.primary_conversation_id or ""
            lifecycle = _report_lifecycle_projection(
                engagement_id=engagement_id,
                mission_id=mission.mission_id,
                conversation_id=conversation_id,
                document_id=report_document_id(engagement_id, mission.mission_id, conversation_id, response_language),
                active_store=runtime.active_store,
            )
            open_revisions = tuple(item for item in lifecycle.revisions if item.status in {"draft", "in_review"})
            if open_revisions:
                # An open draft is refreshed only when the underlying
                # content actually changed (e.g. ASM re-run added findings,
                # Host terminal evidence synced).  Unchanged drafts are
                # left alone to avoid revision spam.
                prior = _report_snapshot_by_id(open_revisions[0].report_id, active_store=runtime.active_store)
                live_refresh = current_mission_report(
                    mission.mission_id,
                    conversation_id=conversation_id,
                    response_language=response_language, runtime=runtime
                )
                if _report_result_signature(prior) == _report_result_signature(live_refresh):
                    continue
                if _report_material_regresses(prior, live_refresh):
                    continue
                # ...but a *finding-level* change is what earns a new frozen
                # revision.  Process prose, counters and event growth change the
                # signature on every stage boundary, which is how one Stage-1 run
                # produced 7 `report.draft_created` / 5 `report.superseded`
                # events.  Measured live on eng_v2d_accept_20260914_dvwa_full_r3.
                if _report_material_signal(prior) == _report_material_signal(live_refresh):
                    continue
                _create_persisted_report_draft(
                    live_refresh,
                    actor_id=actor_id,
                    note="Auto draft refreshed in place on content change",
                    in_place=True,
                    active_model_config_store=runtime.active_model_config_store,
                    active_settings=runtime.active_settings,
                    active_store=runtime.active_store,
                )
                continue
            if mission.report_status:
                # Finalized/in-review reports are not auto-refreshed.
                continue
            terminal = mission.status in {"completed", "failed", "cancelled"}
            if mission.mission_type is MissionType.HOST_PENTEST:
                run_ids = set(mission.host_run_ids)
                mission_runs = tuple(
                    run
                    for run in runtime.active_store.list_host_runs(engagement_id)
                    if run.run_id in run_ids
                )
                terminal = bool(mission_runs) and all(
                    str(getattr(run.status, "value", run.status))
                    in {"succeeded", "budget_exhausted", "failed", "cancelled"}
                    for run in mission_runs
                )
            if not terminal:
                continue
            live = current_mission_report(
                mission.mission_id,
                conversation_id=conversation_id,
                response_language=response_language, runtime=runtime
            )
            _create_persisted_report_draft(
                live,
                actor_id=actor_id,
                note="Auto draft after stage completion",
                active_model_config_store=runtime.active_model_config_store,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
        # Project-level draft once the engagement has produced at least one
        # persisted child report.
        project_lifecycle = _report_lifecycle_projection(
            engagement_id=engagement_id,
            mission_id="",
            conversation_id="",
            document_id=report_document_id(engagement_id, "", "", response_language),
            active_store=runtime.active_store,
        )
        open_project_revisions = tuple(item for item in project_lifecycle.revisions if item.status in {"draft", "in_review"})
        project_in_place = False
        if open_project_revisions:
            prior = _report_snapshot_by_id(open_project_revisions[0].report_id, active_store=runtime.active_store)
            live = current_engagement_report(engagement_id, response_language=response_language, runtime=runtime)
            if _report_result_signature(prior) == _report_result_signature(live):
                return
            if _report_material_regresses(prior, live):
                return
            # Same rule as the mission-level branch: a finding-level change
            # refreshes the open project draft *in place*; only prose/counter
            # growth is ignored.  Creating a fresh revision here is what made one
            # document collect 12 replacements in the r9 acceptance run (22
            # `report.draft_created` events for a single project report).
            if _report_material_signal(prior) == _report_material_signal(live):
                return
            project_in_place = True
        else:
            child_reports = sum(1 for mission in projection.missions if mission.report_status)
            if child_reports == 0:
                return
            live = current_engagement_report(engagement_id, response_language=response_language, runtime=runtime)
        metrics = live.metrics if isinstance(live.metrics, dict) else {}
        host_run_count = int(metrics.get("host_run_count") or 0)
        terminal_host_run_count = int(metrics.get("terminal_host_run_count") or 0)
        host_evidence_sync_count = int(metrics.get("host_evidence_sync_count") or 0)
        if host_run_count and terminal_host_run_count < host_run_count:
            # Never freeze a project roll-up while a Host lane can still add
            # findings.  The event that terminates the lane re-opens this gate.
            latch_watermark = False
            return
        if terminal_host_run_count and not host_evidence_sync_count:
            # A terminal Host report without its evidence package is a partial
            # pre-sync projection.  Creating it as a draft made the UI show
            # "0 confirmed" until an operator manually regenerated the report.
            latch_watermark = False
            return
        _create_persisted_report_draft(
            live,
            actor_id=actor_id,
            note="Auto project draft after stage reports (refreshed on content change)",
            in_place=project_in_place,
            active_model_config_store=runtime.active_model_config_store,
            active_settings=runtime.active_settings,
            active_store=runtime.active_store,
        )
    except Exception as exc:  # noqa: BLE001 - report maintenance is best-effort
        print(f"[auto-report] {engagement_id}: {type(exc).__name__}: {exc}", flush=True)
    finally:
        # Latch the gate even when the body raised: a failing rebuild must not be retried on
        # every later advance of the same unchanged event stream.
        if watermark and latch_watermark:
            _report_draft_watermarks[engagement_id] = watermark


def _report_draft_watermark(engagement_id: str, *, runtime) -> str:
    """The newest event that is not one of the report maintenance's own writes.

    ``report.*`` events are what this maintenance produces, so counting them would make the
    gate re-open on its own output -- a rebuild per advance, which is the shape being fixed.
    The writer also writes an ``agent_runtime.task_created`` for its own task, and that is a
    non-report event: counting it re-opened the writer's own gate (measured in the pin for
    this rule, and it is the same shape in production).
    """

    try:
        recent = runtime.active_store.list_recent_events(engagement_id, limit=256)
    except Exception:  # noqa: BLE001 - an unreadable feed must not block the advance
        return ""
    # ``list_recent_events`` returns oldest -> newest (it reverses the descending query), so
    # the newest candidate is the last one.  Iterating forward made the watermark stick on the
    # oldest event in the window, which is the same as never re-opening the gate.
    for event in reversed(recent):
        if _is_report_maintenance_event(event):
            continue
        return str(getattr(event, "event_id", "") or "")
    return ""


def _is_report_maintenance_event(event: Any) -> bool:
    """Whether this event was written by the report maintenance itself.

    Two families, and both have to be excluded or the gate opens on its own output:
    ``report.*`` (the drafts and their revisions) and the maintenance's own runtime task
    (``agent_runtime.task_created`` carrying ``report_writer: True``).

    A third family turned out to matter: the *plumbing* an advance writes while it moves the
    graph.  None of it can change what a report says, but each one moved the watermark, so a
    finished-but-still-advancing run re-ran the writer every couple of minutes -- measured on
    the fourth acceptance run (2026-09-21), drafts at 09:48, 09:49, 09:51, 09:53, 09:54,
    10:03 and 10:08 with the run's facts unchanged.  The watermark is supposed to move when
    the run learns something, not when the scheduler ticks.
    """

    event_type = str(getattr(event, "event_type", "") or "")
    if event_type.startswith("report."):
        return True
    if event_type.startswith("agent_runtime.report_writer_"):
        return True
    # Runtime lifecycle is scheduler/execution plumbing, not report content.
    # In particular, the host completion path emits a final task_updated after
    # the writer has already launched; counting it produced a second writer for
    # the same facts.  Model/tool/context events from any Agent are likewise
    # accounting rows.  Real security facts arrive as host.*, evidence.*,
    # judgement.*, worker_reported or explicit asset/finding events.
    if event_type.startswith(
        (
            "agent_framework.",
            "agent_runtime.task_",
            "agent_runtime.model_call_",
            "agent_runtime.tool_",
            "agent_runtime.context_",
            "agent_runtime.scheduler_",
            "agent_runtime.dispatch_",
            "agent_runtime.worker_pool_",
            "agent_runtime.production_service_handler_",
            # LangGraph continuation and its service handler are execution
            # plumbing. They do not add report facts, but R135 emitted both
            # while the first report writer was finishing; the next poll then
            # treated them as a new watermark and ran a second writer over the
            # identical ledger.
            "agent_framework.graph_run",
            "agent_framework.service_handler_",
        )
    ):
        return True
    if event_type in _REPORT_WATERMARK_PLUMBING_EVENTS:
        return True
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return False
    task_id = str(payload.get("task_id") or "").strip()
    if task_id.startswith("task.report.writer.") or task_id == "control_plane_hook.report_writer":
        # A direct writer run emits task/model lifecycle events for the same
        # engagement while it is working.  Counting those as new content makes
        # the writer re-open its own gate after every model call.
        return True
    if str(payload.get("worker_kind") or "").strip() == "report_writer":
        return True
    task = payload.get("task")
    if isinstance(task, Mapping):
        if str(task.get("task_id") or "").startswith("task.report.writer."):
            return True
        # The flag lives in the task's metadata, not on the task itself -- reading it from the
        # top level is why the first version of this rule let the writer re-open its own gate.
        metadata = task.get("metadata")
        if isinstance(metadata, Mapping) and metadata.get("report_writer"):
            return True
    update = payload.get("update")
    return isinstance(update, Mapping) and bool(update.get("report_writer_completed"))


def _continue_engagement_graph(engagement_id: str, actor: str, reason: str, *, runtime) -> None:
    """Run the authoritative product graph once for an engagement.

    Single-flight per engagement so the direct probe endpoint, the passive
    discovery bootstrap and the web-surface bootstrap all converge on one
    LangGraph pass without stacking duplicate graph runs.
    """

    with _graph_continuation_lock:
        if engagement_id in _graph_continuation_running:
            return
        _graph_continuation_running.add(engagement_id)
    try:
        _execute_engagement_agent_graph(
            engagement_id,
            EngagementAgentGraphRunRequest(
                actor_id=actor,
                max_nodes=24,
                require_langgraph=True,
                handler_mode="production_plan",
                reason=reason,
            ), runtime=runtime
        )
    except Exception:  # noqa: BLE001 - best-effort continuation.
        pass
    finally:
        with _graph_continuation_lock:
            _graph_continuation_running.discard(engagement_id)


def _continue_graph_after_passive_discovery(engagement_id: str, actor: str, *, runtime) -> None:
    _continue_engagement_graph(
        engagement_id,
        actor,
        "continue authoritative graph after passive discovery pass", runtime=runtime
    )


def _bootstrap_passive_discovery(engagement_id: str, actor: str, *, runtime) -> None:
    """Run one deterministic passive-discovery pass in the background.

    This is the safety net behind the ``web_asset_discovery`` graph node:
    scope seeds + subfinder + amass run once per engagement and their
    candidates are ingested, so the asset graph shows discovered subdomains
    even before (or independent of) the LLM worker emitting its discovery
    contract. Failures are non-fatal: the LLM worker remains the primary
    path and the operator can always trigger ``passive-discovery:run``.
    """

    if _bootstrap_disabled_for_tests():
        return
    with _passive_discovery_bootstrap_lock:
        now = time.monotonic()
        if now - _passive_discovery_bootstrap_last.get(engagement_id, 0.0) < _PASSIVE_DISCOVERY_RERUN_COOLDOWN_SECONDS:
            return
        _passive_discovery_bootstrap_last[engagement_id] = now

    def _run() -> None:
        try:
            runtime.active_store.get_engagement(engagement_id)
            response = _run_passive_discovery_core(
                engagement_id,
                PassiveDiscoveryRequest(
                    profile=PassiveDiscoveryProfile(dry_run=False),
                    ingest_candidates=True,
                    actor_id=actor,
                ),
                active_store=runtime.active_store,
            )
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="passive_discovery.bootstrap_completed",
                actor=actor,
                payload={
                    "discovery_count": len(response.run.discoveries),
                    "relation_count": len(response.run.relations),
                    "warnings": list(response.run.warnings)[:20],
                    "truncated": response.run.truncated,
                    "auto_retry_scheduled": (
                        len(response.run.discoveries) <= 1
                        and len(response.run.warnings) > 0
                    ),
                },
            )
            if response.run.discoveries:
                now = time.monotonic()
                with _passive_discovery_bootstrap_lock:
                    last_continue = _passive_discovery_graph_continue_last.get(engagement_id, 0.0)
                    if now - last_continue >= _PASSIVE_DISCOVERY_GRAPH_CONTINUE_COOLDOWN_SECONDS:
                        _passive_discovery_graph_continue_last[engagement_id] = now
                        threading.Thread(
                            target=lambda: _continue_graph_after_passive_discovery(engagement_id, actor, runtime=runtime),
                            daemon=True,
                        ).start()
        except Exception as exc:  # noqa: BLE001 - best-effort safety net.
            try:
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type="passive_discovery.bootstrap_failed",
                    actor=actor,
                    payload={"error": str(exc)[:1600]},
                )
            except Exception:  # noqa: BLE001 - never raise from a bootstrap.
                return

    threading.Thread(
        target=_run,
        name=f"passive-bootstrap-{str(engagement_id)[-10:]}",
        daemon=True,
    ).start()


def _schedule_graph_continuation(engagement_id: str, actor: str, runtime: Any, reason: str) -> None:
    """Best-effort graph re-evaluation after coverage progress or failure.

    A failed bootstrap must still ask the authoritative graph to revisit
    ``web_surface_assessment``; the 120 s probe cooldown prevents hot
    loops while giving the next pass a chance to retry cleanly.
    """

    _continue_engagement_graph(engagement_id, actor, reason, runtime=runtime)


def _has_unmeasured_web_assets(engagement_id: str, runtime: Any) -> bool:
    latest_assessment = runtime.active_store.get_web_assessment(engagement_id)
    assessed_ids = set(latest_assessment.asset_ids) if latest_assessment is not None else set()
    attempted_ids = (
        set(latest_assessment.attempted_asset_ids)
        if latest_assessment is not None
        else set()
    )
    return any(
        asset.asset_id not in assessed_ids and asset.asset_id not in attempted_ids
        for asset in runtime.active_store.list_assets(engagement_id)
        if asset.status is AssetStatus.APPROVED
        and asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
    )


def _unmeasured_web_asset_count(engagement_id: str, runtime: Any) -> int:
    latest_assessment = runtime.active_store.get_web_assessment(engagement_id)
    assessed_ids = set(latest_assessment.asset_ids) if latest_assessment is not None else set()
    attempted_ids = (
        set(latest_assessment.attempted_asset_ids)
        if latest_assessment is not None
        else set()
    )
    return sum(
        1
        for asset in runtime.active_store.list_assets(engagement_id)
        if asset.status is AssetStatus.APPROVED
        and asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
        and asset.asset_id not in assessed_ids
        and asset.asset_id not in attempted_ids
    )


def _schedule_web_surface_retry(engagement_id: str, actor: str, runtime: Any) -> None:
    """Schedule one delayed bootstrap retry while coverage is unfinished.

    A single immediate graph continuation would hit the probe cooldown
    and then stall, because no further event would re-run the graph.
    A daemon retry thread calls the bootstrap again after the cooldown,
    keeping the coverage loop self-driving until every asset is
    measured (or the next pass schedules the following retry).
    """

    now = time.monotonic()
    with _web_surface_bootstrap_lock:
        if now < _web_surface_retry_until.get(engagement_id, 0.0):
            return
        _web_surface_retry_until[engagement_id] = now + _WEB_SURFACE_PROBE_COOLDOWN_SECONDS + 5

    def _retry_later() -> None:
        time.sleep(_WEB_SURFACE_PROBE_COOLDOWN_SECONDS + 5)
        try:
            _bootstrap_web_surface_probe(engagement_id, actor, runtime=runtime)
        except Exception:  # noqa: BLE001 - never raise from a retry thread.
            pass

    threading.Thread(
        target=_retry_later,
        name=f"web-surface-bootstrap-retry-{str(engagement_id)[-10:]}",
        daemon=True,
    ).start()


def _has_auth_session_unavailable_event(engagement_id: str, runtime: Any) -> bool:
    """True once this engagement has recorded that the crawl ran anonymously."""

    try:
        return any(
            event.event_type == "web_surface.auth_session_unavailable"
            for event in runtime.active_store.list_events(engagement_id)
        )
    except Exception:  # noqa: BLE001 - the guard is advisory only
        return False


def _run_web_surface_bootstrap(engagement_id: str, actor: str, runtime: Any) -> None:
    selected_asset_ids: tuple[str, ...] = ()
    try:
        runtime.active_store.get_engagement(engagement_id)
        approved_web_assets = tuple(
            asset
            for asset in runtime.active_store.list_assets(engagement_id)
            if asset.status is AssetStatus.APPROVED
            and asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
        )
        if not approved_web_assets:
            return
        existing_assessment = runtime.active_store.get_web_assessment(engagement_id)
        # Refresh coverage from the latest assessment first so a
        # previously interrupted "probing" pass converges instead of
        # leaving assets stuck in a transient state.
        try:
            runtime.active_store.update_asset_web_coverage(
                engagement_id,
                _derive_asset_web_coverage(approved_web_assets, existing_assessment),
                actor_id=actor,
            )
        except Exception:  # noqa: BLE001 - coverage is best-effort metadata.
            pass
        approved_web_assets = tuple(
            asset
            for asset in runtime.active_store.list_assets(engagement_id)
            if asset.status is AssetStatus.APPROVED
            and asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
        )
        covered_asset_ids = (
            set(existing_assessment.asset_ids) if existing_assessment is not None else set()
        )
        # Attempted ids are persisted with the assessment, so a process
        # restart does not re-probe dead targets forever.  The in-memory
        # set below only guards chunks that are currently in flight.
        attempted_asset_ids = (
            set(existing_assessment.attempted_asset_ids)
            if existing_assessment is not None
            else set()
        )
        with _web_surface_bootstrap_lock:
            in_flight = _web_surface_probe_attempted.setdefault(engagement_id, set())
        assets = tuple(
            asset
            for asset in approved_web_assets
            if asset.asset_id not in covered_asset_ids
            and asset.asset_id not in attempted_asset_ids
            and asset.asset_id not in in_flight
        )
        if not assets:
            return
        # Efficiency: subdomains that the DNS/ownership pass never
        # resolved (no A/AAAA/CNAME relation) cannot be reached by an
        # HTTP probe; record them as no_response immediately instead of
        # burning a per-host timeout.  The skip only applies when the
        # DNS pass demonstrably ran (at least one resolution exists),
        # so a missing DNS pass never silently drops live hosts.
        dns_relations = _passive_discovery_relations_from_events(
            runtime.active_store.list_events(engagement_id)
        )
        dns_pass_ran = any(
            relation.relation_type in {RelationType.RESOLVES_TO, RelationType.CNAME_TO}
            for relation in dns_relations
        )
        resolved_asset_ids = {
            relation.from_asset_id
            for relation in dns_relations
            if relation.relation_type in {RelationType.RESOLVES_TO, RelationType.CNAME_TO}
        }
        skipped_unresolved = tuple(
            asset
            for asset in assets
            if dns_pass_ran
            and asset.asset_type is AssetType.SUBDOMAIN
            and asset.asset_id not in resolved_asset_ids
        )
        skipped_unresolved_ids = {asset.asset_id for asset in skipped_unresolved}
        probe_assets = tuple(
            asset for asset in assets if asset.asset_id not in skipped_unresolved_ids
        )
        if skipped_unresolved:
            existing = runtime.active_store.get_web_assessment(engagement_id)
            merged_attempted = _dedupe_preserve_order(
                (
                    *((existing.attempted_asset_ids) if existing is not None else ()),
                    *(asset.asset_id for asset in skipped_unresolved),
                )
            )
            runtime.active_store.record_web_assessment(
                engagement_id,
                web_surface=existing.web_surface if existing is not None else WebSurface(),
                asset_ids=existing.asset_ids if existing is not None else (),
                attempted_asset_ids=merged_attempted,
                relations=existing.relations if existing is not None else (),
                candidate_findings=existing.candidate_findings if existing is not None else (),
                evidence_refs=existing.evidence_refs if existing is not None else (),
                actor=actor,
                payload={
                    "source": "web_surface_bootstrap_unresolved_skip",
                    "skipped_unresolved_count": len(skipped_unresolved),
                    "note": (
                        "Subdomains without A/AAAA/CNAME resolution evidence were "
                        "recorded as no_response without HTTP probing."
                    ),
                },
            )
            try:
                runtime.active_store.update_asset_web_coverage(
                    engagement_id,
                    {asset.asset_id: "no_response" for asset in skipped_unresolved},
                    actor_id=actor,
                )
            except Exception:  # noqa: BLE001 - coverage is best-effort metadata.
                pass
        if not probe_assets:
            return
        # Priority: risk-flagged assets first, then deterministic
        # ordering; large scopes are processed in chunks so each chunk
        # records its assessment before the next one starts.
        priority_assets = tuple(
            sorted(probe_assets, key=lambda item: (-len(item.risk_flags), item.value))
        )
        chunks = tuple(
            priority_assets[index : index + _WEB_SURFACE_PROBE_CHUNK_SIZE]
            for index in range(0, len(priority_assets), _WEB_SURFACE_PROBE_CHUNK_SIZE)
        )
        # Build the Agent context before marking any asset in flight:
        # a context-assembly failure must not poison the probe state.
        agent_context = _build_agent_context_response(
            engagement_id,
            AgentContextRequest(
                agent_role="web_asset_intelligence",
                asset_ids=tuple(asset.asset_id for asset in probe_assets),
                explicit_goal="Run non-destructive Web surface assessment for approved assets",
                include_untrusted_knowledge=True,
                include_expired_knowledge=False,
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
        )
        runner = LocalWebSurfaceCommandRunner()
        artifact_store = WebSurfaceArtifactStore()
        selected_asset_ids = tuple(asset.asset_id for asset in probe_assets)
        # An authenticated target only reveals its endpoint set to a session
        # that is already logged in.  Bind the durable browser session (if the
        # platform has one for this origin) into every probe of this batch, and
        # when there is none say so instead of crawling anonymously and
        # presenting a login-wall surface as the whole surface.
        web_probe_session = web_probe_session_binding(
            engagement_id,
            probe_assets,
            browser_session_store=getattr(runtime, "active_browser_session_store", None),
        )
        identity_login_results: tuple[dict[str, Any], ...] = ()
        if not web_probe_session.get("session_id"):
            identity_login_results = bind_operator_test_identities_for_web_probe(
                engagement_id,
                probe_assets,
                runtime=runtime,
            )
            if identity_login_results:
                web_probe_session = web_probe_session_binding(
                    engagement_id,
                    probe_assets,
                    browser_session_store=getattr(
                        runtime,
                        "active_browser_session_store",
                        None,
                    ),
                )
        if web_probe_session["reason"] and not _has_auth_session_unavailable_event(engagement_id, runtime):
            try:
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type="web_surface.auth_session_unavailable",
                    actor=actor,
                    payload={
                        "schema_version": "netsec.web_surface_auth_session/1",
                        "origin": str(web_probe_session.get("origin") or ""),
                        "reason": str(web_probe_session["reason"]),
                        "note": (
                            "Web surface probing continues unauthenticated; endpoints behind the "
                            "login gate can only be covered after a browser session with cookies "
                            "is recorded for this origin."
                        ),
                        "operator_identity_attempts": [
                            {
                                "origin": row.get("origin"),
                                "outcome": row.get("outcome"),
                                "reason": row.get("reason"),
                                "attempts_used": row.get("attempts_used"),
                            }
                            for row in identity_login_results[:8]
                        ],
                    },
                )
            except Exception as exc:  # noqa: BLE001 - the note must not fail the probe
                logging.getLogger(__name__).warning("auth_session_unavailable event failed: %s", exc)
        with _web_surface_bootstrap_lock:
            in_flight.update(selected_asset_ids)
        try:
            try:
                runtime.active_store.update_asset_web_coverage(
                    engagement_id,
                    {asset_id: "probing" for asset_id in selected_asset_ids},
                    actor_id=actor,
                )
            except Exception:  # noqa: BLE001 - coverage is best-effort metadata.
                pass
            total_requested = 0
            total_assessed = 0
            total_failures = 0
            last_event_id = ""
            chunk_errors: list[str] = []
            # Stage 1 service/port lane.  ASM must be able to see liveness and
            # non-Web open ports (httpx/tlsx only describe the Web surface), but
            # port discovery is a metered resource: it runs only while the
            # engagement's ``port_scan`` quota covers the chunk, and the skip is
            # recorded with its reason instead of silently disappearing
            # (invariant: evidence or an explicit skip + reason).
            # The quota lives on the engagement's immutable scope snapshot; if
            # it cannot be read, keep the port lane on (the deterministic
            # commands are top-ports/`-sV --version-light`) and let policy
            # enforcement decide rather than silently disabling discovery.
            port_scan_quota = len(probe_assets)
            try:
                _engagement = runtime.active_store.get_engagement(engagement_id)
                _quotas = getattr(getattr(_engagement, "scope_snapshot", None), "quotas", None)
                if _quotas is not None:
                    port_scan_quota = int(getattr(_quotas, "port_scan", len(probe_assets)) or 0)
            except Exception:  # noqa: BLE001 - quota lookup must not fail the probe
                port_scan_quota = len(probe_assets)
            for chunk_index, chunk in enumerate(chunks, start=1):
                include_port_lane = len(chunk) <= port_scan_quota
                if not include_port_lane:
                    emit_control_plane_event(runtime.active_store,
                        engagement_id,
                        event_type="web_surface.port_lane_skipped",
                        actor=actor,
                        payload={
                            "reason": "port_scan_quota_exhausted",
                            "requested": len(chunk),
                            "available": port_scan_quota,
                            "chunk_index": chunk_index,
                            "note": (
                                "Stage 1 service/port lane skipped for this chunk; "
                                "HTTP/TLS/CDN channels still ran."
                            ),
                        },
                    )
                try:
                    probe_run = WebSurfaceProbeWorker(
                        runner=runner, artifact_store=artifact_store
                    ).run(
                        chunk,
                        # First pass is liveness/status/title only so large
                        # scopes finish in bounded time; TLS/WAF/CDN depth
                        # stays available through per-asset or selected
                        # probes.
                        profile=WebSurfaceProbeProfile(
                            dry_run=False,
                            max_parallel_assets=16,
                            httpx_timeout_seconds=10,
                            include_tlsx=True,
                            include_wafw00f=True,
                            include_cdncheck=True,
                            include_httpx=True,
                            include_katana=True,
                            include_nuclei_safe=True,
                            include_naabu=include_port_lane,
                            include_nmap=include_port_lane,
                            session_cookies=web_probe_session["cookies"],
                            session_headers=web_probe_session["headers"],
                        ),
                        agent_context=agent_context.model_dump(mode="json"),
                    )
                    assessed_asset_ids = _successful_web_surface_asset_ids(probe_run)
                    assessment, event = _record_web_surface_probe_assessment(
                        store=runtime.active_store,
                        engagement_id=engagement_id,
                        requested_asset_ids=tuple(asset.asset_id for asset in chunk),
                        assessed_asset_ids=assessed_asset_ids,
                        probe_run=probe_run,
                        agent_context=agent_context,
                        actor=actor,
                    )
                    _append_web_repair_action_candidates(
                        store=runtime.active_store,
                        engagement_id=engagement_id,
                        actor="agent_action_planner",
                        probe_run=probe_run,
                    )
                    total_requested += len(chunk)
                    total_assessed += len(assessed_asset_ids)
                    total_failures += len(probe_run.command_failures)
                    last_event_id = event.event_id
                    try:
                        emit_control_plane_event(runtime.active_store,
                            engagement_id,
                            event_type="web_surface.bootstrap_chunk_completed",
                            actor=actor,
                            run_id=probe_run.run_id,
                            payload={
                                "chunk_index": chunk_index,
                                "chunk_count": len(chunks),
                                "requested_asset_count": len(chunk),
                                "assessed_asset_count": len(assessed_asset_ids),
                                "failed_command_count": len(probe_run.command_failures),
                                "assessed_total": len(assessment.asset_ids),
                                "remaining_unmeasured_count": _unmeasured_web_asset_count(engagement_id, runtime),
                            },
                        )
                    except Exception:  # noqa: BLE001 - progress events are best-effort.
                        pass
                except Exception as exc:  # noqa: BLE001 - one bad chunk must not stop the rest.
                    first_id = chunk[0].asset_id if chunk else ""
                    chunk_errors.append(f"{first_id}: {type(exc).__name__}: {exc}"[:400])
                    try:
                        emit_control_plane_event(runtime.active_store,
                            engagement_id,
                            event_type="web_surface.bootstrap_chunk_failed",
                            actor=actor,
                            payload={
                                "chunk_start_asset_id": first_id,
                                "chunk_size": len(chunk),
                                "error": f"{type(exc).__name__}: {exc}"[:1600],
                            },
                        )
                    except Exception:  # noqa: BLE001 - never raise from a bootstrap.
                        pass
            # Always converge coverage after the pass so assets are not
            # left stuck at "probing" when a chunk failed before recording.
            try:
                latest_assessment = runtime.active_store.get_web_assessment(engagement_id)
                runtime.active_store.update_asset_web_coverage(
                    engagement_id,
                    _derive_asset_web_coverage(
                        runtime.active_store.list_assets(engagement_id),
                        latest_assessment or existing_assessment,
                    ),
                    actor_id=actor,
                )
            except Exception:  # noqa: BLE001 - coverage is best-effort metadata.
                pass
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="web_surface.bootstrap_completed",
                actor=actor,
                payload={
                    "chunk_count": len(chunks),
                    "requested_asset_count": total_requested,
                    "assessed_asset_count": total_assessed,
                    "failed_command_count": total_failures,
                    "chunk_error_count": len(chunk_errors),
                    "chunk_errors": chunk_errors[:8],
                    "assessment_event_id": last_event_id,
                    "remaining_unmeasured_count": _unmeasured_web_asset_count(engagement_id, runtime),
                },
            )
        finally:
            with _web_surface_bootstrap_lock:
                in_flight.difference_update(selected_asset_ids)
        _try_sync_asset_graph_neo4j(engagement_id, active_knowledge_graph_replica=runtime.active_knowledge_graph_replica, active_store=runtime.active_store, _asset_graph_sync_cooldown=runtime._asset_graph_sync_cooldown)
        # The deterministic pass just produced real coverage (or at
        # least converged the state); ask the authoritative graph to
        # re-evaluate the node so Stage 1 can continue to summary/handoff.
        _schedule_graph_continuation(
            engagement_id,
            actor,
            runtime,
            "continue authoritative graph after deterministic Web surface coverage"
        )
        if _has_unmeasured_web_assets(engagement_id, runtime):
            _schedule_web_surface_retry(engagement_id, actor, runtime)
    except Exception as exc:  # noqa: BLE001 - best-effort safety net.
        # Roll back any in-flight marks so the next pass retries instead
        # of skipping the whole batch in-process forever.
        if selected_asset_ids:
            with _web_surface_bootstrap_lock:
                _web_surface_probe_attempted.setdefault(engagement_id, set()).difference_update(
                    selected_asset_ids
                )
            try:
                runtime.active_store.update_asset_web_coverage(
                    engagement_id,
                    _derive_asset_web_coverage(
                        runtime.active_store.list_assets(engagement_id),
                        runtime.active_store.get_web_assessment(engagement_id),
                    ),
                    actor_id=actor,
                )
            except Exception:  # noqa: BLE001 - coverage is best-effort metadata.
                pass
        try:
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="web_surface.bootstrap_failed",
                actor=actor,
                payload={"error": str(exc)[:1600]},
            )
        except Exception:  # noqa: BLE001 - never raise from a bootstrap.
            return
        _schedule_graph_continuation(
            engagement_id,
            actor,
            runtime,
            "retry authoritative graph after deterministic Web surface bootstrap failure"
        )
        if _has_unmeasured_web_assets(engagement_id, runtime):
            _schedule_web_surface_retry(engagement_id, actor, runtime)


def _bootstrap_web_surface_probe(engagement_id: str, actor: str, *, runtime) -> None:
    """Run a coverage-driven deterministic Web/API surface probe in background.

    This is the safety net behind the ``web_surface_assessment`` graph
    node: approved Web/domain assets that are not yet covered by the latest
    assessment are probed with the local registry adapters (pd-httpx
    without tech-detect model download, whatweb, tlsx, wafw00f, cdncheck)
    and the result is recorded as a target-bound WebAssessmentRecord.
    Every graph pass re-checks coverage (bounded by a cooldown), so
    subdomains discovered after the first probe still get measured instead
    of silently staying at "root domain only".
    """

    if _bootstrap_disabled_for_tests():
        return
    now = time.monotonic()
    with _web_surface_bootstrap_lock:
        if now - _web_surface_probe_last_attempt.get(engagement_id, 0.0) < _WEB_SURFACE_PROBE_COOLDOWN_SECONDS:
            return
        _web_surface_probe_last_attempt[engagement_id] = now

    threading.Thread(
        target=_run_web_surface_bootstrap,
        args=(engagement_id, actor, runtime),
        name=f"web-surface-bootstrap-{str(engagement_id)[-10:]}",
        daemon=True,
    ).start()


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


def _materialize_host_target_runtime_task(
    *,
    engagement_id: str,
    run_id: str,
    actor_id: str,
    reason: str,
    runtime,
) -> HostTargetMaterialization:
    """Create the durable Host target-session task from HostTargetLoopState."""

    snapshot = current_engagement_agent_runtime(
        engagement_id,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
    )
    host_run = runtime.active_store.get_host_run(engagement_id, run_id)
    engagement_events = runtime.active_store.list_events(engagement_id)
    intake_plan = _operator_intake_plan_from_event(
        _latest_operator_intake_event(engagement_events)
    )
    intake_task = (
        {"metadata": dict(intake_plan.agent_context_defaults)}
        if intake_plan is not None
        else None
    )
    if host_run.graph_entrypoint != "host_target_loop":
        raise ContractViolation(
            "legacy_host_stage_graph_retired: target task materialization requires "
            "the persistent host_target_loop entrypoint"
        )
    stored = runtime.active_store.get_host_target_state(engagement_id, run_id)
    state = (
        HostTargetLoopState.model_validate(dict(stored))
        if isinstance(stored, Mapping)
        else latest_host_target_state(
            runtime.active_store.list_events(engagement_id),
            engagement_id=engagement_id,
            run_id=run_id,
        )
    )
    if state is None:
        state = build_initial_host_target_state(host_run, task=intake_task)
        runtime.active_store.save_host_target_state(
            engagement_id,
            run_id,
            state.model_dump(mode="json"),
        )
    target_tasks = [
        task
        for task in snapshot.tasks
        if task.host_run_id == run_id
        and task.worker_kind == "host_pentest"
        and bool(task.metadata.get("host_target_loop"))
        and str(task.metadata.get("source") or "") != "derived_projection"
    ]
    expected_task_id = host_target_task_id(engagement_id, run_id)
    root_task = (
        sorted(
            target_tasks,
            key=lambda task: (
                task.task_id != expected_task_id,
                -task.priority,
                task.created_at,
                task.task_id,
            ),
        )[0]
        if target_tasks
        else None
    )
    stale_target_tasks = [
        task
        for task in target_tasks
        if root_task is not None
        and task.task_id != root_task.task_id
        and str(task.metadata.get("source") or "") == "host_target_loop_bootstrap"
        and not task.source_task_id
        and not task.branch_id
        and task.status not in {"completed", "failed", "cancelled"}
    ]
    created_task_ids: list[str] = []
    reused_task_ids: list[str] = []
    events: list[AgentEvent] = []
    desired_status = "waiting_user" if not host_run.execution_requested else "ready"
    desired_blockers = (
        ("host_runtime_start_required",) if not host_run.execution_requested else ()
    )
    desired_next_action = (
        "start_host_target_goal_loop"
        if not host_run.execution_requested
        else "continue_host_target_loop"
    )

    mission_id = state.mission_id or host_run.mission_id or host_mission_id(engagement_id, run_id)
    conversation_id = host_run.conversation_id or runtime_conversation_id(
        engagement_id,
        "host_pentest",
        run_id,
    )
    graph_run_id = host_run.graph_run_id or graph_run_id_for(conversation_id)
    asset_id = str(state.target_state.get("asset_id") or host_run.handoff.target.asset_id or "")
    skill_refs = tuple(
        str(item).strip() for item in host_run.handoff.skill_refs if str(item).strip()
    )
    input_evidence_refs = _merge_host_target_input_evidence_ids(
        tuple(state.evidence_refs),
        _host_target_recorded_evidence_ids(
            engagement_id=engagement_id,
            active_store=runtime.active_store,
            run_id=run_id,
        ),
    )
    input_evidence_context = _input_evidence_context_from_refs(
        engagement_id,
        input_evidence_refs,
        active_store=runtime.active_store,
    )
    if root_task is None:
        task_id = expected_task_id
        root_task = AgentRuntimeTask(
            task_id=task_id,
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            parent_mission_id="",
            agent_role="host_pentest",
            title="Host Target Agent",
            objective=(
                str(state.objective_scope.get("objective") or "")
                or "Continuously investigate and verify one authorized Host target."
            ),
            status=desired_status,
            phase=state.phase_label or "observe",
            worker_kind="host_pentest",
            parent_task_id=None,
            depends_on_task_ids=(),
            target_asset_ids=(asset_id,) if asset_id else (),
            host_run_id=run_id,
            context_fingerprint="",
            session_id=conversation_id,
            priority=100,
            next_action=desired_next_action,
            blockers=desired_blockers,
            evidence_refs=tuple(state.evidence_refs),
            metadata={
                "source": "host_target_loop_bootstrap",
                "execution_owner": "agent_worker",
                "target_agent_task": True,
                "host_target_loop": True,
                "agent_loop": "host_target_session_v1",
                "target_phase": state.phase_label or "observe",
                "requires_explicit_host_runtime_start": not host_run.execution_requested,
                "host_graph_id": build_host_target_agent_loop_graph_spec().graph_id,
                "handoff_id": host_run.handoff.handoff_id,
                "risk_mode": state.risk_mode,
                "proof_channels": list(
                    state.objective_scope.get("proof_channels") or ()
                ),
                "allowed_roots": list(host_run.handoff.scope_snapshot.allowed_roots),
                "requested_depth": state.completion_policy.requested_depth,
                "completion_policy": state.completion_policy.model_dump(mode="json"),
                "skill_refs": list(skill_refs),
                "input_evidence_frozen": False,
                **input_evidence_context,
            },
        )
        created_task_ids.append(task_id)
        events.append(
            emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_created",
                actor=actor_id,
                run_id=run_id,
                mission_id=mission_id,
                conversation_id=conversation_id,
                graph_run_id=graph_run_id,
                payload={
                    "schema_version": "netsec.agent_runtime_task_created/1",
                    "task": root_task.model_dump(mode="json"),
                    "source": "host_target_loop_bootstrap",
                    "reason": reason,
                },
            )
        )

    else:
        reused_task_ids.append(root_task.task_id)
        metadata_update = {
            "source": "host_target_loop_bootstrap",
            "execution_owner": "agent_worker",
            "target_agent_task": True,
            "host_target_loop": True,
            "agent_loop": "host_target_session_v1",
            "target_phase": state.phase_label or "observe",
            "requires_explicit_host_runtime_start": not host_run.execution_requested,
            "host_graph_id": build_host_target_agent_loop_graph_spec().graph_id,
            "handoff_id": host_run.handoff.handoff_id,
            "risk_mode": state.risk_mode,
            "proof_channels": list(
                state.objective_scope.get("proof_channels") or ()
            ),
            "allowed_roots": list(host_run.handoff.scope_snapshot.allowed_roots),
            "requested_depth": state.completion_policy.requested_depth,
            "completion_policy": state.completion_policy.model_dump(mode="json"),
            "skill_refs": list(skill_refs),
            **input_evidence_context,
        }
        needs_update = (
            root_task.lease is None
            and (
                root_task.status != desired_status
                or root_task.phase != (state.phase_label or "observe")
                or root_task.next_action != desired_next_action
                or tuple(root_task.blockers) != desired_blockers
                or any(root_task.metadata.get(key) != value for key, value in metadata_update.items())
            )
        )
        if needs_update:
            events.append(
                emit_control_plane_event(
                    runtime.active_store,
                    engagement_id,
                    event_type="agent_runtime.task_updated",
                    actor=actor_id,
                    run_id=run_id,
                    mission_id=root_task.mission_id,
                    conversation_id=root_task.conversation_id,
                    graph_run_id=root_task.graph_run_id,
                    payload={
                        "authority": "host_target_loop_materializer",
                        "task_id": root_task.task_id,
                        "update": {
                            "status": desired_status,
                            "phase": state.phase_label or "observe",
                            "next_action": desired_next_action,
                            "blockers": list(desired_blockers),
                            "metadata": metadata_update,
                        },
                    },
                )
            )

    for stale_task in stale_target_tasks:
        events.append(
            emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                run_id=run_id,
                mission_id=stale_task.mission_id or mission_id,
                conversation_id=stale_task.conversation_id or conversation_id,
                graph_run_id=stale_task.graph_run_id or graph_run_id,
                payload={
                    "authority": "host_target_loop_materializer",
                    "task_id": stale_task.task_id,
                    "update": {
                        "status": "cancelled",
                        "next_action": "superseded_by_single_host_target_identity",
                        "blockers": ["duplicate_host_target_bootstrap"],
                    },
                },
            )
        )

    context = _build_agent_context_response(
        engagement_id,
        AgentContextRequest(
            agent_role="host_pentest",
            mission_id=root_task.mission_id or mission_id,
            conversation_id=root_task.conversation_id or conversation_id,
            graph_run_id=root_task.graph_run_id or graph_run_id,
            asset_ids=(asset_id,) if asset_id else (),
            host_run_id=run_id,
            explicit_goal=reason or f"Continue Host target session for {host_run.handoff.handoff_id}",
            max_knowledge_hits=runtime.active_agent_runtime_config_store.get_document().max_knowledge_hits,
            include_untrusted_knowledge=True,
            include_expired_knowledge=False,
            forced_skill_names=skill_refs[
                : runtime.active_agent_runtime_config_store.get_document().max_forced_skills
            ],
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
    )
    context_file = runtime.active_host_scheduler.context_envelope_path(run_id)
    target_payload = {
        "schema_version": "netsec.host_target_framework_context/1",
        "engagement_id": engagement_id,
        "run_id": run_id,
        "agent_context_fingerprint": context.context_fingerprint,
        "materialized_task_ids": [root_task.task_id],
        "state": state.model_dump(mode="json"),
    }
    _write_host_agent_context_file(
        context_file,
        context,
        host_target_framework=target_payload,
    )
    target_context_file = context_file.with_name("host-target-framework.json")
    _write_json_file(target_context_file, target_payload)
    if created_task_ids:
        events.append(
            emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.host_target_materialized",
                actor=actor_id,
                run_id=run_id,
                mission_id=root_task.mission_id,
                conversation_id=root_task.conversation_id,
                graph_run_id=root_task.graph_run_id,
                payload={
                    "schema_version": "netsec.host_target_materialization/1",
                    "run_id": run_id,
                    "target_phase": state.phase_label,
                    "created_task_ids": created_task_ids,
                    "reused_task_ids": reused_task_ids,
                    "agent_context_file": str(context_file),
                    "target_context_file": str(target_context_file),
                    "agent_context_fingerprint": context.context_fingerprint,
                    "reason": reason,
                },
            )
        )
    return HostTargetMaterialization(
        engagement_id=engagement_id,
        run_id=run_id,
        created_task_ids=tuple(created_task_ids),
        reused_task_ids=tuple(reused_task_ids),
        events=tuple(events),
        agent_context_file=str(context_file),
        target_context_file=str(target_context_file),
        agent_context_fingerprint=context.context_fingerprint,
        snapshot=current_engagement_agent_runtime(
            engagement_id,
            active_model_config_store=runtime.active_model_config_store,
            active_store=runtime.active_store,
        ),
    )


# --- ASM depth run-agent materialization ------------------------------------
#
# Task 4's execution体: `asm_depth_assessment` is one product-graph node, and it
# materializes exactly ONE durable ASM run-agent task per engagement.  The
# nodes in asm_depth.ASM_STAGE_NODES are that task's *internal* state machine,
# advanced one step per completed claim -- not one task per node.  Budget,
# lease, heartbeat and checkpoints are the shared Agent Runtime ones, so this
# reuses the Host run-agent mechanics instead of inventing a parallel set.

_ASM_DEPTH_PHASE = "asm_depth_assessment"
_ASM_DEPTH_TURN_EVENT = "agent_runtime.tool_loop_turn_recorded"


def _asm_depth_state_from_events(events: Iterable[AgentEvent]) -> tuple[AsmDepthState | None, int, str]:
    """Rebuild the durable ASM depth state from its advance events.

    Returns ``(state, index_of_last_advance, event_id_of_last_advance)`` so the
    caller can tell whether the worker completed a claim since that advance.
    """

    event_list = tuple(events)
    for index in range(len(event_list) - 1, -1, -1):
        event = event_list[index]
        if str(getattr(event, "event_type", "")) != ASM_DEPTH_STATE_EVENT:
            continue
        payload = event.payload if isinstance(getattr(event, "payload", None), dict) else {}
        raw_state = payload.get("state")
        if not isinstance(raw_state, dict):
            continue
        try:
            return AsmDepthState.model_validate(raw_state), index, str(event.event_id or "")
        except ValueError:
            continue
    return None, -1, ""


def _asm_depth_claims_since(
    events: Iterable[AgentEvent],
    *,
    task_ids: Iterable[str],
    since_index: int,
) -> int:
    """Count ASM run-agent tool-loop turns recorded after the last advance.

    A turn is the unit of progress a worker reports; one new turn licenses the
    internal state machine to move one node, and the count is recorded on the
    advance event so "one node per claim" stays auditable.

    Two earlier triggers were wrong and each one silently froze the machine:
    counting only the newest generation's task id missed turns recorded on the
    older generation, and gating on "no active lease" never fired because the
    embedded worker re-claims the task immediately.  Filtering on a "settled"
    turn status also never fired -- the worker reports its turns with
    ``status=running`` for the whole claim.
    """

    event_list = tuple(events)
    start = since_index + 1 if since_index >= 0 else 0
    wanted = {str(item) for item in task_ids}
    count = 0
    for event in event_list[start:]:
        if str(getattr(event, "event_type", "")) != _ASM_DEPTH_TURN_EVENT:
            continue
        payload = event.payload if isinstance(getattr(event, "payload", None), dict) else {}
        if str(payload.get("task_id") or "") not in wanted:
            continue
        count += 1
    return count


def _asm_scope_shape(engagement: Any, assets: Sequence[Any]) -> ScopeShape:
    """Observable scope shape only -- the same code for a lab URL and an org."""

    roots = tuple(str(root or "") for root in (getattr(engagement.scope_snapshot, "allowed_roots", ()) or ()))
    values = [str(getattr(asset, "value", "") or "") for asset in assets] + list(roots)
    # Classify by the *value*, not by the discovery layer's asset_type label: a
    # bare-IP target is routinely recorded as a "subdomain" asset (the host of
    # the URL), and trusting that label pulled the domain lane and active
    # subdomain bruteforce into a single-host lab scope.
    has_url = any(str(value).startswith(("http://", "https://")) for value in values)
    has_domain = any(_looks_like_domain(value) for value in values)
    has_cidr = (
        any(cidr_is_a_range(value) for value in values)
    )
    has_ip = any(_looks_like_ip_literal(value) for value in values)
    has_asn_or_org = any(
        str(value).strip().lower().startswith(("as", "asn")) and str(value).strip()[2:].isdigit()
        for value in values
    )
    return ScopeShape(
        has_url=has_url,
        has_domain=has_domain,
        has_ip=has_ip,
        has_cidr=has_cidr,
        has_asn_or_org=has_asn_or_org,
        amount=len(assets) or 1,
    )


def _host_part(value: str) -> str:
    """Strip scheme, path, and port so a value can be classified by its host."""

    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.startswith("["):  # IPv6 literal
        return text.split("]", 1)[0].lstrip("[")
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text


def _looks_like_domain(value: str) -> bool:
    host = _host_part(value)
    if not host or _looks_like_ip_literal(host):
        return False
    if "/" in host or " " in host:
        return False
    return "." in host and not host.replace(".", "").isdigit()


def _looks_like_ip_literal(value: str) -> bool:
    text = _host_part(value)
    if not text:
        return False
    host = text.split("/")[0].split(":")[0]
    parts = host.split(".")
    if len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
        return True
    return ":" in text and all(char in "0123456789abcdefABCDEF:" for char in text)


def _asm_depth_evidence_inputs(engagement_id: str, *, runtime) -> dict[str, Any]:
    """Harvest gate inputs from the run's *recorded* artefacts.

    The gates must be judged on evidence, not on optimism: ownership comes from
    DNS/ownership relations that carry evidence refs, exposure comes from the
    Web assessment's fingerprint artefacts, and hypotheses come from the
    recorded candidate findings.  When a source is empty the gate records an
    explicit skip with a reason instead of passing silently.
    """

    store = runtime.active_store
    events = store.list_events(engagement_id)
    relations = _passive_discovery_relations_from_events(events)
    ownership_refs: list[str] = []
    for relation in relations:
        if str(getattr(relation, "relation_type", "")) not in {
            "resolves_to",
            "cname_to",
            "certificate_names",
            "observed_on",
            "same_service_identity",
        }:
            continue
        ownership_refs.extend(str(ref.evidence_id) for ref in (relation.evidence_refs or ()))

    assessment = store.get_web_assessment(engagement_id)
    findings = tuple(getattr(assessment, "candidate_findings", ()) or ()) if assessment is not None else ()
    surface = getattr(assessment, "web_surface", None) if assessment is not None else None
    has_fingerprint = bool(
        surface is not None
        and (
            tuple(getattr(surface, "technologies", ()) or ())
            or tuple(getattr(surface, "service_observations", ()) or ())
            or tuple(getattr(surface, "services", ()) or ())
        )
    )
    version_refs: list[str] = []
    if has_fingerprint:
        version_refs.extend(str(ref.evidence_id) for ref in (getattr(assessment, "evidence_refs", ()) or ()))
        version_refs.extend(str(ref.evidence_id) for ref in (getattr(surface, "screenshots", ()) or ()))
        for finding in findings:
            version_refs.extend(str(ref.evidence_id) for ref in (finding.evidence_refs or ()))

    return {
        "ownership_evidence": tuple(dict.fromkeys(ownership_refs)),
        "ownership_skip_reason": (
            "" if ownership_refs else "no DNS/ownership/certificate relation in this run carried an evidence reference"
        ),
        "version_evidence": tuple(dict.fromkeys(version_refs)),
        "version_skip_reason": (
            "" if version_refs else "no fingerprint produced a version assertion backed by an artefact"
        ),
        "hypotheses": hypotheses_from_findings(findings),
        "hypothesis_skip_reason": (
            "" if findings else "no candidate finding survived the Web surface pass, so no testable hypothesis was formed"
        ),
    }


def _asm_depth_lane_summary(engagement_id: str, *, runtime) -> dict[str, Any]:
    """Route the approved assets across the five lanes for the run's metadata."""

    store = runtime.active_store
    assets = tuple(
        asset
        for asset in store.list_assets(engagement_id)
        if str(getattr(asset, "status", "")) == "approved"
    )
    assessment = store.get_web_assessment(engagement_id)
    assessed_ids = set(getattr(assessment, "asset_ids", ()) or ()) if assessment is not None else set()
    surface = getattr(assessment, "web_surface", None) if assessment is not None else None
    cdn_hint = bool(getattr(surface, "cdn", None)) if surface is not None else False
    observations = tuple(
        AssetObservation(
            asset_id=str(getattr(asset, "asset_id", "")),
            value=str(getattr(asset, "value", "")),
            asset_type=str(getattr(asset, "asset_type", "")),
            http_responded=(str(getattr(asset, "asset_id", "")) in assessed_ids) if assessed_ids else None,
            resolved=None,
            cdn_detected=cdn_hint and str(getattr(asset, "asset_id", "")) in assessed_ids,
        )
        for asset in assets
    )
    routing = route_asset_lanes(observations)
    return {
        "assignments": {lane: list(ids) for lane, ids in routing.assignments.items()},
        "no_response_asset_ids": list(routing.no_response),
        "criteria": routing.criteria,
    }


def _materialize_asm_depth_runtime_task(
    *,
    engagement_id: str,
    actor_id: str,
    reason: str,
    runtime,
) -> dict[str, Any]:
    """Create or advance the single persistent ASM run-agent task.

    Idempotent by construction: the task id is derived from the engagement, so
    concurrent materializations converge on one durable task, and the internal
    state machine advances at most one node per completed claim.
    """

    store = runtime.active_store
    events = store.list_events(engagement_id)
    snapshot = current_engagement_agent_runtime(
        engagement_id,
        active_model_config_store=runtime.active_model_config_store,
        active_store=store,
    )
    existing = tuple(
        task
        for task in select_asm_run_agent_tasks(snapshot.tasks)
        if str(getattr(task, "engagement_id", "")) == engagement_id
    )
    # Invariant: exactly one claimable ASM run-agent generation.  The repair
    # path branches a failed run-agent into a `retry.*` task that inherits the
    # metadata flag, so without this guard two generations could be claimed in
    # parallel.  Supersede the older, unleased ones and record why.
    authoritative = select_asm_run_agent_generation(existing)
    for conflict in claimable_asm_run_agent_conflicts(existing):
        emit_control_plane_event(store,
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            payload={
                "task_id": str(getattr(conflict, "task_id", "")),
                "update": {
                    "status": "cancelled",
                    "blockers": ["superseded_asm_run_agent_generation"],
                    "next_action": "superseded_by_newer_asm_generation",
                },
            },
        )
    if authoritative is not None:
        existing = tuple(
            task
            for task in existing
            if str(getattr(task, "task_id", "")) == str(getattr(authoritative, "task_id", ""))
        )
    engagement = store.get_engagement(engagement_id)
    assets = tuple(
        asset
        for asset in store.list_assets(engagement_id)
        if str(getattr(asset, "status", "")) == "approved"
    )
    shape = _asm_scope_shape(engagement, assets)
    # The plan's rationale is user-facing copy: keep the graph-run trigger (an
    # internal id) out of it and record that on the events instead.
    # The depth the operator/model asked for comes from the recorded intake plan;
    # the plan itself clamps it to the observable floor, so a request can raise
    # depth but never lower it.  Until this was wired the
    # only production call passed ``decided_by="floor"`` and the model's choice
    # was dead code -- ``requested_intensity`` had no caller at all.
    _intake_plan = _operator_intake_plan_from_event(_latest_operator_intake_event(events))
    _requested_intensity = str(getattr(_intake_plan, "requested_intensity", "") or "")
    plan: ReconPlan = build_recon_plan(
        shape,
        requested_intensity=_requested_intensity or None,
        decided_by="model" if _requested_intensity else "floor",
        rationale=(
            f"intake requested intensity {_requested_intensity!r}; clamped to the observable floor"
            if _requested_intensity
            else ""
        ),
    )
    state, last_advance_index, _last_advance_event_id = _asm_depth_state_from_events(events)
    if state is None and authoritative is not None:
        # The first advance has no previous event: rebuild the initial machine
        # from the task metadata, otherwise the machine never starts.
        state = asm_depth_state_from_task_metadata(
            getattr(authoritative, "metadata", {}),
            engagement_id=engagement_id,
            plan=plan,
        )

    created_task_ids: list[str] = []
    advanced = False
    if not existing:
        state = state or AsmDepthState(
            engagement_id=engagement_id,
            intensity=plan.intensity,
            lanes_required=plan.lanes_required,
        )
        task = AgentRuntimeTask(
            task_id=asm_run_agent_task_id(engagement_id),
            engagement_id=engagement_id,
            agent_role=ASM_RUN_AGENT_ROLE,
            title=ASM_RUN_AGENT_TITLE,
            objective=ASM_RUN_AGENT_OBJECTIVE,
            status="ready",
            phase=_ASM_DEPTH_PHASE,
            worker_kind=ASM_RUN_AGENT_WORKER_KIND,
            priority=ASM_RUN_AGENT_PRIORITY,
            target_asset_ids=tuple(str(asset.asset_id) for asset in assets),
            next_action=state.node,
            metadata=asm_depth_task_metadata(state, plan),
        )
        emit_control_plane_event(store,
            engagement_id,
            event_type="agent_runtime.task_created",
            actor=actor_id,
            payload={
                "schema_version": "netsec.agent_runtime_task_created/1",
                "task": task.model_dump(mode="json"),
                "source": ASM_RUN_AGENT_SOURCE,
                "reason": reason,
            },
        )
        created_task_ids.append(task.task_id)
    else:
        task = existing[0]
        gen_ids = {
            str(getattr(item, "task_id", ""))
            for item in select_asm_run_agent_tasks(snapshot.tasks)
            if str(getattr(item, "engagement_id", "")) == engagement_id
        } | {str(getattr(task, "task_id", ""))}
        claims = _asm_depth_claims_since(events, task_ids=gen_ids, since_index=last_advance_index)
        if state is not None and claims > 0 and not state.complete:
            inputs = _asm_depth_evidence_inputs(engagement_id, runtime=runtime)
            lane_summary = _asm_depth_lane_summary(engagement_id, runtime=runtime)
            inputs["lane_results"] = {
                lane: {"assets": ids} for lane, ids in lane_summary["assignments"].items()
            }
            next_state = advance_asm_depth(state, **inputs).model_copy(
                update={"no_response_asset_ids": tuple(lane_summary["no_response_asset_ids"])}
            )
            emit_control_plane_event(store,
                engagement_id,
                event_type=ASM_DEPTH_STATE_EVENT,
                actor=actor_id,
                payload={
                    "schema_version": "netsec.asm_depth_state/1",
                    "engagement_id": engagement_id,
                    "from_node": state.node,
                    "to_node": next_state.node,
                    "trigger": reason,
                    "claims_since_last_advance": claims,
                    "worker_lease_live": lease_is_live(getattr(task, "lease", None)),
                    "recon_plan": plan.model_dump(mode="json"),
                    "lane_routing": lane_summary,
                    "state": next_state.model_dump(mode="json"),
                },
            )
            state = next_state
            advanced = True
            emit_control_plane_event(store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "phase": _ASM_DEPTH_PHASE,
                        "next_action": state.node,
                        "status": "completed" if state.complete else "ready",
                        "metadata": asm_depth_task_metadata(state, plan),
                    },
                },
            )
        elif state is not None:
            # the ladder still has rungs this scope can answer, but the only
            # run-agent generation is terminal -- no claim can arrive, so those
            # rungs would be closed as "the run ended" while the run is still
            # going.  Open the next claiming opportunity (bounded by the rung
            # count, recorded on the event) instead of re-queueing a finished task.
            generations = asm_run_agent_generation_count(events)
            should_redispatch, redispatch_reason = asm_should_redispatch(
                state=state,
                authoritative_status=str(getattr(task, "status", "")),
                lease_live=lease_is_live(getattr(task, "lease", None)),
                generation_count=generations,
            )
            if should_redispatch:
                generation = generations + 1
                redispatch_task = AgentRuntimeTask(
                    task_id=asm_run_agent_generation_task_id(engagement_id, generation),
                    engagement_id=engagement_id,
                    agent_role=ASM_RUN_AGENT_ROLE,
                    title=ASM_RUN_AGENT_TITLE,
                    objective=ASM_RUN_AGENT_OBJECTIVE,
                    status="ready",
                    phase=_ASM_DEPTH_PHASE,
                    worker_kind=ASM_RUN_AGENT_WORKER_KIND,
                    priority=ASM_RUN_AGENT_PRIORITY,
                    target_asset_ids=tuple(str(asset.asset_id) for asset in assets),
                    next_action=state.node,
                    metadata={
                        **asm_depth_task_metadata(state, plan),
                        "asm_depth_redispatch_index": generation,
                    },
                )
                emit_control_plane_event(store,
                    engagement_id,
                    event_type="agent_runtime.task_created",
                    actor=actor_id,
                    payload={
                        "schema_version": "netsec.agent_runtime_task_created/1",
                        "task": redispatch_task.model_dump(mode="json"),
                        "source": ASM_RUN_AGENT_SOURCE,
                        "reason": f"ASM depth redispatch generation {generation}: {redispatch_reason}",
                    },
                )
                created_task_ids.append(redispatch_task.task_id)
            # Keep the plan/lane view fresh without advancing the machine.
            emit_control_plane_event(store,
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "phase": _ASM_DEPTH_PHASE,
                        "next_action": state.node,
                        "status": task.status,
                        "metadata": asm_depth_task_metadata(state, plan),
                    },
                },
            )

    return {
        "engagement_id": engagement_id,
        "task_id": asm_run_agent_task_id(engagement_id),
        "created": bool(created_task_ids),
        "advanced": advanced,
        "recon_plan": plan.model_dump(mode="json"),
        "asm_depth_node": state.node if state is not None else "",
        "max_run_agents": plan.max_run_agents,
    }


def _materialize_asm_depth_after_graph_run(
    *,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
    graph_response: EngagementAgentGraphRunResponse,
    runtime,
) -> dict[str, Any] | None:
    return _materialize_asm_depth_after_graph_run_impl(
        engagement_id=engagement_id,
        request=request,
        graph_response=graph_response,
        runtime=runtime,
    )


def _engagement_has_asm_run_agent(engagement_id: str, *, runtime) -> bool:
    """True when this engagement already has the persistent ASM run-agent task."""

    try:
        snapshot = current_engagement_agent_runtime(
            engagement_id,
            active_model_config_store=runtime.active_model_config_store,
            active_store=runtime.active_store,
        )
    except Exception:  # noqa: BLE001 - a missing snapshot simply means "no task yet"
        return False
    return bool(select_asm_run_agent_tasks(snapshot.tasks))


def _materialize_asm_depth_after_graph_run_impl(
    *,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
    graph_response: EngagementAgentGraphRunResponse,
    runtime,
) -> dict[str, Any] | None:
    """Materialize the ASM run-agent once the graph has entered the depth node."""

    # "interrupted" is the normal state once the run parks at the Stage 2
    # target-selection human gate -- the ASM depth node has already been passed,
    # so the run-agent must still be (re)materialized/advanced.  Only a failed
    # graph run is skipped.
    if str(graph_response.graph_run.status) not in {"completed", "interrupted"}:
        return None
    final_state = graph_response.graph_run.final_state
    current_node = str(getattr(final_state, "current_node", ""))
    if current_node not in {
        _ASM_DEPTH_PHASE,
        "web_surface_assessment",
        "stage1_summary",
        "target_selection",
    } and not _engagement_has_asm_run_agent(engagement_id, runtime=runtime):
        # The current-node gate exists to decide when to *create* the ASM
        # run-agent.  Applying it to the advance step froze the ladder: the
        # r11 run-agent recorded 7 turns while the graph was parked on other
        # nodes, so no advance ran and /asm-depth still reported
        # node=asset_classification / depth_status=pending at the end of a
        # finished run.  Once the task exists, worker progress is what licenses
        # an advance.
        return None
    try:
        return _materialize_asm_depth_runtime_task(
            engagement_id=engagement_id,
            actor_id=request.actor_id,
            reason="production_graph_reached_asm_depth",
            runtime=runtime,
        )
    except Exception as exc:  # noqa: BLE001 - depth work must not break the graph result
        logging.getLogger(__name__).warning("ASM depth materialization failed: %s", exc)
        return {"engagement_id": engagement_id, "error": str(exc)}


def _schedule_control_plane_worker_after_graph(
    *,
    engagement_id: str,
    actor_id: str,
    source: str,
    runtime: Any,
) -> None:
    """Schedule the next single-task worker when projection mode owns execution."""

    if str(runtime.active_settings.agent_worker_execution_mode) != "projection":
        return
    if not getattr(runtime, "control_plane_execution_enabled", True):
        return
    snapshot = current_engagement_agent_runtime(
        engagement_id,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
    )
    task = next(
        (
            item
            for item in snapshot.tasks
            if item.status == "ready"
            and not _task_is_projection_only(item)
            and str(item.metadata.get("execution_owner") or "agent_worker") == "agent_worker"
        ),
        None,
    )
    if task is None:
        return
    key = (engagement_id, task.task_id)
    with runtime.graph_continuation_lock:
        if key in runtime.control_plane_worker_in_flight:
            return
        runtime.control_plane_worker_in_flight.add(key)

    emit_control_plane_event(
        runtime.active_store,
        engagement_id,
        event_type="agent_runtime.control_plane_worker_scheduled",
        actor=actor_id,
        run_id=task.host_run_id,
        mission_id=task.mission_id or None,
        conversation_id=task.conversation_id or None,
        graph_run_id=task.graph_run_id or None,
        payload={
            "schema_version": "netsec.agent_control_plane_worker/1",
            "task_id": task.task_id,
            "worker_kind": task.worker_kind,
            "source": source,
        },
    )

    def run_worker() -> None:
        summary = None
        try:
            summary = run_agent_worker_runner(
                AgentWorkerRunnerConfig(
                    control_plane_url=f"http://127.0.0.1:{runtime.active_settings.port}",
                    engagement_id=engagement_id,
                    actor_id="control_plane_execution_driver",
                    runner_id="control-plane-execution-driver",
                    config_path=runtime.active_settings.runtime_config_path,
                    tools_path=runtime.active_settings.tools_path,
                    mcp_servers_path=runtime.active_mcp_connector_store.catalog_path(),
                    model_secret_path=str(runtime.active_model_config_store.secret_path),
                    max_tasks=1,
                    max_turns_per_task=runtime.active_settings.agent_worker_max_turns_per_task,
                    max_total_turns_per_task=runtime.active_settings.agent_worker_max_total_turns_per_task,
                    execute_tools=runtime.active_settings.agent_worker_execute_tools,
                    dry_run_llm=False,
                    allow_model_dry_run_fallback=False,
                    recorded_llm_path="",
                    include_planned=False,
                    heartbeat_enabled=False,
                    persistent_runner=True,
                    http_timeout_seconds=300.0,
                    max_context_assembly_retries=1,
                    reason="control-plane execution driver after graph pass",
                ),
                client=getattr(runtime, "control_plane_worker_client", None),
                stop_requested=runtime.control_plane_worker_stop.is_set,
            )
            emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.control_plane_worker_completed",
                actor=actor_id,
                run_id=task.host_run_id,
                payload={
                    "schema_version": "netsec.agent_control_plane_worker/1",
                    "task_id": task.task_id,
                    "source": source,
                    "claimed_count": summary.claimed_count,
                    "completed_count": summary.completed_count,
                    "failed_count": summary.failed_count,
                    "stop_reason": summary.stop_reason,
                },
            )
        except Exception as exc:  # noqa: BLE001 - worker failure is audited.
            logging.getLogger(__name__).exception(
                "control-plane execution worker failed"
            )
            emit_control_plane_event(
                runtime.active_store,
                engagement_id,
                event_type="agent_runtime.control_plane_worker_failed",
                actor=actor_id,
                run_id=task.host_run_id,
                payload={
                    "schema_version": "netsec.agent_control_plane_worker/1",
                    "task_id": task.task_id,
                    "source": source,
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:1200],
                },
            )
        finally:
            with runtime.graph_continuation_lock:
                runtime.control_plane_worker_in_flight.discard(key)
            # A worker report may return a task to ``ready`` (for example an
            # automatic contract retry) while this worker is still in flight.
            # That report-time schedule is correctly suppressed by the guard
            # above, so the driver must re-check ready work only after the
            # worker has fully returned.  If a report or graph continuation
            # already scheduled another task, its own in-flight key deduplicates
            # this call.
            if (
                summary is not None
                and summary.claimed_count > 0
                and not runtime.control_plane_worker_stop.is_set()
            ):
                _schedule_control_plane_worker_after_graph(
                    engagement_id=engagement_id,
                    actor_id=actor_id,
                    source="worker_completion",
                    runtime=runtime,
                )

    runtime.graph_continuation_executor.submit(run_worker)


def _execute_engagement_agent_graph(
    engagement_id: str,
    request: EngagementAgentGraphRunRequest, *, runtime
) -> EngagementAgentGraphRunResponse:
    """Run the authoritative product graph and materialize Host graph work.

    Both the HTTP endpoint and task/Human-Gate product flows use this
    helper. Normal task execution is exclusively owned by the Agent Worker
    LLM tool loop; deterministic dispatch endpoints are maintenance-only.
    """

    app_config = getattr(runtime, "active_app_config", None)
    model_routing_enabled = bool(getattr(getattr(app_config, "run", None), "model_routing", False))

    graph_response = run_engagement_agent_graph(
        runtime.active_store,
        engagement_id,
        request,
        checkpoint_uri=_langgraph_checkpoint_uri(runtime.active_settings),
        passive_discovery_bootstrap=lambda: _bootstrap_passive_discovery(
            engagement_id, request.actor_id, runtime=runtime
        ),
        web_surface_bootstrap=lambda: _bootstrap_web_surface_probe(
            engagement_id, request.actor_id, runtime=runtime
        ),
        host_handoff_fn=lambda asset_ids, actor_id, reason: tuple(
            run.run_id
            for run in runtime.prepare_host_runs(
                engagement_id,
                HandoffPreviewRequest(
                    asset_ids=tuple(asset_ids),
                    actor_id=actor_id,
                    reason=reason or "deterministic Stage 2 handoff from production graph",
                ),
            ).host_runs
        ),
        model_routing_enabled=model_routing_enabled,
        # The order of work is the model's decision: hand it the open obligations and
        # check the answer against the ledger (a non-answer is a recorded fallback).
        obligation_selector_fn=_build_llm_obligation_selector_from_model_config(
            runtime.active_model_config_store,
            usage_sink=_hook_sink(runtime.active_store, engagement_id, request.actor_id),
        ),
        # The second legal source of obligations: leads the model raises over the
        # observed surface (a ledger of mapping facts alone finishes without work).
        hypothesis_proposer_fn=_build_llm_hypothesis_proposer_from_model_config(
            runtime.active_model_config_store,
            usage_sink=_hook_sink(runtime.active_store, engagement_id, request.actor_id),
        ),
        # The proof role's experiment: the model chooses the request, the platform runs
        # it inside the unit's origin and keeps the raw answer as evidence.
        obligation_experiment_fn=_build_llm_obligation_experiment_from_model_config(
            runtime.active_model_config_store,
            usage_sink=_hook_sink(runtime.active_store, engagement_id, request.actor_id),
        ),
        # The verify role's verdict: the observation was already recorded by the proof
        # role, so this hands the model the unit, the class and the raw answer and asks
        # for the terminal state. The judgement ledger keeps the enforcement.
        obligation_verdict_fn=_build_llm_obligation_verdict_from_model_config(
            runtime.active_model_config_store,
            usage_sink=_hook_sink(runtime.active_store, engagement_id, request.actor_id),
        ),
        # C57: an obligation experiment binds the same recorded browser session the
        # deterministic Web probe binds, and says which session produced its answer.
        browser_session_store=getattr(runtime, "active_browser_session_store", None),
        # Equipment that hangs on the obligation: the proof's model may consult the run's
        # own skill and knowledge corpora before it chooses a request, and what it read is
        # recorded against the obligation.  The registries are the platform's existing
        # ones, so "what is in the library" keeps one answer.
        skill_registry=getattr(runtime, "active_skill_registry", None),
        knowledge_registry=getattr(runtime, "active_knowledge_registry", None),
    )
    try:
        # Coverage-driven safety net: every graph pass re-checks approved
        # Web/domain assets that are not yet covered by an assessment and
        # probes them in the background (bounded by a cooldown).
        _bootstrap_web_surface_probe(engagement_id, request.actor_id, runtime=runtime)
    except Exception:  # noqa: BLE001 - best-effort safety net.
        pass
    _materialize_asm_depth_after_graph_run(
        engagement_id=engagement_id,
        request=request,
        graph_response=graph_response,
        runtime=runtime,
    )
    _benchmark_verdict_probe(engagement_id, actor_id=request.actor_id, runtime=runtime)
    _maybe_auto_report_drafts(engagement_id, actor_id=request.actor_id, runtime=runtime)
    _enqueue_report_writer(engagement_id, actor_id=request.actor_id, runtime=runtime)
    _schedule_control_plane_worker_after_graph(
        engagement_id=engagement_id,
        actor_id=request.actor_id,
        source="global_graph",
        runtime=runtime,
    )
    return graph_response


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
                "launch_stage1": True,
            },
        )
    except Exception as exc:  # noqa: BLE001 - seeding is best-effort; scope creation already succeeded.
        print(f"[one-click] URL seed failed for {engagement_id}: {type(exc).__name__}: {exc}", flush=True)
        return
    try:
        _execute_engagement_agent_graph(
            engagement_id,
            EngagementAgentGraphRunRequest(
                actor_id="operator",
                max_nodes=24,
                require_langgraph=True,
                handler_mode="production_plan",
                reason="one-click URL target intake launched Stage 1",
            ), runtime=runtime
        )
    except Exception as exc:  # noqa: BLE001 - graph launch is best-effort; daemon can advance later.
        print(f"[one-click] Stage1 launch failed for {engagement_id}: {type(exc).__name__}: {exc}", flush=True)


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


def _runtime_session_cockpit_response(
    engagement_id: str,
    *,
    snapshot: AgentRuntimeSnapshot,
    session: AgentRuntimeSession,
    requested_task_id: str = "",
    include_snapshot: bool = False, runtime
) -> AgentRuntimeSessionCockpitResponse:
    events = runtime.active_store.list_events(engagement_id)
    tasks = tuple(
        _bounded_agent_runtime_task_for_web(task)
        for task in _runtime_session_tasks(snapshot, session, include_child_tasks=True)
    )
    root_task = next((task for task in tasks if task.task_id == session.root_task_id), tasks[0])
    focus_task = _runtime_session_focus_task(
        tasks,
        root_task_id=root_task.task_id,
        requested_task_id=requested_task_id,
    )
    projection = current_mission_projection(engagement_id, runtime=runtime)
    graph_run = next(
        (
            item
            for item in projection.graph_runs
            if item.graph_run_id == session.graph_run_id
            or (
                item.conversation_id == (session.conversation_id or session.session_id)
                and item.graph_run_id
                == next(
                    (
                        conversation.active_graph_run_id
                        for conversation in projection.conversations
                        if conversation.conversation_id == item.conversation_id
                    ),
                    item.graph_run_id,
                )
            )
        ),
        None,
    )
    latest_turns = _agent_tool_loop_turn_records(
        events,
        task_id=focus_task.task_id,
        host_run_id=focus_task.host_run_id or "",
        limit=1,
    )
    latest_turn = latest_turns[-1] if latest_turns else None
    action_candidates = _runtime_session_action_candidates(events, session=session, tasks=tasks, limit=8)
    worker_pool_status = _runtime_worker_pool_status(
        engagement_id,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
        lightweight=True,
    )
    runners = _collect_worker_pool_runners(events, stale_after_seconds=120, limit=6)
    evidence_ids = _runtime_session_evidence_ids(session, tasks, latest_turn)
    latest_observation_feedback = _runtime_session_latest_observation_feedback(
        events,
        session=session,
        tasks=tasks,
        focus_task=focus_task,
    )
    focus = AgentRuntimeSessionCockpitFocusTask(
        task=focus_task,
        is_root=focus_task.task_id == root_task.task_id,
        has_active_lease=focus_task.lease is not None and focus_task.lease.status == "active",
        latest_tool_loop_status=latest_turn.status if latest_turn is not None else "",
        latest_tool_loop_turn_index=latest_turn.turn_index if latest_turn is not None else 0,
        evidence_ref_count=len(set(focus_task.evidence_refs) | set(latest_turn.evidence_ref_ids if latest_turn else ())),
        blocker_count=len(focus_task.blockers),
        recommended_view=_runtime_session_focus_view(focus_task),
    )
    operations = _runtime_session_cockpit_operations(
        engagement_id,
        session=session,
        tasks=tasks,
        focus_task=focus_task,
        worker_pool_status=worker_pool_status,
        action_candidates=action_candidates,
        graph_run=graph_run,
    )
    cockpit_conversation_id = session.conversation_id or session.session_id
    cockpit_conversation = next(
        (item for item in projection.conversations if item.conversation_id == cockpit_conversation_id),
        None,
    )
    cockpit_mission = next(
        (
            item
            for item in projection.missions
            if cockpit_conversation is not None and item.mission_id == cockpit_conversation.mission_id
        ),
        None,
    )
    report_id = cockpit_mission.report_id or "" if cockpit_mission is not None else ""
    context_connectors = _runtime_session_cockpit_context_connectors(
        events=events,
        snapshot=snapshot,
        session=session,
        tasks=tasks,
        active_knowledge_registry=runtime.active_knowledge_registry,
        active_skill_registry=runtime.active_skill_registry,
    )
    warnings = _runtime_session_cockpit_warnings(
        snapshot=snapshot,
        session=session,
        focus_task=focus_task,
        latest_turn=latest_turn,
        worker_pool_status=worker_pool_status,
        runners=runners,
        action_candidates=action_candidates,
        graph_run=graph_run,
    )
    targeted_host_run_id = session.host_run_id
    if not targeted_host_run_id:
        child_host_missions = [
            mission
            for mission in projection.missions
            if mission.mission_type == "host_pentest"
            and mission.parent_mission_id == session.mission_id
            and mission.host_run_ids
        ]
        child_host_missions.sort(key=lambda item: item.updated_at, reverse=True)
        if child_host_missions:
            targeted_host_run_id = child_host_missions[0].host_run_ids[0]
    target_session = None
    target_loop_state_for_projection = None
    if targeted_host_run_id:
        try:
            target_loop_state_for_projection = runtime.active_store.get_host_target_state(
                engagement_id,
                targeted_host_run_id,
            )
            target_session = build_host_target_session_projection(
                engagement_id,
                runtime.active_store.get_host_run(
                    engagement_id,
                    targeted_host_run_id,
                ),
                events,
                target_loop_state=target_loop_state_for_projection,
            )
        except Exception:  # noqa: BLE001 - projection must not break the cockpit
            target_session = None
    aggregate_evidence_count = len(evidence_ids)
    if target_session is not None:
        evidence_ids = tuple(
            dict.fromkeys(
                (
                    *evidence_ids,
                    *(
                        item.evidence_id
                        for item in target_session.evidence
                        if item.evidence_id
                    ),
                )
            )
        )
        loaded_target_skill_count = len(target_session.loaded_skills)
        aggregate_evidence_count = max(
            aggregate_evidence_count,
            int(getattr(target_session, "evidence_count", 0) or 0),
            len(target_session.evidence),
        )
        if loaded_target_skill_count > context_connectors.loaded_skill_ref_count:
            context_connectors = context_connectors.model_copy(
                update={
                    "loaded_skill_ref_count": loaded_target_skill_count,
                    "context_sections": tuple(
                        dict.fromkeys(
                            (*context_connectors.context_sections, "skills", "evidence")
                        )
                    ),
                }
            )
        if isinstance(target_loop_state_for_projection, dict):
            target_state_document = target_loop_state_for_projection.get("target_state")
            knowledge_hint_count = (
                len(target_state_document.get("knowledge_hints") or ())
                if isinstance(target_state_document, dict)
                else 0
            )
            if knowledge_hint_count > context_connectors.retrieved_knowledge_ref_count:
                context_connectors = context_connectors.model_copy(
                    update={
                        "retrieved_knowledge_ref_count": knowledge_hint_count,
                        "context_sections": tuple(
                            dict.fromkeys(
                                (*context_connectors.context_sections, "knowledge")
                            )
                        ),
                    }
                )
    navigation_targets = _runtime_session_navigation_targets(
        engagement_id,
        session=session,
        focus_task=focus_task,
        actions=action_candidates,
        evidence_count=aggregate_evidence_count,
        report_id=report_id,
    )
    host_phase, phase_source = _cockpit_host_phase(
        engagement_id,
        session=session,
        events=events,
        runtime=runtime,
        target_session=target_session,
    )
    if target_session is not None:
        product_status = str(getattr(target_session, "status", "") or "")
        status_source = "host_run"
    else:
        product_status = (
            str(
                getattr(
                    getattr(cockpit_mission, "status", ""),
                    "value",
                    getattr(cockpit_mission, "status", ""),
                )
                or ""
            )
            if cockpit_mission is not None
            else session.status
        )
        status_source = "mission_projection" if cockpit_mission is not None else "runtime_session"
    return AgentRuntimeSessionCockpitResponse(
        engagement_id=engagement_id,
        host_phase=host_phase,
        phase_source=phase_source,
        product_status=product_status,
        status_source=status_source,
        session=session,
        root_task=root_task,
        focus_task=focus,
        child_tasks=tuple(task for task in tasks if task.task_id != root_task.task_id),
        latest_tool_loop=latest_turn,
        latest_observation_feedback=latest_observation_feedback,
        target_session=target_session,
        worker_pool=_runtime_session_worker_pool_summary(worker_pool_status),
        runners=tuple(runners),
        actions=action_candidates,
        available_operations=operations,
        context_connectors=context_connectors,
        navigation_targets=navigation_targets,
        next_action=_runtime_session_cockpit_next_action(
            session=session,
            focus_task=focus_task,
            latest_turn=latest_turn,
            worker_pool_status=worker_pool_status,
            action_candidates=action_candidates,
        ),
        warnings=warnings,
        evidence_count=aggregate_evidence_count,
        report_id=report_id,
        event_cursor=events[-1].event_id if events else "",
        event_count=len(events),
        metrics={
            "session_task_count": len(tasks),
            "child_task_count": max(len(tasks) - 1, 0),
            # Projection-only plan rows have no executor; counting them as open
            # work made a completed session read as waiting on itself.
            "open_task_count": sum(
                1
                for task in tasks
                if task.status not in {"completed", "cancelled"} and not _task_is_projection_only(task)
            ),
            "terminal_task_count": sum(1 for task in tasks if task.status in {"completed", "cancelled", "failed"}),
            "action_count": len(action_candidates),
            "awaiting_user_action_count": sum(
                1 for action in action_candidates if action.status is AgentActionCandidateStatus.AWAITING_USER
            ),
            "ready_for_retry_action_count": sum(
                1 for action in action_candidates if action.status is AgentActionCandidateStatus.READY_FOR_RETRY
            ),
            "online_runner_count": sum(1 for runner in runners if runner.online),
            "worker_pool_desired_state": worker_pool_status.desired_state,
            "graph_backend": graph_run.backend if graph_run is not None else "unknown",
            "graph_checkpoint_durable": graph_run.checkpoint_durable if graph_run is not None else False,
        },
        snapshot=snapshot if include_snapshot else None,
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


def _cached_runtime_task_agent_execution_envelope(
    engagement_id: str,
    task: AgentRuntimeTask, *, runtime
) -> tuple[dict[str, Any], str, tuple[str, ...], bool]:
    # Run-agent tasks drive every Host stage node with one task identity,
    # so the cache key must include the node and the TTL must be short:
    # otherwise a stale envelope (with an older attack_channels list) is
    # served across node attempts and newly discovered L3 candidates never
    # reach the L4/L5 workbench.
    is_run_agent = bool(task.metadata.get("target_agent_task"))
    cache_key = (
        engagement_id,
        task.task_id,
        task.updated_at.isoformat(),
        str(task.metadata.get("target_phase") or ""),
    )
    cache_ttl = 60.0 if is_run_agent else 300.0
    now = time.monotonic()
    builder = False
    with runtime.task_execution_envelope_cache_lock:
        cached = runtime.task_execution_envelope_cache.get(cache_key)
        cached_node = str((cached[1] or {}).get("node_id") or "") if cached is not None else ""
        current_node = str(task.metadata.get("target_phase") or "")
        if (
            cached is not None
            and now - cached[0] <= cache_ttl
            and (not is_run_agent or cached_node == current_node)
        ):
            return cached[1], cached[2], cached[3], True
        flight = runtime.task_execution_envelope_flights.get(cache_key)
        if flight is None:
            flight = threading.Event()
            runtime.task_execution_envelope_flights[cache_key] = flight
            builder = True

    if not builder:
        # A concurrent Web preflight or Worker request is already building
        # this immutable task-attempt context. Wait for that single flight
        # instead of starting another pgvector/OpenSearch/graph retrieval.
        flight.wait(timeout=90.0)
        with runtime.task_execution_envelope_cache_lock:
            cached = runtime.task_execution_envelope_cache.get(cache_key)
            if cached is not None and time.monotonic() - cached[0] <= cache_ttl:
                return cached[1], cached[2], cached[3], True
            if cache_key not in runtime.task_execution_envelope_flights:
                runtime.task_execution_envelope_flights[cache_key] = threading.Event()
                flight = runtime.task_execution_envelope_flights[cache_key]
                builder = True
        if not builder:
            raise TimeoutError("timed out waiting for the in-flight task execution envelope")

    try:
        envelope_payload, context_fingerprint, warnings = _runtime_task_agent_execution_envelope(
            engagement_id,
            task, runtime=runtime
        )
        with runtime.task_execution_envelope_cache_lock:
            runtime.task_execution_envelope_cache[cache_key] = (
                time.monotonic(),
                envelope_payload,
                context_fingerprint,
                warnings,
            )
            # Bounded process-local cache. Task attempts are immutable;
            # updated tasks naturally receive a different cache key.
            expired = [
                key
                for key, (created, _payload, _fingerprint, _warnings) in runtime.task_execution_envelope_cache.items()
                if time.monotonic() - created > 300
            ]
            for key in expired:
                runtime.task_execution_envelope_cache.pop(key, None)
            # Eight concurrent workers need a small hot set, not a process-wide
            # archive of every task attempt.  Attempt keys change as tasks are
            # updated, so an oversized cache retains stale envelope payloads.
            while len(runtime.task_execution_envelope_cache) > 16:
                oldest = min(runtime.task_execution_envelope_cache, key=lambda key: runtime.task_execution_envelope_cache[key][0])
                runtime.task_execution_envelope_cache.pop(oldest, None)
        return envelope_payload, context_fingerprint, warnings, False
    finally:
        with runtime.task_execution_envelope_cache_lock:
            completed_flight = runtime.task_execution_envelope_flights.pop(cache_key, None)
            if completed_flight is not None:
                completed_flight.set()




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


def _save_negative_experience_draft(
    engagement_id: str,
    *,
    actor_id: str,
    source_run_id: str,
    runtime: Any,
) -> dict[str, Any] | None:
    """Persist a reviewable draft describing what was tried and what was missing.

    Returns the summary dict when a draft was written, ``None`` when there was
    nothing to learn from (which keeps the original deferral honest).
    """

    try:
        from netsec_skill_service import SkillDistillationResult
        from netsec_skill_service.models import NetSecSkill, SkillKind, SkillStatus

        from .judgement_ledger import ledger_from_events
        from .negative_experience import build_negative_experience_document
    except Exception:  # noqa: BLE001 - learning must never break a dispatch
        return None
    store = getattr(runtime, "active_store", None)
    draft_store = getattr(runtime, "active_skill_draft_store", None)
    if store is None or draft_store is None:
        return None
    try:
        events = store.list_events(engagement_id) or store.list_recent_events(engagement_id, limit=5000)
    except Exception:  # noqa: BLE001
        return None
    ledger = ledger_from_events(
        tuple(event.model_dump(mode="json") if hasattr(event, "model_dump") else dict(event) for event in events)
    )
    document = build_negative_experience_document(
        engagement_id=engagement_id,
        records=tuple(ledger.records.values()),
    )
    if document is None:
        return None
    skill = NetSecSkill(
        name=f"negative-experience-{engagement_id[-8:]}",
        kind=SkillKind.EXPERIENCE,
        status=SkillStatus.DRAFT,
        title=f"Negative experience: {document['claim_count']} attempt(s) without a verdict",
        summary=(
            f"本场 run 未产生确认结论：记录 {document['claim_count']} 条尝试过但未达标的路径与缺口。"
            "这是负面经验，不能作为漏洞证据使用。"
        ),
        tags=("negative-experience", "reviewed-draft"),
        source_run_id=source_run_id or None,
        metadata={
            "kind": document["kind"],
            "missing_reasons": document["missing_reasons"],
            "listed_claim_count": document["listed_claim_count"],
            "created_by": actor_id,
        },
        body=document["body"],
    )
    try:
        draft_store.save_draft(SkillDistillationResult(skill=skill, ready_for_review=True))
    except Exception as exc:  # noqa: BLE001 - a failed write must be visible, not fatal
        print(f"[distiller] negative-experience draft write failed: {type(exc).__name__}", flush=True)
        return None
    return document


def _dispatch_skill_distiller_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    context: AgentContextResponse, *, runtime
) -> AgentRuntimeDispatchExecution:
    assessment = runtime.active_store.get_web_assessment(engagement_id)
    if assessment is None:
        return AgentRuntimeDispatchExecution(
            status="deferred",
            summary="Skill Distiller is waiting for a WebAssessmentRecord with evidence-backed context.",
            next_action="gather_evidence_before_skill_draft",
            blockers=("skill_distiller_missing_web_assessment",),
            context_fingerprint=context.context_fingerprint,
            context_plan_summary=_runtime_task_context_plan_summary(context),
            context_recommended_actions=context.context_plan.recommended_actions,
            metrics={"web_assessment_available": False, "evidence_ref_count": 0},
            metadata={
                "failure_category": "knowledge_skill",
                "tool_names": ["skill_distiller"],
                "dedupe_key": f"{task.task_id}:skill_distiller_missing_assessment:{context.context_fingerprint}",
            },
        )
    evidence_refs = tuple(ref.evidence_id for ref in assessment.evidence_refs)
    # F83 (r22 2026-09-17): the trigger used to be "the assessment carries no
    # evidence refs", but the rule it implements is "**a run that confirmed
    # nothing** must still leave a learning artifact".  A run
    # full of probe evidence and zero accepted findings -- exactly r22 -- took
    # neither branch: it had refs, so no negative draft, and it had no accepted
    # finding, so nothing positive to distil.  Ask the ledger instead.
    try:
        from .judgement_ledger import ledger_from_events, summarize as _summarize_ledger

        _ledger_events = runtime.active_store.list_events(engagement_id)
        accepted_findings = int(
            _summarize_ledger(ledger_from_events(_ledger_events)).get(
                "accepted_finding_claim_count"
            )
            or 0
        )
    except Exception:  # noqa: BLE001 - the learning path must never break a dispatch
        accepted_findings = 0
    if _should_write_negative_experience_draft(
        evidence_ref_count=len(evidence_refs),
        accepted_finding_count=accepted_findings,
    ):
        # The negative-experience draft says what was tried and what each attempt
        # lacked; it is explicitly not proof.
        negative = _save_negative_experience_draft(
            engagement_id,
            actor_id=request.actor_id,
            source_run_id=str(task.host_run_id or task.task_id),
            runtime=runtime,
        )
        if negative is not None:
            return AgentRuntimeDispatchExecution(
                status="completed",
                summary=(
                    f"Skill Distiller recorded {negative['claim_count']} negative-experience "
                    "claim(s) as a reviewable draft (no confirmed evidence in this run)."
                ),
                next_action=(
                    "review_negative_experience_draft"
                ),
                blockers=(),
                context_fingerprint=context.context_fingerprint,
                context_plan_summary=_runtime_task_context_plan_summary(context),
                context_recommended_actions=context.context_plan.recommended_actions,
                metrics={
                    "web_assessment_available": True,
                    "evidence_ref_count": 0,
                    "negative_experience_claim_count": negative["claim_count"],
                },
                metadata={
                    "failure_category": "",
                    "negative_experience_draft": True,
                    "missing_reasons": negative["missing_reasons"],
                    "tool_names": ["skill_distiller"],
                    "dedupe_key": f"{task.task_id}:skill_distiller_negative:{context.context_fingerprint}",
                },
            )
        return AgentRuntimeDispatchExecution(
            status="deferred",
            summary="Skill Distiller did not create a draft because no target-bound evidence refs are available.",
            next_action="gather_evidence_before_skill_draft",
            blockers=("skill_distiller_evidence_refs_missing",),
            context_fingerprint=context.context_fingerprint,
            context_plan_summary=_runtime_task_context_plan_summary(context),
            context_recommended_actions=context.context_plan.recommended_actions,
            metrics={"web_assessment_available": True, "evidence_ref_count": 0},
            metadata={
                "failure_category": "evidence_gap",
                "tool_names": ["evidence_judge", "skill_distiller"],
                "dedupe_key": f"{task.task_id}:skill_distiller_evidence_missing:{context.context_fingerprint}",
            },
        )
    before_ids = _event_ids(engagement_id, active_store=runtime.active_store)
    success_level = _skill_distiller_success_level(task)
    response = _distill_skill_draft_from_web_assessment(
        engagement_id,
        actor_id=request.actor_id,
        name=None,
        title=None,
        source_run_id=task.host_run_id,
        success_level=success_level,
        include_host_runs=True,
        event_type_prefix="agent_runtime.skill_draft",
        mission_id=task.mission_id,
        conversation_id=task.conversation_id,
        graph_run_id=task.graph_run_id, runtime=runtime
    )
    new_events = _events_not_in(engagement_id, before_ids, active_store=runtime.active_store)
    blocker_checks = tuple(check for check in response.result.checks if not check.passed and check.severity == "blocker")
    status = "completed" if response.result.ready_for_review and not blocker_checks else "blocked"
    return AgentRuntimeDispatchExecution(
        status=status,
        summary=(
            f"Skill Distiller created draft {response.result.skill.name} "
            f"ready_for_review={response.result.ready_for_review} checks={len(response.result.checks)}."
        ),
        next_action=(
            "review_skill_draft"
            if response.result.ready_for_review
            else "fix_skill_blockers"
        ),
        blockers=tuple(check.detail for check in blocker_checks),
        evidence_refs=evidence_refs,
        artifact_refs=(response.draft_path,) if response.draft_path else (),
        context_fingerprint=context.context_fingerprint,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        framework_context_assembly_summary=_runtime_task_framework_assembly_summary(context),
        context_recommended_actions=context.context_plan.recommended_actions,
        metrics={
            "ready_for_review": response.result.ready_for_review,
            "check_count": len(response.result.checks),
            "blocker_check_count": len(blocker_checks),
            "duplicate_candidate_count": len(response.result.duplicate_candidates),
            "evidence_ref_count": len(evidence_refs),
        },
        metadata={
            "skill_refs": [f"draft:{response.result.skill.name}"] if response.draft_path else [],
            "skill_name": response.result.skill.name,
            "draft_path": response.draft_path or "",
            "success_level": success_level,
            "requires_user_confirmation": True,
            "failure_category": "knowledge_skill" if blocker_checks else "",
            "tool_names": ["skill_distiller"],
            "dedupe_key": f"{task.task_id}:skill_distiller:{response.result.skill.name}:{context.context_fingerprint}",
        },
        events=new_events,
    )




def _dispatch_host_target_coordinator(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    context: AgentContextResponse, *, runtime
) -> AgentRuntimeDispatchExecution:
    if bool(task.metadata.get("host_target_loop")):
        return AgentRuntimeDispatchExecution(
            status="completed",
            summary="Host target session is active; the persistent target-loop runner owns execution.",
            next_action="continue_host_target_loop",
            context_fingerprint=context.context_fingerprint,
            context_plan_summary=_runtime_task_context_plan_summary(context),
            context_recommended_actions=context.context_plan.recommended_actions,
            metrics={"coordination_only": True},
            metadata={
                "requires_user_confirmation": False,
                "coordination_only": True,
                "dedupe_key": f"{task.task_id}:host_target_loop_coordinator",
            },
        )
    raise ContractViolation(
        "retired_host_stage_task_cannot_dispatch: only target_agent_task work "
        "may enter the persistent Host target session"
    )


def _complete_host_runtime_start_gate_after_direct_start(
    record: HostRunRecord,
    *,
    actor_id: str,
    reason: str, runtime
) -> None:
    projection = current_mission_projection(record.engagement_id, runtime=runtime)
    action_request = next(
        (
            item
            for item in projection.action_requests
            if item.host_run_id == record.run_id
            and item.gate_type == "host_runtime_start"
            and item.status in {ActionRequestStatus.PROPOSED, ActionRequestStatus.WAITING_USER, ActionRequestStatus.FAILED}
        ),
        None,
    )
    if action_request is None:
        return
    emit_control_plane_event(runtime.active_store,
        record.engagement_id,
        event_type="action_request.decided",
        actor=actor_id,
        run_id=record.run_id,
        mission_id=action_request.mission_id,
        conversation_id=action_request.conversation_id,
        graph_run_id=action_request.graph_run_id,
        payload={
            "action_request_id": action_request.action_request_id,
            "decision": "approve",
            "actor_id": actor_id,
            "reason": reason or "Host runtime started through explicit API action.",
            "requested_resume_payload": {"source": "host_runs:start"},
        },
    )
    emit_control_plane_event(runtime.active_store,
        record.engagement_id,
        event_type="action_request.execution_started",
        actor=actor_id,
        run_id=record.run_id,
        mission_id=action_request.mission_id,
        conversation_id=action_request.conversation_id,
        graph_run_id=action_request.graph_run_id,
        payload={
            "action_request_id": action_request.action_request_id,
            "decision": "approve",
            "attempt": action_request.execution_attempts + 1,
        },
    )
    emit_control_plane_event(runtime.active_store,
        record.engagement_id,
        event_type="action_request.completed",
        actor="agent_runtime",
        run_id=record.run_id,
        mission_id=action_request.mission_id,
        conversation_id=action_request.conversation_id,
        graph_run_id=action_request.graph_run_id,
        payload={
            "action_request_id": action_request.action_request_id,
            "host_run_id": record.run_id,
            "host_run_status": record.status.value,
        },
    )
    _complete_host_runtime_start_coordination_tasks(
        record,
        action_request=action_request,
        actor_id=actor_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
    )


def _dispatch_host_handoff_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    context: AgentContextResponse, *, runtime
) -> AgentRuntimeDispatchExecution:
    target_asset_ids = _dispatch_target_asset_ids(engagement_id, task, active_store=runtime.active_store)
    if not target_asset_ids:
        raise ContractViolation("host_handoff worker requires operator-selected approved target assets")
    existing_runs = tuple(
        run
        for run in runtime.active_store.list_host_runs(engagement_id)
        if run.handoff.target.asset_id in set(target_asset_ids)
    )
    existing_asset_ids = {run.handoff.target.asset_id for run in existing_runs}
    missing_asset_ids = tuple(asset_id for asset_id in target_asset_ids if asset_id not in existing_asset_ids)
    if not missing_asset_ids:
        materializations = tuple(
            _materialize_host_target_runtime_task(
                engagement_id=engagement_id,
                run_id=run.run_id,
                actor_id=request.actor_id,
                reason=f"host handoff worker refreshed existing Host target session; task_id={task.task_id}",
                runtime=runtime,
            )
            for run in existing_runs
        )
        materialized_task_ids = tuple(
            task_id
            for materialization in materializations
            for task_id in (*materialization.created_task_ids, *materialization.reused_task_ids)
        )
        materialization_events = tuple(event for materialization in materializations for event in materialization.events)
        stage_context_files = tuple(
            path for materialization in materializations for path in (materialization.target_context_file,) if path
        )
        agent_context_files = tuple(
            path for materialization in materializations for path in (materialization.agent_context_file,) if path
        )
        return AgentRuntimeDispatchExecution(
            status="completed",
            summary=(
                f"Host handoff found {len(existing_runs)} existing prepared Host run(s); "
                f"refreshed {len(materialized_task_ids)} Host proof-loop task ref(s)."
            ),
            next_action="continue_host_target_loop",
            artifact_refs=(*tuple(run.run_id for run in existing_runs), *agent_context_files, *stage_context_files),
            context_fingerprint=context.context_fingerprint,
            context_plan_summary=_runtime_task_context_plan_summary(context),
            context_recommended_actions=context.context_plan.recommended_actions,
            metrics={
                "prepared_host_run_count": len(existing_runs),
                "new_host_run_count": 0,
                "target_asset_count": len(target_asset_ids),
                "reused_existing_runs": True,
                "host_target_materialized_run_count": len(materializations),
                "host_target_task_ref_count": len(materialized_task_ids),
            },
            metadata={
                "host_run_ids": [run.run_id for run in existing_runs],
                "host_target_task_ids": list(materialized_task_ids),
                "agent_context_files": list(agent_context_files),
                "host_target_context_files": list(stage_context_files),
                "coordination_only": True,
            },
            events=materialization_events,
        )
    skill_refs = tuple(
        str(item).strip()
        for item in task.metadata.get("skill_refs", ())
        if str(item).strip()
    )
    before_ids = _event_ids(engagement_id, active_store=runtime.active_store)
    response = runtime.prepare_host_runs(
        engagement_id,
        HandoffPreviewRequest(
            asset_ids=missing_asset_ids,
            actor_id=request.actor_id,
            reason=f"{task.objective}; task_id={task.task_id}",
            skill_refs=skill_refs,
        ),
    )
    new_events = _events_not_in(engagement_id, before_ids, active_store=runtime.active_store)
    host_run_ids = tuple(run.run_id for run in response.host_runs)
    context_files = tuple(str(item) for item in response.event.payload.get("agent_context_files", ()) if item)
    context_fingerprints = tuple(
        str(item) for item in response.event.payload.get("agent_context_fingerprints", ()) if item
    )
    evidence_refs = tuple(ref.evidence_id for ref in response.package.evidence_refs)
    materializations = tuple(
        _materialize_host_target_runtime_task(
            engagement_id=engagement_id,
            run_id=run_id,
            actor_id=request.actor_id,
            reason=f"host handoff worker materialized Host target session; task_id={task.task_id}",
            runtime=runtime,
        )
        for run_id in host_run_ids
    )
    materialization_events = tuple(event for materialization in materializations for event in materialization.events)
    host_stage_task_ids = tuple(
        task_id
        for materialization in materializations
        for task_id in (*materialization.created_task_ids, *materialization.reused_task_ids)
    )
    host_target_context_files = tuple(
        path for materialization in materializations for path in (materialization.target_context_file,) if path
    )
    refreshed_context_files = tuple(
        path for materialization in materializations for path in (materialization.agent_context_file,) if path
    )
    refreshed_context_fingerprints = tuple(
        value for materialization in materializations for value in (materialization.agent_context_fingerprint,) if value
    )
    event = emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type="agent_runtime.host_handoff_prepared",
        actor=request.actor_id,
        payload={
            "schema_version": "netsec.agent_runtime_dispatch/1",
            "task_id": task.task_id,
            "target_asset_ids": list(target_asset_ids),
            "prepared_asset_ids": list(missing_asset_ids),
            "existing_host_run_ids": [run.run_id for run in existing_runs],
            "host_run_ids": list(host_run_ids),
            "handoff_ids": [handoff.handoff_id for handoff in response.handoffs],
            "execution_plan_count": len(response.execution_plans),
            "agent_context_files": list(context_files),
            "agent_context_fingerprints": list(context_fingerprints),
            "refreshed_agent_context_files": list(refreshed_context_files),
            "refreshed_agent_context_fingerprints": list(refreshed_context_fingerprints),
            "host_target_context_files": list(host_target_context_files),
            "host_target_task_ids": list(host_stage_task_ids),
            "host_target_materialized_run_count": len(materializations),
            "model_provider": response.model_provider.model_dump(mode="json"),
            "evidence_refs": list(evidence_refs),
            "coordination_only": True,
        },
    )
    return AgentRuntimeDispatchExecution(
        status="completed",
        summary=(
            f"Host handoff prepared {len(host_run_ids)} Host run(s) for {len(missing_asset_ids)} target asset(s); "
            "each isolated Host Mission is now active in the shared Agent runtime."
        ),
        next_action="monitor_host_runs",
        evidence_refs=evidence_refs,
        artifact_refs=(*host_run_ids, *context_files, *refreshed_context_files, *host_target_context_files),
        context_fingerprint=context.context_fingerprint,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        context_recommended_actions=context.context_plan.recommended_actions,
        metrics={
            "prepared_host_run_count": len(host_run_ids),
            "existing_host_run_count": len(existing_runs),
            "target_asset_count": len(target_asset_ids),
            "context_file_count": len(context_files),
            "skill_ref_count": len(skill_refs),
            "host_target_materialized_run_count": len(materializations),
            "host_target_task_ref_count": len(host_stage_task_ids),
            "coordination_only": True,
        },
        metadata={
            "host_run_ids": list(host_run_ids),
            "existing_host_run_ids": [run.run_id for run in existing_runs],
            "handoff_ids": [handoff.handoff_id for handoff in response.handoffs],
            "agent_context_files": list(context_files),
            "agent_context_fingerprints": list(context_fingerprints),
            "refreshed_agent_context_files": list(refreshed_context_files),
            "refreshed_agent_context_fingerprints": list(refreshed_context_fingerprints),
            "host_target_context_files": list(host_target_context_files),
            "host_target_task_ids": list(host_stage_task_ids),
            "coordination_only": True,
            "model_provider": response.model_provider.model_dump(mode="json"),
        },
        events=(*new_events, *materialization_events, event),
    )


def _execute_safe_runtime_worker(
    *,
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    dispatch_id: str,
    context: AgentContextResponse, runtime
) -> AgentRuntimeDispatchExecution:
    if task.worker_kind == "passive_recon":
        return _dispatch_passive_recon_worker(engagement_id, task, request, active_store=runtime.active_store)
    if task.worker_kind == "dns_ownership":
        return _dispatch_dns_ownership_worker(engagement_id, task, active_store=runtime.active_store)
    if task.worker_kind == "web_surface":
        return _dispatch_web_surface_worker(
            engagement_id,
            task,
            request,
            context,
            active_store=runtime.active_store,
            route_callbacks=runtime.route_callbacks,
        )
    if task.worker_kind == "technology_waf":
        return _dispatch_technology_waf_worker(engagement_id, task, request, context, active_store=runtime.active_store)
    if task.worker_kind == "safe_validation":
        return _dispatch_safe_validation_worker(engagement_id, task, context, active_store=runtime.active_store)
    if task.worker_kind == "host_handoff":
        return _dispatch_host_handoff_worker(engagement_id, task, request, context, runtime=runtime)
    if task.worker_kind == "knowledge_retriever":
        return _dispatch_knowledge_retriever_worker(engagement_id, task, request, context, active_agent_runtime_config_store=runtime.active_agent_runtime_config_store, active_store=runtime.active_store)
    if task.worker_kind == "skill_loader":
        return _dispatch_skill_loader_worker(engagement_id, task, request, context, active_skill_registry=runtime.active_skill_registry, active_store=runtime.active_store)
    if task.worker_kind == "skill_distiller":
        return _dispatch_skill_distiller_worker(engagement_id, task, request, context, runtime=runtime)
    if task.worker_kind == "skill_reviewer":
        raise ContractViolation(
            "skill_reviewer is production Agent Worker-only; deterministic maintenance dispatch cannot review LLM Skill output"
        )
    if task.worker_kind == "evidence_judge":
        return _dispatch_evidence_judge_worker(engagement_id, task, dispatch_id, context, active_store=runtime.active_store)
    if task.worker_kind == "host_pentest":
        return _dispatch_host_target_coordinator(engagement_id, task, request, context, runtime=runtime)
    raise ContractViolation(f"runtime dispatcher does not support worker {task.worker_kind}")


def _dispatch_single_runtime_task(
    *,
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    dispatch_id: str, runtime
) -> tuple[AgentRuntimeDispatchTaskResult, tuple[AgentEvent, ...]]:
    if task.worker_kind not in _SAFE_RUNTIME_DISPATCH_WORKERS and task.worker_kind not in _EXPLICIT_RUNTIME_DISPATCH_WORKERS:
        return (
            AgentRuntimeDispatchTaskResult(
                task_id=task.task_id,
                agent_role=task.agent_role,
                worker_kind=task.worker_kind,
                status=task.status,
                summary="Runtime dispatcher skipped a worker owned by the production Agent Worker or Host graph.",
                skipped_reason="maintenance dispatcher only handles explicitly owned maintenance tasks; production Agent Worker owns LLM tool-loop execution",
            ),
            (),
        )
    context = _build_runtime_task_agent_context(engagement_id, task, runtime=runtime)
    context_plan_summary = _runtime_task_context_plan_summary(context)
    framework_context_assembly_summary = _runtime_task_framework_assembly_summary(context)
    execution_envelope, envelope_context_fingerprint, envelope_warnings = _runtime_task_agent_execution_envelope(
        engagement_id,
        task,
        context, runtime=runtime
    )
    compact_execution_envelope = compact_agent_execution_envelope(execution_envelope)
    runtime_service_call = build_runtime_service_call(
        task=task.model_dump(mode="json"),
        execution_envelope=execution_envelope,
        compact_execution_envelope=compact_execution_envelope,
        dispatch_id=dispatch_id,
        dry_run=request.dry_run,
        context_fingerprint=envelope_context_fingerprint or context.context_fingerprint,
        state_summary={
            "current_phase": context.current_phase,
            "flow_blocker_count": len(context.flow_state.blockers),
            "context_warning_count": len(context.context_plan.warnings),
            "retrieval_lane_count": len(context.context_plan.retrieval_lanes),
            "tool_intent_count": len(compact_execution_envelope.get("tool_intents") or ()),
        },
    )
    context_event = emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type="agent_runtime.worker_context_planned",
        actor=request.actor_id,
        run_id=task.host_run_id,
        payload={
            "schema_version": "netsec.agent_runtime_worker_context/1",
            "dispatch_id": dispatch_id,
            "task_id": task.task_id,
            "agent_role": task.agent_role,
            "worker_kind": task.worker_kind,
            "context_fingerprint": context.context_fingerprint,
            "context_plan": context_plan_summary,
            "framework_context_assembly": framework_context_assembly_summary,
        },
    )
    handler_started_event = emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type="agent_runtime.production_service_handler_started",
        actor=request.actor_id,
        run_id=task.host_run_id,
        payload={
            "schema_version": "netsec.agent_runtime_service_handler/1",
            "dispatch_id": dispatch_id,
            "call": compact_runtime_service_call(runtime_service_call),
            "execution_envelope": compact_execution_envelope,
            "warnings": list(envelope_warnings),
        },
    )
    try:
        execution = _execute_safe_runtime_worker(
            engagement_id=engagement_id,
            task=task,
            request=request,
            dispatch_id=dispatch_id,
            context=context, runtime=runtime
        )
    except ContractViolation as exc:
        execution = AgentRuntimeDispatchExecution(
            status="blocked",
            summary=f"{task.worker_kind} dispatcher blocked: {exc}",
            blockers=(str(exc),),
            next_action="repair_then_retry_task",
            metrics={"dispatch_exception": True},
        )
    if not execution.context_fingerprint or not execution.context_plan_summary or not execution.framework_context_assembly_summary:
        execution = execution.model_copy(
            update={
                "context_fingerprint": execution.context_fingerprint or context.context_fingerprint,
                "context_plan_summary": execution.context_plan_summary or context_plan_summary,
                "framework_context_assembly_summary": (
                    execution.framework_context_assembly_summary or framework_context_assembly_summary
                ),
                "context_recommended_actions": execution.context_recommended_actions
                or tuple(context.context_plan.recommended_actions),
                "metrics": {
                    **execution.metrics,
                    "context_plan_warning_count": len(context.context_plan.warnings),
                    "framework_context_assembly_warning_count": len(
                        framework_context_assembly_summary.get("warnings") or ()
                    ),
                    "missing_required_tool_count": len(context.context_plan.tool_preflight.missing_required_tool_ids),
                    "gated_tool_count": len(context.context_plan.tool_preflight.gated_tool_ids),
                },
            }
        )
    execution = execution.model_copy(
        update={
            "metrics": {
                "context_plan_warning_count": len(context.context_plan.warnings),
                "framework_context_assembly_warning_count": len(
                    framework_context_assembly_summary.get("warnings") or ()
                ),
                "missing_required_tool_count": len(context.context_plan.tool_preflight.missing_required_tool_ids),
                "gated_tool_count": len(context.context_plan.tool_preflight.gated_tool_ids),
                **execution.metrics,
            },
        }
    )
    failure_attribution = _runtime_service_failure_attribution(execution)
    runtime_service_result = build_runtime_service_result(
        call=runtime_service_call,
        status=execution.status,
        summary=execution.summary,
        next_action=execution.next_action,
        evidence_refs=execution.evidence_refs,
        artifact_refs=execution.artifact_refs,
        blockers=execution.blockers,
        repair_actions=tuple(_strings_from_any(execution.metadata.get("repair_actions"))),
        failure_attribution=failure_attribution,
        metrics=execution.metrics,
        metadata=execution.metadata,
    )
    compact_service_result = compact_runtime_service_result(runtime_service_result)
    handler_completed_event = emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type="agent_runtime.production_service_handler_completed",
        actor=request.actor_id,
        run_id=task.host_run_id,
        payload={
            "schema_version": "netsec.agent_runtime_service_handler/1",
            "dispatch_id": dispatch_id,
            "call_id": runtime_service_call.call_id,
            "result": compact_service_result,
        },
    )
    execution = execution.model_copy(
        update={
            "metrics": {
                **runtime_service_result.metrics,
                **execution.metrics,
                "production_service_handler_event_count": 2,
            },
            "metadata": {
                **execution.metadata,
                "agent_execution_id": runtime_service_call.execution_id,
                "agent_execution_envelope": compact_execution_envelope,
                "production_service_handler": compact_service_result,
                "observation_feedback": runtime_service_result.observation_feedback.model_dump(mode="json")
                if runtime_service_result.observation_feedback
                else {},
                "reflection_required": runtime_service_result.reflection_required,
                "judge_required": runtime_service_result.judge_required,
                "failure_category": runtime_service_result.failure_category
                or execution.metadata.get("failure_category", ""),
            },
        }
    )
    report = runtime.report_engagement_agent_runtime_worker_result(
        engagement_id,
        task.task_id,
        AgentRuntimeWorkerReportRequest(
            lease_id=task.lease.lease_id if task.lease else "",
            worker_id=task.lease.worker_id if task.lease else f"{request.worker_id_prefix}-{task.worker_kind}",
            holder_id=task.lease.holder_id if task.lease else request.actor_id,
            status=execution.status,  # type: ignore[arg-type]
            summary=execution.summary,
            next_action=execution.next_action,
            blockers=execution.blockers,
            evidence_refs=execution.evidence_refs,
            artifact_refs=execution.artifact_refs,
            metrics=execution.metrics,
            release_lease=True,
            actor_id=request.actor_id,
            metadata={
                "dispatch_id": dispatch_id,
                "dispatcher": "control_plane_deterministic_dispatcher",
                "worker_kind": task.worker_kind,
                "dry_run": request.dry_run,
                "agent_context_fingerprint": execution.context_fingerprint,
                "context_plan_summary": execution.context_plan_summary,
                "framework_context_assembly_summary": execution.framework_context_assembly_summary,
                "context_plan_recommended_actions": list(execution.context_recommended_actions),
                "context_plan_warnings": list(context.context_plan.warnings),
                "framework_context_assembly_warnings": list(
                    execution.framework_context_assembly_summary.get("warnings") or ()
                ),
                "retrieval_lane_statuses": {
                    lane.lane: lane.status for lane in context.context_plan.retrieval_lanes
                },
                "missing_required_tool_ids": list(context.context_plan.tool_preflight.missing_required_tool_ids),
                "gated_tool_ids": list(context.context_plan.tool_preflight.gated_tool_ids),
                **execution.metadata,
            },
        ),
    )
    result_events = (context_event, handler_started_event, *execution.events, handler_completed_event, *report.events)
    return (
        AgentRuntimeDispatchTaskResult(
            task_id=task.task_id,
            agent_role=task.agent_role,
            worker_kind=task.worker_kind,
            status=report.task.status,
            summary=execution.summary,
            report_id=report.report_id,
            blockers=execution.blockers,
            evidence_refs=execution.evidence_refs,
            artifact_refs=execution.artifact_refs,
            context_fingerprint=execution.context_fingerprint,
            context_plan_summary=execution.context_plan_summary,
            framework_context_assembly_summary=execution.framework_context_assembly_summary,
            context_recommended_actions=execution.context_recommended_actions,
            metrics=execution.metrics,
            metadata=execution.metadata,
            event_ids=tuple(event.event_id for event in result_events),
        ),
        result_events,
    )


def _initialize_prepared_host_graph(
    record: HostRunRecord,
    *,
    actor_id: str,
    reason: str,
    start_runtime: bool = False, runtime
) -> HostRunRecord:
    """Materialize a Host Mission and optionally start its runtime.

    Preparing a Host Mission creates the user-visible conversation, graph
    run, context files and stage task board.  It must not silently run the
    proof-loop.  ``:start`` or the production Agent Worker is the explicit
    transition that activates runtime execution.
    """

    started_here = False
    # A Host run normally auto-pauses its worker pool when the previous attempt
    # reaches a terminal Host state.  An explicit checkpoint resume is therefore
    # also an execution request: without re-enabling the pool, start/rearm can
    # leave a running HostRun with a ready task that no worker will ever claim.
    # Keep ordinary prepared starts unchanged; only the checkpoint-bound
    # recovery path owns this pool transition.
    if bool(record.resume_checkpoint_id):
        _apply_session_worker_pool_control(
            record.engagement_id,
            control="resume",
            actor_id=actor_id,
            reason=f"{reason}; resume worker pool for checkpoint recovery",
            events=[],
            active_model_config_store=runtime.active_model_config_store,
            active_store=runtime.active_store,
        )
        # ``_sync_host_runs_with_pool_state`` projects a paused checkpoint run
        # back to running when the pool is re-enabled. Refresh the local record
        # before routing; otherwise this function returns the stale paused row
        # even though the durable state was successfully recovered.
        record = runtime.active_store.get_host_run(
            record.engagement_id,
            record.run_id,
        )
    if record.status.value == "prepared" and not record.execution_requested:
        if not start_runtime:
            _materialize_host_target_runtime_task(
                engagement_id=record.engagement_id,
                run_id=record.run_id,
                actor_id=actor_id,
                reason=reason,
                runtime=runtime,
            )
            return runtime.active_store.get_host_run(record.engagement_id, record.run_id)
        # Resume authorization is a durable precondition of start. Commit it
        # before the HostRunRecord transitions to running so a failed checkpoint
        # write cannot leave a running record without a claimable task (R184).
        if bool(record.resume_checkpoint_id):
            _reset_host_target_state_for_recovery(
                engagement_id=record.engagement_id,
                record=record,
                active_store=runtime.active_store,
            )
        record = runtime.active_host_scheduler.start_host_run(record.engagement_id, record.run_id, actor=actor_id)
        started_here = record.status.value == "running"
    if record.status.value != "running":
        return record
    root_task = _host_target_root_runtime_task(
        current_engagement_agent_runtime(
            record.engagement_id,
            active_model_config_store=runtime.active_model_config_store,
            active_store=runtime.active_store,
            lightweight=True,
        ),
        record.run_id,
    )
    if (
        record.graph_entrypoint == "host_target_loop"
        or (
            root_task is not None
            and root_task.metadata.get("host_target_loop")
        )
        or (start_runtime and bool(record.resume_checkpoint_id))
    ):
        try:
            _materialize_host_target_runtime_task(
                engagement_id=record.engagement_id,
                run_id=record.run_id,
                actor_id=actor_id,
                reason=reason,
                runtime=runtime,
            )
            _complete_host_runtime_start_gate_after_direct_start(
                record,
                actor_id=actor_id,
                reason=reason,
                runtime=runtime,
            )
            _materialize_host_target_runtime_task(
                engagement_id=record.engagement_id,
                run_id=record.run_id,
                actor_id=actor_id,
                reason=f"{reason}; release persistent Host target task after start gate",
                runtime=runtime,
            )
            # Materialization can project a terminal/blocked task gate from the old
            # checkpoint.  Re-arm last so the final durable task state is ready,
            # rather than immediately overwriting the explicit recovery re-arm.
            _rearm_host_target_run_agent(
                engagement_id=record.engagement_id,
                record=record,
                actor_id=actor_id,
                reason=reason,
                active_model_config_store=runtime.active_model_config_store,
                active_store=runtime.active_store,
            )
            return runtime.active_store.get_host_run(record.engagement_id, record.run_id)
        except Exception as exc:  # noqa: BLE001 - startup compensation is mandatory
            if not started_here or record.started_at is None:
                raise
            try:
                snapshot = current_engagement_agent_runtime(
                    record.engagement_id,
                    active_model_config_store=runtime.active_model_config_store,
                    active_store=runtime.active_store,
                    lightweight=True,
                )
                active_tasks = [
                    task
                    for task in snapshot.tasks
                    if task.host_run_id == record.run_id
                    and (
                        task.status in {"running", "leased"}
                        or (
                            task.lease is not None
                            and task.lease.status == "active"
                        )
                    )
                ]
                if active_tasks:
                    _cancel_host_runtime_tasks(
                        record,
                        actor_id=actor_id,
                        reason="Host runtime initialization failed; rolling back start",
                        blocker="host_runtime_initialization_failed",
                        active_model_config_store=runtime.active_model_config_store,
                        active_store=runtime.active_store,
                    )
                runtime.active_host_scheduler.rollback_host_run_start(
                    record.engagement_id,
                    record.run_id,
                    expected_started_at=record.started_at,
                    actor=actor_id,
                    reason=f"{type(exc).__name__}: {exc}",
                )
            except Exception as compensation_exc:  # noqa: BLE001
                try:
                    runtime.active_host_scheduler.cancel_host_run(
                        record.engagement_id,
                        record.run_id,
                        actor=actor_id,
                        reason=(
                            "Host runtime initialization and start rollback failed: "
                            f"{type(compensation_exc).__name__}: {compensation_exc}"
                        ),
                        terminate_process=True,
                    )
                except Exception:  # noqa: BLE001 - preserve the original startup error
                    pass
                raise ContractViolation(
                    "host_runtime_initialization_failed_and_start_rollback_failed:"
                    f"{type(exc).__name__}:{exc};"
                    f"rollback={type(compensation_exc).__name__}:{compensation_exc}"
                ) from exc
            raise
    raise ContractViolation(
        "legacy_host_stage_graph_retired: a Host run without the persistent "
        "host_target_loop entrypoint cannot be initialized"
    )

def _worker_report_effective_state(
    request: AgentRuntimeWorkerReportRequest,
    task: Any,
    web_events: tuple[AgentEvent, ...],
    *,
    web_contract_rejected: bool,
    report_id: str,
    reported_at: Any,
) -> tuple[str, tuple[str, ...], str, dict[str, Any]]:
    task_metadata = task.metadata if isinstance(task.metadata, dict) else {}
    contract_failure_count = int(task_metadata.get("contract_failure_count") or 0)
    rejection_reason = next(
        (
            str(event.payload.get("reason") or "")
            for event in web_events
            if event.event_type == "agent_runtime.web_output_rejected"
        ),
        "web_assessment_contract_invalid",
    )
    contract_auto_retry = web_contract_rejected and contract_failure_count < MAX_CONTRACT_AUTO_RETRIES
    effective_status = (
        "ready"
        if contract_auto_retry
        else "deferred" if request.status == "completed" and web_contract_rejected else request.status
    )
    # Auto-retry must leave the task claimable: keeping the rejection as a
    # blocker would make claimable_task_from_snapshot skip the task and the
    # correction loop would stall waiting for a human.  The rejection fact
    # stays in metadata and events for audit.
    effective_blockers = () if contract_auto_retry else (
        _dedupe_preserve_order((*request.blockers, "web_output_contract_rejected"))
        if web_contract_rejected
        else request.blockers
    )
    effective_next_action = (
        "platform_auto_retry"
        if contract_auto_retry
        else "repair_worker_contract_or_target_binding"
        if web_contract_rejected
        else request.next_action
    )
    effective_metadata = {
        **task.metadata,
        **request.metadata,
        "web_output_contract_rejected": web_contract_rejected,
        "contract_failure_count": (
            contract_failure_count + 1 if contract_auto_retry else task_metadata.get("contract_failure_count", 0)
        ),
        "last_worker_report_id": report_id,
        "last_worker_report_summary": request.summary,
        "last_worker_report_at": reported_at.isoformat(),
        "last_worker_report_metrics": request.metrics,
        "last_worker_report_artifact_refs": list(request.artifact_refs),
    }
    if contract_auto_retry:
        effective_metadata.update(
            {
                "contract_retry_summary": rejection_reason,
                "auto_continue_reason": "web_output_contract_retry",
            }
        )
    return effective_status, effective_blockers, effective_next_action, effective_metadata


def _worker_report_payload(
    report_id: str,
    task_id: str,
    request: AgentRuntimeWorkerReportRequest,
    task: Any,
    reported_at: Any,
) -> dict[str, Any]:
    report_payload = {
        "report_id": report_id,
        "task_id": task_id,
        "lease_id": request.lease_id or (task.lease.lease_id if task.lease else ""),
        "worker_id": request.worker_id or (task.lease.worker_id if task.lease else task.worker_kind),
        "holder_id": request.holder_id or (task.lease.holder_id if task.lease else request.actor_id),
        "status": request.status,
        "summary": request.summary,
        "next_action": request.next_action,
        "blockers": list(request.blockers),
        "evidence_refs": list(request.evidence_refs),
        "artifact_refs": list(request.artifact_refs),
        "metrics": request.metrics,
        "metadata": request.metadata,
        "release_lease": request.release_lease,
        "reported_at": reported_at.isoformat(),
    }
    return report_payload


def _worker_report_needs_global_graph_continuation(task: Any) -> bool:
    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    return (
        str(metadata.get("source") or "") == "agent_framework_service_handler"
        and bool(str(metadata.get("graph_node_id") or "").strip())
        and not bool(metadata.get("host_target_loop"))
    )


def _global_graph_generation_is_ready(
    *,
    engagement_id: str,
    runtime: Any,
) -> bool:
    snapshot = current_engagement_agent_runtime(
        engagement_id,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
    )
    global_rows = tuple(
        task
        for task in snapshot.tasks
        if _worker_report_needs_global_graph_continuation(task)
    )
    if not global_rows:
        return False
    return all(
        str(task.status or "") in {"completed", "failed", "cancelled", "blocked"}
        for task in global_rows
    )


def _run_control_plane_global_graph_continuation(
    *,
    engagement_id: str,
    actor_id: str,
    report_id: str,
    runtime: Any,
) -> None:
    """Continue the product graph after a terminal global worker generation."""

    response = _execute_engagement_agent_graph(
        engagement_id,
        EngagementAgentGraphRunRequest(
            actor_id=actor_id,
            max_nodes=8,
            require_langgraph=True,
            handler_mode="production_plan",
            reason=(
                "continue authoritative LangGraph from control-plane worker report "
                f"{report_id}"
            ),
        ),
        runtime=runtime,
    )
    emit_control_plane_event(
        runtime.active_store,
        engagement_id,
        event_type="agent_runtime.graph_continuation_completed",
        actor=actor_id,
        mission_id=response.state.global_state.mission_id or None,
        conversation_id=response.state.global_state.conversation_id or None,
        graph_run_id=response.state.global_state.graph_run_id or None,
        payload={
            "schema_version": "netsec.agent_runtime_graph_continuation/1",
            "report_id": report_id,
            "status": response.graph_run.status,
            "scope": "global",
            "source": "worker_report",
        },
    )


def _schedule_control_plane_graph_continuation(
    *,
    engagement_id: str,
    task: Any,
    actor_id: str,
    report_id: str,
    runtime: Any,
) -> None:
    if str(runtime.active_settings.agent_worker_execution_mode) != "projection":
        return
    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    if bool(metadata.get("host_target_loop")):
        # The persistent target session owns its own decide/tool/verify loop
        # and reports only at a terminal transition. There is no Host stage
        # graph continuation to schedule in parallel.
        return
    if not _worker_report_needs_global_graph_continuation(task):
        return
    run_id = ""
    if not _global_graph_generation_is_ready(
        engagement_id=engagement_id,
        runtime=runtime,
    ):
        _schedule_control_plane_worker_after_graph(
            engagement_id=engagement_id,
            actor_id=actor_id,
            source="global_generation",
            runtime=runtime,
        )
        return
    key = (engagement_id, run_id)
    with runtime.graph_continuation_lock:
        if key in runtime.graph_continuation_in_flight:
            return
        runtime.graph_continuation_in_flight.add(key)

    emit_control_plane_event(
        runtime.active_store,
        engagement_id,
        event_type="agent_runtime.graph_continuation_scheduled",
        actor=actor_id,
        run_id=run_id,
        mission_id=task.mission_id or None,
        conversation_id=task.conversation_id or None,
        graph_run_id=task.graph_run_id or None,
        payload={
            "schema_version": "netsec.agent_runtime_graph_continuation/1",
            "report_id": report_id,
            "task_id": task.task_id,
            "scope": "global",
            "source": "worker_report",
        },
    )

    try:
        _run_control_plane_global_graph_continuation(
            engagement_id=engagement_id,
            actor_id=actor_id,
            report_id=report_id,
            runtime=runtime,
        )
    except Exception as exc:  # noqa: BLE001 - continuation failure is audited.
        logging.getLogger(__name__).exception(
            "control-plane graph continuation failed"
        )
        emit_control_plane_event(
            runtime.active_store,
            engagement_id,
            event_type="agent_runtime.graph_continuation_failed",
            actor=actor_id,
            run_id=run_id,
            payload={
                "schema_version": "netsec.agent_runtime_graph_continuation/1",
                "report_id": report_id,
                "error_type": type(exc).__name__,
                "error": str(exc)[:1200],
                "source": "worker_report",
            },
        )
    finally:
        with runtime.graph_continuation_lock:
            runtime.graph_continuation_in_flight.discard(key)


def _apply_worker_report(
    engagement_id: str,
    task_id: str,
    request: AgentRuntimeWorkerReportRequest,
    *,
    runtime: Any,
) -> AgentRuntimeWorkerReportResponse:
    snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
    task = next((item for item in snapshot.tasks if item.task_id == task_id), None)
    if task is None:
        raise ContractViolation(f"unknown agent runtime task {task_id}")
    rejection_reason = ""
    if task.status == "cancelled":
        rejection_reason = "task_cancelled"
    elif task.host_run_id:
        try:
            host_run = runtime.active_store.get_host_run(engagement_id, task.host_run_id)
            if str(getattr(host_run, "status", "") or "") == "cancelled":
                rejection_reason = "host_run_cancelled"
        except Exception:  # noqa: BLE001 - an absent host-run record keeps normal task semantics.
            pass
    if rejection_reason:
        report_id = f"worker_report_rejected_{uuid4().hex}"
        rejected_event = emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.worker_report_rejected",
            actor=request.actor_id,
            run_id=task.host_run_id,
            payload={
                "schema_version": "netsec.agent_worker_report/1",
                "report_id": report_id,
                "task_id": task_id,
                "task_status": task.status,
                "reported_status": request.status,
                "reason": rejection_reason,
                "summary": request.summary,
            },
        )
        return AgentRuntimeWorkerReportResponse(
            engagement_id=engagement_id,
            report_id=report_id,
            task=task,
            events=(rejected_event,),
            snapshot=current_engagement_agent_runtime(
                engagement_id,
                active_model_config_store=runtime.active_model_config_store,
                active_store=runtime.active_store,
            ),
        )
    _validate_worker_report_lease(task, request, active_store=runtime.active_store)
    report_id = f"worker_report_{uuid4().hex}"
    reported_at = datetime.now(timezone.utc)
    report_payload = _worker_report_payload(report_id, task_id, request, task, reported_at)
    report_event = emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type="agent_runtime.worker_reported",
        actor=request.actor_id,
        run_id=task.host_run_id,
        payload=report_payload,
    )
    _dispatch_governance(report_event, active_hook_registry=runtime.active_hook_registry, active_notification_outbox=runtime.active_notification_outbox, active_notification_registry=runtime.active_notification_registry, active_store=runtime.active_store)
    web_events = _process_web_agent_report(
        engagement_id=engagement_id,
        task=task,
        request=request,
        report_id=report_id, active_knowledge_graph_replica=runtime.active_knowledge_graph_replica, active_store=runtime.active_store, _asset_graph_sync_cooldown=runtime._asset_graph_sync_cooldown
    )
    committed_web_evidence_refs = _dedupe_preserve_order(
        ref.evidence_id
        for event in web_events
        for ref in event.evidence_refs
        if event.event_type == "agent_runtime.web_assessment_committed"
    )
    web_contract_rejected = any(event.event_type == "agent_runtime.web_output_rejected" for event in web_events)
    effective_status, effective_blockers, effective_next_action, effective_metadata = _worker_report_effective_state(
        request,
        task,
        web_events,
        web_contract_rejected=web_contract_rejected,
        report_id=report_id,
        reported_at=reported_at,
    )
    updated_task = task.model_copy(
        update={
            "status": effective_status,
            "next_action": effective_next_action or task.next_action,
            "blockers": tuple(effective_blockers),
            "evidence_refs": _dedupe_preserve_order(
                (*task.evidence_refs, *request.evidence_refs, *committed_web_evidence_refs)
            ),
            "updated_at": reported_at,
            "metadata": effective_metadata,
        }
    )
    update_event = emit_control_plane_event(runtime.active_store,
        engagement_id,
        event_type="agent_runtime.task_updated",
        actor=request.actor_id,
        run_id=task.host_run_id,
        payload={
            "task_id": task_id,
            "update": {
                "status": updated_task.status,
                "next_action": updated_task.next_action,
                "blockers": list(updated_task.blockers),
                "evidence_refs": list(updated_task.evidence_refs),
                "summary": request.summary,
                "metadata": {
                    **request.metadata,
                    "last_worker_report_id": report_id,
                    "last_worker_report_summary": request.summary,
                    "last_worker_report_at": reported_at.isoformat(),
                    "last_worker_report_metrics": request.metrics,
                    "last_worker_report_artifact_refs": list(request.artifact_refs),
                },
            },
        },
    )
    events: list[AgentEvent] = [report_event, *web_events, update_event]
    if updated_task.status in {"completed", "deferred", "failed", "blocked", "ready"}:
        # G3/G13/G22: every terminal or auto-continue segment leaves a
        # semantic memory snapshot (conclusion, next action, failure cause
        # and repair path) so later claims can resume without replaying
        # the whole tool loop.  The LLM already produced these fields in
        # its final contract; we persist them instead of paying another
        # summarization call.
        task_metadata = task.metadata if isinstance(task.metadata, dict) else {}
        report_metrics = request.metrics if isinstance(request.metrics, dict) else {}
        report_metadata = request.metadata if isinstance(request.metadata, dict) else {}
        memory_event = emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.memory_snapshot_recorded",
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id or None,
            conversation_id=task.conversation_id or None,
            graph_run_id=task.graph_run_id or None,
            payload={
                "schema_version": "netsec.agent_runtime_memory_snapshot/1",
                "task_id": task_id,
                "worker_kind": task.worker_kind,
                "agent_role": task.agent_role,
                "node_id": str(target_task_phase(task_metadata) or task.worker_kind or ""),
                "execution_id": str(
                    (
                        request.metadata.get("execution_id")
                        if isinstance(request.metadata, dict)
                        else ""
                    )
                    or ""
                ),
                "turn_index": int(report_metrics.get("tool_loop_turn_index") or 0),
                "status": updated_task.status,
                "summary": _compact_event_text(request.summary or "", 800),
                "next_action": _compact_event_text(request.next_action or "", 600),
                "failure_attribution": report_metadata.get("failure_attribution") or {},
                "repair_actions": list(
                    dict.fromkeys(str(item) for item in (report_metadata.get("repair_actions") or ()))
                ),
                "evidence_ref_ids": list(request.evidence_refs[:24]),
                "blockers": list(updated_task.blockers),
                "plan_progress": {
                    "status": updated_task.status,
                    "deviation": updated_task.status not in {"completed"},
                    "repair_actions": list(report_metadata.get("repair_actions") or ()),
                },
            },
        )
        events.append(memory_event)
    report_metadata = request.metadata if isinstance(request.metadata, dict) else {}
    applied_skills = list(
        dict.fromkeys(
            str(item)
            for item in (report_metadata.get("applied_skill_refs") or ())
            if str(item).strip()
        )
    )
    if applied_skills:
        # G33: every task records which skills it actually used and how the
        # run ended, so skill search/ranking can learn from outcomes.
        events.append(
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.skill_usage_feedback_recorded",
                actor=request.actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id or None,
                conversation_id=task.conversation_id or None,
                graph_run_id=task.graph_run_id or None,
                payload={
                    "schema_version": "netsec.agent_runtime_skill_usage_feedback/1",
                    "task_id": task_id,
                    "worker_kind": task.worker_kind,
                    "status": updated_task.status,
                    "skill_refs": applied_skills[:16],
                    "evidence_ref_count": len(request.evidence_refs),
                    "summary": _compact_event_text(request.summary or "", 600),
                },
            )
        )
        # Skill run outcomes are recorded once, by
        # ``_process_skill_intelligence_report`` -> ``_record_applied_skill_outcomes``.
        # The previous duplicate write here used skill_version="" and a
        # different idempotency key, which double-counted runs and produced
        # statistics that did not match the Skills page.
    runtime_entities = _runtime_entities_from_report_metadata(report_metadata)
    if runtime_entities:
        # G14/G36: runtime observations become auditable entity records and,
        # when the Knowledge graph store is available, candidate entities
        # for the review gate.
        events.append(
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.entity_observation_recorded",
                actor=request.actor_id,
                run_id=task.host_run_id,
                mission_id=task.mission_id or None,
                conversation_id=task.conversation_id or None,
                graph_run_id=task.graph_run_id or None,
                payload={
                    "schema_version": "netsec.agent_runtime_entity_observation/1",
                    "task_id": task_id,
                    "worker_kind": task.worker_kind,
                    "entities": runtime_entities,
                    "evidence_ref_ids": list(request.evidence_refs[:24]),
                    "source_tool": task.worker_kind,
                },
            )
        )
        _push_runtime_entity_graph_candidates(
            engagement_id,
            task,
            runtime_entities,
            evidence_refs=list(request.evidence_refs),
            version=str(report_metadata.get("execution_id") or report_id),
            active_knowledge_sql_store=runtime.active_knowledge_sql_store,
        )
    observation_feedback = (
        request.metadata.get("observation_feedback")
        if isinstance(request.metadata.get("observation_feedback"), dict)
        else None
    )
    if observation_feedback:
        events.append(
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.observation_feedback_recorded",
                actor=request.actor_id,
                run_id=task.host_run_id,
                payload={
                    "schema_version": "netsec.agent_runtime_observation_feedback_event/1",
                    "task_id": task_id,
                    "report_id": report_id,
                    "worker_id": request.worker_id or (task.lease.worker_id if task.lease else task.worker_kind),
                    "worker_kind": task.worker_kind,
                    "agent_role": task.agent_role,
                    "context_fingerprint": request.metadata.get("agent_context_fingerprint")
                    or request.metadata.get("context_fingerprint")
                    or "",
                    "feedback": observation_feedback,
                },
            )
        )
    final_task = updated_task
    if request.release_lease:
        release_reason = _compact_event_text(
            f"worker report {report_id}: {request.summary}",
            800,
        )
        final_task = task_with_release(
            updated_task,
            AgentRuntimeTaskReleaseRequest(
                lease_id=request.lease_id or (updated_task.lease.lease_id if updated_task.lease else ""),
                status=effective_status,
                actor_id=request.actor_id,
                reason=release_reason,
                metadata={"worker_report_id": report_id, "worker_reported_release": True},
            ),
        )
        if final_task.lease is not None:
            runtime.active_store.persist_runtime_lease(
                engagement_id,
                final_task.task_id,
                final_task.lease,
            )
        events.append(
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_released",
                actor=request.actor_id,
                run_id=task.host_run_id,
                payload={
                    "task_id": task_id,
                    "status": final_task.status,
                    "lease": final_task.lease.model_dump(mode="json") if final_task.lease else None,
                    "reason": release_reason,
                    "metadata": {"worker_report_id": report_id, "worker_reported_release": True},
                },
            )
        )
    action_event = append_runtime_worker_report_action_candidates(
        runtime.active_store,
        engagement_id,
        final_task,
        report_event,
        actor="agent_action_planner",
    )
    if action_event is not None:
        events.append(action_event)
    events.extend(
        _process_skill_intelligence_report(
            engagement_id=engagement_id,
            task=task,
            request=request,
            report_id=report_id, runtime=runtime
        )
    )
    events.extend(
        _sync_subagent_graph_status_from_task(
            engagement_id=engagement_id,
            task=final_task,
            actor_id=request.actor_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
        )
    )
    step_metadata = request.metadata if isinstance(request.metadata, dict) else {}
    chain_id = str(step_metadata.get("chain_id") or "")
    chain_step_id = str(step_metadata.get("chain_step_id") or "")
    if (
        chain_id
        and chain_step_id
        and request.status == "completed"
        and request.evidence_refs
    ):
        try:
            _chain, advance_events = advance_attack_chain_execution(
                runtime.active_store,
                engagement_id,
                chain_id,
                AttackChainAdvanceRequest(
                    step_id=chain_step_id,
                    status="validated",
                    evidence_refs=request.evidence_refs,
                    actor_id=request.actor_id,
                    note="Auto-advanced by completed chain step worker report.",
                ),
            )
            events.extend(advance_events)
        except ValueError:
            pass
    _schedule_control_plane_graph_continuation(
        engagement_id=engagement_id,
        task=final_task,
        actor_id=request.actor_id,
        report_id=report_id,
        runtime=runtime,
    )
    return AgentRuntimeWorkerReportResponse(
        engagement_id=engagement_id,
        report_id=report_id,
        task=final_task,
        events=tuple(events),
        snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
    )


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


def _decide_action_request(
    action_request_id: str,
    request: ActionRequestDecisionRequest,
    *,
    runtime: Any,
) -> dict[str, object]:
    (
        selected,
        selected_engagement_id,
        selected_projection,
        checkpoint_id,
        source_thread_id,
        source_checkpoint_namespace,
        graph_kind,
    ) = _load_action_request_decision_context(action_request_id, request, runtime=runtime)
    decision_event, execution_started_event = _append_action_request_decision_events(selected, selected_engagement_id, request, runtime=runtime)
    resumed = False
    graph_response = None
    host_graph_response = None
    host_prepare_payload: dict[str, object] | None = None
    execution_error = ""
    try:
        if graph_kind == "skill_publication":
            skill_name = str(selected.resume_payload.get("skill_name") or "").strip()
            if selected.gate_type != "skill_publication" or not skill_name:
                raise ContractViolation("Skill publication gate is missing its immutable draft reference")
            if request.decision.value == "approve":
                # Re-derive eligibility from the live Engagement at the moment
                # of the human approval, not from the draft manifest.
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
                emit_control_plane_event(runtime.active_store,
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
                emit_control_plane_event(runtime.active_store,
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
                resumed = False
        elif graph_kind == "agent_tool":
            runtime_task_id = str(selected.resume_payload.get("runtime_task_id") or "")
            fingerprint = str(selected.resume_payload.get("tool_call_fingerprint") or "")
            snapshot = current_engagement_agent_runtime(selected_engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
            runtime_task = next((item for item in snapshot.tasks if item.task_id == runtime_task_id), None)
            if runtime_task is None:
                # The node task was superseded while the gate waited (the
                # daemon advanced the run after the blocked tool call).
                # Replaying the tool into a different node would be wrong;
                # complete the gate as superseded so the operator decision
                # is audited and the gate does not linger as failed.
                completion_payload = {
                    "action_request_id": selected.action_request_id,
                    "runtime_task_id": runtime_task_id,
                    "tool_call_fingerprint": fingerprint,
                    "task_status": "superseded",
                    "superseded": True,
                    "note": "Originating runtime task was superseded while the tool gate waited; the tool action was not replayed.",
                }
                resumed = False
                emit_control_plane_event(runtime.active_store,
                    selected_engagement_id,
                    event_type="action_request.superseded",
                    actor=request.actor_id,
                    run_id=selected.host_run_id,
                    mission_id=selected.mission_id,
                    conversation_id=selected.conversation_id,
                    graph_run_id=selected.graph_run_id,
                    payload={
                        "action_request_id": selected.action_request_id,
                        "runtime_task_id": runtime_task_id,
                        "tool_call_fingerprint": fingerprint,
                        "reason": request.reason or "Tool gate superseded because the originating task advanced.",
                    },
                )
            else:
                approved_tool_gates = [
                    item
                    for item in runtime_task.metadata.get("approved_tool_gates", [])
                    if isinstance(item, dict)
                    and not (
                        str(item.get("action_request_id") or "") == selected.action_request_id
                        or (
                            str(item.get("tool_id") or "") == str(selected.resume_payload.get("tool_id") or "")
                            and str(item.get("tool_call_fingerprint") or "") == fingerprint
                        )
                    )
                ]
                if request.decision.value == "approve":
                    approved_arguments = (
                        dict(selected.resume_payload.get("arguments_preview"))
                        if isinstance(selected.resume_payload.get("arguments_preview"), dict)
                        else {}
                    )
                    approved_tool_gates.append(
                        {
                            "action_request_id": selected.action_request_id,
                            "tool_id": str(selected.resume_payload.get("tool_id") or ""),
                            "tool_call_fingerprint": fingerprint,
                            "arguments": approved_arguments,
                            "reason": request.reason or "Operator approved the exact proposed tool action.",
                            "source_execution_id": str(selected.resume_payload.get("execution_id") or ""),
                            "source_turn_index": int(selected.resume_payload.get("turn_index") or 0),
                            "approved_by": request.actor_id,
                            "approved_at": datetime.now(timezone.utc).isoformat(),
                            "single_use": True,
                            "continuation_kind": "execute_approved_tool_then_resume_llm",
                        }
                    )
                emit_control_plane_event(runtime.active_store,
                    selected_engagement_id,
                    event_type="agent_runtime.task_updated",
                    actor=request.actor_id,
                    run_id=runtime_task.host_run_id,
                    mission_id=runtime_task.mission_id,
                    conversation_id=runtime_task.conversation_id,
                    graph_run_id=runtime_task.graph_run_id,
                    payload={
                        "task_id": runtime_task.task_id,
                        "update": {
                            "status": "ready" if request.decision.value == "approve" else "blocked",
                            "next_action": (
                                "resume_tool_loop_after_approval"
                                if request.decision.value == "approve"
                                else "replan_after_rejection"
                            ),
                            "blockers": [] if request.decision.value == "approve" else ["operator_rejected_tool_action"],
                            "metadata": {
                                "approved_tool_gates": approved_tool_gates,
                                "pending_tool_gate_id": "",
                                "pending_tool_call_fingerprint": "",
                                "last_tool_gate_decision": request.decision.value,
                                "last_tool_gate_action_request_id": selected.action_request_id,
                            },
                        },
                    },
                )
                completion_payload = {
                    "action_request_id": selected.action_request_id,
                    "runtime_task_id": runtime_task.task_id,
                    "tool_call_fingerprint": fingerprint,
                    "task_status": "ready" if request.decision.value == "approve" else "blocked",
                }
                resumed = request.decision.value == "approve"
        elif graph_kind == "host_target_loop":
            run_id = str(selected.host_run_id or "")
            stored_loop_state = runtime.active_store.get_host_target_state(
                selected_engagement_id,
                run_id,
            )
            loop_state = (
                HostTargetLoopState.model_validate(dict(stored_loop_state))
                if isinstance(stored_loop_state, dict)
                else latest_host_target_state(
                    runtime.active_store.list_recent_events(
                        selected_engagement_id,
                        limit=128,
                        event_type_prefix="host.",
                    ),
                    engagement_id=selected_engagement_id,
                    run_id=run_id,
                )
            )
            if loop_state is None:
                raise ContractViolation(
                    f"Host target loop checkpoint is missing for run {run_id}"
                )
            task_id = _stable_task_id(
                "host_target",
                selected_engagement_id,
                run_id,
                "run_agent",
            )
            if request.decision.value == "approve":
                loop_state = loop_state.model_copy(deep=True)
                loop_state.pending_gate = {}
                loop_state.loop_condition = ""
                loop_state.memory.append(
                    {
                        "kind": "operator_gate_resolution",
                        "decision": "approve",
                        "action_request_id": selected.action_request_id,
                        "reason": request.reason,
                        "actor": request.actor_id,
                    }
                )
                runtime.active_store.save_host_target_state(
                    selected_engagement_id,
                    run_id,
                    loop_state.model_dump(mode="json"),
                )
                gate_event = emit_control_plane_event(
                    runtime.active_store,
                    selected_engagement_id,
                    event_type="host.gate.resolved",
                    actor=request.actor_id,
                    run_id=run_id,
                    mission_id=selected.mission_id,
                    conversation_id=selected.conversation_id,
                    graph_run_id=selected.graph_run_id,
                    payload={
                        **host_target_event_payload(
                            loop_state,
                            node_id="gate_resolved",
                            include_state=False,
                        ),
                        "decision": "approve",
                        "action_request_id": selected.action_request_id,
                    },
                )
                emit_control_plane_event(
                    runtime.active_store,
                    selected_engagement_id,
                    event_type="agent_runtime.task_updated",
                    actor=request.actor_id,
                    run_id=run_id,
                    mission_id=selected.mission_id,
                    conversation_id=selected.conversation_id,
                    graph_run_id=selected.graph_run_id,
                    payload={
                        "task_id": task_id,
                        "update": {
                            "status": "ready",
                            "next_action": "resume_host_target_agent_loop",
                            "blockers": [],
                            "metadata": {
                                "host_target_loop": True,
                                "host_target_gate_decision": "approve",
                                "host_target_gate_event_id": gate_event.event_id,
                            },
                        },
                    },
                )
                completion_payload = {
                    "action_request_id": selected.action_request_id,
                    "host_run_id": run_id,
                    "graph_status": "host_target_loop_resumed",
                    "checkpoint_event_id": gate_event.event_id,
                }
                resumed = True
            else:
                loop_state = loop_state.model_copy(deep=True)
                loop_state.pending_gate = {}
                loop_state.loop_condition = ""
                loop_state.terminal_status = "cancelled"
                runtime.active_store.save_host_target_state(
                    selected_engagement_id,
                    run_id,
                    loop_state.model_dump(mode="json"),
                )
                gate_event = emit_control_plane_event(
                    runtime.active_store,
                    selected_engagement_id,
                    event_type="host.session.cancelled",
                    actor=request.actor_id,
                    run_id=run_id,
                    mission_id=selected.mission_id,
                    conversation_id=selected.conversation_id,
                    graph_run_id=selected.graph_run_id,
                    payload={
                        **host_target_event_payload(
                            loop_state,
                            node_id="cancelled",
                            include_state=False,
                        ),
                        "decision": "reject",
                        "action_request_id": selected.action_request_id,
                    },
                )
                current_host = runtime.active_store.get_host_run(
                    selected_engagement_id,
                    run_id,
                )
                if current_host.status.value not in {
                    "succeeded",
                    "budget_exhausted",
                    "failed",
                    "cancelled",
                }:
                    runtime.active_host_scheduler.cancel_host_run(
                        selected_engagement_id,
                        run_id,
                        actor=request.actor_id,
                        reason=request.reason or "operator rejected Host target action",
                        terminate_process=False,
                    )
                emit_control_plane_event(
                    runtime.active_store,
                    selected_engagement_id,
                    event_type="agent_runtime.task_updated",
                    actor=request.actor_id,
                    run_id=run_id,
                    mission_id=selected.mission_id,
                    conversation_id=selected.conversation_id,
                    graph_run_id=selected.graph_run_id,
                    payload={
                        "task_id": task_id,
                        "update": {
                            "status": "cancelled",
                            "next_action": "host_target_gate_rejected",
                            "metadata": {
                                "host_target_gate_decision": "reject",
                                "host_target_gate_event_id": gate_event.event_id,
                            },
                        },
                    },
                )
                completion_payload = {
                    "action_request_id": selected.action_request_id,
                    "host_run_id": run_id,
                    "graph_status": "host_target_loop_cancelled",
                    "checkpoint_event_id": gate_event.event_id,
                }
                resumed = False
        else:
            control_effects = _apply_action_request_control_plane_effects(
                store=runtime.active_store,
                action_request=selected,
                decision=request.decision.value,
                actor_id=request.actor_id,
                reason=request.reason,
                requested_payload=request.resume_payload,
            )
            completion_payload = {
                "action_request_id": selected.action_request_id,
                "graph_status": "control_plane_completed" if graph_kind == "control_plane_proposal" else "control_plane_effect_applied",
                "control_effects": control_effects,
            }
            # Target selection has one product meaning regardless of
            # whether the Gate came from a Web/API proposal or a durable
            # LangGraph interrupt: approve the exact target set and
            # materialize isolated Host Missions.  Previously only the
            # proposal path performed this effect, so the Cockpit button
            # said "Create Host task" while the authoritative graph path
            # merely stored selected_target_ids and stopped.
            should_prepare_host_runs = (
                request.decision.value == "approve"
                and selected.gate_type == "target_selection"
                and (
                    bool(selected.resume_payload.get("prepare_host_runs"))
                    or "prepare_host_runs" in selected.resume_payload.get("decision_options", ())
                )
            )
            if should_prepare_host_runs:
                selected_asset_ids = tuple(
                    str(item) for item in control_effects.get("asset_ids", ()) if str(item)
                )
                if not selected_asset_ids:
                    selected_asset_ids = _action_request_effective_asset_ids(
                        selected,
                        request.resume_payload,
                        default_key="eligible_asset_ids",
                        fallback_key="approved_asset_ids",
                    )
                selected_finding_ids = tuple(
                    str(item)
                    for item in (
                        selected.resume_payload.get("finding_ids")
                        or request.resume_payload.get("finding_ids")
                        or ()
                    )
                    if str(item)
                )
                prepared = runtime.prepare_host_runs(
                    selected_engagement_id,
                    HandoffPreviewRequest(
                        asset_ids=selected_asset_ids,
                        finding_ids=selected_finding_ids,
                        actor_id=request.actor_id,
                        reason=request.reason
                        or f"prepare Host Missions through ActionRequest {selected.action_request_id}",
                        risk_mode=(
                            normalize_risk_mode(str(selected.resume_payload.get("risk_mode") or ""))
                            if selected.resume_payload.get("risk_mode")
                            else None
                        ),
                        skill_refs=tuple(
                            str(item) for item in selected.resume_payload.get("skill_refs", ()) if str(item)
                        ),
                        model_overrides=ModelProviderOverrides.model_validate(
                            selected.resume_payload.get("model_overrides") or {}
                        ),
                        max_steps=(
                            int(selected.resume_payload["max_steps"])
                            if selected.resume_payload.get("max_steps") is not None
                            else None
                        ),
                    ),
                )
                host_prepare_payload = {
                    "host_run_ids": [record.run_id for record in prepared.host_runs],
                    "handoff_ids": [handoff.handoff_id for handoff in prepared.handoffs],
                    "host_mission_ids": [record.mission_id for record in prepared.host_runs],
                    "host_conversation_ids": [record.conversation_id for record in prepared.host_runs],
                }
        if graph_kind == "host_start" and selected.host_run_id:
            if request.decision.value == "approve":
                current_host_record = runtime.active_store.get_host_run(
                    selected_engagement_id,
                    selected.host_run_id,
                )
                if current_host_record.status.value == "prepared" and not current_host_record.execution_requested:
                    started_record = runtime.active_host_scheduler.start_host_run(
                        selected_engagement_id,
                        selected.host_run_id,
                        actor=request.actor_id,
                    )
                elif current_host_record.status.value == "running" and current_host_record.execution_requested:
                    # A direct :start request or another durable worker may
                    # have activated the run after this Human Gate was
                    # rendered.  Approval is idempotent: consume the Gate
                    # and continue the authoritative graph instead of
                    # turning an already-running Host Mission into a false
                    # recovery failure.
                    started_record = current_host_record
                else:
                    raise ContractViolation(
                        f"host run {selected.host_run_id} cannot consume the start gate from status "
                        f"{current_host_record.status.value}"
                    )
                root_task = _host_target_root_runtime_task(
                    current_engagement_agent_runtime(
                        selected_engagement_id,
                        active_model_config_store=runtime.active_model_config_store,
                        active_store=runtime.active_store,
                        lightweight=True,
                    ),
                    selected.host_run_id,
                )
                if root_task is not None and root_task.metadata.get("host_target_loop"):
                    materialization = _materialize_host_target_runtime_task(
                        engagement_id=selected_engagement_id,
                        run_id=selected.host_run_id,
                        actor_id=request.actor_id,
                        reason=(
                            request.reason
                            or f"start persistent Host target session for {selected.action_request_id}"
                        ),
                        runtime=runtime,
                    )
                    graph_status = "persistent_target_loop"
                    checkpoint_id = ""
                else:
                    raise ContractViolation(
                        "legacy_host_stage_graph_retired: the Host start gate "
                        "must activate a persistent host_target_loop task"
                    )
                _complete_host_runtime_start_coordination_tasks(
                    started_record,
                    action_request=selected,
                    actor_id=request.actor_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
                )
                completion_payload = {
                    "action_request_id": selected.action_request_id,
                    "host_run_id": selected.host_run_id,
                    "host_run_status": started_record.status.value,
                    "graph_status": graph_status,
                    "checkpoint_id": checkpoint_id,
                    "materialized_task_ids": list(materialization.created_task_ids),
                }
                resumed = True
            else:
                current_host_record = runtime.active_store.get_host_run(
                    selected_engagement_id,
                    selected.host_run_id,
                )
                if current_host_record.status.value not in {
                    "succeeded",
                    "budget_exhausted",
                    "failed",
                    "cancelled",
                }:
                    current_host_record = runtime.active_host_scheduler.cancel_host_run(
                        selected_engagement_id,
                        selected.host_run_id,
                        actor=request.actor_id,
                        reason=request.reason or "Operator rejected Host runtime start.",
                        terminate_process=False,
                    )
                cancelled_task_ids = _cancel_host_runtime_tasks(
                    current_host_record,
                    actor_id=request.actor_id,
                    reason=request.reason or "Operator rejected Host runtime start.",
                    blocker="operator_rejected_host_runtime_start",
                    action_request_id=selected.action_request_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
                )
                completion_payload = {
                    "action_request_id": selected.action_request_id,
                    "host_run_id": selected.host_run_id,
                    "host_run_status": current_host_record.status.value,
                    "graph_status": "rejected",
                    "cancelled_task_ids": list(cancelled_task_ids),
                }
                resumed = False
        elif graph_kind == "control_plane_proposal":
            graph_record = next(
                (
                    item
                    for item in (selected_projection.graph_runs if selected_projection is not None else ())
                    if item.graph_run_id == selected.graph_run_id
                ),
                None,
            )
            graph_response = _execute_engagement_agent_graph(
                selected_engagement_id,
                EngagementAgentGraphRunRequest(
                    actor_id=request.actor_id,
                    max_nodes=24,
                    mission_id=selected.mission_id,
                    conversation_id=selected.conversation_id,
                    graph_run_id=selected.graph_run_id,
                    graph_thread_id=source_thread_id or graph_thread_id_for(selected.conversation_id),
                    branch_id=(graph_record.branch_id if graph_record is not None else ""),
                    reason=request.reason
                    or f"continue authoritative graph after action request {selected.action_request_id}",
                    handler_mode="production_plan",
                ), runtime=runtime
            )
            completion_payload = {
                "action_request_id": selected.action_request_id,
                "graph_status": graph_response.graph_run.status,
                "checkpoint_ids": [item.checkpoint_id for item in graph_response.graph_run.checkpoints],
                "control_effects": control_effects,
                "host_prepare": host_prepare_payload,
            }
            resumed = request.decision.value == "approve"
        elif graph_kind == "host":
            raise ContractViolation(
                "legacy_host_stage_graph_retired: legacy Host stage decisions "
                "are read-only history; use a host_target_loop gate"
            )
        elif graph_kind not in {"agent_tool", "skill_publication"}:
            graph_record = next(
                (
                    item
                    for item in (selected_projection.graph_runs if selected_projection is not None else ())
                    if item.graph_run_id == selected.graph_run_id
                ),
                None,
            )
            graph_response = _execute_engagement_agent_graph(
                selected_engagement_id,
                EngagementAgentGraphRunRequest(
                    actor_id=request.actor_id,
                    max_nodes=24,
                    mission_id=selected.mission_id,
                    conversation_id=selected.conversation_id,
                    graph_run_id=selected.graph_run_id,
                    graph_thread_id=source_thread_id,
                    resume_from_checkpoint_id=checkpoint_id,
                    source_thread_id=source_thread_id,
                    source_checkpoint_namespace=source_checkpoint_namespace,
                    resume_payload={
                        **selected.resume_payload,
                        **request.resume_payload,
                        "action_request_id": selected.action_request_id,
                        "decision": request.decision.value,
                        "reason": request.reason,
                        "actor_id": request.actor_id,
                    },
                    approved_interrupt_ids=(),
                    branch_id=(graph_record.branch_id if graph_record is not None else ""),
                    reason=request.reason or f"resume graph for action request {selected.action_request_id}",
                    handler_mode="production_plan",
                ), runtime=runtime
            )
            completion_payload = {
                "action_request_id": selected.action_request_id,
                "graph_status": graph_response.graph_run.status,
                "checkpoint_ids": [item.checkpoint_id for item in graph_response.graph_run.checkpoints],
                "host_prepare": host_prepare_payload,
            }
            resumed = True
        emit_control_plane_event(runtime.active_store,
            selected_engagement_id,
            event_type="action_request.completed",
            actor="agent_runtime",
            run_id=selected.host_run_id,
            mission_id=selected.mission_id,
            conversation_id=selected.conversation_id,
            graph_run_id=selected.graph_run_id,
            payload=completion_payload,
        )
    except Exception as exc:
        execution_error = str(exc) or exc.__class__.__name__
        emit_control_plane_event(runtime.active_store,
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
        "graph_run": graph_response.graph_run.model_dump(mode="json") if graph_response is not None else None,
        "host_graph_run": host_graph_response.model_dump(mode="json") if host_graph_response is not None else None,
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
    host_run_executor: HostRunExecutor | None = None,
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
    channel_graph_view_cache = _core.channel_graph_view_cache
    report_writer_single_flight = _core.report_writer_single_flight
    report_writer_single_flight_guard = _core.report_writer_single_flight_guard
    analytics_view_cache = _core.analytics_view_cache
    spans_view_cache = _core.spans_view_cache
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
    active_action_governance_store = _core.active_action_governance_store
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
    active_knowledge_online_search_gateway = _knowledge.active_knowledge_online_search_gateway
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
    active_host_executor = host_run_executor or GraphHostRunExecutor()
    active_host_scheduler = HostRunScheduler(active_store, executor=active_host_executor)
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


    daemon_host = active_settings.host if active_settings.host in {"127.0.0.1", "localhost"} else "127.0.0.1"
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

    agent_worker_daemon = (
        AgentWorkerDaemon(
            AgentWorkerDaemonConfig(
                control_plane_url=f"http://{daemon_host}:{active_settings.port}",
                poll_interval_seconds=active_settings.agent_worker_poll_interval_seconds,
                max_tasks_per_engagement=active_settings.agent_worker_max_tasks_per_engagement,
                max_parallel_tasks_per_engagement=active_settings.agent_worker_max_parallel_tasks_per_engagement,
                max_turns_per_task=active_settings.agent_worker_max_turns_per_task,
                max_total_turns_per_task=active_settings.agent_worker_max_total_turns_per_task,
                max_uncached_tokens_per_engagement=_effective_uncached_budget,
                max_cost_per_engagement_usd=_effective_cost_budget,
                max_tool_calls_per_engagement=_effective_tool_budget,
                agent_runtime_config_path=active_settings.agent_runtime_config_path,
                config_path=active_settings.runtime_config_path,
                tools_path=active_settings.tools_path,
                mcp_servers_path=active_mcp_connector_store.catalog_path(),
                model_secret_path=str(active_model_config_store.secret_path),
                execute_tools=active_settings.agent_worker_execute_tools,
                execution_mode=active_settings.agent_worker_execution_mode,
            )
        )
        if enable_background_services and active_settings.agent_worker_mode == "embedded"
        else None
    )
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


    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        if runtime.agent_worker_daemon is not None:
            runtime.agent_worker_daemon.start()
        if runtime.interaction_server is not None:
            runtime.interaction_server.start()
        if runtime.ldap_interaction_server is not None:
            runtime.ldap_interaction_server.start()
        if runtime.dns_interaction_server is not None:
            runtime.dns_interaction_server.start()
        if runtime.knowledge_maintenance_daemon is not None:
            runtime.knowledge_maintenance_daemon.start()
        knowledge_reindex_thread = threading.Thread(
            target=partial(_deferred_knowledge_reindex_loop, active_knowledge_catalog_store=runtime.active_knowledge_catalog_store, knowledge_reindex_lock=runtime.knowledge_reindex_lock, knowledge_reindex_pending=runtime.knowledge_reindex_pending),
            name="knowledge-deferred-reindex",
            daemon=True,
        )
        knowledge_reindex_thread.start()
        # Warm cold caches without blocking the port. The expensive stage cache
        # is single-flight per label, so an early request shares the same build
        # instead of racing a duplicate scan. Serving health quickly is more
        # important than pre-building every status projection before the first
        # request: the old synchronous warm-up kept the port unavailable for
        # about ten seconds on the current deployment.
        warm_cold_start = getattr(app.state, "warm_cold_start", None)
        if callable(warm_cold_start):
            threading.Thread(
                target=warm_cold_start,
                name="control-plane-cold-start-warm",
                daemon=True,
            ).start()
            # Let the warm-up claim its first cache build before the port starts
            # accepting requests.  Without this scheduling window the first live
            # request can win the single-flight build and still pay the cold cost.
            time.sleep(0.1)
        report_writer_reconcile_cutoff = datetime.now(timezone.utc)
        threading.Thread(
            target=partial(
                _reconcile_interrupted_report_writer_tasks,
                runtime=runtime,
                created_before=report_writer_reconcile_cutoff,
            ),
            name="report-writer-startup-reconcile",
            daemon=True,
        ).start()
        try:
            yield
        finally:
            runtime.knowledge_reindex_pending.set()
            knowledge_reindex_thread.join(timeout=2.0)
            runtime.control_plane_worker_stop.set()
            runtime.graph_continuation_executor.shutdown(
                wait=False,
                cancel_futures=True,
            )
            if runtime.dns_interaction_server is not None:
                runtime.dns_interaction_server.stop()
            if runtime.ldap_interaction_server is not None:
                runtime.ldap_interaction_server.stop()
            if runtime.interaction_server is not None:
                runtime.interaction_server.stop()
            if runtime.knowledge_maintenance_daemon is not None:
                runtime.knowledge_maintenance_daemon.stop()
            if runtime.agent_worker_daemon is not None:
                runtime.agent_worker_daemon.stop()

    app = FastAPI(title="NetSec Control Plane", version="2.0.0", lifespan=lifespan)
    app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)
    @app.post("/action-requests/{action_request_id}:decide")
    def decide_action_request(
        action_request_id: str,
        request: ActionRequestDecisionRequest = Body(...),
    ) -> dict[str, object]:
        return _decide_action_request(action_request_id, request, runtime=runtime)

    @app.post("/engagements/{engagement_id}/host-runs:prepare", response_model=HostRunPrepareResponse)
    def prepare_host_runs(engagement_id: str, request: HandoffPreviewRequest) -> HostRunPrepareResponse:
        built = _build_stage2_handoffs(runtime.active_store, engagement_id, request, model_config_store=runtime.active_model_config_store)
        engagement = runtime.active_store.get_engagement(engagement_id)
        scope_risk_mode = getattr(engagement.scope_snapshot, "risk_mode", None)
        if request.risk_mode is not None:
            risk_mode_value = str(
                getattr(request.risk_mode, "value", "") or request.risk_mode or ""
            )
        else:
            risk_mode_value = str(
                getattr(scope_risk_mode, "value", "") or scope_risk_mode or ""
            )
        # G7: auto-start Stage 2 when the operator asks for it or the risk
        # mode explicitly allows unattended progression.  Human gates for
        # high-risk tool actions remain untouched.
        start_runtime = (
            request.auto_start_stage2
            if request.auto_start_stage2 is not None
            else risk_mode_value == "open_mode"
        )
        host_runs: list[HostRunRecord] = []
        resolved_handoffs: list[PentestHandoff] = []
        context_files: list[str] = []
        context_fingerprints: list[str] = []
        reusable_runs = {
            run.handoff.target.asset_id: run
            for run in runtime.active_store.list_host_runs(engagement_id)
            if run.status.value in {"prepared", "running"}
        }
        reused_run_ids: list[str] = []
        direct_host_entry = _latest_intake_is_direct_host(runtime.active_store.list_events(engagement_id))
        intake_conversation_id = runtime_conversation_id(engagement_id, "supervisor")
        for handoff_index, handoff in enumerate(built.handoffs):
            existing = reusable_runs.get(handoff.target.asset_id)
            if existing is not None:
                _ensure_host_mission_control_records(existing, actor_id=request.actor_id, active_store=runtime.active_store)
                _inherit_host_mission_context(existing, actor_id=request.actor_id, active_store=runtime.active_store)
                existing = _initialize_prepared_host_graph(
                    existing,
                    actor_id=request.actor_id,
                    reason="initialize_prepared_host_mission_graph",
                    start_runtime=start_runtime, runtime=runtime
                )
                context_file = runtime.active_host_scheduler.context_envelope_path(existing.run_id)
                host_runs.append(existing)
                resolved_handoffs.append(existing.handoff)
                context_files.append(str(context_file))
                context_fingerprints.append(_host_agent_context_file_fingerprint(context_file))
                reused_run_ids.append(existing.run_id)
                continue
            context_file = runtime.active_host_scheduler.context_envelope_path(handoff.run_isolation.run_namespace)
            # A concrete IP/service intake is already an authorized Stage 2
            # mission.  Promote the conversation the operator is currently in
            # to the first Host Mission instead of creating a hidden planning
            # conversation and making the user jump to a second one.  Further
            # targets remain isolated Host conversations.
            host_conversation_id = (
                intake_conversation_id
                if direct_host_entry and handoff_index == 0
                else runtime_conversation_id(
                    engagement_id,
                    "host_pentest",
                    handoff.run_isolation.run_namespace,
                )
            )
            record = runtime.active_store.create_host_run(
                HostRunRecord(
                    run_id=handoff.run_isolation.run_namespace,
                    engagement_id=engagement_id,
                    mission_id=host_mission_id(engagement_id, handoff.run_isolation.run_namespace),
                    conversation_id=host_conversation_id,
                    graph_run_id=graph_run_id_for(host_conversation_id),
                    handoff=handoff,
                    execution_backend="langgraph_agent_worker",
                    graph_entrypoint="host_target_loop",
                    execution_requested=False,
                ),
                actor=request.actor_id,
            )
            _ensure_host_mission_control_records(record, actor_id=request.actor_id, active_store=runtime.active_store)
            _inherit_host_mission_context(record, actor_id=request.actor_id, active_store=runtime.active_store)
            host_runs.append(record)
            resolved_handoffs.append(handoff)
            context_files.append(str(context_file))
            context_fingerprints.append("")
            record = _initialize_prepared_host_graph(
                record,
                actor_id=request.actor_id,
                reason="initialize_host_mission_graph",
                start_runtime=start_runtime, runtime=runtime
            )
            host_runs[-1] = record
            context_fingerprints[-1] = _host_agent_context_file_fingerprint(context_file)
        summary_mission_id = (
            host_runs[0].mission_id if direct_host_entry and host_runs else stage1_mission_id(engagement_id)
        )
        summary_conversation_id = (
            host_runs[0].conversation_id
            if direct_host_entry and host_runs
            else runtime_conversation_id(engagement_id, "supervisor")
        )
        summary_graph_run_id = (
            host_runs[0].graph_run_id
            if direct_host_entry and host_runs
            else graph_run_id_for(summary_conversation_id)
        )
        event = emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="host_runs.prepared",
            actor=request.actor_id,
            mission_id=summary_mission_id,
            conversation_id=summary_conversation_id,
            graph_run_id=summary_graph_run_id,
            payload={
                "run_ids": [record.run_id for record in host_runs],
                "handoff_ids": [record.handoff.handoff_id for record in host_runs],
                "execution_requested": start_runtime,
                "execution_backend": "langgraph_agent_worker",
                "model_provider": built.model_provider.model_dump(mode="json"),
                "agent_context_files": context_files,
                "agent_context_fingerprints": context_fingerprints,
                "reused_run_ids": reused_run_ids,
                "host_missions": [
                    {
                        "mission_id": record.mission_id,
                        "conversation_id": record.conversation_id,
                        "graph_run_id": record.graph_run_id,
                        "host_run_id": record.run_id,
                        "target": _host_target_label(record),
                    }
                    for record in host_runs
                ],
            },
        )
        _cancel_superseded_stage1_tasks(
            engagement_id,
            active_model_config_store=runtime.active_model_config_store,
            active_store=runtime.active_store,
        )
        return HostRunPrepareResponse(
            engagement_id=engagement_id,
            target_selection=built.target_selection,
            package=built.package,
            handoffs=tuple(resolved_handoffs),
            execution_plans=tuple(
                plan
                for plan in built.execution_plans
                if plan.run_id in {record.run_id for record in host_runs}
            ),
            model_provider=built.model_provider,
            host_runs=tuple(host_runs),
            event=event,
        )

    @app.post(
        "/engagements/{engagement_id}/agent-runtime:materialize-plan",
        response_model=AgentRuntimePlanResponse,
    )
    def materialize_engagement_agent_runtime_plan(
        engagement_id: str,
        request: AgentRuntimePlanRequest,
    ) -> AgentRuntimePlanResponse:
        events_before = runtime.active_store.list_events(engagement_id)
        snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
        plan_id = f"runtime_plan_{uuid4().hex}"
        assessment = runtime.active_store.get_web_assessment(engagement_id)
        evidence_refs = tuple(
            dict.fromkeys(
                ref.evidence_id
                for ref in collect_evidence_refs(
                    assessment_refs=assessment.evidence_refs if assessment else (),
                    host_events=events_before,
                )
                if ref.evidence_id
            )
        )
        tasks, skipped_task_ids = materializable_tasks_from_snapshot(
            snapshot,
            request,
            existing_task_ids=task_created_ids_from_events(events_before),
            plan_id=plan_id,
            evidence_refs=evidence_refs,
        )
        created_events: list[AgentEvent] = []
        for task in tasks:
            created_events.append(
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type="agent_runtime.task_created",
                    actor=request.actor_id,
                    run_id=task.host_run_id,
                    mission_id=task.mission_id or None,
                    conversation_id=task.conversation_id or task.session_id or None,
                    graph_run_id=task.graph_run_id or None,
                    payload={
                        "task": task.model_dump(mode="json"),
                        "runtime_plan_id": plan_id,
                        "source": "runtime_worker_plan",
                        "session_id": task.session_id,
                    },
                )
            )
        plan_event = emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.plan_materialized",
            actor=request.actor_id,
            mission_id=stage1_mission_id(engagement_id),
            conversation_id=runtime_conversation_id(engagement_id, "supervisor"),
            graph_run_id=graph_run_id_for(runtime_conversation_id(engagement_id, "supervisor")),
            payload={
                "plan_id": plan_id,
                "reason": request.reason,
                "created_task_ids": [task.task_id for task in tasks],
                "skipped_task_ids": list(skipped_task_ids),
                "include_supervisor": request.include_supervisor,
                "include_completed": request.include_completed,
                "worker_kinds": list(request.worker_kinds),
            },
        )
        return AgentRuntimePlanResponse(
            engagement_id=engagement_id,
            plan_id=plan_id,
            created_task_ids=tuple(task.task_id for task in tasks),
            skipped_task_ids=skipped_task_ids,
            events=(*created_events, plan_event),
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
        )

    @app.post(
        "/engagements/{engagement_id}/agent-runtime/sessions/{session_id}:fork",
        response_model=AgentRuntimeSessionMutationResponse,
    )
    def fork_engagement_agent_runtime_session(
        engagement_id: str,
        session_id: str,
        request: AgentRuntimeSessionControlRequest,
    ) -> AgentRuntimeSessionMutationResponse:
        snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
        session = _runtime_session_by_id(snapshot, session_id)
        source = _runtime_session_fork_source_task(
            snapshot,
            session,
            source_task_id=request.source_task_id,
        )
        if source.metadata.get("host_target_loop") and source.host_run_id:
            return _fork_host_target_session(
                engagement_id=engagement_id,
                session=session,
                request=request,
                source=source,
                runtime=runtime,
                current_runtime=current_engagement_agent_runtime,
            )
        projection = current_mission_projection(engagement_id, runtime=runtime)
        conversation_id = session.conversation_id or session.session_id
        source_graph_run = next(
            (
                item
                for item in projection.graph_runs
                if item.conversation_id == conversation_id
                and (not session.graph_run_id or item.graph_run_id == session.graph_run_id)
            ),
            None,
        )
        if source_graph_run is None:
            raise ContractViolation(
                f"runtime session {session_id} is an internal worker session without a product LangGraph run; "
                "branch the worker task with the task retry/resume API instead"
            )
        fork_checkpoint_id = request.checkpoint_id or source_graph_run.checkpoint_id or ""
        if not fork_checkpoint_id:
            raise ValueError(f"conversation {conversation_id} has no durable checkpoint to fork")
        forked_task = task_from_retry_request(
            source,
            AgentRuntimeTaskRetryRequest(
                branch_mode="fork",
                status="ready",
                title=f"Fork: {source.title}",
                objective=source.objective,
                next_action=request.reason
                or "operator_forked_runtime_session",
                reason=request.reason or f"fork runtime session {session.session_id}",
                actor_id=request.actor_id,
                metadata={
                    **request.metadata,
                    "session_control_action": "fork",
                    "source_session_id": session.session_id,
                    "requested_source_task_id": request.source_task_id,
                    "source_graph_run_id": source_graph_run.graph_run_id,
                    "source_thread_id": source_graph_run.thread_id,
                    "source_checkpoint_namespace": source_graph_run.checkpoint_namespace,
                    "fork_checkpoint_id": fork_checkpoint_id,
                },
            ),
            engagement_id=engagement_id,
        )
        fork_thread_id = graph_thread_id_for(forked_task.conversation_id)
        fork_graph_events: list[AgentEvent] = []
        materialized_checkpoint_id = fork_checkpoint_id
        fork_graph_backend = "source_checkpoint"
        fork_graph_status = "ready"
        if session.agent_role == "host_pentest" and session.host_run_id:
            raise ContractViolation(
                "legacy_host_stage_graph_retired: legacy Host graph forks are retired"
            )
        forked_task = forked_task.model_copy(
            update={
                "metadata": {
                    **forked_task.metadata,
                    "source_graph_run_id": source_graph_run.graph_run_id,
                    "source_thread_id": source_graph_run.thread_id,
                    "new_thread_id": fork_thread_id,
                    "fork_checkpoint_id": fork_checkpoint_id,
                    "materialized_checkpoint_id": materialized_checkpoint_id,
                    "fork_graph_backend": fork_graph_backend,
                    "fork_graph_status": fork_graph_status,
                }
            }
        )
        # Context attachments belong to one Conversation branch.  A fork starts
        # with an immutable snapshot of the source branch and then evolves
        # independently; reading the Mission primary selection here would make
        # later branch edits leak across conversations.
        source_events = runtime.active_store.list_events(engagement_id)
        inherited_skill_refs, source_skill_event = _engagement_skill_selection(
            source_events,
            mission_id=forked_task.mission_id,
            conversation_id=conversation_id,
        )
        if source_skill_event is not None:
            fork_graph_events.append(
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type="agent_context.skills_selected",
                    actor=request.actor_id,
                    run_id=forked_task.host_run_id,
                    mission_id=forked_task.mission_id,
                    conversation_id=forked_task.conversation_id,
                    graph_run_id=forked_task.graph_run_id,
                    payload={
                        "schema_version": "netsec.mission_skill_selection/1",
                        "mission_id": forked_task.mission_id,
                        "conversation_id": forked_task.conversation_id,
                        "skill_refs": list(inherited_skill_refs),
                        "loaded_skill_refs": list(inherited_skill_refs),
                        "inherited_from_conversation_id": conversation_id,
                        "inherited_from_event_id": source_skill_event.event_id,
                        "reason": request.reason or "Inherited Skill selection at Conversation fork.",
                    },
                )
            )
        inherited_knowledge_refs, source_knowledge_event = _mission_knowledge_selection(
            source_events,
            mission_id=forked_task.mission_id,
            conversation_id=conversation_id,
        )
        if source_knowledge_event is not None:
            fork_graph_events.append(
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type="agent_context.knowledge_selected",
                    actor=request.actor_id,
                    run_id=forked_task.host_run_id,
                    mission_id=forked_task.mission_id,
                    conversation_id=forked_task.conversation_id,
                    graph_run_id=forked_task.graph_run_id,
                    payload={
                        "schema_version": "netsec.mission_knowledge_selection/1",
                        "mission_id": forked_task.mission_id,
                        "conversation_id": forked_task.conversation_id,
                        "knowledge_refs": list(inherited_knowledge_refs),
                        "inherited_from_conversation_id": conversation_id,
                        "inherited_from_event_id": source_knowledge_event.event_id,
                        "reason": request.reason or "Inherited Knowledge selection at Conversation fork.",
                    },
                )
            )
        events = [
            *fork_graph_events,
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.task_created",
                actor=request.actor_id,
                run_id=forked_task.host_run_id,
                mission_id=forked_task.mission_id,
                conversation_id=forked_task.conversation_id,
                graph_run_id=forked_task.graph_run_id,
                payload={"task": forked_task.model_dump(mode="json")},
            ),
            emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.session_forked",
                actor=request.actor_id,
                run_id=session.host_run_id,
                mission_id=forked_task.mission_id,
                conversation_id=forked_task.conversation_id,
                graph_run_id=forked_task.graph_run_id,
                payload={
                    "schema_version": "netsec.agent_runtime_session_control/1",
                    "session_id": forked_task.session_id,
                    "source_session_id": session.session_id,
                    "source_task_id": source.task_id,
                    "requested_source_task_id": request.source_task_id,
                    "forked_task_id": forked_task.task_id,
                    "branch_id": forked_task.branch_id,
                    "source_graph_run_id": source_graph_run.graph_run_id,
                    "source_thread_id": source_graph_run.thread_id,
                    "new_thread_id": fork_thread_id,
                    "fork_checkpoint_id": fork_checkpoint_id,
                    "materialized_checkpoint_id": materialized_checkpoint_id,
                    "reason": request.reason,
                    "metadata": request.metadata,
                },
            ),
        ]
        worker_pool_status = _apply_session_worker_pool_control(
            engagement_id,
            control=request.worker_pool_control,
            actor_id=request.actor_id,
            reason=request.reason or f"operator forked session {session.session_id}",
            events=events, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
        )
        updated_snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
        return AgentRuntimeSessionMutationResponse(
            engagement_id=engagement_id,
            session=_runtime_session_by_id(updated_snapshot, forked_task.session_id),
            affected_task_ids=(forked_task.task_id,),
            events=tuple(events),
            worker_pool_status=worker_pool_status,
            snapshot=updated_snapshot,
        )

    @app.post(
        "/engagements/{engagement_id}/agent-runtime:scheduler-tick",
        response_model=AgentRuntimeSchedulerTickResponse,
    )
    def tick_engagement_agent_runtime_scheduler(
        engagement_id: str,
        request: AgentRuntimeSchedulerTickRequest,
    ) -> AgentRuntimeSchedulerTickResponse:
        runtime.active_store.get_engagement(engagement_id)
        tick_id = f"runtime_tick_{uuid4().hex}"
        materialized_task_ids: list[str] = []
        skipped_task_ids: list[str] = []
        events: list[AgentEvent] = []
        gate_events = apply_gate_timeout_policy(
            current_mission_projection(engagement_id, runtime=runtime).action_requests,
            runtime.active_store.list_events(engagement_id),
        )
        for gate_event in gate_events:
            events.append(
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type=str(gate_event["event_type"]),
                    actor=str(gate_event["actor"]),
                    run_id=gate_event.get("run_id"),
                    mission_id=gate_event.get("mission_id"),
                    conversation_id=gate_event.get("conversation_id"),
                    graph_run_id=gate_event.get("graph_run_id"),
                    payload=gate_event["payload"],
                )
            )
            if (
                str(gate_event.get("event_type") or "") == "action_request.decided"
                and str(gate_event.get("payload") or {}).get("decision") == "reject"
            ):
                _release_gate_blocked_tasks(
                    engagement_id,
                    str((gate_event.get("payload") or {}).get("action_request_id") or ""), active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
                )
        if request.ensure_plan_materialized:
            events_before = runtime.active_store.list_events(engagement_id)
            snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
            plan_request = AgentRuntimePlanRequest(
                actor_id=request.actor_id,
                include_supervisor=request.include_supervisor,
                include_completed=request.include_completed,
                worker_kinds=request.worker_kinds,
                max_tasks=min(64, max(request.max_claims, request.max_active_leases)),
                reason=f"{request.reason}; ensure worker plan before scheduler tick",
            )
            tasks, materialize_skipped = materializable_tasks_from_snapshot(
                snapshot,
                plan_request,
                existing_task_ids=task_created_ids_from_events(events_before),
                plan_id=f"{tick_id}_plan",
            )
            skipped_task_ids.extend(materialize_skipped)
            for task in tasks:
                materialized_task_ids.append(task.task_id)
                events.append(
                    emit_control_plane_event(runtime.active_store,
                        engagement_id,
                        event_type="agent_runtime.task_created",
                        actor=request.actor_id,
                        run_id=task.host_run_id,
                        payload={
                            "task": task.model_dump(mode="json"),
                            "runtime_plan_id": f"{tick_id}_plan",
                            "source": "runtime_scheduler_tick",
                        },
                    )
                )
            if tasks:
                events.append(
                    emit_control_plane_event(runtime.active_store,
                        engagement_id,
                        event_type="agent_runtime.plan_materialized",
                        actor=request.actor_id,
                        payload={
                            "plan_id": f"{tick_id}_plan",
                            "reason": plan_request.reason,
                            "created_task_ids": [task.task_id for task in tasks],
                            "skipped_task_ids": list(materialize_skipped),
                            "include_supervisor": request.include_supervisor,
                            "include_completed": request.include_completed,
                            "worker_kinds": list(request.worker_kinds),
                            "scheduler_tick_id": tick_id,
                        },
                    )
                )
        assignments: list[AgentRuntimeSchedulerAssignment] = []
        claim_reason = "scheduler tick completed"
        if request.allow_claims:
            with _engagement_claim_lock(engagement_id, store=active_store):
                for index in range(request.max_claims):
                    snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
                    task, claim_skipped, claim_reason = claimable_task_for_scheduler_tick(snapshot, request)
                    skipped_task_ids.extend(claim_skipped)
                    if task is None:
                        break
                    worker_id = f"{request.worker_id_prefix}-{task.worker_kind}-{index + 1}"
                    holder_id = f"{request.holder_prefix}-{task.worker_kind}-{index + 1}"
                    leased_task = task_with_lease(
                        task,
                        AgentRuntimeTaskLeaseRequest(
                            worker_id=worker_id,
                            holder_id=holder_id,
                            ttl_seconds=request.ttl_seconds,
                            actor_id=request.actor_id,
                            note=request.reason,
                        ),
                    )
                    event = emit_control_plane_event(runtime.active_store,
                        engagement_id,
                        event_type="agent_runtime.task_leased",
                        actor=request.actor_id,
                        run_id=leased_task.host_run_id,
                        payload={
                            "task_id": task.task_id,
                            "lease": leased_task.lease.model_dump(mode="json") if leased_task.lease else None,
                            "worker_id": worker_id,
                            "holder_id": holder_id,
                            "note": request.reason,
                            "claim_next": True,
                            "scheduler_tick_id": tick_id,
                            "claim_criteria": {
                                "agent_roles": list(request.agent_roles),
                                "worker_kinds": list(request.worker_kinds),
                                "target_asset_ids": list(request.target_asset_ids),
                                "host_run_id": request.host_run_id,
                                "include_planned": request.include_planned,
                                "include_waiting_user": request.include_waiting_user,
                                "max_active_leases": request.max_active_leases,
                                "per_role_limit": request.per_role_limit,
                            },
                        },
                    )
                    events.append(event)
                    assignments.append(
                        AgentRuntimeSchedulerAssignment(
                            task_id=leased_task.task_id,
                            agent_role=leased_task.agent_role,
                            worker_kind=leased_task.worker_kind,
                            holder_id=holder_id,
                            worker_id=worker_id,
                            lease_id=leased_task.lease.lease_id if leased_task.lease else "",
                            target_asset_ids=leased_task.target_asset_ids,
                            host_run_id=leased_task.host_run_id,
                        )
                    )
        if not request.allow_claims:
            claim_reason = "maintenance-only tick; claim-next owns production task claiming"
        if assignments:
            events.append(
                emit_control_plane_event(runtime.active_store,
                    engagement_id,
                    event_type="agent_runtime.scheduler_tick",
                    actor=request.actor_id,
                    payload={
                        "tick_id": tick_id,
                        "reason": request.reason,
                        "claim_owned_by": "claim-next" if not request.allow_claims else "scheduler_tick_explicit_maintenance",
                        "materialized_task_ids": materialized_task_ids,
                        "claimed_task_ids": [assignment.task_id for assignment in assignments],
                        "skipped_task_ids": list(dict.fromkeys(skipped_task_ids)),
                        "assignment_count": len(assignments),
                        "max_claims": request.max_claims,
                        "max_active_leases": request.max_active_leases,
                    },
                )
            )
        try:
            chain_events = orchestrate_attack_chains(
                runtime.active_store,
                engagement_id,
                actor_id="runtime_scheduler",
            )
            events.extend(chain_events)
        except Exception:  # noqa: BLE001 - chain orchestration is best-effort per tick.
            pass
        for event in events:
            _dispatch_governance(event, active_hook_registry=runtime.active_hook_registry, active_notification_outbox=runtime.active_notification_outbox, active_notification_registry=runtime.active_notification_registry, active_store=runtime.active_store)
        _maybe_run_auto_retention(active_store=runtime.active_store, _retention_state=runtime._retention_state)
        return AgentRuntimeSchedulerTickResponse(
            engagement_id=engagement_id,
            tick_id=tick_id,
            materialized_task_ids=tuple(materialized_task_ids),
            claimed_task_ids=tuple(assignment.task_id for assignment in assignments),
            skipped_task_ids=tuple(dict.fromkeys(skipped_task_ids)),
            assignments=tuple(assignments),
            events=tuple(events),
            reason=claim_reason,
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
        )

    @app.post(
        "/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        response_model=AgentRuntimeWorkerReportResponse,
    )
    def report_engagement_agent_runtime_worker_result(
        engagement_id: str,
        task_id: str,
        request: AgentRuntimeWorkerReportRequest,
    ) -> AgentRuntimeWorkerReportResponse:
        return _apply_worker_report(engagement_id, task_id, request, runtime=runtime)

    @app.post(
        "/engagements/{engagement_id}/agent-runtime:dispatch",
        response_model=AgentRuntimeDispatchResponse,
    )
    def dispatch_engagement_agent_runtime_tasks(
        engagement_id: str,
        request: AgentRuntimeDispatchRequest,
    ) -> AgentRuntimeDispatchResponse:
        runtime.active_store.get_engagement(engagement_id)
        dispatch_id = f"runtime_dispatch_{uuid4().hex}"
        worker_kinds, filtered_worker_kinds = _runtime_dispatch_worker_kinds(request.worker_kinds)
        if not request.worker_kinds:
            decision = AgentRuntimeDispatchDecision(
                severity="idle",
                summary=(
                    f"Dispatch {dispatch_id} did not run because no explicit maintenance worker kinds were requested. "
                    "Normal production execution is owned by the Agent Worker LLM tool loop."
                ),
                next_action=(
                    "use_agent_worker_or_diagnostics"
                ),
                stop_reason_hint="maintenance_worker_kinds_required",
            )
            skipped_event = emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.dispatch_skipped",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.agent_runtime_dispatch/1",
                    "dispatch_id": dispatch_id,
                    "reason": "no explicit maintenance worker kinds requested; production Agent Worker owns normal execution",
                    "production_owner": "agent_worker_llm_tool_loop",
                    "filtered_worker_kinds": [],
                },
            )
            completed_event = emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.dispatch_completed",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.agent_runtime_dispatch/1",
                    "dispatch_id": dispatch_id,
                    "tick_id": "",
                    "claimed_task_ids": [],
                    "executed_task_ids": [],
                    "skipped_task_ids": [],
                    "dry_run": request.dry_run,
                    "task_result_count": 0,
                    "filtered_worker_kinds": [],
                    "decision": decision.model_dump(mode="json"),
                },
            )
            return AgentRuntimeDispatchResponse(
                engagement_id=engagement_id,
                dispatch_id=dispatch_id,
                tick_id="",
                decision=decision,
                events=(skipped_event, completed_event),
                metrics={
                    "claimed_task_count": 0,
                    "executed_task_count": 0,
                    "skipped_task_count": 0,
                    "filtered_worker_kind_count": 0,
                    "problem_count": 0,
                    "requires_user_attention": False,
                    "dry_run": request.dry_run,
                    "maintenance_worker_kinds_required": True,
                },
                snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            )
        if request.worker_kinds and not worker_kinds:
            decision = _runtime_dispatch_decision(
                dispatch_id=dispatch_id,
                task_results=(),
                claimed_task_ids=(),
                skipped_task_ids=(),
                filtered_worker_kinds=filtered_worker_kinds,
                dry_run=request.dry_run,
            )
            skipped_event = emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.dispatch_skipped",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.agent_runtime_dispatch/1",
                    "dispatch_id": dispatch_id,
                    "reason": "control-plane fallback dispatcher only handles deterministic maintenance workers; production Agent Worker owns LLM tool-loop execution",
                    "filtered_worker_kinds": list(filtered_worker_kinds),
                },
            )
            completed_event = emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.dispatch_completed",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.agent_runtime_dispatch/1",
                    "dispatch_id": dispatch_id,
                    "tick_id": "",
                    "claimed_task_ids": [],
                    "executed_task_ids": [],
                    "skipped_task_ids": [],
                    "dry_run": request.dry_run,
                    "task_result_count": 0,
                    "filtered_worker_kinds": list(filtered_worker_kinds),
                    "decision": decision.model_dump(mode="json"),
                },
            )
            return AgentRuntimeDispatchResponse(
                engagement_id=engagement_id,
                dispatch_id=dispatch_id,
                tick_id="",
                decision=decision,
                events=(skipped_event, completed_event),
                metrics={
                    "claimed_task_count": 0,
                    "executed_task_count": 0,
                    "skipped_task_count": 0,
                    "filtered_worker_kind_count": len(filtered_worker_kinds),
                    "problem_count": decision.problem_count,
                    "requires_user_attention": decision.requires_user_attention,
                    "dry_run": request.dry_run,
                },
                snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            )
        tick = tick_engagement_agent_runtime_scheduler(
            engagement_id,
            AgentRuntimeSchedulerTickRequest(
                actor_id=request.actor_id,
                ensure_plan_materialized=request.ensure_plan_materialized,
                include_supervisor=False,
                include_completed=request.include_completed,
                include_planned=request.include_planned,
                include_waiting_user=request.include_waiting_user,
                agent_roles=tuple(role for role in request.agent_roles if role != "host_pentest"),
                worker_kinds=worker_kinds,
                execution_owner="maintenance_dispatcher",
                target_asset_ids=request.target_asset_ids,
                host_run_id=request.host_run_id,
                max_claims=request.max_tasks,
                max_active_leases=request.max_active_leases,
                per_role_limit=request.per_role_limit,
                ttl_seconds=request.ttl_seconds,
                holder_prefix=request.holder_prefix,
                worker_id_prefix=request.worker_id_prefix,
                reason=f"{request.reason}; dispatch_id={dispatch_id}",
                # Explicit maintenance dispatcher: it only claims deterministic
                # maintenance worker kinds (never production LLM tasks).
                allow_claims=True,
            ),
        )
        events: list[AgentEvent] = list(tick.events)
        results: list[AgentRuntimeDispatchTaskResult] = []
        executed_task_ids: list[str] = []
        skipped_task_ids: list[str] = list(tick.skipped_task_ids)
        if filtered_worker_kinds:
            skipped_event = emit_control_plane_event(runtime.active_store,
                engagement_id,
                event_type="agent_runtime.dispatch_skipped",
                actor=request.actor_id,
                payload={
                    "schema_version": "netsec.agent_runtime_dispatch/1",
                    "dispatch_id": dispatch_id,
                    "reason": "maintenance dispatcher only handles tasks explicitly owned by maintenance_dispatcher; production Agent Worker owns LLM tool-loop execution",
                    "filtered_worker_kinds": list(filtered_worker_kinds),
                },
            )
            events.append(skipped_event)
        for assignment in tick.assignments:
            task = _runtime_task_by_id(engagement_id, assignment.task_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
            result, result_events = _dispatch_single_runtime_task(
                engagement_id=engagement_id,
                task=task,
                request=request,
                dispatch_id=dispatch_id, runtime=runtime
            )
            results.append(result)
            events.extend(result_events)
            if not result.skipped_reason:
                executed_task_ids.append(task.task_id)
            else:
                skipped_task_ids.append(task.task_id)
        decision = _runtime_dispatch_decision(
            dispatch_id=dispatch_id,
            task_results=tuple(results),
            claimed_task_ids=tick.claimed_task_ids,
            skipped_task_ids=tuple(skipped_task_ids),
            filtered_worker_kinds=filtered_worker_kinds,
            dry_run=request.dry_run,
        )
        completed_event = emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.dispatch_completed",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.agent_runtime_dispatch/1",
                "dispatch_id": dispatch_id,
                "tick_id": tick.tick_id,
                "claimed_task_ids": list(tick.claimed_task_ids),
                "executed_task_ids": executed_task_ids,
                "skipped_task_ids": skipped_task_ids,
                "dry_run": request.dry_run,
                "task_result_count": len(results),
                "filtered_worker_kinds": list(filtered_worker_kinds),
                "decision": decision.model_dump(mode="json"),
            },
        )
        events.append(completed_event)
        return AgentRuntimeDispatchResponse(
            engagement_id=engagement_id,
            dispatch_id=dispatch_id,
            tick_id=tick.tick_id,
            claimed_task_ids=tick.claimed_task_ids,
            executed_task_ids=tuple(executed_task_ids),
            skipped_task_ids=tuple(_dedupe_preserve_order(skipped_task_ids)),
            task_results=tuple(results),
            decision=decision,
            events=tuple(events),
            metrics={
                "claimed_task_count": len(tick.claimed_task_ids),
                "executed_task_count": len(executed_task_ids),
                "skipped_task_count": len(set(skipped_task_ids)),
                "filtered_worker_kind_count": len(filtered_worker_kinds),
                "problem_count": decision.problem_count,
                "requires_user_attention": decision.requires_user_attention,
                "dry_run": request.dry_run,
            },
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
        )

    @app.post(
        "/engagements/{engagement_id}/agent-runtime:dispatch-loop",
        response_model=AgentRuntimeDispatchLoopResponse,
    )
    def dispatch_engagement_agent_runtime_loop(
        engagement_id: str,
        request: AgentRuntimeDispatchLoopRequest,
    ) -> AgentRuntimeDispatchLoopResponse:
        runtime.active_store.get_engagement(engagement_id)
        loop_id = f"runtime_dispatch_loop_{uuid4().hex}"
        dispatches: list[AgentRuntimeDispatchResponse] = []
        events: list[AgentEvent] = []
        stop_reason = "max_rounds_reached"
        for round_index in range(request.max_rounds):
            dispatch_request = request.dispatch.model_copy(
                update={
                    "actor_id": request.actor_id,
                    "reason": f"{request.reason}; loop_id={loop_id}; round={round_index + 1}",
                }
            )
            dispatch = dispatch_engagement_agent_runtime_tasks(engagement_id, dispatch_request)
            dispatches.append(dispatch)
            events.extend(dispatch.events)
            result_statuses = {result.status for result in dispatch.task_results}
            has_blocker = any(result.blockers for result in dispatch.task_results)
            if request.stop_on_no_claims and not dispatch.claimed_task_ids:
                stop_reason = dispatch.decision.stop_reason_hint or "no_claimable_safe_worker"
                break
            if request.stop_on_blocker and (has_blocker or result_statuses.intersection({"failed", "blocked"})):
                stop_reason = "worker_blocker"
                break
            if request.stop_on_waiting_user and "waiting_user" in result_statuses:
                stop_reason = "waiting_user"
                break
            if request.stop_on_deferred and "deferred" in result_statuses:
                stop_reason = "deferred"
                break
        decision = _runtime_dispatch_loop_decision(
            loop_id=loop_id,
            stop_reason=stop_reason,
            dispatches=tuple(dispatches),
            dry_run=request.dispatch.dry_run,
        )
        loop_event = emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.dispatch_loop_completed",
            actor=request.actor_id,
            payload={
                "schema_version": "netsec.agent_runtime_dispatch_loop/1",
                "loop_id": loop_id,
                "stop_reason": stop_reason,
                "dispatch_ids": [dispatch.dispatch_id for dispatch in dispatches],
                "round_count": len(dispatches),
                "claimed_task_count": sum(len(dispatch.claimed_task_ids) for dispatch in dispatches),
                "executed_task_count": sum(len(dispatch.executed_task_ids) for dispatch in dispatches),
                "dry_run": request.dispatch.dry_run,
                "decision": decision.model_dump(mode="json"),
            },
        )
        events.append(loop_event)
        return AgentRuntimeDispatchLoopResponse(
            engagement_id=engagement_id,
            loop_id=loop_id,
            stop_reason=stop_reason,
            dispatches=tuple(dispatches),
            decision=decision,
            events=tuple(events),
            metrics={
                "round_count": len(dispatches),
                "claimed_task_count": sum(len(dispatch.claimed_task_ids) for dispatch in dispatches),
                "executed_task_count": sum(len(dispatch.executed_task_ids) for dispatch in dispatches),
                "blocked_result_count": sum(
                    1
                    for dispatch in dispatches
                    for result in dispatch.task_results
                    if result.status in {"failed", "blocked"} or result.blockers
                ),
                "waiting_user_result_count": sum(
                    1 for dispatch in dispatches for result in dispatch.task_results if result.status == "waiting_user"
                ),
                "deferred_result_count": sum(
                    1 for dispatch in dispatches for result in dispatch.task_results if result.status == "deferred"
                ),
                "problem_count": decision.problem_count,
                "requires_user_attention": decision.requires_user_attention,
                "dry_run": request.dispatch.dry_run,
            },
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
        )

    @app.post("/engagements/{engagement_id}/agent-runtime/tasks", response_model=AgentRuntimeMutationResponse)
    def create_engagement_agent_runtime_task(
        engagement_id: str,
        request: AgentRuntimeTaskCreateRequest,
    ) -> AgentRuntimeMutationResponse:
        engagement = runtime.active_store.get_engagement(engagement_id)
        if engagement_cancelled(runtime.active_store.list_events(engagement_id)):
            raise ContractViolation(
                "engagement_cancelled: this project is cancelled; restore it before "
                "creating work"
            )
        # F66 (I-B): a task may not be bound to a Host run that is already
        # terminal.  r21 minted 178 ``retry.report_writer.*`` tasks for a run
        # that had been finished for ~12 hours because this path never asked.
        if request.host_run_id:
            runtime.active_host_scheduler.assert_accepts_new_tasks(
                engagement_id, request.host_run_id
            )
        elif engagement_is_settled(runtime.active_store.list_events(engagement_id)):
            # F66 (I-B, engagement scope): once the daemon settles a finished
            # engagement, unbound work may not be minted again.  r21 grew from a
            # clean settle to 169 open tasks this way (retries carry no
            # host_run_id).  Re-enabling the pool is the explicit way back.
            raise ContractViolation(
                f"engagement {engagement_id} is settled: enable the worker pool "
                "(or continue a session) before creating work"
            )
        flow_state = _build_flow_state(
            engagement_id,
            assets=runtime.active_store.list_assets(engagement_id),
            assessment=runtime.active_store.get_web_assessment(engagement_id),
            host_runs=runtime.active_store.list_host_runs(engagement_id),
            model_provider=None,
            events=runtime.active_store.list_events(engagement_id),
        )
        task = task_from_create_request(
            engagement_id=engagement_id,
            current_phase=flow_state.current_phase,
            request=request,
        )
        snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
        session_has_active_task = any(
            item.session_id == task.session_id
            and item.lease is not None
            and item.lease.status == "active"
            for item in snapshot.tasks
        )
        task = task.model_copy(update={"status": "planned" if session_has_active_task else "ready"})
        event = emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_runtime.task_created",
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id,
            conversation_id=task.conversation_id,
            graph_run_id=task.graph_run_id,
            payload={"task": task.model_dump(mode="json")},
        )
        return AgentRuntimeMutationResponse(
            engagement_id=engagement.engagement_id,
            task=task,
            event=event,
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
        )

    # ------------------------------------------------------------------
    # Authentication & multi-tenant isolation (stage A: auth foundation).
    # auth_enabled=True enforces bearer auth on every non-/auth endpoint;
    # auth_enabled=False keeps the legacy single-admin mode (tests, dev).
    # The admin user is bootstrapped on first startup.
    # ------------------------------------------------------------------
    from .auth_users import AuthConfig, AuthTokenService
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
        import re as _re

        _engagement_path_re = _re.compile(r"^/engagements/([^/]+)(?:/|$)")
        _mission_path_re = _re.compile(r"^/missions/([^/]+)(?:/|$)")
        _conversation_path_re = _re.compile(r"^/conversations/([^/]+)(?:/|$)")
        _report_path_re = _re.compile(r"^/reports/([^/]+)(?:/|$)")
        _knowledge_document_path_re = _re.compile(r"^/knowledge/documents/([^/]+)(?:/|$)")
        _knowledge_source_path_re = _re.compile(r"^/knowledge/sources/([^/]+)(?:/|$)")

        @app.middleware("http")
        async def _auth_guard(request: Request, call_next):
            path = request.url.path
            if auth_exempt_path(path):
                return await call_next(request)
            authorization = request.headers.get("authorization") or ""
            # EventSource/SSE cannot set an Authorization header; the token is
            # passed as a query parameter for streaming endpoints only.
            if not authorization:
                token_param = request.query_params.get("access_token") or ""
                if token_param:
                    authorization = f"Bearer {token_param}"
            try:
                current = active_auth_backend.resolve_bearer(authorization)
            except Exception:
                from fastapi.responses import JSONResponse

                return JSONResponse(
                    status_code=401,
                    content={"detail": "authentication required"},
                )
            if str(getattr(current, "role", "") or "") == "admin":
                return await call_next(request)

            from fastapi.responses import JSONResponse

            owner = str(getattr(current, "user_id", "") or "")
            denied = JSONResponse(status_code=404, content={"detail": "resource not found"})

            def _engagement_owner_ok(engagement_id: str) -> bool:
                try:
                    record = active_store.get_engagement(engagement_id)
                except Exception:
                    return False
                return record.owner_user_id == owner

            match = _engagement_path_re.match(path)
            if match is not None and not _engagement_owner_ok(unquote(match.group(1))):
                return denied
            match = _mission_path_re.match(path)
            if match is not None:
                try:
                    engagement_id, _, _ = locate_mission(unquote(match.group(1)), runtime=runtime)
                except Exception:
                    return denied
                if not _engagement_owner_ok(engagement_id):
                    return denied
            match = _conversation_path_re.match(path)
            if match is not None:
                try:
                    engagement_id, _, _ = locate_conversation(unquote(match.group(1)), runtime=runtime)
                except Exception:
                    return denied
                if not _engagement_owner_ok(engagement_id):
                    return denied
            match = _report_path_re.match(path)
            if match is not None:
                try:
                    report = _report_snapshot_by_id(unquote(match.group(1)), active_store=active_store)
                except Exception:
                    return denied
                if not _engagement_owner_ok(report.engagement_id):
                    return denied
            def _knowledge_owner_ok(source_owner: str) -> bool:
                return source_owner in {"global", owner}

            match = _knowledge_document_path_re.match(path)
            if match is not None:
                try:
                    doc = _require_knowledge_document_service(
                        active_knowledge_document_service
                    ).detail(unquote(match.group(1)))
                except Exception:
                    return denied
                doc_owner = str((doc.document.metadata or {}).get("owner") or "global")
                if not _knowledge_owner_ok(doc_owner):
                    return denied
            match = _knowledge_source_path_re.match(path)
            if match is not None:
                try:
                    loaded = active_knowledge_catalog_store.load_source(unquote(match.group(1)))
                except Exception:
                    return denied
                if not _knowledge_owner_ok(str(loaded.source.owner or "global")):
                    return denied

            # Stage C: non-admin requests see their private skills first, while
            # the global library stays read-only and admin manages the global set.
            overlay_token = set_skill_user_overlay(owner)
            try:
                return await call_next(request)
            finally:
                reset_skill_user_overlay(overlay_token)

    # Internal services (embedded worker daemon, maintenance loops) call the
    # control plane over HTTP and therefore need a long-lived system principal.
    # A JWT for the bootstrap admin keeps a single audit identity and avoids a
    # second user row; the 30-day TTL is intentionally longer than access TTL.
    system_bearer_token: str | None = None
    if active_settings.auth_enabled:
        system_principal = active_auth_backend.store.get_user_by_username(active_settings.admin_username)
        if system_principal is None:
            system_principal = active_auth_backend.ensure_admin(
                username=active_settings.admin_username,
                password=None,
                dev_default_allowed=(
                    active_settings.dev_default_admin_password
                    and active_settings.host in {"127.0.0.1", "localhost", "::1"}
                ),
                admin_password_env=active_settings.admin_password_env,
            )
        system_bearer_token = "Bearer " + AuthTokenService(
            auth_secret,
            access_ttl_seconds=30 * 24 * 3600,
        ).issue_access(system_principal)
    if system_bearer_token is not None and agent_worker_daemon is not None:
        from dataclasses import replace as _dc_replace

        agent_worker_daemon.config = _dc_replace(
            agent_worker_daemon.config,
            auth_bearer_token=system_bearer_token,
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
    app.state.action_governance_store = active_action_governance_store
    app.state.cve_intel_store = active_cve_intel_store
    app.state.stage_gate_store = active_stage_gate_store
    app.state.roe_store = active_roe_store
    app.state.capability_telemetry_store = active_capability_telemetry_store
    app.state.learning_loop_store = active_learning_loop_store
    app.state.subagent_consistency_store = active_subagent_consistency_store
    app.state.spa_snapshot_store = active_spa_snapshot_store
    app.state.api_contract_store = active_api_contract_store
    app.state.proxy_session_store = active_proxy_session_store
    app.state.host_run_scheduler = active_host_scheduler
    app.state.agent_worker_daemon = agent_worker_daemon
    _mount_operator_console(app)
    # Cancelling or restoring a project: the decision is an event, and cancelling also stops
    # every conversation of that project (one reusable pause rule, not a second copy).
    register_engagement_lifecycle_routes(
        app,
        active_store=active_store,
        active_host_scheduler=active_host_scheduler,
        current_engagement_agent_runtime=partial(
            current_engagement_agent_runtime,
            active_store=active_store,
            active_model_config_store=active_model_config_store,
        ),
        runtime_session_by_id=_runtime_session_by_id,
        runtime_session_tasks=_runtime_session_tasks,
        pause_session_core=pause_session_core,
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
































































































    @app.exception_handler(ContractViolation)
    async def contract_violation_handler(_, exc: ContractViolation):  # type: ignore[no-untyped-def]
        return JSONResponse(status_code=400, content={"detail": str(exc)})




    register_settings_routes(
        app,
    )






























































































    @app.websocket("/engagements/{engagement_id}/events:ws")
    async def websocket_events(
        websocket: WebSocket,
        engagement_id: str,
        after_event_id: str | None = None,
        max_events: int = Query(default=1000, ge=1, le=5000),
        idle_timeout_seconds: float = Query(default=120.0, ge=0.0, le=300.0),
        poll_interval_seconds: float = Query(default=3.0, ge=2.0, le=15.0),
    ) -> None:
        await websocket.accept()
        if runtime.active_settings.auth_enabled:
            token = websocket.query_params.get("access_token") or ""
            try:
                current = runtime.active_auth_backend.resolve_bearer(f"Bearer {token}")
            except Exception:
                await websocket.send_json(
                    {
                        "type": "stream_error",
                        "engagement_id": engagement_id,
                        "error": "authentication required",
                    }
                )
                await websocket.close(code=4401)
                return
            if str(getattr(current, "role", "") or "") != "admin":
                try:
                    record = runtime.active_store.get_engagement(engagement_id)
                    allowed = record.owner_user_id == str(getattr(current, "user_id", "") or "")
                except Exception:
                    allowed = False
                if not allowed:
                    await websocket.send_json(
                        {
                            "type": "stream_error",
                            "engagement_id": engagement_id,
                            "error": "engagement not found",
                        }
                    )
                    await websocket.close(code=4403)
                    return
        try:
            runtime.active_store.get_engagement(engagement_id)
        except Exception as exc:  # noqa: BLE001 - websocket clients need structured close feedback.
            await websocket.send_json(
                {
                    "type": "stream_error",
                    "engagement_id": engagement_id,
                    "error": str(exc),
                }
            )
            await websocket.close(code=4404)
            return

        cursor = after_event_id
        sent_count = 0
        idle_deadline = time.monotonic() + idle_timeout_seconds
        cursor_reset_reported = False
        await websocket.send_json(
            {
                "type": "stream_opened",
                "engagement_id": engagement_id,
                "cursor": cursor,
                "transport": "websocket",
            }
        )
        try:
            while sent_count < max_events:
                all_events = runtime.active_store.list_events(engagement_id)
                selected_events, cursor_found, has_more, truncated = _select_events_after_cursor(
                    all_events,
                    after_event_id=cursor,
                    limit=max_events - sent_count,
                )
                if cursor and not cursor_found and not cursor_reset_reported:
                    cursor_reset_reported = True
                    await websocket.send_json(
                        {
                            "type": "cursor_reset",
                            "engagement_id": engagement_id,
                            "requested_cursor": cursor,
                            "recovered_event_count": len(selected_events),
                            "total_event_count": len(all_events),
                            "truncated": truncated,
                        }
                    )
                if selected_events:
                    for event in selected_events:
                        cursor = event.event_id
                        sent_count += 1
                        await websocket.send_json(
                            {
                                "type": "agent_event",
                                "engagement_id": engagement_id,
                                "cursor": cursor,
                                "event": event.model_dump(mode="json"),
                                "sent_count": sent_count,
                                "has_more": has_more,
                            }
                        )
                    idle_deadline = time.monotonic() + idle_timeout_seconds
                    if sent_count >= max_events:
                        break
                    continue
                if idle_timeout_seconds <= 0 or time.monotonic() >= idle_deadline:
                    break
                await websocket.send_json(
                    {
                        "type": "heartbeat",
                        "engagement_id": engagement_id,
                        "cursor": cursor,
                        "total_event_count": len(all_events),
                        "sent_count": sent_count,
                    }
                )
                await asyncio.sleep(poll_interval_seconds)
            await websocket.send_json(
                {
                    "type": "stream_closed",
                    "engagement_id": engagement_id,
                    "cursor": cursor,
                    "sent_count": sent_count,
                    "reason": "max_events" if sent_count >= max_events else "idle_timeout",
                }
            )
            await websocket.close()
        except WebSocketDisconnect:
            return











































































































































































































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
    active_worker_registry = WorkerRegistry()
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
        ("worker_registry", active_worker_registry),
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
    runtime.active_host_executor = active_host_executor
    runtime.active_host_scheduler = active_host_scheduler
    runtime.execution_core_registry = execution_core_registry
    runtime.active_auth_backend = active_auth_backend
    runtime.active_hook_registry = active_hook_registry
    runtime.active_notification_outbox = active_notification_outbox
    runtime.active_notification_registry = active_notification_registry
    runtime.agent_worker_daemon = agent_worker_daemon
    runtime.interaction_server = interaction_server
    runtime.ldap_interaction_server = ldap_interaction_server
    runtime.dns_interaction_server = dns_interaction_server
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
    runtime.report_engagement_agent_runtime_worker_result = report_engagement_agent_runtime_worker_result
    runtime.prepare_host_runs = prepare_host_runs







    register_hooks_routes(
        app,
        _require_admin=_require_admin,
        active_hook_registry=active_hook_registry,
    )

    register_schedules_routes(
        app,
        _audit_governance=_audit_governance,
        _require_admin=_require_admin,
        active_schedule_registry=active_schedule_registry,
        active_store=active_store,
        create_engagement_agent_runtime_task=create_engagement_agent_runtime_task,
    )





    register_notifications_routes(
        app,
        _require_admin=_require_admin,
        active_notification_outbox=active_notification_outbox,
        active_notification_registry=active_notification_registry,
    )

    register_secrets_routes(
        app,
        active_secret_store=active_secret_store,
        active_settings=active_settings,
        _require_admin=_require_admin,
        _audit_governance=_audit_governance,
    )
    # Startup key-chain repair: MCP credentials saved before the encrypted
    # store mirrored them into the launcher's dotenv are synced here, so a key
    # that was "configured in the console but never used" starts working
    # without being re-entered.  Best-effort: a failure must not block startup.
    try:
        mirror_secret_store(active_secret_store)
    except Exception as exc:  # noqa: BLE001 - startup must not depend on secrets
        print(f"[mcp-secrets] startup mirror skipped: {type(exc).__name__}: {exc}", flush=True)













    @app.middleware("http")
    async def _governance_auth_middleware(request: Any, call_next: Any) -> Any:
        bind_host = str(getattr(runtime.active_settings, "host", "") or "")
        require = auth_required() or (bind_host and not is_loopback_host(bind_host))
        if require:
            if not auth_token():
                return JSONResponse(
                    status_code=503,
                    content={"detail": "authentication_required_but_token_missing"},
                )
            ok, reason = authenticate(request)
            if not ok:
                return JSONResponse(status_code=401, content={"detail": reason})
            if not origin_allowed(request):
                return JSONResponse(status_code=403, content={"detail": "origin_not_allowed"})
            if auth_role() == "viewer" and request.method not in {"GET", "HEAD", "OPTIONS"}:
                return JSONResponse(status_code=403, content={"detail": "viewer_role_read_only"})
        return await call_next(request)

    @app.put(
        "/engagements/{engagement_id}/skills:selection",
        response_model=EngagementSkillSelectionResponse,
    )
    def update_engagement_skill_selection(
        engagement_id: str,
        request: EngagementSkillSelectionRequest,
    ) -> EngagementSkillSelectionResponse:
        runtime.active_store.get_engagement(engagement_id)
        mission_id = request.mission_id or stage1_mission_id(engagement_id)
        conversation_id = request.conversation_id or runtime_conversation_id(engagement_id, "supervisor")
        approved_names = {skill.name for skill in runtime.active_skill_registry.list_skills()}
        selected = tuple(dict.fromkeys(ref.strip() for ref in request.skill_refs if ref.strip()))
        unknown = tuple(ref for ref in selected if ref not in approved_names)
        if unknown:
            raise ContractViolation(
                "Only approved Skills can be attached to an engagement: " + ", ".join(unknown)
            )
        projection = current_mission_projection(engagement_id, runtime=runtime)
        mission = next((item for item in projection.missions if item.mission_id == mission_id), None)
        if mission is None and mission_id != stage1_mission_id(engagement_id):
            raise ContractViolation(f"unknown Mission {mission_id} for engagement {engagement_id}")
        if mission is not None:
            conversation_id = _mission_conversation_id(
                mission=mission,
                projection=projection,
                requested_conversation_id=conversation_id,
            )
            graph_run_id = _mission_conversation_graph_run_id(
                mission=mission,
                projection=projection,
                conversation_id=conversation_id,
            )
        else:
            # Direct-Host or legacy Engagements may not carry a Stage-1
            # Mission.  Selecting equipment for their default context must
            # still be possible; the event itself is the durable attachment
            # until such a Mission is projected.
            conversation_id = request.conversation_id or runtime_conversation_id(
                engagement_id, "supervisor"
            )
            graph_run_id = graph_run_id_for(conversation_id, "")
        event = emit_control_plane_event(runtime.active_store,
            engagement_id,
            event_type="agent_context.skills_selected",
            actor=request.actor_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            payload={
                "schema_version": "netsec.mission_skill_selection/1",
                "mission_id": mission_id,
                "conversation_id": conversation_id,
                "skill_refs": list(selected),
                "loaded_skill_refs": list(selected),
                "reason": request.reason,
            },
        )
        return EngagementSkillSelectionResponse(
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            skill_refs=selected,
            event=event,
        )

    register_missions_routes(
        app,
        _create_persisted_report_draft=partial(_create_persisted_report_draft, active_model_config_store=active_model_config_store, active_settings=active_settings, active_store=active_store),
        _load_mission_report_scopes=_load_mission_report_scopes,
        _report_lifecycle_projection=_report_lifecycle_projection,
        _resolve_report_view=partial(_resolve_report_view, active_store=active_store),
        _tenant_owner_from_request=partial(_tenant_owner_from_request, active_auth_backend=active_auth_backend, active_settings=active_settings),
        _visible_mission_list=partial(_visible_mission_list, runtime=runtime),
        active_knowledge_registry=active_knowledge_registry,
        active_store=active_store,
        current_mission_projection=partial(current_mission_projection, runtime=runtime),
        current_mission_report=partial(current_mission_report, runtime=runtime),
        locate_mission=partial(locate_mission, runtime=runtime),
        missions_view_cache=missions_view_cache,
        update_engagement_skill_selection=update_engagement_skill_selection,
    )

    register_skills_routes(
        app,
        _distill_skill_draft_from_web_assessment=partial(_distill_skill_draft_from_web_assessment, runtime=runtime),
        _ensure_skill_publication_action_request=partial(_ensure_skill_publication_action_request, runtime=runtime),
        active_model_config_store=active_model_config_store,
        active_skill_draft_store=active_skill_draft_store,
        active_skill_learning_store=active_skill_learning_store,
        active_skill_lifecycle_store=active_skill_lifecycle_store,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        current_mission_projection=partial(current_mission_projection, runtime=runtime),
        decide_action_request=decide_action_request,
    )
    register_conversations_routes(
        app,
        active_store=active_store,
        conversations_view_cache=conversations_view_cache,
        current_mission_projection=partial(current_mission_projection, runtime=runtime),
        current_mission_projection_with_events=partial(
            current_mission_projection_with_events,
            active_model_config_store=active_model_config_store,
            active_store=active_store,
            conversations_view_cache=conversations_view_cache,
            missions_view_cache=missions_view_cache,
            engagements_view_cache=engagements_view_cache,
            daemon_engagements_view_cache=daemon_engagements_view_cache,
        ),
        fork_engagement_agent_runtime_session=fork_engagement_agent_runtime_session,
        locate_conversation=partial(locate_conversation, runtime=runtime),
        missions_view_cache=missions_view_cache,
    )

    register_runtime_config_routes(
        app,
        _snapshot_config_before_change=partial(_snapshot_config_before_change, active_config_snapshot_store=active_config_snapshot_store),
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_settings=active_settings,
        active_system_config_store=active_system_config_store,
        runtime_config_snapshot=partial(runtime_config_snapshot, active_embedding_secret_fingerprint=active_embedding_secret_fingerprint, active_knowledge_document_service=active_knowledge_document_service, active_knowledge_embedding_provider=active_knowledge_embedding_provider, active_knowledge_graph_secret_fingerprint=active_knowledge_graph_secret_fingerprint, active_knowledge_reranker=active_knowledge_reranker, active_knowledge_sql_store=active_knowledge_sql_store, active_object_storage_access_key_fingerprint=active_object_storage_access_key_fingerprint, active_object_storage_secret_key_fingerprint=active_object_storage_secret_key_fingerprint, active_reranker_secret_fingerprint=active_reranker_secret_fingerprint, active_search_index_secret_fingerprint=active_search_index_secret_fingerprint, active_settings=active_settings, active_store=active_store, active_system_config_store=active_system_config_store, active_system_environment=active_system_environment),
    )
    register_system_routes(
        app,
        _agent_worker_status_snapshot=partial(_agent_worker_status_snapshot, active_model_config_store=active_model_config_store, active_settings=active_settings, agent_worker_daemon=agent_worker_daemon),
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_model_config_store=active_model_config_store,
        active_settings=active_settings,
        active_skill_draft_store=active_skill_draft_store,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        runtime=runtime,
        runtime_config_snapshot=partial(runtime_config_snapshot, active_embedding_secret_fingerprint=active_embedding_secret_fingerprint, active_knowledge_document_service=active_knowledge_document_service, active_knowledge_embedding_provider=active_knowledge_embedding_provider, active_knowledge_graph_secret_fingerprint=active_knowledge_graph_secret_fingerprint, active_knowledge_reranker=active_knowledge_reranker, active_knowledge_sql_store=active_knowledge_sql_store, active_object_storage_access_key_fingerprint=active_object_storage_access_key_fingerprint, active_object_storage_secret_key_fingerprint=active_object_storage_secret_key_fingerprint, active_reranker_secret_fingerprint=active_reranker_secret_fingerprint, active_search_index_secret_fingerprint=active_search_index_secret_fingerprint, active_settings=active_settings, active_store=active_store, active_system_config_store=active_system_config_store, active_system_environment=active_system_environment),
    )
    register_knowledge_routes(
        app,
        _tenant_owner_from_request=partial(_tenant_owner_from_request, active_auth_backend=active_auth_backend, active_settings=active_settings),
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_document_service=active_knowledge_document_service,
        active_knowledge_online_search_gateway=active_knowledge_online_search_gateway,
        active_knowledge_refresh_service=active_knowledge_refresh_service,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_store=active_store,
        active_agent_runtime_config_store=active_agent_runtime_config_store,
        knowledge_maintenance_daemon=knowledge_maintenance_daemon,
        knowledge_reindex_pending=knowledge_reindex_pending,
        knowledge_catalog_view_cache=knowledge_catalog_view_cache,
    )

    def _sync_agent_worker_model_budgets(status: Any) -> None:
        from .route_model_provider import apply_model_budgets_to_daemon

        apply_model_budgets_to_daemon(agent_worker_daemon, status)

    register_model_provider_routes(
        app,
        _resolve_model_owner=partial(_resolve_model_owner, active_auth_backend=active_auth_backend, active_settings=active_settings),
        _snapshot_config_before_change=partial(_snapshot_config_before_change, active_config_snapshot_store=active_config_snapshot_store),
        active_model_config_store=active_model_config_store,
        _on_model_provider_changed=_sync_agent_worker_model_budgets,
    )

    register_reports_routes(
        app,
        _create_persisted_report_draft=partial(_create_persisted_report_draft, active_model_config_store=active_model_config_store, active_settings=active_settings, active_store=active_store),
        _report_lifecycle_projection=_report_lifecycle_projection,
        _report_snapshot_by_id=_report_snapshot_by_id,
        _transition_persisted_report=partial(_transition_persisted_report, active_settings=active_settings, active_store=active_store),
        active_store=active_store,
        current_engagement_report=partial(current_engagement_report, runtime=runtime),
        current_mission_report=partial(current_mission_report, runtime=runtime),
        conversations_view_cache=conversations_view_cache,
    )

    register_mcp_connectors_routes(
        app,
        _snapshot_config_before_change=partial(_snapshot_config_before_change, active_config_snapshot_store=active_config_snapshot_store),
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_mcp_connector_prober=active_mcp_connector_prober,
        active_mcp_connector_store=active_mcp_connector_store,
        active_mcp_external_tool_caller=active_mcp_external_tool_caller,
        active_mcp_resource_caller=active_mcp_resource_caller,
        active_model_config_store=active_model_config_store,
        active_settings=active_settings,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
    )

    register_cve_intel_routes(
        app,
        _require_admin=_require_admin,
        active_cve_intel_store=active_cve_intel_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_settings=active_settings,
        active_store=active_store,
    )

    register_evidence_learning_routes(
        app,
        _require_admin=_require_admin,
        active_store=active_store,
    )

    register_probe_specs_routes(
        app,
        _require_admin=_require_admin,
    )

    register_payloads_learned_routes(
        app,
        _require_admin=_require_admin,
    )
    register_agent_framework_routes(
        app,
        _execute_engagement_agent_graph=partial(_execute_engagement_agent_graph, runtime=runtime),
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_settings=active_settings,
        active_store=active_store,
        model_routing_enabled=bool(getattr(getattr(getattr(runtime, "active_app_config", None), "run", None), "model_routing", False)),
    )

    register_runtime_v3_routes(
        app,
        database_path=active_settings.runtime_v3_database_path,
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
        create_engagement_agent_runtime_task=create_engagement_agent_runtime_task,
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

    register_workers_routes(
        app,
        active_worker_registry=active_worker_registry,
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
    register_engagement_agent_runtime_routes(
        app,
        _MODEL_STREAM_ENTRY_LIMIT=_MODEL_STREAM_ENTRY_LIMIT,
        _MODEL_STREAM_KEY_LIMIT=_MODEL_STREAM_KEY_LIMIT,
        _WorkerPoolPreflightInProcessClient=_WorkerPoolPreflightInProcessClient,
        _agent_tool_loop_turn_records=_agent_tool_loop_turn_records,
        _agent_worker_status_snapshot=partial(_agent_worker_status_snapshot, active_model_config_store=active_model_config_store, active_settings=active_settings, agent_worker_daemon=agent_worker_daemon),
        _apply_operator_intake_amendment=partial(_apply_operator_intake_amendment, runtime=runtime),
        _apply_session_worker_pool_control=partial(_apply_session_worker_pool_control, active_model_config_store=active_model_config_store, active_store=active_store),
        _bootstrap_passive_discovery=partial(_bootstrap_passive_discovery, runtime=runtime),
        _bootstrap_web_surface_probe=partial(_bootstrap_web_surface_probe, runtime=runtime),
        _build_runtime_task_agent_context=partial(_build_runtime_task_agent_context, runtime=runtime),
        _cached_runtime_task_agent_execution_envelope=partial(_cached_runtime_task_agent_execution_envelope, runtime=runtime),
        _compact_mapping_for_event=_compact_mapping_for_event,
        _compact_tool_loop_message=_compact_tool_loop_message,
        _dispatch_governance=partial(_dispatch_governance, active_hook_registry=active_hook_registry, active_notification_outbox=active_notification_outbox, active_notification_registry=active_notification_registry, active_store=active_store),
        _dispatch_host_handoff_worker=partial(_dispatch_host_handoff_worker, runtime=runtime),
        _dispatch_single_runtime_task=partial(_dispatch_single_runtime_task, runtime=runtime),
        _engagement_uncached_remaining=_engagement_uncached_remaining,
        _target_tool_loop_worker_report_projection=_target_tool_loop_worker_report_projection,
        _maybe_run_auto_retention=partial(_maybe_run_auto_retention, active_store=active_store, _retention_state=_retention_state),
        _model_stream_tail=partial(_model_stream_tail, model_stream_lock=model_stream_lock, model_stream_store=model_stream_store),
        _process_skill_intelligence_report=partial(_process_skill_intelligence_report, runtime=runtime),
        _process_web_agent_report=partial(_process_web_agent_report, active_knowledge_graph_replica=active_knowledge_graph_replica, active_store=active_store, _asset_graph_sync_cooldown=_asset_graph_sync_cooldown),
        _push_runtime_entity_graph_candidates=partial(_push_runtime_entity_graph_candidates, active_knowledge_sql_store=active_knowledge_sql_store),
        _release_gate_blocked_tasks=partial(_release_gate_blocked_tasks, active_model_config_store=active_model_config_store, active_store=active_store),
        _runtime_entities_from_report_metadata=_runtime_entities_from_report_metadata,
        _runtime_reap_expired_leases_if_enabled=partial(_runtime_reap_expired_leases_if_enabled, active_model_config_store=active_model_config_store, active_store=active_store),
        _runtime_session_by_id=_runtime_session_by_id,
        _runtime_session_cockpit_response=partial(_runtime_session_cockpit_response, runtime=runtime),
        _runtime_session_fork_source_task=_runtime_session_fork_source_task,
        _runtime_session_tasks=_runtime_session_tasks,
        _runtime_task_agent_execution_envelope=partial(_runtime_task_agent_execution_envelope, runtime=runtime),
        _runtime_task_by_id=partial(_runtime_task_by_id, active_model_config_store=active_model_config_store, active_store=active_store),
        _runtime_task_light_by_id=partial(_runtime_task_light_by_id, active_model_config_store=active_model_config_store, active_store=active_store, _runtime_task_light_cache=_runtime_task_light_cache),
        _runtime_worker_pool_status=partial(_runtime_worker_pool_status, active_model_config_store=active_model_config_store, active_store=active_store),
        _sync_subagent_graph_status_from_task=partial(_sync_subagent_graph_status_from_task, active_model_config_store=active_model_config_store, active_store=active_store),
        _validate_worker_lease=_validate_worker_lease,
        _validate_worker_report_lease=_validate_worker_report_lease,
        active_canary_store=active_canary_store,
        active_capability_telemetry_store=active_capability_telemetry_store,
        active_channel_journal_store=active_channel_journal_store,
        active_settings=active_settings,
        active_skill_learning_store=active_skill_learning_store,
        active_store=active_store,
        current_engagement_agent_runtime=partial(current_engagement_agent_runtime, active_model_config_store=active_model_config_store, active_store=active_store),
        current_mission_projection=partial(current_mission_projection, runtime=runtime),
        dispatch_engagement_agent_runtime_loop=dispatch_engagement_agent_runtime_loop,
        dispatch_engagement_agent_runtime_tasks=dispatch_engagement_agent_runtime_tasks,
        execution_core_registry=execution_core_registry,
        http_exchange_store=http_exchange_store,
        model_stream_lock=model_stream_lock,
        model_stream_store=model_stream_store,
        report_engagement_agent_runtime_worker_result=report_engagement_agent_runtime_worker_result,
        schedule_control_plane_worker_after_graph=partial(
            _schedule_control_plane_worker_after_graph,
            runtime=runtime,
        ),
        tick_engagement_agent_runtime_scheduler=tick_engagement_agent_runtime_scheduler,
        tool_gate_consume_lock=tool_gate_consume_lock,
    )
    register_engagement_host_routes(
        app,
        _cancel_host_runtime_tasks=partial(_cancel_host_runtime_tasks, active_model_config_store=active_model_config_store, active_store=active_store),
        _enqueue_report_writer=partial(_enqueue_report_writer, runtime=runtime),
        _ensure_host_mission_control_records=partial(_ensure_host_mission_control_records, active_store=active_store),
        _inherit_host_mission_context=_inherit_host_mission_context,
        _initialize_prepared_host_graph=partial(_initialize_prepared_host_graph, runtime=runtime),
        active_host_scheduler=active_host_scheduler,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_model_config_store=active_model_config_store,
        active_settings=active_settings,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        conversations_view_cache=conversations_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
        engagements_view_cache=engagements_view_cache,
        execution_core_registry=execution_core_registry,
        missions_view_cache=missions_view_cache,
        store=store,
    )

    register_engagement_agent_graph_routes(
        app,
        _agent_inbox_text=_agent_inbox_text,
        _deliver_agent_inbox=partial(_deliver_agent_inbox, active_model_config_store=active_model_config_store, active_store=active_store),
        _task_conversation_id_for_agent=partial(_task_conversation_id_for_agent, active_model_config_store=active_model_config_store, active_store=active_store),
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        active_subagent_profile_config_store=active_subagent_profile_config_store,
        current_engagement_agent_runtime=partial(current_engagement_agent_runtime, active_model_config_store=active_model_config_store, active_store=active_store),
    )

    register_engagement_agent_actions_routes(
        app,
        _distill_skill_draft_from_web_assessment=partial(_distill_skill_draft_from_web_assessment, runtime=runtime),
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_model_config_store=active_model_config_store,
        active_settings=active_settings,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        current_engagement_agent_runtime=partial(current_engagement_agent_runtime, active_model_config_store=active_model_config_store, active_store=active_store),
    )

    register_engagement_attack_chain_routes(
        app,
        active_host_scheduler=active_host_scheduler,
        active_store=active_store,
    )

    register_engagement_web_traffic_routes(
        app,
        active_browser_session_store=active_browser_session_store,
        active_channel_journal_store=active_channel_journal_store,
        active_store=active_store,
        active_web_traffic_store=active_web_traffic_store,
        http_exchange_store=http_exchange_store,
    )

    register_engagement_conversation_memory_routes(
        app,
        _memory_item_or_raise=partial(_memory_item_or_raise, active_knowledge_embedding_provider=active_knowledge_embedding_provider, active_store=active_store),
        active_store=active_store,
        current_engagement_conversation_memory=partial(current_engagement_conversation_memory, active_knowledge_embedding_provider=active_knowledge_embedding_provider, active_store=active_store),
    )
    register_engagement_poc_routes(
        app,
        active_canary_store=active_canary_store,
        active_poc_store=active_poc_store,
        active_store=active_store,
    )

    register_engagement_browser_session_routes(
        app,
        active_browser_session_store=active_browser_session_store,
        active_store=active_store,
    )

    register_engagement_action_routes(
        app,
        active_action_governance_store=active_action_governance_store,
        active_store=active_store,
    )

    register_engagement_learning_routes(
        app,
        _distill_skill_draft_from_web_assessment=partial(_distill_skill_draft_from_web_assessment, runtime=runtime),
        _regenerate_learning_recommendations=partial(_regenerate_learning_recommendations, active_channel_journal_store=active_channel_journal_store, active_learning_loop_store=active_learning_loop_store, active_store=active_store),
        active_learning_loop_store=active_learning_loop_store,
        active_store=active_store,
    )

    register_engagement_test_identity_routes(
        app,
        active_store=active_store,
        active_test_identity_store=active_test_identity_store,
    )

    register_engagement_roe_routes(
        app,
        active_roe_store=active_roe_store,
        active_store=active_store,
    )

    register_engagement_spa_snapshot_routes(
        app,
        active_spa_snapshot_store=active_spa_snapshot_store,
        active_store=active_store,
    )

    register_engagement_api_contract_routes(
        app,
        active_api_contract_store=active_api_contract_store,
        active_channel_journal_store=active_channel_journal_store,
        active_store=active_store,
    )

    register_engagement_stage1_routes(
        app,
        active_store=active_store,
    )

    register_engagement_agent_context_routes(
        app,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_model_config_store=active_model_config_store,
        active_settings=active_settings,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
    )

    register_engagement_channel_journal_routes(
        app,
        _regenerate_learning_recommendations=partial(_regenerate_learning_recommendations, active_channel_journal_store=active_channel_journal_store, active_learning_loop_store=active_learning_loop_store, active_store=active_store),
        active_channel_journal_store=active_channel_journal_store,
        active_store=active_store,
    )

    register_engagement_canary_routes(
        app,
        active_canary_store=active_canary_store,
        active_store=active_store,
    )

    register_engagement_stage_gate_routes(
        app,
        active_capability_telemetry_store=active_capability_telemetry_store,
        active_stage_gate_store=active_stage_gate_store,
        active_store=active_store,
    )
    register_engagement_asset_routes(
        app,
        active_knowledge_graph_replica=active_knowledge_graph_replica,
        active_store=active_store,
    )

    register_engagement_report_routes(
        app,
        _build_evidence_material_index=_build_evidence_material_index,
        _resolve_report_view=partial(_resolve_report_view, active_store=active_store),
        active_model_config_store=active_model_config_store,
        active_store=active_store,
        current_engagement_readiness=partial(current_engagement_readiness, active_knowledge_catalog_store=active_knowledge_catalog_store, active_knowledge_sql_store=active_knowledge_sql_store, active_mcp_connector_store=active_mcp_connector_store, active_model_config_store=active_model_config_store, active_settings=active_settings, active_skill_draft_store=active_skill_draft_store, active_skill_registry=active_skill_registry, active_store=active_store),
        current_engagement_report=partial(current_engagement_report, runtime=runtime),
    )

    register_engagement_zap_proxy_routes(
        app,
        _zap_client=partial(_zap_client, active_settings=active_settings),
        active_channel_journal_store=active_channel_journal_store,
        active_proxy_session_store=active_proxy_session_store,
        active_store=active_store,
        http_exchange_store=http_exchange_store,
    )

    register_engagement_misc_routes(
        app,
        JSONResponse=JSONResponse,
        _auto_cve_enrich_web_assessment=partial(_auto_cve_enrich_web_assessment, active_mcp_connector_store=active_mcp_connector_store, active_settings=active_settings, active_store=active_store, _cve_enrichment_inflight=_cve_enrichment_inflight),
        _continue_engagement_graph=partial(_continue_engagement_graph, runtime=runtime),
        _continue_graph_after_passive_discovery=partial(_continue_graph_after_passive_discovery, runtime=runtime),
        _distill_skill_draft_from_web_assessment=partial(_distill_skill_draft_from_web_assessment, runtime=runtime),
        _enqueue_report_writer=partial(_enqueue_report_writer, runtime=runtime),
        _run_report_writer=partial(_run_report_writer, runtime=runtime),
        _seed_one_click_root_urls=partial(_seed_one_click_root_urls, runtime=runtime),
        _tenant_owner_from_request=partial(_tenant_owner_from_request, active_auth_backend=active_auth_backend, active_settings=active_settings),
        _try_sync_asset_graph_neo4j=partial(_try_sync_asset_graph_neo4j, active_knowledge_graph_replica=active_knowledge_graph_replica, active_store=active_store, _asset_graph_sync_cooldown=_asset_graph_sync_cooldown),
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
        current_engagement_agent_runtime=partial(current_engagement_agent_runtime, active_model_config_store=active_model_config_store, active_store=active_store),
        current_mission_projection=partial(current_mission_projection, runtime=runtime),
        engagements_view_cache=engagements_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
        http_exchange_store=http_exchange_store,
        missions_view_cache=missions_view_cache,
        report_writer_single_flight=report_writer_single_flight,
        report_writer_single_flight_guard=report_writer_single_flight_guard,
        route_callbacks=runtime.route_callbacks,
        spans_view_cache=spans_view_cache,
    )
    register_platform_routes(
        app,
        _agent_worker_status_snapshot=partial(_agent_worker_status_snapshot, active_model_config_store=active_model_config_store, active_settings=active_settings, agent_worker_daemon=agent_worker_daemon),
        _apply_operator_intake_amendment=partial(_apply_operator_intake_amendment, runtime=runtime),
        _audit_governance=_audit_governance,
        _cancel_host_runtime_tasks=partial(_cancel_host_runtime_tasks, active_model_config_store=active_model_config_store, active_store=active_store),
        _complete_host_runtime_start_coordination_tasks=partial(_complete_host_runtime_start_coordination_tasks, active_model_config_store=active_model_config_store, active_store=active_store),
        _execute_engagement_agent_graph=partial(_execute_engagement_agent_graph, runtime=runtime),
        _require_admin=_require_admin,
        _tenant_owner_from_request=partial(_tenant_owner_from_request, active_auth_backend=active_auth_backend, active_settings=active_settings),
        active_config_snapshot_store=active_config_snapshot_store,
        active_host_scheduler=active_host_scheduler,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_mcp_connector_store=active_mcp_connector_store,
        active_model_config_store=active_model_config_store,
        active_settings=active_settings,
        active_skill_draft_store=active_skill_draft_store,
        active_skill_registry=active_skill_registry,
        active_store=active_store,
        cached_operator_intake_plan=partial(cached_operator_intake_plan, operator_intake_plan_cache=operator_intake_plan_cache, operator_intake_plan_cache_lock=operator_intake_plan_cache_lock),
        current_engagement_agent_runtime=partial(current_engagement_agent_runtime, active_model_config_store=active_model_config_store, active_store=active_store),
        current_mission_projection=partial(current_mission_projection, runtime=runtime),
        dns_interaction_server=dns_interaction_server,
        interaction_server=interaction_server,
        interaction_store=interaction_store,
        ldap_interaction_server=ldap_interaction_server,
        materialize_engagement_agent_runtime_plan=materialize_engagement_agent_runtime_plan,
        model_stream_lock=model_stream_lock,
        model_stream_store=model_stream_store,
        prepare_host_runs=prepare_host_runs,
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
