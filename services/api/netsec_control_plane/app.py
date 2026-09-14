from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any, Iterable, Literal, Mapping, Sequence
from urllib.parse import parse_qs, quote, unquote, urlparse
from uuid import uuid4
from types import SimpleNamespace
from functools import partial

import anyio

from fastapi import Body, FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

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
    AgentNodeExecutionEnvelope,
    AgentGraphSpec,
    HostPentestStageState,
    build_host_pentest_graph_spec,
    build_host_node_execution_envelope,
    build_host_node_observation_feedback,
    build_runtime_task_execution_envelope,
    build_runtime_service_call,
    build_runtime_service_result,
    compact_agent_execution_envelope,
    compact_runtime_service_call,
    compact_runtime_service_result,
    compile_host_pentest_langgraph,
    detect_agent_framework_stack,
    durable_checkpointer,
    host_stage_state_to_langgraph_state,
)
from netsec_agent_framework.langgraph_backend import AgentFrameworkDependencyError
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
    asm_run_agent_task_id,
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
    task_from_create_request,
    task_with_release,
    sweep_expired_task_leases,
)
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
from .conversation_memory import (
    ConversationMemoryQuery,
    ConversationMemorySnapshot,
    build_conversation_memory_snapshot,
)
from .context_planner import _required_tool_ids
from .host_phase import project_host_run_phase, settle_host_phase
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
    sync_host_run_evidence,
)
from .host_scheduler import GraphHostRunExecutor, HostRunExecutor, HostRunScheduler
from .localization import ResponseLanguage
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
    build_mission_control_projection,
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
    OperatorIntakeRequest,
)
from .operator_intake import plan_operator_intake_amendment
from .operator_intake import _initial_discoveries
from .readiness import ReadinessResponse, build_readiness_summary
from .recovery import build_host_run_recovery_response
from .report_lifecycle import (
    REPORT_LIFECYCLE_EVENT_TYPES,
    ReportLifecycleListResponse,
    lifecycle_event_type,
    lifecycle_report_payload,
    project_report_lifecycle,
    report_document_id,
    report_revision_id,
)
from .evidence_learning import (
    suggested_learning_summary,
)
from .reporting import (
    EngagementReportResponse,
    apply_report_narrative,
    build_deterministic_narrative,
    build_engagement_report,
    build_report_writer_workspace_context,
    create_report_draft,
    report_lifecycle_revision,
    transition_report,
)
from .report_export import findings_csv
from .runtime_status import control_plane_contract, database_runtime_status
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
from .action_governance import (
    ActionGovernanceStore,
)
from .gate_policy import (
    GatePolicy,
    RiskPolicy,
    decide_host_high_risk_gate,
)
from .subagent_parallel import FANOUT_VALIDATION_NODES, SubagentFanoutPolicy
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
    _approved_host_gate_ids_from_action_request,
    _asset_graph_sync_payload,
    _bootstrap_disabled_for_tests,
    _build_agent_context_response,
    _build_agent_safety_policy,
    _build_flow_state,
    _build_knowledge_langchain_chat_model,
    _build_llm_graph_router_from_model_config,
    _build_llm_intake_router_from_model_config,
    _build_stage2_handoffs,
    _collect_runtime_dispatch_jobs,
    _collect_tool_result_envelopes,
    _collect_worker_pool_runners,
    _compact_event_text,
    _dedupe_asset_relations,
    _dedupe_host_stage_evidence_judgements,
    _dedupe_preserve_order,
    _derive_asset_web_coverage,
    _derive_host_command_primitive_refs,
    _derive_host_hypothesis_refs,
    _derive_host_l4_control_refs,
    _derive_host_l5_impact_refs,
    _derive_host_poc_strategy_refs,
    _derive_host_work_order_refs,
    _derive_l3_candidate_refs,
    _derive_poc_and_deep_refs_from_signals,
    _derive_signal_proof_refs,
    _derive_web_access_refs_from_tool_evidence,
    _derive_web_existence_refs_from_tool_evidence,
    _dicts_from_any,
    _distill_evidence_learned_pass,
    _downgrade_action_parts,
    _engagement_claim_lock,
    _engagement_skill_selection,
    _first_langgraph_interrupt_payload,
    _host_agent_context_file_fingerprint,
    _host_interrupt_action_request,
    _host_run_capability_probe_pass,
    _host_run_context_fingerprint,
    _host_runs_signature,
    _host_stage_accepted_evidence_judgement_refs,
    _host_stage_attack_channels,
    _host_stage_autonomy_mode,
    _host_stage_blockers,
    _host_stage_checkpoint_refs,
    _host_stage_command_primitive_refs,
    _host_stage_context_payload,
    _host_stage_evidence_judge_feedback,
    _host_stage_evidence_refs,
    _host_stage_failure_attribution_refs,
    _host_stage_finding_token,
    _host_stage_hypothesis_refs,
    _host_stage_interrupt_spec,
    _host_stage_knowledge_refs,
    _host_stage_l3_candidate_refs,
    _host_stage_latest_node_execution,
    _host_stage_next_action,
    _host_stage_node_dependencies,
    _host_stage_node_next_action,
    _host_stage_node_objective,
    _host_stage_node_priority,
    _host_stage_node_task_status,
    _host_stage_node_waits_for_runtime_start,
    _host_stage_pending_gates,
    _host_stage_phase,
    _host_stage_refs_from_events,
    _host_stage_repair_actions,
    _host_stage_requires_explicit_runtime_start,
    _host_stage_resume_plan_refs,
    _host_stage_run_agent_blockers,
    _host_stage_run_agent_task_status,
    _host_stage_selected_resume_checkpoint,
    _host_stage_service_refs,
    _host_stage_skill_refs,
    _host_stage_loaded_skill_names,
    _host_stage_status,
    _host_stage_target_label,
    _host_stage_tool_loop_summary,
    _host_stage_tool_result_resource_refs,
    _host_stage_workbench_exploit_channels,
    _l3_ref_to_attack_channel,
    _langgraph_checkpoint_uri,
    _latest_event_of_type,
    _latest_event_of_types,
    _latest_intake_is_direct_host,
    _latest_operator_intake_event,
    _latest_pending_host_action_request,
    _load_report_language,
    _merge_agent_web_surfaces,
    _merge_contract_rows,
    _mission_conversation_graph_run_id,
    _mission_conversation_id,
    _mission_knowledge_selection,
    _mission_projection_cache_lock,
    _mount_operator_console,
    _normalize_evidence_judgements,
    _operator_intake_plan_from_event,
    _parse_tool_loop_message_content,
    _passive_discovery_bootstrap_lock,
    _passive_discovery_relations_from_events,
    _post_json_urllib,
    _passive_discovery_graph_continue_last,
    _probe_class_hints,
    _process_proposed_probe_spec_pass,
    _projected_runtime_explicit_tasks,
    _readiness_cache_lock,
    _record_web_surface_probe_assessment,
    _recovery_session_source_checkpoint_path,
    _require_configured_model_role,
    _require_knowledge_document_service,
    _runtime_dispatch_decision,
    _runtime_dispatch_loop_decision,
    _runtime_dispatch_worker_kinds,
    _runtime_secret_fingerprint,
    _runtime_task_knowledge_enabled,
    _select_events_after_cursor,
    _service_refs_from_tool_result_envelopes,
    _stable_host_stage_ref,
    _stable_task_id,
    _stage1_action_lineage,
    _stateful_event_signature,
    _store_runtime_projection,
    _strings_from_any,
    _successful_web_surface_asset_ids,
    _sync_host_runs_with_pool_state,
    _tool_result_envelope_summary,
    _warmup_context_caches,
    _with_validation_plans,
    _write_cve_enrichment_artifact,
    _write_host_agent_context_file,
    _write_json_file,
    _live_report_cache,
    web_probe_session_binding,
)
from .app_models import (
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
    HOST_AGENT_INTEGRATION_ENV_KEYS,
    HandoffPreviewRequest,
    HostRunPrepareResponse,
    HostStageFrameworkStateResponse,
    HostStageMaterializeResponse,
    HostStageNodeExecutionRecord,
    HostStageNodeRuntimeTaskSummary,
    HostStageRunRequest,
    HostStageRunResponse,
    PassiveDiscoveryRequest,
    SkillDraftDistillationResponse,
    WebSurfaceProbeRequest,
    _AppScopedViewCache,
)
from .app_helpers import bootstrap_host_session, select_skills_for_host_node, spawn_subagent_fanout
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
from .route_engagements_hosts import _category_fanout_profile, register_engagement_host_routes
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
                        item["evidence_refs"] = [ref for ref in refs if isinstance(ref, dict)]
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
                finding["evidence_refs"] = [ref for ref in refs if isinstance(ref, dict)]

    top_level_refs = raw_assessment.get("evidence_refs")
    if isinstance(top_level_refs, list):
        raw_assessment["evidence_refs"] = [ref for ref in top_level_refs if isinstance(ref, dict)]

    relations = raw_assessment.get("relations")
    if isinstance(relations, list):
        normalized_relations: list[dict[str, Any]] = []
        for index, relation in enumerate(relations):
            if not isinstance(relation, dict):
                continue
            if {"from", "relation", "to"} <= set(relation.keys()):
                src = str(relation.get("from") or "")
                dst = str(relation.get("to") or "")
                rel_type = str(relation.get("relation") or "")
                src_id = resolve_asset_id(src) if resolve_asset_id else ""
                dst_id = resolve_asset_id(dst) if resolve_asset_id else ""
                if not (src_id and dst_id and rel_type):
                    continue
                normalized_relations.append(
                    {
                        "relation_id": str(relation.get("relation_id") or f"rel-{index}"),
                        "from_asset_id": src_id,
                        "to_asset_id": dst_id,
                        "relation_type": rel_type,
                        "confidence": float(relation.get("confidence") or 1.0),
                        "evidence_refs": [],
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


_CVSS_REFERENCE_BY_CATEGORY: dict[str, tuple[float, str]] = {
    "command_injection": (8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    "rce": (8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    "sqli": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "file_upload": (8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    "path_traversal": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "lfi": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "xss": (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "csrf": (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"),
    "brute_force": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "default_credential": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "auth": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "weak_session": (5.3, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
    "access_control": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "info_disclosure": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "security_misconfiguration": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "csp": (4.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"),
    "captcha": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "open_redirect": (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "known_cve": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "login-interface": (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
    "content_discovery": (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}


def _cvss_reference_for_finding(category: Any, risk_level: Any) -> tuple[float, str]:
    """Return a CVSS 3.1 reference baseline (score + vector) for a finding.

    This is a *reference only*, not the final rating: the Report Writer agent
    evaluates the actual CVSS from the demonstrated impact and may adjust up or
    down (e.g. stored XSS or a real account-takeover chain should score higher).
    Unknown categories fall back to a risk-level-derived baseline.  The system
    only validates the final score range and vector shape, not this reference.
    """
    key = str(category or "").strip().lower()
    if key in _CVSS_REFERENCE_BY_CATEGORY:
        return _CVSS_REFERENCE_BY_CATEGORY[key]
    risk = str(risk_level or "").strip().lower()
    if risk in {"critical", "high"}:
        return (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
    if risk == "medium":
        return (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
    if risk == "low":
        return (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N")
    return (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")


def _risk_level_from_cvss(score: float) -> str:
    """Map a CVSS 3.1 score to the report risk band (consistent with CVSS)."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 0.1:
        return "low"
    return "info"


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
    text = str(value or "").strip()
    if not text:
        return False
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
    missions_view_cache = _AppScopedViewCache(max_age_seconds=10.0)
    engagements_view_cache = _AppScopedViewCache(
        max_age_seconds=_ENGAGEMENTS_LIST_CACHE_MAX_AGE_SECONDS
    )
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
        active_subagent_fanout_policy = SubagentFanoutPolicy.from_mapping({
            "min_channels": getattr(active_app_config.run, "subagent_fanout_min_channels", 2),
            "max_groups": getattr(active_app_config.run, "subagent_fanout_max_groups", 4),
        })
    except (FileNotFoundError, ValueError):
        active_gate_policy = GatePolicy()
        active_subagent_fanout_policy = SubagentFanoutPolicy()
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
        engagements_view_cache=engagements_view_cache,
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
        active_subagent_fanout_policy=active_subagent_fanout_policy,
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

def _live_report_cached(
    cache_key: str,
    signature: str,
    builder,
) -> EngagementReportResponse:
    now = time.monotonic()
    cached = _live_report_cache.get(cache_key)
    if cached is not None and cached[1] == signature and now - cached[0] <= 300.0:
        return cached[2]
    report = builder()
    _live_report_cache[cache_key] = (now, signature, report)
    if len(_live_report_cache) > 128:
        for key in list(_live_report_cache)[:64]:
            _live_report_cache.pop(key, None)
    return report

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
    for section_id in ("web_findings", "host_validation"):
        section = by_id.get(section_id)
        if section is None:
            continue
        for item in section.items[:6]:
            top_findings.append(
                {
                    "title": str(
                        item.get("title")
                        or item.get("summary")
                        or item.get("proof_refs")
                        or "unnamed finding"
                    )[:120],
                    "risk_level": str(item.get("risk_level") or item.get("status") or "info"),
                }
            )
    return {
        "target_label": report.mission_id or report.engagement_id,
        "confirmed_count": confirmed_count,
        "candidate_count": candidate_count,
        "highest_risk": highest_risk,
        "evidence_count": int(report.metrics.get("evidence_ref_count") or 0),
        "host_run_count": int(report.metrics.get("host_run_count") or 0),
        "completed_host_run_count": int(report.metrics.get("completed_host_run_count") or 0),
        "top_findings": tuple(top_findings),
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
        "report_writer": "报告生成",
        "report": "报告生成",
    }
    if value in mapping:
        return mapping[value]
    lowered = value.lower().replace("_", " ").replace("-", " ")
    return lowered[:1].upper() + lowered[1:] if lowered else "未知阶段"

def _workspace_state_readable(workspace: dict[str, Any], *, include_details: bool = False) -> dict[str, Any]:
    readable: dict[str, Any] = {
        "当前阶段": str(workspace.get("phase") or ""),
        "覆盖深度": str(workspace.get("coverage_depth") or ""),
        "渠道总数": int(workspace.get("channel_count") or 0),
        "终态渠道数": int(workspace.get("terminal_channel_count") or 0),
        "未裁定渠道数": int(workspace.get("candidate_channel_count") or 0),
        "证据事实数": int(workspace.get("evidence_count") or 0),
        "证据裁判投影数": int(workspace.get("evidence_judgement_count") or 0),
    }
    if include_details:
        readable["未裁定渠道"] = workspace.get("unadjudicated_channels") or []
        readable["证据事实摘要"] = workspace.get("evidence") or []
        readable["证据裁判摘要"] = workspace.get("judgement_summary") or []
    return readable

def _audit_markdown_fallback(report: EngagementReportResponse) -> str:
    """Deterministic mature audit fallback using the durable audit sections.

    The generic section dump is intentionally not used here because it
    produces raw English/execution-timeline headings when the LLM audit
    generation fails. This branch renders the same required headings as the
    audit prompt: process overview, timeline, model/cost, tool statistics,
    evidence/artifacts, Host run records, and agent/audit events.
    """
    zh = report.response_language == "zh-CN"
    labels = {
        "process_overview": "过程概述" if zh else "Process Overview",
        "timeline": "执行时间线" if zh else "Execution Timeline",
        "model_cost": "模型与成本" if zh else "Model & Cost",
        "tool_stats": "工具调用统计" if zh else "Tool Usage Statistics",
        "evidence_artifacts": "证据与产物" if zh else "Evidence & Artifacts",
        "host_runs": "Host 运行记录" if zh else "Host Run Records",
        "agent_actions": "Agent 动作与审计事件" if zh else "Agent Actions & Audit Events",
    }
    sections = {section.section_id: section for section in report.sections}
    metrics = report.metrics

    def _items(section_id: str) -> list[dict[str, Any]]:
        section = sections.get(section_id)
        return [dict(item) for item in (section.items if section else ())]

    def _table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
        if not rows:
            return ["-"]
        out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
        for row in rows:
            out.append("| " + " | ".join(str(value or "-") for value in row) + " |")
        return out

    process_stats = _items("process_stats")
    host_runs = _items("host_runs")
    tool_runtime = _items("host_tool_runtime")
    evidence_syncs = _items("host_evidence")
    agent_actions = _items("agent_actions")
    timeline = _items("process_timeline")

    total_model_calls = sum(int(item.get("model_call_count") or 0) for item in process_stats)
    total_tool_calls = sum(int(item.get("tool_call_count") or 0) for item in process_stats)
    total_tokens = sum(int(item.get("total_tokens") or 0) for item in process_stats)
    uncached_tokens = sum(int(item.get("uncached_prompt_tokens") or 0) for item in process_stats)

    overview = (
        f"本次任务共执行 {int(metrics.get('host_run_count') or 0)} 次 Host 运行，"
        f"确认发现 {int(metrics.get('host_validation_finding_count') or 0)} 条；"
        f"记录证据引用 {int(metrics.get('evidence_ref_count') or 0)} 条，"
        f"过程事件 {int(metrics.get('event_count') or 0)} 条。\n\n"
        f"模型调用约 {total_model_calls} 次，工具调用约 {total_tool_calls} 次；"
        f"token 总量约 {total_tokens}，未命中 token 约 {uncached_tokens}。"
        if zh else
        f"This engagement executed {int(metrics.get('host_run_count') or 0)} Host run(s) "
        f"with {int(metrics.get('host_validation_finding_count') or 0)} confirmed finding(s); "
        f"{int(metrics.get('evidence_ref_count') or 0)} evidence reference(s) and "
        f"{int(metrics.get('event_count') or 0)} process event(s).\n\n"
        f"About {total_model_calls} model call(s), {total_tool_calls} tool call(s), "
        f"{total_tokens} total token(s), {uncached_tokens} uncached token(s)."
    )

    timeline_rows = [
        (
            str(item.get("阶段") or ""),
            str(item.get("推进次数") or ""),
            str(item.get("状态分布") or ""),
            str(item.get("起止") or ""),
            str(item.get("耗时") or ""),
        )
        for item in timeline[:40]
    ]
    model_rows = [
        (
            str(item.get("stage") or ""),
            str(item.get("model_call_count") or 0),
            f"{int(item.get('completed_calls') or 0)}/{int(item.get('failed_calls') or 0)}",
            str(item.get("total_tokens") or 0),
            str(item.get("cached_prompt_tokens") or 0),
            str(item.get("uncached_prompt_tokens") or 0),
            str(item.get("tool_call_count") or 0),
        )
        for item in process_stats
    ]
    tool_rows: list[tuple[str, ...]] = []
    for item in tool_runtime:
        tool_rows.append((
            str(item.get("run_id") or ""),
            str(item.get("registered_native_tool_count") or 0),
            str(item.get("missing_native_tool_count") or 0),
            str(item.get("gated_native_tool_count") or 0),
            str(item.get("external_mcp_tool_count") or 0),
            "、".join(str(tool) for tool in (item.get("top_native_tools") or [])[:8]),
        ))
    evidence_rows = [
        (
            str(item.get("run_id") or ""),
            str(item.get("artifact_count") or 0),
            str(item.get("evidence_ref_count") or 0),
            str(item.get("checkpoint_count") or 0),
            "是" if item.get("snapshot_ok") else "否" if zh else "yes" if item.get("snapshot_ok") else "no",
            str(item.get("latest_recap_at") or ""),
        )
        for item in evidence_syncs
    ]
    host_rows = [
        (
            str(item.get("run_id") or ""),
            str(item.get("status") or ""),
            str(item.get("target") or ""),
            str(item.get("llm_total_tokens") or 0),
            str(item.get("evidence_sync_count") or 0),
        )
        for item in host_runs
    ]
    action_rows = [
        (
            str(item.get("action_type") or ""),
            str(item.get("status") or ""),
            str(item.get("risk") or ""),
            str(item.get("operator_action") or "")[:160],
        )
        for item in agent_actions[:40]
    ]

    lines = [
        f"# {report.title}",
        "",
        f"## {labels['process_overview']}",
        "",
        overview,
        "",
        f"## {labels['timeline']}",
        "",
        *_table(("阶段" if zh else "Stage", "推进次数" if zh else "Count", "状态分布" if zh else "Statuses", "起止" if zh else "Start/End", "耗时" if zh else "Duration"), timeline_rows),
        "",
        f"## {labels['model_cost']}",
        "",
        *_table(("阶段" if zh else "Stage", "模型调用" if zh else "Model Calls", "完成/失败" if zh else "Done/Failed", "Token 总量" if zh else "Total Tokens", "缓存 Token" if zh else "Cached Tokens", "未命中 Token" if zh else "Uncached Tokens", "工具调用" if zh else "Tool Calls"), model_rows),
        "",
        f"## {labels['tool_stats']}",
        "",
        *_table(("run_id", "原生工具" if zh else "Native", "缺失" if zh else "Missing", "门控" if zh else "Gated", "外部 MCP" if zh else "External MCP", "高频工具" if zh else "Top Tools"), tool_rows),
        "",
        f"## {labels['evidence_artifacts']}",
        "",
        *_table(("run_id", "产物数" if zh else "Artifacts", "证据引用数" if zh else "Evidence Refs", "检查点数" if zh else "Checkpoints", "快照正常" if zh else "Snapshot OK", "最近同步" if zh else "Last Sync"), evidence_rows),
        "",
        f"## {labels['host_runs']}",
        "",
        *_table(("run_id", "状态" if zh else "Status", "目标" if zh else "Target", "Token 总量" if zh else "Tokens", "证据同步数" if zh else "Evidence Syncs"), host_rows),
        "",
        f"## {labels['agent_actions']}",
        "",
        *_table(("动作" if zh else "Action", "状态" if zh else "Status", "风险" if zh else "Risk", "操作建议" if zh else "Operator Action"), action_rows),
    ]
    return "\n".join(lines).strip()

def _report_with_full_markdown(report: EngagementReportResponse, markdown: str) -> EngagementReportResponse:
    first_line = ""
    title = str(report.title or "")
    for line in markdown.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("# ") and not stripped.startswith("## "):
            title = stripped[2:].strip()
            continue
        if not first_line:
            first_line = stripped
    return report.model_copy(
        update={
            "title": title,
            "sections": (),
            "narrative": "",
            "executive_summary": first_line[:600],
            "markdown": markdown,
            "markdown_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        }
    )

def _json_dumps_readable(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=1, default=str)

def _host_stage_materialization_summary(materialization: HostStageMaterializeResponse) -> dict[str, Any]:
    return {
        "schema_version": materialization.schema_version,
        "run_id": materialization.run_id,
        "created_task_ids": list(materialization.created_task_ids),
        "reused_task_ids": list(materialization.reused_task_ids),
        "agent_context_file": materialization.agent_context_file,
        "host_stage_context_file": materialization.host_stage_context_file,
        "agent_context_fingerprint": materialization.agent_context_fingerprint,
        "node_task_count": len(materialization.state.node_tasks),
    }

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
    blocked_or_deferred = tuple(task for task in snapshot.tasks if task.status in {"blocked", "deferred", "failed"})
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

def _runtime_session_host_stage_feedback_task_id(
    feedback: dict[str, Any],
    tasks: tuple[AgentRuntimeTask, ...],
) -> str:
    node_id = str(feedback.get("node_id") or "").strip()
    if not node_id:
        return ""
    for task in tasks:
        if str(task.metadata.get("host_stage_node") or task.phase or "").strip() == node_id:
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
                "reason": "operator paused runtime session from cockpit",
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
                "reason": "operator continued runtime session from cockpit",
                "include_child_tasks": True,
                "worker_pool_control": "resume",
            },
        ),
        AgentRuntimeSessionCockpitOperation(
            operation_id="fork_session",
            label="Fork from focus task",
            endpoint=f"/conversations/{session.conversation_id or session.session_id}:fork",
            enabled=bool(
                graph_run is not None
                and graph_run.backend == "langgraph"
                and graph_run.checkpoint_durable
                and graph_run.checkpoint_id
            ),
            tone="neutral",
            task_id=focus_task.task_id,
            reason="Create an independent Conversation and LangGraph thread from a durable checkpoint.",
            request_template={
                "actor_id": "operator",
                "reason": "operator forked runtime session from cockpit",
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
                "reason": "operator cancelled focus task from cockpit",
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
                "reason": "operator retried focus task from cockpit",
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
                "reason": "operator resumed worker pool from cockpit",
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
                "reason": "operator ticked worker pool from cockpit",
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
    if worker_pool_status.desired_state == "running" and not any(runner.online for runner in runners):
        warnings.append("Worker Pool is running but no online runner heartbeat is visible.")
    if any(action.status is AgentActionCandidateStatus.AWAITING_USER for action in action_candidates):
        warnings.append("Action Queue has user decisions pending for this session.")
    if snapshot.context_window.overflow_state != "ok":
        warnings.append(f"Runtime context window is {snapshot.context_window.overflow_state}; load deferred resources on demand.")
    if graph_run is None:
        warnings.append("No LangGraph run is attached to this Conversation; pause, resume and fork guarantees are unavailable.")
    elif graph_run.backend in {"dependency_missing", "failed"}:
        warnings.append(
            "The production LangGraph runtime is unavailable. Install and configure the SQLite or PostgreSQL "
            "LangGraph checkpointer before running or forking this Conversation."
        )
    elif not graph_run.checkpoint_durable or not graph_run.checkpoint_id:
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
    if session.status == "paused":
        return "Continue the session when the operator is ready, or fork it to explore an alternate path."
    awaiting = next(
        (action for action in action_candidates if action.status is AgentActionCandidateStatus.AWAITING_USER),
        None,
    )
    if awaiting is not None:
        return f"Review Action Queue item {awaiting.action_id}: {awaiting.operator_action}"
    if latest_turn is not None and latest_turn.next_action:
        return latest_turn.next_action
    if focus_task.next_action:
        return focus_task.next_action
    if focus_task.status in {"ready", "planned"}:
        return "Load the Agent execution envelope, then let a worker-pool runner or manual tick execute the focus task."
    if focus_task.status == "running":
        return "Monitor runner heartbeat and tool-loop turn history until the active lease reports progress."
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

def _host_stage_tool_loop_worker_report_projection(
    task: AgentRuntimeTask,
    request: AgentToolLoopTurnRequest,
    progress: dict[str, Any],
    derived_refs: dict[str, tuple[str, ...]] | None = None,
) -> dict[str, Any]:
    base_blockers = _dedupe_preserve_order(
        (
            *_strings_from_any(request.failure_attribution.get("blockers")),
            *(request.repair_actions if request.status in {"blocked", "failed"} else ()),
        )
    )
    status = request.status
    summary = (
        request.summary
        or request.thought_summary
        or request.chosen_action
        or f"Recorded Agent tool-loop turn {request.turn_index}."
    )
    next_action = request.next_action
    metadata: dict[str, Any] = {}
    if task.metadata.get("source") != "host_stage_langgraph_materializer":
        return {
            "status": status,
            "summary": summary,
            "next_action": next_action,
            "blockers": base_blockers,
            "metadata": metadata,
        }

    node_id = str(task.metadata.get("host_stage_node") or task.phase or "").strip()
    parsed_content = _parse_tool_loop_message_content(request.llm_message)
    evidence_judgements = _dedupe_host_stage_evidence_judgements(
        (
            *_dicts_from_any(progress.get("evidence_judgements")),
            *request.evidence_judgements,
            *_dicts_from_any(parsed_content.get("evidence_judgements") or parsed_content.get("judgements")),
        )
    )
    evidence_ref_ids = tuple(_strings_from_any(progress.get("evidence_ref_ids"))) or tuple(
        ref.evidence_id for ref in request.evidence_refs if ref.evidence_id
    )
    blockers = base_blockers
    strict_web_nodes: dict[str, tuple[str, str, str]] = {
        "web_attack_channel_review": (
            "work_order_refs",
            "repair_web_review_work_orders_missing",
            "emit_attack_work_order_refs",
        ),
        "web_existence_validation": (
            "web_existence_refs",
            "web_existence_refs_missing",
            "emit_web_existence_refs",
        ),
        "web_access_validation": (
            "web_access_refs",
            "web_access_refs_missing",
            "emit_web_access_refs",
        ),
        "l1_service_recheck": (
            "service_finding_refs",
            "l1_service_finding_refs_missing",
            "emit_service_finding_refs",
        ),
    }
    if node_id in strict_web_nodes and status == "completed":
        ref_key, missing_blocker, repair_action = strict_web_nodes[node_id]
        output_refs = _strings_from_any(progress.get(ref_key))
        derived_output_refs = tuple((derived_refs or {}).get(ref_key) or ())
        if not output_refs and not derived_output_refs:
            status = "deferred"
            blockers = _dedupe_preserve_order((*blockers, missing_blocker))
            summary = f"Host {node_id} completed a tool-loop turn, but did not emit structured {ref_key}."
            next_action = next_action or f"Run or resume the Host worker and emit {ref_key} before advancing."
            metadata.update(
                {
                    "failure_category": "evidence_gap",
                    "repair_actions": [repair_action],
                    "stage_completion_projected_from_tool_loop": True,
                }
            )

    if (
        node_id == "l2_hypothesis_generation"
        and status == "completed"
        and not progress.get("hypothesis_refs")
        and not progress.get("work_order_refs")
        and not progress.get("hypotheses")
        and not progress.get("work_orders")
    ):
        # Surface-derived hypotheses/work orders (no candidate channel
        # existed) are valid completion; only a truly empty contract is a
        # contract failure that retries.
        status = "deferred"
        blockers = _dedupe_preserve_order((*blockers, "host_l2_hypothesis_refs_missing"))
        summary = (
            "Host L2 Agent turn completed tool-loop execution, but did not emit structured hypothesis_refs "
            "or work_order_refs."
        )
        next_action = next_action or "Run reflection with Knowledge/Skill context and emit bounded hypothesis_refs/work_order_refs."
        metadata.update(
            {
                "failure_category": "knowledge_skill",
                "repair_actions": ["emit_structured_hypothesis_refs", "emit_attack_work_order_refs"],
                "stage_completion_projected_from_tool_loop": True,
            }
        )

    if node_id == "l3_safe_validation" and status == "completed":
        l3_candidate_refs = _strings_from_any(progress.get("l3_candidate_refs")) or _strings_from_any(progress.get("validation_refs"))
        if not l3_candidate_refs:
            status = "deferred"
            blockers = _dedupe_preserve_order((*blockers, "host_l3_candidate_refs_missing"))
            summary = "Host L3 Agent turn completed, but did not emit structured l3_candidate_refs."
            next_action = next_action or "Run bounded validation through Host runtime or import current-run evidence, then emit l3_candidate_refs."
            metadata.update(
                {
                    "failure_category": "evidence_gap",
                    "repair_actions": ["emit_l3_candidate_refs"],
                    "stage_completion_projected_from_tool_loop": True,
                }
            )
        elif not evidence_ref_ids:
            status = "deferred"
            blockers = _dedupe_preserve_order((*blockers, "host_l3_candidate_without_evidence_ref"))
            summary = (
                "Host L3 Agent turn produced candidate validation refs, but no target-bound EvidenceReference "
                "was attached."
            )
            next_action = (
                next_action
                or "Bind exact output/callback/readback/template evidence, then ask Evidence Judge to re-evaluate."
            )
            metadata.update(
                {
                    "failure_category": "evidence_gap",
                    "repair_actions": ["bind_l3_candidate_to_evidence_ref"],
                    "stage_completion_projected_from_tool_loop": True,
                }
            )

    if node_id == "poc_strategy_selection" and status == "completed" and not progress.get("poc_strategy_refs"):
        status = "deferred"
        blockers = _dedupe_preserve_order((*blockers, "host_poc_strategy_refs_missing"))
        summary = "Host PoC Agent turn completed, but did not emit structured poc_strategy_refs."
        next_action = next_action or "Reflect with L3 evidence plus Knowledge/Skill context, then emit explicit strategy refs."
        metadata.update(
            {
                "failure_category": "strategy_selection",
                "repair_actions": ["emit_poc_strategy_refs", "bind_strategy_to_evidence_standard"],
                "stage_completion_projected_from_tool_loop": True,
            }
        )

    strict_proof_nodes: dict[str, tuple[str, tuple[str, ...], str, str]] = {
        "command_primitive_verification": (
            "command_primitive_refs",
            ("command", "command_primitive"),
            "command_primitive_without_evidence_ref",
            "bind_command_primitive_to_callback_readback_evidence",
        ),
        "l4_control_validation": (
            "l4_control_refs",
            ("l4", "l4_control", "feedback_control", "control"),
            "l4_control_without_evidence_ref",
            "bind_l4_control_to_feedback_or_before_after_evidence",
        ),
        "l5_impact_validation": (
            "l5_impact_refs",
            ("l5", "l5_impact", "impact"),
            "l5_impact_without_evidence_ref",
            "bind_l5_impact_to_before_after_evidence",
        ),
    }
    if node_id in strict_proof_nodes and status == "completed":
        ref_key, accepted_levels, missing_blocker, repair_action = strict_proof_nodes[node_id]
        proof_refs = tuple(_strings_from_any(progress.get(ref_key)))
        evidence_bound = bool(
            evidence_ref_ids or _host_stage_accepted_evidence_judgement_refs(evidence_judgements, accepted_levels)
        )
        if not proof_refs:
            status = "deferred"
            blockers = _dedupe_preserve_order((*blockers, f"{ref_key}_missing"))
            summary = f"Host {node_id} completed a tool-loop turn, but did not emit {ref_key}."
            next_action = next_action or "Continue the Host proof-loop and emit structured proof refs only after target-bound evidence is available."
            metadata.update(
                {
                    "failure_category": "evidence_gap",
                    "repair_actions": [repair_action],
                    "stage_completion_projected_from_tool_loop": True,
                }
            )
        elif not evidence_bound:
            status = "deferred"
            blockers = _dedupe_preserve_order((*blockers, missing_blocker))
            summary = f"Host {node_id} emitted {ref_key}, but no target-bound EvidenceReference was attached."
            next_action = (
                next_action
                or "Bind exact callback/readback/before-after evidence, then ask Evidence Judge to re-evaluate."
            )
            metadata.update(
                {
                    "failure_category": "evidence_gap",
                    "repair_actions": [repair_action],
                    "stage_completion_projected_from_tool_loop": True,
                }
            )

    if node_id == "host_evidence_judge":
        judge_feedback = _host_stage_evidence_judge_feedback(evidence_judgements)
        if judge_feedback:
            metadata["evidence_judge_feedback"] = judge_feedback
            if judge_feedback["repair_actions"]:
                metadata["repair_actions"] = list(
                    _dedupe_preserve_order(
                        (*_strings_from_any(metadata.get("repair_actions")), *judge_feedback["repair_actions"])
                    )
                )
            if judge_feedback["blockers"] and status == "completed":
                status = "deferred"
                blockers = _dedupe_preserve_order((*blockers, *judge_feedback["blockers"]))
                summary = (
                    "Host Evidence Judge found evidence gaps or downgraded proof claims; the proof-loop must repair "
                    "or preserve the downgraded evidence level before continuing."
                )
                next_action = (
                    next_action
                    or "Route to Host repair reflection with the Evidence Judge feedback and bind exact target-side evidence before retrying promotion."
                )
                metadata["failure_category"] = metadata.get("failure_category") or "evidence_gap"
                metadata["stage_completion_projected_from_tool_loop"] = True

    if node_id == "host_repair_reflection" and status == "completed":
        has_repair_output = bool(
            progress.get("repair_actions")
            or progress.get("resume_plan_refs")
            or progress.get("failure_attribution_refs")
            or request.failure_attribution
        )
        # Reflection is also the graph's audited pass-through after an
        # Evidence Judge retry succeeds. In that case the model may
        # correctly report that no repair is required.
        has_active_failure = bool(
            blockers
            or request.status in {"blocked", "deferred", "failed"}
            or request.repair_actions
            or request.failure_attribution
            or metadata.get("failure_category")
        )
        if not has_repair_output and has_active_failure:
            status = "deferred"
            blockers = _dedupe_preserve_order((*blockers, "host_repair_reflection_output_missing"))
            summary = "Host repair reflection completed, but did not emit failure attribution, repair action or resume plan refs."
            next_action = next_action or "Reflect on the latest blocker/tool observation and emit structured repair_actions or resume_plan_refs."
            metadata.update(
                {
                    "failure_category": "repair_reflection",
                    "repair_actions": ["emit_failure_attribution_and_repair_actions"],
                    "stage_completion_projected_from_tool_loop": True,
                }
            )

    if node_id == "host_checkpoint_resume" and status == "completed":
        if not progress.get("checkpoint_refs") or not progress.get("resume_plan_refs"):
            status = "deferred"
            blockers = _dedupe_preserve_order((*blockers, "host_checkpoint_resume_plan_incomplete"))
            summary = "Host checkpoint resume completed, but checkpoint_refs or resume_plan_refs were missing."
            next_action = next_action or "Select a concrete checkpoint and emit a resume/fork plan before preparing the branch."
            metadata.update(
                {
                    "failure_category": "checkpoint_resume",
                    "repair_actions": ["select_checkpoint_and_emit_resume_plan_refs"],
                    "stage_completion_projected_from_tool_loop": True,
                }
            )

    return {
        "status": status,
        "summary": summary,
        "next_action": next_action,
        "blockers": blockers,
        "metadata": metadata,
    }

def _derive_host_checkpoint_refs_from_progress(
    *,
    task: AgentRuntimeTask,
    node_id: str,
    parsed_content: dict[str, Any],
    metadata: dict[str, Any],
    request: AgentToolLoopTurnRequest,
) -> tuple[str, ...]:
    refs: list[str] = []
    for key in ("checkpoint_refs", "checkpoint_ids", "checkpoint_ref_ids", "checkpoints"):
        refs.extend(_strings_from_any(metadata.get(key)))
        refs.extend(_strings_from_any(parsed_content.get(key)))
    for key in ("checkpoint", "latest_checkpoint", "source_checkpoint_id", "source_checkpoint_path"):
        refs.extend(_strings_from_any(metadata.get(key)))
        refs.extend(_strings_from_any(parsed_content.get(key)))
        refs.extend(_strings_from_any(request.failure_attribution.get(key)))
    for item in _dicts_from_any(parsed_content.get("resume_plans") or parsed_content.get("checkpoint_resume_plans")):
        for key in ("checkpoint_ref", "checkpoint_id", "checkpoint_path", "source_checkpoint_id", "source_checkpoint_path"):
            value = str(item.get(key) or "").strip()
            if value:
                refs.append(value)
    return _dedupe_preserve_order(refs)

def _derive_host_resume_plan_refs_from_progress(
    *,
    task: AgentRuntimeTask,
    node_id: str,
    parsed_content: dict[str, Any],
    metadata: dict[str, Any],
    checkpoint_refs: tuple[str, ...],
) -> tuple[str, ...]:
    refs: list[str] = []
    for key in ("resume_plan_refs", "resume_refs", "prepared_resume_refs"):
        refs.extend(_strings_from_any(metadata.get(key)))
        refs.extend(_strings_from_any(parsed_content.get(key)))
    for index, item in enumerate(
        _dicts_from_any(parsed_content.get("resume_plans") or parsed_content.get("checkpoint_resume_plans")),
        start=1,
    ):
        explicit = str(item.get("id") or item.get("ref") or item.get("resume_plan_id") or "").strip()
        if explicit:
            refs.append(explicit)
            continue
        checkpoint = str(
            item.get("checkpoint_ref")
            or item.get("checkpoint_id")
            or item.get("checkpoint_path")
            or next(iter(checkpoint_refs), "")
        ).strip()
        reason = str(item.get("reason") or item.get("summary") or item.get("next_action") or node_id).strip()
        refs.append(_stable_host_stage_ref("resume_plan", task, node_id, checkpoint, reason, str(index)))
    if node_id == "host_checkpoint_resume" and checkpoint_refs and not refs:
        refs.append(_stable_host_stage_ref("resume_plan", task, node_id, ",".join(checkpoint_refs[:3])))
    return _dedupe_preserve_order(refs)

def _derive_host_failure_attribution_refs_from_progress(
    *,
    task: AgentRuntimeTask,
    node_id: str,
    parsed_content: dict[str, Any],
    metadata: dict[str, Any],
    request: AgentToolLoopTurnRequest,
    failure_category: str,
    blockers: tuple[str, ...] = (),
) -> tuple[str, ...]:
    refs: list[str] = []
    for key in ("failure_attribution_refs", "failure_refs", "failure_ids"):
        refs.extend(_strings_from_any(metadata.get(key)))
        refs.extend(_strings_from_any(parsed_content.get(key)))
    failure = request.failure_attribution or {}
    parsed_failure = parsed_content.get("failure_attribution") if isinstance(parsed_content.get("failure_attribution"), dict) else {}
    merged_blockers = _dedupe_preserve_order(
        (
            *blockers,
            *_strings_from_any(failure.get("blockers")),
            *_strings_from_any(parsed_failure.get("blockers")),
            *_strings_from_any(metadata.get("blockers")),
        )
    )
    category = str(failure.get("category") or parsed_failure.get("category") or failure_category or "").strip()
    if category or merged_blockers or request.status in {"blocked", "deferred", "failed"}:
        refs.append(
            _stable_host_stage_ref(
                "failure_attribution",
                task,
                node_id,
                category,
                ",".join(merged_blockers[:8]),
                str(request.turn_index),
            )
        )
    return _dedupe_preserve_order(refs)

def _compact_host_stage_progress_metadata(progress: dict[str, Any]) -> dict[str, Any]:
    if not progress:
        return {}
    keys = (
        "host_stage_node",
        "service_finding_refs",
        "hypothesis_refs",
        "work_order_refs",
        "l3_candidate_refs",
        "poc_strategy_refs",
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
        "checkpoint_refs",
        "resume_plan_refs",
        "failure_attribution_refs",
        "tool_result_envelope_refs",
        "tool_result_resource_refs",
        "evidence_ref_ids",
        "evidence_judgements",
        "evidence_judge_feedback",
        "blockers",
        "repair_actions",
        "failure_category",
        "derivation_source",
        "host_stage_projection",
    )
    return {key: progress[key] for key in keys if key in progress and progress[key]}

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

def _skill_distiller_success_level(
    task: AgentRuntimeTask,
) -> Literal["stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"]:
    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    requested = str(metadata.get("success_level") or "").strip()
    if requested in {"stage1_candidate", "l3_candidate", "command_primitive", "l4_control", "l5_impact"}:
        return requested  # type: ignore[return-value]
    refs = tuple(str(item) for item in metadata.get("input_evidence_refs", ()) if str(item).strip())
    text = " ".join((*refs, task.title, task.objective)).lower()
    if "l5" in text or "impact" in text:
        return "l5_impact"
    if "l4" in text or "control" in text:
        return "l4_control"
    if "command" in text or "callback" in text or "session" in text or "readback" in text:
        return "command_primitive"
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

def _host_stage_run_entrypoint(
    graph: AgentGraphSpec,
    state: HostPentestStageState,
    *,
    requested: str,
) -> str:
    node_ids = {node.node_id for node in graph.nodes}
    requested_node = (requested or "auto").strip()
    if requested_node and requested_node not in {"auto", "current"}:
        return requested_node if requested_node in node_ids else graph.entrypoint
    latest_node = str(state.metadata.get("latest_host_stage_node") or "").strip()
    latest_status = str(state.metadata.get("latest_host_stage_node_status") or "").strip()
    terminal_nodes = set(graph.terminal_nodes or ())
    # 阶段 4 real-lab finding: after the run agent finished the terminal
    # node (host_report_recovery), the framework state phase stays on that
    # node, so every subsequent graph:run re-entered it, re-armed the run
    # agent to the same node and replayed it forever (280 checkpoints).
    # A completed terminal node means the run is done: no entry point.
    if latest_node in node_ids and latest_status == "completed" and latest_node in terminal_nodes:
        return ""
    if latest_node in node_ids and latest_status in {
        "waiting_user",
        "waiting_worker",
        "deferred",
        "blocked",
        "failed",
        "running",
    }:
        return latest_node
    if latest_node in node_ids and state.status in {"running", "repairing"}:
        return latest_node
    if state.phase in node_ids and state.phase != "host_evidence_judge":
        return state.phase
    return graph.entrypoint

def _existing_host_stage_runtime_tasks(
    snapshot: AgentRuntimeSnapshot,
    run_id: str,
) -> dict[str, AgentRuntimeTask]:
    """Return the current projection, never the original creation payload.

    Host nodes are durable tasks. Reading only ``task_created`` events
    resurrected completed nodes as ``ready`` whenever the board was
    materialized again, causing the embedded Worker to loop forever on
    context bootstrap.
    """

    existing: dict[str, AgentRuntimeTask] = {}
    for task in snapshot.tasks:
        if task.host_run_id != run_id:
            continue
        if task.metadata.get("source") != "host_stage_langgraph_materializer":
            continue
        dedupe_key = str(task.metadata.get("host_stage_dedupe_key") or "")
        if dedupe_key:
            existing[dedupe_key] = task
    return existing

def _host_stage_root_runtime_task(snapshot: AgentRuntimeSnapshot, run_id: str) -> AgentRuntimeTask | None:
    candidates = [
        task
        for task in snapshot.tasks
        if task.host_run_id == run_id
        and task.worker_kind == "host_pentest"
        and task.metadata.get("source") != "host_stage_langgraph_materializer"
    ]
    if not candidates:
        return None
    return sorted(candidates, key=lambda task: (-task.priority, task.created_at, task.task_id))[0]

def _host_stage_node_task_summaries(
    snapshot: AgentRuntimeSnapshot,
    run_id: str,
) -> tuple[HostStageNodeRuntimeTaskSummary, ...]:
    graph = build_host_pentest_graph_spec()
    order = {node.node_id: index for index, node in enumerate(graph.nodes)}
    latest_by_node: dict[str, AgentRuntimeTask] = {}
    for task in snapshot.tasks:
        if task.host_run_id != run_id:
            continue
        if task.metadata.get("source") != "host_stage_langgraph_materializer":
            continue
        node_id = str(task.metadata.get("host_stage_node") or "")
        if not node_id:
            continue
        current = latest_by_node.get(node_id)
        if current is None or (task.updated_at, task.created_at, task.task_id) > (
            current.updated_at,
            current.created_at,
            current.task_id,
        ):
            latest_by_node[node_id] = task
    summaries: list[HostStageNodeRuntimeTaskSummary] = []
    for node in sorted(graph.nodes, key=lambda item: order.get(item.node_id, 999)):
        task = latest_by_node.get(node.node_id)
        if task is None:
            continue
        summaries.append(
            HostStageNodeRuntimeTaskSummary(
                node_id=node.node_id,
                node_title=node.title,
                task_id=task.task_id,
                mission_id=task.mission_id,
                conversation_id=task.conversation_id,
                graph_run_id=task.graph_run_id,
                parent_mission_id=task.parent_mission_id,
                status=task.status,
                phase=task.phase,
                priority=task.priority,
                depends_on_task_ids=task.depends_on_task_ids,
                blockers=task.blockers,
                evidence_refs=task.evidence_refs,
                next_action=task.next_action,
                requires_human_gate=bool(task.metadata.get("requires_human_gate")),
                context_fingerprint=task.context_fingerprint,
                agent_execution_envelope_id=str(task.metadata.get("agent_execution_envelope_id") or ""),
                reasoning_patterns=tuple(_strings_from_any(task.metadata.get("agent_reasoning_patterns"))),
                tool_intent_count=int(task.metadata.get("agent_tool_intent_count") or 0),
                resource_read_intent_count=int(task.metadata.get("agent_resource_read_intent_count") or 0),
            )
        )
    return tuple(summaries)

def _host_stage_state_from_langgraph_state(
    graph_state: dict[str, Any],
    *,
    base: HostPentestStageState,
) -> HostPentestStageState:
    updates: dict[str, Any] = {}
    for field_name in (
        "engagement_id",
        "host_run_id",
        "handoff_id",
        "target_asset_id",
        "target",
        "phase",
        "status",
        "risk_mode",
        "autonomy_mode",
        "next_action",
    ):
        if field_name in graph_state:
            updates[field_name] = graph_state.get(field_name) or ""
    cumulative_ref_fields = (
        "service_finding_refs",
        "hypothesis_refs",
        "work_order_refs",
        "web_existence_refs",
        "web_access_refs",
        "attack_path_refs",
        "l3_candidate_refs",
        "poc_strategy_refs",
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
        "evidence_refs",
        "checkpoint_refs",
        "resume_plan_refs",
        "failure_attribution_refs",
        "tool_result_envelope_refs",
        "tool_result_resource_refs",
        "knowledge_refs",
        "skill_refs",
        "loaded_skill_names",
        "tool_manifest_hashes",
    )
    for field_name in cumulative_ref_fields:
        if field_name in graph_state:
            # Cumulative reference lanes must never lose facts discovered
            # by later worker generations. The freshly assembled base
            # state (events -> refs) is the authoritative floor; the
            # checkpoint can only add to it.
            updates[field_name] = _dedupe_preserve_order(
                (*getattr(base, field_name, ()), *(graph_state.get(field_name) or ()))
            )
    for field_name in (
        "pending_gate_ids",
        "repair_actions",
        "blockers",
    ):
        if field_name in graph_state:
            updates[field_name] = _dedupe_preserve_order(graph_state.get(field_name) or ())
    if "metrics" in graph_state:
        updates["metrics"] = dict(graph_state.get("metrics") or {})
    metadata = dict(base.metadata)
    if isinstance(graph_state.get("metadata"), dict):
        metadata.update(graph_state["metadata"])
    visited = graph_state.get("visited_nodes")
    if isinstance(visited, list):
        metadata["host_stage_visited_nodes"] = [str(item) for item in visited]
    updates["metadata"] = metadata
    return base.model_copy(update=updates)

def _host_stage_status_from_worker_status(status: str) -> str:
    if status == "completed":
        return "completed"
    if status in {"waiting_user", "deferred"}:
        return "waiting_user"
    if status in {"blocked", "failed"}:
        return "blocked"
    return "running"

def _pop_latest_host_stage_execution(
    handler_results: list[tuple[str, AgentRuntimeDispatchExecution]],
    node_id: str,
) -> AgentRuntimeDispatchExecution | None:
    for index in range(len(handler_results) - 1, -1, -1):
        current_node_id, execution = handler_results[index]
        if current_node_id == node_id:
            handler_results.pop(index)
            return execution
    return None

def _host_stage_progress_is_projection(
    payload: dict[str, Any],
    *,
    events: tuple[AgentEvent, ...],
) -> bool:
    if bool(payload.get("host_stage_projection")):
        return True
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    if bool(metadata.get("host_stage_projection")):
        return True
    source_event_id = str(payload.get("source_event_id") or "")
    if not source_event_id:
        return False
    source_event = next((event for event in events if event.event_id == source_event_id), None)
    if source_event is None:
        return False
    source_payload = source_event.payload if isinstance(source_event.payload, dict) else {}
    source_metadata = source_payload.get("metadata") if isinstance(source_payload.get("metadata"), dict) else {}
    return bool(source_metadata.get("host_stage_projection"))

def _host_stage_effective_status_from_real_progress(
    progress: dict[str, Any],
    task: AgentRuntimeTask | None,
) -> str:
    progress_status = str(progress.get("status") or "deferred")
    if task is None:
        return progress_status
    if task.status in {"completed", "waiting_user", "blocked", "deferred", "failed"}:
        return task.status
    if progress_status == "running":
        return "deferred"
    return progress_status

def _host_stage_real_progress_summary(
    progress: dict[str, Any],
    task: AgentRuntimeTask | None,
) -> str:
    if task is not None:
        summary = str(task.metadata.get("last_worker_report_summary") or task.metadata.get("summary") or "").strip()
        if summary:
            return summary
    return str(progress.get("summary") or "Host stage consumed production LLM tool-loop progress.").strip()

def _host_stage_real_progress_next_action(
    progress: dict[str, Any],
    task: AgentRuntimeTask | None,
) -> str:
    if task is not None and task.next_action:
        return task.next_action
    return str(progress.get("next_action") or "Continue Host proof-loop routing from the latest production worker turn.").strip()

def _host_stage_real_progress_blockers(
    progress: dict[str, Any],
    task: AgentRuntimeTask | None,
) -> tuple[str, ...]:
    failure = progress.get("failure_attribution") if isinstance(progress.get("failure_attribution"), dict) else {}
    return _dedupe_preserve_order(
        (
            *(task.blockers if task is not None else ()),
            *_strings_from_any(failure.get("blockers")),
            *_strings_from_any(progress.get("blockers")),
        )
    )

def _host_stage_real_progress_metadata(
    progress: dict[str, Any],
    *,
    progress_event: AgentEvent,
    node_task: AgentRuntimeTask | None,
) -> dict[str, Any]:
    task_metadata = node_task.metadata if node_task is not None and isinstance(node_task.metadata, dict) else {}
    metadata: dict[str, Any] = {
        "real_tool_loop_consumed_by_host_graph": True,
        "source_progress_event_id": progress_event.event_id,
        "source_tool_loop_turn_id": str(progress.get("turn_id") or ""),
        "source_tool_loop_event_id": str(progress.get("source_event_id") or ""),
        "host_stage_node": str(progress.get("host_stage_node") or ""),
        "tool_result_envelope_refs": list(_strings_from_any(progress.get("tool_result_envelope_refs"))),
        "tool_result_resource_refs": list(_strings_from_any(progress.get("tool_result_resource_refs"))),
        "evidence_ref_ids": list(_strings_from_any(progress.get("evidence_ref_ids"))),
        "evidence_judgements": [
            dict(item)
            for item in (progress.get("evidence_judgements") if isinstance(progress.get("evidence_judgements"), list) else [])
            if isinstance(item, dict)
        ],
        "repair_actions": list(_strings_from_any(progress.get("repair_actions"))),
        "failure_category": str(progress.get("failure_category") or task_metadata.get("failure_category") or ""),
        "framework_context_assembly_summary": task_metadata.get("framework_context_assembly_summary") or {},
        "production_service_handler": task_metadata.get("production_service_handler") or {},
        "observation_feedback": task_metadata.get("observation_feedback") or {},
        "artifact_refs": task_metadata.get("last_worker_report_artifact_refs") or [],
        "turn_index": int(task_metadata.get("tool_loop_turn_index") or 0),
        "host_stage_projection": False,
    }
    for key in (
        "service_finding_refs",
        "hypothesis_refs",
        "work_order_refs",
        "l3_candidate_refs",
        "poc_strategy_refs",
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
        "checkpoint_refs",
        "resume_plan_refs",
        "failure_attribution_refs",
        "knowledge_refs",
        "skill_refs",
        "loaded_skill_names",
    ):
        values = _strings_from_any(progress.get(key)) or _strings_from_any(task_metadata.get(key))
        if values:
            metadata[key] = list(values)
    if node_task is not None:
        metadata.update(
            {
                "task_status_from_worker_report": node_task.status,
                "last_worker_report_id": str(task_metadata.get("last_worker_report_id") or ""),
                "last_worker_report_at": str(task_metadata.get("last_worker_report_at") or ""),
            }
        )
    return metadata

def _host_stage_context_summary(state: HostPentestStageState) -> dict[str, int | float | str | bool]:
    return {
        "web_attack_channel_count": len(state.attack_channels),
        "web_existence_ref_count": len(state.web_existence_refs),
        "web_access_ref_count": len(state.web_access_refs),
        "service_finding_ref_count": len(state.service_finding_refs),
        "hypothesis_ref_count": len(state.hypothesis_refs),
        "work_order_ref_count": len(state.work_order_refs),
        "l3_candidate_ref_count": len(state.l3_candidate_refs),
        "poc_strategy_ref_count": len(state.poc_strategy_refs),
        "command_primitive_ref_count": len(state.command_primitive_refs),
        "l4_control_ref_count": len(state.l4_control_refs),
        "l5_impact_ref_count": len(state.l5_impact_refs),
        "evidence_ref_count": len(state.evidence_refs),
        "checkpoint_ref_count": len(state.checkpoint_refs),
        "resume_plan_ref_count": len(state.resume_plan_refs),
        "failure_attribution_ref_count": len(state.failure_attribution_refs),
        "tool_result_envelope_ref_count": len(state.tool_result_envelope_refs),
        "tool_result_resource_ref_count": len(state.tool_result_resource_refs),
        "knowledge_ref_count": len(state.knowledge_refs),
        "skill_ref_count": len(state.skill_refs),
        "pending_gate_count": len(state.pending_gate_ids),
    }

def _host_stage_graph_node(node_id: str) -> Any:
    for node in build_host_pentest_graph_spec().nodes:
        if node.node_id == node_id:
            return node
    graph = build_host_pentest_graph_spec()
    return next(iter(graph.nodes))

def _host_stage_proof_evidence_channels(state: HostPentestStageState) -> tuple[dict[str, Any], ...]:
    """Proof-loop workbench = channels the model already validated at L3.

    Feeding every seeded module endpoint into L4 overwhelms the model and
    gives it an easy "downgrade everything" escape. Only channels whose
    finding id appears in l3_candidate_refs are carried into
    command_primitive/L4/L5; un-evidenced seeds stay out."""
    backed = {
        _host_stage_finding_token(str(ref))
        for ref in (state.l3_candidate_refs or ())
        if str(ref).strip()
    }
    if not backed:
        return tuple(state.attack_channels)
    return tuple(
        ch
        for ch in state.attack_channels
        if _host_stage_finding_token(str(ch.get("finding_id") or "")) in backed
    )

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
    for engagement in active_store.list_engagements():
        payload = lifecycle_report_payload(active_store.list_events(engagement.engagement_id), report_id)
        if payload is not None:
            return EngagementReportResponse.model_validate(payload)
    raise ContractViolation(f"unknown persisted report {report_id}")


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
        if inherited_skill_refs or source_skill_event is not None:
            created.append(
                active_store.append_event(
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
                active_store.append_event(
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
    tool_result_resource_refs = _host_stage_tool_result_resource_refs(tool_result_envelopes)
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
    event = active_store.append_event(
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
            "Collect target-bound evidence for Web candidates or keep them as unverified candidates."
            if stage1_candidate_without_refs
            else "Keep attempted/candidate/success levels separate and cite evidence refs before reporting conclusions."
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
            "Collect target-bound evidence refs for candidate findings or downgrade them before handoff."
            if candidate_without_evidence
            else "Keep Web results capped as candidates unless Host handoff or stronger evidence proves a higher level."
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
            "Approve owned assets or reject out-of-scope/CDN/shared/SaaS assets before active probing."
            if candidate_assets
            else "Continue to Web surface assessment for approved assets."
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
        next_action="Review candidate assets and confirm scope before active Web probing.",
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
    if not input_ids:
        return {"input_evidence_refs": [], "input_evidence_records": []}
    assessment = active_store.get_web_assessment(engagement_id)
    all_refs = collect_evidence_refs(
        assessment_refs=assessment.evidence_refs if assessment else (),
        host_events=active_store.list_events(engagement_id),
    )
    by_id = {ref.evidence_id: ref for ref in all_refs}
    records = []
    for evidence_id in input_ids:
        ref = by_id.get(evidence_id)
        if ref is None:
            records.append({"evidence_id": evidence_id, "status": "unresolved"})
            continue
        records.append(
            ref.model_dump(
                mode="json",
                include={
                    "evidence_id",
                    "stage",
                    "evidence_type",
                    "artifact_uri",
                    "content_hash",
                    "observed_at",
                    "target_binding",
                },
            )
        )
    return {
        "input_evidence_refs": list(input_ids),
        "input_evidence_records": records,
    }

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
                high_priority = (
                    "/vulnerabilities/exec", "/vulnerabilities/sqli_blind",
                    "/vulnerabilities/sqli", "/vulnerabilities/xss_r",
                    "/vulnerabilities/xss_s", "/vulnerabilities/upload",
                    "/vulnerabilities/fi", "/setup.php", "/config/",
                    "/security.php", "/phpinfo.php",
                )
                low_priority = ("/login.php", "/vulnerabilities/")
                best = None
                for markers in (high_priority, low_priority):
                    for marker in markers:
                        idx = raw_command.find(marker)
                        if idx != -1 and (best is None or idx < best[0]):
                            best = (idx, marker)
                    if best:
                        break
                if best:
                    idx = best[0]
                    return raw_command[max(0, idx - 160):idx + 360]
                return raw_command[:260]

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

def _host_stage_guidance(
    engagement_id: str,
    run_id: str,
    node_id: str,
    stage_state: Any,
    events: list[Any], *, active_store,
) -> dict[str, Any]:
    """Build concrete, model-actionable guidance for proof-loop nodes.

    This is context/feedback, not a decision: the model still chooses the
    channel, the tool, whether to construct a difference pair, or whether
    to declare downgrade_to_evidence_only."""
    channels: list[dict[str, Any]] = []
    assessment = active_store.get_web_assessment(engagement_id)
    findings = getattr(assessment, "candidate_findings", ()) if assessment is not None else ()
    seen_titles: set[str] = set()
    for finding in findings:
        title = str(getattr(finding, "title", "") or "")
        if not title or title in seen_titles:
            continue
        seen_titles.add(title)
        channels.append(
            {
                "title": title[:160],
                "category": str(getattr(finding, "category", "") or ""),
                "url": str(getattr(finding, "url", "") or "")[:240],
                "param": str(getattr(finding, "param", "") or ""),
                "method": str(getattr(finding, "method", "") or ""),
                "severity": str(getattr(finding, "severity_signal", "") or ""),
            }
        )
    # L3 candidates discovered during the run (module-level hypotheses)
    # must also reach the workbench; otherwise the model only sees the
    # Stage-1 handoff channels and never issues verdicts for the rest.
    try:
        observed_paths = list(
            getattr(getattr(assessment, "web_surface", None), "observed_paths", ()) or ()
        )
    except Exception:  # noqa: BLE001 - best-effort
        observed_paths = []
    seen_ids = {str(ch.get("url") or str(ch.get("title") or "")).strip().lower() for ch in channels}
    for ref in _host_stage_l3_candidate_refs(events, run_id):
        ch = _l3_ref_to_attack_channel(str(ref or ""), observed_paths)
        if not ch:
            continue
        key = str(ch.get("url") or ch.get("title") or "").strip().lower()
        if key and key in seen_ids:
            continue
        seen_ids.add(key)
        channels.append(
            {
                "title": str(ch.get("title") or "")[:160],
                "category": str(ch.get("category") or ""),
                "url": str(ch.get("url") or "")[:240],
                "param": str(ch.get("param") or ""),
                "method": str(ch.get("method") or ""),
                "severity": str(ch.get("severity_signal") or ""),
                "finding_id": str(ch.get("finding_id") or ""),
                "source": str(ch.get("source") or ""),
            }
        )
    recent_tools: list[dict[str, Any]] = []
    repair_actions: list[str] = []
    for event in reversed(events):
        if len(recent_tools) >= 6 and repair_actions:
            break
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(event.event_type or "") == "agent_runtime.tool_call_completed" and len(recent_tools) < 6:
            recent_tools.append(
                {
                    "tool": str(payload.get("tool_id") or ""),
                    "status": str(payload.get("status") or ""),
                    "summary": str(payload.get("summary") or "")[:400],
                }
            )
        if str(event.event_type or "") == "agent_runtime.tool_loop_turn_recorded":
            metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            repair_actions = [
                str(item) for item in (_strings_from_any(metadata.get("repair_actions")) or ())
            ] or repair_actions
    if not recent_tools and not channels:
        return {"feedback": "", "workbench": {}}
    # Detect endpoints the model probed but never registered as channels.
    # Without registration the probed surface never reaches L4/L5 or the
    # report (observed: real modules were tested with tools, but only
    # config-class ASM candidates were handed off).
    registered_urls = {str(item.get("url") or "").rstrip("/") for item in channels}
    probed_urls: list[str] = []
    for item in recent_tools:
        summary = str(item.get("summary") or "")
        for match in re.finditer(r"https?://[^\s\"'<>]+", summary):
            candidate_url = match.group(0).rstrip(".,;:)]}").split("?")[0]
            if candidate_url not in registered_urls and candidate_url not in probed_urls:
                probed_urls.append(candidate_url)
    feedback_lines = [
        f"上一轮 {node_id} 未能完成：缺少 {node_id} 需要的结构化证明 refs。",
    ]
    if probed_urls:
        feedback_lines.append(
            "你最近探测了以下尚未登记为通道的端点：" + "、".join(probed_urls[:5])
            + "。请为每个新端点登记 work_order/channel（例如 SQLi 通道用 sqlmap_safe_probe 或请求对验证、"
            "命令注入用 canary 对比、文件上传用可访问 marker 证明），并在结构化输出中绑定 target-bound 证据；"
            "只有登记后的通道才能进入 L4/L5 与最终报告。"
        )
    if recent_tools:
        feedback_lines.append(
            "最近工具调用：" + "; ".join(f"{item['tool']} ({item['status']})" for item in recent_tools[:5]) + "。"
        )
    if repair_actions:
        feedback_lines.append("上一轮修复动作：" + "; ".join(repair_actions[:4]) + "。")
    if node_id in {"command_primitive_verification", "l4_control_validation", "l5_impact_validation"}:
        feedback_lines.append(
            "提示（供你决策）：L4 需要同一通道在两个不同输入下产生可区分响应（或唯一 canary/OOB）；"
            "L5 需要目标可观察影响证据（canary 回显、文件内容、数据库行、OOB 回调、before/after 差异对）。"
            "**如果该通道已经产生可区分响应/canary/OOB/报错差异，必须输出 l4_control_refs / l5_impact_refs "
            "声明 confirmed，不得降级。** 降级仅适用于信息泄露/配置/默认凭据/缺失安全头这类反馈控制或影响证明"
            "本无意义的通道，且必须在 repair_actions 中携带理由："
            "downgrade_to_evidence_only:<channel-id>:reason=<为什么不需要 L4/L5>；无理由的降级会被拒绝。"
        )
        feedback_lines.append(
            "**覆盖率要求：attack_channels 中列出的每一个通道都必须有明确裁决**——confirmed "
            "（command_primitive_refs / l4_control_refs / l5_impact_refs + 绑定证据）、refuted "
            "（refuted_refs，需给出明确负向证据）或 downgrade_to_evidence_only:<channel-id>:reason=<理由>。"
            "缺少裁决的通道会让本节点被判定为未完成并重试。"
        )
        feedback_lines.append(
            "逐模块验证配方（先专用工具，后手动请求对）："
            "SQLi -> sqlmap_safe_probe，且模块页在认证墙后时必须携带已登录会话 Cookie "
            "（PHPSESSID=...; security=low），否则 sqlmap 会把登录重定向误判为“参数不动态”；"
            "盲注同 sqlmap（带 Cookie）；反射/存储 XSS -> curl/browser 请求对（存储 XSS 提交后重新读取页面确认 payload 持久化）；"
            "CSRF -> 无 token 的状态变更请求是否生效（如改密成功）；LFI -> page 参数包含 /etc/passwd 并回读 root 行；"
            "文件上传 -> 上传 marker 文件后访问其路径确认可读；CAPTCHA -> 跳过验证码完成第二步；"
            "爆破 -> hydra 有界尝试；弱会话 -> 多次登录比较会话 ID 可预测性；开放重定向 -> 构造外部 URL 看 Location；"
            "CSP -> 页面允许注入外部 script/JSONP 回调（callback_hits）；DOM XSS -> location.hash 写入 DOM 后执行；"
            "phpinfo/JS 源码 -> 认证后页面可达即记录。确定性确认信号一旦出现（canary 回显、"
            "stored_payload_in_list=1、Password Changed、root:x: 读取、succesfully uploaded、"
            "CSP_callback_hits=1、sqlmap 报告 injectable），必须声明 confirmed，不得跳过。"
        )
        feedback_lines.append(
            "**探测输出契约**：每完成一个模块/渠道的有界验证后，在工具输出（echo 或 summary）中输出统一判定标记，"
            "例如 VERDICT:SQLI_CONFIRMED / SQLI_ROW_READBACK_CONFIRMED / BLIND_SQLI_CONFIRMED / REFLECTED_XSS_CONFIRMED / STORED_XSS_CONFIRMED / "
            "CMDI_CONFIRMED / LFI_CONFIRMED / CSRF_CONFIRMED / UPLOAD_CONFIRMED / CSP_CONFIRMED / "
            "DEFAULT_CREDS_CONFIRMED / CONFIG_BACKUP_CONFIRMED / AUTOINDEX_CONFIRMED / PHPINFO_CONFIRMED / "
            "BRUTE_CONFIRMED / REDIRECT_CONFIRMED / CAPTCHA_BYPASS / WEAK_SESSION_CONFIRMED / DOM_XSS_CONFIRMED / "
            "JS_SOURCE_DISCLOSED；明确不存在则输出 VERDICT:NOT_PRESENT 并附探测命令。"
            "系统会按这些标记自动确认漏洞（绑定证据），无需你重复声明 L4/L5。"
        )
        feedback_lines.append(
            "覆盖补充：对 DOM XSS 验证 location.hash 写入 DOM 后是否执行（browser_verify）；"
            "对开放重定向验证可控参数是否导致 Location 指向外部 URL；对弱会话验证多次登录的会话 ID 是否可预测/顺序；"
            "对 JS 源码泄露验证源码页面是否可达；对存储 XSS 提交载荷后重新读取页面确认持久化；"
            "对爆破用 hydra 有界尝试；对验证码绕过跳过验证码完成后续步骤。"
        )

    class_hints = _probe_class_hints(channels)
    if class_hints:
        feedback_lines.append(
            "**以下类别的探测模板，请按模板执行有界验证，并在工具输出中携带 VERDICT 判定标记**：" + class_hints
        )
    # Approved learning visible to the model: distilled evidence patterns
    # for the target component/version become reusable hints (probes stay
    # model-decided; this only informs the workbench).
    try:
        host_run = next(
            (r for r in active_store.list_host_runs(engagement_id) if r.run_id == run_id),
            None,
        )
        component, version = "", ""
        if host_run is not None:
            for svc in (getattr(getattr(host_run, "handoff", None), "service_findings", None) or ()):
                # Handoff service findings are persisted as plain dicts; an
                # attribute-only read silently returned nothing, which meant
                # approved evidence patterns never reached the Host model.
                if isinstance(svc, dict):
                    techs = svc.get("technologies") or svc.get("technology") or svc.get("tech_stack")
                else:
                    techs = (
                        getattr(svc, "technologies", None)
                        or getattr(svc, "technology", None)
                        or getattr(svc, "tech_stack", None)
                    )
                for tech in (techs or ()):
                    m = re.match(r"^([^:/\s]+)(?:[ /:]v?([0-9][0-9.]+))?", str(tech), re.I)
                    if m and m.group(1):
                        component = m.group(1).lower()
                        version = m.group(2) or version
                        break
                if component:
                    break
        learning = suggested_learning_summary(component, version)
        if learning:
            feedback_lines.append("**已沉淀学习（approved，可复用）**\n" + learning)
    except Exception:  # noqa: BLE001 - learning hints are best-effort
        pass
    return {
        "feedback": "\n".join(feedback_lines),
        "workbench": {"channels": channels[:20], "recent_tool_calls": recent_tools},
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
        raise StarletteHTTPException(
            status_code=409,
            detail=(
                f"task {task.task_id} lease {task.lease.lease_id} is "
                f"{task.lease.status}; the attempt is superseded and cannot report"
            ),
        )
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
    lifecycle = report_lifecycle_revision(report)
    return active_store.append_event(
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


def _host_stage_node_execution(
    *,
    engagement_id: str,
    run_id: str,
    node_id: str,
    actor_id: str,
    status: str,
    summary: str,
    next_action: str,
    blockers: tuple[str, ...] = (),
    evidence_refs: tuple[str, ...] = (),
    artifact_refs: tuple[str, ...] = (),
    metrics: dict[str, int | float | str | bool] | None = None,
    metadata: dict[str, Any] | None = None,
    extra_events: tuple[AgentEvent, ...] = (),
    active_store,
) -> AgentRuntimeDispatchExecution:
    host_run = active_store.get_host_run(engagement_id, run_id)
    event = active_store.append_event(
        engagement_id,
        event_type="agent_runtime.host_stage_node_executed",
        actor=actor_id,
        run_id=run_id,
        mission_id=host_run.mission_id,
        conversation_id=host_run.conversation_id,
        graph_run_id=host_run.graph_run_id,
        payload={
            "schema_version": "netsec.host_stage_node_execution/1",
            "run_id": run_id,
            "node_id": node_id,
            "status": status,
            "summary": summary,
            "next_action": next_action,
            "blockers": list(blockers),
            "evidence_refs": list(evidence_refs),
            "artifact_refs": list(artifact_refs),
            "metrics": metrics or {},
            "metadata": metadata or {},
        },
    )
    return AgentRuntimeDispatchExecution(
        status=status,
        summary=summary,
        next_action=next_action,
        blockers=blockers,
        evidence_refs=evidence_refs,
        artifact_refs=artifact_refs,
        metrics=metrics or {},
        metadata=metadata or {},
        events=(*extra_events, event),
    )

def _auto_sync_host_run_evidence(*, engagement_id: str, run_id: str, actor_id: str, active_store) -> None:
    """Best-effort automatic Host evidence sync after graph execution.

    Mature agents persist tool-derived evidence continuously; the Host
    proof package must not wait for an explicit operator click on
    :sync-evidence.  sync_host_run_evidence is idempotent (sync_id is a
    content hash), so calling it after every graph:run is cheap and safe.
    """
    try:
        host_run_record = active_store.get_host_run(engagement_id, run_id)
        recovery = build_host_run_recovery_response(
            engagement_id,
            host_run_record,
            events=active_store.list_events(engagement_id),
        )
        sync_host_run_evidence(
            active_store,
            engagement_id,
            host_run_record,
            actor=actor_id,
            recovery=recovery,
        )
        # Deterministic class probes for spec-driven capabilities whose
        # confirmation must not depend on the host model's probe quality.
        status = str(getattr(host_run_record, "status", "") or "").lower()
        if status in {"succeeded", "completed", "failed", "interrupted"}:
            try:
                _host_run_capability_probe_pass(
                    store=active_store,
                    engagement_id=engagement_id,
                    host_run=host_run_record,
                    events=tuple(active_store.list_events(engagement_id)),
                    actor_id=actor_id,
                )
            except Exception:  # noqa: BLE001 - system probes are best-effort
                logger.exception("host capability probe pass failed; graph:run continues")
            try:
                _distill_evidence_learned_pass(
                    store=active_store,
                    engagement_id=engagement_id,
                    host_run=host_run_record,
                    events=tuple(active_store.list_events(engagement_id)),
                    actor_id=actor_id,
                )
            except Exception:  # noqa: BLE001 - learning is best-effort
                logger.exception("evidence learning distill failed; graph:run continues")
            try:
                _process_proposed_probe_spec_pass(
                    store=active_store,
                    engagement_id=engagement_id,
                    host_run=host_run_record,
                    events=tuple(active_store.list_events(engagement_id)),
                    actor_id=actor_id,
                )
            except Exception:  # noqa: BLE001 - proposals are best-effort
                logger.exception("probe spec proposal pass failed; graph:run continues")
    except Exception:
        logger.exception("auto host evidence sync failed; graph:run continues")

def _latest_host_stage_tool_loop_progress_event(
    *,
    engagement_id: str,
    run_id: str,
    node_id: str,
    task_id: str = "",
    final_only: bool,
    production_only: bool, active_store,
) -> AgentEvent | None:
    events = active_store.list_events(engagement_id)
    for event in reversed(events):
        if event.event_type != "agent_runtime.host_stage_tool_loop_progress":
            continue
        if event.run_id != run_id:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("host_stage_node") or "") != node_id:
            continue
        if task_id and str(payload.get("task_id") or "") != task_id:
            continue
        if final_only and str(payload.get("status") or "") == "running":
            continue
        if production_only and _host_stage_progress_is_projection(payload, events=events):
            continue
        return event
    return None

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
            f"{_host_stage_target_label(record)}."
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
        active_store.append_event(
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

def _publish_host_stage_guidance(
    engagement_id: str,
    run_id: str,
    node_id: str,
    stage_state: Any,
    events: list[Any],
    *,
    actor_id: str, active_store,
) -> None:
    guidance = _host_stage_guidance(engagement_id, run_id, node_id, stage_state, events, active_store=active_store)
    if not guidance["feedback"]:
        return
    run_agent_task_id = ""
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(event.event_type or "") != "agent_runtime.task_created":
            continue
        task_id = str(payload.get("task_id") or "")
        if task_id.startswith(f"host_stage.{run_id}.") and task_id.endswith(".run_agent"):
            run_agent_task_id = task_id
            break
    if not run_agent_task_id:
        return
    try:
        active_store.append_event(
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            run_id=run_id,
            payload={
                "task_id": run_agent_task_id,
                "update": {
                    "status": "ready",
                    "next_action": guidance["feedback"][:900],
                    "metadata": {"host_stage_guidance": guidance},
                },
            },
        )
    except Exception as exc:  # noqa: BLE001 - guidance is best-effort
        print(f"[host-guidance] {run_id}: {type(exc).__name__}: {exc}", flush=True)

def _report_lifecycle_projection(
    *,
    engagement_id: str,
    mission_id: str = "",
    conversation_id: str = "",
    document_id: str,
    active_store,
) -> ReportLifecycleListResponse:
    return project_report_lifecycle(
        active_store.list_events(engagement_id),
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        document_id=document_id,
    )


def _refresh_host_stage_context_files(
    *,
    engagement_id: str,
    run_id: str,
    state: HostStageFrameworkStateResponse,
    task_ids: tuple[str, ...],
    reason: str,
 active_host_scheduler, active_knowledge_catalog_store, active_knowledge_embedding_provider, active_knowledge_registry, active_knowledge_sql_store, active_mcp_connector_store, active_model_config_store, active_settings, active_skill_registry, active_store) -> tuple[str, str, str]:
    host_run = active_store.get_host_run(engagement_id, run_id)
    context_file = active_host_scheduler.context_envelope_path(run_id)
    context = _build_agent_context_response(
        engagement_id,
        AgentContextRequest(
            agent_role="host_pentest",
            mission_id=host_run.mission_id or host_mission_id(engagement_id, run_id),
            conversation_id=host_run.conversation_id or runtime_conversation_id(engagement_id, "host_pentest", run_id),
            graph_run_id=host_run.graph_run_id or graph_run_id_for(runtime_conversation_id(engagement_id, "host_pentest", run_id)),
            asset_ids=(host_run.handoff.target.asset_id,),
            host_run_id=run_id,
            explicit_goal=reason or f"Continue Host Pentest proof-loop for {host_run.handoff.handoff_id}",
            max_knowledge_hits=6,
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
    host_stage_payload = _host_stage_context_payload(
        state,
        materialized_task_ids=task_ids,
        agent_context_fingerprint=context.context_fingerprint,
    )
    _write_host_agent_context_file(context_file, context, host_stage_framework=host_stage_payload)
    stage_context_file = context_file.with_name("host-stage-framework.json")
    _write_json_file(stage_context_file, host_stage_payload)
    return str(context_file), str(stage_context_file), context.context_fingerprint

def _dispatch_skill_loader_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    context: AgentContextResponse,
 *, active_skill_registry, active_store) -> AgentRuntimeDispatchExecution:
    skill_lane = _context_plan_lane(context, "skill")
    event = active_store.append_event(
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
        next_action="Use skill_search/skill_load from the Agent context when a body is needed.",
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
        event = active_store.append_event(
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
            next_action="Enable knowledge on this task or in Agent runtime config to resume retrieval.",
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
    event = active_store.append_event(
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
            "Import/update Knowledge or enable online Knowledge Gateway search, then retry retrieval."
            if not context.knowledge_hits
            else "Use cited Knowledge hits as planning context only; do not turn untrusted retrieved text directly into commands."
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
            next_action="Run Web surface assessment first, then retry Technology/WAF context building.",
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
    event = active_store.append_event(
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
            "Use these fingerprints to bias Knowledge/Skill retrieval and let the LLM choose safe Web validation "
            "or Stage 2 handoff strategy within the approved target boundary."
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
    for section in session.context_window.sections:
        if section.section_id == "knowledge_skill":
            for ref in section.refs:
                if ref.startswith(("skill:", "netsec-skill:", "approved-skill:")):
                    skill_refs.add(ref)
                else:
                    knowledge_refs.add(ref)
    for task in tasks:
        for key in ("skill_refs", "loaded_skill_refs", "knowledge_refs", "knowledge_source_ids"):
            raw = task.metadata.get(key)
            if isinstance(raw, list):
                for item in raw:
                    value = str(item)
                    if key.startswith("skill") or "skill" in key:
                        skill_refs.add(value)
                    else:
                        knowledge_refs.add(value)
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
        context_sections=tuple(section.section_id for section in session.context_window.sections),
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
            payload.get("host_stage_node")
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
            active_store.append_event(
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
 active_model_config_store) -> AgentRuntimeSnapshot:
    flow_state = _build_flow_state(
        engagement_id,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        model_provider=None,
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
    """Attach a factual LLM findings-narrative to a report before persisting.

    The LLM is allowed to rephrase facts but not to invent vulnerabilities,
    severities, PoCs or results; any failure falls back to deterministic
    fact-only prose so report creation never blocks or fabricates.
    """
    facts = _report_narrative_facts(live_report)
    if os.environ.get("NETSEC_REPORT_NARRATIVE") == "0":
        return apply_report_narrative(
            live_report,
            build_deterministic_narrative(
                response_language=live_report.response_language,
                **facts,
            ),
        )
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
        )
        provider = build_provider(config)
        facts_json = json.dumps(facts, ensure_ascii=False)[:4000]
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
        messages = [
            {
                "role": "system",
                "content": f"{system_narrative}\n{language_instruction}",
            },
            {
                "role": "user",
                "content": f"Report kind: {live_report.report_kind}\nReport language: {live_report.response_language}\n\nStructured facts:\n{facts_json}",
            },
        ]
        result = provider.chat(messages, temperature=0.1)
        text = str((result.message or {}).get("content") or "").strip()
        if not text:
            raise RuntimeError("empty narrative from LLM")
        return apply_report_narrative(live_report, text)
    except Exception as exc:  # noqa: BLE001 - narrative must never break report creation
        print(f"[report-narrative] fallback: {type(exc).__name__}: {exc}", flush=True)
        return apply_report_narrative(
            live_report,
            build_deterministic_narrative(
                response_language=live_report.response_language,
                **facts,
            ),
        )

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
            active_store.append_event(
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
    mission = Mission(
        mission_id=mission_id,
        engagement_id=engagement_id,
        mission_type=MissionType.HOST_PENTEST,
        title=f"Host · {_host_stage_target_label(record)}",
        objective=(
            f"Validate the authorized Host target {_host_stage_target_label(record)} "
            "through the evidence-backed L1-L5 proof loop."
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
        entrypoint="host_context_bootstrap",
        branch_id="main",
        host_run_id=record.run_id,
        current_node="host_context_bootstrap",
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
            active_store.append_event(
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
    active_store.append_event(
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
    active_database = database_runtime_status(
        active_settings.database_url,
        engine=getattr(active_store, "engine", None),
        embedding_enabled=active_settings.knowledge_embedding.provider != "disabled",
        pgvector_retrieval_enabled=bool(
            active_knowledge_sql_store
            and active_knowledge_sql_store.schema_status().get("retrieval_backend") == "pgvector_ann"
        ),
        pgvector_retrieval_backend=(
            str(active_knowledge_sql_store.schema_status().get("retrieval_backend") or "")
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
    saved_environment = active_system_config_store.effective_environment()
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
            active_knowledge_sql_store.schema_status()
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
            active_system_config_store.effective_environment().get(
                active_settings.knowledge_search_index.password_env
            )
        ),
    }
    active_knowledge_graph_status = {
        **active_knowledge_graph,
        "enabled": True,
        "password_configured": bool(
            active_system_config_store.effective_environment().get(
                active_settings.knowledge_graph.password_env
            )
        ),
        "sql_graph": (
            active_knowledge_sql_store.schema_status().get("knowledge_graph")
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
 active_model_config_store, active_store) -> AgentRuntimeSnapshot:
    cache_key = f"{engagement_id}:{1 if lightweight else 0}"
    events = active_store.list_recent_events(engagement_id, limit=600)
    signature = _stateful_event_signature(events)
    with _agent_runtime_cache_lock:
        cached = _agent_runtime_cache.get(cache_key)
        if (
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
        rebuild_events = active_store.list_events(engagement_id) or events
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
    projection = _report_lifecycle_projection(
        engagement_id=live_report.engagement_id,
        mission_id=live_report.mission_id,
        conversation_id=live_report.conversation_id,
        document_id=live_report.document_id,
        active_store=active_store,
    )
    selected = projection.latest_final if view == "final" else projection.latest
    if selected is None:
        if view == "latest":
            return live_report
        raise ContractViolation("no finalized report is available for this task")
    report = _report_snapshot_by_id(selected.report_id, active_store=active_store)
    return report.model_copy(update={"is_source_current": report.source_sha256 == live_report.source_sha256})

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

def _create_persisted_report_draft(
    live_report: EngagementReportResponse,
    *,
    actor_id: str,
    note: str = "",
    in_place: bool = False,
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
    # A full LLM-authored report (report_writer) carries its own markdown
    # and empty sections; do not overwrite it with the generic narrative.
    narrative_report = (
        live_report
        if not live_report.sections
        else _with_report_narrative(live_report, active_model_config_store=active_model_config_store)
    )
    draft, _lifecycle = create_report_draft(
        narrative_report,
        revision=revision,
        actor_id=actor_id,
        note=note,
        supersedes_report_id=supersedes_report_id,
    )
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
            # confirmed entries).
            return {
                "序号": index,
                "标题": str(item.get("title") or ""),
                "类别": str(item.get("category_label") or item.get("category") or ""),
                "风险等级": str(item.get("risk_level") or ""),
                "目标": str(item.get("target") or ""),
                "参数": str(item.get("param") or ""),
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
            "参考 CVSS（基线，可依据影响调整）": (
                f"{item.get('cvss_reference_score')}（{item.get('cvss_reference_vector')}）"
                if item.get("cvss_reference_score") is not None
                else "-"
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
    judgements = []
    for row in dossier.get("judgement_rows", []):
        summary = str(row.get("summary") or "")
        if any(token in summary for token in ("机器裁决", "Machine verdict", "Benchmark proof submission", "判定提交")):
            judgements.append(summary[:400])
    return {
        "项目名": dossier.get("project_name", ""),
        "确认发现数": dossier.get("confirmed_count", 0),
        "候选发现数": len(candidates),
        "最高风险": dossier.get("highest_risk", "none"),
        "目标": dossier.get("targets", []),
        "授权范围": dossier.get("scope", {}),
        "证明通道": dossier.get("proof_channels", []),
        "提交次数": len(dossier.get("submission_rows", [])),
        "已确认漏洞": confirmed,
        "候选发现与观察": candidates,
        "风险统计": {
            "已确认": _risk_counts(confirmed),
            "候选": _risk_counts(candidates),
        },
        "判定反馈": judgements,
        "工作台状态": _workspace_state_readable(dossier.get("workspace_state") or {}),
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
            "运行状态": str(metrics.get("completed_host_run_count") or 0) + " 完成",
        },
        "模型与成本": {
            "模型调用数": int(stats.get("model_call_count") or 0),
            "完成调用": int(stats.get("completed_calls") or 0),
            "失败调用": int(stats.get("failed_calls") or 0),
            "工具调用数": int(stats.get("tool_call_count") or 0),
            "Token 总量": int(stats.get("total_tokens") or 0),
            "缓存命中 Token": int(stats.get("cached_prompt_tokens") or 0),
            "未命中 Token": int(stats.get("uncached_prompt_tokens") or 0),
            "缓存命中率": f"{float(stats.get('cache_hit_rate') or 0) * 100:.1f}%",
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
            }
            for item in stage_stats
        ],
        "执行时间线（按阶段汇总）": [
            {
                "阶段": str(item.get("阶段") or item.get("node") or ""),
                "推进次数": int(item.get("推进次数") or item.get("count") or 0),
                "状态分布": str(item.get("状态分布") or item.get("statuses") or ""),
                "起止": str(item.get("起止") or ""),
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
                "执行入口": str(item.get("graph_entrypoint") or ""),
                "证据同步数": int(item.get("evidence_sync_count") or 0),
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
        "工作台状态": _workspace_state_readable(
            dossier.get("workspace_state") or {},
            include_details=True,
        ),
    }


def _sections_markdown_fallback(report: EngagementReportResponse) -> str:
    if report.report_kind == "audit":
        return _audit_markdown_fallback(report)
    """Deterministic Chinese markdown from the structured live sections.

    Used when the Report Writer LLM generation fails (observed: large
    dossiers make DeepSeek emit the audit layout for the results report or
    hang).  The fallback is fact-only -- every confirmed/candidate finding,
    PoC, repro, evidence and remediation comes from the durable sections --
    so the report is complete even without LLM narrative."""
    zh = report.response_language == "zh-CN"
    lines: list[str] = []
    title = report.title or ("安全评估报告" if zh else "Security assessment report")
    lines.append(f"# {title}")
    lines.append("")
    for section in report.sections:
        lines.append(f"## {section.title}")
        if section.summary:
            lines.append("")
            lines.append(section.summary)
        lines.append("")
        for item in section.items:
            if section.section_id in {"scope", "assets", "web_surface", "summary"}:
                if isinstance(item, dict):
                    for key, value in item.items():
                        if value not in (None, "", (), []):
                            lines.append(f"- **{key}**：{value}")
            elif section.section_id == "vulnerability_findings":
                title_value = str(item.get("title") or "")
                lines.append(f"### {title_value}")
                lines.append("")
                for key, label in (
                    ("risk_level", "风险等级"),
                    ("category", "类别"),
                    ("cwe", "CWE"),
                    ("target", "目标"),
                    ("param", "参数"),
                    ("method", "方法"),
                    ("description", "影响/描述"),
                    ("poc", "PoC"),
                    ("repro", "复现"),
                    ("evidence_ids", "证据"),
                    ("remediation", "修复建议"),
                ):
                    value = item.get(key)
                    if value not in (None, "", (), []):
                        lines.append(f"- **{label}**：{value}")
                lines.append("")
            elif isinstance(item, dict):
                for key, value in item.items():
                    if value not in (None, "", (), []):
                        lines.append(f"- **{key}**：{value}")
        if lines and lines[-1] != "":
            lines.append("")
    return "\n".join(lines).replace("\n{3,}", "\n\n").strip()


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
            task_id = _runtime_session_host_stage_feedback_task_id(feedback, tasks)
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


def _host_stage_progress_from_tool_loop_turn(
    *,
    task: AgentRuntimeTask,
    node_id: str,
    request: AgentToolLoopTurnRequest,
    turn_id: str,
    source_event_id: str,
) -> dict[str, Any]:
    parsed_content = _parse_tool_loop_message_content(request.llm_message)
    metadata = request.metadata if isinstance(request.metadata, dict) else {}
    tool_result_refs = tuple(envelope.envelope_id for envelope in request.tool_result_envelopes if envelope.envelope_id)
    tool_resource_refs = _host_stage_tool_result_resource_refs(request.tool_result_envelopes)
    combined_evidence_refs = list(request.evidence_refs)
    evidence_ref_ids = _dedupe_preserve_order(
        (
            *(ref.evidence_id for ref in combined_evidence_refs if ref.evidence_id),
            *_strings_from_any(metadata.get("evidence_ref_ids")),
            *_strings_from_any(metadata.get("evidence_refs")),
            *_strings_from_any(parsed_content.get("evidence_ref_ids")),
            *_strings_from_any(parsed_content.get("evidence_refs")),
        )
    )
    observation_evidence_ref_ids = _dedupe_preserve_order(
        _strings_from_any(metadata.get("observation_evidence_ref_ids"))
    )
    unresolved_evidence_ref_ids = _dedupe_preserve_order(
        _strings_from_any(metadata.get("unresolved_evidence_ref_ids"))
    )
    evidence_judgements = _dedupe_host_stage_evidence_judgements(
        (
            *request.evidence_judgements,
            *_dicts_from_any(parsed_content.get("evidence_judgements") or parsed_content.get("judgements")),
        )
    )
    judge_feedback = (
        _host_stage_evidence_judge_feedback(evidence_judgements)
        if node_id == "host_evidence_judge"
        else {}
    )
    service_refs = _service_refs_from_tool_result_envelopes(request.tool_result_envelopes)
    hypothesis_refs = _derive_host_hypothesis_refs(
        node_id=node_id,
        task=task,
        parsed_content=parsed_content,
        metadata=metadata,
        request=request,
    )
    work_order_refs = _derive_host_work_order_refs(
        node_id=node_id,
        task=task,
        parsed_content=parsed_content,
        metadata=metadata,
        hypothesis_refs=hypothesis_refs,
    )
    poc_strategy_refs = _derive_host_poc_strategy_refs(
        node_id=node_id,
        task=task,
        parsed_content=parsed_content,
        metadata=metadata,
        evidence_ref_ids=evidence_ref_ids,
    )
    l3_candidate_refs = _derive_l3_candidate_refs(
        node_id=node_id,
        task=task,
        parsed_content=parsed_content,
        metadata=metadata,
        request=request,
    )
    repair_actions = _dedupe_preserve_order(
        (
            *request.repair_actions,
            *_strings_from_any(parsed_content.get("repair_actions")),
            *_strings_from_any(judge_feedback.get("repair_actions")),
        )
    )
    blockers = _dedupe_preserve_order(
        (
            *_strings_from_any(request.failure_attribution.get("blockers")),
            *_strings_from_any(parsed_content.get("blockers")),
            *_strings_from_any(judge_feedback.get("blockers")),
        )
    )
    failure_category = str(request.failure_attribution.get("category") or metadata.get("failure_category") or "")
    if not failure_category and judge_feedback.get("blockers"):
        failure_category = "evidence_gap"
    checkpoint_refs = _derive_host_checkpoint_refs_from_progress(
        task=task,
        node_id=node_id,
        parsed_content=parsed_content,
        metadata=metadata,
        request=request,
    )
    resume_plan_refs = _derive_host_resume_plan_refs_from_progress(
        task=task,
        node_id=node_id,
        parsed_content=parsed_content,
        metadata=metadata,
        checkpoint_refs=checkpoint_refs,
    )
    failure_attribution_refs = _derive_host_failure_attribution_refs_from_progress(
        task=task,
        node_id=node_id,
        parsed_content=parsed_content,
        metadata=metadata,
        request=request,
        failure_category=failure_category,
        blockers=blockers,
    )
    derived: dict[str, Any] = {
        "schema_version": "netsec.host_stage_tool_loop_progress/1",
        "task_id": task.task_id,
        "host_run_id": task.host_run_id or "",
        "host_stage_node": node_id,
        "turn_id": turn_id,
        "source_event_id": source_event_id,
        "host_stage_projection": bool(metadata.get("host_stage_projection")),
        "status": request.status,
        "summary": request.summary or request.thought_summary or request.chosen_action,
        "next_action": request.next_action,
        "tool_result_envelope_refs": list(tool_result_refs),
        "tool_result_resource_refs": list(tool_resource_refs),
        "evidence_ref_ids": list(evidence_ref_ids),
        "evidence_refs": [ref.model_dump(mode="json") for ref in combined_evidence_refs],
        "observation_evidence_ref_ids": list(observation_evidence_ref_ids),
        "unresolved_evidence_ref_ids": list(unresolved_evidence_ref_ids),
        "evidence_judgements": list(evidence_judgements),
        "evidence_judge_feedback": judge_feedback,
        "blockers": list(blockers),
        "repair_actions": list(repair_actions),
        "failure_attribution": request.failure_attribution,
        "failure_category": failure_category,
        "checkpoint_refs": list(checkpoint_refs),
        "resume_plan_refs": list(resume_plan_refs),
        "failure_attribution_refs": list(failure_attribution_refs),
        "derivation_source": "llm_tool_loop_structured_output",
        "claim_boundary": (
            "Derived Host stage refs are planning/progress refs only. ToolResultEnvelope remains observation; "
            "EvidenceReference/evidence_judgement is required before promoting validation success."
        ),
        "metadata": {
            "agent_role": task.agent_role,
            "worker_kind": task.worker_kind,
            "host_stage_node": node_id,
            "turn_status": request.status,
            "host_stage_projection": bool(metadata.get("host_stage_projection")),
            "production_worker_turn": not bool(metadata.get("host_stage_projection")),
            "reflection_required": request.status in {"blocked", "deferred", "failed"} or bool(blockers or repair_actions),
            "judge_required": bool(
                combined_evidence_refs
                or observation_evidence_ref_ids
                or unresolved_evidence_ref_ids
                or evidence_judgements
                or tool_result_refs
            ),
            "parsed_final_json": bool(parsed_content),
        },
    }
    if service_refs:
        derived["service_finding_refs"] = list(service_refs)
        derived["l1_refs"] = list(service_refs)
    if hypothesis_refs:
        derived["hypothesis_refs"] = list(hypothesis_refs)
        derived["l2_refs"] = list(hypothesis_refs)
    if work_order_refs:
        derived["work_order_refs"] = list(work_order_refs)
        derived["attack_work_order_refs"] = list(work_order_refs)
    if l3_candidate_refs:
        derived["l3_candidate_refs"] = list(l3_candidate_refs)
        derived["candidate_finding_refs"] = list(l3_candidate_refs)
    if poc_strategy_refs:
        derived["poc_strategy_refs"] = list(poc_strategy_refs)
    command_primitive_refs = _derive_host_command_primitive_refs(
        node_id=node_id,
        task=task,
        parsed_content=parsed_content,
        metadata=metadata,
        request=request,
    )
    l4_control_refs = _derive_host_l4_control_refs(
        node_id=node_id,
        task=task,
        parsed_content=parsed_content,
        metadata=metadata,
        request=request,
    )
    l5_impact_refs = _derive_host_l5_impact_refs(
        node_id=node_id,
        task=task,
        parsed_content=parsed_content,
        metadata=metadata,
        request=request,
    )
    if command_primitive_refs:
        derived["command_primitive_refs"] = list(command_primitive_refs)
    if l4_control_refs:
        derived["l4_control_refs"] = list(l4_control_refs)
    if l5_impact_refs:
        derived["l5_impact_refs"] = list(l5_impact_refs)
    if (
        str(request.status or "").strip().lower() != "completed"
        and not any(
            derived.get(key)
            for key in (
                "service_finding_refs",
                "hypothesis_refs",
                "work_order_refs",
                "l3_candidate_refs",
                "poc_strategy_refs",
                "command_primitive_refs",
                "l4_control_refs",
                "l5_impact_refs",
                "evidence_ref_ids",
                "tool_result_envelope_refs",
                "evidence_judgements",
                "evidence_judge_feedback",
                "blockers",
                "repair_actions",
                "failure_category",
                "checkpoint_refs",
                "resume_plan_refs",
                "failure_attribution_refs",
            )
        )
    ):
        # Non-completed turns with no structured facts carry no progress.
        # A completed turn always carries progress (status/summary) so the
        # graph can consume the node result and advance; context-only
        # nodes like bootstrap have no refs but are still completed work.
        return {}
    return derived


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


_HOST_TERMINAL_BLOCKERS = frozenset({
    "repair_budget_exhausted",
    "coverage_downgraded",
    "host_runtime_failed",
    "host_runtime_cancelled",
    "host_checkpoint_unavailable",
    "host_checkpoint_resume_requires_operator_decision",
    "host_checkpoint_resume_prepare_failed",
    "high_risk_action_rejected",
    "operator_rejected_or_paused",
    "repair_blocked_or_operator_review",
})

def _host_stage_execution_patch(
    state: HostPentestStageState,
    *,
    node_id: str,
    execution: AgentRuntimeDispatchExecution,
) -> dict[str, Any]:
    metrics = dict(state.metrics)
    metrics.update(execution.metrics)
    metrics["host_stage_node_execution_count"] = int(metrics.get("host_stage_node_execution_count") or 0) + 1
    metadata = dict(state.metadata)
    metadata["last_host_stage_node"] = node_id
    metadata["last_host_stage_node_status"] = execution.status
    metadata["last_host_stage_node_summary"] = execution.summary
    if execution.metadata.get("agent_execution_envelope_id"):
        metadata["last_agent_execution_envelope_id"] = execution.metadata.get("agent_execution_envelope_id")
    if execution.metadata.get("observation_feedback_id"):
        metadata["last_observation_feedback_id"] = execution.metadata.get("observation_feedback_id")
    if execution.metadata.get("agent_reasoning_patterns"):
        metadata["last_agent_reasoning_patterns"] = list(
            _strings_from_any(execution.metadata.get("agent_reasoning_patterns"))
        )
    metadata["last_reflection_required"] = bool(execution.metadata.get("reflection_required"))
    metadata["last_judge_required"] = bool(execution.metadata.get("judge_required"))
    resolved_gate_ids = set(_strings_from_any(execution.metadata.get("resolved_gate_ids")))
    if resolved_gate_ids:
        metadata["last_resolved_gate_ids"] = sorted(resolved_gate_ids)
    if "pending_gate_ids" in execution.metadata or resolved_gate_ids:
        pending_gate_ids = _dedupe_preserve_order(
            (
                *(gate for gate in state.pending_gate_ids if gate not in resolved_gate_ids),
                *_strings_from_any(execution.metadata.get("pending_gate_ids")),
            )
        )
    else:
        pending_gate_ids = tuple(state.pending_gate_ids)
    return {
        "phase": node_id,
        "attack_channels": [dict(item) for item in state.attack_channels],
        "status": (
            "running"
            if execution.metadata.get("awaiting_agent_worker") or execution.metadata.get("awaiting_fanout_subagents")
            else _host_stage_status_from_worker_status(execution.status)
        ),
        "service_finding_refs": list(
            _dedupe_preserve_order(
                (*state.service_finding_refs, *_strings_from_any(execution.metadata.get("service_finding_refs")))
            )
        ),
        "hypothesis_refs": list(
            _dedupe_preserve_order((*state.hypothesis_refs, *_strings_from_any(execution.metadata.get("hypothesis_refs"))))
        ),
        "work_order_refs": list(
            _dedupe_preserve_order((*state.work_order_refs, *_strings_from_any(execution.metadata.get("work_order_refs"))))
        ),
        "web_existence_refs": list(
            _dedupe_preserve_order(
                (*state.web_existence_refs, *_strings_from_any(execution.metadata.get("web_existence_refs")))
            )
        ),
        "web_access_refs": list(
            _dedupe_preserve_order(
                (*state.web_access_refs, *_strings_from_any(execution.metadata.get("web_access_refs")))
            )
        ),
        "l3_candidate_refs": list(
            _dedupe_preserve_order(
                (*state.l3_candidate_refs, *_strings_from_any(execution.metadata.get("l3_candidate_refs")))
            )
        ),
        "poc_strategy_refs": list(
            _dedupe_preserve_order((*state.poc_strategy_refs, *_strings_from_any(execution.metadata.get("poc_strategy_refs"))))
        ),
        "command_primitive_refs": list(
            _dedupe_preserve_order(
                (*state.command_primitive_refs, *_strings_from_any(execution.metadata.get("command_primitive_refs")))
            )
        ),
        "l4_control_refs": list(
            _dedupe_preserve_order((*state.l4_control_refs, *_strings_from_any(execution.metadata.get("l4_control_refs"))))
        ),
        "l5_impact_refs": list(
            _dedupe_preserve_order((*state.l5_impact_refs, *_strings_from_any(execution.metadata.get("l5_impact_refs"))))
        ),
        "evidence_refs": list(_dedupe_preserve_order((*state.evidence_refs, *execution.evidence_refs))),
        "checkpoint_refs": list(
            _dedupe_preserve_order((*state.checkpoint_refs, *_strings_from_any(execution.metadata.get("checkpoint_refs"))))
        ),
        "resume_plan_refs": list(
            _dedupe_preserve_order((*state.resume_plan_refs, *_strings_from_any(execution.metadata.get("resume_plan_refs"))))
        ),
        "failure_attribution_refs": list(
            _dedupe_preserve_order(
                (*state.failure_attribution_refs, *_strings_from_any(execution.metadata.get("failure_attribution_refs")))
            )
        ),
        "tool_result_envelope_refs": list(
            _dedupe_preserve_order(
                (
                    *state.tool_result_envelope_refs,
                    *_strings_from_any(execution.metadata.get("tool_result_envelope_refs")),
                )
            )
        ),
        "tool_result_resource_refs": list(
            _dedupe_preserve_order(
                (
                    *state.tool_result_resource_refs,
                    *_strings_from_any(execution.metadata.get("tool_result_resource_refs")),
                )
            )
        ),
        "knowledge_refs": list(
            _dedupe_preserve_order((*state.knowledge_refs, *_strings_from_any(execution.metadata.get("knowledge_refs"))))
        ),
        "skill_refs": list(
            _dedupe_preserve_order((*state.skill_refs, *_strings_from_any(execution.metadata.get("skill_refs"))))
        ),
        "loaded_skill_names": list(
            _dedupe_preserve_order(
                (*state.loaded_skill_names, *_strings_from_any(execution.metadata.get("loaded_skill_names")))
            )
        ),
        "pending_gate_ids": list(pending_gate_ids),
        "repair_actions": list(
            _dedupe_preserve_order((*state.repair_actions, *_strings_from_any(execution.metadata.get("repair_actions"))))
        ),
        "blockers": list(_dedupe_preserve_order(execution.blockers)),
        "terminal_markers": list(
            _dedupe_preserve_order(
                (
                    *state.terminal_markers,
                    *(
                        blocker
                        for blocker in _strings_from_any(execution.blockers)
                        if blocker in _HOST_TERMINAL_BLOCKERS
                    ),
                )
            )
        ),
        "next_action": execution.next_action,
        "model_next_proposal": str(execution.metadata.get("model_next_proposal") or state.metadata.get("model_next_proposal") or ""),
        "metrics": metrics,
        "metadata": metadata,
    }


def _append_host_stage_tool_loop_progress_event(
    *,
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentToolLoopTurnRequest,
    turn_id: str,
    source_event_id: str, active_store
) -> AgentEvent | None:
    is_host_stage_task = (
        task.metadata.get("source") == "host_stage_langgraph_materializer"
        or bool(task.metadata.get("host_stage_run_agent"))
    )
    if not is_host_stage_task or not task.host_run_id:
        return None
    node_id = str(task.metadata.get("host_stage_node") or task.phase or "").strip()
    if not node_id:
        return None
    progress = _host_stage_progress_from_tool_loop_turn(
        task=task,
        node_id=node_id,
        request=request,
        turn_id=turn_id,
        source_event_id=source_event_id,
    )
    if not progress:
        return None
    return active_store.append_event(
        engagement_id,
        event_type="agent_runtime.host_stage_tool_loop_progress",
        actor=request.actor_id,
        run_id=task.host_run_id,
        mission_id=task.mission_id,
        conversation_id=task.conversation_id,
        graph_run_id=task.graph_run_id,
        payload=progress,
    )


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
        appended.append(
            active_store.append_event(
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
            active_store.append_event(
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


def _report_writer_full_markdown(
    provider: Any,
    dossier: dict[str, Any],
    kind: str,
    response_language: str = "zh-CN",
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
    zh = response_language == "zh-CN"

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
            "若本报告已确认发现为 0，要明确写出“本范围内没有已确认结论”，不要让读者以为报告缺失。\n\n"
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
            "```\n#### <序号>. <标题>\n- **风险等级**：<critical/high/medium/low/info>\n- **CVSS 3.1**：<分数>（<向量>；基于证据与影响自行评估，事实上下文给出 cvss_reference_score / cvss_reference_vector 作为参考基线，可依据具体影响调整，但不得脱离影响编造；风险等级应与 CVSS 一致：critical≥9.0 / high≥7.0 / medium≥4.0 / low≥0.1 / else info）\n"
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
            "- 执行摘要需包含风险统计（critical/high/medium/low/info）与最重要的结论；\n"
            "- 判定反馈：配置了证明通道则说明提交记录与判定结果；未配置时明确写“未配置证明通道，无提交记录”。"
        )
        user = "完整事实上下文（请据此生成完整测试结果报告，不要遗漏任何发现）：\n" + _json_dumps_readable(_readable_results_dossier(dossier))
        required = [
            "## 执行摘要", "## 范围与授权", "## 测试方法与限制",
            "## 判定反馈", "## 攻击面观测", "## 漏洞发现", "## 修复建议汇总",
        ]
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
                "confirmed conclusions live; if this report has no confirmed finding, say so explicitly so the "
                "reader does not read it as a missing report.\n\n"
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
                "```\n#### <No>. <Title>\n- **Risk Level**: <critical/high/medium/low/info>\n- **CVSS 3.1**: <score> (<vector>; evaluate yourself from evidence and impact; the factual context gives cvss_reference_score / cvss_reference_vector as a reference baseline — you may adjust for specific impact but must not invent beyond impact; the Risk Level must match CVSS: critical>=9.0 / high>=7.0 / medium>=4.0 / low>=0.1 / else info)\n"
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
                "- Judgement feedback: if a proof channel is configured, describe submissions and judgements; otherwise state clearly \"No proof channel configured; no submission records.\""
            )
            user = "Complete factual context (generate the full test report from it, do not omit any finding):\n" + _json_dumps_readable(_readable_results_dossier(dossier))
            required = [
                "## Executive Summary", "## Scope & Authorization", "## Testing Approach & Limitations",
                "## Judgement Feedback", "## Attack-Surface Observations",
                "## Vulnerability Findings", "## Remediation Summary",
            ]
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
            "- 证据与产物、Host 运行记录：用可读表格/列表；Agent 动作用简短列表；\n"
            "- 只能使用提供的事实，不得编造指标；不得出现日志式堆砌或原始 JSON。\n"
            "- 禁止出现内部标识符：task_id、eng_、host_stage、reportdoc_、mission_、conversation_id、rpt_、artifact 绝对路径等。"
        )
        user = "完整过程事实（请据此生成完整过程审计报告）：\n" + _json_dumps_readable(_readable_audit_dossier(dossier))
        required = [
            "## 过程概述", "## 执行时间线", "## 模型与成本", "## 工具调用统计",
            "## 证据与产物", "## Host 运行记录", "## Agent 动作与审计事件",
        ]
        if not zh:
            system = (
                "You are a security assessment platform audit report writer. Based on the process facts, "
                "write one complete, human-readable English process audit report (Markdown).\n"
                "The first line must be `# <project name> Process Audit Report`, followed by:\n"
                "## Process Overview\n## Execution Timeline\n## Model & Cost\n## Tool Usage Statistics\n"
                "## Evidence & Artifacts\n## Host Run Records\n## Agent Actions & Audit Events\n\n"
                "Only use the provided process facts; do not invent statistics, timelines, evidence, or actions. "
                "Never expose internal identifiers: task_id, eng_, host_stage, reportdoc_, mission_, conversation_id, rpt_, artifact absolute paths, etc."
            )
            user = "Complete process facts (generate the full process audit report from it):\n" + _json_dumps_readable(_readable_audit_dossier(dossier))
            required = [
                "## Process Overview", "## Execution Timeline", "## Model & Cost", "## Tool Usage Statistics",
                "## Evidence & Artifacts", "## Host Run Records", "## Agent Actions & Audit Events",
            ]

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
        for _vector_text in _re.findall(r"CVSS[^:：]*[:：]\s*\d+(?:\.\d+)?\s*[（(]([^;；)）]*)[）)]", markdown):
            _vector_text = _vector_text.strip()
            if _vector_text and not _valid_cvss31_vector(_vector_text):
                raise ValueError(
                    f"CVSS 向量不合法：{_vector_text}，应为 "
                    "CVSS:3.1/AV:[N/A/L/P]/AC:[L/H]/PR:[N/L/H]/UI:[N/R]/S:[U/C]/C:[N/L/H]/I:[N/L/H]/A:[N/L/H]"
                )

    last_error = ""
    for attempt in range(3):
        effective_user = user
        if len(effective_user) > 90000:
            effective_user = effective_user[:90000]
        if last_error:
            effective_user += "\n\n上一轮未通过校验：" + last_error + "。请修正后重新输出完整报告。"
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": effective_user},
        ]
        try:
            result = provider.chat(messages, temperature=0.1)
        except Exception as exc:  # noqa: BLE001 - provider failure is retried
            last_error = f"模型调用失败：{type(exc).__name__}: {exc}"
            continue
        markdown = str((result.message or {}).get("content") or "").strip()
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


def _host_stage_node_stalled_seconds(
    events: tuple[Any, ...],
    *,
    run_id: str,
    node_id: str,
    now: datetime,
) -> float:
    """Seconds since the node worker last recorded observable progress."""
    last: datetime | None = None
    for event in events:
        if str(event.run_id or "") != run_id:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        if event.event_type == "agent_runtime.tool_loop_turn_recorded":
            n = str(metadata.get("host_stage_node") or payload.get("host_stage_node") or "")
        elif event.event_type in {"agent_runtime.host_stage_node_executed", "agent_framework.service_handler_executed"}:
            n = str(payload.get("node_id") or "")
        elif event.event_type in {"agent_runtime.tool_call_completed", "agent_runtime.model_call_completed"}:
            n = str(metadata.get("host_stage_node") or "")
            if not n:
                continue
        else:
            continue
        if n and n != node_id:
            continue
        last = event.created_at
    if last is None:
        return 0.0
    return max(0.0, (now - last).total_seconds())

def _host_stage_agent_execution_envelope(
    *,
    node: Any,
    state: HostPentestStageState,
    objective: str,
    agent_context: AgentContextResponse | None = None,
    task_metadata: dict[str, Any] | None = None,
) -> AgentNodeExecutionEnvelope:
    context_plan_summary = _runtime_task_context_plan_summary(agent_context) if agent_context is not None else {}
    framework_summary = (
        _runtime_task_framework_assembly_summary(agent_context) if agent_context is not None else {}
    )
    tool_catalog = agent_context.tool_catalog.model_dump(mode="json") if agent_context is not None else {}
    selected_skills, selected_forced_skills = select_skills_for_host_node(
        str(getattr(node, "node_id", "") or ""),
        agent_context.available_skill_catalog if agent_context else (),
        agent_context.forced_skill_contents if agent_context else (),
    )
    proof_loop_nodes = {"command_primitive_verification", "l4_control_validation", "l5_impact_validation"}
    if str(getattr(node, "node_id", "") or "") in proof_loop_nodes:
        state = state.model_copy(
            update={"attack_channels": _host_stage_proof_evidence_channels(state)}
        )
    return build_host_node_execution_envelope(
        node=node,
        state=state,
        objective=objective,
        context_plan_summary=context_plan_summary,
        framework_context_assembly_summary=framework_summary,
        tool_catalog=tool_catalog,
        available_skill_catalog=tuple(
            item.model_dump(mode="json") for item in selected_skills
        ),
        forced_skill_contents=tuple(
            item.model_dump(mode="json") for item in selected_forced_skills
        ),
        task_metadata=task_metadata or {},
        response_language=(agent_context.prompt_brief.response_language if agent_context else "en-US"),
        response_language_instruction=(
            agent_context.prompt_brief.response_language_instruction if agent_context else ""
        ),
    )


def _runtime_task_by_id(engagement_id: str, task_id: str, *, active_model_config_store, active_store) -> AgentRuntimeTask:
    snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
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


def _runtime_worker_pool_status(engagement_id: str, *, active_model_config_store, active_store) -> AgentRuntimeWorkerPoolStatusResponse:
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
    snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    runners = _collect_worker_pool_runners(events, stale_after_seconds=120, limit=100)
    latest_job = next(iter(_collect_runtime_dispatch_jobs(events, limit=1)), None)
    active_lease_count = int(snapshot.metrics.get("active_lease_count") or 0)
    expired_lease_count = int(snapshot.metrics.get("expired_lease_count") or 0)
    stale_runner_count = sum(1 for runner in runners if not runner.online)
    open_tasks = tuple(task for task in snapshot.tasks if task.status not in {"completed", "cancelled"})
    blocker_count = sum(len(task.blockers) for task in snapshot.tasks)
    recovery_recommendations = _runtime_worker_pool_recovery_recommendations(
        snapshot=snapshot,
        stale_runner_count=stale_runner_count,
        policy=policy,
    )
    desired_state: Literal["disabled", "paused", "running"]
    if not policy.enabled:
        desired_state = "disabled"
        next_action = "Enable the worker pool after confirming scope, quotas and safe worker policy."
    elif policy.paused:
        desired_state = "paused"
        next_action = "Resume the worker pool or run a forced manual tick after reviewing pending blockers."
    elif expired_lease_count:
        desired_state = "running"
        next_action = "Run a worker-pool tick to auto-reap expired leases, then retry/resume affected tasks from the Session Cockpit."
    elif stale_runner_count and not active_lease_count:
        desired_state = "running"
        next_action = "Start or restart the background worker runner; latest runner heartbeat is stale."
    else:
        desired_state = "running"
        next_action = (
            "Run the next worker-pool tick, or let a future background worker process consume this policy."
            if not active_lease_count
            else "Wait for active leases to report or expire before increasing concurrency."
        )
    return AgentRuntimeWorkerPoolStatusResponse(
        engagement_id=engagement_id,
        desired_state=desired_state,
        policy=policy,
        latest_config_event=latest_config_event,
        latest_tick_event=latest_tick_event,
        latest_job=latest_job,
        latest_decision=latest_job.decision if latest_job is not None else AgentRuntimeDispatchDecision(
            severity="idle" if desired_state != "running" else "ok",
            summary=f"Worker Pool desired_state={desired_state}; no dispatch job has completed yet.",
            next_action=next_action,
            stop_reason_hint="no_dispatch_job",
        ),
        active_lease_count=active_lease_count,
        expired_lease_count=expired_lease_count,
        stale_runner_count=stale_runner_count,
        open_task_count=len(open_tasks),
        blocker_count=blocker_count,
        next_action=next_action,
        recovery_recommendations=recovery_recommendations,
        snapshot=snapshot,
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
            active_store.append_event(
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                run_id=task.host_run_id,
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "status": task.status,
                        "next_action": "Agent inbox has new messages; process them on the next claim.",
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
            active_store.append_event(
                engagement_id,
                event_type="agent_runtime.task_updated",
                actor=actor_id,
                run_id=task.host_run_id,
                payload={
                    "task_id": task.task_id,
                    "update": {
                        "status": "ready",
                        "next_action": "Agent inbox has new messages; continue the task and process them.",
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
        event = active_store.append_event(
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            run_id=task.host_run_id,
            payload={
                "task_id": task.task_id,
                "update": {
                    "status": "running",
                    "next_action": (
                        "Agent message arrived during execution; the current model call "
                        "will be interrupted and the inbox processed next."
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


def _build_host_stage_framework_state(engagement_id: str, run_id: str, *, active_model_config_store, active_store) -> HostStageFrameworkStateResponse:
    host_run = active_store.get_host_run(engagement_id, run_id)
    host_mission = host_run.mission_id or host_mission_id(engagement_id, host_run.run_id)
    host_conversation = host_run.conversation_id or runtime_conversation_id(
        engagement_id,
        "host_pentest",
        host_run.run_id,
    )
    events = tuple(
        event
        for event in active_store.list_events(engagement_id)
        if event.run_id == run_id
        or event.mission_id == host_mission
        or event.conversation_id == host_conversation
        or event.graph_run_id == host_run.graph_run_id
    )
    host_events = tuple(event for event in events if event.run_id == run_id)
    recovery = build_host_run_recovery_response(
        engagement_id,
        host_run,
        events=active_store.list_events(engagement_id),
    )
    evidence_refs = _host_stage_evidence_refs(host_run, events)
    knowledge_refs = _host_stage_knowledge_refs(host_run, events, recovery)
    skill_refs = _host_stage_skill_refs(host_run, events, recovery)
    tool_result_envelopes = _collect_tool_result_envelopes(
        events,
        mission_id=host_mission,
        conversation_id=host_conversation,
        graph_run_id=host_run.graph_run_id,
        target_asset_ids=(host_run.handoff.target.asset_id,),
        host_run_id=run_id,
        limit=24,
    )
    tool_result_envelope_refs = tuple(envelope.envelope_id for envelope in tool_result_envelopes)
    tool_result_resource_refs = _host_stage_tool_result_resource_refs(tool_result_envelopes)
    poc_signal_refs, command_signal_refs, l4_signal_refs, l5_signal_refs = _derive_poc_and_deep_refs_from_signals(events, run_id)
    command_refs = _dedupe_preserve_order((
        *_host_stage_command_primitive_refs(evidence_refs, events, host_run.run_id),
        *command_signal_refs,
    ))
    l4_refs = _dedupe_preserve_order((
        *_host_stage_refs_from_events(events, run_id, ("l4_control_refs", "l4_refs")),
        *l4_signal_refs,
    ))
    l5_refs = _dedupe_preserve_order((
        *_host_stage_refs_from_events(events, run_id, ("l5_impact_refs", "l5_refs")),
        *l5_signal_refs,
    ))
    checkpoint_refs = _host_stage_checkpoint_refs(recovery, events, run_id)
    resume_plan_refs = _host_stage_resume_plan_refs(recovery, events, run_id)
    failure_attribution_refs = _host_stage_failure_attribution_refs(events, run_id)
    phase = _host_stage_phase(host_run, recovery, evidence_refs, command_refs, l4_refs, l5_refs)
    latest_node_id, latest_node_status = _host_stage_latest_node_execution(host_events)
    pending_action_request = _latest_pending_host_action_request(host_events, host_run=host_run)
    pending_action_resume = (
        pending_action_request.get("resume_payload")
        if pending_action_request is not None
        and isinstance(pending_action_request.get("resume_payload"), dict)
        else {}
    )
    tool_loop_summary = _host_stage_tool_loop_summary(host_events)
    # Single projection (see host_phase): whatever the run has actually reached
    # wins over the evidence-derived fallback.  A *completed* node still counts --
    # previously only in-flight statuses advanced the phase, so the moment a node
    # finished the value reverted and the run looked stuck at
    # host_context_bootstrap even though its validation nodes had already run.
    phase = settle_host_phase(
        run_status=str(getattr(host_run.status, "value", host_run.status) or ""),
        latest_node_id=latest_node_id,
        fallback_phase=phase,
    )
    if pending_action_request is not None:
        phase = str(
            pending_action_request.get("node_id")
            or pending_action_resume.get("node_id")
            or pending_action_request.get("gate_type")
            or phase
        )
    status = _host_stage_status(host_run, recovery)
    if pending_action_request is not None:
        status = "waiting_user"
    elif latest_node_status == "waiting_worker":
        status = "running"
    elif latest_node_status == "deferred":
        status = "repairing"
    elif latest_node_status in {"blocked", "failed"}:
        status = "blocked"
    elif latest_node_status == "waiting_user":
        status = "waiting_user"
    blockers = _host_stage_blockers(host_run, recovery, host_events)
    service_finding_refs = _host_stage_service_refs(host_run, events)
    hypothesis_refs = _host_stage_hypothesis_refs(host_run, events)
    work_order_refs = _host_stage_refs_from_events(events, run_id, ("work_order_refs", "attack_work_order_refs"))
    signal_proof_refs = _derive_signal_proof_refs(events, run_id)
    web_existence_refs = _dedupe_preserve_order((
        *_host_stage_refs_from_events(events, run_id, ("web_existence_refs",)),
        *_derive_web_existence_refs_from_tool_evidence(events, run_id),
    ))
    web_access_refs = _dedupe_preserve_order((
        *_host_stage_refs_from_events(events, run_id, ("web_access_refs",)),
        *_derive_web_access_refs_from_tool_evidence(events, run_id),
        *signal_proof_refs,
    ))
    l3_candidate_refs = _dedupe_preserve_order((
        *_host_stage_l3_candidate_refs(events, run_id),
        *signal_proof_refs,
    ))
    poc_strategy_refs = _dedupe_preserve_order((
        *_host_stage_refs_from_events(events, run_id, ("poc_strategy_refs", "poc_refs")),
        *poc_signal_refs,
    ))
    tool_manifest_hashes = tuple(
        item
        for item in (
            recovery.tool_runtime_manifest.manifest_hash,
            *_host_stage_refs_from_events(events, run_id, ("tool_manifest_hashes",)),
        )
        if item
    )
    host_conversation_id = host_conversation
    direct_host_entry = _latest_intake_is_direct_host(active_store.list_events(engagement_id))
    target_asset = active_store.get_asset(engagement_id, host_run.handoff.target.asset_id)
    requires_web_channel_review = bool(
        target_asset is not None
        and target_asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
    )
    state = HostPentestStageState(
        engagement_id=engagement_id,
        mission_id=host_mission,
        conversation_id=host_conversation_id,
        graph_run_id=host_run.graph_run_id or graph_run_id_for(host_conversation_id),
        parent_mission_id="" if direct_host_entry else stage1_mission_id(engagement_id),
        host_run_id=host_run.run_id,
        handoff_id=host_run.handoff.handoff_id,
        target_asset_id=host_run.handoff.target.asset_id,
        target=_host_stage_target_label(host_run),
        phase=phase,
        status=status,
        risk_mode=host_run.handoff.risk_mode.value,
        autonomy_mode=_host_stage_autonomy_mode(host_run),
        attack_channels=_host_stage_attack_channels(host_run, events, store=active_store),
        service_finding_refs=service_finding_refs,
        hypothesis_refs=hypothesis_refs,
        work_order_refs=work_order_refs,
        web_existence_refs=web_existence_refs,
        web_access_refs=web_access_refs,
        l3_candidate_refs=l3_candidate_refs,
        poc_strategy_refs=poc_strategy_refs,
        command_primitive_refs=command_refs,
        l4_control_refs=l4_refs,
        l5_impact_refs=l5_refs,
        evidence_refs=tuple(ref.evidence_id for ref in evidence_refs),
        checkpoint_refs=checkpoint_refs,
        resume_plan_refs=resume_plan_refs,
        failure_attribution_refs=failure_attribution_refs,
        tool_result_envelope_refs=tool_result_envelope_refs,
        tool_result_resource_refs=tool_result_resource_refs,
        knowledge_refs=knowledge_refs,
        skill_refs=skill_refs,
        loaded_skill_names=_host_stage_loaded_skill_names(host_run, events, recovery),
        tool_manifest_hashes=_dedupe_preserve_order(tool_manifest_hashes),
        pending_gate_ids=_dedupe_preserve_order(
            (
                *_host_stage_pending_gates(host_run, phase, command_refs, l4_refs, l5_refs),
                *(
                    (str(pending_action_request.get("gate_type") or ""),)
                    if pending_action_request is not None
                    else ()
                ),
            )
        ),
        repair_actions=_host_stage_repair_actions(host_run, recovery, host_events),
        blockers=blockers,
        next_action=_host_stage_next_action(host_run, phase, status, blockers),
        metrics={
            "event_count": len(host_events),
            "evidence_ref_count": len(evidence_refs),
            "knowledge_ref_count": len(knowledge_refs),
            "skill_ref_count": len(skill_refs),
            "tool_result_envelope_count": len(tool_result_envelopes),
            "tool_result_resource_ref_count": len(tool_result_resource_refs),
            "checkpoint_count": recovery.flow.checkpoint_count,
            "checkpoint_ref_count": len(checkpoint_refs),
            "resume_plan_ref_count": len(resume_plan_refs),
            "failure_attribution_ref_count": len(failure_attribution_refs),
            "l3_candidate_ref_count": len(l3_candidate_refs),
            "web_existence_ref_count": len(web_existence_refs),
            "web_access_ref_count": len(web_access_refs),
            "command_primitive_ref_count": len(command_refs),
            "l4_ref_count": len(l4_refs),
            "l5_ref_count": len(l5_refs),
            "session_available": recovery.session_available,
            "execution_requested": host_run.execution_requested,
            "tool_loop_turn_count": int(tool_loop_summary.get("turn_count") or 0),
            "projected_tool_loop_turn_count": int(tool_loop_summary.get("projected_turn_count") or 0),
            "real_tool_loop_turn_count": int(tool_loop_summary.get("real_turn_count") or 0),
        },
        metadata={
            "run_status": host_run.status.value,
            "execution_requested": host_run.execution_requested,
            "requires_web_channel_review": requires_web_channel_review,
            "recovery_latest_phase": recovery.flow.latest_phase,
            "latest_checkpoint": recovery.flow.latest_checkpoint,
            "resume_ready": recovery.flow.resume_ready or recovery.session_index.resume_ready,
            "source_checkpoint_id": recovery.session_index.source_checkpoint_id,
            "source_checkpoint_path": _recovery_session_source_checkpoint_path(recovery),
            "context_fingerprint": _host_run_context_fingerprint(host_run, events, recovery),
            "host_graph_id": build_host_pentest_graph_spec().graph_id,
            "latest_host_stage_node": latest_node_id,
            "latest_host_stage_node_status": latest_node_status,
            "pending_action_request_id": (
                str(pending_action_request.get("action_request_id") or "")
                if pending_action_request is not None
                else ""
            ),
            "pending_action_request_gate_type": (
                str(pending_action_request.get("gate_type") or "")
                if pending_action_request is not None
                else ""
            ),
            "pending_action_request_node_id": (
                str(pending_action_request.get("node_id") or pending_action_resume.get("node_id") or "")
                if pending_action_request is not None
                else ""
            ),
            "latest_tool_loop_turn_id": tool_loop_summary.get("latest_turn_id") or "",
            "latest_tool_loop_task_id": tool_loop_summary.get("latest_task_id") or "",
            "latest_tool_loop_node": tool_loop_summary.get("latest_node_id") or "",
            "latest_tool_loop_status": tool_loop_summary.get("latest_status") or "",
            "latest_tool_loop_projection": bool(tool_loop_summary.get("latest_projection")),
            "tool_loop_turn_count": int(tool_loop_summary.get("turn_count") or 0),
            "projected_tool_loop_turn_count": int(tool_loop_summary.get("projected_turn_count") or 0),
            "real_tool_loop_turn_count": int(tool_loop_summary.get("real_turn_count") or 0),
            "tool_result_envelope_summaries": [
                _tool_result_envelope_summary(envelope) for envelope in tool_result_envelopes[:12]
            ],
        },
    )
    source_sha256 = hashlib.sha256(
        json.dumps(
            {
                "run_id": run_id,
                "host_run": host_run.model_dump(mode="json"),
                "recovery": recovery.model_dump(mode="json"),
                "event_ids": [event.event_id for event in host_events],
                "evidence_refs": [ref.evidence_id for ref in evidence_refs],
                "tool_result_envelope_refs": list(tool_result_envelope_refs),
                "checkpoint_refs": list(checkpoint_refs),
                "resume_plan_refs": list(resume_plan_refs),
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    node_tasks = _host_stage_node_task_summaries(current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store), run_id)
    return HostStageFrameworkStateResponse(
        engagement_id=engagement_id,
        run_id=run_id,
        state=state,
        graph=build_host_pentest_graph_spec(),
        node_tasks=node_tasks,
        recovery=recovery,
        source_event_ids=tuple(event.event_id for event in host_events),
        source_sha256=source_sha256,
        metrics={
            "host_stage_node_count": len(build_host_pentest_graph_spec().nodes),
            "host_stage_materialized_task_count": len(node_tasks),
            "event_count": len(host_events),
            "evidence_ref_count": len(evidence_refs),
            "checkpoint_count": recovery.flow.checkpoint_count,
            "checkpoint_ref_count": len(checkpoint_refs),
            "resume_plan_ref_count": len(resume_plan_refs),
            "failure_attribution_ref_count": len(failure_attribution_refs),
        },
        warnings=tuple(blockers),
    )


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
        active_store.append_event(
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
                    "next_action": "Host Mission was cancelled; this task will not be executed.",
                    "blockers": [blocker],
                    "metadata": {
                        "host_runtime_start_rejected": blocker == "operator_rejected_host_runtime_start",
                        "host_runtime_start_action_request_id": action_request_id,
                        "cancellation_reason": reason,
                    },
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
        {"safe_validation", "knowledge_retriever", "skill_loader", "attack_correlator"}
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
        if task.status not in {"ready", "planned"}:
            continue
        active_store.append_event(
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
                    "next_action": "Superseded by Stage 2 Host run preparation.",
                    "metadata": {"superseded_by_stage2": True},
                },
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
        is_coordination = bool(task.metadata.get("coordination_only"))
        # 1.3A: the coordination task IS the persistent run agent.  After
        # runtime start it stays ready (the materializer sync drives its
        # status/current node), never "completed as a shell".
        next_status = "ready"
        updated.append(
            active_store.append_event(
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
                        "next_action": (
                            "Host runtime is active; drive the next LangGraph node as the persistent run agent and "
                            "surface only evidence-dependent Human Gates."
                            if is_coordination
                            else "Host runtime started; execute this Stage 2 node against the approved target."
                        ),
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


def _host_stage_run_agent_present(engagement_id: str, run_id: str, *, active_model_config_store, active_store) -> bool:
    try:
        snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    except Exception:  # noqa: BLE001 - best-effort projection guard.
        return False
    return any(
        task.host_run_id == run_id and bool(task.metadata.get("host_stage_run_agent"))
        for task in snapshot.tasks
    )


def _host_stage_run_agent_task(engagement_id: str, run_id: str, *, active_model_config_store, active_store) -> AgentRuntimeTask | None:
    try:
        snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    except Exception:  # noqa: BLE001 - best-effort projection helper.
        return None
    candidates = [
        task
        for task in snapshot.tasks
        if task.host_run_id == run_id and bool(task.metadata.get("host_stage_run_agent"))
    ]
    if not candidates:
        return None
    return sorted(candidates, key=lambda task: (task.updated_at, task.created_at, task.task_id), reverse=True)[0]


def _host_stage_runtime_task_for_node(
    engagement_id: str,
    run_id: str,
    node_id: str, *, active_model_config_store, active_store
) -> AgentRuntimeTask | None:
    snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=active_model_config_store, active_store=active_store)
    candidates = [
        task
        for task in snapshot.tasks
        if task.host_run_id == run_id
        and task.metadata.get("source") == "host_stage_langgraph_materializer"
        and task.metadata.get("host_stage_node") == node_id
    ]
    if not candidates:
        return None
    return sorted(candidates, key=lambda task: (task.updated_at, task.created_at, task.task_id), reverse=True)[0]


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
        active_store.append_event(
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor="system:gate_timeout",
            payload={
                "task_id": task.task_id,
                "update": {
                    "status": "ready",
                    "next_action": (
                        "Gate was auto-rejected by the timeout policy; "
                        "resume with an alternative approach or a new proposal."
                    ),
                    "blockers": [],
                    "summary": "Gate timeout auto-rejected and task released.",
                    "metadata": {"gate_timeout_rejected": request_id},
                },
            },
        )


def _agent_tool_loop_turn_records(
    events: tuple[AgentEvent, ...],
    *,
    task_id: str,
    limit: int,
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
    progress_by_source: dict[str, dict[str, Any]] = {}
    for event in events:
        if event.event_type != "agent_runtime.host_stage_tool_loop_progress":
            continue
        progress_payload = event.payload if isinstance(event.payload, dict) else {}
        source_id = str(progress_payload.get("source_event_id") or "")
        if source_id:
            progress_by_source[source_id] = progress_payload
    for event in events:
        if event.event_type != "agent_runtime.tool_loop_turn_recorded":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("task_id") or "") != task_id:
            continue
        raw_metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        compact_metadata = _compact_mapping_for_event(raw_metadata, limit=12, chars=500)
        for key in (
            "host_stage_projection",
            "handler_mode",
            "projection_boundary",
            "host_stage_node",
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
        progress_payload = progress_by_source.get(event.event_id)
        if progress_payload is not None:
            # Real run-agent turns carry their derived structured refs in
            # the host-stage progress event (written by the control plane);
            # surface them on the turn itself so tool-loop history is
            # inspectable without a second query.
            for ref_key in (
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
                "evidence_judgements",
                "repair_actions",
            ):
                value = progress_payload.get(ref_key)
                if value not in (None, "", [], {}):
                    compact_metadata.setdefault(ref_key, value)
        tool_result_envelope_refs = _dedupe_preserve_order(
            (
                *_strings_from_any(payload.get("tool_result_envelope_refs")),
                *_strings_from_any(raw_metadata.get("tool_result_envelope_refs")),
            )
        )
        evidence_judgements = _dedupe_host_stage_evidence_judgements(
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
    return tuple(sorted(records, key=lambda item: (item.turn_index, item.created_at, item.turn_id))[-limit:])


def _host_stage_runtime_task_specs(
    *,
    engagement_id: str,
    run_id: str,
    state: HostPentestStageState,
    root_task: AgentRuntimeTask | None,
    include_completed: bool,
    include_terminal_nodes: bool,
    reason: str,
) -> tuple[AgentRuntimeTask, ...]:
    graph = build_host_pentest_graph_spec()
    root_task_id = root_task.task_id if root_task else None
    context_fingerprint = str(state.metadata.get("context_fingerprint") or state.host_run_id)
    session_id = root_task.session_id if root_task else state.conversation_id
    mission_id = root_task.mission_id if root_task and root_task.mission_id else host_mission_id(engagement_id, run_id)
    graph_run_id = root_task.graph_run_id if root_task and root_task.graph_run_id else state.graph_run_id
    parent_mission_id = root_task.parent_mission_id if root_task else state.parent_mission_id
    specs: list[AgentRuntimeTask] = []
    for node in graph.nodes:
        if node.node_id == "host_report_recovery" and not include_terminal_nodes:
            continue
        status = _host_stage_node_task_status(state, node.node_id)
        # V2 Host proof-loop nodes must remain visible to the Web UI,
        # Worker Pool and recorded replay even when a prior projection
        # already has enough facts to mark the node completed.  Skipping a
        # completed node made the runtime board look simpler, but it broke
        # the mature Agent semantics: users could not inspect/replay/fork a
        # concrete L1/L3/PoC/L4/L5 node because no task existed for it.
        #
        # ``include_completed`` is therefore treated as a presentation/read
        # hint by callers, not as permission to omit the graph node from the
        # production task graph.  Terminal report recovery is still gated by
        # ``include_terminal_nodes`` above.
        dedupe_key = f"host_stage:{engagement_id}:{run_id}:{graph.graph_id}:{node.node_id}"
        requires_explicit_host_runtime_start = _host_stage_node_waits_for_runtime_start(state, node.node_id)
        task_blockers = tuple(state.blockers) if status in {"blocked", "waiting_user"} else ()
        if requires_explicit_host_runtime_start:
            task_blockers = _dedupe_preserve_order((*task_blockers, "host_runtime_start_required"))
        execution_envelope = _host_stage_agent_execution_envelope(
            node=node,
            state=state,
            objective=_host_stage_node_objective(node.node_id, state),
            task_metadata={
                "context_fingerprint": context_fingerprint,
                "source": "host_stage_langgraph_materializer",
                "reason": reason,
            },
        )
        execution_envelope_summary = compact_agent_execution_envelope(execution_envelope)
        specs.append(
            AgentRuntimeTask(
                task_id=_stable_task_id("host_stage", engagement_id, run_id, node.node_id),
                engagement_id=engagement_id,
                mission_id=mission_id,
                conversation_id=session_id,
                graph_run_id=graph_run_id,
                parent_mission_id=parent_mission_id,
                agent_role=node.agent_role if node.agent_role in {"host_pentest", "evidence_judge"} else "host_pentest",
                title=f"Host Stage: {node.title}",
                objective=_host_stage_node_objective(node.node_id, state),
                status=status,
                phase=node.node_id,
                worker_kind="host_pentest",
                parent_task_id=root_task_id,
                depends_on_task_ids=tuple(
                    _stable_task_id("host_stage", engagement_id, run_id, dep)
                    for dep in _host_stage_node_dependencies(node.node_id)
                ),
                target_asset_ids=(state.target_asset_id,) if state.target_asset_id else (),
                host_run_id=run_id,
                context_fingerprint=context_fingerprint,
                session_id=session_id,
                priority=_host_stage_node_priority(node.node_id, status),
                next_action=_host_stage_node_next_action(node.node_id, state, status),
                blockers=task_blockers,
                evidence_refs=state.evidence_refs,
                metadata={
                    "source": "host_stage_langgraph_materializer",
                    # Stage 1.3A: host-stage node tasks are durable UI
                    # projections only.  Execution is owned by the single
                    # persistent run-agent task (host_stage_run_agent) so
                    # context and checkpoints survive across nodes.
                    "execution_owner": "projection_only",
                    # Pure Human Gate nodes are owned entirely by
                    # LangGraph. L4/L5 are different: LangGraph owns the
                    # approval, then the Agent Worker owns the actual tool
                    # loop after the gate is resolved.
                    "langgraph_gate_owned": node.kind == "human_gate",
                    "langgraph_gate_required": node.node_id
                    in {"l4_control_validation", "l5_impact_validation"},
                    "host_stage_node": node.node_id,
                    "host_stage_node_title": node.title,
                    "host_graph_id": graph.graph_id,
                    "host_stage_dedupe_key": dedupe_key,
                    "handoff_id": state.handoff_id,
                    "risk_mode": state.risk_mode,
                    "autonomy_mode": state.autonomy_mode,
                    "owns_attack_tools": node.owns_attack_tools,
                    "requires_explicit_host_runtime_start": requires_explicit_host_runtime_start,
                    "requires_human_gate": node.node_id
                    in {
                        "host_high_risk_gate",
                        "command_primitive_verification",
                        "l4_control_validation",
                        "l5_impact_validation",
                        "host_checkpoint_resume",
                    },
                    "knowledge_refs": list(state.knowledge_refs),
                    "skill_refs": list(state.skill_refs),
                    "tool_result_envelope_refs": list(state.tool_result_envelope_refs[:24]),
                    "tool_result_resource_refs": list(state.tool_result_resource_refs[:24]),
                    "checkpoint_refs": list(state.checkpoint_refs[:12]),
                    "resume_plan_refs": list(state.resume_plan_refs[:12]),
                    "failure_attribution_refs": list(state.failure_attribution_refs[:12]),
                    "tool_result_envelope_summaries": [
                        item
                        for item in (
                            state.metadata.get("tool_result_envelope_summaries")
                            if isinstance(state.metadata.get("tool_result_envelope_summaries"), list)
                            else []
                        )[:8]
                        if isinstance(item, dict)
                    ],
                    "tool_manifest_hashes": list(state.tool_manifest_hashes),
                    "agent_execution_envelope": execution_envelope_summary,
                    "agent_execution_envelope_id": execution_envelope.execution_id,
                    "agent_reasoning_patterns": list(execution_envelope.reasoning_patterns),
                    "agent_tool_intent_count": len(execution_envelope.tool_intents),
                    "agent_resource_read_intent_count": len(execution_envelope.resource_read_plan),
                    "reason": reason,
                },
            )
        )
    return tuple(specs)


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
            "Repair Web tool failures from Agent Actions, then retry this runtime task."
            if failures
            else "Review Web security candidates and select assessed targets for Stage 2 handoff."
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
        active_store.append_event(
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


def _host_stage_has_consumable_real_progress_before_start(
    *,
    engagement_id: str,
    run_id: str,
    start_node: str, active_model_config_store, active_store
) -> bool:
    node_id = (start_node or "").strip()
    if not node_id or node_id in {"auto", "current"}:
        return False
    node_task = _host_stage_runtime_task_for_node(engagement_id, run_id, node_id, active_model_config_store=active_model_config_store, active_store=active_store)
    return (
        _latest_host_stage_tool_loop_progress_event(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            task_id=node_task.task_id if node_task is not None else "",
            final_only=True,
            production_only=True,
            active_store=active_store,
        )
        is not None
    )


def _host_stage_node_waits_for_agent_worker(
    *,
    node_id: str,
    task: AgentRuntimeTask | None,
    stage_state: HostPentestStageState,
    approved_gate_ids: tuple[str, ...], active_model_config_store, active_store
) -> bool:
    # 1.3A: with a persistent run agent, worker ownership lives on the run
    # agent task.  Node projections are UI-only and must not decide
    # whether the graph waits for the worker.
    run_agent = _host_stage_run_agent_task(stage_state.engagement_id, stage_state.host_run_id, active_model_config_store=active_model_config_store, active_store=active_store)
    if run_agent is not None:
        # Human-gate nodes are owned by LangGraph interrupts, never by the
        # run agent's worker loop (even when the run agent is ready for the
        # next worker-owned node).
        if node_id in {"host_high_risk_gate", "host_checkpoint_resume", "host_report_recovery"}:
            return False
        if run_agent.status in {"completed", "failed", "cancelled"}:
            return False
        approved_now = set(_strings_from_any(approved_gate_ids))
        gate_aliases = {node_id, f"{stage_state.host_run_id}:{node_id}"}
        gate_approved_now = bool(approved_now.intersection(gate_aliases))
        if run_agent.status in {"waiting_user", "blocked"} and not gate_approved_now:
            # A gate approved by the current decision is consumed
            # immediately: the run agent may still be parked from the
            # interrupt, but the resumed node must release to the worker
            # instead of re-deferring inline.
            return False
        # Conditional worker gates (L4/L5) stay owned by LangGraph in
        # manual-review mode until the current decision approves them,
        # even when the run agent is otherwise ready.
        node_task = _host_stage_runtime_task_for_node(
            engagement_id=stage_state.engagement_id,
            run_id=stage_state.host_run_id,
            node_id=node_id, active_model_config_store=active_model_config_store, active_store=active_store
        )
        node_metadata = node_task.metadata if node_task is not None and isinstance(node_task.metadata, dict) else {}
        if (
            bool(node_metadata.get("langgraph_gate_required"))
            and stage_state.risk_mode == "manual_review"
            and not gate_approved_now
        ):
            return False
        # If this node already has a real worker report, the graph must
        # consume it and advance instead of waiting for a second execution
        # (which would loop the run agent on the same node forever).
        if (
            _latest_host_stage_tool_loop_progress_event(
                engagement_id=stage_state.engagement_id,
                run_id=stage_state.host_run_id,
                node_id=node_id,
                task_id=run_agent.task_id,
                final_only=True,
                production_only=True,
                active_store=active_store,
            )
            is not None
        ):
            return False
        return True
    if task is None:
        return False
    if node_id in {"host_high_risk_gate", "host_checkpoint_resume", "host_report_recovery"}:
        # Human gates are owned by LangGraph interrupts in every mode.
        return False
    metadata = task.metadata if isinstance(task.metadata, dict) else {}
    if str(metadata.get("execution_owner") or "agent_worker") != "agent_worker":
        # Projection-only nodes have no executor of their own; they wait
        # for the run agent (or a legacy worker) to execute this node.
        return task.status in {"planned", "ready", "running", "waiting_user"}
    approved = set(_strings_from_any(approved_gate_ids))
    aliases = {node_id, f"{stage_state.host_run_id}:{node_id}"}
    gate_approved = bool(aliases.intersection(approved))
    conditional_worker_gate_approved = bool(metadata.get("langgraph_gate_required")) and gate_approved
    if bool(metadata.get("langgraph_gate_owned")) and not conditional_worker_gate_approved:
        return False
    if bool(metadata.get("langgraph_gate_required")):
        if stage_state.risk_mode == "manual_review" and not gate_approved:
            return False
    return task.status in {"planned", "ready", "running", "waiting_user"}


def _has_active_coverage_fanout_tasks(
    engagement_id: str,
    *,
    active_model_config_store,
    active_store,
) -> bool:
    """True while any coverage-fanout subagent is not terminal.

    Fan-out is an accelerator, not a fire-and-forget path. The owning Host
    validation node must wait for every spawned subagent to finish (completed,
    failed, blocked, or cancelled) before it can continue.
    """
    try:
        snapshot = current_engagement_agent_runtime(
            engagement_id,
            active_model_config_store=active_model_config_store,
            active_store=active_store,
        )
    except Exception:  # noqa: BLE001 - snapshot is best-effort
        return False
    terminal_statuses = {"completed", "failed", "cancelled", "blocked"}
    for task in snapshot.tasks:
        metadata = task.metadata if isinstance(task.metadata, dict) else {}
        if str(metadata.get("source") or "") != "coverage_fanout":
            continue
        if str(task.status or "").strip().lower() not in terminal_statuses:
            return True
    return False


_COVERAGE_FANOUT_MAX_WAIT_SECONDS = 600.0


def _coverage_fanout_wait_seconds(
    engagement_id: str,
    *,
    active_model_config_store,
    active_store,
    now: datetime,
) -> float:
    """Age of the oldest non-terminal coverage-fanout subagent.

    Fan-out is an accelerator with a bounded lifecycle: once its subagents stop
    converging (still ``ready``/``running`` long after spawn) the owning Host
    validation node must downgrade instead of parking in ``waiting_worker``
    forever.  This returns the elapsed time since the oldest still-open
    subagent so the caller can enforce that budget.
    """

    try:
        snapshot = current_engagement_agent_runtime(
            engagement_id,
            active_model_config_store=active_model_config_store,
            active_store=active_store,
        )
    except Exception:  # noqa: BLE001 - best-effort
        return 0.0
    terminal_statuses = {"completed", "failed", "cancelled", "blocked"}
    oldest: datetime | None = None
    for task in snapshot.tasks:
        metadata = task.metadata if isinstance(task.metadata, dict) else {}
        if str(metadata.get("source") or "") != "coverage_fanout":
            continue
        if str(task.status or "").strip().lower() in terminal_statuses:
            continue
        created = getattr(task, "created_at", None)
        if created is None:
            continue
        if oldest is None or created < oldest:
            oldest = created
    if oldest is None:
        return 0.0
    return max(0.0, (now - oldest).total_seconds())


def _maybe_run_auto_retention(*, active_store, _retention_state) -> None:
    if time.monotonic() - _retention_state["last_run"] < 21600:
        return
    _retention_state["last_run"] = time.monotonic()
    auto_enabled = os.environ.get("NETSEC_AUTO_RETENTION", "").strip().lower() in {"1", "true", "yes"}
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


def _release_host_stage_node_to_agent_worker(
    *,
    engagement_id: str,
    run_id: str,
    node_id: str,
    task: AgentRuntimeTask | None,
    actor_id: str,
    stage_state: HostPentestStageState,
    approved_gate_ids: tuple[str, ...], active_model_config_store, active_store
) -> AgentEvent | None:
    """Make the one node reached by LangGraph eligible for the Worker.

    Materialized Host nodes are an inspectable durable board, not a queue
    of independently runnable work.  Releasing them from their inferred
    evidence state let the embedded Worker race ahead to later nodes.
    Only the graph handler for the current node may change `planned` to
    `ready`.
    """

    if task is None:
        return None
    # 1.3A: with a persistent run agent the materializer sync owns the
    # run agent's ready state; releasing a node projection is a no-op.
    if _host_stage_run_agent_task(stage_state.engagement_id, stage_state.host_run_id, active_model_config_store=active_model_config_store, active_store=active_store) is not None:
        return None
    task_metadata = task.metadata if isinstance(task.metadata, dict) else {}
    approved = set(_strings_from_any(approved_gate_ids))
    aliases = {node_id, f"{stage_state.host_run_id}:{node_id}"}
    gate_approved = bool(aliases.intersection(approved))
    releasable_statuses = {"planned"}
    if (
        gate_approved
        and bool(task_metadata.get("langgraph_gate_owned"))
        and bool(task_metadata.get("langgraph_gate_required"))
    ):
        releasable_statuses.add("waiting_user")
    if task.status not in releasable_statuses or task.lease is not None:
        return None
    conditional_gate_resolved = bool(task_metadata.get("langgraph_gate_required")) and (
        stage_state.risk_mode != "manual_review"
        or gate_approved
    )
    return active_store.append_event(
        engagement_id,
        event_type="agent_runtime.task_updated",
        actor=actor_id,
        run_id=run_id,
        mission_id=task.mission_id,
        conversation_id=task.conversation_id,
        graph_run_id=task.graph_run_id,
        payload={
            "task_id": task.task_id,
            "update": {
                "status": "ready",
                "next_action": (
                    "Run this graph-released Host node through the production Agent Worker "
                    "and retain its structured tool-loop observation."
                ),
                "blockers": [],
                "metadata": {
                    "graph_released": True,
                    "graph_released_node": node_id,
                    "langgraph_gate_resolved": conditional_gate_resolved,
                    "approved_gate_consumed": conditional_gate_resolved,
                    "langgraph_gate_owned": False if gate_approved else bool(task_metadata.get("langgraph_gate_owned")),
                    "pending_action_request_id": "" if gate_approved else str(task_metadata.get("pending_action_request_id") or ""),
                    "pending_gate_type": "" if gate_approved else str(task_metadata.get("pending_gate_type") or ""),
                    "pending_interrupt_id": "" if gate_approved else str(task_metadata.get("pending_interrupt_id") or ""),
                },
            },
        },
    )


def _sync_host_stage_run_agent_after_graph(
    *,
    engagement_id: str,
    run_id: str,
    actor_id: str,
    approved_gate_ids: tuple[str, ...] = (),
    last_executed_node: str = "",
    force_complete: bool = False, active_model_config_store, active_store
) -> AgentEvent | None:
    # Direct, cache-independent run-agent sync after a graph execution:
    # computes status/current node from the freshly built framework state
    # and writes the task update itself.  The materializer path is
    # idempotent too, but can read a snapshot whose cache signature does
    # not yet include this request's own graph events.
    state = _build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=active_model_config_store, active_store=active_store).state
    run_agent = _host_stage_run_agent_task(engagement_id, run_id, active_model_config_store=active_model_config_store, active_store=active_store)
    if run_agent is None or (
        run_agent.lease is not None and run_agent.lease.status == "active"
    ):
        # An active lease means a worker currently owns the run agent;
        # a released lease (report done) must not block re-arming it.
        return None
    target_status = (
        "completed"
        if force_complete
        else _host_stage_run_agent_task_status(
            state,
            approved_gate_ids=approved_gate_ids,
        )
    )
    # Use the node the graph actually executed last (a consumed gate's
    # successor), not the in-request framework phase, which can lag while
    # the ActionRequest completion event is appended after the resume.
    current_node = (
        last_executed_node
        or str(state.metadata.get("latest_host_stage_node") or "").strip()
        or state.phase
        or "host_context_bootstrap"
    )
    target_blockers: list[str] = []
    if target_status == "waiting_user" and (
        _host_stage_node_waits_for_runtime_start(state, current_node)
        or "host_runtime_start_required" in {str(item) for item in state.blockers}
    ):
        target_blockers = ["host_runtime_start_required"]
    target_metadata = {
        "host_stage_run_agent": True,
        "execution_owner": "agent_worker",
        "host_stage_node": current_node,
        "requires_explicit_host_runtime_start": _host_stage_requires_explicit_runtime_start(state),
        "graph_run_id": run_agent.graph_run_id or state.graph_run_id,
        "checkpoint_id": str(state.metadata.get("latest_checkpoint") or ""),
    }
    if (
        run_agent.status == target_status
        and run_agent.phase == current_node
        and all(run_agent.metadata.get(key) == value for key, value in target_metadata.items())
    ):
        return None
    return active_store.append_event(
        engagement_id,
        event_type="agent_runtime.task_updated",
        actor=actor_id,
        run_id=run_id,
        mission_id=run_agent.mission_id,
        conversation_id=run_agent.conversation_id,
        graph_run_id=run_agent.graph_run_id,
        payload={
            "task_id": run_agent.task_id,
            "update": {
                "status": target_status,
                "phase": current_node,
                "next_action": state.next_action or run_agent.next_action,
                "blockers": target_blockers,
                "metadata": target_metadata,
            },
        },
    )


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
    }.get(str(task.status or ""))
    if status is None:
        return ()
    events: list[AgentEvent] = []
    parent_id = str(metadata.get("agent_graph_parent") or "")
    if task.status in {"failed", "cancelled"} and parent_id:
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
                else f"runtime task ended with status {task.status}"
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
                active_store.append_event(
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
        active_store.append_event(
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
        while len(operator_intake_plan_cache) > 128:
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
        _runtime_task_light_cache[cache_key] = (time.monotonic(), resolved)
        return resolved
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
            _runtime_task_light_cache[cache_key] = (time.monotonic(), resolved)
            return resolved
        except ValueError:
            continue
    resolved = _runtime_task_by_id(engagement_id, task_id, active_model_config_store=active_model_config_store, active_store=active_store)
    _runtime_task_light_cache[cache_key] = (time.monotonic(), resolved)
    return resolved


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
            active_store.append_event(
                engagement_id,
                event_type="asset_graph.neo4j_synced",
                actor="asset_graph_syncer",
                payload={"counts": counts},
            )
        except Exception as exc:  # noqa: BLE001 - best-effort sync.
            try:
                active_store.append_event(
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


def _next_agent_tool_loop_turn_index(engagement_id: str, task_id: str, *, active_store) -> int:
    turns = _agent_tool_loop_turn_records(
        active_store.list_recent_events(engagement_id, limit=2000),
        task_id=task_id,
        limit=10_000,
    )
    if not turns:
        return 1
    return max(turn.turn_index for turn in turns) + 1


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
        active_store.append_event(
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
                    committed = active_store.append_event(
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
                active_store.append_event(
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
                    active_store.append_event(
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
                    active_store.append_event(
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
            committed = active_store.append_event(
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
        # web_assessment is optional enrichment: the deterministic
        # bootstrap already recorded surface facts, and the worker may
        # close with a compact summary.  Record a degradation warning
        # instead of rejecting the whole worker.
        web_events.append(
            active_store.append_event(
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
                    "reason": "web_assessment_contract_missing_degraded",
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

    raw_assessment = _coerce_web_surface_service_observations(
        raw_assessment,
        resolve_asset_id=_resolve_web_asset_id,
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
            active_store.append_event(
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
                active_store.append_event(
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
        candidate_findings=_merge_contract_rows(
            previous.candidate_findings if previous else (), incoming_findings, key="finding_id"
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
        },
    )
    assessed_event = active_store.list_events(engagement_id)[-1]
    committed = active_store.append_event(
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


def current_mission_projection_with_events(engagement_id: str, *, active_model_config_store, active_store, conversations_view_cache, missions_view_cache):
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
            return cached[2], cached[3]
    # A projection recompute means the event signature changed (or the
    # cache aged out).  Drop the product list caches so archived/restored
    # conversations, new missions and phase transitions become visible
    # immediately instead of lingering behind their TTL.
    conversations_view_cache.invalidate()
    missions_view_cache.invalidate()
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
        _mission_projection_cache[engagement_id] = (time.monotonic(), signature, projection, events)
        if len(_mission_projection_cache) > 64:
            for key in list(_mission_projection_cache)[:32]:
                _mission_projection_cache.pop(key, None)
    return projection, events


def current_mission_projection(engagement_id: str, *, runtime):
    projection, _events = current_mission_projection_with_events(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store, conversations_view_cache=runtime.conversations_view_cache, missions_view_cache=runtime.missions_view_cache)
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
    events = runtime.active_store.list_events(engagement_id)
    cache_key = f"report:{engagement_id}:::{response_language}:{report_kind}"
    signature = (
        f"{_stateful_event_signature(events)}|{len(host_runs)}|{len(assets)}|"
        f"{len(assessment.candidate_findings) if assessment else 0}"
    )

    def _build() -> EngagementReportResponse:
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
    for engagement in runtime.active_store.list_engagements():
        projection = current_mission_projection(engagement.engagement_id, runtime=runtime)
        mission = next((item for item in projection.missions if item.mission_id == mission_id), None)
        if mission is not None:
            return engagement.engagement_id, mission, projection
    raise ValueError(f"unknown mission {mission_id}")


def current_mission_report(
    mission_id: str,
    *,
    conversation_id: str = "",
    response_language: ResponseLanguage = "en-US",
    report_kind: Literal["results", "audit"] = "results", runtime
) -> EngagementReportResponse:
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
    events = tuple(
        event
        for event in runtime.active_store.list_events(engagement_id)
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
    cache_key = f"report:{engagement_id}:{mission_id}:{selected_conversation_id}:{response_language}:{report_kind}"
    signature = (
        f"{_stateful_event_signature(events)}|{len(host_runs)}|{len(assets)}|"
        f"{len(assessment.candidate_findings) if assessment else 0}"
    )

    def _build() -> EngagementReportResponse:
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
            report_level="mission_host" if mission.mission_type is MissionType.HOST_PENTEST else "mission_asm",
            report_kind=report_kind,
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
            mission_title=str(getattr(mission, "title", "") or ""),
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
    runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
        proposal_event = runtime.active_store.append_event(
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
            ).model_copy(update={"status": "ready", "next_action": "Run the independent LLM Skill Reviewer, then expose the verdict to the Human Gate."})
            generated.append(
                runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
            runtime.active_store.append_event(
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
    appended = runtime.active_store.append_event(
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
            runtime.active_store.append_event(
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
            runtime.active_store.append_event(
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
    evidence_ids: list[str] = []
    for section in results.sections:
        if section.section_id == "vulnerability_findings":
            for item in section.items:
                _cvss_score, _cvss_vector = _cvss_reference_for_finding(item.get("category"), item.get("risk_level"))
                findings.append(
                    {
                        "finding_id": str(item.get("finding_id") or ""),
                        "title": str(item.get("title") or ""),
                        "category": str(item.get("category") or ""),
                        "category_label": str(item.get("category_label") or ""),
                        "cwe": str(item.get("cwe") or ""),
                        "risk_level": _risk_level_from_cvss(_cvss_score),
                        "cvss_reference_score": _cvss_score,
                        "cvss_reference_vector": _cvss_vector,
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
                        "verdict": str(item.get("verdict") or ""),
                        "next_step": str(item.get("next_step") or ""),
                    }
                )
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
        for key in ("model_call_count", "completed_calls", "failed_calls", "tool_call_count", "total_tokens", "cached_prompt_tokens", "uncached_prompt_tokens"):
            aggregated_stats[key] = int(aggregated_stats.get(key) or 0) + int(bucket.get(key) or 0)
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
            stage = str(item.get("阶段") or item.get("node") or "").strip()
            if not stage:
                continue
            timeline_rows.append(
                {
                    "阶段": _zh_report_stage_label(stage),
                    "推进次数": str(item.get("推进次数") or item.get("count") or ""),
                    "状态分布": str(item.get("状态分布") or item.get("statuses") or ""),
                    "起止": str(item.get("起止") or ""),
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
    try:
        assessment = runtime.active_store.get_web_assessment(engagement_id)
        global_refs = collect_evidence_refs(
            assessment_refs=assessment.evidence_refs if assessment else (),
            host_events=runtime.active_store.list_events(engagement_id),
        )
        evidence_number_map = {
            str(ref.evidence_id): index + 1
            for index, ref in enumerate(global_refs)
        }
    except Exception:  # noqa: BLE001 - numbering is best-effort
        evidence_number_map = {}

    def _audit_items(section_id: str) -> list[dict[str, Any]]:
        section = next((s for s in audit.sections if s.section_id == section_id), None)
        if section is None:
            return []
        return [dict(item) for item in section.items]

    audit_section_meta = [
        {"section_id": section.section_id, "title": section.title, "item_count": len(section.items)}
        for section in audit.sections
    ]
    try:
        live_title = str(runtime.active_store.get_engagement(engagement_id).scope_snapshot.title or "").strip()
    except Exception:  # noqa: BLE001 - title fallback is best-effort
        live_title = ""
    project_name = live_title or (results.title or "").replace(" 测试报告", "").replace(" Test Report", "")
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
        "scope": scope_item,
        "findings": findings,
        "verified_findings": [item for item in findings if item.get("verified")],
        "candidate_findings": [item for item in findings if not item.get("verified")],
        "observations": observations,
        "observation_count": len(observations),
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
        "tool_runtime_rows": _audit_items("host_tool_runtime"),
        "evidence_rows": _audit_items("host_evidence"),
        "agent_action_rows": _audit_items("agent_actions"),
        "audit_event_rows": _audit_items("audit"),
        "workspace_state": build_report_writer_workspace_context(
            engagement_id,
            runtime.active_store.list_events(engagement_id),
        ),
    }


def _run_report_writer(engagement_id: str, actor_id: str = "system", *, regenerate: bool = False, runtime) -> dict[str, Any]:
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
            from .workspace_state_engine import load_definitions, workspace_completion_advisory

            events = runtime.active_store.list_events(engagement_id)
            event_dicts: list[dict[str, Any]] = []
            for event in events:
                if hasattr(event, "model_dump"):
                    event_dicts.append(event.model_dump(mode="json"))
                elif isinstance(event, dict):
                    event_dicts.append(dict(event))
            advisory = workspace_completion_advisory(engagement_id, event_dicts, load_definitions())
            if not advisory["ready"] and advisory.get("registration_problems"):
                return {
                    "status": "deferred",
                    "engagement_id": engagement_id,
                    "reason": "model_channel_without_identity",
                    "blockers": [str(item or "model_channel_without_identity") for item in advisory["registration_problems"]],
                }
            if not advisory["ready"]:
                judge_visits = sum(
                    1
                    for event in event_dicts
                    if (
                        str(event.get("event_type") or "")
                        in {"agent_runtime.host_stage_node_executed", "agent_framework.service_handler_executed"}
                        and isinstance(event.get("payload"), dict)
                        and str(event.get("payload", {}).get("node_id") or "") == "host_evidence_judge"
                    )
                )
                if judge_visits < 3:
                    return {
                        "status": "deferred",
                        "engagement_id": engagement_id,
                        "reason": "completion_invariant_not_met",
                        "blockers": [str(item.get("channel_id") or "") for item in advisory["blockers"][:20]],
                    }
        except Exception:  # noqa: BLE001 - projection failure must not block reporting.
            pass
    if not regenerate:
        existing = runtime.active_store.list_events(engagement_id)
        if any(
            str(event.event_type or "") == "agent_runtime.report_writer_completed"
            for event in existing
        ):
            return {"status": "already_completed", "engagement_id": engagement_id}
    # Deterministic class probes before report generation so spec-driven
    # capabilities (weak_session / dom_xss / setup_unauth) are confirmed
    # even when the host model never produced proof-quality probe output.
    try:
        for host_run in runtime.active_store.list_host_runs(engagement_id):
            run_status = str(getattr(host_run, "status", "") or "").lower()
            if run_status not in {"succeeded", "completed", "failed", "interrupted"}:
                continue
            existing_events = tuple(runtime.active_store.list_events(engagement_id))
            if any(
                str(ev.event_type or "") == "agent_runtime.capability_probe_executed"
                and ev.run_id == host_run.run_id
                for ev in existing_events
            ):
                continue
            _host_run_capability_probe_pass(
                store=runtime.active_store,
                engagement_id=engagement_id,
                host_run=host_run,
                events=existing_events,
                actor_id=actor_id,
            )
            _distill_evidence_learned_pass(
                store=runtime.active_store,
                engagement_id=engagement_id,
                host_run=host_run,
                events=tuple(runtime.active_store.list_events(engagement_id)),
                actor_id=actor_id,
            )
            _process_proposed_probe_spec_pass(
                store=runtime.active_store,
                engagement_id=engagement_id,
                host_run=host_run,
                events=tuple(runtime.active_store.list_events(engagement_id)),
                actor_id=actor_id,
            )
    except Exception as exc:  # noqa: BLE001 - report generation must continue
        print(f"[report-writer] capability probe/learning/spec pass failed: {type(exc).__name__}: {exc}", flush=True)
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
            timeout_seconds=120.0,
        )
        provider = build_provider(config)
    except Exception as exc:  # noqa: BLE001
        print(f"[report-writer] model config unavailable: {type(exc).__name__}: {exc}", flush=True)
        return {"status": "skipped_no_model", "engagement_id": engagement_id}

    response_language = _load_report_language()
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

    results_markdown = ""
    audit_markdown = ""
    try:
        results_markdown = _report_writer_full_markdown(provider, dossier, "results", response_language=response_language)
        results_note = "Report Writer Agent generated full results report (LLM)."
    except Exception as exc:  # noqa: BLE001
        print(f"[report-writer] results LLM generation failed: {type(exc).__name__}: {exc}", flush=True)
        results_note = "Report Writer deterministic fallback (results LLM generation failed); fact-only structured report."
    try:
        audit_markdown = _report_writer_full_markdown(provider, dossier, "audit", response_language=response_language)
        audit_note = "Report Writer Agent generated full audit report (LLM)."
    except Exception as exc:  # noqa: BLE001
        print(f"[report-writer] audit LLM generation failed: {type(exc).__name__}: {exc}", flush=True)
        audit_note = "Report Writer deterministic fallback (audit LLM generation failed); fact-only structured report."
    # Deterministic fact-only fallback so a failed kind never blocks the
    # other kind or leaves an empty/incorrect draft.
    results_markdown = results_markdown or _sections_markdown_fallback(results_report)
    audit_markdown = audit_markdown or _sections_markdown_fallback(audit_report)

    results_report = _report_with_full_markdown(results_report, results_markdown)
    audit_report = _report_with_full_markdown(audit_report, audit_markdown)
    results_draft = _create_persisted_report_draft(
        results_report,
        actor_id=actor_id,
        note=results_note,
        active_model_config_store=runtime.active_model_config_store,
        active_settings=runtime.active_settings,
        active_store=runtime.active_store,
    )
    audit_draft = _create_persisted_report_draft(
        audit_report,
        actor_id=actor_id,
        note=audit_note,
        active_model_config_store=runtime.active_model_config_store,
        active_settings=runtime.active_settings,
        active_store=runtime.active_store,
    )
    # Archive the daemon's deterministic en-US template families now that
    # mature LLM drafts exist in the UI-language families.  The template
    # families would otherwise keep an open draft visible next to the
    # mature report (and 100+ old revisions in the Web list).
    _supersede_legacy_template_revisions(
        engagement_id=engagement_id,
        mission_id="",
        conversation_id="",
        mature_document_id=results_draft.document_id,
        superseded_by=results_draft.report_id,
        actor_id=actor_id,
        active_store=runtime.active_store,
    )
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
        missions = tuple(projection.missions)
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
            mission_results_md = _report_writer_full_markdown(provider, mission_dossier, "results", response_language=response_language)
            mission_audit_md = _report_writer_full_markdown(provider, mission_dossier, "audit", response_language=response_language)
            mission_results = _report_with_full_markdown(mission_results, mission_results_md)
            mission_audit = _report_with_full_markdown(mission_audit, mission_audit_md)
            mission_results_draft = _create_persisted_report_draft(
                mission_results,
                actor_id=actor_id,
                note="Report Writer Agent generated full mission results report (LLM).",
                active_model_config_store=runtime.active_model_config_store,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
            mission_audit_draft = _create_persisted_report_draft(
                mission_audit,
                actor_id=actor_id,
                note="Report Writer Agent generated full mission audit report (LLM).",
                active_model_config_store=runtime.active_model_config_store,
                active_settings=runtime.active_settings,
                active_store=runtime.active_store,
            )
            _supersede_legacy_template_revisions(
                engagement_id=engagement_id,
                mission_id=mission_id,
                conversation_id=str(getattr(mission_results, "conversation_id", "") or ""),
                mature_document_id=mission_results_draft.document_id,
                superseded_by=mission_results_draft.report_id,
                actor_id=actor_id,
                active_store=runtime.active_store,
            )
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
                    "results_report_id": mission_results_draft.report_id,
                    "audit_report_id": mission_audit_draft.report_id,
                }
            )
        except Exception as exc:  # noqa: BLE001 - one mission failure must not drop the project reports
            print(f"[report-writer] mission {mission_id} generation failed: {type(exc).__name__}: {exc}", flush=True)
    runtime.active_store.append_event(
        engagement_id,
        event_type="agent_runtime.report_writer_completed",
        actor=actor_id,
        payload={
            "schema_version": "netsec.report_writer/3",
            "results_report_id": results_draft.report_id,
            "audit_report_id": audit_draft.report_id,
            "mission_report_ids": mission_report_ids,
            "language": response_language,
        },
    )
    return {
        "status": "completed",
        "engagement_id": engagement_id,
        "results_report_id": results_draft.report_id,
        "audit_report_id": audit_draft.report_id,
        "mission_report_ids": mission_report_ids,
    }


def _enqueue_report_writer(engagement_id: str, actor_id: str = "system", *, runtime) -> None:
    """Queue and immediately launch the dedicated report-writing stage.

    The report writer is a first-class orchestration role: it runs after
    the Host run reaches a terminal state and the evidence is synced.  The
    ready runtime task is created for visibility/audit, and generation is
    launched directly in a background thread (single-flight per
    engagement) instead of waiting for the next daemon poll -- the daemon
    dispatch remains only an idempotent fallback."""
    try:
        # Only enqueue after the Host run reaches a terminal state; the
        # ASM stage's graph completions must not trigger a premature
        # report-writer run that would freeze a partial report forever.
        host_runs = runtime.active_store.list_host_runs(engagement_id)
        if not any(
            str(run.status or "").lower() in {"completed", "succeeded", "failed", "cancelled"}
            for run in host_runs
        ):
            return
        task_id = f"task.report.writer.{engagement_id}"
        existing = runtime.active_store.list_events(engagement_id)
        if any(
            str(event.event_type or "") == "agent_runtime.report_writer_completed"
            for event in existing
        ):
            return
        task_payload = {
            "task_id": task_id,
            "engagement_id": engagement_id,
            "agent_role": "report_writer",
            "title": "Report Writer: mature results/audit reports",
            "objective": "Generate mature results and audit reports for the project and its ASM/Host missions from the evidence dossier.",
            "status": "ready",
            "phase": "report_writer",
            "worker_kind": "report_writer",
            "session_id": f"session.{engagement_id}.report_writer.main",
            "conversation_id": f"session.{engagement_id}.report_writer.main",
            "priority": 90,
            "metadata": {
                "source": "report_writer",
                "report_writer": True,
                "engagement_id": engagement_id,
            },
        }
        runtime.active_store.append_event(
            engagement_id,
            event_type="agent_runtime.task_created",
            actor=actor_id,
            mission_id=task_payload.get("mission_id") or None,
            conversation_id=task_payload.get("conversation_id") or None,
            graph_run_id=task_payload.get("graph_run_id") or None,
            payload={"task": task_payload},
        )

        def _run_report_writer_direct() -> None:
            """Run the report writer once and mark the runtime task complete."""
            try:
                with runtime.report_writer_single_flight_guard:
                    lock = runtime.report_writer_single_flight.setdefault(engagement_id, threading.Lock())
                with lock:
                    result = _run_report_writer(engagement_id, actor_id=actor_id, runtime=runtime)
                status = str((result or {}).get("status") or "")
                if status not in {"completed", "already_completed", "skipped_no_model"}:
                    print(f"[report-writer] direct run {engagement_id}: status={status}", flush=True)
                    return
                try:
                    runtime.active_store.append_event(
                        engagement_id,
                        event_type="agent_runtime.task_updated",
                        actor=actor_id,
                        payload={
                            "task_id": task_id,
                            "update": {
                                "status": "completed",
                                "metadata": {
                                    "report_writer_completed": True,
                                    "report_writer_status": status,
                                },
                            },
                        },
                    )
                except Exception as exc:  # noqa: BLE001 - best-effort mark-complete
                    print(
                        f"[report-writer] mark-complete {task_id}: {type(exc).__name__}: {exc}",
                        flush=True,
                    )
            except Exception as exc:  # noqa: BLE001 - one failure must not break the request
                print(
                    f"[report-writer] background run failed {engagement_id}: {type(exc).__name__}: {exc}",
                    flush=True,
                )

        threading.Thread(
            target=_run_report_writer_direct,
            name=f"report-writer:{engagement_id[:12]}",
            daemon=True,
        ).start()
    except Exception as exc:  # noqa: BLE001 - best-effort queue
        print(f"[report-writer] enqueue failed {engagement_id}: {type(exc).__name__}: {exc}", flush=True)


def _maybe_auto_report_drafts(engagement_id: str, actor_id: str = "system", *, runtime) -> None:
    """Auto-maintain report drafts when a stage completes.

    Reports are projections of durable state. At stage boundaries the
    system freezes a draft so the operator can review/finalize it; a
    second stage completion updates the live summary but does not spam new
    draft revisions while one is already open.
    """
    try:
        projection = current_mission_projection(engagement_id, runtime=runtime)
        for mission in projection.missions:
            conversation_id = mission.primary_conversation_id or ""
            lifecycle = _report_lifecycle_projection(
                engagement_id=engagement_id,
                mission_id=mission.mission_id,
                conversation_id=conversation_id,
                document_id=report_document_id(engagement_id, mission.mission_id, conversation_id, _load_report_language()),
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
                    response_language=_load_report_language(), runtime=runtime
                )
                if _report_result_signature(prior) == _report_result_signature(live_refresh):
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
                    str(getattr(run.status, "value", run.status)) in {"succeeded", "failed", "cancelled"}
                    for run in mission_runs
                )
            if not terminal:
                continue
            live = current_mission_report(
                mission.mission_id,
                conversation_id=conversation_id,
                response_language=_load_report_language(), runtime=runtime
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
            document_id=report_document_id(engagement_id, "", "", _load_report_language()),
            active_store=runtime.active_store,
        )
        open_project_revisions = tuple(item for item in project_lifecycle.revisions if item.status in {"draft", "in_review"})
        if open_project_revisions:
            prior = _report_snapshot_by_id(open_project_revisions[0].report_id, active_store=runtime.active_store)
            live = current_engagement_report(engagement_id, response_language=_load_report_language(), runtime=runtime)
            if _report_result_signature(prior) == _report_result_signature(live):
                return
        else:
            child_reports = sum(1 for mission in projection.missions if mission.report_status)
            if child_reports == 0:
                return
            live = current_engagement_report(engagement_id, response_language=_load_report_language(), runtime=runtime)
        _create_persisted_report_draft(
            live,
            actor_id=actor_id,
            note="Auto project draft after stage reports (refreshed on content change)",
            active_model_config_store=runtime.active_model_config_store,
            active_settings=runtime.active_settings,
            active_store=runtime.active_store,
        )
    except Exception as exc:  # noqa: BLE001 - report maintenance is best-effort
        print(f"[auto-report] {engagement_id}: {type(exc).__name__}: {exc}", flush=True)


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
            runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
        if web_probe_session["reason"] and not _has_auth_session_unavailable_event(engagement_id, runtime):
            try:
                runtime.active_store.append_event(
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
                    runtime.active_store.append_event(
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
                        runtime.active_store.append_event(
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
                        runtime.active_store.append_event(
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
            runtime.active_store.append_event(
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
            runtime.active_store.append_event(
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


def _materialize_host_stage_runtime_tasks(
    *,
    engagement_id: str,
    run_id: str,
    actor_id: str,
    include_completed: bool,
    include_terminal_nodes: bool,
    reason: str, runtime
) -> HostStageMaterializeResponse:
    state = _build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
    snapshot = current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
    existing = _existing_host_stage_runtime_tasks(snapshot, run_id)
    root_task = _host_stage_root_runtime_task(snapshot, run_id)
    created_events: list[AgentEvent] = []
    updated_events: list[AgentEvent] = []
    created_task_ids: list[str] = []
    reused_task_ids: list[str] = []
    if root_task is None or not root_task.metadata.get("host_stage_run_agent"):
        # 1.3A invariant: the persistent run-agent task is the only
        # claimable execution unit per Host run.  It must be created as a
        # durable task_created event (not only a projection) so restarts
        # and cached snapshots cannot lose it; without it the embedded
        # daemon has no claimable host_pentest task and the run parks as
        # "running" forever.
        run_agent_task_id = _stable_task_id("host_stage", engagement_id, run_id, "run_agent")
        root_phase = str(
            state.state.metadata.get("latest_host_stage_node")
            or state.state.phase
            or "host_context_bootstrap"
        )
        root_task = AgentRuntimeTask(
            task_id=run_agent_task_id,
            engagement_id=engagement_id,
            mission_id=state.state.mission_id,
            conversation_id=state.state.conversation_id,
            graph_run_id=state.state.graph_run_id,
            parent_mission_id=state.state.parent_mission_id,
            agent_role="host_pentest",
            title="Host Stage Run Agent",
            objective=(
                str(getattr(state.state, "objective", "") or "")
                or "Execute the current Host proof-loop node with the Agent Worker."
            ),
            status=_host_stage_run_agent_task_status(state.state),
            phase=root_phase,
            worker_kind="host_pentest",
            parent_task_id=None,
            depends_on_task_ids=(),
            target_asset_ids=(state.state.target_asset_id,) if state.state.target_asset_id else (),
            host_run_id=run_id,
            context_fingerprint=str(getattr(state.state, "context_fingerprint", "") or ""),
            session_id=state.state.conversation_id,
            priority=100,
            next_action=_host_stage_node_next_action(root_phase, state.state, "ready"),
            blockers=_host_stage_run_agent_blockers(
                state.state,
                _host_stage_run_agent_task_status(state.state),
                root_phase,
            ),
            evidence_refs=state.state.evidence_refs,
            metadata={
                "source": "host_stage_run_agent_bootstrap",
                "execution_owner": "agent_worker",
                "host_stage_run_agent": True,
                "host_stage_node": root_phase,
                "host_stage_node_title": "Host stage run agent",
                "requires_explicit_host_runtime_start": _host_stage_requires_explicit_runtime_start(state.state),
                "host_graph_id": build_host_pentest_graph_spec().graph_id,
                "checkpoint_id": str(state.state.metadata.get("latest_checkpoint") or ""),
                "handoff_id": state.state.handoff_id,
                "risk_mode": state.state.risk_mode,
                "autonomy_mode": state.state.autonomy_mode,
                "knowledge_refs": list(state.state.knowledge_refs),
                "skill_refs": list(state.state.skill_refs),
                "tool_result_envelope_refs": list(state.state.tool_result_envelope_refs[:24]),
                "checkpoint_refs": list(state.state.checkpoint_refs[:12]),
                "resume_plan_refs": list(state.state.resume_plan_refs[:12]),
                "failure_attribution_refs": list(state.state.failure_attribution_refs[:12]),
            },
        )
        created_task_ids.append(run_agent_task_id)
        created_events.append(
            runtime.active_store.append_event(
                engagement_id,
                event_type="agent_runtime.task_created",
                actor=actor_id,
                run_id=run_id,
                mission_id=state.state.mission_id,
                conversation_id=state.state.conversation_id,
                graph_run_id=state.state.graph_run_id,
                payload={
                    "schema_version": "netsec.agent_runtime_task_created/1",
                    "task": root_task.model_dump(mode="json"),
                    "source": "host_stage_run_agent_bootstrap",
                    "reason": reason,
                },
            )
        )
    # The created run-agent task is now the authoritative root for the
    # sync block below (the previous root candidate may be a derived
    # handoff projection that lacks the run-agent flag).
    if (
        root_task is not None
        and root_task.metadata.get("host_stage_run_agent")
        and (root_task.lease is None or root_task.lease.status != "active")
    ):
        # Run-agent state sync: the coordinator task is the one claimable
        # execution unit per Host run.  LangGraph owns node progression;
        # this sync keeps the task's status/current-node in lockstep.
        run_agent_status = _host_stage_run_agent_task_status(state.state)
        current_node = (
            str(state.state.metadata.get("latest_host_stage_node") or "").strip()
            or state.state.phase
            or "host_context_bootstrap"
        )
        target_metadata = {
            "host_stage_run_agent": True,
            "execution_owner": "agent_worker",
            "host_stage_node": current_node,
            "requires_explicit_host_runtime_start": _host_stage_requires_explicit_runtime_start(state.state),
            "graph_run_id": root_task.graph_run_id or state.state.graph_run_id,
            "checkpoint_id": str(state.state.metadata.get("latest_checkpoint") or ""),
        }
        needs_sync = (
            root_task.status != run_agent_status
            or root_task.phase != current_node
            or any(root_task.metadata.get(key) != value for key, value in target_metadata.items())
        )
        if needs_sync:
            updated_events.append(
                runtime.active_store.append_event(
                    engagement_id,
                    event_type="agent_runtime.task_updated",
                    actor=actor_id,
                    run_id=run_id,
                    mission_id=root_task.mission_id,
                    conversation_id=root_task.conversation_id,
                    graph_run_id=root_task.graph_run_id,
                    payload={
                        "task_id": root_task.task_id,
                        "update": {
                            "status": run_agent_status,
                            "phase": current_node,
                            "next_action": state.state.next_action or root_task.next_action,
                            "blockers": list(
                                _host_stage_run_agent_blockers(state.state, run_agent_status, current_node)
                            ),
                            "metadata": target_metadata,
                        },
                    },
                )
            )
    for spec in _host_stage_runtime_task_specs(
        engagement_id=engagement_id,
        run_id=run_id,
        state=state.state,
        root_task=root_task,
        include_completed=include_completed,
        include_terminal_nodes=include_terminal_nodes,
        reason=reason,
    ):
        existing_task = existing.get(str(spec.metadata.get("host_stage_dedupe_key") or ""))
        if existing_task is not None:
            reused_task_ids.append(existing_task.task_id)
            # Nodes are materialized up front for visibility, but a planned
            # node becomes claimable only after the graph state proves its
            # prerequisites.  This is the release handshake between
            # LangGraph and the production Agent Worker.
            target_status = existing_task.status
            if (
                existing_task.status in {"planned", "ready"}
                and spec.status != "planned"
                and spec.status != existing_task.status
            ):
                target_status = spec.status
            synced_metadata = {
                "graph_released": target_status == "ready",
                "requires_explicit_host_runtime_start": bool(
                    spec.metadata.get("requires_explicit_host_runtime_start")
                ),
            }
            needs_sync = (
                target_status != existing_task.status
                or tuple(existing_task.blockers) != tuple(spec.blockers)
                or any(existing_task.metadata.get(key) != value for key, value in synced_metadata.items())
            )
            if existing_task.lease is None and needs_sync:
                updated_events.append(
                    runtime.active_store.append_event(
                        engagement_id,
                        event_type="agent_runtime.task_updated",
                        actor=actor_id,
                        run_id=run_id,
                        mission_id=existing_task.mission_id,
                        conversation_id=existing_task.conversation_id,
                        graph_run_id=existing_task.graph_run_id,
                        payload={
                            "task_id": existing_task.task_id,
                            "update": {
                                "status": target_status,
                                "priority": spec.priority,
                                "next_action": (
                                    spec.next_action
                                    if existing_task.status in {"planned", "ready"}
                                    else existing_task.next_action
                                ),
                                "blockers": list(spec.blockers),
                                "context_fingerprint": spec.context_fingerprint,
                                "metadata": synced_metadata,
                            },
                        },
                    )
                )
            continue
        created_task_ids.append(spec.task_id)
        created_events.append(
            runtime.active_store.append_event(
                engagement_id,
                event_type="agent_runtime.task_created",
                actor=actor_id,
                run_id=run_id,
                mission_id=spec.mission_id,
                conversation_id=spec.conversation_id,
                graph_run_id=spec.graph_run_id,
                payload={
                    "schema_version": "netsec.agent_runtime_task_created/1",
                    "task": spec.model_dump(mode="json"),
                    "source": "host_stage_langgraph_materializer",
                    "reason": reason,
                },
            )
        )
    refreshed_state = _build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
    context_file, stage_context_file, context_fingerprint = _refresh_host_stage_context_files(
        engagement_id=engagement_id,
        run_id=run_id,
        state=refreshed_state,
        task_ids=(*created_task_ids, *reused_task_ids),
        reason=reason,
        active_host_scheduler=runtime.active_host_scheduler,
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
    # Materialization is also used as an idempotent graph/worker
    # synchronization handshake.  Persisting a product timeline event for
    # every no-op handshake made long Host runs grow indefinitely and made
    # the Web look as if the proof-loop was repeatedly recreated.  Keep an
    # audit event only when the durable runtime projection actually
    # changed; callers still receive the current state and refreshed
    # context files on a no-op synchronization.
    summary_event = None
    if created_events:
        summary_event = runtime.active_store.append_event(
            engagement_id,
            event_type="agent_runtime.host_stage_materialized",
            actor=actor_id,
            run_id=run_id,
            mission_id=refreshed_state.state.mission_id,
            conversation_id=refreshed_state.state.conversation_id,
            graph_run_id=refreshed_state.state.graph_run_id,
            payload={
                "schema_version": "netsec.host_stage_materialization/1",
                "run_id": run_id,
                "host_stage_phase": refreshed_state.state.phase,
                "host_stage_status": refreshed_state.state.status,
                "created_task_ids": created_task_ids,
                "reused_task_ids": reused_task_ids,
                "updated_task_ids": [
                    str(event.payload.get("task_id") or "") for event in updated_events
                ],
                "agent_context_file": context_file,
                "host_stage_context_file": stage_context_file,
                "agent_context_fingerprint": context_fingerprint,
                "include_completed": include_completed,
                "include_terminal_nodes": include_terminal_nodes,
                "reason": reason,
            },
        )
    response_events = (*created_events, *updated_events)
    if summary_event is not None:
        response_events = (*response_events, summary_event)
    return HostStageMaterializeResponse(
        engagement_id=engagement_id,
        run_id=run_id,
        state=_build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
        created_task_ids=tuple(created_task_ids),
        reused_task_ids=tuple(reused_task_ids),
        events=response_events,
        agent_context_file=context_file,
        host_stage_context_file=stage_context_file,
        agent_context_fingerprint=context_fingerprint,
        snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
        metrics={
            "created_task_count": len(created_task_ids),
            "reused_task_count": len(reused_task_ids),
            "updated_task_count": len(updated_events),
            "host_stage_node_count": len(build_host_pentest_graph_spec().nodes),
            "agent_context_file_refreshed": bool(context_file),
            "host_stage_context_file_written": bool(stage_context_file),
        },
    )


def _materialize_host_stages_after_graph_run(
    *,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
    graph_response: EngagementAgentGraphRunResponse, runtime
) -> tuple[HostStageMaterializeResponse, ...]:
    if graph_response.graph_run.status != "completed":
        return ()
    final_state = graph_response.graph_run.final_state
    host_run_ids = tuple(run_id for run_id in final_state.host_run_ids if run_id)
    if not host_run_ids:
        return ()
    if final_state.current_node not in {"host_pentest", "evidence_judge", "skill_distiller", "report_generation"}:
        return ()
    materializations: list[HostStageMaterializeResponse] = []
    snapshot = current_engagement_agent_runtime(
        engagement_id,
        active_model_config_store=runtime.active_model_config_store,
        active_store=runtime.active_store,
    )
    for run_id in host_run_ids:
        if _existing_host_stage_runtime_tasks(snapshot, run_id):
            continue
        materializations.append(
            _materialize_host_stage_runtime_tasks(
                engagement_id=engagement_id,
                run_id=run_id,
                actor_id=request.actor_id,
                include_completed=False,
                include_terminal_nodes=True,
                reason=f"production graph run {graph_response.graph_run.run_id} reached Host stage", runtime=runtime
            )
        )
    return tuple(materializations)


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
        store.append_event(
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor=actor_id,
            payload={
                "task_id": str(getattr(conflict, "task_id", "")),
                "update": {
                    "status": "cancelled",
                    "blockers": ["superseded_asm_run_agent_generation"],
                    "next_action": "Superseded by a newer ASM run-agent generation.",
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
    plan: ReconPlan = build_recon_plan(shape, decided_by="floor")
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
            objective=(
                "Map the approved assets to Stage 1 depth: route them across the domain/web/"
                "service-port/cloud-CDN/organisation lanes, then pass the ownership, exposure and "
                "hypothesis gates with evidence or an explicit skip reason."
            ),
            status="ready",
            phase=_ASM_DEPTH_PHASE,
            worker_kind=ASM_RUN_AGENT_WORKER_KIND,
            priority=ASM_RUN_AGENT_PRIORITY,
            target_asset_ids=tuple(str(asset.asset_id) for asset in assets),
            next_action=state.node,
            metadata=asm_depth_task_metadata(state, plan),
        )
        store.append_event(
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
            store.append_event(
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
            store.append_event(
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
            # Keep the plan/lane view fresh without advancing the machine.
            store.append_event(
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
    """Materialize the ASM run-agent once the graph has entered the depth node."""

    # "interrupted" is the normal state once the run parks at the Stage 2
    # target-selection human gate -- the ASM depth node has already been passed,
    # so the run-agent must still be (re)materialized/advanced.  Only a failed
    # graph run is skipped.
    if str(graph_response.graph_run.status) not in {"completed", "interrupted"}:
        return None
    final_state = graph_response.graph_run.final_state
    if str(getattr(final_state, "current_node", "")) not in {
        _ASM_DEPTH_PHASE,
        "web_surface_assessment",
        "stage1_summary",
        "target_selection",
    }:
        return None
    try:
        return _materialize_asm_depth_runtime_task(
            engagement_id=engagement_id,
            actor_id=request.actor_id,
            reason=f"production graph run {graph_response.graph_run.run_id} reached the ASM depth node",
            runtime=runtime,
        )
    except Exception as exc:  # noqa: BLE001 - depth work must not break the graph result
        logging.getLogger(__name__).warning("ASM depth materialization failed: %s", exc)
        return {"engagement_id": engagement_id, "error": str(exc)}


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
        model_route_fn=(
            _build_llm_graph_router_from_model_config(runtime.active_model_config_store)
            if model_routing_enabled
            else None
        ),
    )
    try:
        # Coverage-driven safety net: every graph pass re-checks approved
        # Web/domain assets that are not yet covered by an assessment and
        # probes them in the background (bounded by a cooldown).
        _bootstrap_web_surface_probe(engagement_id, request.actor_id, runtime=runtime)
    except Exception:  # noqa: BLE001 - best-effort safety net.
        pass
    host_stage_materializations = _materialize_host_stages_after_graph_run(
        engagement_id=engagement_id,
        request=request,
        graph_response=graph_response, runtime=runtime
    )
    _materialize_asm_depth_after_graph_run(
        engagement_id=engagement_id,
        request=request,
        graph_response=graph_response,
        runtime=runtime,
    )
    _benchmark_verdict_probe(engagement_id, actor_id=request.actor_id, runtime=runtime)
    _maybe_auto_report_drafts(engagement_id, actor_id=request.actor_id, runtime=runtime)
    _enqueue_report_writer(engagement_id, actor_id=request.actor_id, runtime=runtime)
    if host_stage_materializations:
        return graph_response.model_copy(
            update={
                "host_stage_materializations": tuple(
                    _host_stage_materialization_summary(item) for item in host_stage_materializations
                )
            }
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
    event = runtime.active_store.append_event(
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
        runtime.active_store.append_event(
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
    event = runtime.active_store.append_event(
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
    try:
        host_run = runtime.active_store.get_host_run(engagement_id, host_run_id)
    except Exception:  # noqa: BLE001 - a projection must not fail the cockpit
        return "", ""
    if host_run is None:
        return "", ""
    node_id, node_status = _host_stage_latest_node_execution(tuple(events))
    return project_host_run_phase(
        run_status=str(getattr(host_run.status, "value", host_run.status) or ""),
        node_tasks=({"node_id": node_id, "status": node_status},) if node_id else (),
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
    tasks = _runtime_session_tasks(snapshot, session, include_child_tasks=True)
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
    latest_turns = _agent_tool_loop_turn_records(events, task_id=focus_task.task_id, limit=1)
    latest_turn = latest_turns[-1] if latest_turns else None
    action_candidates = _runtime_session_action_candidates(events, session=session, tasks=tasks, limit=8)
    worker_pool_status = _runtime_worker_pool_status(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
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
    navigation_targets = _runtime_session_navigation_targets(
        engagement_id,
        session=session,
        focus_task=focus_task,
        actions=action_candidates,
        evidence_count=len(evidence_ids),
        report_id=report_id,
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
    host_phase, phase_source = _cockpit_host_phase(
        engagement_id,
        session=session,
        events=events,
        runtime=runtime,
    )
    return AgentRuntimeSessionCockpitResponse(
        engagement_id=engagement_id,
        host_phase=host_phase,
        phase_source=phase_source,
        session=session,
        root_task=root_task,
        focus_task=focus,
        child_tasks=tuple(task for task in tasks if task.task_id != root_task.task_id),
        latest_tool_loop=latest_turn,
        latest_observation_feedback=latest_observation_feedback,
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
        evidence_count=len(evidence_ids),
        report_id=report_id,
        event_cursor=events[-1].event_id if events else "",
        event_count=len(events),
        metrics={
            "session_task_count": len(tasks),
            "child_task_count": max(len(tasks) - 1, 0),
            "open_task_count": sum(1 for task in tasks if task.status not in {"completed", "cancelled"}),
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
    enable_knowledge = _runtime_task_knowledge_enabled(
        runtime.active_store,
        task,
        default=runtime.active_agent_runtime_config_store.get_document().enable_knowledge_default,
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
            max_knowledge_hits=6,
            include_untrusted_knowledge=True,
            include_expired_knowledge=False,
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
    if task.metadata.get("host_stage_run_agent") and task.host_run_id:
        # Run-agent mode: one persistent task drives every Host stage node.
        # The envelope is assembled for the current LangGraph node (from
        # the authoritative framework state), so context is fresh per node
        # while the task/checkpoint continuity stays with the run agent.
        state = _build_host_stage_framework_state(engagement_id, task.host_run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store).state
        node_id = str(task.metadata.get("host_stage_node") or state.phase or "").strip() or "host_context_bootstrap"
        envelope = _host_stage_agent_execution_envelope(
            node=_host_stage_graph_node(node_id),
            state=state,
            objective=_host_stage_node_objective(node_id, state),
            agent_context=context,
            task_metadata=task.metadata,
        )
        payload = envelope.model_dump(mode="json")
        payload["conversation_memory"] = _compact_conversation_memory_for_prompt(
            getattr(context, "conversation_memory", None)
        )
        payload["project_memory"] = compact_project_memory_for_prompt(
            runtime.active_project_memory_store.response()
        )
        return payload, context.context_fingerprint, tuple(warnings)
    if task.metadata.get("source") == "host_stage_langgraph_materializer" and task.host_run_id:
        node_id = str(task.metadata.get("host_stage_node") or task.phase or "").strip()
        state = _build_host_stage_framework_state(engagement_id, task.host_run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store).state
        envelope = _host_stage_agent_execution_envelope(
            node=_host_stage_graph_node(node_id),
            state=state,
            objective=task.objective,
            agent_context=context,
            task_metadata=task.metadata,
        )
        payload = envelope.model_dump(mode="json")
        payload["conversation_memory"] = _compact_conversation_memory_for_prompt(
            getattr(context, "conversation_memory", None)
        )
        payload["project_memory"] = compact_project_memory_for_prompt(
            runtime.active_project_memory_store.response()
        )
        return payload, context.context_fingerprint, tuple(warnings)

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
    is_run_agent = bool(task.metadata.get("host_stage_run_agent"))
    cache_key = (
        engagement_id,
        task.task_id,
        task.updated_at.isoformat(),
        str(task.metadata.get("host_stage_node") or ""),
    )
    cache_ttl = 60.0 if is_run_agent else 900.0
    now = time.monotonic()
    builder = False
    with runtime.task_execution_envelope_cache_lock:
        cached = runtime.task_execution_envelope_cache.get(cache_key)
        if cached is not None and now - cached[0] <= cache_ttl:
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
                if time.monotonic() - created > 900
            ]
            for key in expired:
                runtime.task_execution_envelope_cache.pop(key, None)
            while len(runtime.task_execution_envelope_cache) > 256:
                oldest = min(runtime.task_execution_envelope_cache, key=lambda key: runtime.task_execution_envelope_cache[key][0])
                runtime.task_execution_envelope_cache.pop(oldest, None)
        return envelope_payload, context_fingerprint, warnings, False
    finally:
        with runtime.task_execution_envelope_cache_lock:
            completed_flight = runtime.task_execution_envelope_flights.pop(cache_key, None)
            if completed_flight is not None:
                completed_flight.set()


def _append_projected_host_stage_tool_loop_turn(
    *,
    engagement_id: str,
    run_id: str,
    node_id: str,
    actor_id: str,
    status: str,
    summary: str,
    next_action: str,
    blockers: tuple[str, ...],
    evidence_ref_ids: tuple[str, ...],
    metadata: dict[str, Any], runtime
) -> tuple[AgentEvent, ...]:
    """Project Host LangGraph coordinator output into the same tool-loop ledger as real workers.

    This is not a fake provider call and does not claim target-facing tool execution.  It records the
    coordinator's node decision as a compact ReAct/tool-loop turn so recovery, replay, Evidence Judge and
    later real LLM workers all read the same append-only history.
    """

    task = _host_stage_runtime_task_for_node(engagement_id, run_id, node_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
    if task is None:
        return ()
    projection_meta = {
        **metadata,
        "host_stage_projection": True,
        "handler_mode": "coordinator_projection",
        "projection_boundary": (
            "Coordinator projection records state and evidence feedback only; real target-facing actions "
            "must arrive later through provider/tool-runtime turns."
        ),
        "evidence_ref_ids": list(evidence_ref_ids),
        "blockers": list(blockers),
    }
    execution_id = str(
        metadata.get("agent_execution_envelope_id")
        or metadata.get("execution_id")
        or _stable_task_id("host_stage_projection_exec", engagement_id, run_id, node_id)
    )
    turn_index = _next_agent_tool_loop_turn_index(engagement_id, task.task_id, active_store=runtime.active_store)
    llm_content = {
        "status": status,
        "summary": summary,
        "next_action": next_action,
        "host_stage_node": node_id,
        "service_finding_refs": list(_strings_from_any(metadata.get("service_finding_refs"))),
        "hypothesis_refs": list(_strings_from_any(metadata.get("hypothesis_refs"))),
        "work_order_refs": list(_strings_from_any(metadata.get("work_order_refs"))),
        "l3_candidate_refs": list(_strings_from_any(metadata.get("l3_candidate_refs"))),
        "poc_strategy_refs": list(_strings_from_any(metadata.get("poc_strategy_refs"))),
        "command_primitive_refs": list(_strings_from_any(metadata.get("command_primitive_refs"))),
        "l4_control_refs": list(_strings_from_any(metadata.get("l4_control_refs"))),
        "l5_impact_refs": list(_strings_from_any(metadata.get("l5_impact_refs"))),
        "evidence_ref_ids": list(evidence_ref_ids),
        "checkpoint_refs": list(_strings_from_any(metadata.get("checkpoint_refs"))),
        "resume_plan_refs": list(_strings_from_any(metadata.get("resume_plan_refs"))),
        "failure_attribution_refs": list(_strings_from_any(metadata.get("failure_attribution_refs"))),
        "repair_actions": list(_strings_from_any(metadata.get("repair_actions"))),
        "failure_attribution": {
            "category": str(metadata.get("failure_category") or ""),
            "blockers": list(blockers),
        },
        "projection_boundary": projection_meta["projection_boundary"],
    }
    request = AgentToolLoopTurnRequest(
        actor_id=actor_id,
        execution_id=execution_id,
        turn_index=turn_index,
        llm_message={"role": "assistant", "content": json.dumps(llm_content, ensure_ascii=False)},
        thought_summary=f"Host LangGraph coordinator projected {node_id}: {summary}",
        chosen_action=next_action,
        evidence_judgements=tuple(
            item
            for item in (
                metadata.get("evidence_judgements")
                if isinstance(metadata.get("evidence_judgements"), (list, tuple))
                else ()
            )
            if isinstance(item, dict)
        ),
        failure_attribution={
            "category": str(metadata.get("failure_category") or ""),
            "blockers": list(blockers),
        },
        repair_actions=tuple(_strings_from_any(metadata.get("repair_actions"))),
        status=status,  # type: ignore[arg-type]
        summary=summary,
        next_action=next_action,
        update_task=False,
        release_lease=False,
        metadata=projection_meta,
    )
    turn_id = _stable_task_id(
        "tool_loop_turn",
        engagement_id,
        task.task_id,
        request.execution_id,
        request.turn_index,
    )
    payload = {
        "schema_version": "netsec.agent_tool_loop_turn/1",
        "turn_id": turn_id,
        "task_id": task.task_id,
        "host_run_id": run_id,
        "execution_id": request.execution_id,
        "turn_index": request.turn_index,
        "status": request.status,
        "summary": request.summary or request.thought_summary or request.chosen_action,
        "thought_summary": request.thought_summary,
        "chosen_action": request.chosen_action,
        "llm_message": _compact_tool_loop_message(request.llm_message),
        "tool_calls": [],
        "tool_result_envelopes": [],
        "tool_result_envelope_refs": [],
        "evidence_refs": [],
        "evidence_ref_ids": list(evidence_ref_ids),
        "evidence_judgements": list(request.evidence_judgements),
        "failure_attribution": request.failure_attribution,
        "repair_actions": list(request.repair_actions),
        "reflection_required": bool(request.status in {"blocked", "deferred", "failed"} or blockers or request.repair_actions),
        "judge_required": bool(evidence_ref_ids or request.evidence_judgements or node_id in {"host_evidence_judge", "command_primitive_verification", "l4_control_validation", "l5_impact_validation"}),
        "next_action": request.next_action,
        "metadata": {
            **request.metadata,
            "failure_category": str(metadata.get("failure_category") or ""),
            "tool_result_envelope_refs": [],
            "evidence_ref_ids": list(evidence_ref_ids),
            "checkpoint_refs": list(_strings_from_any(metadata.get("checkpoint_refs"))),
            "resume_plan_refs": list(_strings_from_any(metadata.get("resume_plan_refs"))),
            "failure_attribution_refs": list(_strings_from_any(metadata.get("failure_attribution_refs"))),
            "reflection_required": bool(request.status in {"blocked", "deferred", "failed"} or blockers or request.repair_actions),
            "judge_required": bool(evidence_ref_ids or request.evidence_judgements or node_id in {"host_evidence_judge", "command_primitive_verification", "l4_control_validation", "l5_impact_validation"}),
        },
    }
    turn_event = runtime.active_store.append_event(
        engagement_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        actor=actor_id,
        run_id=run_id,
        mission_id=task.mission_id,
        conversation_id=task.conversation_id,
        graph_run_id=task.graph_run_id,
        payload=payload,
    )
    progress_event = _append_host_stage_tool_loop_progress_event(
        engagement_id=engagement_id,
        task=task,
        request=request,
        turn_id=turn_id,
        source_event_id=turn_event.event_id, active_store=runtime.active_store
    )
    return (turn_event, progress_event) if progress_event is not None else (turn_event,)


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
            next_action="Run Web surface/safe validation or sync Host evidence before distilling a reusable Skill draft.",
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
    if not evidence_refs:
        return AgentRuntimeDispatchExecution(
            status="deferred",
            summary="Skill Distiller did not create a draft because no target-bound evidence refs are available.",
            next_action="Collect or sync evidence first; Skill drafts must come from evidence-backed paths.",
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
            "Open Skill draft review, inspect redaction/evidence checks, then approve or edit before cross-run reuse."
            if response.result.ready_for_review
            else "Fix blocker checks before publishing or reusing this Skill."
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


def _host_stage_report_recovery(
    engagement_id: str,
    run_id: str,
    node_id: str,
    actor_id: str,
    host_run: Any,
    stage_state: Any,
    context_summary: dict[str, Any],
    emit: Any,
    *,
    runtime: Any,
) -> AgentRuntimeDispatchExecution:
    report = current_engagement_report(engagement_id, runtime=runtime)
    recovery = build_host_run_recovery_response(
        engagement_id,
        host_run,
        events=runtime.active_store.list_events(engagement_id),
    )
    try:
        if host_run.mission_id:
            live_report = current_mission_report(
                host_run.mission_id,
                conversation_id=host_run.conversation_id or "",
                response_language=_load_report_language(), runtime=runtime
            )
        else:
            live_report = report
        persisted_report = _create_persisted_report_draft(
            live_report,
            actor_id=actor_id,
            note="Automatic draft created when the Host run reached report recovery.",
            active_model_config_store=runtime.active_model_config_store,
            active_settings=runtime.active_settings,
            active_store=runtime.active_store,
        )
        report_id = persisted_report.report_id
        report_sha256 = persisted_report.markdown_sha256
    except Exception as exc:  # noqa: BLE001 - a report persistence failure must not fail the terminal node.
        report_id = str(report.report_id or "")
        report_sha256 = str(report.markdown_sha256 or "")
        runtime.active_store.append_event(
            engagement_id,
            event_type="agent_runtime.host_report_persist_failed",
            actor=str(actor_id or "system"),
            run_id=run_id,
            mission_id=host_run.mission_id,
            conversation_id=host_run.conversation_id,
            graph_run_id=host_run.graph_run_id,
            payload={
                "schema_version": "netsec.host_report_persist/1",
                "error_type": type(exc).__name__,
                "error": str(exc)[:800],
            },
        )
    return emit(
        engagement_id=engagement_id,
        run_id=run_id,
        node_id=node_id,
        actor_id=actor_id,
        status="completed",
        summary=(
            f"Host report/recovery summarized report={report.report_id}, "
            f"checkpoint_count={recovery.flow.checkpoint_count}, evidence_refs={len(stage_state.evidence_refs)}."
        ),
        next_action="Review report, recovery branches and Skill draft candidates in the Web console.",
        evidence_refs=stage_state.evidence_refs,
        artifact_refs=(f"report:{report_id}",),
        metrics={**context_summary, "report_evidence_ref_count": len(stage_state.evidence_refs)},
        metadata={"report_id": report_id, "report_sha256": report_sha256},
    )


def _host_report_recovery_completion_gate(
    *,
    engagement_id: str,
    run_id: str,
    node_id: str,
    actor_id: str,
    stage_state: Any,
    context_summary: dict[str, Any],
    emit: Any,
    runtime: Any,
) -> Any | None:
    """V2-D B1: completion invariant is a hard gate before Host finalize.

    ``host_report_recovery`` is the legacy terminal/finalize node. Before it
    emits ``completed``, project the legacy event stream into WorkspaceState and
    require ``check_completion`` to be satisfied. The B4 escape hatch still
    wins: if the evidence judge already exhausted its repair budget, finalize
    with unresolved channels recorded. A projection failure must never hard-fail
    the terminal node.
    """
    # A0 model-registration problems are hard constraints even on aborted/operator
    # paths.  Coverage gating still applies only to the normal evidence-accepted
    # path, so transient blockers are checked after the advisory is projected.
    events = runtime.active_store.list_events(engagement_id)
    event_dicts: list[dict[str, Any]] = []
    for event in events:
        if hasattr(event, "model_dump"):
            event_dicts.append(event.model_dump(mode="json"))
        elif isinstance(event, dict):
            event_dicts.append(dict(event))
    try:
        from .workspace_state_engine import load_definitions, workspace_completion_advisory

        advisory = workspace_completion_advisory(engagement_id, event_dicts, load_definitions())
    except Exception as exc:  # noqa: BLE001 - projection failure must block finalize, not bypass coverage.
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary="Workspace completion projection failed; Host finalize is blocked until the projection is repaired.",
            next_action="Inspect event projection and completion advisory before retrying Host report recovery.",
            blockers=("workspace_completion_projection_failed",),
            evidence_refs=stage_state.evidence_refs,
            metrics=context_summary,
            metadata={"failure_category": "workspace_completion_projection_failed", "projection_error": str(exc)[:800]},
        )
    if advisory.get("registration_problems"):
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary="Model registered a channel without an identity/evidence ref; resolve the phantom channel before finalizing.",
            next_action="Remove or bind the model-registered channel to a target URL/param/finding before retrying Host finalize.",
            blockers=("model_channel_without_identity",),
            evidence_refs=stage_state.evidence_refs,
            metrics={**context_summary, "registration_problem_count": len(advisory["registration_problems"])},
            metadata={"failure_category": "model_channel_without_identity", "registration_problems": advisory["registration_problems"]},
        )
    # P2: channel terminal-state invariant.  Every opened validation channel
    # must resolve to confirmed / refuted / unresolved(+reason) before the run
    # may report; a channel that produced no verdict at all is the gap that let
    # 32 candidate channels stand against 11 evidence refs.
    terminal_states = (
        advisory.get("channel_terminal_states")
        if isinstance(advisory.get("channel_terminal_states"), dict)
        else {}
    )
    audit_store = getattr(runtime, "active_store", None)
    if terminal_states and audit_store is not None:
        # Record the consistency check itself so the run's history answers
        # "how many channels reached which verdict" without re-deriving it.
        try:
            audit_store.append_event(
                engagement_id,
                event_type="agent_runtime.channel_terminal_states_recorded",
                actor=str(actor_id or "system"),
                run_id=run_id,
                payload={
                    "schema_version": "netsec.host_channel_terminal_states/1",
                    "node_id": node_id,
                    "channel_count": int(terminal_states.get("channel_count") or 0),
                    "confirmed": int(terminal_states.get("confirmed") or 0),
                    "refuted": int(terminal_states.get("refuted") or 0),
                    "unresolved": int(terminal_states.get("unresolved") or 0),
                    "missing_terminal_state_count": int(
                        terminal_states.get("missing_terminal_state_count") or 0
                    ),
                    "coverage_depth": str(terminal_states.get("coverage_depth") or ""),
                    "channels": [
                        {
                            "channel_id": str(row.get("channel_id") or ""),
                            "terminal_state": str(row.get("terminal_state") or ""),
                            "terminal_reason": str(row.get("terminal_reason") or "")[:200],
                            "evidence_ref": str(row.get("evidence_ref") or ""),
                        }
                        for row in list(terminal_states.get("channels") or ())[:20]
                    ],
                },
            )
        except Exception:  # noqa: BLE001 - the audit record must not block the gate.
            logger.exception("could not record channel terminal states")
    if int(terminal_states.get("missing_terminal_state_count") or 0) > 0:
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary="Channels without a terminal state block the Host finalize.",
            next_action="Give every opened channel a confirmed/refuted/unresolved verdict with its reason.",
            blockers=("channel_terminal_state_missing",),
            evidence_refs=stage_state.evidence_refs,
            metrics={
                **context_summary,
                "missing_terminal_state_count": int(
                    terminal_states.get("missing_terminal_state_count") or 0
                ),
            },
            metadata={
                "failure_category": "channel_terminal_state_missing",
                "missing_terminal_state": list(
                    terminal_states.get("missing_terminal_state") or ()
                )[:20],
            },
        )
    # Only explicit terminal/operator/repair-budget paths may report what they
    # have. Ordinary evidence/coverage blockers must still pass completion.
    terminal_bypass_tokens = {
        "host_runtime_failed",
        "host_runtime_cancelled",
        "operator_rejected_or_paused",
        "repair_budget_exhausted",
    }
    if any(
        any(token in str(blocker or "").lower() for token in terminal_bypass_tokens)
        for blocker in (getattr(stage_state, "blockers", None) or ())
    ):
        return None
    if advisory["ready"]:
        return None
    if any(
        str(blocker.get("channel_id") or "") == "coverage_empty"
        for blocker in advisory["blockers"]
    ):
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary="Host coverage is empty; report recovery cannot finalize until an attack surface is produced.",
            next_action="Return to Host discovery/hypothesis generation and produce non-empty attack channels.",
            blockers=("coverage_empty",),
            evidence_refs=stage_state.evidence_refs,
            metrics={**context_summary, "completion_blocker_count": len(advisory["blockers"])},
            metadata={
                "failure_category": "coverage_empty",
                "unadjudicated_channels": [str(item.get("channel_id") or "") for item in advisory["blockers"][:20]],
            },
        )
    judge_visits = sum(
        1
        for event in event_dicts
        if str(event.get("event_type") or "")
        in {"agent_runtime.host_stage_node_executed", "agent_framework.service_handler_executed"}
        and isinstance(event.get("payload"), dict)
        and str(event.get("payload", {}).get("node_id") or "") == "host_evidence_judge"
    )
    if judge_visits >= 3:
        return None
    return emit(
        engagement_id=engagement_id,
        run_id=run_id,
        node_id=node_id,
        actor_id=actor_id,
        status="deferred",
        summary="Host completion invariant not met: unadjudicated channels remain before finalize.",
        next_action="Route to Host evidence judge / repair reflection to resolve the remaining channels before finalizing.",
        blockers=("completion_invariant_not_met",),
        evidence_refs=stage_state.evidence_refs,
        metrics={**context_summary, "completion_blocker_count": len(advisory["blockers"])},
        metadata={
            "failure_category": "coverage_incomplete",
            "unadjudicated_channels": [str(item.get("channel_id") or "") for item in advisory["blockers"][:20]],
        },
    )


_HOST_REAL_PROGRESS_EARLY_RETURN_NODES = frozenset({
    "web_attack_channel_review",
    "web_existence_validation",
    "web_access_validation",
    "l1_service_recheck",
    "l2_hypothesis_generation",
    "l3_safe_validation",
    "poc_strategy_selection",
    "command_primitive_verification",
    "l4_control_validation",
    "l5_impact_validation",
    "host_evidence_judge",
    "host_repair_reflection",
})

_HOST_PROOF_NODES_WITH_GENERIC_REPAIR_BUDGET = frozenset({
    "l1_service_recheck",
    "l2_hypothesis_generation",
    "l3_safe_validation",
    "poc_strategy_selection",
    "command_primitive_verification",
    "host_repair_reflection",
    "host_report_recovery",
})


def _host_stage_node_repair_visits(
    engagement_id: str,
    run_id: str,
    node_id: str,
    events: tuple[Any, ...],
) -> int:
    """Count non-completed execution attempts for one Host stage node."""
    return sum(
        1
        for event in events
        if str(event.event_type or "")
        in {"agent_runtime.host_stage_node_executed", "agent_framework.service_handler_executed"}
        and isinstance(event.payload, dict)
        and str(event.payload.get("node_id") or "") == node_id
        and str(event.run_id or "") == run_id
        and str(event.payload.get("status") or "")
        in {"deferred", "waiting_worker", "blocked", "failed"}
    )


def _host_stage_node_failed_repair_visits(
    engagement_id: str,
    run_id: str,
    node_id: str,
    events: tuple[Any, ...],
) -> int:
    """Count terminal-but-not-completed execution attempts for a proof node."""
    return sum(
        1
        for event in events
        if str(event.event_type or "")
        in {"agent_runtime.host_stage_node_executed", "agent_framework.service_handler_executed"}
        and isinstance(event.payload, dict)
        and str(event.payload.get("node_id") or "") == node_id
        and str(event.run_id or "") == run_id
        and str(event.payload.get("status") or "") in {"deferred", "blocked", "failed"}
    )


# Host nodes where a deterministic class probe must run before the node's model
# context is assembled.  These are the nodes that decide whether an attack
# channel is confirmed, so the probe result belongs in the context they reason
# from instead of being produced only after the run reaches a terminal status.
_HOST_PROBE_FIRST_NODES = frozenset(
    {
        "web_existence_validation",
        "web_access_validation",
        "l3_safe_validation",
        "command_primitive_verification",
        "l4_control_validation",
        "l5_impact_validation",
    }
)


def _evaluate_host_stage_node(
    *,
    engagement_id: str,
    run_id: str,
    node_id: str,
    actor_id: str,
    reason: str,
    stage_state: HostPentestStageState,
    context_fingerprint: str,
    approved_gate_ids: tuple[str, ...] = (),
    agent_context: AgentContextResponse | None = None, runtime
) -> AgentRuntimeDispatchExecution:
    host_run = runtime.active_store.get_host_run(engagement_id, run_id)
    context_summary = _host_stage_context_summary(stage_state)
    node = _host_stage_graph_node(node_id)
    node_task = _host_stage_runtime_task_for_node(engagement_id, run_id, node_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
    if node_id in {"host_context_bootstrap", "l1_service_recheck"}:
        try:
            bootstrap_host_session(
                store=runtime.active_store,
                engagement_id=engagement_id,
                host_run=host_run,
                actor_id=actor_id,
            )
        except Exception:  # noqa: BLE001 - session bootstrap is best-effort
            pass
    if node_id in FANOUT_VALIDATION_NODES:
        fanout_spawned = 0
        try:
            fanout_spawned = spawn_subagent_fanout(
                engagement_id=engagement_id,
                run_id=run_id,
                actor_id=actor_id,
                stage_state=stage_state,
                policy=runtime.active_subagent_fanout_policy,
                store=runtime.active_store,
                profile_resolver=_category_fanout_profile,
            )
        except Exception:  # noqa: BLE001 - fan-out is best-effort
            pass
    else:
        fanout_spawned = 0
    if (
        node_id in FANOUT_VALIDATION_NODES
        and fanout_spawned > 0
        and _has_active_coverage_fanout_tasks(
            engagement_id,
            active_model_config_store=runtime.active_model_config_store,
            active_store=runtime.active_store,
        )
    ):
        fanout_wait_seconds = _coverage_fanout_wait_seconds(
            engagement_id,
            active_model_config_store=runtime.active_model_config_store,
            active_store=runtime.active_store,
            now=datetime.now(timezone.utc),
        )
        if fanout_wait_seconds >= _COVERAGE_FANOUT_MAX_WAIT_SECONDS:
            return _host_stage_node_execution(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"Host {node_id} coverage fan-out exceeded its convergence budget; downgrading coverage.",
                next_action="Route to Host Evidence Judge and report at the downgraded evidence level.",
                blockers=("coverage_downgraded",),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "coverage_downgraded": True, "fanout_stalled": True},
                metadata={"failure_category": "coverage_downgraded", "repair_actions": ["downgrade_proof_node_to_evidence_only"]},
                extra_events=(),
                active_store=runtime.active_store,
            )
        return _host_stage_node_execution(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="waiting_worker",
            summary=f"Host {node_id} is waiting for coverage fan-out subagents to reach a terminal state.",
            next_action="Wait for all coverage-fanout subagents to report verdicts before continuing this Host node.",
            metrics={**context_summary, "waiting_for_fanout_subagents": True},
            metadata={"awaiting_fanout_subagents": True},
            extra_events=(),
            active_store=runtime.active_store,
        )
    web_repair_budget_exceeded = (
        node_id in {"web_attack_channel_review", "web_existence_validation", "web_access_validation"}
        and _host_stage_node_failed_repair_visits(
            engagement_id,
            run_id,
            node_id,
            runtime.active_store.list_events(engagement_id),
        )
        >= 3
    )
    node_events = runtime.active_store.list_events(engagement_id)
    stalled_no_progress = (
        node_id not in {"host_high_risk_gate", "host_checkpoint_resume", "host_report_recovery"}
        and _host_stage_node_stalled_seconds(
            node_events,
            run_id=run_id,
            node_id=node_id,
            now=datetime.now(timezone.utc),
        )
        >= _HOST_STAGE_NODE_NO_PROGRESS_DOWNGRADE_SECONDS
    )
    if stalled_no_progress:
        return _host_stage_node_execution(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="completed",
            summary=f"Host {node_id} stalled without observable progress; downgrading coverage.",
            next_action="Route to Host Evidence Judge and report at the downgraded evidence level.",
            blockers=("coverage_downgraded",),
            evidence_refs=stage_state.evidence_refs,
            metrics={**context_summary, "coverage_downgraded": True, "stalled_no_progress": True},
            metadata={"failure_category": "coverage_downgraded", "repair_actions": ["downgrade_proof_node_to_evidence_only"]},
            extra_events=(),
            active_store=runtime.active_store,
        )
    generic_proof_repair_budget_exceeded = (
        node_id in _HOST_PROOF_NODES_WITH_GENERIC_REPAIR_BUDGET
        and _host_stage_node_failed_repair_visits(
            engagement_id,
            run_id,
            node_id,
            runtime.active_store.list_events(engagement_id),
        )
        >= 3
    )
    if generic_proof_repair_budget_exceeded:
        return _host_stage_node_execution(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="completed",
            summary=f"Host {node_id} reached its proof repair budget; channels downgraded to attempted/evidence_only.",
            next_action="Route to Host Evidence Judge and report at the downgraded evidence level.",
            blockers=("coverage_downgraded",),
            evidence_refs=stage_state.evidence_refs,
            metrics={**context_summary, "coverage_downgraded": True, "proof_repair_visits": _host_stage_node_repair_visits(engagement_id, run_id, node_id, runtime.active_store.list_events(engagement_id))},
            metadata={
                "failure_category": "coverage_downgraded",
                "repair_actions": ["downgrade_proof_node_to_evidence_only"],
                "unresolved_channels": list(stage_state.attack_channels[:20]),
            },
            extra_events=(),
            active_store=runtime.active_store,
        )
    evidence_judge_repair_budget_exceeded = (
        node_id == "host_evidence_judge"
        and _host_stage_node_failed_repair_visits(
            engagement_id,
            run_id,
            node_id,
            runtime.active_store.list_events(engagement_id),
        )
        >= 3
    )
    if evidence_judge_repair_budget_exceeded:
        return _host_stage_node_execution(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="completed",
            summary="Host Evidence Judge reached its repair budget; closing with unresolved channels recorded for the report.",
            next_action="Route to Host report/recovery and record unresolved coverage in the report.",
            blockers=("repair_budget_exhausted",),
            evidence_refs=stage_state.evidence_refs,
            metrics={**context_summary, "repair_budget_exhausted": True, "evidence_judge_visits": _host_stage_node_repair_visits(engagement_id, run_id, node_id, runtime.active_store.list_events(engagement_id))},
            metadata={
                "failure_category": "coverage_unresolved_after_repair_budget",
                "repair_budget_exhausted": True,
                "coverage_downgrade": {
                    "level": "attempted",
                    "channels": _host_stage_workbench_exploit_channels(stage_state.attack_channels),
                    "reason": "coverage_unresolved_after_repair_budget",
                },
            },
            extra_events=(),
            active_store=runtime.active_store,
        )
    if not (web_repair_budget_exceeded or generic_proof_repair_budget_exceeded or evidence_judge_repair_budget_exceeded) and _host_stage_node_waits_for_agent_worker(
        node_id=node_id,
        task=node_task,
        stage_state=stage_state,
        approved_gate_ids=approved_gate_ids, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
    ):
        release_event = _release_host_stage_node_to_agent_worker(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            task=node_task,
            actor_id=actor_id,
            stage_state=stage_state,
            approved_gate_ids=approved_gate_ids, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
        )
        worker_status = node_task.status if node_task is not None else "planned"
        worker_active = bool(node_task is not None and node_task.lease is not None)
        return _host_stage_node_execution(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="waiting_worker",
            summary=(
                f"Host {node_id} is {'executing' if worker_active else 'queued'} for the production Agent Worker; "
                "LangGraph is waiting for its real Tool Loop observation."
            ),
            next_action=(
                "Wait for the current Agent Worker node to report its structured tool result, then resume the Host graph "
                "from this checkpoint."
            ),
            metrics={
                **context_summary,
                "waiting_for_agent_worker": True,
                "worker_task_status": worker_status,
                "worker_task_leased": worker_active,
            },
            metadata={
                "awaiting_agent_worker": True,
                "worker_task_id": node_task.task_id if node_task is not None else "",
                "worker_task_status": "ready" if release_event is not None else worker_status,
                "worker_task_leased": worker_active,
                "graph_released": release_event is not None,
            },
            extra_events=(release_event,) if release_event is not None else (),
            active_store=runtime.active_store,
        )
    agent_execution_envelope = _host_stage_agent_execution_envelope(
        node=node,
        state=stage_state,
        objective=_host_stage_node_objective(node_id, stage_state),
        agent_context=agent_context,
        task_metadata={
            "context_fingerprint": context_fingerprint,
            "source": "host_stage_node_evaluator",
            "approved_gate_ids": list(approved_gate_ids),
        },
    )
    agent_execution_summary = compact_agent_execution_envelope(agent_execution_envelope)
    plan_event = runtime.active_store.append_event(
        engagement_id,
        event_type="agent_runtime.host_stage_llm_execution_planned",
        actor=actor_id,
        run_id=run_id,
        mission_id=stage_state.mission_id,
        conversation_id=stage_state.conversation_id,
        graph_run_id=stage_state.graph_run_id,
        payload={
            "schema_version": agent_execution_envelope.schema_version,
            "execution_envelope": agent_execution_summary,
            "execution_id": agent_execution_envelope.execution_id,
            "node_id": node_id,
            "context_fingerprint": context_fingerprint,
            "reason": reason,
        },
    )

    def emit(*, project_tool_loop: bool = True, **kwargs: Any) -> AgentRuntimeDispatchExecution:
        metadata = dict(kwargs.get("metadata") or {})
        observed_envelope_refs = tuple(
            _dedupe_preserve_order(
                (
                    *stage_state.tool_result_envelope_refs,
                    *_strings_from_any(metadata.get("tool_result_envelope_refs")),
                )
            )
        )
        observed_resource_refs = tuple(
            _dedupe_preserve_order(
                (
                    *stage_state.tool_result_resource_refs,
                    *_strings_from_any(metadata.get("tool_result_resource_refs")),
                )
            )
        )
        metadata.setdefault("stale_or_superseded_refs", agent_execution_summary["context_refs"]["state_refs"].get("stale_or_superseded_tool_result_refs", []))
        feedback = build_host_node_observation_feedback(
            envelope=agent_execution_envelope,
            status=str(kwargs.get("status") or ""),
            summary=str(kwargs.get("summary") or ""),
            blockers=tuple(_strings_from_any(kwargs.get("blockers"))),
            evidence_refs=tuple(_strings_from_any(kwargs.get("evidence_refs"))),
            tool_result_envelope_refs=observed_envelope_refs,
            tool_result_resource_refs=observed_resource_refs,
            metadata=metadata,
            next_action=str(kwargs.get("next_action") or ""),
        )
        metadata.update(
            {
                "agent_execution_envelope": agent_execution_summary,
                "agent_execution_envelope_id": agent_execution_envelope.execution_id,
                "agent_reasoning_patterns": list(agent_execution_envelope.reasoning_patterns),
                "agent_tool_intent_count": len(agent_execution_envelope.tool_intents),
                "agent_resource_read_intent_count": len(agent_execution_envelope.resource_read_plan),
                "observation_feedback": feedback.model_dump(mode="json"),
                "observation_feedback_id": feedback.feedback_id,
                "reflection_required": feedback.reflection_required,
                "judge_required": feedback.judge_required,
            }
        )
        kwargs["metadata"] = metadata
        feedback_event = runtime.active_store.append_event(
            engagement_id,
            event_type="agent_runtime.host_stage_observation_feedback",
            actor=actor_id,
            run_id=run_id,
            mission_id=stage_state.mission_id,
            conversation_id=stage_state.conversation_id,
            graph_run_id=stage_state.graph_run_id,
            payload=feedback.model_dump(mode="json"),
        )
        projection_events = (
            _append_projected_host_stage_tool_loop_turn(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status=str(kwargs.get("status") or ""),
                summary=str(kwargs.get("summary") or ""),
                next_action=str(kwargs.get("next_action") or ""),
                blockers=tuple(_strings_from_any(kwargs.get("blockers"))),
                evidence_ref_ids=tuple(_strings_from_any(kwargs.get("evidence_refs"))),
                metadata=metadata, runtime=runtime
            )
            if project_tool_loop and not _host_stage_run_agent_present(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
            else ()
        )
        return _host_stage_node_execution(
            **kwargs,
            extra_events=(plan_event, feedback_event, *projection_events),
            active_store=runtime.active_store,
        )

    real_progress_node_task = _host_stage_runtime_task_for_node(engagement_id, run_id, node_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
    real_progress_event = _latest_host_stage_tool_loop_progress_event(
        engagement_id=engagement_id,
        run_id=run_id,
        node_id=node_id,
        task_id=real_progress_node_task.task_id if real_progress_node_task is not None else "",
        final_only=True,
        production_only=True,
        active_store=runtime.active_store,
    )
    if real_progress_event is not None and node_id in _HOST_REAL_PROGRESS_EARLY_RETURN_NODES:
        progress_payload = real_progress_event.payload if isinstance(real_progress_event.payload, dict) else {}
        node_task = real_progress_node_task
        effective_status = _host_stage_effective_status_from_real_progress(progress_payload, node_task)
        progress_metadata = _host_stage_real_progress_metadata(
            progress_payload,
            progress_event=real_progress_event,
            node_task=node_task,
        )
        return emit(
            project_tool_loop=False,
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status=effective_status,
            summary=_host_stage_real_progress_summary(progress_payload, node_task),
            next_action=_host_stage_real_progress_next_action(progress_payload, node_task),
            blockers=_host_stage_real_progress_blockers(progress_payload, node_task),
            evidence_refs=_dedupe_preserve_order(
                (
                    *stage_state.evidence_refs,
                    *_strings_from_any(progress_payload.get("evidence_ref_ids")),
                    *(node_task.evidence_refs if node_task is not None else ()),
                )
            ),
            artifact_refs=_dedupe_preserve_order(
                (
                    *_strings_from_any(progress_payload.get("tool_result_resource_refs")),
                    *_strings_from_any(progress_metadata.get("artifact_refs")),
                )
            ),
            metrics={
                **context_summary,
                "real_tool_loop_consumed": True,
                "real_tool_loop_turn_index": int(progress_metadata.get("turn_index") or 0),
                "tool_result_envelope_ref_count": len(_strings_from_any(progress_payload.get("tool_result_envelope_refs"))),
                "tool_result_resource_ref_count": len(_strings_from_any(progress_payload.get("tool_result_resource_refs"))),
            },
            metadata=progress_metadata,
        )

    if node_id == "host_context_bootstrap":
        state_response = _build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
        context_file, stage_context_file, refreshed_fingerprint = _refresh_host_stage_context_files(
            engagement_id=engagement_id,
            run_id=run_id,
            state=state_response,
            task_ids=tuple(task.task_id for task in state_response.node_tasks),
            reason=f"{reason}; Host context bootstrap",
            active_host_scheduler=runtime.active_host_scheduler,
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
        # An empty Stage-1 hand-off on a Web/domain asset is a coverage fact the
        # operator must be able to see: the Host proof-loop now continues on its
        # own discovery path (no channels -> L1 service recheck -> L2 hypotheses
        # and work orders) instead of parking, so this node records the gap
        # instead of hiding it.
        handoff_channel_count = len(state_response.state.attack_channels)
        handoff_channels_empty = handoff_channel_count == 0 and bool(
            state_response.state.metadata.get("requires_web_channel_review")
        )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="completed",
            summary=(
                "Host context bootstrap refreshed the V2 Agent Context, Host stage sidecar, "
                "Knowledge/Skill hints and Tool Runtime manifest summary."
                + (
                    " Stage 1 handed off no Web attack channel; the Host proof-loop continues with its own "
                    "discovery, hypothesis and work-order path."
                    if handoff_channels_empty
                    else ""
                )
            ),
            next_action=(
                "Generate Host-owned attack channels through L1 service recheck and L2 hypothesis generation, "
                "then validate them."
                if handoff_channels_empty
                else "Continue to L1 service recheck or start/resume Host runtime if target-facing facts are required."
            ),
            evidence_refs=stage_state.evidence_refs,
            artifact_refs=(context_file, stage_context_file),
            metrics={
                **context_summary,
                "agent_context_file_refreshed": True,
                "host_stage_context_file_refreshed": True,
                "stage1_handoff_channel_count": handoff_channel_count,
                "stage1_handoff_channels_empty": handoff_channels_empty,
            },
            metadata={
                "agent_context_file": context_file,
                "host_stage_context_file": stage_context_file,
                "agent_context_fingerprint": refreshed_fingerprint,
                "stage1_handoff_channel_count": handoff_channel_count,
                **(
                    {
                        "coverage_note": "stage1_handoff_channels_empty",
                        "coverage_note_reason": (
                            "Stage 1 produced no Web attack channel for this asset; Host coverage is derived "
                            "from its own discovery rather than a handed-off channel list."
                        ),
                    }
                    if handoff_channels_empty
                    else {}
                ),
                "knowledge_refs": list(stage_state.knowledge_refs),
                "skill_refs": list(stage_state.skill_refs),
                "loaded_skill_names": list(stage_state.loaded_skill_names),
                "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
                "tool_result_envelope_summaries": [
                    item
                    for item in (
                        stage_state.metadata.get("tool_result_envelope_summaries")
                        if isinstance(stage_state.metadata.get("tool_result_envelope_summaries"), list)
                        else []
                    )[:8]
                    if isinstance(item, dict)
                ],
            },
        )

    if host_run.status.value in {"failed", "cancelled"} and node_id not in {
        "host_evidence_judge",
        "host_repair_reflection",
        "host_checkpoint_resume",
        "host_report_recovery",
    }:
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="blocked",
            summary=f"Host stage node {node_id} cannot advance because Host run is {host_run.status.value}.",
            next_action="Inspect recovery, sync evidence if available, then prepare resume or fork from checkpoint.",
            blockers=(f"host_runtime_{host_run.status.value}",),
            evidence_refs=stage_state.evidence_refs,
            metrics=context_summary,
            metadata={
                "failure_category": "host_runtime",
                "requires_user_confirmation": True,
                "repair_actions": ["prepare_resume_or_fork_from_latest_checkpoint"],
            },
        )

    if _host_stage_node_waits_for_runtime_start(stage_state, node_id):
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="waiting_user",
            summary=(
                "Host runtime has not been started for this isolated Host Mission; "
                f"{node_id} is waiting for the operator-approved runtime start gate."
            ),
            next_action=(
                "Approve the Host runtime start request in the conversation or task center, "
                "then resume the LangGraph Host proof-loop from the same checkpoint."
            ),
            blockers=("host_runtime_start_required",),
            evidence_refs=stage_state.evidence_refs,
            metrics={**context_summary, "requires_explicit_host_runtime_start": True},
            metadata={
                "failure_category": "operator_gate",
                "requires_user_confirmation": True,
                "requires_explicit_host_runtime_start": True,
                "pending_gate_ids": ["host_runtime_start"],
                "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
            },
        )

    if node_id == "web_attack_channel_review":
        channels = tuple(stage_state.attack_channels)
        work_order_refs = tuple(stage_state.work_order_refs)
        if web_repair_budget_exceeded and not work_order_refs:
            work_order_refs = tuple(
                f"work_order:web:{str(channel.get('finding_id') or 'channel')}:{index}"
                for index, channel in enumerate(channels)
            )
        if work_order_refs:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"Web attack channel review produced {len(work_order_refs)} model-authored work order ref(s) over {len(channels)} handed-off channel(s).",
                next_action="Proceed to Web existence validation (nuclei-safe/ffuf/curl request pairs) for each channel work order.",
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "web_attack_channel_count": len(channels), "work_order_ref_count": len(work_order_refs)},
                metadata={
                    "web_attack_channels": [
                        {
                            key: item.get(key)
                            for key in ("finding_id", "channel_type", "url", "param", "method", "category")
                            if item.get(key)
                        }
                        for item in channels[:12]
                    ],
                    "work_order_refs": list(work_order_refs),
                    "tool_manifest_hashes": list(stage_state.tool_manifest_hashes),
                    "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                    "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
                },
            )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary="Web attack channel review has not produced model-authored work order refs yet.",
            next_action="Let the Host Web channel worker bind handed-off attack channels into explicit work_order_refs before validation.",
            blockers=("repair_web_review_work_orders_missing",),
            evidence_refs=stage_state.evidence_refs,
            metrics={**context_summary, "web_attack_channel_count": len(channels)},
            metadata={
                "failure_category": "evidence_gap",
                "repair_actions": ["emit_attack_work_order_refs"],
                "tool_names": ["nuclei_safe_templates", "ffuf", "curl_http_probe"],
            },
        )

    if node_id in {"web_existence_validation", "web_access_validation"}:
        web_prefix = "Web existence" if node_id == "web_existence_validation" else "Web access/authorization"
        web_refs = (
            stage_state.web_existence_refs
            if node_id == "web_existence_validation"
            else stage_state.web_access_refs
        )
        if web_repair_budget_exceeded and not web_refs:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"{web_prefix} validation could not be proven after the repair budget; channels downgraded to attempted/evidence_only.",
                next_action="Route to Host Evidence Judge and report at the downgraded evidence level.",
                blockers=("coverage_downgraded",),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "coverage_downgraded": True, "web_repair_visits": web_repair_budget_exceeded},
                metadata={
                    "failure_category": "coverage_downgraded",
                    "repair_actions": ["downgrade_web_validation_to_evidence_only"],
                    "unresolved_channels": list(stage_state.attack_channels[:20]),
                },
            )
        if web_refs:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"{web_prefix} validation produced {len(web_refs)} ref(s); continuing the Web-led proof-loop.",
                next_action=(
                    "Route validated channels toward access validation / PoC strategy, or judge evidence gaps."
                ),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "web_validation_ref_count": len(web_refs)},
                metadata={
                    "web_validation_refs": list(web_refs),
                    "work_order_refs": list(stage_state.work_order_refs),
                    "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                    "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
                },
            )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary=f"{web_prefix} validation is queued for the Host runtime worker.",
            next_action="Let the Host runtime execute bounded validation probes for the handed-off channels, then sync evidence refs.",
            blockers=(f"{node_id}_worker_pending",),
            evidence_refs=stage_state.evidence_refs,
            metrics=context_summary,
            metadata={
                "failure_category": "runtime_pending",
                "tool_names": ["nuclei_safe_templates", "ffuf", "curl_http_probe", "sqlmap_safe_probe"],
            },
        )

    if node_id == "l1_service_recheck":
        service_refs = _dedupe_preserve_order(
            (*stage_state.service_finding_refs, *_host_stage_service_refs(host_run, runtime.active_store.list_events(engagement_id)))
        )
        if service_refs:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"L1 service recheck bound {len(service_refs)} service finding reference(s) to this Host run.",
                next_action="Use L1 service facts plus cited Knowledge/Skills for hypothesis generation.",
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "service_finding_ref_count": len(service_refs)},
                metadata={
                    "service_finding_refs": list(service_refs),
                    "tool_manifest_hashes": list(stage_state.tool_manifest_hashes),
                    "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                    "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
                },
            )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary="L1 service recheck has no service observations yet.",
            next_action="Let the Host runtime perform bounded service recheck, then sync SessionStore/EvidenceStore artifacts.",
            blockers=("host_l1_service_observation_missing",),
            metrics=context_summary,
            metadata={"failure_category": "evidence_gap", "tool_names": ["nmap", "tool_runtime"]},
        )

    if node_id == "l2_hypothesis_generation":
        hypothesis_refs = _dedupe_preserve_order((*stage_state.hypothesis_refs, *_host_stage_hypothesis_refs(host_run, runtime.active_store.list_events(engagement_id))))
        work_order_refs = tuple(stage_state.work_order_refs)
        if hypothesis_refs:
            if not work_order_refs:
                return emit(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    node_id=node_id,
                    actor_id=actor_id,
                    status="deferred",
                    summary="L2 has hypothesis references but no model-authored attack work order references.",
                    next_action="Let the Host L2 Agent compare hypotheses and emit explicit bounded work_order_refs.",
                    blockers=("repair_l2_work_order_refs_missing",),
                    evidence_refs=stage_state.evidence_refs,
                    metrics={**context_summary, "hypothesis_ref_count": len(hypothesis_refs)},
                    metadata={
                        "failure_category": "strategy_selection",
                        "hypothesis_refs": list(hypothesis_refs),
                        "repair_actions": ["emit_attack_work_order_refs"],
                    },
                )
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"L2 generated or bound {len(hypothesis_refs)} vulnerability/TTP hypothesis reference(s).",
                next_action="Validate hypotheses safely before selecting PoC, Metasploit module or helper strategy.",
                evidence_refs=stage_state.evidence_refs,
                metrics={
                    **context_summary,
                    "hypothesis_ref_count": len(hypothesis_refs),
                    "work_order_ref_count": len(work_order_refs),
                },
                metadata={
                    "hypothesis_refs": list(hypothesis_refs),
                    "work_order_refs": list(work_order_refs),
                    "knowledge_refs": list(stage_state.knowledge_refs),
                    "skill_refs": list(stage_state.skill_refs),
                    "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                    "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
                },
            )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary=(
                "L2 hypothesis generation is waiting for a model/tool-loop generated hypothesis or imported work order. "
                f"Service facts available={bool(stage_state.service_finding_refs or host_run.handoff.target.service)}."
            ),
            next_action="Run the Host L2 Agent worker with Knowledge/Skill context and write structured hypothesis_refs/work_order_refs.",
            blockers=("host_l2_hypothesis_refs_missing",),
            metrics=context_summary,
            metadata={"failure_category": "knowledge_skill", "tool_names": ["knowledge_search", "skill_search"]},
        )

    if node_id == "l3_safe_validation":
        l3_candidate_refs = _host_stage_refs_from_events(
            runtime.active_store.list_events(engagement_id),
            run_id,
            ("l3_candidate_refs", "validation_refs"),
        )
        if l3_candidate_refs and stage_state.evidence_refs:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"L3 safe validation produced {len(l3_candidate_refs)} candidate ref(s) and reviewed {len(stage_state.evidence_refs)} target-bound evidence ref(s).",
                next_action="Select a PoC/tool strategy only for hypotheses that have current-run evidence support.",
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "l3_candidate_ref_count": len(l3_candidate_refs), "evidence_ref_count": len(stage_state.evidence_refs)},
                metadata={
                    "l3_candidate_refs": list(l3_candidate_refs),
                    "poc_strategy_refs": list(stage_state.poc_strategy_refs),
                    "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                    "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
                },
            )
        if l3_candidate_refs:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="deferred",
                summary=(
                    f"L3 safe validation produced {len(l3_candidate_refs)} candidate validation ref(s), "
                    "but no target-bound EvidenceReference was attached yet."
                ),
                next_action="Ask Evidence Judge or the Host worker to bind exact output/callback/readback/template evidence before PoC strategy selection.",
                blockers=("host_l3_candidate_without_evidence_ref",),
                metrics={**context_summary, "l3_candidate_ref_count": len(l3_candidate_refs)},
                metadata={
                    "failure_category": "evidence_gap",
                    "l3_candidate_refs": list(l3_candidate_refs),
                    "repair_actions": ["bind_l3_candidate_to_evidence_ref"],
                    "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                    "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
                },
            )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary="L3 safe validation needs current-run candidate validation refs and target-bound evidence before PoC strategy selection.",
            next_action="Run bounded validation through Host runtime or import evidence from the approved Web assessment.",
            blockers=("host_l3_evidence_missing",),
            metrics=context_summary,
            metadata={"failure_category": "evidence_gap", "tool_names": ["nuclei", "nmap", "tool_runtime"]},
        )

    if node_id == "poc_strategy_selection":
        strategy_refs = tuple(stage_state.poc_strategy_refs)
        if strategy_refs:
            requires_manual_gate = stage_state.risk_mode == "manual_review"
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"PoC strategy selection prepared {len(strategy_refs)} strategy reference(s) without executing exploit code.",
                next_action=(
                    "Present the strategy, evidence standard and exact tool envelope at the Host high-risk gate."
                    if requires_manual_gate
                    else "Route the strategy to Command Primitive verification under the active risk mode and evidence standard."
                ),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "poc_strategy_ref_count": len(strategy_refs)},
                metadata={
                    "poc_strategy_refs": list(strategy_refs),
                    "pending_gate_ids": ["host_high_risk_action"] if requires_manual_gate else [],
                    "requires_user_confirmation": requires_manual_gate,
                },
            )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary="PoC strategy selection is waiting for hypotheses or evidence-backed candidates.",
            next_action="Return to L2/L3 and collect enough facts before selecting a strategy.",
            blockers=("host_poc_strategy_inputs_missing",),
            metrics=context_summary,
            metadata={"failure_category": "evidence_gap"},
        )

    if node_id == "host_high_risk_gate":
        approved_gate_set = {item for item in _strings_from_any(approved_gate_ids)}
        high_risk_gate_approved = bool(
            approved_gate_set.intersection(
                {
                    "host_high_risk_action",
                    f"{run_id}:host_high_risk_action",
                    f"{run_id}:host_high_risk_gate",
                }
            )
        )
        active_roe = runtime.active_roe_store.get_active(engagement_id)
        risk_policy = RiskPolicy(
            risk_mode=str(stage_state.risk_mode or "manual_review"),
            destructive_max_score=int(getattr(active_roe, "destructive_max_score", 4) or 4),
            allow_authenticated=bool(getattr(active_roe, "allow_authenticated", True)),
            allow_canary=bool(getattr(active_roe, "allow_canary", True)),
            allow_oob=bool(getattr(active_roe, "allow_oob", True)),
        )
        decision = decide_host_high_risk_gate(
            risk_mode=stage_state.risk_mode,
            has_command_primitive_refs=bool(stage_state.command_primitive_refs),
            gate_approved=high_risk_gate_approved,
            risk_policy=risk_policy,
            gate_policy=runtime.active_gate_policy,
        )
        status = decision.status
        summary = decision.summary
        blockers = decision.blockers
        next_action = decision.next_action
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status=status,
            summary=summary,
            next_action=next_action,
            blockers=blockers,
            evidence_refs=stage_state.evidence_refs,
            metrics=context_summary,
            metadata={
                "failure_category": decision.failure_category,
                "requires_user_confirmation": decision.requires_user_confirmation,
                "pending_gate_ids": list(decision.pending_gate_ids),
                "resolved_gate_ids": list(decision.resolved_gate_ids),
                "approved_gate_ids": list(approved_gate_set),
                "approved_gate_consumed": high_risk_gate_approved,
                "poc_strategy_refs": list(stage_state.poc_strategy_refs),
                "dedupe_key": f"{run_id}:host_high_risk_gate:{','.join(stage_state.poc_strategy_refs)}",
                "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
            },
        )

    if node_id == "command_primitive_verification":
        if stage_state.command_primitive_refs:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"Command Primitive verification bound {len(stage_state.command_primitive_refs)} proof ref(s).",
                next_action="Use callback/readback evidence before considering L4/L5.",
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "command_primitive_ref_count": len(stage_state.command_primitive_refs)},
                metadata={
                    "command_primitive_refs": list(stage_state.command_primitive_refs),
                    "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                    "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
                },
            )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status=(
                "waiting_user"
                if "host_high_risk_action" in stage_state.pending_gate_ids
                else ("blocked" if stage_state.risk_mode == "safe_mode" else "deferred")
            ),
            summary="Command Primitive verification requires runtime-produced proof.",
            next_action=(
                "Approve the Host high-risk gate, then run or resume Host runtime and sync callback/readback evidence."
                if "host_high_risk_action" in stage_state.pending_gate_ids
                else (
                    "Switch to manual_review or open_mode before target-facing Command Primitive execution."
                    if stage_state.risk_mode == "safe_mode"
                    else "Run or resume Host runtime, then sync callback/readback evidence before claiming success."
                )
            ),
            blockers=("command_primitive_evidence_missing",),
            evidence_refs=stage_state.evidence_refs,
            metrics=context_summary,
            metadata={
                "failure_category": (
                    "operator_gate"
                    if "host_high_risk_action" in stage_state.pending_gate_ids
                    else ("risk_mode_block" if stage_state.risk_mode == "safe_mode" else "evidence_gap")
                ),
                "requires_user_confirmation": "host_high_risk_action" in stage_state.pending_gate_ids,
                "pending_gate_ids": ["host_high_risk_action"] if "host_high_risk_action" in stage_state.pending_gate_ids else [],
                "tool_names": ["metasploit", "tool_runtime", "listener"],
            },
        )

    if node_id == "l4_control_validation":
        approved_gate_set = {item for item in _strings_from_any(approved_gate_ids)}
        l4_gate_approved = bool(
            approved_gate_set.intersection({"l4_control_validation", f"{run_id}:l4_control_validation"})
        )
        if stage_state.l4_control_refs:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"L4 control validation bound {len(stage_state.l4_control_refs)} evidence ref(s).",
                next_action="Judge L4 evidence and decide whether L5 is allowed by risk mode.",
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "l4_control_ref_count": len(stage_state.l4_control_refs)},
                metadata={"l4_control_refs": list(stage_state.l4_control_refs)},
            )
        l4_deferred_count = sum(
            1
            for event in runtime.active_store.list_events(engagement_id)
            if str(event.event_type or "")
            in {"agent_runtime.host_stage_node_executed", "agent_framework.service_handler_executed"}
            and isinstance(event.payload, dict)
            and str(event.payload.get("node_id") or "") == node_id
            and str(event.run_id or "") == run_id
            and str(event.payload.get("status") or "") == "deferred"
        )
        if l4_deferred_count >= 3:
            l4_uncovered_channels = _host_stage_workbench_exploit_channels(stage_state.attack_channels)
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary="L4 control validation could not be proven; channels explicitly downgraded to attempted/evidence_only after repair budget.",
                next_action="Proceed to L5 only if impact is provable; otherwise route to Evidence Judge and report at the downgraded evidence level.",
                blockers=("coverage_downgraded",),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "l4_deferred_count": l4_deferred_count},
                metadata={
                    "failure_category": "coverage_downgraded",
                    "coverage_downgrade": {
                        "level": "attempted",
                        "channels": l4_uncovered_channels,
                        "reason": "l4_evidence_gap_after_repair_budget",
                    },
                    "l4_control_refs": list(stage_state.l4_control_refs),
                },
            )
        downgrade_actions_l4 = tuple(
            action
            for action in _strings_from_any(stage_state.repair_actions)
            if str(action).startswith("downgrade_to_evidence_only") or str(action).startswith("skip_l4_control")
        )
        if downgrade_actions_l4:
            downgrade_reasons: dict[str, str] = {}
            for action in downgrade_actions_l4:
                channel, reason = _downgrade_action_parts(action)
                downgrade_reasons[channel or "unknown"] = reason
            exploit_channels = _host_stage_workbench_exploit_channels(stage_state.attack_channels)
            if exploit_channels:
                _publish_host_stage_guidance(
                    engagement_id,
                    run_id,
                    node_id,
                    stage_state,
                    runtime.active_store.list_events(engagement_id),
                    actor_id=actor_id,
                    active_store=runtime.active_store,
                )
                return emit(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    node_id=node_id,
                    actor_id=actor_id,
                    status="deferred",
                    summary=(
                        "L4 cannot be downgraded as a whole: the workbench still contains feedback-control "
                        "channels (" + "?".join(exploit_channels[:6]) + ") that require confirmed "
                        "l4_control_refs with before/after evidence, or refuted_refs with explicit negative "
                        "evidence. Downgrade is only allowed for config/info/default-credential/missing-header "
                        "channels."
                    ),
                    next_action=(
                        "For each listed channel emit l4_control_refs with bound before/after or canary/OOB "
                        "evidence, or refuted_refs with explicit negative evidence; downgrade only "
                        "config/info/default-credential/missing-header channels."
                    ),
                    blockers=("exploit_channels_cannot_downgrade",),
                    evidence_refs=stage_state.evidence_refs,
                    metrics={**context_summary, "l4_downgrade_rejected": True},
                    metadata={
                        "failure_category": "exploit_channels_cannot_downgrade",
                        "downgrade_actions": list(downgrade_actions_l4),
                        "downgrade_reasons": downgrade_reasons,
                        "exploit_channels_without_verdict": list(exploit_channels[:10]),
                    },
                )
            # A downgrade without an explicit reason is rejected: the
            # model must justify why feedback-control proof is not
            # meaningful for the channel (config/info/default-credential)
            # instead of silently skipping L4.
            if not all(downgrade_reasons.values()):
                _publish_host_stage_guidance(
                    engagement_id,
                    run_id,
                    node_id,
                    stage_state,
                    runtime.active_store.list_events(engagement_id),
                    actor_id=actor_id,
                    active_store=runtime.active_store,
                )
                return emit(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    node_id=node_id,
                    actor_id=actor_id,
                    status="deferred",
                    summary=(
                        "L4 downgrade request rejected: downgrade_to_evidence_only must include an explicit "
                        "reason (downgrade_to_evidence_only:<channel>:reason=<why L4 is not meaningful>). "
                        "If the channel already produced a distinguishable response/canary/OOB delta, emit "
                        "l4_control_refs instead."
                    ),
                    next_action="Re-declare the downgrade with a reason, or emit l4_control_refs for channels with response deltas.",
                    blockers=("downgrade_requires_reason",),
                    evidence_refs=stage_state.evidence_refs,
                    metrics={**context_summary, "l4_downgrade_rejected": True},
                    metadata={
                        "failure_category": "downgrade_requires_reason",
                        "downgrade_actions": list(downgrade_actions_l4),
                        "downgrade_reasons": downgrade_reasons,
                    },
                )
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary="L4 control validation skipped by model-declared downgrade to evidence_only (with reason).",
                next_action="Route to Evidence Judge and report the finding at its declared evidence level.",
                blockers=(),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "l4_downgraded": True},
                metadata={
                    "failure_category": "model_declared_downgrade",
                    "degraded": True,
                    "degradation_reason": "model_declared_evidence_only",
                    "downgrade_actions": list(downgrade_actions_l4),
                    "downgrade_reasons": downgrade_reasons,
                },
            )
        _publish_host_stage_guidance(
            engagement_id,
            run_id,
            node_id,
            stage_state,
            runtime.active_store.list_events(engagement_id),
            actor_id=actor_id,
            active_store=runtime.active_store,
        )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status=(
                "waiting_user"
                if stage_state.risk_mode == "manual_review" and not l4_gate_approved
                else "deferred"
            ),
            summary="L4 control validation is not proven in current evidence.",
            next_action=(
                "Approve L4 feedback-control validation before execution."
                if stage_state.risk_mode == "manual_review" and not l4_gate_approved
                else "Proceed with scoped L4 validation only when a concrete evidence objective is defined."
            ),
            blockers=("l4_control_evidence_missing",),
            evidence_refs=stage_state.evidence_refs,
            metrics=context_summary,
            metadata={
                "failure_category": "operator_gate",
                "requires_user_confirmation": (not l4_gate_approved)
                and stage_state.risk_mode == "manual_review",
                "pending_gate_ids": []
                if l4_gate_approved
                else (["l4_control_validation"] if stage_state.risk_mode == "manual_review" else []),
                "resolved_gate_ids": ["l4_control_validation"] if l4_gate_approved else [],
                "approved_gate_ids": list(approved_gate_set),
                "approved_gate_consumed": l4_gate_approved,
            },
        )

    if node_id == "l5_impact_validation":
        approved_gate_set = {item for item in _strings_from_any(approved_gate_ids)}
        l5_gate_approved = bool(
            approved_gate_set.intersection({"l5_impact_validation", f"{run_id}:l5_impact_validation"})
        )
        if stage_state.l5_impact_refs:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=f"L5 impact validation bound {len(stage_state.l5_impact_refs)} before/after evidence ref(s).",
                next_action="Route to Evidence Judge and report impact proof with strict scope notes.",
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "l5_impact_ref_count": len(stage_state.l5_impact_refs)},
                metadata={"l5_impact_refs": list(stage_state.l5_impact_refs)},
            )
        l5_deferred_count = sum(
            1
            for event in runtime.active_store.list_events(engagement_id)
            if str(event.event_type or "")
            in {"agent_runtime.host_stage_node_executed", "agent_framework.service_handler_executed"}
            and isinstance(event.payload, dict)
            and str(event.payload.get("node_id") or "") == node_id
            and str(event.run_id or "") == run_id
            and str(event.payload.get("status") or "") == "deferred"
        )
        if l5_deferred_count >= 3:
            l5_uncovered_channels = _host_stage_workbench_exploit_channels(stage_state.attack_channels)
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary="L5 impact validation could not be proven; channels explicitly downgraded to attempted/evidence_only after repair budget.",
                next_action="Route to Evidence Judge and report with the downgraded evidence level and explicit scope notes.",
                blockers=("coverage_downgraded",),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "l5_deferred_count": l5_deferred_count},
                metadata={
                    "failure_category": "coverage_downgraded",
                    "coverage_downgrade": {
                        "level": "attempted",
                        "channels": l5_uncovered_channels,
                        "reason": "l5_evidence_gap_after_repair_budget",
                    },
                    "l5_impact_refs": list(stage_state.l5_impact_refs),
                },
            )
        downgrade_actions_l5 = tuple(
            action
            for action in _strings_from_any(stage_state.repair_actions)
            if str(action).startswith("downgrade_to_evidence_only") or str(action).startswith("skip_l5_impact")
        )
        if downgrade_actions_l5:
            downgrade_reasons: dict[str, str] = {}
            for action in downgrade_actions_l5:
                channel, reason = _downgrade_action_parts(action)
                downgrade_reasons[channel or "unknown"] = reason
            exploit_channels = _host_stage_workbench_exploit_channels(stage_state.attack_channels)
            if exploit_channels:
                _publish_host_stage_guidance(
                    engagement_id,
                    run_id,
                    node_id,
                    stage_state,
                    runtime.active_store.list_events(engagement_id),
                    actor_id=actor_id,
                    active_store=runtime.active_store,
                )
                return emit(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    node_id=node_id,
                    actor_id=actor_id,
                    status="deferred",
                    summary=(
                        "L5 cannot be downgraded as a whole: the workbench still contains impact-provable "
                        "channels (" + "?".join(exploit_channels[:6]) + ") that require confirmed "
                        "l5_impact_refs with target-observable evidence, or refuted_refs with explicit "
                        "negative evidence. Downgrade is only allowed for config/info/default-credential/"
                        "missing-header channels."
                    ),
                    next_action=(
                        "For each listed channel emit l5_impact_refs with target-observable evidence "
                        "(canary/file readback/DB rows/OOB), or refuted_refs with explicit negative evidence; "
                        "downgrade only config/info/default-credential/missing-header channels."
                    ),
                    blockers=("exploit_channels_cannot_downgrade",),
                    evidence_refs=stage_state.evidence_refs,
                    metrics={**context_summary, "l5_downgrade_rejected": True},
                    metadata={
                        "failure_category": "exploit_channels_cannot_downgrade",
                        "downgrade_actions": list(downgrade_actions_l5),
                        "downgrade_reasons": downgrade_reasons,
                        "exploit_channels_without_verdict": list(exploit_channels[:10]),
                    },
                )
            if not all(downgrade_reasons.values()):
                _publish_host_stage_guidance(
                    engagement_id,
                    run_id,
                    node_id,
                    stage_state,
                    runtime.active_store.list_events(engagement_id),
                    actor_id=actor_id,
                    active_store=runtime.active_store,
                )
                return emit(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    node_id=node_id,
                    actor_id=actor_id,
                    status="deferred",
                    summary=(
                        "L5 downgrade request rejected: downgrade_to_evidence_only must include an explicit "
                        "reason (downgrade_to_evidence_only:<channel>:reason=<why impact proof is not meaningful>). "
                        "If the channel already produced target-observable impact evidence (canary readback, "
                        "file content, DB rows, OOB callback, before/after pair), emit l5_impact_refs instead."
                    ),
                    next_action="Re-declare the downgrade with a reason, or emit l5_impact_refs for channels with impact evidence.",
                    blockers=("downgrade_requires_reason",),
                    evidence_refs=stage_state.evidence_refs,
                    metrics={**context_summary, "l5_downgrade_rejected": True},
                    metadata={
                        "failure_category": "downgrade_requires_reason",
                        "downgrade_actions": list(downgrade_actions_l5),
                        "downgrade_reasons": downgrade_reasons,
                    },
                )
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary="L5 impact validation skipped by model-declared downgrade to evidence_only (with reason).",
                next_action="Route to Evidence Judge and report the finding at its declared evidence level.",
                blockers=(),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "l5_downgraded": True},
                metadata={
                    "failure_category": "model_declared_downgrade",
                    "degraded": True,
                    "degradation_reason": "model_declared_evidence_only",
                    "downgrade_actions": list(downgrade_actions_l5),
                    "downgrade_reasons": downgrade_reasons,
                },
            )
        _publish_host_stage_guidance(
            engagement_id,
            run_id,
            node_id,
            stage_state,
            runtime.active_store.list_events(engagement_id),
            actor_id=actor_id,
            active_store=runtime.active_store,
        )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status=(
                "waiting_user"
                if stage_state.risk_mode == "manual_review" and not l5_gate_approved
                else "deferred"
            ),
            summary="L5 impact validation is not proven in current before/after evidence.",
            next_action=(
                "Approve L5 impact validation before execution."
                if stage_state.risk_mode == "manual_review" and not l5_gate_approved
                else "Proceed with scoped L5 impact validation only when before/after evidence criteria are explicit."
            ),
            blockers=("l5_impact_evidence_missing",),
            evidence_refs=stage_state.evidence_refs,
            metrics=context_summary,
            metadata={
                "failure_category": "operator_gate",
                "requires_user_confirmation": (not l5_gate_approved) and stage_state.risk_mode == "manual_review",
                "pending_gate_ids": []
                if l5_gate_approved
                else (["l5_impact_validation"] if stage_state.risk_mode == "manual_review" else []),
                "resolved_gate_ids": ["l5_impact_validation"] if l5_gate_approved else [],
                "approved_gate_ids": list(approved_gate_set),
                "approved_gate_consumed": l5_gate_approved,
            },
        )

    if node_id == "host_evidence_judge":
        # V2-D B4 覆盖不变量逃生口：证据裁判回补有预算，避免 L4/L5 修复循环 livelock。
        judge_visits = sum(
            1
            for event in runtime.active_store.list_events(engagement_id)
            if (
                str(event.event_type or "") in {
                    "agent_runtime.host_stage_node_executed",
                    "agent_framework.service_handler_executed",
                }
                and isinstance(event.payload, dict)
                and str(event.payload.get("node_id") or "") == node_id
                and str(event.run_id or "") == run_id
            )
        )
        if judge_visits >= 3:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=(
                    "Host Evidence Judge reached its repair budget; closing with unresolved channels "
                    "recorded for the report instead of looping back to L4/L5."
                ),
                next_action="Route to Host report/recovery and record unresolved coverage in the report.",
                blockers=("repair_budget_exhausted",),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "repair_budget_exhausted": True, "evidence_judge_visits": judge_visits},
                metadata={
                    "failure_category": "coverage_unresolved_after_repair_budget",
                    "repair_budget_exhausted": True,
                    "evidence_judge_visits": judge_visits,
                    "coverage_downgrade": {
                        "level": "attempted",
                        "channels": _host_stage_workbench_exploit_channels(stage_state.attack_channels),
                        "reason": "coverage_unresolved_after_repair_budget",
                    },
                },
            )
        recovery = build_host_run_recovery_response(
            engagement_id,
            host_run,
            events=runtime.active_store.list_events(engagement_id),
        )
        checkpoint_refs = _host_stage_checkpoint_refs(recovery, runtime.active_store.list_events(engagement_id), run_id)
        repair_actions = tuple(recovery.flow.pending_actions) or tuple(stage_state.repair_actions)
        host_proof_refs = _host_stage_refs_from_events(
            runtime.active_store.list_events(engagement_id),
            run_id,
            ("l3_candidate_refs", "command_primitive_refs", "l4_control_refs", "l5_impact_refs"),
        )
        host_proof_refs = _dedupe_preserve_order(
            (
                *stage_state.l3_candidate_refs,
                *stage_state.command_primitive_refs,
                *stage_state.l4_control_refs,
                *stage_state.l5_impact_refs,
                *host_proof_refs,
            )
        )
        # A live Host session is a prerequisite, not proof. Evidence Judge must
        # not accept session_available as a substitute for L3/command/L4/L5
        # proof refs; otherwise an incomplete run reports as completed.
        evidence_ready = bool(host_proof_refs)
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="completed" if evidence_ready else "deferred",
            summary=(
                f"Host Evidence Judge reviewed {len(host_proof_refs)} Host proof ref(s), "
                f"session_available={recovery.session_available}."
            ),
            next_action=(
                "Repair missing proof or route accepted evidence toward Skill distillation/reporting."
                if evidence_ready
                else "Sync Host proof evidence or keep Host claims unproven."
            ),
            blockers=() if evidence_ready else ("host_evidence_missing",),
            evidence_refs=stage_state.evidence_refs,
            metrics={
                **context_summary,
                "session_available": recovery.session_available,
                "checkpoint_count": recovery.flow.checkpoint_count,
            },
            metadata={
                "failure_category": "" if host_proof_refs else "evidence_gap",
                "repair_actions": list(repair_actions),
                "checkpoint_refs": list(checkpoint_refs),
                "resume_plan_refs": list(stage_state.resume_plan_refs),
                "failure_attribution_refs": list(stage_state.failure_attribution_refs),
                "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
            },
        )

    if node_id == "host_repair_reflection":
        recovery = build_host_run_recovery_response(
            engagement_id,
            host_run,
            events=runtime.active_store.list_events(engagement_id),
        )
        checkpoint_refs = _dedupe_preserve_order(
            (*stage_state.checkpoint_refs, *_host_stage_checkpoint_refs(recovery, runtime.active_store.list_events(engagement_id), run_id))
        )
        repair_actions = tuple(stage_state.repair_actions)
        if not repair_actions and stage_state.blockers:
            repair_actions = ("inspect_blocker_and_choose_retry_or_fork",)
        if checkpoint_refs and any(
            token in " ".join((*repair_actions, *stage_state.blockers)).lower()
            for token in ("checkpoint", "resume", "fork", "runtime_failed", "runtime_cancelled")
        ):
            resume_plan_refs = _dedupe_preserve_order(
                (
                    *stage_state.resume_plan_refs,
                    _stable_task_id(
                        "resume_plan",
                        engagement_id,
                        run_id,
                        checkpoint_refs[0],
                        "repair_reflection",
                    ),
                )
            )
        else:
            resume_plan_refs = tuple(stage_state.resume_plan_refs)
        if repair_actions or stage_state.failure_attribution_refs or stage_state.blockers:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="completed",
                summary=(
                    f"Host repair reflection mapped {len(stage_state.blockers)} blocker(s), "
                    f"{len(repair_actions)} repair action(s), and {len(checkpoint_refs)} checkpoint ref(s)."
                ),
                next_action=(
                    "Route the selected repair action, or prepare a checkpoint resume/fork when retrying in place would lose auditability."
                ),
                blockers=(),
                evidence_refs=stage_state.evidence_refs,
                metrics={
                    **context_summary,
                    "checkpoint_ref_count": len(checkpoint_refs),
                    "resume_plan_ref_count": len(resume_plan_refs),
                    "repair_action_count": len(repair_actions),
                },
                metadata={
                    "failure_category": "repair_reflection",
                    "repair_actions": list(repair_actions),
                    "checkpoint_refs": list(checkpoint_refs),
                    "resume_plan_refs": list(resume_plan_refs),
                    "failure_attribution_refs": list(stage_state.failure_attribution_refs),
                    "tool_result_envelope_refs": list(stage_state.tool_result_envelope_refs[:24]),
                    "tool_result_resource_refs": list(stage_state.tool_result_resource_refs[:24]),
                },
            )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="deferred",
            summary="Host repair reflection has no blocker, repair action or failure attribution to analyze.",
            next_action="Continue the Host proof-loop until a concrete blocker or evidence gap appears.",
            blockers=("host_repair_reflection_inputs_missing",),
            evidence_refs=stage_state.evidence_refs,
            metrics=context_summary,
            metadata={"failure_category": "no_progress"},
        )

    if node_id == "host_checkpoint_resume":
        recovery = build_host_run_recovery_response(
            engagement_id,
            host_run,
            events=runtime.active_store.list_events(engagement_id),
        )
        checkpoint_refs = _dedupe_preserve_order(
            (*stage_state.checkpoint_refs, *_host_stage_checkpoint_refs(recovery, runtime.active_store.list_events(engagement_id), run_id))
        )
        selected_checkpoint = _host_stage_selected_resume_checkpoint(recovery, checkpoint_refs)
        approved_gate_set = {item for item in _strings_from_any(approved_gate_ids)}
        resume_gate_approved = bool(
            approved_gate_set.intersection(
                {
                    "host_checkpoint_resume",
                    "host_resume_or_fork",
                    f"{run_id}:host_checkpoint_resume",
                    f"{run_id}:checkpoint_resume",
                    f"{run_id}:host_resume_or_fork",
                }
            )
        )
        if not selected_checkpoint:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="blocked",
                summary="Host checkpoint resume was requested, but no recoverable checkpoint is available.",
                next_action="Create a fresh Host run or return to repair reflection with a different strategy.",
                blockers=("host_checkpoint_unavailable",),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "checkpoint_ref_count": len(checkpoint_refs)},
                metadata={
                    "failure_category": "checkpoint_resume",
                    "repair_actions": ["create_fresh_host_run_or_select_alternate_strategy"],
                    "checkpoint_refs": list(checkpoint_refs),
                },
            )
        resume_plan_ref = _stable_task_id("resume_plan", engagement_id, run_id, selected_checkpoint)
        if not resume_gate_approved:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="waiting_user",
                summary=f"Host checkpoint resume is ready from checkpoint {selected_checkpoint}, waiting for operator decision.",
                next_action="Approve checkpoint resume/fork, modify the selected checkpoint, or stop this Host branch.",
                blockers=("host_checkpoint_resume_requires_operator_decision",),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "checkpoint_ref_count": len(checkpoint_refs), "resume_plan_ref_count": 1},
                metadata={
                    "failure_category": "operator_gate",
                    "requires_user_confirmation": True,
                    "pending_gate_ids": ["host_checkpoint_resume"],
                    "checkpoint_refs": list(checkpoint_refs),
                    "resume_plan_refs": [resume_plan_ref],
                    "selected_checkpoint": selected_checkpoint,
                },
            )
        try:
            resumed_record = runtime.active_host_scheduler.prepare_resume_host_run(
                engagement_id,
                run_id,
                checkpoint=selected_checkpoint,
                actor=actor_id,
            )
        except ContractViolation as exc:
            return emit(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=actor_id,
                status="blocked",
                summary=f"Host checkpoint resume preparation failed: {exc}",
                next_action="Inspect recovery/checkpoint metadata, then choose another checkpoint or create a fresh Host run.",
                blockers=("host_checkpoint_resume_prepare_failed",),
                evidence_refs=stage_state.evidence_refs,
                metrics={**context_summary, "checkpoint_ref_count": len(checkpoint_refs)},
                metadata={
                    "failure_category": "checkpoint_resume",
                    "repair_actions": ["inspect_checkpoint_manifest_or_select_alternate_checkpoint"],
                    "checkpoint_refs": list(checkpoint_refs),
                    "resume_plan_refs": [resume_plan_ref],
                    "error": str(exc),
                },
            )
        return emit(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            status="completed",
            summary=f"Host checkpoint resume prepared from {selected_checkpoint}; the shared Agent runtime will reactivate the Mission automatically.",
            next_action="Let the Agent runtime continue the Host Mission from the selected LangGraph checkpoint.",
            evidence_refs=stage_state.evidence_refs,
            artifact_refs=(f"host_run:{resumed_record.run_id}:resume_prepared",),
            metrics={
                **context_summary,
                "checkpoint_ref_count": len(checkpoint_refs),
                "resume_plan_ref_count": 1,
                "resume_prepared": True,
            },
            metadata={
                "checkpoint_refs": list(checkpoint_refs),
                "resume_plan_refs": [resume_plan_ref],
                "selected_checkpoint": selected_checkpoint,
                "resolved_gate_ids": ["host_checkpoint_resume"],
                "approved_gate_ids": list(approved_gate_set),
                "approved_gate_consumed": True,
                "host_run_status_after_prepare": resumed_record.status.value,
                "execution_backend": resumed_record.execution_backend,
                "resume_checkpoint_id": resumed_record.resume_checkpoint_id,
            },
        )

    if node_id == "host_report_recovery":
        gate = _host_report_recovery_completion_gate(
            engagement_id=engagement_id,
            run_id=run_id,
            node_id=node_id,
            actor_id=actor_id,
            stage_state=stage_state,
            context_summary=context_summary,
            emit=emit,
            runtime=runtime,
        )
        if gate is not None:
            return gate

    return _host_stage_report_recovery(engagement_id, run_id, node_id, actor_id, host_run, stage_state, context_summary, emit, runtime=runtime)


def _dispatch_host_stage_worker(
    engagement_id: str,
    task: AgentRuntimeTask,
    request: AgentRuntimeDispatchRequest,
    context: AgentContextResponse, *, runtime
) -> AgentRuntimeDispatchExecution:
    if task.metadata.get("source") != "host_stage_langgraph_materializer" or not task.host_run_id:
        return AgentRuntimeDispatchExecution(
            status="completed",
            summary="Host Pentest coordination task is active; executable work is owned by materialized Host LangGraph node tasks.",
            next_action="Dispatch the next ready Host proof-loop node and surface only risk-dependent Human Gates.",
            context_fingerprint=context.context_fingerprint,
            context_plan_summary=_runtime_task_context_plan_summary(context),
            context_recommended_actions=context.context_plan.recommended_actions,
            metrics={"coordination_only": True},
            metadata={
                "requires_user_confirmation": False,
                "coordination_only": True,
                "dedupe_key": f"{task.task_id}:host_root_coordinator",
            },
        )
    node_id = str(task.metadata.get("host_stage_node") or task.phase or "").strip()
    if not node_id:
        raise ContractViolation("host_pentest Host stage task is missing host_stage_node metadata")
    state = _build_host_stage_framework_state(engagement_id, task.host_run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store).state
    execution = _evaluate_host_stage_node(
        engagement_id=engagement_id,
        run_id=task.host_run_id,
        node_id=node_id,
        actor_id=request.actor_id,
        reason=f"{request.reason}; dispatch_id={request.actor_id}:{task.task_id}",
        stage_state=state,
        context_fingerprint=context.context_fingerprint,
        approved_gate_ids=(),
        agent_context=context, runtime=runtime
    )
    return execution.model_copy(
        update={
            "context_fingerprint": context.context_fingerprint,
            "context_plan_summary": _runtime_task_context_plan_summary(context),
            "framework_context_assembly_summary": _runtime_task_framework_assembly_summary(context),
            "context_recommended_actions": context.context_plan.recommended_actions,
            "metadata": {
                **execution.metadata,
                "host_stage_node": node_id,
                "host_stage_dispatch_worker": True,
                "framework_context_assembly_summary": _runtime_task_framework_assembly_summary(context),
            },
        }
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
    runtime.active_store.append_event(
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
    runtime.active_store.append_event(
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
    runtime.active_store.append_event(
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
            _materialize_host_stage_runtime_tasks(
                engagement_id=engagement_id,
                run_id=run.run_id,
                actor_id=request.actor_id,
                include_completed=False,
                include_terminal_nodes=True,
                reason=f"host handoff worker refreshed existing Host stage board; task_id={task.task_id}", runtime=runtime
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
            path for materialization in materializations for path in (materialization.host_stage_context_file,) if path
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
            next_action="Continue the active Host Mission and respond only if a risk-dependent Human Gate is raised.",
            artifact_refs=(*tuple(run.run_id for run in existing_runs), *agent_context_files, *stage_context_files),
            context_fingerprint=context.context_fingerprint,
            context_plan_summary=_runtime_task_context_plan_summary(context),
            context_recommended_actions=context.context_plan.recommended_actions,
            metrics={
                "prepared_host_run_count": len(existing_runs),
                "new_host_run_count": 0,
                "target_asset_count": len(target_asset_ids),
                "reused_existing_runs": True,
                "host_stage_materialized_run_count": len(materializations),
                "host_stage_task_ref_count": len(materialized_task_ids),
            },
            metadata={
                "host_run_ids": [run.run_id for run in existing_runs],
                "host_stage_task_ids": list(materialized_task_ids),
                "agent_context_files": list(agent_context_files),
                "host_stage_context_files": list(stage_context_files),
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
        _materialize_host_stage_runtime_tasks(
            engagement_id=engagement_id,
            run_id=run_id,
            actor_id=request.actor_id,
            include_completed=False,
            include_terminal_nodes=True,
            reason=f"host handoff worker materialized Host stage proof-loop; task_id={task.task_id}", runtime=runtime
        )
        for run_id in host_run_ids
    )
    materialization_events = tuple(event for materialization in materializations for event in materialization.events)
    host_stage_task_ids = tuple(
        task_id
        for materialization in materializations
        for task_id in (*materialization.created_task_ids, *materialization.reused_task_ids)
    )
    host_stage_context_files = tuple(
        path for materialization in materializations for path in (materialization.host_stage_context_file,) if path
    )
    refreshed_context_files = tuple(
        path for materialization in materializations for path in (materialization.agent_context_file,) if path
    )
    refreshed_context_fingerprints = tuple(
        value for materialization in materializations for value in (materialization.agent_context_fingerprint,) if value
    )
    event = runtime.active_store.append_event(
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
            "host_stage_context_files": list(host_stage_context_files),
            "host_stage_task_ids": list(host_stage_task_ids),
            "host_stage_materialized_run_count": len(materializations),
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
        next_action="Open the Host Mission conversation to monitor the proof loop and respond to any Human Gate.",
        evidence_refs=evidence_refs,
        artifact_refs=(*host_run_ids, *context_files, *refreshed_context_files, *host_stage_context_files),
        context_fingerprint=context.context_fingerprint,
        context_plan_summary=_runtime_task_context_plan_summary(context),
        context_recommended_actions=context.context_plan.recommended_actions,
        metrics={
            "prepared_host_run_count": len(host_run_ids),
            "existing_host_run_count": len(existing_runs),
            "target_asset_count": len(target_asset_ids),
            "context_file_count": len(context_files),
            "skill_ref_count": len(skill_refs),
            "host_stage_materialized_run_count": len(materializations),
            "host_stage_task_ref_count": len(host_stage_task_ids),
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
            "host_stage_context_files": list(host_stage_context_files),
            "host_stage_task_ids": list(host_stage_task_ids),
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
        return _dispatch_host_stage_worker(engagement_id, task, request, context, runtime=runtime)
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
    context_event = runtime.active_store.append_event(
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
    handler_started_event = runtime.active_store.append_event(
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
            next_action="Review the blocker in Agent Actions, repair the environment or adjust scope, then retry/fork the runtime task.",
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
    handler_completed_event = runtime.active_store.append_event(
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


def _run_host_stage_framework(
    *,
    engagement_id: str,
    run_id: str,
    request: HostStageRunRequest, runtime
) -> HostStageRunResponse:
    host_record = runtime.active_store.get_host_run(engagement_id, run_id)
    materialization = _materialize_host_stage_runtime_tasks(
        engagement_id=engagement_id,
        run_id=run_id,
        actor_id=request.actor_id,
        include_completed=request.include_completed,
        include_terminal_nodes=request.include_terminal_nodes,
        reason=f"{request.reason}; ensure Host stage runtime board before graph execution", runtime=runtime
    )
    lineage_state = materialization.state.state
    pre_events: list[AgentEvent] = []
    if _host_stage_requires_explicit_runtime_start(
        lineage_state
    ) and not _host_stage_has_consumable_real_progress_before_start(
        engagement_id=engagement_id,
        run_id=run_id,
        start_node=request.start_node, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
    ):
        # This endpoint is also called by the embedded coordinator after a
        # Worker result.  Before the Host start ActionRequest is approved,
        # it must remain a read-only synchronization point: compiling and
        # streaming the graph here would execute context bootstrap and
        # release L1 while the product UI still says the Host Agent has not
        # started.
        return HostStageRunResponse(
            engagement_id=engagement_id,
            run_id=run_id,
            backend="langgraph",
            status="interrupted",
            materialization=materialization,
            state=_build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            events=materialization.events,
            metrics={
                "executed_node_count": 0,
                "materialized_task_count": len(materialization.state.node_tasks),
                "waiting_for_host_runtime_start": True,
            },
            notes=("Host runtime start approval is required before any Host graph node executes.",),
        )
    if request.approved_gate_ids:
        pre_events.append(
            runtime.active_store.append_event(
                engagement_id,
                event_type="agent_runtime.host_stage_gates_approved",
                actor=request.actor_id,
                run_id=run_id,
                mission_id=lineage_state.mission_id,
                conversation_id=lineage_state.conversation_id,
                graph_run_id=lineage_state.graph_run_id,
                payload={
                    "schema_version": "netsec.host_stage_gate_approval/1",
                    "run_id": run_id,
                    "approved_gate_ids": list(request.approved_gate_ids),
                    "reason": request.reason,
                },
            )
        )
    dependency_status = detect_agent_framework_stack()
    if not dependency_status.ready:
        status: Literal["blocked", "failed"] = "blocked" if request.require_langgraph else "failed"
        event = runtime.active_store.append_event(
            engagement_id,
            event_type="agent_runtime.host_stage_run_blocked",
            actor=request.actor_id,
            run_id=run_id,
            mission_id=lineage_state.mission_id,
            conversation_id=lineage_state.conversation_id,
            graph_run_id=lineage_state.graph_run_id,
            payload={
                "schema_version": "netsec.host_stage_run/1",
                "run_id": run_id,
                "status": status,
                "backend": "dependency_missing",
                "reason": request.reason,
                "missing_components": [
                    component.name
                    for component in dependency_status.components
                    if component.required and not component.installed
                ],
            },
        )
        return HostStageRunResponse(
            engagement_id=engagement_id,
            run_id=run_id,
            backend="dependency_missing",
            status=status,
            materialization=materialization,
            state=_build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            events=(*pre_events, event),
            metrics={"executed_node_count": 0, "materialized_task_count": len(materialization.state.node_tasks)},
            notes=("LangGraph/LangChain dependencies are not ready, so Host stage graph execution did not run.",),
        )

    graph = build_host_pentest_graph_spec()
    nodes_by_id = {node.node_id: node for node in graph.nodes}
    current_state = _build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store).state
    graph_state: dict[str, Any] = dict(host_stage_state_to_langgraph_state(current_state))
    app_config = getattr(runtime, "active_app_config", None)
    graph_state["model_routing_enabled"] = bool(getattr(getattr(app_config, "run", None), "model_routing", False))
    entrypoint = _host_stage_run_entrypoint(graph, current_state, requested=request.start_node)
    if not entrypoint:
        # Terminal node already completed and no successor remains: the
        # run is finished.  Do not compile/execute the graph again (that
        # would replay the terminal node and re-arm the run agent to it).
        final_state = _build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
        _sync_host_stage_run_agent_after_graph(
            engagement_id=engagement_id,
            run_id=run_id,
            actor_id=request.actor_id,
            approved_gate_ids=request.approved_gate_ids,
            last_executed_node="",
            force_complete=True, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
        )
        _auto_sync_host_run_evidence(
            engagement_id=engagement_id,
            run_id=run_id,
            actor_id=request.actor_id,
            active_store=runtime.active_store,
        )
        # Terminal short-circuit must also close the durable Host run:
        # a run whose terminal node was consumed by an earlier graph pass
        # (e.g. worker report landed while the daemon advanced through the
        # global graph) otherwise stays RUNNING forever, which blocks
        # attack-chain successors and any downstream completion.
        try:
            runtime.active_host_scheduler.complete_host_run(
                engagement_id,
                run_id,
                actor=request.actor_id,
                message="Host Mission completed its LangGraph proof loop and report recovery.",
                metadata={"terminal_completed_short_circuit": True},
            )
        except Exception:
            # The run may already be terminal or not yet execution-requested;
            # the normal completed branch remains authoritative.
            pass
        _benchmark_verdict_probe(engagement_id, actor_id=request.actor_id, runtime=runtime)
        _maybe_auto_report_drafts(engagement_id, actor_id=request.actor_id, runtime=runtime)
        _enqueue_report_writer(engagement_id, actor_id=request.actor_id, runtime=runtime)
        return HostStageRunResponse(
            engagement_id=engagement_id,
            run_id=run_id,
            backend="langgraph",
            status="completed",
            graph_thread_id=graph_thread_id_for(current_state.conversation_id),
            materialization=materialization,
            node_executions=(),
            state=final_state,
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            events=pre_events,
            metrics={
                "executed_node_count": 0,
                "materialized_task_count": len(final_state.node_tasks),
                "terminal_completed": True,
            },
            notes=("Host graph terminal node already completed; no further work.",),
        )
    graph_thread_id = graph_thread_id_for(current_state.conversation_id)
    checkpoint_id = ""
    graph_state["metadata"] = {
        **dict(graph_state.get("metadata") or {}),
        "host_stage_run_reason": request.reason,
        "host_stage_run_entrypoint": entrypoint,
        "approved_gate_ids": list(request.approved_gate_ids),
    }
    execution_records: list[HostStageNodeExecutionRecord] = []
    execution_events: list[AgentEvent] = []
    handler_results: list[tuple[str, AgentRuntimeDispatchExecution]] = []

    def _handler(node_id: str):
        def handler(state: dict[str, Any]) -> dict[str, Any]:
            projected = _host_stage_state_from_langgraph_state(state, base=current_state)
            effective_gate_ids = set(request.approved_gate_ids)
            interrupt_spec = _host_stage_interrupt_spec(
                node_id=node_id,
                state=projected,
                approved_gate_ids=effective_gate_ids,
            )
            if interrupt_spec is not None and projected.risk_mode == "open_mode":
                # Fully-open mode: Host Human Gates are auto-approved with an
                # audited decision, matching the global graph semantics.
                runtime.active_store.append_event(
                    engagement_id,
                    event_type="agent_framework.gate_auto_approved",
                    actor=request.actor_id,
                    run_id=run_id,
                    mission_id=projected.mission_id,
                    conversation_id=projected.conversation_id,
                    graph_run_id=projected.graph_run_id,
                    payload={
                        "schema_version": "netsec.agent_framework_gate_approval/1",
                        "decision": "approve",
                        "reason": "open_mode autonomous Host gate approval",
                        "interrupt_ids": [str(interrupt_spec.get("interrupt_id") or "")],
                        "node_id": node_id,
                        "checkpoint_id": "",
                        "actor_id": request.actor_id,
                    },
                )
                effective_gate_ids.update(
                    {
                        str(interrupt_spec.get("gate_type") or ""),
                        str(interrupt_spec.get("interrupt_id") or ""),
                        node_id,
                    }
                )
                interrupt_spec = None
            if interrupt_spec is not None:
                from langgraph.types import interrupt

                decision = interrupt(interrupt_spec)
                if isinstance(decision, dict):
                    decision_value = str(decision.get("decision") or "approve")
                    if decision_value in {"reject", "cancel"}:
                        return {
                            "phase": node_id,
                            "status": "blocked",
                            "pending_gate_ids": [],
                            "blockers": [*projected.blockers, f"operator_{decision_value}:{node_id}"],
                            "next_action": str(
                                decision.get("reason") or "Operator rejected the proposed Host graph action."
                            ),
                        }
                    effective_gate_ids.update(
                        {
                            str(interrupt_spec.get("gate_type") or ""),
                            str(interrupt_spec.get("interrupt_id") or ""),
                            node_id,
                        }
                    )
            # Deterministic-first for validation nodes: run the bounded class
            # probes BEFORE this node's context is assembled, so the probe
            # records (confirmed / not_confirmed / skipped+reason) are ordinary
            # store events that the context built below already carries.  The
            # model then only back-fills the classes whose probe was skipped
            # instead of hand-rolling every confirmation.
            if node_id in _HOST_PROBE_FIRST_NODES:
                try:
                    probe_host_run = runtime.active_store.get_host_run(engagement_id, run_id)
                except Exception:  # noqa: BLE001 - probes must never block the node
                    probe_host_run = None
                    logger.exception(
                        "in-run host capability probe pass could not load the host run"
                    )
                if probe_host_run is not None:
                    try:
                        _host_run_capability_probe_pass(
                            store=runtime.active_store,
                            engagement_id=engagement_id,
                            host_run=probe_host_run,
                            events=tuple(runtime.active_store.list_events(engagement_id)),
                            actor_id=request.actor_id,
                        )
                    except Exception:  # noqa: BLE001 - probes must never block the node
                        logger.exception(
                            "in-run host capability probe pass failed; the node continues"
                        )
            node_task = _host_stage_runtime_task_for_node(engagement_id, run_id, node_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
            node_context = _build_runtime_task_agent_context(engagement_id, node_task, runtime=runtime) if node_task else None
            execution = _evaluate_host_stage_node(
                engagement_id=engagement_id,
                run_id=run_id,
                node_id=node_id,
                actor_id=request.actor_id,
                reason=request.reason,
                stage_state=projected,
                context_fingerprint=(
                    node_context.context_fingerprint
                    if node_context is not None
                    else projected.metadata.get("context_fingerprint", "")
                ),
                approved_gate_ids=tuple(item for item in effective_gate_ids if item),
                agent_context=node_context, runtime=runtime
            )
            handler_results.append((node_id, execution))
            patch = _host_stage_execution_patch(projected, node_id=node_id, execution=execution)
            return patch

        return handler

    try:
        compiled_graph = compile_host_pentest_langgraph(
            node_handlers={node.node_id: _handler(node.node_id) for node in graph.nodes},
            checkpointer=durable_checkpointer(_langgraph_checkpoint_uri(runtime.active_settings)),
            entrypoint=entrypoint,
        )
        stream_config = {
            "recursion_limit": max(request.max_nodes + 2, 4),
            "configurable": {
                "thread_id": graph_thread_id,
                "checkpoint_ns": "",
            },
        }
        graph_input: Any = graph_state
        effective_resume_checkpoint_id = request.resume_from_checkpoint_id or str(
            host_record.resume_checkpoint_id or ""
        )
        if effective_resume_checkpoint_id:
            from langgraph.types import Command

            stream_config["configurable"]["checkpoint_id"] = effective_resume_checkpoint_id
            graph_input = Command(
                resume=request.resume_payload
                or {
                    "decision": "approve",
                    "approved_gate_ids": list(request.approved_gate_ids),
                }
            )
        executed_count = 0
        run_status: Literal["completed", "interrupted", "waiting_worker", "blocked", "failed"] = "completed"
        for event in compiled_graph.stream(graph_input, config=stream_config, stream_mode="updates"):
            if not isinstance(event, dict) or not event:
                continue
            node_id, patch = next(iter(event.items()))
            if node_id == "__interrupt__":
                snapshot = compiled_graph.get_state(stream_config)
                snapshot_config = getattr(snapshot, "config", {}) or {}
                checkpoint_id = str((snapshot_config.get("configurable") or {}).get("checkpoint_id") or "")
                interrupt_payload = _first_langgraph_interrupt_payload(patch)
                interrupt_node_id = str(interrupt_payload.get("node_id") or entrypoint)
                action_request = _host_interrupt_action_request(
                    engagement_id=engagement_id,
                    state=current_state,
                    node_id=interrupt_node_id,
                    interrupt_payload=interrupt_payload,
                    checkpoint_id=checkpoint_id,
                    graph_thread_id=graph_thread_id,
                )
                action_event = runtime.active_store.append_event(
                    engagement_id,
                    event_type="action_request.created",
                    actor="agent_runtime",
                    run_id=run_id,
                    mission_id=current_state.mission_id,
                    conversation_id=current_state.conversation_id,
                    graph_run_id=current_state.graph_run_id,
                    payload={"action_request": action_request.model_dump(mode="json")},
                )
                gate_task = _host_stage_runtime_task_for_node(
                    engagement_id,
                    run_id,
                    interrupt_node_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
                )
                gate_task_event = None
                if gate_task is not None:
                    gate_task_event = runtime.active_store.append_event(
                        engagement_id,
                        event_type="agent_runtime.task_updated",
                        actor="agent_runtime",
                        run_id=run_id,
                        mission_id=gate_task.mission_id,
                        conversation_id=gate_task.conversation_id,
                        graph_run_id=gate_task.graph_run_id,
                        payload={
                            "task_id": gate_task.task_id,
                            "update": {
                                "status": "waiting_user",
                                "next_action": action_request.proposed_action,
                                "blockers": ["langgraph_human_gate_pending"],
                                "metadata": {
                                    "langgraph_gate_owned": True,
                                    "pending_action_request_id": action_request.action_request_id,
                                    "pending_gate_type": action_request.gate_type,
                                    "pending_interrupt_id": str(interrupt_payload.get("interrupt_id") or ""),
                                },
                            },
                        },
                    )
                execution_events.extend(
                    event for event in (action_event, gate_task_event) if event is not None
                )
                execution_records.append(
                    HostStageNodeExecutionRecord(
                        node_id=interrupt_node_id,
                        node_title=nodes_by_id.get(interrupt_node_id).title if nodes_by_id.get(interrupt_node_id) else interrupt_node_id,
                        status="waiting_user",
                        summary=action_request.proposed_action,
                        next_action="Review the pending action in the conversation or task center.",
                        event_ids=tuple(
                            event.event_id for event in (action_event, gate_task_event) if event is not None
                        ),
                    )
                )
                run_status = "interrupted"
                break
            graph_state.update(patch or {})
            node = nodes_by_id.get(node_id)
            execution = _pop_latest_host_stage_execution(handler_results, node_id)
            task = _host_stage_runtime_task_for_node(engagement_id, run_id, node_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
            report_events: tuple[AgentEvent, ...] = ()
            report_id = ""
            coordinator_only = bool(
                execution is not None
                and (
                    execution.metadata.get("awaiting_agent_worker")
                    or execution.metadata.get("awaiting_fanout_subagents")
                    or execution.metadata.get("real_tool_loop_consumed_by_host_graph")
                )
            )
            if task is not None and execution is not None and not coordinator_only:
                report = runtime.report_engagement_agent_runtime_worker_result(
                    engagement_id,
                    task.task_id,
                    AgentRuntimeWorkerReportRequest(
                        worker_id=f"{request.actor_id}-host-stage",
                        holder_id=request.actor_id,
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
                            "host_stage_node": node_id,
                            "host_stage_node_title": node.title if node else node_id,
                            "host_stage_graph_run": True,
                            "internal_control_plane_report": True,
                            "host_stage_event_ids": [item.event_id for item in execution.events],
                            **execution.metadata,
                        },
                    ),
                )
                report_id = report.report_id
                report_events = report.events
            execution_events.extend(execution.events if execution is not None else ())
            execution_events.extend(report_events)
            execution_metadata = execution.metadata if execution is not None else {}
            execution_envelope = (
                execution_metadata.get("agent_execution_envelope")
                if isinstance(execution_metadata.get("agent_execution_envelope"), dict)
                else {}
            )
            observation_feedback = (
                execution_metadata.get("observation_feedback")
                if isinstance(execution_metadata.get("observation_feedback"), dict)
                else {}
            )
            execution_records.append(
                HostStageNodeExecutionRecord(
                    node_id=node_id,
                    node_title=node.title if node else node_id,
                    task_id=task.task_id if task else "",
                    status=execution.status if execution is not None else "failed",
                    summary=execution.summary if execution is not None else "Host stage node did not return execution output.",
                    next_action=execution.next_action if execution is not None else "Inspect Host stage graph handler.",
                    blockers=execution.blockers if execution is not None else ("host_stage_handler_missing_result",),
                    evidence_refs=execution.evidence_refs if execution is not None else (),
                    artifact_refs=execution.artifact_refs if execution is not None else (),
                    metrics={
                        **(execution.metrics if execution is not None else {}),
                        "worker_report_created": bool(report_id),
                    },
                    event_ids=tuple(
                        event.event_id
                        for event in (
                            *(execution.events if execution is not None else ()),
                            *report_events,
                        )
                    ),
                    agent_execution_envelope_id=str(execution_metadata.get("agent_execution_envelope_id") or ""),
                    observation_feedback_id=str(execution_metadata.get("observation_feedback_id") or ""),
                    reasoning_patterns=tuple(_strings_from_any(execution_envelope.get("reasoning_patterns"))),
                    tool_intent_count=int(execution_metadata.get("agent_tool_intent_count") or 0),
                    resource_read_intent_count=int(
                        execution_metadata.get("agent_resource_read_intent_count") or 0
                    ),
                    reflection_required=bool(observation_feedback.get("reflection_required")),
                    judge_required=bool(observation_feedback.get("judge_required")),
                )
            )
            executed_count += 1
            current_state = _host_stage_state_from_langgraph_state(graph_state, base=current_state)
            snapshot = compiled_graph.get_state(stream_config)
            snapshot_config = getattr(snapshot, "config", {}) or {}
            checkpoint_id = str((snapshot_config.get("configurable") or {}).get("checkpoint_id") or checkpoint_id)
            if execution is not None and (
                execution.metadata.get("awaiting_agent_worker")
                or execution.metadata.get("awaiting_fanout_subagents")
            ):
                run_status = "waiting_worker"
                break
            if execution is not None and execution.status in {"waiting_user", "blocked", "failed", "deferred"}:
                run_status = "interrupted" if execution.status in {"waiting_user", "deferred"} else execution.status  # type: ignore[assignment]
                break
            if node_id in graph.terminal_nodes:
                run_status = "completed"
                break
            if executed_count >= request.max_nodes:
                # A bounded coordinator turn is normal in the durable
                # Worker/Graph handshake.  It is not a Host failure: the
                # next graph-released runtime node will be claimed by the
                # Agent Worker on the following tick.
                run_status = "waiting_worker"
                break
    except AgentFrameworkDependencyError as exc:
        event = runtime.active_store.append_event(
            engagement_id,
            event_type="agent_runtime.host_stage_run_blocked",
            actor=request.actor_id,
            run_id=run_id,
            mission_id=current_state.mission_id,
            conversation_id=current_state.conversation_id,
            graph_run_id=current_state.graph_run_id,
            payload={
                "schema_version": "netsec.host_stage_run/1",
                "run_id": run_id,
                "status": "blocked",
                "backend": "dependency_missing",
                "reason": request.reason,
                "message": str(exc),
            },
        )
        return HostStageRunResponse(
            engagement_id=engagement_id,
            run_id=run_id,
            backend="dependency_missing",
            status="blocked",
            materialization=materialization,
            state=_build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            events=(*pre_events, event),
            metrics={"executed_node_count": len(execution_records)},
            notes=(str(exc),),
        )
    except Exception as exc:  # pragma: no cover - defensive FastAPI boundary
        event = runtime.active_store.append_event(
            engagement_id,
            event_type="agent_runtime.host_stage_run_failed",
            actor=request.actor_id,
            run_id=run_id,
            mission_id=current_state.mission_id,
            conversation_id=current_state.conversation_id,
            graph_run_id=current_state.graph_run_id,
            payload={
                "schema_version": "netsec.host_stage_run/1",
                "run_id": run_id,
                "status": "failed",
                "backend": "langgraph",
                "reason": request.reason,
                "message": f"{type(exc).__name__}: {exc}",
            },
        )
        return HostStageRunResponse(
            engagement_id=engagement_id,
            run_id=run_id,
            backend="failed",
            status="failed",
            materialization=materialization,
            node_executions=tuple(execution_records),
            state=_build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
            events=(*pre_events, *execution_events, event),
            metrics={"executed_node_count": len(execution_records)},
            notes=(f"{type(exc).__name__}: {exc}",),
        )

    context_file, stage_context_file, context_fingerprint = _refresh_host_stage_context_files(
        engagement_id=engagement_id,
        run_id=run_id,
        state=_build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
        task_ids=tuple(record.task_id for record in execution_records if record.task_id),
        reason=f"{request.reason}; refresh Host stage context after graph execution",
        active_host_scheduler=runtime.active_host_scheduler,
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
    summary_event = runtime.active_store.append_event(
        engagement_id,
        event_type="agent_runtime.host_stage_run_completed",
        actor=request.actor_id,
        run_id=run_id,
        mission_id=current_state.mission_id,
        conversation_id=current_state.conversation_id,
        graph_run_id=current_state.graph_run_id,
        payload={
            "schema_version": "netsec.host_stage_run/1",
            "run_id": run_id,
            "status": run_status,
            "backend": "langgraph",
            "reason": request.reason,
            "entrypoint": entrypoint,
            "approved_gate_ids": list(request.approved_gate_ids),
            "executed_node_ids": [record.node_id for record in execution_records],
            "node_statuses": {record.node_id: record.status for record in execution_records},
            "agent_execution_envelope_ids": [
                record.agent_execution_envelope_id for record in execution_records if record.agent_execution_envelope_id
            ],
            "observation_feedback_ids": [
                record.observation_feedback_id for record in execution_records if record.observation_feedback_id
            ],
            "agent_context_file": context_file,
            "host_stage_context_file": stage_context_file,
            "agent_context_fingerprint": context_fingerprint,
            "graph_thread_id": graph_thread_id,
            "checkpoint_id": checkpoint_id,
        },
    )
    if run_status == "completed":
        runtime.active_host_scheduler.complete_host_run(
            engagement_id,
            run_id,
            actor=request.actor_id,
            message="Host Mission completed its LangGraph proof loop and report recovery.",
            metadata={
                "checkpoint_id": checkpoint_id,
                "terminal_node": execution_records[-1].node_id if execution_records else entrypoint,
                "executed_node_ids": [record.node_id for record in execution_records],
            },
        )
    final_state = _build_host_stage_framework_state(engagement_id, run_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store)
    # 1.3A: graph execution changes LangGraph state (gates consumed, next
    # node released); re-materialize once so the persistent run agent's
    # status/current node reflects the post-execution state, not the
    # pre-execution snapshot used at the top of this handler.
    final_materialization = _materialize_host_stage_runtime_tasks(
        engagement_id=engagement_id,
        run_id=run_id,
        actor_id=request.actor_id,
        include_completed=True,
        include_terminal_nodes=True,
        reason="sync run agent after Host graph execution", runtime=runtime
    )
    materialization = final_materialization
    _sync_host_stage_run_agent_after_graph(
        engagement_id=engagement_id,
        run_id=run_id,
        actor_id=request.actor_id,
        approved_gate_ids=request.approved_gate_ids,
        last_executed_node=(
            execution_records[-1].node_id if execution_records else ""
        ), active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store
    )
    if run_status == "completed":
        _auto_sync_host_run_evidence(
            engagement_id=engagement_id,
            run_id=run_id,
            actor_id=request.actor_id,
            active_store=runtime.active_store,
        )
        _benchmark_verdict_probe(engagement_id, actor_id=request.actor_id, runtime=runtime)
        _maybe_auto_report_drafts(engagement_id, actor_id=request.actor_id, runtime=runtime)
        _enqueue_report_writer(engagement_id, actor_id=request.actor_id, runtime=runtime)
    return HostStageRunResponse(
        engagement_id=engagement_id,
        run_id=run_id,
        backend="langgraph",
        status=run_status,
        graph_thread_id=graph_thread_id,
        checkpoint_id=checkpoint_id,
        materialization=materialization,
        node_executions=tuple(execution_records),
        state=final_state,
        snapshot=current_engagement_agent_runtime(engagement_id, active_model_config_store=runtime.active_model_config_store, active_store=runtime.active_store),
        events=(*pre_events, *execution_events, summary_event),
        metrics={
            "executed_node_count": len(execution_records),
            "materialized_task_count": len(final_state.node_tasks),
            "waiting_user_node_count": sum(1 for record in execution_records if record.status == "waiting_user"),
            "blocked_node_count": sum(1 for record in execution_records if record.status == "blocked"),
            "deferred_node_count": sum(1 for record in execution_records if record.status == "deferred"),
            "entrypoint": entrypoint,
        },
        notes=("Host stage graph ran with production service handlers; target-facing Host runtime start remains explicit.",),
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

    if record.status.value == "prepared" and not record.execution_requested:
        if not start_runtime:
            _materialize_host_stage_runtime_tasks(
                engagement_id=record.engagement_id,
                run_id=record.run_id,
                actor_id=actor_id,
                include_completed=False,
                include_terminal_nodes=True,
                reason=reason, runtime=runtime
            )
            return runtime.active_store.get_host_run(record.engagement_id, record.run_id)
        record = runtime.active_host_scheduler.start_host_run(record.engagement_id, record.run_id, actor=actor_id)
    if record.status.value != "running":
        return record
    resume_checkpoint_id = str(record.resume_checkpoint_id or "")
    _run_host_stage_framework(
        engagement_id=record.engagement_id,
        run_id=record.run_id,
        request=HostStageRunRequest(
            actor_id=actor_id,
            # Run bootstrap plus the first graph-released worker node.
            # The second handler only marks that node ready and returns
            # `waiting_worker`; it never runs target-facing work itself.
            max_nodes=2,
            require_langgraph=True,
            start_node="auto" if resume_checkpoint_id else record.graph_entrypoint,
            resume_from_checkpoint_id=resume_checkpoint_id,
            resume_payload={"decision": "continue", "source": "host_mission_resume"}
            if resume_checkpoint_id
            else {},
            reason=reason,
        ), runtime=runtime
    )
    _complete_host_runtime_start_gate_after_direct_start(record, actor_id=actor_id, reason=reason, runtime=runtime)
    return runtime.active_store.get_host_run(record.engagement_id, record.run_id)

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
        (
            f"自动重试（第 {contract_failure_count + 1}/{MAX_CONTRACT_AUTO_RETRIES} 次）：修正 "
            f"web_assessment 输出契约（{rejection_reason}）。"
            if contract_auto_retry
            else "Repair the structured Worker output contract or approved target binding, then retry this task."
        )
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
    _validate_worker_report_lease(task, request, active_store=runtime.active_store)
    report_id = f"worker_report_{uuid4().hex}"
    reported_at = datetime.now(timezone.utc)
    report_payload = _worker_report_payload(report_id, task_id, request, task, reported_at)
    report_event = runtime.active_store.append_event(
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
    update_event = runtime.active_store.append_event(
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
        memory_event = runtime.active_store.append_event(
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
                "node_id": str(task_metadata.get("host_stage_node") or task.worker_kind or ""),
                "execution_id": str(
                    request.metadata.get("execution_id")
                    if isinstance(request.metadata, dict)
                    else ""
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
            runtime.active_store.append_event(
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
            runtime.active_store.append_event(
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
            runtime.active_store.append_event(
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
        events.append(
            runtime.active_store.append_event(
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
    if graph_kind not in {"agent_tool", "host_start", "control_plane_proposal", "skill_publication"} and (not checkpoint_id or not source_thread_id):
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
        runtime.active_store.append_event(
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
    decision_event = runtime.active_store.append_event(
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
    execution_started_event = runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
                                "Resume the Agent tool loop with the approved single-use tool gate."
                                if request.decision.value == "approve"
                                else "Replan without the rejected tool action or ask the operator for a different path."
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
                host_graph_response = _run_host_stage_framework(
                    engagement_id=selected_engagement_id,
                    run_id=selected.host_run_id,
                    request=HostStageRunRequest(
                        actor_id=request.actor_id,
                        # Bootstrap then release exactly one Worker-owned
                        # node; the Worker never races an inferred future
                        # Host phase.
                        max_nodes=2,
                        require_langgraph=True,
                        start_node=started_record.graph_entrypoint,
                        reason=request.reason or f"start Host runtime for action request {selected.action_request_id}",
                    ), runtime=runtime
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
                    "graph_status": host_graph_response.status,
                    "checkpoint_id": host_graph_response.checkpoint_id,
                }
                resumed = True
            else:
                current_host_record = runtime.active_store.get_host_run(
                    selected_engagement_id,
                    selected.host_run_id,
                )
                if current_host_record.status.value not in {"succeeded", "failed", "cancelled"}:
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
        elif graph_kind == "host" and selected.host_run_id:
            # The durable ActionRequest decision is the authority for a
            # resumed Human Gate.  Feed its exact aliases back into the
            # resumed Host graph so the interrupted node consumes the
            # decision once instead of recreating the same gate.
            #
            # This is intentionally derived from ``selected`` and the
            # validated decision request, not from arbitrary API input.
            approved_gate_ids = _approved_host_gate_ids_from_action_request(
                selected,
                decision=request.decision.value,
            )
            host_graph_response = _run_host_stage_framework(
                engagement_id=selected_engagement_id,
                run_id=selected.host_run_id,
                request=HostStageRunRequest(
                    actor_id=request.actor_id,
                    # Consume the resumed node and release at most one
                    # successor, preserving the Graph/Worker handshake.
                    max_nodes=2,
                    require_langgraph=True,
                    start_node=str(selected.resume_payload.get("node_id") or "auto"),
                    # The node still resumes from its durable LangGraph
                    # checkpoint. These aliases only let that resumed node
                    # consume the already-audited ActionRequest decision.
                    approved_gate_ids=approved_gate_ids,
                    resume_from_checkpoint_id=checkpoint_id,
                    resume_payload={
                        **selected.resume_payload,
                        **request.resume_payload,
                        "action_request_id": selected.action_request_id,
                        "decision": request.decision.value,
                        "reason": request.reason,
                        "actor_id": request.actor_id,
                    },
                    reason=request.reason or f"resume Host graph for action request {selected.action_request_id}",
                ), runtime=runtime
            )
            completion_payload = {
                "action_request_id": selected.action_request_id,
                "graph_status": host_graph_response.status,
                "checkpoint_id": host_graph_response.checkpoint_id,
            }
            resumed = True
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
        runtime.active_store.append_event(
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
        runtime.active_store.append_event(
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
    engagements_view_cache = _core.engagements_view_cache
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
    active_subagent_fanout_policy = _core.active_subagent_fanout_policy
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
                model_secret_path=str(active_model_config_store.secret_path),
                execute_tools=active_settings.agent_worker_execute_tools,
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
        # Warm the cold-cache projections before Uvicorn starts serving.  The
        # first console request after a restart used to race a background
        # thread for the same filesystem scan and cost 46s; running the warm-up
        # in the startup hook means no request is ever served from a cold
        # projection.  A failure here must never block startup.
        warm_cold_start = getattr(app.state, "warm_cold_start", None)
        if callable(warm_cold_start):
            try:
                await anyio.to_thread.run_sync(warm_cold_start)
            except Exception:  # noqa: BLE001 - warm-up must never be fatal
                pass
        try:
            yield
        finally:
            runtime.knowledge_reindex_pending.set()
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
                    reason=f"initialize prepared Host Mission graph for {existing.run_id}",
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
                    graph_entrypoint="host_context_bootstrap",
                    execution_requested=False,
                ),
                actor=request.actor_id,
            )
            _ensure_host_mission_control_records(record, actor_id=request.actor_id, active_store=runtime.active_store)
            _inherit_host_mission_context(record, actor_id=request.actor_id, active_store=runtime.active_store)
            context = _build_agent_context_response(
                engagement_id,
                AgentContextRequest(
                    agent_role="host_pentest",
                    mission_id=record.mission_id,
                    conversation_id=record.conversation_id,
                    graph_run_id=record.graph_run_id,
                    asset_ids=(handoff.target.asset_id,),
                    host_run_id=record.run_id,
                    explicit_goal=request.reason or "Start Host Pentest Agent from approved V2 handoff",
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
            _write_host_agent_context_file(context_file, context)
            host_runs.append(record)
            resolved_handoffs.append(handoff)
            context_files.append(str(context_file))
            context_fingerprints.append(context.context_fingerprint)
            record = _initialize_prepared_host_graph(
                record,
                actor_id=request.actor_id,
                reason=f"initialize Host Mission graph for {record.run_id}",
                start_runtime=start_runtime, runtime=runtime
            )
            host_runs[-1] = record
            final_context_fingerprint = _host_agent_context_file_fingerprint(context_file)
            if final_context_fingerprint and final_context_fingerprint != context_fingerprints[-1]:
                context_fingerprints[-1] = final_context_fingerprint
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
        event = runtime.active_store.append_event(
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
                        "target": _host_stage_target_label(record),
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
                runtime.active_store.append_event(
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
        plan_event = runtime.active_store.append_event(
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
        source = _runtime_session_fork_source_task(
            snapshot,
            session,
            source_task_id=request.source_task_id,
        )
        forked_task = task_from_retry_request(
            source,
            AgentRuntimeTaskRetryRequest(
                branch_mode="fork",
                status="ready",
                title=f"Fork: {source.title}",
                objective=source.objective,
                next_action=request.reason
                or "Forked runtime session; review inherited context and continue along the alternate path.",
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
        if session.agent_role == "host_pentest" and session.host_run_id:
            host_graph = compile_host_pentest_langgraph(
                checkpointer=durable_checkpointer(_langgraph_checkpoint_uri(runtime.active_settings))
            )
            source_namespace = "" if source_graph_run.checkpoint_namespace in {"", "main", "root"} else source_graph_run.checkpoint_namespace
            source_config = {
                "configurable": {
                    "thread_id": source_graph_run.thread_id,
                    "checkpoint_ns": source_namespace,
                    "checkpoint_id": fork_checkpoint_id,
                }
            }
            source_snapshot = host_graph.get_state(source_config)
            source_values = getattr(source_snapshot, "values", None)
            if not isinstance(source_values, dict):
                raise ValueError(f"Host checkpoint {fork_checkpoint_id} has no state values")
            fork_values = {
                **source_values,
                "mission_id": forked_task.mission_id,
                "conversation_id": forked_task.conversation_id,
                "graph_run_id": forked_task.graph_run_id,
                "metadata": {
                    **dict(source_values.get("metadata") or {}),
                    "branch_id": forked_task.branch_id,
                    "source_graph_run_id": source_graph_run.graph_run_id,
                    "source_thread_id": source_graph_run.thread_id,
                    "source_checkpoint_id": fork_checkpoint_id,
                },
            }
            fork_config = {
                "configurable": {
                    "thread_id": fork_thread_id,
                    "checkpoint_ns": "",
                }
            }
            as_node = str(source_values.get("phase") or "").strip() or None
            host_node_ids = {node.node_id for node in build_host_pentest_graph_spec().nodes}
            updated_config = host_graph.update_state(
                fork_config,
                fork_values,
                **({"as_node": as_node} if as_node in host_node_ids else {}),
            )
            materialized_checkpoint_id = str(
                ((updated_config or {}).get("configurable") or {}).get("checkpoint_id") or ""
            )
            fork_graph_backend = "langgraph"
            source_pending = next(
                (
                    item
                    for item in projection.action_requests
                    if item.conversation_id == conversation_id
                    and item.status.value in {"proposed", "waiting_user", "failed"}
                ),
                None,
            )
            fork_graph_status = "interrupted" if source_pending is not None else "blocked"
            fork_graph_events.append(
                runtime.active_store.append_event(
                    engagement_id,
                    event_type="agent_runtime.host_graph_forked",
                    actor=request.actor_id,
                    run_id=session.host_run_id,
                    mission_id=forked_task.mission_id,
                    conversation_id=forked_task.conversation_id,
                    graph_run_id=forked_task.graph_run_id,
                    payload={
                        "status": fork_graph_status,
                        "source_graph_run_id": source_graph_run.graph_run_id,
                        "source_thread_id": source_graph_run.thread_id,
                        "graph_thread_id": fork_thread_id,
                        "fork_checkpoint_id": fork_checkpoint_id,
                        "checkpoint_id": materialized_checkpoint_id,
                        "current_node": str(source_values.get("phase") or ""),
                        "branch_id": forked_task.branch_id,
                    },
                )
            )
            if source_pending is not None:
                fork_action = source_pending.model_copy(
                    update={
                        "action_request_id": stable_product_id(
                            "action_request",
                            forked_task.graph_run_id,
                            materialized_checkpoint_id,
                            source_pending.gate_type,
                        ),
                        "conversation_id": forked_task.conversation_id,
                        "graph_run_id": forked_task.graph_run_id,
                        "status": ActionRequestStatus.WAITING_USER,
                        "decision": None,
                        "decision_reason": None,
                        "decided_by": None,
                        "decided_at": None,
                        "resume_payload": {
                            **source_pending.resume_payload,
                            "graph_kind": "host",
                            "checkpoint_id": materialized_checkpoint_id,
                            "source_thread_id": fork_thread_id,
                            "source_checkpoint_namespace": "",
                        },
                        "created_at": datetime.now(timezone.utc),
                        "updated_at": datetime.now(timezone.utc),
                    }
                )
                fork_graph_events.append(
                    runtime.active_store.append_event(
                        engagement_id,
                        event_type="action_request.created",
                        actor="agent_runtime",
                        run_id=session.host_run_id,
                        mission_id=forked_task.mission_id,
                        conversation_id=forked_task.conversation_id,
                        graph_run_id=forked_task.graph_run_id,
                        payload={"action_request": fork_action.model_dump(mode="json")},
                    )
                )
        else:
            app_config = getattr(runtime, "active_app_config", None)
            model_routing_enabled = bool(getattr(getattr(app_config, "run", None), "model_routing", False))
            graph_response = run_engagement_agent_graph(
                runtime.active_store,
                engagement_id,
                EngagementAgentGraphRunRequest(
                    actor_id=request.actor_id,
                    explicit_goal=forked_task.objective,
                    max_nodes=1,
                    mission_id=forked_task.mission_id,
                    conversation_id=forked_task.conversation_id,
                    graph_run_id=forked_task.graph_run_id,
                    graph_thread_id=fork_thread_id,
                    parent_mission_id=forked_task.parent_mission_id,
                    fork_from_checkpoint_id=fork_checkpoint_id,
                    source_thread_id=source_graph_run.thread_id,
                    source_checkpoint_namespace=source_graph_run.checkpoint_namespace,
                    branch_id=forked_task.branch_id,
                    materialize_fork_only=True,
                    reason=request.reason or f"fork conversation {session.session_id} from durable checkpoint",
                    handler_mode="production_plan",
                ),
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
                            reason=reason or "deterministic Stage 2 handoff from forked graph",
                        ),
                    ).host_runs
                ),
                model_routing_enabled=model_routing_enabled,
                model_route_fn=(
                    _build_llm_graph_router_from_model_config(runtime.active_model_config_store)
                    if model_routing_enabled
                    else None
                ),
            )
            materialized_checkpoint_id = (
                graph_response.graph_run.checkpoints[-1].checkpoint_id
                if graph_response.graph_run.checkpoints
                else ""
            )
            fork_graph_backend = graph_response.graph_run.backend
            fork_graph_status = graph_response.graph_run.status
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
                runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
            runtime.active_store.append_event(
                engagement_id,
                event_type="agent_runtime.task_created",
                actor=request.actor_id,
                run_id=forked_task.host_run_id,
                mission_id=forked_task.mission_id,
                conversation_id=forked_task.conversation_id,
                graph_run_id=forked_task.graph_run_id,
                payload={"task": forked_task.model_dump(mode="json")},
            ),
            runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
                    runtime.active_store.append_event(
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
                    runtime.active_store.append_event(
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
            with _engagement_claim_lock(engagement_id):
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
                    event = runtime.active_store.append_event(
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
                runtime.active_store.append_event(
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
                    "Use the Agent Cockpit / embedded Agent Worker for normal task execution, or select explicit "
                    "maintenance worker kinds from advanced diagnostics."
                ),
                stop_reason_hint="maintenance_worker_kinds_required",
            )
            skipped_event = runtime.active_store.append_event(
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
            completed_event = runtime.active_store.append_event(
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
            skipped_event = runtime.active_store.append_event(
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
            completed_event = runtime.active_store.append_event(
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
            skipped_event = runtime.active_store.append_event(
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
        completed_event = runtime.active_store.append_event(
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
        loop_event = runtime.active_store.append_event(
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
        event = runtime.active_store.append_event(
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

    if enable_background_services:
        # Warm the expensive read projections a console page needs, so no
        # request ever pays for every cold cache at once (measured before: the
        # first /system/status after a restart took 46s, 29.5s of it the cold
        # knowledge catalog and 13.0s the cold Skill catalog).  Called from the
        # lifespan startup hook, i.e. before the port serves, and never fatal.
        def _warm_expensive_projections() -> None:
            status_warmer = getattr(app.state, "system_status_warm", None)
            if callable(status_warmer):
                try:
                    status_warmer()
                except Exception:  # noqa: BLE001 - a warm-up must never be fatal
                    pass
            try:
                for record in active_store.list_engagements():
                    try:
                        current_mission_projection_with_events(
                            record.engagement_id,
                            active_model_config_store=active_model_config_store,
                            active_store=active_store,
                            conversations_view_cache=conversations_view_cache,
                            missions_view_cache=missions_view_cache,
                        )
                    except Exception:  # noqa: BLE001 - one bad engagement must not stop warm-up
                        continue
            except Exception:  # noqa: BLE001 - never fatal
                pass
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

    # Single runtime dependency object shared by the route/worker closures.
    # It collapses the ~20 active_* singletons plus the non-active create_app
    # locals (locks, caches, daemons, app) into one explicit dependency, so
    # migrated closures only need a single `runtime` parameter.
    runtime = SimpleNamespace()
    runtime.__dict__.update(_core.__dict__)
    runtime.__dict__.update(_knowledge.__dict__)
    runtime.active_host_executor = active_host_executor
    runtime.active_host_scheduler = active_host_scheduler
    runtime.active_auth_backend = active_auth_backend
    runtime.active_hook_registry = active_hook_registry
    runtime.active_notification_outbox = active_notification_outbox
    runtime.active_notification_registry = active_notification_registry
    runtime.agent_worker_daemon = agent_worker_daemon
    runtime.interaction_server = interaction_server
    runtime.ldap_interaction_server = ldap_interaction_server
    runtime.dns_interaction_server = dns_interaction_server
    runtime.app = app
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
        if mission is None:
            raise ContractViolation(f"unknown Mission {mission_id} for engagement {engagement_id}")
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
        event = runtime.active_store.append_event(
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
        current_mission_projection_with_events=partial(current_mission_projection_with_events, active_model_config_store=active_model_config_store, active_store=active_store, conversations_view_cache=conversations_view_cache, missions_view_cache=missions_view_cache),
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
    )
    register_model_provider_routes(
        app,
        _resolve_model_owner=partial(_resolve_model_owner, active_auth_backend=active_auth_backend, active_settings=active_settings),
        _snapshot_config_before_change=partial(_snapshot_config_before_change, active_config_snapshot_store=active_config_snapshot_store),
        active_model_config_store=active_model_config_store,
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
        _build_host_stage_framework_state=partial(_build_host_stage_framework_state, active_model_config_store=active_model_config_store, active_store=active_store),
        _execute_engagement_agent_graph=partial(_execute_engagement_agent_graph, runtime=runtime),
        _materialize_host_stage_runtime_tasks=partial(_materialize_host_stage_runtime_tasks, runtime=runtime),
        _run_host_stage_framework=partial(_run_host_stage_framework, runtime=runtime),
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_settings=active_settings,
        active_store=active_store,
        model_routing_enabled=bool(getattr(getattr(getattr(runtime, "active_app_config", None), "run", None), "model_routing", False)),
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
        _append_host_stage_tool_loop_progress_event=partial(_append_host_stage_tool_loop_progress_event, active_store=active_store),
        _apply_operator_intake_amendment=partial(_apply_operator_intake_amendment, runtime=runtime),
        _apply_session_worker_pool_control=partial(_apply_session_worker_pool_control, active_model_config_store=active_model_config_store, active_store=active_store),
        _bootstrap_passive_discovery=partial(_bootstrap_passive_discovery, runtime=runtime),
        _bootstrap_web_surface_probe=partial(_bootstrap_web_surface_probe, runtime=runtime),
        _build_runtime_task_agent_context=partial(_build_runtime_task_agent_context, runtime=runtime),
        _cached_runtime_task_agent_execution_envelope=partial(_cached_runtime_task_agent_execution_envelope, runtime=runtime),
        _compact_host_stage_progress_metadata=_compact_host_stage_progress_metadata,
        _compact_mapping_for_event=_compact_mapping_for_event,
        _compact_tool_loop_message=_compact_tool_loop_message,
        _dispatch_governance=partial(_dispatch_governance, active_hook_registry=active_hook_registry, active_notification_outbox=active_notification_outbox, active_notification_registry=active_notification_registry, active_store=active_store),
        _dispatch_host_handoff_worker=partial(_dispatch_host_handoff_worker, runtime=runtime),
        _dispatch_single_runtime_task=partial(_dispatch_single_runtime_task, runtime=runtime),
        _host_stage_tool_loop_worker_report_projection=_host_stage_tool_loop_worker_report_projection,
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
        http_exchange_store=http_exchange_store,
        model_stream_lock=model_stream_lock,
        model_stream_store=model_stream_store,
        report_engagement_agent_runtime_worker_result=report_engagement_agent_runtime_worker_result,
        tick_engagement_agent_runtime_scheduler=tick_engagement_agent_runtime_scheduler,
        tool_gate_consume_lock=tool_gate_consume_lock,
    )
    register_engagement_host_routes(
        app,
        _cancel_host_runtime_tasks=partial(_cancel_host_runtime_tasks, active_model_config_store=active_model_config_store, active_store=active_store),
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
        active_subagent_fanout_policy=active_subagent_fanout_policy,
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
        _run_host_stage_framework=partial(_run_host_stage_framework, runtime=runtime),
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
    return app



























































































































































































































































































































































































































































































































































# G28: incrementally maintained explicit-task projection (read-model).  Keyed
# by engagement; the watermark is the last applied event id.  Snapshot
# rebuilds replay only events after the watermark instead of the full history.




# Claims are computed from an event-sourced snapshot and then committed by
# appending a lease event.  Without serialization two concurrent claimers can
# select the same task from the same snapshot.  A per-engagement process lock
# makes claim-next and scheduler-tick atomic for the single-node control plane
# (multi-node coordination is tracked as G54).










































