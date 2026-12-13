from __future__ import annotations

import ast

from collections import deque


import hashlib


import json

import logging


import re

import threading

import time

from collections.abc import Iterable, Mapping

from concurrent.futures import ThreadPoolExecutor

from datetime import datetime, timezone


from pathlib import Path

from typing import Any


from uuid import uuid4


from starlette.exceptions import HTTPException as StarletteHTTPException


from netsec_skill_service import NetSecSkill, SkillRegistry, SkillStatus
from .engagement_lifecycle import engagement_cancelled
from .event_emitter import emit_control_plane_event
from .claim_registry import ref_token

#: The shapes a proof may be *stated* in, rendered from the one list the judge
#: checks (``shape_vocabulary`` via ``evidence_standard``).
#:
#: Both obligation prompts used to carry a hand-written set of their own -- the plan
#: hook offered ``readback | differential | error_signature | state_change |
#: counterexample`` and the verdict hook offered a near-copy with
#: ``version_association``.  ``error_signature`` is in neither the vocabulary nor the
#: judge's table, so a model that followed the prompt it was handed named a shape the
#: judge could not check: measured on r25 (2026-09-20), the model accepted SQL injection
#: because the response echoed the database's own parse error for its injected quote --
#: the class's own effect, read back from the unit -- wrote ``error_signature`` as the
#: shape, and the judge downgraded the acceptance to ``needs_evidence`` for the name
#: alone (``missing=[evidence_shape_unrecognized, insufficient_evidence_shape]``).  The
#: finding was real and the run still closed the run with zero accepted class
#: conclusions.  A contract the platform enforces has to be the contract it sends.


from netsec_skill_service import (
    SkillDraftRecord,
)

from netsec_knowledge_service import (
    KnowledgeCatalogStore,
    KnowledgeDocumentIngestionService,
    KnowledgeStatus,
)

from netsec_v2_contracts import (
    AgentActionCandidate,
    AgentActionCandidateStatus,
    AgentActionRisk,
    AgentEvent,
    ApprovalDecisionType,
    Asset,
    AssetType,
    AssetStatus,
    ContractViolation,
    EvidenceReference,
    HostRunRecord,
    HostRunStatus,
    Mission,
)


from netsec_web_intel_agent import (
    WebSurfaceProbeCommand,
    WebSurfaceProbeProfile,
    WebSurfaceProbeRunResult,
    WebSurfaceProbeWorker,
)

from .agent_actions import (
    collect_agent_action_candidates,
)


from . import asset_graph_projection as _asset_graph_projection
from . import engagement_analytics as _engagement_analytics
from . import flow_state_projection as _flow_state_projection
from .stage1_web_services import (
    MAX_RECORDED_INPUT_POINTS as MAX_RECORDED_INPUT_POINTS,
    _asm_candidate_finding_id as _asm_candidate_finding_id,
    _asset_attention_score as _asset_attention_score,
    _asset_graph_sync_payload as _asset_graph_sync_payload,
    _build_stage1_correlations as _build_stage1_correlations,
    _build_stage1_recommendations as _build_stage1_recommendations,
    _candidate_claim_identity as _candidate_claim_identity,
    _dedupe_asset_relations as _dedupe_asset_relations,
    _derive_asset_web_coverage as _derive_asset_web_coverage,
    _derive_candidate_findings_from_web_surface as _derive_candidate_findings_from_web_surface,
    _derive_probe_input_points as _derive_probe_input_points,
    _enrich_finding_channel as _enrich_finding_channel,
    _first_url_in_argv as _first_url_in_argv,
    _input_points_from_web_surface as _input_points_from_web_surface,
    _merge_agent_web_surfaces as _merge_agent_web_surfaces,
    _merge_candidate_findings as _merge_candidate_findings,
    _merge_contract_rows as _merge_contract_rows,
    _passive_discovery_relations_from_events as _passive_discovery_relations_from_events,
    _record_web_surface_probe_assessment as _record_web_surface_probe_assessment,
    _serialized_input_points as _serialized_input_points,
    _successful_web_surface_evidence_refs as _successful_web_surface_evidence_refs,
    _validation_plan_for_finding as _validation_plan_for_finding,
    _with_validation_plans as _with_validation_plans,
    bind_operator_test_identities_for_web_probe as bind_operator_test_identities_for_web_probe,
    session_binding_for_origin as session_binding_for_origin,
    web_probe_session_binding as web_probe_session_binding,
)
from .agent_proposal_services import (
    _ENGAGEMENT_TOOL_CATALOG_CACHE_LIMIT as _ENGAGEMENT_TOOL_CATALOG_CACHE_LIMIT,
    _ENGAGEMENT_TOOL_CATALOG_CACHE_MAX_AGE_SECONDS as _ENGAGEMENT_TOOL_CATALOG_CACHE_MAX_AGE_SECONDS,
    _actionable_agent_action_candidates as _actionable_agent_action_candidates,
    _agent_proposal_prompt_hint as _agent_proposal_prompt_hint,
    _approval_required_for as _approval_required_for,
    _dedupe_strings as _dedupe_strings,
    _distill_evidence_learned_pass as _distill_evidence_learned_pass,
    _distillable_confirmed_findings as _distillable_confirmed_findings,
    _engagement_catalog_version as _engagement_catalog_version,
    _engagement_tool_catalog_cache as _engagement_tool_catalog_cache,
    _engagement_tool_catalog_cache_lock as _engagement_tool_catalog_cache_lock,
    _evaluate_agent_proposal as _evaluate_agent_proposal,
    _find_agent_tool_capability as _find_agent_tool_capability,
    _normalize_tool_lookup_name as _normalize_tool_lookup_name,
    _parse_llm_json_text as _parse_llm_json_text,
    _path_mtime_signature as _path_mtime_signature,
    _persist_network_context_results as _persist_network_context_results,
    _proposal_transition_requires_gate as _proposal_transition_requires_gate,
    _recommend_skills_with_llm as _recommend_skills_with_llm,
    _roe_approval_scope as _roe_approval_scope,
    _skill_recommendation_row as _skill_recommendation_row,
    _temporary_model_provider_environment as _temporary_model_provider_environment,
    _unwrap_llm_message_parts as _unwrap_llm_message_parts,
    build_engagement_agent_tool_catalog as build_engagement_agent_tool_catalog,
)
from .agent_context_service import (
    MAX_OBLIGATION_CLASSES_FOR_SKILLS as MAX_OBLIGATION_CLASSES_FOR_SKILLS,
    _CORE_STEPS_HEADINGS as _CORE_STEPS_HEADINGS,
    _KNOWLEDGE_BOOTSTRAP_CACHE_LIMIT as _KNOWLEDGE_BOOTSTRAP_CACHE_LIMIT,
    _KNOWLEDGE_BOOTSTRAP_CACHE_MAX_AGE_SECONDS as _KNOWLEDGE_BOOTSTRAP_CACHE_MAX_AGE_SECONDS,
    _KNOWLEDGE_OWNER_CTX as _KNOWLEDGE_OWNER_CTX,
    _PLATFORM_PHASE_NODES as _PLATFORM_PHASE_NODES,
    _SKILL_FAMILY_RULES as _SKILL_FAMILY_RULES,
    _agent_allowed_state_transitions as _agent_allowed_state_transitions,
    _agent_autonomy_mode as _agent_autonomy_mode,
    _agent_context_fingerprint as _agent_context_fingerprint,
    _agent_context_knowledge as _agent_context_knowledge,
    _agent_context_request_with_engagement_language as _agent_context_request_with_engagement_language,
    _agent_context_request_with_intake_defaults as _agent_context_request_with_intake_defaults,
    _agent_context_skills as _agent_context_skills,
    _agent_framework_node_for_phase as _agent_framework_node_for_phase,
    _agent_role_stage as _agent_role_stage,
    _agent_scoped_web_assessment_response as _agent_scoped_web_assessment_response,
    _agent_transition_evidence as _agent_transition_evidence,
    _auto_forced_skill_refs as _auto_forced_skill_refs,
    _autonomy_mode_for_context_plan as _autonomy_mode_for_context_plan,
    _bounded_int as _bounded_int,
    _build_agent_context_response as _build_agent_context_response,
    _build_agent_context_response_impl as _build_agent_context_response_impl,
    _build_agent_guidance_policy as _build_agent_guidance_policy,
    _build_agent_knowledge_query as _build_agent_knowledge_query,
    _build_agent_prompt_brief as _build_agent_prompt_brief,
    _build_agent_safety_policy as _build_agent_safety_policy,
    _build_flow_state as _build_flow_state,
    _build_framework_context_assembly as _build_framework_context_assembly,
    _collect_tool_result_envelopes as _collect_tool_result_envelopes,
    _compact_event_text as _compact_event_text,
    _compact_payload_preview as _compact_payload_preview,
    _context_cache_snapshot as _context_cache_snapshot,
    _context_invalidation_signals as _context_invalidation_signals,
    _coverage_from_web_assessment_events as _coverage_from_web_assessment_events,
    _dedupe_preserve_order as _dedupe_preserve_order,
    _dedupe_terms as _dedupe_terms,
    _engagement_skill_selection as _engagement_skill_selection,
    _external_mcp_server_index as _external_mcp_server_index,
    _extract_skill_core_steps as _extract_skill_core_steps,
    _framework_web_assessment_id as _framework_web_assessment_id,
    _host_run_context_sort_key as _host_run_context_sort_key,
    _knowledge_bootstrap_cache as _knowledge_bootstrap_cache,
    _knowledge_bootstrap_cache_lock as _knowledge_bootstrap_cache_lock,
    _knowledge_bootstrap_degraded_until as _knowledge_bootstrap_degraded_until,
    _knowledge_hit_source_id as _knowledge_hit_source_id,
    _latest_intake_is_direct_host as _latest_intake_is_direct_host,
    _latest_operator_intake_event as _latest_operator_intake_event,
    _mcp_offline_alternative_warnings as _mcp_offline_alternative_warnings,
    _mission_knowledge_selection as _mission_knowledge_selection,
    _normalize_tool_result_envelope_lifecycle as _normalize_tool_result_envelope_lifecycle,
    _open_obligation_classes as _open_obligation_classes,
    _operator_conversation_tail as _operator_conversation_tail,
    _operator_conversation_turn_for_event as _operator_conversation_turn_for_event,
    _operator_event_role as _operator_event_role,
    _operator_event_summary as _operator_event_summary,
    _operator_intake_history_response as _operator_intake_history_response,
    _operator_intake_plan_from_event as _operator_intake_plan_from_event,
    _operator_intake_reusable_summaries as _operator_intake_reusable_summaries,
    _payload_list as _payload_list,
    _payload_str as _payload_str,
    _prompt_injection_warnings as _prompt_injection_warnings,
    _recorded_tool_manifest_hash as _recorded_tool_manifest_hash,
    _resolve_agent_role as _resolve_agent_role,
    _scope_events_for_agent_context as _scope_events_for_agent_context,
    _scope_roots_from_event as _scope_roots_from_event,
    _search_agent_knowledge as _search_agent_knowledge,
    _select_agent_context_assets as _select_agent_context_assets,
    _select_agent_host_run as _select_agent_host_run,
    _selected_knowledge_hits as _selected_knowledge_hits,
    _skill_body_preview as _skill_body_preview,
    _skill_keyword_matches as _skill_keyword_matches,
    _skill_name_from_ref as _skill_name_from_ref,
    _skill_path_under as _skill_path_under,
    _skill_resource_summaries as _skill_resource_summaries,
    _skill_resource_summary as _skill_resource_summary,
    _stale_skill_reference_warnings as _stale_skill_reference_warnings,
    _strip_yaml_frontmatter as _strip_yaml_frontmatter,
    _tool_catalog_manifest_hash as _tool_catalog_manifest_hash,
    _tool_result_envelope_summary as _tool_result_envelope_summary,
    _tool_result_is_refreshable_success as _tool_result_is_refreshable_success,
    _tool_result_lifecycle_key as _tool_result_lifecycle_key,
    _tool_result_lineage_matches_context as _tool_result_lineage_matches_context,
    _tool_result_matches_context as _tool_result_matches_context,
    _unique_terms as _unique_terms,
    _web_assessment_response as _web_assessment_response,
    _without_host_stage_materialization_sync_events as _without_host_stage_materialization_sync_events,
    _work_order_classes_from_events as _work_order_classes_from_events,
)
from . import agent_model_builder as _agent_model_builder
from . import agent_history_projection as _agent_history_projection

_AGENT_HISTORY_EVENT_TYPES = _agent_history_projection._AGENT_HISTORY_EVENT_TYPES
_agent_history_rows = _agent_history_projection._agent_history_rows
from .agent_runtime import (
    AgentRuntimeSnapshot,
)

from .http_exchanges import HttpExchange, HttpExchangeStore


from .context_planner import _required_tool_ids


from .runtime_dispatch_projection import (
    _collect_runtime_dispatch_jobs as _collect_runtime_dispatch_jobs,
    _collect_worker_pool_runners as _collect_worker_pool_runners,
    _latest_event_of_type as _latest_event_of_type,
    _latest_event_of_types as _latest_event_of_types,
    _runtime_dispatch_decision_from_payload as _runtime_dispatch_decision_from_payload,
    _runtime_dispatch_next_action as _runtime_dispatch_next_action,
    _runtime_dispatch_normalize_category as _runtime_dispatch_normalize_category,
    _runtime_dispatch_result_next_action as _runtime_dispatch_result_next_action,
    _runtime_dispatch_status_category as _runtime_dispatch_status_category,
    _worker_pool_runner_record_from_event as _worker_pool_runner_record_from_event,
)


from .mcp_event_projection import (
    _external_mcp_call_requires_confirmation as _external_mcp_call_requires_confirmation,
    _external_mcp_tool_call_event_payload as _external_mcp_tool_call_event_payload,
    _external_mcp_tool_call_event_type as _external_mcp_tool_call_event_type,
    _mcp_resource_read_event_payload as _mcp_resource_read_event_payload,
    _mcp_resource_read_event_type as _mcp_resource_read_event_type,
    _mcp_resources_list_event_payload as _mcp_resources_list_event_payload,
    _mcp_resources_list_event_type as _mcp_resources_list_event_type,
)

from .console_asset_routes import (
    CONSOLE_ENTRY_PATHS as CONSOLE_ENTRY_PATHS,
    _ARTIFACT_PREVIEW_MAX_BYTES as _ARTIFACT_PREVIEW_MAX_BYTES,
    _ARTIFACT_PREVIEW_MEDIA as _ARTIFACT_PREVIEW_MEDIA,
    _ARTIFACT_PREVIEW_ROOTS as _ARTIFACT_PREVIEW_ROOTS,
    _ReactSpaStaticFiles as _ReactSpaStaticFiles,
    _artifact_preview_candidate as _artifact_preview_candidate,
    _first_domain_like_root as _first_domain_like_root,
    _mount_artifact_preview as _mount_artifact_preview,
    _mount_console_entry_redirects as _mount_console_entry_redirects,
    _mount_operator_console as _mount_operator_console,
    _offline_eval_for_engagement as _offline_eval_for_engagement,
    _react_console_dist as _react_console_dist,
    _react_console_index as _react_console_index,
    _websocket_transport_supported as _websocket_transport_supported,
)

from .web_runtime_integration import (
    _browser_session_matches_url as _browser_session_matches_url,
    _cve_candidates_from_mcp_payload as _cve_candidates_from_mcp_payload,
    _interaction_public_host as _interaction_public_host,
    _merge_browser_session_headers as _merge_browser_session_headers,
    _normalize_external_mcp_tool_arguments as _normalize_external_mcp_tool_arguments,
    _post_json_urllib as _post_json_urllib,
    _runtime_task_knowledge_enabled as _runtime_task_knowledge_enabled,
    _validate_external_mcp_tool_arguments as _validate_external_mcp_tool_arguments,
    _write_cve_enrichment_artifact as _write_cve_enrichment_artifact,
)


from .stage2_handoff_service import (
    _active_quotas_for_engagement as _active_quotas_for_engagement,
    _active_quotas_from_events as _active_quotas_from_events,
    _assessment_for_stage2_handoff as _assessment_for_stage2_handoff,
    _attack_chain_assignments as _attack_chain_assignments,
    _build_stage2_handoffs as _build_stage2_handoffs,
    _langgraph_checkpoint_uri as _langgraph_checkpoint_uri,
    _latest_durable_target_selection as _latest_durable_target_selection,
    _purge_engagement_checkpoints as _purge_engagement_checkpoints,
    _redacted_checkpoint_location as _redacted_checkpoint_location,
    _reused_target_selection as _reused_target_selection,
)


from .model_config import (
    LocalModelConfigStore,
    ModelProviderStatus,
)

from .mission_identity import (
    graph_run_id_for,
)


from .operator_intake import (
    OperatorIntakePlan,
)


from .channel_journal import (
    ChannelAttempt,
    ChannelJournalStore,
)
from .class_vocabulary import class_alias, is_vulnerability_class, normalize_class_token

from .zap_bridge import (
    zap_scan_id,
)


from .store import (
    ControlPlaneStore,
    EngagementRecord,
    ModelUsageRecord,
    WebAssessmentRecord,
)

_ANALYTICS_STAGE_KINDS = _engagement_analytics._ANALYTICS_STAGE_KINDS
_analytics_by_host_node = _engagement_analytics._analytics_by_host_node
_analytics_by_stage = _engagement_analytics._analytics_by_stage
_analytics_by_worker_kind = _engagement_analytics._analytics_by_worker_kind
_analytics_cache_counts = _engagement_analytics._analytics_cache_counts
_analytics_llm_usage = _engagement_analytics._analytics_llm_usage
_analytics_task_rows = _engagement_analytics._analytics_task_rows
_analytics_tool_costs = _engagement_analytics._analytics_tool_costs
_analytics_totals = _engagement_analytics._analytics_totals
_engagement_run_analytics_payload = (
    _engagement_analytics._engagement_run_analytics_payload
)
_build_asset_graph = _asset_graph_projection._build_asset_graph
_canonical_graph_key = _asset_graph_projection._canonical_graph_key
_external_ref_node = _asset_graph_projection._external_ref_node
_graph_edges_from_relations = _asset_graph_projection._graph_edges_from_relations
_looks_like_ip_literal = _asset_graph_projection._looks_like_ip_literal
_split_host_port = _asset_graph_projection._split_host_port
_web_service_label = _asset_graph_projection._web_service_label
_FLOW_STATE_CACHE_MAX_AGE_SECONDS = (
    _flow_state_projection._FLOW_STATE_CACHE_MAX_AGE_SECONDS
)
_STATEFUL_EVENT_PREFIXES = _flow_state_projection._STATEFUL_EVENT_PREFIXES
_TOOL_CALL_EVENT_TYPES = _flow_state_projection._TOOL_CALL_EVENT_TYPES
_cached_flow_state = _flow_state_projection._cached_flow_state
_current_flow_phase = _flow_state_projection._current_flow_phase
_evidence_judgement_ref = _flow_state_projection._evidence_judgement_ref
_evidence_judgement_refs = _flow_state_projection._evidence_judgement_refs
_evidence_lifecycle_counts = _flow_state_projection._evidence_lifecycle_counts
_evidence_stage_count = _flow_state_projection._evidence_stage_count
_flow_has_gate = _flow_state_projection._flow_has_gate
_flow_recommendations = _flow_state_projection._flow_recommendations
_flow_state_cache = _flow_state_projection._flow_state_cache
_flow_state_cache_lock = _flow_state_projection._flow_state_cache_lock
_flow_steps = _flow_state_projection._flow_steps
_flow_survey_is_open = _flow_state_projection._flow_survey_is_open
_judgement_is_observation_evidence = (
    _flow_state_projection._judgement_is_observation_evidence
)
_latest_graph_run_status = _flow_state_projection._latest_graph_run_status
_latest_host_run_status = _flow_state_projection._latest_host_run_status
_latest_selected_target_routes = _flow_state_projection._latest_selected_target_routes
_llm_cost_usd_from_events = _flow_state_projection._llm_cost_usd_from_events
_llm_token_usage_from_events = _flow_state_projection._llm_token_usage_from_events
_llm_usage_breakdown = _flow_state_projection._llm_usage_breakdown
_llm_usage_from_ledger = _flow_state_projection._llm_usage_from_ledger
_stateful_event_signature = _flow_state_projection._stateful_event_signature
_store_flow_state_cache = _flow_state_projection._store_flow_state_cache
_tool_call_count_from_events = _flow_state_projection._tool_call_count_from_events
EVIDENCE_SHAPE_CHOICES = _agent_model_builder.EVIDENCE_SHAPE_CHOICES
_AgentLlmLangChainChatModel = _agent_model_builder._AgentLlmLangChainChatModel
build_provider = _agent_model_builder.build_provider
_JUDGE_OBSERVATION_BUDGET_CHARS = _agent_model_builder._JUDGE_OBSERVATION_BUDGET_CHARS
_JUDGE_OBSERVATION_FIELD_CHARS = _agent_model_builder._JUDGE_OBSERVATION_FIELD_CHARS
_JUDGE_OBSERVATION_LIST_ITEMS = _agent_model_builder._JUDGE_OBSERVATION_LIST_ITEMS
_build_knowledge_langchain_chat_model = (
    _agent_model_builder._build_knowledge_langchain_chat_model
)
_build_llm_hypothesis_proposer_from_model_config = (
    _agent_model_builder._build_llm_hypothesis_proposer_from_model_config
)
_build_llm_intake_router_from_model_config = (
    _agent_model_builder._build_llm_intake_router_from_model_config
)
_build_llm_obligation_experiment_from_model_config = (
    _agent_model_builder._build_llm_obligation_experiment_from_model_config
)
_build_llm_obligation_selector_from_model_config = (
    _agent_model_builder._build_llm_obligation_selector_from_model_config
)
_build_llm_obligation_verdict_from_model_config = (
    _agent_model_builder._build_llm_obligation_verdict_from_model_config
)
_judge_experiment_block = _agent_model_builder._judge_experiment_block
_judge_experiment_digest = _agent_model_builder._judge_experiment_digest
_load_json_object_from_model_content = (
    _agent_model_builder._load_json_object_from_model_content
)
_require_configured_model_role = _agent_model_builder._require_configured_model_role
obligation_experiment_prompt = _agent_model_builder.obligation_experiment_prompt
obligation_verdict_prompt = _agent_model_builder.obligation_verdict_prompt

from .tool_capabilities import (
    build_agent_tool_catalog,
)


from .app_models import (
    EngagementSummary,
    QuotaStateResponse,
    SkillDraftSummary,
    SkillSummary,
    WorkerPoolSwitch,
)
from .operator_intake import OperatorIntakeRequest
from .subagent_profiles import SubagentProfileRegistry
from .readiness import ReadinessResponse
from .operator_intake import build_operator_intake_plan
from .reporting import EngagementReportResponse

__all__ = [
    "_ACCEPTED_EVIDENCE_JUDGEMENT_STATUSES",
    "_ENGAGEMENT_CLAIM_LOCKS",
    "_ENGAGEMENT_CLAIM_LOCKS_GUARD",
    "_EXPLICIT_RUNTIME_DISPATCH_WORKERS",
    "_FLOW_STATE_CACHE_MAX_AGE_SECONDS",
    "_HOST_STAGE_TARGET_RUNTIME_NODES",
    "_KNOWLEDGE_BOOTSTRAP_CACHE_MAX_AGE_SECONDS",
    "_KNOWLEDGE_OWNER_CTX",
    "_MODULE_PROFILE_PATH",
    "_REPORT_CONFIG_PATH",
    "_ReactSpaStaticFiles",
    "_SAFE_RUNTIME_DISPATCH_WORKERS",
    "_SKILL_FAMILY_RULES",
    "_STATEFUL_EVENT_PREFIXES",
    "_VULN_CLASS_KEYWORDS",
    "_accepted_evidence_ids_from_judgements",
    "_action_request_effective_asset_ids",
    "_actionable_agent_action_candidates",
    "_active_quotas_for_engagement",
    "_active_quotas_from_events",
    "_agent_action_candidate_from_web_repair_action",
    "_agent_action_candidate_id",
    "_agent_action_risk_from_safety_level",
    "_agent_allowed_state_transitions",
    "_agent_autonomy_mode",
    "_agent_context_fingerprint",
    "_agent_context_request_with_intake_defaults",
    "_agent_framework_node_for_phase",
    "_agent_proposal_prompt_hint",
    "_agent_role_stage",
    "_agent_scoped_web_assessment_response",
    "_agent_transition_evidence",
    "_append_web_repair_action_candidates",
    "_assessment_for_stage2_handoff",
    "_asset_attention_score",
    "_asset_graph_sync_payload",
    "_asset_target_binding",
    "_attack_chain_assignments",
    "_auto_forced_skill_refs",
    "_autonomy_mode_for_context_plan",
    "_bounded_agent_runtime_snapshot_for_web",
    "_bounded_int",
    "_browser_session_matches_url",
    "_build_agent_context_response",
    "_build_agent_context_response_impl",
    "_build_agent_guidance_policy",
    "_build_agent_knowledge_query",
    "_build_agent_prompt_brief",
    "_build_agent_safety_policy",
    "_build_asset_graph",
    "build_engagement_agent_tool_catalog",
    "_build_flow_state",
    "_build_framework_context_assembly",
    "_build_knowledge_langchain_chat_model",
    "_build_stage1_correlations",
    "_build_stage1_recommendations",
    "_build_stage2_handoffs",
    "_cached_flow_state",
    "_collect_runtime_dispatch_jobs",
    "_collect_tool_result_envelopes",
    "_collect_worker_pool_runners",
    "_commands_for_tool_readiness",
    "_compact_event_text",
    "_context_cache_snapshot",
    "_context_invalidation_signals",
    "_coverage_from_web_assessment_events",
    "_current_flow_phase",
    "_cve_candidates_from_mcp_payload",
    "_dedupe_asset_relations",
    "_dedupe_evidence_judgements",
    "_dedupe_preserve_order",
    "_dedupe_strings",
    "_dedupe_terms",
    "_derive_asset_web_coverage",
    "_dicts_from_any",
    "_distill_evidence_learned_pass",
    "_downgrade_action_parts",
    "_engagement_claim_lock",
    "_engagement_skill_selection",
    "_engagement_summary",
    "_enrich_finding_channel",
    "_evaluate_agent_proposal",
    "_evidence_refs_from_payload",
    "_external_mcp_call_requires_confirmation",
    "_external_mcp_server_index",
    "_external_mcp_tool_call_event_payload",
    "_external_mcp_tool_call_event_type",
    "_external_ref_node",
    "_find_agent_tool_capability",
    "_find_reusable_action_request",
    "_first_domain_like_root",
    "_flow_has_gate",
    "_flow_survey_is_open",
    "_flow_recommendations",
    "_flow_state_cache",
    "_flow_state_cache_lock",
    "_flow_steps",
    "_framework_web_assessment_id",
    "_host_run_context_sort_key",
    "_host_runs_signature",
    "_derive_web_existence_refs_from_tool_evidence",
    "_derive_web_access_refs_from_tool_evidence",
    "_derive_candidate_findings_from_web_surface",
    "_sync_host_runs_with_pool_state",
    "_host_target_label",
    "_interaction_public_host",
    "_json_object_slice",
    "_knowledge_bootstrap_cache",
    "_knowledge_bootstrap_cache_lock",
    "_knowledge_hit_source_id",
    "_lab_default_credentials",
    "_langgraph_checkpoint_uri",
    "_latest_event_of_type",
    "_latest_event_of_types",
    "_latest_intake_is_direct_host",
    "_latest_operator_intake_event",
    "_load_module_index_profile",
    "_load_report_language",
    "_looks_like_ip",
    "_mcp_offline_alternative_warnings",
    "_mcp_resource_read_event_payload",
    "_mcp_resource_read_event_type",
    "_mcp_resources_list_event_payload",
    "_mcp_resources_list_event_type",
    "_merge_agent_web_surfaces",
    "_merge_browser_session_headers",
    "_merge_contract_rows",
    "_mission_conversation_graph_run_id",
    "_mission_conversation_id",
    "_mission_knowledge_selection",
    "_mount_operator_console",
    "_normalize_evidence_judgements",
    "_normalize_external_mcp_tool_arguments",
    "_normalize_tool_lookup_name",
    "_normalize_tool_result_envelope_lifecycle",
    "_observed_path_module",
    "_offline_eval_for_engagement",
    "_operator_conversation_tail",
    "_operator_conversation_turn_for_event",
    "_operator_event_role",
    "_operator_event_summary",
    "_operator_intake_history_response",
    "_operator_intake_plan_from_event",
    "_operator_intake_reusable_summaries",
    "_parse_llm_json_text",
    "_parse_service_asset_value",
    "_passive_discovery_relations_from_events",
    "_payload_list",
    "_payload_str",
    "_persist_network_context_results",
    "_post_json_urllib",
    "_project_web_traffic_channel_attempt",
    "_projected_runtime_explicit_tasks",
    "_prompt_injection_warnings",
    "_proposal_transition_requires_gate",
    "_purge_engagement_checkpoints",
    "_quota_state_response",
    "_react_console_dist",
    "_react_console_index",
    "_recommend_skills_with_llm",
    "_record_web_surface_probe_assessment",
    "_record_zap_scan_exchange",
    "_recorded_tool_manifest_hash",
    "_redacted_checkpoint_location",
    "_require_knowledge_document_service",
    "_resolve_agent_role",
    "_runtime_dispatch_next_action",
    "_runtime_dispatch_normalize_category",
    "_runtime_dispatch_result_next_action",
    "_runtime_dispatch_status_category",
    "_runtime_projection_lock",
    "_runtime_secret_fingerprint",
    "_runtime_task_knowledge_enabled",
    "_runtime_task_projection",
    "_safe_float",
    "_save_report_language",
    "_scope_events_for_agent_context",
    "_scope_roots_from_event",
    "_search_agent_knowledge",
    "_select_agent_context_assets",
    "_select_agent_host_run",
    "_select_events_after_cursor",
    "_selected_knowledge_hits",
    "_skill_body_preview",
    "_skill_draft_summary",
    "_skill_keyword_matches",
    "_skill_name_from_failure_mode",
    "_skill_name_from_ref",
    "_skill_path_under",
    "_skill_recommendation_row",
    "_skill_resource_summaries",
    "_skill_resource_summary",
    "_skill_summary",
    "_sse_frame",
    "_stage1_action_lineage",
    "_stale_skill_reference_warnings",
    "_stateful_event_signature",
    "_store_flow_state_cache",
    "_store_runtime_projection",
    "_strings_from_any",
    "_successful_web_surface_asset_ids",
    "_successful_web_surface_evidence_refs",
    "_temporary_model_provider_environment",
    "_tool_catalog_manifest_hash",
    "_tool_result_envelope_summary",
    "_tool_result_is_refreshable_success",
    "_tool_result_lifecycle_key",
    "_tool_result_lineage_matches_context",
    "_tool_result_matches_context",
    "_unique_terms",
    "_unwrap_llm_message_parts",
    "_validate_external_mcp_tool_arguments",
    "_validate_subagent_result_contract",
    "_validation_plan_for_finding",
    "_warmup_context_caches",
    "_web_assessment_response",
    "_web_service_label",
    "_websocket_transport_supported",
    "_with_validation_plans",
    "_worker_pool_runner_record_from_event",
    "_write_cve_enrichment_artifact",
    "_readiness_cache",
    "_readiness_cache_lock",
    "_READINESS_CACHE_MAX_AGE_SECONDS",
    "_agent_runtime_cache",
    "_agent_runtime_cache_lock",
    "_live_report_cache",
    "_AGENT_RUNTIME_CACHE_MAX_AGE_SECONDS",
    "_ENGAGEMENTS_LIST_CACHE_MAX_AGE_SECONDS",
    "_mission_projection_cache",
    "_mission_projection_cache_lock",
    "_MISSION_PROJECTION_CACHE_MAX_AGE_SECONDS",
    "_system_status_recommended_actions",
    "_install_hint_for_system_tool",
    "_model_provider_probe_tools",
    "_build_operator_intake_plan_for_control_plane",
    "_subagent_profile_registry",
    "_build_llm_intake_router_from_model_config",
    "_build_llm_obligation_selector_from_model_config",
    "_build_llm_hypothesis_proposer_from_model_config",
    "_build_llm_obligation_experiment_from_model_config",
    "_build_llm_obligation_verdict_from_model_config",
    "obligation_experiment_prompt",
    "obligation_verdict_prompt",
    "_load_json_object_from_model_content",
    "_require_configured_model_role",
    "_engagement_run_analytics_payload",
    "_passive_discovery_bootstrap_lock",
    "_passive_discovery_graph_continue_last",
    "_PASSIVE_DISCOVERY_GRAPH_CONTINUE_COOLDOWN_SECONDS",
    "_ANALYTICS_STAGE_KINDS",
]


_SAFE_RUNTIME_DISPATCH_WORKERS = {
    "passive_recon",
    "dns_ownership",
    "web_surface",
    "technology_waf",
    "safe_validation",
    "host_handoff",
    "knowledge_retriever",
    "skill_loader",
    "skill_distiller",
    "evidence_judge",
}

_EXPLICIT_RUNTIME_DISPATCH_WORKERS = {
    "host_pentest",
}


#: The console's own entry paths.  The app is mounted under ``/app``, so a bookmarked or
#: refreshed ``/host`` used to answer 404 while ``/app/host`` served the page.  These are
#: the paths the sidebar navigates to; the list is explicit on purpose, because a blanket
#: catch-all would answer a mistyped *API* path with the console's HTML.


# Evidence screenshots are the only binary payload the console previews.  The
# route is deliberately narrow: image suffixes only, inside the run artifact and
# evidence roots, with a hard size cap.


_HOST_NODE_SKILL_TOKENS = {
    "web_attack_channel_review": (
        "web",
        "http",
        "channel",
        "work_order",
        "injection",
        "xss",
        "sqli",
        "upload",
        "lfi",
        "csrf",
    ),
    "web_existence_validation": (
        "web",
        "http",
        "existence",
        "ffuf",
        "nuclei",
        "curl",
        "content",
    ),
    "web_access_validation": (
        "web",
        "access",
        "auth",
        "authorization",
        "idor",
        "injection",
        "xss",
        "upload",
        "lfi",
    ),
    "l1_service_recheck": ("service", "port", "fingerprint", "nmap", "recon"),
    "l2_hypothesis_generation": (
        "hypothesis",
        "ttp",
        "attack",
        "knowledge",
        "work_order",
    ),
    "l3_safe_validation": (
        "validation",
        "sqli",
        "xss",
        "upload",
        "lfi",
        "csrf",
        "auth",
        "injection",
    ),
    "poc_strategy_selection": ("poc", "exploit", "metasploit", "strategy", "command"),
    "command_primitive_verification": (
        "command",
        "primitive",
        "exec",
        "exploit",
        "readback",
    ),
    "l4_control_validation": ("control", "feedback", "l4", "exploit", "readback"),
    "l5_impact_validation": ("impact", "l5", "readback", "before_after", "oob"),
    "host_evidence_judge": ("evidence", "judge", "validation", "proof"),
    "host_repair_reflection": ("repair", "reflection", "retry", "checkpoint"),
}


from .host_action_contracts import (
    _action_request_effective_asset_ids as _action_request_effective_asset_ids,
    _asset_target_binding as _asset_target_binding,
    _duplicate_host_action_request_ids as _duplicate_host_action_request_ids,
    _find_reusable_action_request as _find_reusable_action_request,
    _looks_like_ip as _looks_like_ip,
    _parse_service_asset_value as _parse_service_asset_value,
    _stage1_action_lineage as _stage1_action_lineage,
    _validate_subagent_result_contract as _validate_subagent_result_contract,
)

from .runtime_explicit_task_projection import (
    _RUNTIME_TASK_PROJECTION_LIMIT as _RUNTIME_TASK_PROJECTION_LIMIT,
    _ENGAGEMENT_CLAIM_LOCKS as _ENGAGEMENT_CLAIM_LOCKS,
    _ENGAGEMENT_CLAIM_LOCKS_GUARD as _ENGAGEMENT_CLAIM_LOCKS_GUARD,
    _EngagementClaimLock as _EngagementClaimLock,
    _engagement_claim_lock as _engagement_claim_lock,
    _host_runs_signature as _host_runs_signature,
    _host_target_tool_call_count as _host_target_tool_call_count,
    _projected_runtime_explicit_tasks as _projected_runtime_explicit_tasks,
    _runtime_projection_lock as _runtime_projection_lock,
    _runtime_projection_has_required_host_tasks as _runtime_projection_has_required_host_tasks,
    _runtime_task_projection as _runtime_task_projection,
    _store_runtime_projection as _store_runtime_projection,
    _trim_runtime_task_projection_locked as _trim_runtime_task_projection_locked,
)


def select_skills_for_host_node(
    node_id: str,
    available_skill_catalog: tuple[Any, ...],
    forced_skill_contents: tuple[Any, ...],
    *,
    max_skills: int = 8,
) -> tuple[tuple[Any, ...], tuple[Any, ...]]:
    """Return the skill subset relevant to a Host graph node.

    Skills are branch-bound, not role-bound: the same host agent should see
    only the skills relevant to the current proof node, while unknown nodes or
    no-matches fall back to a bounded first-N subset instead of silently hiding
    all skills.
    """
    tokens = _HOST_NODE_SKILL_TOKENS.get(str(node_id or "").strip(), ())

    def _matches(entry: Any) -> bool:
        if not tokens:
            return True
        text = " ".join(
            str(part or "")
            for part in (
                getattr(entry, "name", "") or "",
                getattr(entry, "description", "") or "",
                " ".join(getattr(entry, "allowed_tools", ()) or ()),
            )
        ).lower()
        return any(token in text for token in tokens)

    available = tuple(entry for entry in available_skill_catalog if _matches(entry))
    forced = tuple(entry for entry in forced_skill_contents if _matches(entry))
    if not available:
        available = tuple(available_skill_catalog[:max_skills])
    if not forced:
        forced = tuple(forced_skill_contents[:max_skills])
    return available[:max_skills], forced[:max_skills]


def _successful_web_surface_asset_ids(
    probe_run: WebSurfaceProbeRunResult,
) -> tuple[str, ...]:
    """Return assets with planned coverage or at least one real observation.

    Dry-run remains useful for contract tests and explicit previews, but a real
    run only covers an asset after a command succeeds.  Merely constructing a
    command or recording a missing-binary error must never unlock Host handoff.
    """

    if probe_run.dry_run:
        return tuple(result.asset_id for result in probe_run.asset_results)
    return tuple(
        result.asset_id
        for result in probe_run.asset_results
        if any(
            command_result.exit_code == 0 for command_result in result.command_results
        )
    )


def _input_points_from_candidates(findings: Iterable[Any]) -> tuple[Any, ...]:
    """Input points a worker *declared* by naming a candidate's target and parameter.

    A worker report carries no raw HTML, so ``_input_points_from_web_surface``
    can only see query strings and object ids that happen to be in the URLs it
    recorded.  The candidate findings themselves name the input they are about
    (``url`` + ``method`` + ``param``), which is exactly the "where can a value
    be supplied" fact the surface model lacked -- and it is a *declaration*, not
    a guess from a name.

    Location follows the transport the method implies: a parameter on a GET is a
    query parameter, on a write method it travels in the body.  The source ref is
    the finding that declared it, so the row stays auditable.
    """

    from netsec_web_intel_agent.surface_inputs import SurfaceInput  # noqa: PLC0415

    rows: list[Any] = []
    for finding in findings:
        url = str(getattr(finding, "url", "") or "").strip()
        param = str(getattr(finding, "param", "") or "").strip()
        if not url or not param:
            continue
        method = str(getattr(finding, "method", "") or "GET").strip().upper()
        endpoint = url.split("?", 1)[0].split("#", 1)[0]
        rows.append(
            SurfaceInput(
                endpoint=endpoint,
                method=method,
                location="query" if method == "GET" else "body",
                name=param,
                declared_type=str(getattr(finding, "channel_type", "") or ""),
                source_ref=str(getattr(finding, "finding_id", "") or url),
            )
        )
    return tuple(rows)


def _merge_input_points(*groups: Iterable[Any]) -> tuple[Any, ...]:
    """De-duplicate input points by unit key, keeping the first declaration."""

    seen: set[tuple[str, str, str, str]] = set()
    merged: list[Any] = []
    for group in groups:
        for item in group:
            key = item.unit_key
            if key in seen:
                continue
            seen.add(key)
            merged.append(item)
            if len(merged) >= MAX_RECORDED_INPUT_POINTS:
                return tuple(merged)
    return tuple(merged)


def _commands_for_tool_readiness(
    profile: WebSurfaceProbeProfile,
) -> tuple[WebSurfaceProbeCommand, ...]:
    asset = Asset(
        asset_id="readiness-preview",
        asset_type=AssetType.SUBDOMAIN,
        value="preview.invalid",
        status=AssetStatus.APPROVED,
        scope_snapshot_id="readiness-preview-scope",
    )
    return tuple(
        WebSurfaceProbeWorker().run((asset,), profile=profile).planned_commands
    )


def _append_web_repair_action_candidates(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    actor: str,
    probe_run: WebSurfaceProbeRunResult,
) -> AgentEvent | None:
    repair_plan = probe_run.repair_plan
    if repair_plan is None or not repair_plan.actions:
        return None
    active_existing = tuple(
        candidate
        for candidate in collect_agent_action_candidates(
            store.list_events(engagement_id)
        )
        if candidate.status
        not in {
            AgentActionCandidateStatus.REJECTED,
            AgentActionCandidateStatus.COMPLETED,
            AgentActionCandidateStatus.SUPERSEDED,
        }
    )
    candidates = tuple(
        _agent_action_candidate_from_web_repair_action(
            engagement_id=engagement_id,
            run_id=probe_run.run_id,
            plan_id=repair_plan.plan_id,
            action=action,
            safety_notes=repair_plan.safety_notes,
        )
        for action in repair_plan.actions
        if not any(
            candidate.action_type == action.action_type
            and set(candidate.affected_asset_ids) == set(action.affected_asset_ids)
            and set(candidate.tool_names) == set(action.tool_names)
            for candidate in active_existing
        )
    )
    if not candidates:
        return None
    return emit_control_plane_event(
        store,
        engagement_id,
        event_type="agent_action.candidates_created",
        actor=actor,
        run_id=probe_run.run_id,
        payload={
            "schema_version": "netsec.agent_action_candidates/1",
            "source": "web_surface_repair_plan",
            "source_run_id": probe_run.run_id,
            "source_plan_id": repair_plan.plan_id,
            "candidate_ids": [candidate.action_id for candidate in candidates],
            "candidates": [
                candidate.model_dump(mode="json") for candidate in candidates
            ],
        },
    )


def _agent_action_candidate_from_web_repair_action(
    *,
    engagement_id: str,
    run_id: str,
    plan_id: str,
    action: Any,
    safety_notes: tuple[str, ...],
) -> AgentActionCandidate:
    advisory_inspection = (
        str(getattr(action, "action_type", "") or "") == "inspect_tool_output"
    )
    status = (
        AgentActionCandidateStatus.AWAITING_USER
        if action.requires_user_confirmation and not advisory_inspection
        else (
            AgentActionCandidateStatus.READY_FOR_RETRY
            if action.auto_retry_eligible
            else AgentActionCandidateStatus.PROPOSED
        )
    )
    return AgentActionCandidate(
        action_id=_agent_action_candidate_id(
            engagement_id, run_id, plan_id, action.action_id
        ),
        engagement_id=engagement_id,
        agent_role="web_asset_intelligence",
        source_run_id=run_id,
        source_plan_id=plan_id,
        source_action_id=action.action_id,
        action_type=action.action_type,
        title=action.title,
        status=status,
        risk=_agent_action_risk_from_safety_level(action.safety_level),
        requires_user_confirmation=action.requires_user_confirmation,
        auto_retry_eligible=action.auto_retry_eligible,
        retry_after_action=action.retry_after_action,
        affected_asset_ids=action.affected_asset_ids,
        affected_targets=action.affected_targets,
        tool_names=action.tool_names,
        operator_action=action.operator_action,
        agent_instruction=action.agent_instruction,
        suggested_profile_updates=action.suggested_profile_updates,
        suggested_readiness_checks=action.suggested_readiness_checks,
        safety_notes=safety_notes,
    )


def _agent_action_candidate_id(
    engagement_id: str, run_id: str, plan_id: str, source_action_id: str
) -> str:
    seed = "|".join((engagement_id, run_id, plan_id, source_action_id))
    return f"agent_action_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:20]}"


def _agent_action_risk_from_safety_level(safety_level: str) -> AgentActionRisk:
    normalized = safety_level.lower()
    if "policy" in normalized:
        return AgentActionRisk.POLICY_REVIEW
    if "local" in normalized:
        return AgentActionRisk.LOCAL_ENVIRONMENT
    if "high" in normalized:
        return AgentActionRisk.HIGH_RISK_GATE
    return AgentActionRisk.STAGE1_SAFE_PROFILE


def _skill_summary(skill: NetSecSkill, *, enabled: bool = True) -> SkillSummary:
    return SkillSummary(
        name=skill.name,
        version=skill.version,
        kind=skill.kind.value,
        status=skill.status.value,
        enabled=enabled,
        title=skill.title,
        description=skill.summary,
        summary=skill.summary,
        risk=skill.risk.value,
        applies_to=skill.applies_to.model_dump(mode="json"),
        tags=skill.tags,
        allowed_tools=skill.allowed_tools,
        source="distilled_experience"
        if skill.kind.value == "experience"
        else "local_directory",
        path=skill.path,
    )


#: How many obligation classes one Skill selection may key on.  More than a handful is
#: the whole ledger, which is not "on demand" any more: the point is the work at hand.


def _mission_conversation_id(
    *,
    mission: Mission,
    projection: Any,
    requested_conversation_id: str = "",
) -> str:
    """Resolve and validate the Conversation branch used by scoped context APIs."""

    conversation_id = (
        requested_conversation_id.strip() or mission.primary_conversation_id
    )
    conversation = next(
        (
            item
            for item in projection.conversations
            if item.conversation_id == conversation_id
            and item.mission_id == mission.mission_id
        ),
        None,
    )
    if conversation is None and conversation_id == mission.primary_conversation_id:
        # The Mission projection owns the canonical primary conversation id
        # before the first Runtime session is materialized. Treat that id as a
        # valid product conversation instead of requiring a second lifecycle
        # record merely to address the Mission.
        return conversation_id
    if conversation is None:
        raise ContractViolation(
            f"conversation {conversation_id} does not belong to Mission {mission.mission_id}"
        )
    return conversation_id


def _mission_conversation_graph_run_id(
    *,
    mission: Mission,
    projection: Any,
    conversation_id: str,
) -> str:
    """Resolve the active LangGraph run for one concrete Conversation branch."""

    conversation = next(
        (
            item
            for item in projection.conversations
            if item.conversation_id == conversation_id
            and item.mission_id == mission.mission_id
        ),
        None,
    )
    if conversation is None and conversation_id == mission.primary_conversation_id:
        return mission.active_graph_run_id or graph_run_id_for(conversation_id)
    if conversation is None:
        raise ContractViolation(
            f"conversation {conversation_id} does not belong to Mission {mission.mission_id}"
        )
    if conversation.active_graph_run_id:
        return conversation.active_graph_run_id
    matching_runs = tuple(
        item
        for item in projection.graph_runs
        if item.conversation_id == conversation_id
        and item.mission_id == mission.mission_id
    )
    if matching_runs:
        return max(
            matching_runs, key=lambda item: (item.updated_at, item.created_at)
        ).graph_run_id
    if (
        conversation_id == mission.primary_conversation_id
        and mission.active_graph_run_id
    ):
        return mission.active_graph_run_id
    return graph_run_id_for(conversation_id)


def _skill_draft_summary(record: SkillDraftRecord) -> SkillDraftSummary:
    summary = _skill_summary(record.skill)
    qualification = record.skill.qualification
    return SkillDraftSummary(
        **summary.model_dump(mode="python"),
        ready_for_review=record.ready_for_review,
        checks=record.checks,
        duplicate_candidates=record.duplicate_candidates,
        redacted_targets=record.redacted_targets,
        manifest_path=record.manifest_path,
        qualification_kind=qualification.kind,
        qualification_status=qualification.status,
        qualification_reasons=qualification.reasons,
        covered_asset_count=len(qualification.covered_asset_ids),
        target_asset_count=len(qualification.target_asset_ids),
        evidence_lineage_count=len(qualification.evidence_lineage),
        report_lineage_count=len(qualification.report_lineage),
        terminal_run_ids=qualification.terminal_run_ids,
    )


def _bounded_agent_runtime_snapshot_for_web(
    snapshot: AgentRuntimeSnapshot,
) -> AgentRuntimeSnapshot:
    from .agent_runtime import (
        AgentRuntimeContextWindow,
        _reconcile_terminal_task_leases,
    )

    """Trim the interactive read model to what the board actually renders.

    The full snapshot is the authoritative in-process view; the Web board only
    needs bounded ref lists (asset ids and context hints) to render live state.
    The claim/lease logic never reads these lists, so trimming here is safe.

    It also drops the worker's own tool-loop resume buffer from each task.  That
    buffer is opaque replay state the Agent Worker restores when it re-claims a
    task (see ``_load_persisted_tool_loop_turns``); nothing in the console reads
    it.  Measured on the fifth acceptance run it was 420 KB of an 842 KB
    response -- half the board's payload, on every poll, spent on data no reader
    asks for.
    """

    def bound_window(
        window: AgentRuntimeContextWindow | None,
    ) -> AgentRuntimeContextWindow | None:
        if window is None:
            return window
        return window.model_copy(
            update={
                "pinned_refs": window.pinned_refs[:96],
                "sections": tuple(
                    section.model_copy(update={"refs": section.refs[:64]})
                    for section in window.sections
                ),
                "deferred_resource_hints": window.deferred_resource_hints[:32],
            }
        )

    tasks = _reconcile_terminal_task_leases(snapshot.tasks)
    metrics = {
        **snapshot.metrics,
        "active_lease_count": sum(
            1
            for task in tasks
            if task.lease is not None and task.lease.status == "active"
        ),
        "expired_lease_count": sum(
            1
            for task in tasks
            if task.lease is not None and task.lease.status == "expired"
        ),
    }
    return snapshot.model_copy(
        update={
            "sessions": tuple(
                session.model_copy(
                    update={"context_window": bound_window(session.context_window)}
                )
                for session in snapshot.sessions
            ),
            "tasks": tuple(_bounded_agent_runtime_task_for_web(task) for task in tasks),
            "metrics": metrics,
        }
    )


#: Task metadata written by the Agent Worker for itself.  Each one is opaque
#: replay state the Worker restores when it re-claims the task; no read model and
#: no console screen renders them.
_WORKER_RESUME_METADATA_PREFIXES: tuple[str, ...] = ("persisted_tool_loop_",)


_WEB_TASK_METADATA_KEYS = frozenset(
    {
        "source",
        "source_session_id",
        "target_phase",
        "target_agent_task",
        "turn_status",
        "summary",
        "last_summary",
        "next_action",
        "failure_category",
        "derivation_source",
        "claim_boundary",
        "service_finding_refs",
        "hypothesis_refs",
        "l2_refs",
        "work_order_refs",
        "attack_work_order_refs",
        "l3_candidate_refs",
        "candidate_finding_refs",
        "poc_strategy_refs",
        "tool_result_envelope_refs",
        "tool_result_resource_refs",
        "evidence_ref_ids",
        "input_evidence_refs",
        "input_evidence_ref_ids",
        "input_evidence_frozen",
        "checkpoint_refs",
        "resume_plan_refs",
        "failure_attribution_refs",
        "repair_actions",
        "task_worker_kind",
        "task_agent_role",
        "execution_owner",
        "host_target_loop",
        "agent_loop",
        "host_run_id",
        "graph_run_id",
        "risk_mode",
        "autonomy_mode",
        "cancellation_reason",
        "repair_reason",
        "repair_suggestion",
        "requires_explicit_host_runtime_start",
        "agent_final_node_id",
        "host_graph_id",
        "checkpoint_id",
        "handoff_id",
        "worker_report_id",
        "last_worker_report_at",
        "reflection_required",
        "judge_required",
        "final_content_json",
        "blockers",
    }
)

_WEB_TASK_METADATA_DENY_KEYS = frozenset(
    {
        "agent_execution_envelope",
        "production_service_handler",
        "input_evidence_records",
        "agent_work_orders",
        "evidence_judgements",
        "declared_claim_objects",
        "channel_verdicts",
        "web_assessment_candidate",
        "observation_feedback",
    }
)


def _bounded_agent_runtime_task_for_web(task: Any) -> Any:
    """Project one task to the fields the interactive Web read model renders.

    Task metadata also stores opaque execution envelopes, raw tool evidence and
    worker replay buffers. Those are authoritative diagnostics, but sending
    them on every Cockpit/Task Center poll duplicated the same megabytes across
    root, focus and child tasks. ``include_snapshot`` remains the explicit
    diagnostic path for the complete record.
    """

    metadata = getattr(task, "metadata", None)
    if not isinstance(metadata, dict) or not metadata:
        return task
    trimmed = {
        key: value
        for key, value in metadata.items()
        if (
            not str(key).startswith(_WORKER_RESUME_METADATA_PREFIXES)
            and str(key) not in _WEB_TASK_METADATA_DENY_KEYS
            and (
                str(key) in _WEB_TASK_METADATA_KEYS or _small_web_metadata_value(value)
            )
        )
    }
    if len(trimmed) == len(metadata):
        return task
    return task.model_copy(update={"metadata": trimmed})


def _small_web_metadata_value(value: Any) -> bool:
    if value is None or isinstance(value, (bool, int, float)):
        return True
    if isinstance(value, str):
        return len(value) <= 4000
    try:
        encoded = json.dumps(
            value, ensure_ascii=False, default=str, separators=(",", ":")
        )
    except (TypeError, ValueError):
        return False
    return len(encoded) <= 4096


# Product list routes fan out over engagements (build one summary/projection per
# engagement).  Each worker immediately needs a PostgreSQL connection, so a
# *per-request* ``ThreadPoolExecutor(max_workers=8)`` let one request claim eight
# connections at once and bypass the AnyIO thread bound entirely -- a burst from
# a dozen open console tabs then exhausted the pool and produced
# "QueuePool limit ... reached" 500s.  One shared, small pool keeps the total
# fan-out concurrency (and therefore peak connection demand) bounded no matter
# how many list requests arrive together.
_ENGAGEMENT_FANOUT_POOL_LIMIT = 3

_engagement_fanout_pool = ThreadPoolExecutor(
    max_workers=_ENGAGEMENT_FANOUT_POOL_LIMIT,
    thread_name_prefix="netsec-fanout",
)


def engagement_fanout_map(call: Any, records: Any) -> tuple[Any, ...]:
    """Map one per-engagement builder over records on the shared fan-out pool."""

    records = tuple(records)
    if len(records) <= 1:
        return tuple(call(record) for record in records)
    return tuple(_engagement_fanout_pool.map(call, records))


#: Platform phases mapped onto the obligation graph's five roles.  The roles are
#: the graph's own vocabulary (E1 deleted the legacy-node seam), so the projection
#: reads the same names the spec, the ledger and the handler events use.  A phase
#: the table has never heard of projects onto the graph's entrypoint, which
#: re-derives its own work from the ledger.


def _engagement_summary(
    record: EngagementRecord,
    *,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    model_provider: ModelProviderStatus | None,
    events: tuple[AgentEvent, ...] = (),
    evidence_events: tuple[AgentEvent, ...] = (),
    usage_ledger: tuple[ModelUsageRecord, ...] = (),
    lifecycle_events: tuple[AgentEvent, ...] | None = None,
    worker_pool: Any = None,
    tool_call_count: int | None = None,
) -> EngagementSummary:
    flow_state = _build_flow_state(
        record.engagement_id,
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        model_provider=model_provider,
        events=events,
        evidence_events=evidence_events,
        usage_ledger=usage_ledger,
    )
    renamed_title = ""
    for event in reversed(events):
        if event.event_type == "engagement.renamed":
            payload = event.payload if isinstance(event.payload, dict) else {}
            renamed_title = str(payload.get("title") or "").strip()
            if renamed_title:
                break
    scope_snapshot = record.scope_snapshot
    if renamed_title:
        try:
            scope_snapshot = record.scope_snapshot.model_copy(
                update={"title": renamed_title}
            )
        except Exception:  # noqa: BLE001 - display-only fallback
            scope_snapshot = record.scope_snapshot
    metrics = flow_state.metrics
    if tool_call_count is not None:
        metrics = {**metrics, "tool_call_count": int(tool_call_count)}
    return EngagementSummary(
        engagement_id=record.engagement_id,
        scope_snapshot=scope_snapshot,
        created_at=record.created_at,
        current_phase=flow_state.current_phase,
        ready_for_handoff=flow_state.ready_for_handoff,
        metrics=metrics,
        demo_mode=record.demo_mode,
        # The project-level decision, derived from the events this summary already reads:
        # the console shows "cancelled" and swaps its button to restore on this, and a
        # project-level state must not be inferred from whether its conversations happen to
        # be cancelled.
        #
        # It is read from the project's own decision events, not from the general recent
        # window: the window exists to bound the cost of the flow state, and a busy project
        # can push a decision out of it, which would show a cancelled project as live again
        # while the server still refuses to resume it.
        cancelled=engagement_cancelled(
            events if lifecycle_events is None else lifecycle_events
        ),
        worker_pool=worker_pool,
    )


def _engagement_worker_pool_switch(
    record: EngagementRecord, *, active_store: ControlPlaneStore
) -> Any:
    """The pool switch for one engagement, from the latest policy event only.

    One indexed query and no runtime snapshot: the daemon polls every project and needs the
    ``enabled``/``paused`` pair, not the runner/job/task projection that
    ``_runtime_worker_pool_status`` builds to answer the same yes/no question.  The default
    matches that projection: no policy event means a production engagement runs and a demo
    engagement stays off.
    """

    try:
        latest = active_store.list_recent_events(
            record.engagement_id,
            limit=1,
            event_type_prefix="agent_runtime.worker_pool_configured",
        )
    except Exception:  # noqa: BLE001 - an unreadable switch is reported as unknown.
        return None
    if not latest:
        return WorkerPoolSwitch(
            enabled=not bool(record.demo_mode), paused=bool(record.demo_mode)
        )
    payload = latest[-1].payload if isinstance(latest[-1].payload, dict) else {}
    policy = payload.get("policy")
    if not isinstance(policy, dict):
        return None
    return WorkerPoolSwitch(
        enabled=bool(policy.get("enabled", True)),
        paused=bool(policy.get("paused", False)),
    )


def _quota_state_response(
    store: ControlPlaneStore, engagement_id: str
) -> QuotaStateResponse:
    record = store.get_engagement(engagement_id)
    events = store.list_events(engagement_id)
    quota_events = tuple(
        event for event in events if event.event_type == "quotas.adjusted"
    )
    decisions = tuple(
        decision
        for decision in store.list_approvals(engagement_id)
        if decision.decision_type == ApprovalDecisionType.ADJUST_QUOTA
    )
    latest_event = quota_events[-1] if quota_events else None
    latest_decision = decisions[-1] if decisions else None
    if latest_event is not None:
        decision_id = str(latest_event.payload.get("decision_id") or "")
        latest_decision = next(
            (decision for decision in decisions if decision.decision_id == decision_id),
            latest_decision,
        )
    return QuotaStateResponse(
        engagement_id=engagement_id,
        baseline_quotas=record.scope_snapshot.quotas,
        active_quotas=_active_quotas_from_events(record.scope_snapshot.quotas, events),
        adjustment_count=len(quota_events),
        latest_decision=latest_decision,
        latest_event=latest_event,
    )


LIST_PROJECTION_SLOW_SECONDS = 2.0

_slow_projection_logger = logging.getLogger("netsec.control_plane.slow")


def time_list_projection(stage: str, started_at: float, *, detail: str = "") -> float:
    """P4: name the slow stage instead of leaving an unexplained 20s poll.

    The Web console polls the list routes every few seconds; two samples during
    the 2026-09-13 run showed ``/engagements`` taking >20s and >25s with no
    stage attribution.  Every projection now reports its own elapsed time when
    it crosses the threshold, so the next occurrence is a located fact.
    """

    elapsed = time.monotonic() - started_at
    if elapsed >= LIST_PROJECTION_SLOW_SECONDS:
        _slow_projection_logger.warning(
            "slow list projection stage=%s seconds=%.2f %s",
            stage,
            elapsed,
            detail,
        )
    return elapsed


def bootstrap_host_session(
    *,
    store: Any,
    engagement_id: str,
    host_run: Any,
    actor_id: str,
    session_store: Any,
) -> str:
    """Bootstrap a reusable browser session from selected lab credentials.

    The Agent's HTTP, scanner, and browser adapters consume the durable browser
    session store.  A private cookie-jar file would be invisible to them, so the
    bootstrap must use the same login service that records successful sessions
    there.
    """

    from .web_login_service import run_form_login

    target = getattr(getattr(host_run, "handoff", None), "target", None)
    base_url = str(getattr(target, "url", "") or "")
    if not base_url:
        host = str(getattr(target, "host", "") or getattr(target, "ip", "") or "")
        port = getattr(target, "port", None)
        service = str(getattr(target, "service", "") or "").lower()
        scheme = "https" if "https" in service else "http"
        if host and port:
            base_url = f"{scheme}://{host}:{int(port)}"
    if not base_url:
        return ""
    credentials = [
        {
            "username": username,
            "password": password,
            "why": "credential from the operator-selected lab profile",
        }
        for username, password in _lab_default_credentials(
            _host_lab_profile_ref(host_run)
        )
    ]
    if not credentials:
        return ""
    try:
        reading = run_form_login(
            store=store,
            engagement_id=engagement_id,
            target=base_url,
            credentials=credentials,
            actor_id=actor_id,
            reason="bootstrap host session from selected lab profile",
            session_store=session_store,
        )
    except Exception:  # noqa: BLE001 - best-effort session bootstrap
        return ""
    if str(reading.get("outcome") or "") != "established":
        return ""
    session_id = str(reading.get("session_id") or "")
    if not session_id:
        return ""
    emit_control_plane_event(
        store,
        engagement_id,
        event_type="agent_runtime.session_bootstrapped",
        actor=actor_id,
        run_id=str(getattr(host_run, "run_id", "") or ""),
        payload={
            "session_id": session_id,
            "base_url": base_url,
            "source": "lab_default_credentials",
        },
    )
    return session_id


def _work_order_channel_class(order: Mapping[str, Any]) -> str:
    """Use the class the work order declared, not its free-form category label."""

    declared = order.get("class") or order.get("claim_class")
    if declared:
        return class_alias(declared)
    category = normalize_class_token(
        order.get("category") or order.get("vulnerability_class") or ""
    )
    if category:
        return class_alias(category)
    declared_type = normalize_class_token(order.get("channel_type") or "")
    return declared_type if is_vulnerability_class(declared_type) else "unclassified"


def _channel_identity(
    *,
    url: str,
    method: str = "",
    param: str = "",
    location: str = "",
    category: str = "",
) -> str:
    """The channel's own identity: its obligation (one unit x one class).

    A channel used to be registered under whatever name its producer chose -- the
    model's ``candidate_id`` when it had one, otherwise a positional
    ``work_order:`` id keyed by list position.  Neither is derived from what the channel *is*, so one
    unit x class could be written under several names, and comparing two runs
    (or two lanes of one run) meant comparing names that were never the same
    thing.  This derives the identity from the facts instead, in the one place
    that owns identity.  The name a producer chose stays a label.
    """

    from .obligations import channel_key, obligation_id

    if not str(url or "").strip():
        return ""
    return obligation_id(
        channel_key(
            url=url,
            method=method,
            param=param,
            location=location,
            category=category,
        )
    )


_PROOF_LANE_CONTEXT_ONLY_CATEGORIES = frozenset(
    {
        "technology",
        "waf",
        "cdn",
        "service",
        "port",
        "tls",
        "headers",
        "asset",
        "url",
        "version",
        "version_disclosure",
        "info",
        "unknown",
        "unclassified",
        "login_interface",
        "admin_interface",
        "api_endpoint",
        "other",
    }
)

_TERMINAL_INACTIVE_CANDIDATE_STATUSES = frozenset(
    {
        "refuted",
        "rejected",
        "not_confirmed",
        "downgraded",
        "downgrade",
        "evidence_only",
        "closed",
    }
)


def _is_proof_lane_context_only(value: Any) -> bool:
    return normalize_class_token(value) in _PROOF_LANE_CONTEXT_ONLY_CATEGORIES


def _subagent_session_context(stage_state: Any) -> dict[str, Any]:
    """Describe an existing target session without leaking cookie bytes."""

    credential_refs = tuple(
        str(item)
        for item in (getattr(stage_state, "credential_accepted_refs", ()) or ())
        if str(item).strip()
    )
    authenticated_refs = tuple(
        str(item)
        for item in (getattr(stage_state, "authenticated_surface_refs", ()) or ())
        if str(item).strip()
    )
    if not credential_refs and not authenticated_refs:
        return {}
    return {
        "credential_accepted_refs": credential_refs,
        "authenticated_surface_refs": authenticated_refs,
        "policy": (
            "A recorded authenticated session exists. Use curl_http_probe, "
            "sqlmap_safe_probe, or browser_verify for target requests; the runtime "
            "attaches the newest recorded browser session automatically. Do not "
            "reconstruct login/cookies with resource_read or kali_bash_exec."
        ),
    }


def _observed_path_module(low_path: str) -> tuple[str, str] | None:
    """Classify an observed path or module name into ``(category, module_hint)``.

    **Deliberately returns ``None``.**  This used to map path words
    ("sqli", "upload", "dom-xss", ...) onto classes; the P4 gate measured that
    switching that table off changed *no* coverage figure (inputs, units, per
    class results, derived channels, probe candidates), i.e. it only ever
    labelled things -- and labelling from a name is exactly what the design
    forbids (review 03 §4.2, review 09 P1/P4).  Callers already fall back to an
    ``unclassified`` candidate, so behaviour is unchanged while the name-based
    layer is gone.
    """

    return None

    return ""


def _evidence_refs_from_payload(
    payload: dict[str, Any],
) -> tuple[EvidenceReference, ...]:
    values: list[Any] = []
    for key in (
        "evidence_refs",
        "evidence",
        "refs",
        "observation_evidence_refs",
        "observation_evidence",
    ):
        raw = payload.get(key)
        if isinstance(raw, (list, tuple)):
            values.extend(raw)
    refs: list[EvidenceReference] = []
    for value in values:
        if not isinstance(value, dict):
            continue
        try:
            refs.append(EvidenceReference.model_validate(value))
        except Exception:
            continue
    return tuple(refs)


def _skill_names_from_skill_load_calls(
    events: tuple[AgentEvent, ...],
    run_id: str,
) -> list[str]:
    """Skill names the agent actually loaded through the ``skill_load`` tool.

    The "loaded skills" projection never looked at the recorded tool calls, so a
    run that loaded its skills through the tool reported zero loaded skills while
    the tool-call telemetry showed two.
    """

    names: list[str] = []
    for event in events:
        if event.run_id not in {None, "", run_id}:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        calls = payload.get("tool_calls")
        if not isinstance(calls, (list, tuple)):
            continue
        for call in calls:
            if not isinstance(call, dict):
                continue
            function = (
                call.get("function") if isinstance(call.get("function"), dict) else {}
            )
            tool_name = str(function.get("name") or call.get("tool_id") or "").strip()
            if tool_name != "skill_load":
                continue
            arguments = function.get("arguments") if function else call.get("arguments")
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except Exception:  # noqa: BLE001 - a malformed call yields no name
                    arguments = {}
            if not isinstance(arguments, dict):
                continue
            for key in ("name", "skill_name", "skill", "skill_ref"):
                value = str(arguments.get(key) or "").strip()
                if value:
                    names.append(value)
                    break
    return names


def _json_object_slice(text: str) -> str:
    first = text.find("{")
    last = text.rfind("}")
    if first >= 0 and last > first:
        return text[first : last + 1]
    return ""


def _append_web_existence_refs_from_tool_record(
    record: dict[str, Any],
    event_id: str,
    refs: list[str],
) -> None:
    # Anchor the derived ref on the *evidence id* the envelope minted, not on
    # the event id: the evidence id is what carries artifact_uri + sha256 +
    # target_binding, so a later citation (judge/report) can resolve it back to
    # the raw output.  r21 showed the cost of the old anchor: the judge cited
    # ``web_access:<evidence_id>:…`` while the platform's own derivation emitted
    # ``web_access:<event_id>:…`` and nothing could be resolved.
    anchor = _record_evidence_anchor(record) or event_id
    tool_id = str(record.get("tool_id") or "")
    if tool_id not in {
        "curl_http_probe",
        "httpx",
        "httpx_probe",
        "ffuf_content_discovery",
    }:
        return
    summary = str(record.get("summary") or "")
    if not summary:
        return
    if tool_id == "ffuf_content_discovery":
        # ffuf emits one "[Status: NNN]" entry per discovered module. Keep each
        # module a distinct ref so dedupe does not collapse them.
        for name, code in re.findall(
            r"([A-Za-z0-9_./-]+)\s*\[Status:\s*(\d{3})", summary
        ):
            if code not in {"404", "410"}:
                refs.append(f"web_existence:{anchor}:{tool_id}:{name}:{code}")
    else:
        # curl/httpx: "HTTP/1.1 302 Found" (or "HTTP/2 200").
        statuses = re.findall(r"HTTP/\d(?:\.\d)?\s+(\d{3})", summary)
        for code in statuses:
            if code not in {"404", "410"}:
                refs.append(f"web_existence:{anchor}:{tool_id}:{code}")


def _record_evidence_anchor(record: dict[str, Any]) -> str:
    """The evidence id a tool record already carries ("" when it carries none).

    Envelopes put it in ``evidence_refs[].evidence_id``; compact records may use
    ``evidence_ref_ids``.  Only a real evidence id is accepted, so a ref can
    always be resolved back to an artifact.
    """

    for ref in record.get("evidence_refs") or ():
        if isinstance(ref, dict):
            token = str(ref.get("evidence_id") or "").strip()
            if token.startswith(("ev_", "ev_tool_", "toolenv_", "evidence_")):
                return token
    for raw in record.get("evidence_ref_ids") or ():
        token = str(raw or "").strip()
        if token.startswith(("ev_", "ev_tool_", "toolenv_", "evidence_")):
            return token
    return ""


def _derive_web_existence_refs_from_tool_evidence(
    events: tuple[AgentEvent, ...],
    run_id: str,
) -> tuple[str, ...]:
    """Deterministically derive web_existence_refs from bounded HTTP tool evidence.

    The web_existence_validation contract requires a web_existence_ref even for
    302/401/403 (the channel exists behind an authentication wall). The model
    does not always emit that structured field, so fall back to the tool
    evidence itself: any bounded HTTP probe that received an application answer
    (2xx/3xx/401/403) proves the URL/channel exists. A 404/410 alone is negative
    evidence and must not produce an existence ref.

    Evidence is read from both the transient ``tool_call_completed`` events and
    the persistent ``tool_result_envelopes`` carried by tool-loop/worker-report
    events. Reading only ``tool_call_completed`` made the fallback fire on the
    repair retry but not the first state projection (the envelope had not been
    replayed yet), causing web_existence_refs to flap between 0 and >100.
    """
    refs: list[str] = []
    allowed_run_ids = {None, "", run_id}
    for event in events:
        if event.run_id not in allowed_run_ids:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.tool_call_completed":
            _append_web_existence_refs_from_tool_record(payload, event.event_id, refs)
        for raw in payload.get("tool_result_envelopes") or ():
            if isinstance(raw, dict):
                _append_web_existence_refs_from_tool_record(raw, event.event_id, refs)
        metadata = (
            payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        )
        for raw in metadata.get("tool_result_envelopes") or ():
            if isinstance(raw, dict):
                _append_web_existence_refs_from_tool_record(raw, event.event_id, refs)
    return _dedupe_preserve_order(refs)


def _append_web_access_refs_from_tool_record(
    record: dict[str, Any],
    event_id: str,
    refs: list[str],
) -> None:
    """Classify one bounded HTTP probe as a generic access decision.

    Access differs from existence.  A bare unauthenticated 2xx/3xx/401/403 only
    proves that a URL exists; treating it as access proof skips the session,
    authorization and injection work owned by ``web_access_validation``.
    Generic HTTP probes therefore count only when they carry an established
    browser/cookie session.  Specialist validation tools may also produce an
    access ref when they complete, because their result is the validation turn
    itself.  The model can always emit an explicit access ref for evidence the
    platform cannot classify safely.
    """
    # Same anchor rule as existence: prefer the evidence id the envelope minted
    # (it carries artifact + hash + target binding) over the event id.
    anchor = _record_evidence_anchor(record) or event_id
    tool_id = str(record.get("tool_id") or "")
    generic_http_tools = {
        "curl_http_probe",
        "httpx",
        "httpx_probe",
        "ffuf_content_discovery",
    }
    specialist_access_tools = {
        "browser_verify",
        "dalfox_xss_scan",
        "sqlmap_safe_probe",
        "zap_active_scan",
    }
    if tool_id not in generic_http_tools and tool_id not in specialist_access_tools:
        return
    summary = str(record.get("summary") or "")
    if not summary:
        return
    if tool_id in specialist_access_tools:
        status = str(record.get("status") or "").strip().lower()
        if status in {"success", "completed", "ok"}:
            refs.append(f"web_access:{anchor}:{tool_id}:success")
        return
    request_arguments = (
        record.get("request_arguments")
        if isinstance(record.get("request_arguments"), dict)
        else {}
    )
    session_bound = any(
        str(request_arguments.get(key) or "").strip()
        for key in (
            "browser_session_id",
            "cookie_header",
            "cookie_jar_path",
            "load_cookie_jar_path",
        )
    )
    if not session_bound:
        return
    if tool_id == "ffuf_content_discovery":
        for name, code in re.findall(
            r"([A-Za-z0-9_./-]+)\s*\[Status:\s*(\d{3})", summary
        ):
            if code not in {"404", "410"} and not code.startswith("5"):
                refs.append(f"web_access:{anchor}:{tool_id}:{name}:{code}")
    else:
        statuses = re.findall(r"HTTP/\d(?:\.\d)?\s+(\d{3})", summary)
        for code in statuses:
            if code not in {"404", "410"} and not code.startswith("5"):
                refs.append(f"web_access:{anchor}:{tool_id}:{code}")


def _derive_web_access_refs_from_tool_evidence(
    events: tuple[AgentEvent, ...],
    run_id: str,
) -> tuple[str, ...]:
    """Deterministically derive web_access_refs from bounded HTTP tool evidence.

    The fallback only recognizes evidence that already crossed the existence
    boundary: a generic HTTP request with a recorded session, or a specialist
    validation tool completing its turn.  Bare reachability is never promoted
    to access proof.
    """
    refs: list[str] = []
    allowed_run_ids = {None, "", run_id}
    for event in events:
        if event.run_id not in allowed_run_ids:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.tool_call_completed":
            _append_web_access_refs_from_tool_record(payload, event.event_id, refs)
        for raw in payload.get("tool_result_envelopes") or ():
            if isinstance(raw, dict):
                _append_web_access_refs_from_tool_record(raw, event.event_id, refs)
        metadata = (
            payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        )
        for raw in metadata.get("tool_result_envelopes") or ():
            if isinstance(raw, dict):
                _append_web_access_refs_from_tool_record(raw, event.event_id, refs)
    return _dedupe_preserve_order(refs)


def _sync_host_runs_with_pool_state(
    engagement_id: str,
    *,
    paused: bool,
    actor_id: str,
    active_store: Any,
) -> None:
    """Keep Host run status aligned with the worker pool pause/resume state.

    Pausing the worker pool must project running Host runs as ``paused`` (a
    resumable state) instead of leaving them ``running``; resuming the pool
    returns paused runs to ``running``. This is separate from cancel, which is
    terminal and irreversible.
    """
    paused_status = "paused"
    running_statuses = {"running", "queued"}
    for record in active_store.list_host_runs(engagement_id):
        status = str(getattr(record, "status", "") or "")
        if not paused and status == paused_status:
            pause_event = next(
                (
                    event
                    for event in reversed(active_store.list_events(engagement_id))
                    if event.event_type == "host_run.paused"
                    and event.run_id == record.run_id
                    and isinstance(event.payload, dict)
                ),
                None,
            )
            previous_status = str(
                (pause_event.payload.get("previous_status") if pause_event else None)
                or ""
            )
            resumed_status = (
                HostRunStatus(previous_status)
                if previous_status in {"running", "queued", "prepared"}
                else (
                    HostRunStatus.RUNNING
                    if record.execution_requested
                    else HostRunStatus.PREPARED
                )
            )
            updated = record.model_copy(
                update={
                    "status": resumed_status,
                    "last_message": f"Host Mission resumed: {actor_id} resumed worker pool",
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            active_store.update_host_run(
                updated,
                actor=actor_id,
                event_type="host_run.resumed",
                payload={"reason": "worker pool resumed", "previous_status": status},
            )
        elif paused and status in running_statuses:
            updated = record.model_copy(
                update={
                    "status": HostRunStatus.PAUSED,
                    "last_message": f"Host Mission paused: {actor_id} paused worker pool",
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            active_store.update_host_run(
                updated,
                actor=actor_id,
                event_type="host_run.paused",
                payload={"reason": "worker pool paused", "previous_status": status},
            )


_ACCEPTED_EVIDENCE_JUDGEMENT_STATUSES = {
    "accepted",
    "supported",
    "valid",
    "completed",
    "verified",
    "proven",
}


def _accepted_evidence_ids_from_judgements(
    judgements: tuple[dict[str, Any], ...],
    *,
    observation_candidate_ids: frozenset[str] = frozenset(),
) -> tuple[str, ...]:
    refs: list[str] = []
    for judgement in judgements:
        if not isinstance(judgement, dict):
            continue
        status = (
            str(judgement.get("status") or judgement.get("decision") or "")
            .strip()
            .lower()
        )
        if status not in _ACCEPTED_EVIDENCE_JUDGEMENT_STATUSES:
            continue
        ref_id = _evidence_judgement_ref(judgement)
        if not ref_id:
            continue
        information_source = (
            str(judgement.get("information_source") or "").strip().lower()
        )
        if information_source == "knowledge":
            continue
        if information_source == "observation" or (
            not information_source and ref_id in observation_candidate_ids
        ):
            refs.append(ref_id)
    return _dedupe_preserve_order(refs)


def _normalize_evidence_judgements(
    judgements: tuple[dict[str, Any], ...],
    *,
    candidate_ids: frozenset[str],
) -> tuple[dict[str, Any], ...]:
    """Make Evidence Judge output truthful before it reaches the event ledger.

    The LLM is allowed to propose a judgement, but it is not authoritative
    about whether an EvidenceReference exists.  Accepted observation claims
    must cite an exact target-bound reference returned by the Tool Runtime.
    Unknown ids are retained for diagnosis and downgraded to
    ``needs_evidence`` so the UI cannot render a false accepted L3/L4/L5
    result while the evidence count is zero.
    """

    accepted = _ACCEPTED_EVIDENCE_JUDGEMENT_STATUSES
    normalized: list[dict[str, Any]] = []
    for raw in judgements:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        status = str(item.get("status") or item.get("decision") or "").strip().lower()
        ref_id = _evidence_judgement_ref(item)
        source = str(item.get("information_source") or "").strip().lower()
        if status in accepted and (
            source == "knowledge" or not ref_id or ref_id not in candidate_ids
        ):
            item["status"] = "needs_evidence"
            item["information_source"] = source or "observation"
            reason = str(item.get("reason") or item.get("summary") or "").strip()
            item["reason"] = (
                (f"{reason} " if reason else "")
                + "Evidence Judge acceptance requires an exact target-bound EvidenceReference produced by the Tool Runtime."
            )
        normalized.append(item)
    return tuple(normalized)


def _dedupe_evidence_judgements(
    judgements: Iterable[dict[str, Any]],
) -> tuple[dict[str, Any], ...]:
    seen: set[str] = set()
    result: list[dict[str, Any]] = []
    for judgement in judgements:
        if not isinstance(judgement, dict):
            continue
        key = json.dumps(judgement, ensure_ascii=False, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        result.append(dict(judgement))
    return tuple(result)


#: Nodes that declare ``evidence_judge_feedback`` as a reasoning pattern
#: (``agent_execution.py`` node table).  Only they are told about refusals: the
#: other nodes have nothing to repair, and every extra line is volatile prompt.
JUDGE_FEEDBACK_GUIDANCE_NODES = frozenset(
    {"command_primitive_verification", "l4_control_validation", "l5_impact_validation"}
)
#: At most this many refused channels are spelled out (the rest stay in the ledger).
JUDGE_FEEDBACK_GUIDANCE_LIMIT = 5
#: Statuses that mean "the judge refused this channel" rather than "it accepted it".
_JUDGE_REFUSED_STATUSES = frozenset(
    {
        "needs_evidence",
        "insufficient",
        "missing_evidence",
        "candidate_only",
        "downgraded",
        "downgrade",
        "demoted",
        "rejected",
        "invalid",
        "unbound",
        "stale",
        "superseded",
    }
)


#: What the model has to write, per reason a judging row was refused for.
#:
#: The codes are the platform's own (the ledger's ``MISSING_VOCABULARY``, the replay's
#: outcomes, the self-review codes) -- this table adds the *instruction*, not a new
#: vocabulary.  A refusal used to reach the model as a level-only token
#: (``host_evidence_needs_evidence``), which says something is wrong and nothing about
# what to write: r22 left 8 rows refused for a missing counterexample and 5 for an
# unstated class with no instruction attached to either.
_JUDGE_MISSING_REPAIRS: dict[str, str] = {
    "counterexample": (
        "state the counterexample that would have appeared if the class were present and say "
        "that it did not, then re-issue the row"
    ),
    "class_unstated": "name the class this row judges -- a verdict without one is not a verdict",
    "reason_unstated": "give the one sentence that grounds the verdict in the evidence you opened",
    "self_review_missing": (
        "add self_review.counter_hypothesis: what else could explain exactly these bytes, and "
        "whether you ruled it out"
    ),
    "counter_hypothesis_unresolved": "go get the observation that rules the alternative out, or leave the row unresolved",
    "insufficient_evidence_shape": (
        "name the evidence shape the verdict rests on (readback / differential / callback / "
        "cross_identity / browser_execution / state_change_readback)"
    ),
    "evidence_shape_unstated": "name the evidence shape the verdict rests on",
    "evidence_shape_unrecognized": (
        "use one of the platform's shapes, or an other:<mechanism> name that says what carries the verdict"
    ),
    "sensitivity_rationale": "for an exposure or access claim, say why this content is not meant to be public",
    "target_bound_ref": "cite evidence bound to this target (its own unit or URL), not to another host",
    "baseline_pair": "record the negative baseline next to the hit so the difference is the evidence",
    "authenticated_variant": "get the authenticated variant of this request -- the wall is the gate answering, not the unit",
    "raw_artifact": "point the verdict at the recorded artifact (the raw output), not at a summary",
    "record_missing": (
        "cite the evidence id or artifact uri exactly as the platform recorded it, and open it "
        "with resource_read in this task first"
    ),
    "record_hash_missing": "cite the evidence id whose artifact the platform hashed, not a derived reference",
    "record_integrity_failed": "the artifact changed since it was recorded: re-run the probe and judge the fresh artifact",
    "artifact_not_read": "open the evidence with resource_read in this task before citing it",
    "platform_judgement": "decide this row yourself -- the platform will not author a verdict for you",
}


def _judge_missing_reasons(missing: str) -> tuple[str, ...]:
    """The reason codes inside a decision's ``missing`` text, in the order given.

    The decision reader joins a row's ``missing`` into one line, so the codes arrive as
    ``"counterexample; class_unstated"``.  Only codes the platform itself defines count:
    free prose about what is missing stays prose, and is never turned into a token.
    """

    from .evidence_replay import (  # noqa: PLC0415 - kept local: reader used by two callers
        ARTIFACT_NOT_READ,
        RECORD_HASH_MISSING,
        RECORD_INTEGRITY_FAILED,
        RECORD_MISSING,
    )
    from . import judgement_ledger as _ledger  # noqa: PLC0415
    from .judgement_self_review import (  # noqa: PLC0415
        COUNTER_HYPOTHESIS_UNRESOLVED,
        SELF_REVIEW_MISSING,
    )

    # Every ``MISSING_*`` the ledger defines counts, not only the tuple it publishes as the
    # evidence-standard vocabulary: ``class_unstated`` / ``reason_unstated`` /
    # ``platform_judgement`` are countable gaps that were added after that tuple and are
    # exactly the ones r22 needed instructions for.
    known = {
        value
        for name, value in vars(_ledger).items()
        if name.startswith("MISSING_") and isinstance(value, str)
    }
    known |= {
        SELF_REVIEW_MISSING,
        COUNTER_HYPOTHESIS_UNRESOLVED,
        RECORD_MISSING,
        RECORD_HASH_MISSING,
        RECORD_INTEGRITY_FAILED,
        ARTIFACT_NOT_READ,
    }
    parts = [part.strip() for part in str(missing or "").split(";")]
    return tuple(dict.fromkeys(part for part in parts if part and part in known))


#: Recorded turns a run's own history is read from.  One source: the same events the console,
#: the workspace projection and the replay readers use.


def _warmup_context_caches(
    *,
    skill_registry: Any,
    tools_path: str,
    mcp_servers_path: str,
) -> None:
    """Warm skills/tool-catalog caches in the background so the first claim
    does not pay the cold assembly cost (G10)."""

    try:
        skill_registry.list_skills(statuses=(SkillStatus.APPROVED,))
        skill_registry.library_total()
        build_agent_tool_catalog(
            agent_role="supervisor",
            current_phase="web_surface_assessment",
            tools_path=tools_path,
            mcp_servers_path=mcp_servers_path,
            include_hidden=False,
            include_unregistered=True,
            required_tool_ids=_required_tool_ids(
                "supervisor", "web_surface_assessment"
            ),
        )
    except Exception:  # noqa: BLE001 - warmup must never block startup.
        pass


def _host_target_label(host_run: HostRunRecord) -> str:
    target = host_run.handoff.target
    # A URL already carries its host, port and path.  Appending the structured
    # port/service fields to it produced labels such as
    # ``http://host:9100/:9100/http``; those labels then leaked into prompts and
    # made target parsing unnecessarily brittle.
    if target.url:
        return target.url
    base = target.host or target.ip or target.asset_id
    if target.port:
        base = f"{base}:{target.port}"
    if target.service:
        base = f"{base}/{target.service}"
    return base


_HOST_STAGE_TARGET_RUNTIME_NODES = frozenset(
    {
        # Context assembly is part of the Host Agent execution contract.  It
        # may only become claimable after the user approves the isolated Host
        # Mission start gate; otherwise the UI says "not started" while the
        # Worker has already begun the Host proof-loop.
        "host_context_bootstrap",
        "web_attack_channel_review",
        "web_existence_validation",
        "web_access_validation",
        "l1_service_recheck",
        "l2_hypothesis_generation",
        "l3_safe_validation",
        "poc_strategy_selection",
        "host_high_risk_gate",
        "command_primitive_verification",
        "l4_control_validation",
        "l5_impact_validation",
    }
)


def _safe_float(value: Any, *, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


_REPORT_CONFIG_PATH = Path("runtime/config/report-config.json")

_VULN_CLASS_KEYWORDS = {
    "sql": "SQL注入",
    "sqli": "SQL注入",
    "xss": "XSS",
    "command": "命令注入",
    "cmd": "命令注入",
    "lfi": "LFI",
    "upload": "文件上传",
    "csrf": "CSRF",
    "credential": "默认凭据",
    "creds": "默认凭据",
    "config": "配置泄露",
    "phpinfo": "phpinfo 泄露",
    "login": "登录/会话",
    "session": "登录/会话",
    "plaintext": "明文传输",
    "header": "安全头缺失",
    "banner": "版本披露",
}


def _load_report_language() -> str:
    """Configured report generation language (zh-CN default, en-US option)."""
    try:
        raw = _REPORT_CONFIG_PATH.read_text(encoding="utf-8")
        data = json.loads(raw)
        language = str(data.get("language") or "zh-CN")
        return language if language in {"zh-CN", "en-US"} else "zh-CN"
    except Exception:  # noqa: BLE001 - default on missing/unreadable config
        return "zh-CN"


def _save_report_language(language: str) -> None:
    if language not in {"zh-CN", "en-US"}:
        raise ValueError("report language must be zh-CN or en-US")
    _REPORT_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    _REPORT_CONFIG_PATH.write_text(
        json.dumps({"language": language}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


_MODULE_PROFILE_PATH = Path("configs/lab-module-profiles.yaml")


def _host_lab_profile_ref(host_run: HostRunRecord) -> str:
    """Return the per-project lab-module-profile path selected at task creation."""
    try:
        scope = getattr(getattr(host_run, "handoff", None), "scope_snapshot", None)
        return str(getattr(scope, "lab_profile_ref", "") or "").strip()
    except Exception:  # noqa: BLE001 - best-effort
        return ""


def _load_module_index_profile(profile_path: str = "") -> dict[str, tuple[str, str]]:
    """Load a per-project lab module-index profile (data, not code).

    Empty ``profile_path`` means "no lab profile selected": the module-index
    expansion is skipped and the model relies on the operator's free-text
    instruction and its own discovery.  This mirrors Strix's optional
    instruction file instead of a process-wide default.
    """
    if not profile_path:
        return {}
    try:
        import yaml  # noqa: PLC0415 - local import keeps startup light

        raw = Path(profile_path).read_text(encoding="utf-8")
        data = yaml.safe_load(raw)
        if not isinstance(data, dict) or not bool(data.get("enabled", True)):
            return {}
        entries = data.get("entries") or ()
        out: dict[str, tuple[str, str]] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            category = str(entry.get("category") or "").strip()
            if not name or not category:
                continue
            out[name] = (
                category,
                str(entry.get("module_hint") or name).strip() or category,
            )
        return out
    except Exception:  # noqa: BLE001 - a missing/bad per-project profile means "no profile"
        return {}


def _lab_default_credentials(profile_path: str = "") -> list[tuple[str, str]]:
    """Lab default credentials from a selected per-project profile (data)."""
    if not profile_path:
        return []
    try:
        import yaml  # noqa: PLC0415

        raw = Path(profile_path).read_text(encoding="utf-8")
        data = yaml.safe_load(raw)
        rows = data.get("default_credentials") or ()
        out: list[tuple[str, str]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            user = str(row.get("username") or "")
            pwd = str(row.get("password") or "")
            if user and pwd:
                out.append((user, pwd))
        return out
    except Exception:  # noqa: BLE001 - default empty
        return []


_INDEX_HREF_RE = re.compile(r'href=["\']([a-z0-9_.-]+)/["\']', re.I)
_URL_IN_COMMAND_RE = re.compile(r'https?://[^\s"\']+', re.I)
_INDEX_ROOT_MIN_CHILDREN = 2


def _downgrade_action_parts(action: str) -> tuple[str, str]:
    """Split a model-declared downgrade repair action into (channel, reason).

    Accepted forms:
      downgrade_to_evidence_only:<channel-id>
      downgrade_to_evidence_only:<channel-id>:reason=<free text>
      skip_l4_control:<channel-id>:reason=<free text>
    A downgrade without an explicit reason is rejected by the control plane so
    the model cannot silently skip L4/L5 for channels it already verified.
    """
    raw = str(action or "").strip()
    lowered = raw.lower()
    channel = ""
    reason = ""
    if (
        lowered.startswith("downgrade_to_evidence_only:")
        or lowered.startswith("skip_l4_control:")
        or lowered.startswith("skip_l5_impact:")
    ):
        rest = raw.split(":", 1)[1]
        if ":reason=" in rest.lower():
            head, reason = rest.split(":reason=", 1)
            channel = head
            reason = reason.strip()
        else:
            channel = rest
    return channel, reason


def _strings_from_any(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value).strip()] if str(value).strip() else []


def _ref_strings(value: Any) -> list[str]:
    """Ref ids from strings or ref objects, without serializing mappings."""

    if value is None:
        return []
    if isinstance(value, str):
        if value.strip().startswith("{"):
            try:
                parsed = ast.literal_eval(value)
            except (ValueError, SyntaxError):
                return []
            if isinstance(parsed, Mapping):
                token = ref_token(parsed)
                return [token] if token else []
            return []
        return [value.strip()] if value.strip() else []
    if isinstance(value, Mapping):
        token = ref_token(value)
        return [token] if token else []
    if isinstance(value, (list, tuple, set)):
        tokens: list[str] = []
        for item in value:
            tokens.extend(_ref_strings(item))
        return tokens
    return []


def _dicts_from_any(value: Any) -> tuple[dict[str, Any], ...]:
    if isinstance(value, dict):
        return (dict(value),)
    if isinstance(value, (list, tuple, set)):
        return tuple(dict(item) for item in value if isinstance(item, dict))
    return ()


def _select_events_after_cursor(
    events: tuple[AgentEvent, ...],
    *,
    after_event_id: str | None,
    limit: int,
) -> tuple[tuple[AgentEvent, ...], bool, bool, bool]:
    cursor = (after_event_id or "").strip()
    start_index = 0
    cursor_found = True
    if cursor:
        matching_index = next(
            (index for index, event in enumerate(events) if event.event_id == cursor),
            None,
        )
        if matching_index is None:
            cursor_found = False
            start_index = max(0, len(events) - limit)
        else:
            start_index = matching_index + 1
    remaining = events[start_index:]
    selected = remaining[:limit]
    has_more = len(remaining) > limit
    truncated = has_more or (bool(cursor) and not cursor_found and start_index > 0)
    return tuple(selected), cursor_found, has_more, truncated


def _sse_frame(event: str, data: dict[str, Any], *, event_id: str | None = None) -> str:
    lines = [f"event: {event}"]
    if event_id:
        lines.append(f"id: {event_id}")
    encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    for line in encoded.splitlines() or ("{}",):
        lines.append(f"data: {line}")
    return "\n".join(lines) + "\n\n"


#: File extensions that must never be mistaken for a top-level domain label
#: (the shape that produced the bogus ``url:http://login.php`` asset node).

#: Tools whose output *is* an HTTP conversation: what they report is an observation, not a guess.


def _runtime_secret_fingerprint(value: str | None) -> str:
    """Compare restart-bound secrets without returning or logging them."""

    secret = str(value or "")
    if not secret:
        return ""
    return hashlib.sha256(secret.encode("utf-8", errors="replace")).hexdigest()


def _require_knowledge_document_service(
    service: KnowledgeDocumentIngestionService | None,
) -> KnowledgeDocumentIngestionService:
    if service is None:
        raise StarletteHTTPException(
            status_code=503,
            detail="SQL-backed Knowledge storage is required for document ingestion and version management.",
        )
    return service


def _project_web_traffic_channel_attempt(
    channel_journal_store: ChannelJournalStore,
    *,
    engagement_id: str,
    channel_id: str,
    label: str,
    target: str,
    attempt_id: str,
    tool_id: str,
    status: str,
    summary: str,
    failure_category: str,
    duration_ms: int,
) -> None:
    """Project one replay/intruder execution into the channel journal."""

    try:
        entry = channel_journal_store.ensure(
            engagement_id,
            channel_id=channel_id,
            kind="web",
            label=label,
            target=target,
        )
        channel_journal_store.append_attempt(
            engagement_id,
            entry.channel_id,
            ChannelAttempt(
                attempt_id=attempt_id,
                turn_index=0,
                tool_id=tool_id,
                status=status,  # type: ignore[arg-type]
                summary=summary[:2000],
                failure_category=failure_category[:160],
                duration_ms=duration_ms,
            ),
        )
    except Exception:
        # Channel journaling is a planning/observability aid; it must never
        # block or fail the web-traffic operation itself.
        pass


def _record_zap_scan_exchange(
    channel_journal_store: ChannelJournalStore,
    http_exchange_store: HttpExchangeStore,
    *,
    engagement_id: str,
    url: str,
    tool_id: str,
    payload: dict[str, Any],
    label: str,
) -> None:
    """Record a ZAP scan start into the exchange history and channel journal."""

    ok = bool(payload.get("ok"))
    scan_id = zap_scan_id(payload)
    exchange = HttpExchange(
        exchange_id=f"http_ex_{uuid4().hex[:16]}",
        engagement_id=engagement_id,
        task_id="",
        worker_kind="zap",
        tool_id=tool_id,
        target=url[:500],
        method="ZAP",
        url=url[:800],
        status="completed" if ok else "error",
        returncode=None,
        summary=f"zap {tool_id} scan_id={scan_id}",
        result_preview=json.dumps(
            {
                key: payload.get(key)
                for key in ("ok", "error", "scanId", "scan_id")
                if key in payload
            }
        )[:1200],
    )
    http_exchange_store.record(exchange)
    _project_web_traffic_channel_attempt(
        channel_journal_store,
        engagement_id=engagement_id,
        channel_id=url.strip().lower(),
        label=label,
        target=url,
        attempt_id=f"attempt_{exchange.exchange_id}",
        tool_id=tool_id,
        status="completed" if ok else "failed",
        summary=f"zap {tool_id} scan_id={scan_id}",
        failure_category="",
        duration_ms=0,
    )


def _skill_name_from_failure_mode(failure_mode: str) -> str:
    """Turn a failure mode into a stable skill name slug."""

    safe = "".join(
        char if char.isalnum() or char in "-_" else "-"
        for char in (failure_mode or "unknown").strip().lower()
    ).strip("-")
    return f"skill-{safe or 'unknown'}"[:120]


_readiness_cache: dict[str, tuple[float, str, ReadinessResponse]] = {}

_readiness_cache_lock = threading.Lock()

_READINESS_CACHE_MAX_AGE_SECONDS = 5.0

_agent_runtime_cache: dict[str, tuple[float, str, AgentRuntimeSnapshot]] = {}

_agent_runtime_cache_lock = threading.Lock()

_live_report_cache: dict[str, tuple[float, str, EngagementReportResponse]] = {}

_AGENT_RUNTIME_CACHE_MAX_AGE_SECONDS = 15.0

_ENGAGEMENTS_LIST_CACHE_MAX_AGE_SECONDS = 10.0

_mission_projection_cache: dict[str, tuple[float, str, Any]] = {}

_mission_projection_cache_lock = threading.Lock()

_MISSION_PROJECTION_CACHE_MAX_AGE_SECONDS = 60.0

#: The control plane's next-step codes for the system-status card.  The console owns the
#: words (``settings-action-codes.ts`` -> the ``settings.action.*`` copy in both locales);
#: this module owns the fact.  The sentences used to be written here, which meant the
#: reader's language depended on a front-end regex matching an English phrase -- and the
#: one phrase with no rule reached a Chinese screen verbatim (the all-checks-passed line).
#: ``tests/unit/test_system_status_action_codes.py`` pins the shape, and
#: ``apps/web/scripts/check-settings-actions.mjs`` pins code -> copy.
#: Worker kinds whose job decides "can this input unit carry this class?" -- Stage 1's
#: surface lane and the validation lanes.  The bridge attaches the coverage guidance when it
#: creates such a task; the claim path re-attaches it because the units appear *after* the
#: task exists.  Measured on the first full acceptance run: the Stage-1 task was created
#: before the surface assessment had recorded a single input point, so the ask it carried was
#: empty -- and the model never saw any of the 46 units it was supposed to judge
#: (applicability records: 0).
_COVERAGE_DECIDING_WORKER_KINDS = frozenset(
    {"web_surface", "safe_validation", "attack_correlator"}
)


def hook_model_call_sink(store: Any, engagement_id: str, actor: str) -> Any:
    """A sink that records one control-plane hook's provider call as a model call.

    The hooks -- batch selection, hypotheses, experiment planning, verdict, payload
    extraction -- run inside the control plane, so the worker's model-call events never saw
    them: the second acceptance run recorded 37 calls while the hooks had made 56 batch
    selections plus experiment and verdict calls on top, so every usage/cost reading was an
    undercount.  One event per call, in the same shape the worker writes, keeps the cost,
    token and participation readings honest.
    """

    def _sink(call: Mapping[str, Any]) -> None:
        try:
            emit_control_plane_event(
                store,
                engagement_id,
                event_type="agent_runtime.model_call_completed",
                actor=actor or "control_plane",
                payload={
                    "schema_version": "netsec.agent_model_call_event/1",
                    "task_id": f"control_plane_hook.{call.get('purpose') or 'hook'}",
                    "status": "completed",
                    "worker_kind": str(call.get("worker_kind") or "control_plane_hook"),
                    "provider": str(call.get("provider") or ""),
                    "model": str(call.get("model") or ""),
                    "route": "control_plane_hook",
                    "duration_ms": max(0, int(call.get("duration_ms") or 0)),
                    "cache_status": "unknown",
                    "usage": dict(call.get("usage") or {}),
                    "report_kind": str(call.get("report_kind") or ""),
                    "failure_stage": "",
                    "error_type": "",
                    "error_message": "",
                    "retryable": False,
                    "summary": f"control-plane hook: {call.get('purpose') or 'hook'}",
                },
            )
        except Exception:  # noqa: BLE001 - the reading must never break the run
            pass

    return _sink


SYSTEM_STATUS_ACTION_CODES: tuple[str, ...] = (
    "configure_model_provider",
    "use_postgres_pgvector",
    "enable_embedding_provider",
    "install_missing_kali_tools",
    "create_task_then_validate",
)


def _system_status_recommended_actions(
    *,
    model_configured: bool,
    database_configured: bool,
    embedding_configured: bool,
    missing_tool_count: int,
) -> list[str]:
    actions: list[str] = []
    if not model_configured:
        actions.append("configure_model_provider")
    if not database_configured:
        actions.append("use_postgres_pgvector")
    if not embedding_configured:
        actions.append("enable_embedding_provider")
    if missing_tool_count:
        actions.append("install_missing_kali_tools")
    if not actions:
        actions.append("create_task_then_validate")
    return actions


def _install_hint_for_system_tool(binary: str) -> str:
    hints = {
        "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "amass": "sudo apt install -y amass",
        "pd-httpx": 'go install github.com/projectdiscovery/httpx/cmd/httpx@latest && install -m 755 "$(go env GOPATH)/bin/httpx" "$HOME/.local/bin/pd-httpx"',
        "tlsx": "go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest",
        "wafw00f": "sudo apt install -y wafw00f",
        "cdncheck": "go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest",
        "katana": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "nuclei": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "naabu": "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        "nmap": "sudo apt install -y nmap",
    }
    return hints.get(binary, f"Install {binary} and ensure it is visible on PATH.")


def _model_provider_probe_tools() -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": "netsec_probe_noop",
                "description": "No-op capability probe. Do not call unless the model decides a tool call is needed.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "status": {"type": "string", "description": "Probe status."},
                    },
                    "required": ["status"],
                },
            },
        }
    ]


def _build_operator_intake_plan_for_control_plane(
    request: OperatorIntakeRequest,
    *,
    model_config_store: LocalModelConfigStore,
    skill_registry: SkillRegistry,
    knowledge_catalog_store: KnowledgeCatalogStore,
    stream_id: str | None = None,
    stream_store: dict[str, deque[dict[str, Any]]] | None = None,
    stream_lock: Any | None = None,
) -> OperatorIntakePlan:
    try:
        role_profiles = model_config_store.list_role_statuses()
    except ValueError:
        role_profiles = ()
    approved_skills = skill_registry.list_skills(statuses=(SkillStatus.APPROVED,))
    try:
        knowledge_entries = knowledge_catalog_store.list_catalog(
            statuses=(KnowledgeStatus.ACTIVE,),
            include_expired=False,
        )
    except ValueError:
        knowledge_entries = ()
    return build_operator_intake_plan(
        request,
        model_roles=role_profiles,
        approved_skill_names=tuple(skill.name for skill in approved_skills),
        knowledge_source_count=len(knowledge_entries),
        llm_router=_build_llm_intake_router_from_model_config(
            model_config_store,
            stream_id=stream_id,
            stream_store=stream_store,
            stream_lock=stream_lock,
        ),
    )


_SUBAGENT_PROFILE_REGISTRY: SubagentProfileRegistry | None = None


def _subagent_profile_registry() -> SubagentProfileRegistry:
    global _SUBAGENT_PROFILE_REGISTRY
    if _SUBAGENT_PROFILE_REGISTRY is None:
        path = Path("configs/subagent-profiles.yaml")
        _SUBAGENT_PROFILE_REGISTRY = (
            SubagentProfileRegistry.from_yaml(path)
            if path.is_file()
            else SubagentProfileRegistry()
        )
    return _SUBAGENT_PROFILE_REGISTRY


#: How much of one recorded observation the judge reads, per free-text field.  The block used
#: to be ``json.dumps(entry)[:4000]``: cutting the *serialised* text can hand the model
#: malformed JSON, and a readback longer than the cut simply stopped with nothing saying so
#: (measured 2026-09-20 -- the same "platform said one thing, delivered another" family as the
#: report body, the skill body and the tool-result projection).
#: How much of the observation block the judge reads in total; entries are dropped by name
#: when this bites, never silently.
#: Lists inside one observation are projected, and the projection says how long the list was.


_passive_discovery_bootstrap_lock = threading.Lock()

_passive_discovery_graph_continue_last: dict[str, float] = {}

_PASSIVE_DISCOVERY_GRAPH_CONTINUE_COOLDOWN_SECONDS = 60.0
