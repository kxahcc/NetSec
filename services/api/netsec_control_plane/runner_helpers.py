from __future__ import annotations

import json
import os
import re
import socket
import hashlib
from concurrent.futures import TimeoutError as FutureTimeoutError
from datetime import datetime, timezone
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from collections.abc import Mapping, Sequence

from typing import Any
from urllib.parse import quote, urlencode, urlparse
from agent.core.common import dedupe_strings, safe_int
from agent.core.models import Decision, LLMConfig, Scope, ToolOutput
from agent.core.prompt_slimming import compact_finding_for_prompt
from agent.core.prompt_guard import INSTRUCTION_HIERARCHY
from agent.core.redaction import redact_secrets
from agent.core.run_state import ToolObservation
from agent.core.tool_call import (
    normalize_dynamic_tool_call_arguments,
    tool_call_arguments,
    tool_call_function_name,
)
from agent.core.tool_registry import LEGACY_TOOL_ID_ALIASES, ToolRegistry
from agent.llm.base import LLMProvider, LLMStreamChunk
from agent.llm.factory import build_provider
from agent.integrations.mcp import (
    BOOTSTRAP_TOOL_IDS,
    NATIVE_KNOWLEDGE_TOOL_IDS,
    mcp_tools_to_deepseek_tools,
)
from netsec_v2_contracts import ToolResourceReadResponse
from netsec_agent_framework.sdk_message_window import (
    message_token_count,
    trim_message_window,
)
from netsec_agent_framework.tool_gateway import durable_mutation_signal
from netsec_web_intel_agent.web_surface import (
    is_actionable_web_candidate_finding,
    is_web_context_candidate_finding,
)
from .claim_registry import (
    PROOF_CHANNEL_BINDING_KEYS,
    PROOF_OBJECT_KEYS,
    judge_decision_channel_id,
    judge_decision_class,
    judge_decision_missing,
    ref_token,
)
from .external_policy import load_tool_policy
from .evidence_standard import render_evidence_skeleton
from .class_vocabulary import (
    class_alias,
    dedupe_family,
    is_known_class,
    is_novel_proof_class,
    is_vulnerability_class,
)
from .context_planner import _required_tool_ids
from .objective_scope import CATEGORY_TOKENS, ObjectiveScope
from .probe_spec_registry import normalize_probe_spec_lists, probe_spec_execution_mode
from .proof_lanes import (
    PROOF_DEPTH_REQUIREMENTS,
    proof_lane_plan,
    proof_lane_stage_plan,
)
from .route_health import RouteHealthRegistry
from .tool_capabilities import RESIDENT_TOOL_CAP

__all__ = [
    'AGENT_GRAPH_TOOL_IDS',
    'API_CONTRACT_TOOL_IDS',
    'ATTACK_CHAIN_TOOL_IDS',
    'BROWSER_SESSION_TOOL_IDS',
    'CANARY_TOOL_IDS',
    'CVE_TOOL_IDS',
    'DIRECT_TOOL_PREFERRED',
    'GOVERNANCE_TOOL_IDS',
    'INTERACTION_TOOL_IDS',
    'MAX_ARTIFACT_READS',
    'MAX_CONTRACT_AUTO_RETRIES',
    'MAX_EVAL_ROUNDS',
    'MAX_HOST_STAGE_NODE_MODEL_CALLS',
    'MAX_HOST_STAGE_NODE_UNCACHED_TOKENS',
    'MAX_RESOURCE_READS_PER_TASK',
    'POC_TOOL_IDS',
    'ROUTE_HEALTH_REGISTRY',
    'SELF_BUILT_TOOL_IDS',
    'SPA_SNAPSHOT_TOOL_IDS',
    'WEB_TRAFFIC_TOOL_IDS',
    'ZAP_TOOL_IDS',
    '_BOUNDED_STAGE1_WORKER_KINDS',
    '_EVAL_REPORT_WORKER_KINDS',
    '_HOST_COMMON_TOOL_ORDER',
    '_MODEL_CALL_HEARTBEAT_INTERVAL_SECONDS',
    '_NODE_BLOCKED_TOOL_PREFIXES',
    '_PARALLEL_SAFE_TOOL_IDS',
    '_PARALLEL_TOOL_MAX_WORKERS',
    '_REPLAN_FAILED_TURNS_THRESHOLD',
    '_RUN_AGENT_FAST_NODES',
    '_RUN_AGENT_STRONG_NODES',
    '_STAGE1_OBSERVATION_WORKERS',
    '_STALL_PROGRESS_THRESHOLD',
    '_TENANT_OWNER_CACHE',
    '_TOOL_POLICY',
    '_accepted_evidence_judgement_refs',
    '_agent_graph_current_agent_id',
    '_agent_inbox_messages_from_task',
    '_agent_node_id',
    '_apply_replay_modifications',
    '_apply_subagent_token_budget',
    '_autonomy_mode_from_context',
    '_bound_turn_messages',
    '_bound_user_message',
    '_bounded_assistant_message',
    '_bounded_model_tool_call',
    '_bounded_stage1_turn_cap',
    '_bounded_text',
    '_budget_from_context',
    '_build_envelope_for_result',
    '_build_parent_context',
    '_cached_tokenizer',
    '_canonical_knowledge_tool_id',
    '_chain_clip',
    '_channel_verdict_minimum_effort_problems',
    '_chosen_action',
    '_classify_model_call_failure',
    '_compact_context_plan',
    '_compact_message_history_for_budget',
    '_compact_message_history_preserving_durable_prefix',
    '_contract_repair_tools_allowed',
    '_dedupe_strings',
    '_default_next_action',
    '_default_runner_id',
    '_dict',
    '_dict_tuple',
    '_direct_model_tools',
    '_direct_tool_names',
    '_dry_run_tool_call',
    '_effective_tool_call',
    '_enforce_fingerprint_cve_step',
    '_envelope_attack_channels',
    '_estimate_llm_request_tokens',
    '_estimate_text_tokens',
    '_estimate_tokens',
    '_evidence_judge_feedback',
    '_failure_category_for_output',
    '_final_contract_present',
    '_fold_chain_history',
    '_fold_tool_message',
    '_generic_target_from_context',
    '_host_stage_turn_cap',
    '_initial_messages',
    '_initial_messages_parts',
    '_initial_messages_parts_with_trim',
    '_json_object_slice',
    '_judge_blocker_for_level',
    '_judge_repair_for_level',
    '_key_facts_for_output',
    '_knowledge_gateway_request',
    '_knowledge_gateway_summary',
    '_knowledge_tool_usage_metadata',
    '_knowledge_refs',
    '_l3_coverage_problems',
    '_llm_stream_chunk_display_text',
    '_load_dotenv_into_environment',
    '_local_worker_artifact_run_id',
    '_localized',
    '_looks_like_local_artifact',
    '_message_content',
    '_message_text',
    '_model_cache_status',
    '_node_blocked_tool_prefixes',
    '_node_output_contract',
    '_node_tool_discipline',
    '_normalize_final_agent_response',
    '_normalize_model_deferred_status',
    '_parallel_tool_batch_eligible',
    '_parent_context_from_task',
    '_parse_final_model_content',
    '_proof_channel_module_key',
    '_proof_channel_normalized_token',
    '_proof_node_coverage_problems',
    '_provider_from_status',
    '_recorded_replay_context',
    '_recovery_hints_for_failed_calls',
    '_reflection_directive_message',
    '_reflection_outcome_for_model_action',
    '_refs_from_object_list',
    '_remaining_tool_call_budget',
    '_repair_only_claim',
    '_replan_directive_message',
    '_replay_workflow_snapshot',
    '_requested_command_preview',
    '_required_knowledge_argument',
    '_resource_read_summary',
    '_risk_mode_from_context',
    '_role_required_tool_ids',
    '_run_agent_budget_blocker',
    'is_persistent_run_agent',
    'accumulate_run_agent_usage',
    '_run_agent_node_model_hint',
    '_safe_float',
    '_safe_worker_error_message',
    '_sanitize_tool_message_pairs',
    '_scope_from_envelope',
    '_skill_refs',
    '_skipped_tool_call_record',
    '_stable_execution_id',
    '_stable_ref',
    '_strings',
    '_structured_refs_from_response',
    '_subagent_budget',
    '_subagent_budget_explicit',
    '_subagent_completion_contract',
    '_subagent_evidence_namespace',
    '_synthetic_finding',
    '_target_host',
    '_task_tenant_owner',
    '_text_protocol_tool_calls',
    '_thought_summary',
    '_token_budget_allows',
    '_tool_batch_made_progress',
    '_tool_call_fingerprint',
    '_tool_catalog_schema_fingerprint',
    '_tool_id_lookup_candidates',
    '_tool_requires_confirmation',
    '_tool_result_is_error',
    '_tool_schema_fingerprint',
    '_try_json_object',
    '_uncovered_attack_channels',
    '_unquote_dotenv',
    '_usage_total_tokens',
    '_use_text_tool_protocol',
    '_worker_error_is_retryable',
    '_worker_failure_recovery',
]
AGENT_GRAPH_TOOL_IDS = frozenset(
    {
        "agent_view_graph",
        "agent_spawn",
        "agent_send_message",
        "agent_wait",
        "agent_finish",
        "agent_stop",
    }
)
INTERACTION_TOOL_IDS = frozenset({"interaction_start", "interaction_poll"})
ATTACK_CHAIN_TOOL_IDS = frozenset(
    {"attack_chain_view", "attack_chain_advance", "attack_chain_rollback"}
)
WEB_TRAFFIC_TOOL_IDS = frozenset(
    {"http_replay", "http_intruder", "http_replay_workflow", "http_state_change_workflow"}
)
BROWSER_SESSION_TOOL_IDS = frozenset(
    {
        "browser_session_create",
        "browser_session_observe",
        "browser_session_mark_solved",
        "browser_session_list",
        # the login action belongs to the same family -- it is how a
        # session is *acquired*, and it records the session the crawler reuses.
        "web_login_form",
    }
)
POC_TOOL_IDS = frozenset(
    {
        "poc_contract_create",
        "poc_contract_verify",
        "poc_contract_list",
    }
)
#: The canary registry, as tools.  The prompts already ask the model to prove L4/L5 with "a
#: unique canary/OOB" and ``poc_contract_create`` already accepts ``canary_id``; without a way
#: to mint one the criterion could never pass, and the registry stayed empty (measured
#: 2026-09-21: zero canaries in every recent run).
CANARY_TOOL_IDS = frozenset({"canary_create", "canary_observe", "canary_list"})
CVE_TOOL_IDS = frozenset({"cve_lookup"})

#: Tools that read the run's own recorded history rather than the target.
HISTORY_TOOL_IDS = frozenset({"run_history_search"})
GOVERNANCE_TOOL_IDS = frozenset(
    {
        "action_classify",
        "action_register",
        "action_mark_executed",
        "action_rollback",
        "roe_check",
    }
)
SPA_SNAPSHOT_TOOL_IDS = frozenset({"spa_snapshot_record", "spa_snapshot_list"})
ZAP_TOOL_IDS = frozenset(
    {
        "zap_status",
        "zap_spider",
        "zap_active_scan",
        "zap_scan_status",
        "zap_findings",
    }
)
API_CONTRACT_TOOL_IDS = frozenset({"api_contract_import", "api_contract_list"})
SELF_BUILT_TOOL_IDS = frozenset(
    {
        "payload_generate",
        "secret_scan_run",
        "proxy_session_start",
        "proxy_session_status",
        "proxy_session_stop",
        "api_contract_plan",
    }
)
_TOOL_POLICY = load_tool_policy()
DIRECT_TOOL_PREFERRED = tuple(_TOOL_POLICY["direct_tool_preferred"])
def _subagent_budget(task: dict[str, Any]) -> dict[str, Any]:
    """Per-subagent budget carried by the spawn profile, if any."""
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    budget = metadata.get("subagent_budget")
    return budget if isinstance(budget, dict) else {}
def _subagent_evidence_namespace(task: dict[str, Any]) -> str:
    """Unique evidence namespace for a spawned subagent (2.4).

    Every ref the child produces is scoped under ``subagent:<agent_id>`` so
    concurrent children never collide in the shared evidence space, and the
    parent can validate refs handed back at agent_finish before merging.
    """
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    return str(metadata.get("evidence_namespace") or "").strip()
def _subagent_budget_explicit(task: dict[str, Any]) -> bool:
    """True when the subagent carries an explicitly configured budget.

    Only explicit budgets convert budget exhaustion into a hard failure with
    a structured report to the parent; tasks without one keep the historical
    re-queue / operator-review semantics.
    """
    budget = _subagent_budget(task)
    if any(
        safe_int(budget.get(key), default=0) > 0
        for key in ("max_turns", "max_total_turns", "max_tokens", "ttl_seconds")
    ):
        return True
    return any(
        _safe_float(budget.get(key), default=0.0) > 0
        for key in ("max_wall_clock_seconds", "max_tool_wall_clock_seconds")
    )
# A run-agent is a persistent task whose metadata survives across claims
# (Host proof-loop and Stage 1 depth recon today; more stages later).  The
# per-claim provider budget resets every claim, so run-level accounting and a
# run-level ceiling are required or the run is effectively unbounded.
RUN_AGENT_BUDGET_MULTIPLIER = 3
DEFAULT_PER_CLAIM_TOOL_CALLS = 256
# Used only when the provider declares no per-claim token budget: without a
# fallback the run-level token rule is inert (``0`` meant "no per-claim cap"),
# which is how a single Stage 1 run reached 5.28M total tokens while staying
# under the operator's *uncached*-token budget.
DEFAULT_PER_CLAIM_LLM_TOKENS = 250_000
MAX_HOST_STAGE_NODE_MODEL_CALLS = 12
MAX_HOST_STAGE_NODE_UNCACHED_TOKENS = 200_000
_RUN_AGENT_USAGE_METADATA_KEYS = (
    "run_cumulative_llm_tokens",
    "run_cumulative_tool_calls",
    "host_stage_node_model_call_count",
    "host_stage_node_uncached_tokens",
    "last_model_call_at",
    "tool_schema_hash",
)


def is_persistent_run_agent(task: dict[str, Any] | None) -> bool:
    """True when ``task`` may be re-claimed to continue the same work.

    Two kinds qualify:

    * the Host and ASM depth run-agents (``host_stage_run_agent`` /
      ``asm_depth_run_agent``); and
    * any Agent-framework service-handler task, because those are the node
      workers that auto-continue as "segment N" once they hit the per-claim turn
      cap.  Measured live on 2026-09-14 (host-chain probe
      ``eng_probe_host_20260914_r1``): three such boundaries re-billed 118,912
      characters of already-seen prompt -- 52.7% / 54.5% / 65.2% of the previous
      claim's prompt -- because the durable transcript was never written for
      them, so every continuation re-sent everything.

    The transcript is what makes claim N+1 a byte-extension of claim N, so any
    task that can be re-claimed for the same node must persist it.
    """

    if not isinstance(task, dict):
        return False
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    if metadata.get("host_stage_run_agent") or metadata.get("asm_depth_run_agent"):
        return True
    return str(metadata.get("source") or "").strip().lower() == "agent_framework_service_handler"


def _is_bounded_contract_retry(metadata: Mapping[str, Any] | None) -> bool:
    """Whether this model call was a bounded structured-contract repair.

    Contract repair has its own retry ceiling.  Counting those repairs against
    the node's productive model-call ceiling made L2 stop after its first bad
    final spelling even though the retry was making progress, which skipped L3
    and pushed the judge/report gates into a loop.
    """

    if not isinstance(metadata, Mapping):
        return False
    attribution = (
        metadata.get("failure_attribution")
        if isinstance(metadata.get("failure_attribution"), Mapping)
        else {}
    )
    category = str(
        metadata.get("failure_category") or attribution.get("category") or ""
    ).strip()
    return (
        category == "structured_output_invalid"
        or str(metadata.get("auto_continue_reason") or "")
        == "structured_output_contract_retry"
        or bool(metadata.get("contract_retry_summary"))
    )


def accumulate_run_agent_usage(
    task: dict[str, Any] | None,
    metadata: dict[str, Any] | None,
    *,
    usage_tokens: int,
    tool_call_count: int,
    model_call_count: int = 0,
    uncached_tokens: int = 0,
) -> dict[str, Any]:
    """Add this turn's tokens *and* tool calls to the run-agent's running totals.

    Both counters are updated here, in one place, so they cannot drift apart: the
    provider's per-claim budget resets on every claim, and the run-level ceiling
    reads these two fields.  Updating only one of them (an earlier version wrote
    tokens but never tool calls) leaves half the guard inert.
    """

    merged = dict(metadata or {})
    if not is_persistent_run_agent(task):
        return merged
    task_metadata = task.get("metadata") if isinstance(task, dict) else None
    task_metadata = task_metadata if isinstance(task_metadata, dict) else {}
    # A segment boundary has no provider usage, but it is still a worker report
    # that replaces task metadata.  Seed the durable accounting fields from the
    # task before applying this segment's metadata; otherwise every re-claim
    # starts with zero node calls and re-arms an already exhausted proof loop.
    for key in _RUN_AGENT_USAGE_METADATA_KEYS:
        if key in task_metadata and key not in merged:
            merged[key] = task_metadata[key]
    if usage_tokens > 0:
        merged["run_cumulative_llm_tokens"] = (
            safe_int(task_metadata.get("run_cumulative_llm_tokens"), default=0) + usage_tokens
        )
    if tool_call_count > 0:
        merged["run_cumulative_tool_calls"] = (
            safe_int(task_metadata.get("run_cumulative_tool_calls"), default=0) + tool_call_count
        )
    node_id = str(task_metadata.get("host_stage_node") or "").strip()
    if node_id and (model_call_count > 0 or uncached_tokens > 0):
        call_counts = (
            dict(task_metadata.get("host_stage_node_model_call_count"))
            if isinstance(task_metadata.get("host_stage_node_model_call_count"), dict)
            else {}
        )
        uncached_totals = (
            dict(task_metadata.get("host_stage_node_uncached_tokens"))
            if isinstance(task_metadata.get("host_stage_node_uncached_tokens"), dict)
            else {}
        )
        if model_call_count > 0 and not _is_bounded_contract_retry(metadata):
            call_counts[node_id] = safe_int(call_counts.get(node_id), default=0) + model_call_count
            merged["host_stage_node_model_call_count"] = call_counts
        if uncached_tokens > 0:
            uncached_totals[node_id] = (
                safe_int(uncached_totals.get(node_id), default=0) + uncached_tokens
            )
            merged["host_stage_node_uncached_tokens"] = uncached_totals
    return merged


def _run_agent_budget_blocker(task: dict[str, Any], provider_meta: dict[str, Any]) -> str:
    """Return a blocker when the persistent run agent exceeded its run budget.

    The provider ``per_run_token_budget`` is per-claim only; a run-agent is a
    sequence of claims, so without run-level accounting a run can burn many
    claims' worth of tokens uncontrolled.  This used to be wired to
    ``host_stage_run_agent`` alone, so a Stage 1 (ASM) run-agent had no
    run-level budget at all -- a recorded acceptance run burned 5.28M tokens
    over 2h46m because every re-claim reset the per-claim budget.  It now
    covers every persistent run-agent, for tokens *and* tool calls.
    """
    if not is_persistent_run_agent(task):
        return ""
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    force_final_segment = bool(metadata.get("tool_budget_exhausted_force_final"))
    per_claim = safe_int(provider_meta.get("per_run_token_budget"), default=0) or DEFAULT_PER_CLAIM_LLM_TOKENS
    used = safe_int(metadata.get("run_cumulative_llm_tokens"), default=0)
    if per_claim > 0 and used >= per_claim * RUN_AGENT_BUDGET_MULTIPLIER:
        return "run_token_budget_exhausted"
    per_claim_tools = safe_int(provider_meta.get("max_tool_calls"), default=0) or DEFAULT_PER_CLAIM_TOOL_CALLS
    used_tools = safe_int(metadata.get("run_cumulative_tool_calls"), default=0)
    if per_claim_tools > 0 and used_tools >= per_claim_tools * RUN_AGENT_BUDGET_MULTIPLIER:
        return "run_tool_call_budget_exhausted"
    node_id = str(metadata.get("host_stage_node") or "").strip()
    if node_id and not force_final_segment:
        call_counts = (
            metadata.get("host_stage_node_model_call_count")
            if isinstance(metadata.get("host_stage_node_model_call_count"), dict)
            else {}
        )
        recovery_baseline = safe_int(
            metadata.get("node_budget_recovery_baseline_call_count"),
            default=0,
        )
        explicit_node_recovery = (
            metadata.get("node_budget_recovery") is True
            and str(metadata.get("host_stage_node") or "").strip() == node_id
            and safe_int(call_counts.get(node_id), default=0)
            < recovery_baseline + 3
        )
        uncached_totals = (
            metadata.get("host_stage_node_uncached_tokens")
            if isinstance(metadata.get("host_stage_node_uncached_tokens"), dict)
            else {}
        )
        if (
            not explicit_node_recovery
            and safe_int(call_counts.get(node_id), default=0) >= MAX_HOST_STAGE_NODE_MODEL_CALLS
        ):
            return "host_stage_node_model_call_budget_exhausted"
        if (
            not explicit_node_recovery
            and safe_int(uncached_totals.get(node_id), default=0)
            >= MAX_HOST_STAGE_NODE_UNCACHED_TOKENS
        ):
            return "host_stage_node_uncached_token_budget_exhausted"
    return ""
def _apply_subagent_token_budget(provider_meta: dict[str, Any], task: dict[str, Any]) -> dict[str, Any]:
    """Merge the profile token cap into the provider's per-run budget."""
    budget = _subagent_budget(task)
    max_tokens = safe_int(budget.get("max_tokens"), default=0)
    if max_tokens <= 0:
        return provider_meta
    existing = safe_int(provider_meta.get("per_run_token_budget"), default=0)
    return {
        **provider_meta,
        "per_run_token_budget": min(existing, max_tokens) if existing > 0 else max_tokens,
    }
MAX_CONTRACT_AUTO_RETRIES = 3
def l2_required_categories(scope_objectives: Any) -> frozenset[str]:
    """Categories explicitly required by the operator objective.

    A general assessment does not impose every class in ``CATEGORY_TOKENS`` as
    a completion denominator.  That old default turned a capability vocabulary
    into a mandatory checklist and made L2 open work for classes with no
    evidence.  In a general run, work orders come from observed surfaces and
    model-authored falsifiable mechanisms.
    """

    scope = ObjectiveScope.parse(scope_objectives)
    if scope.explicit:
        return scope.required_categories
    return frozenset()
MAX_ARTIFACT_READS = 3
MAX_RESOURCE_READS_PER_TASK = 15
ROUTE_HEALTH_REGISTRY = RouteHealthRegistry()
_PARALLEL_SAFE_TOOL_IDS = frozenset(
    {
        # Metadata / control tools.
        "resource_read",
        "tool_search",
        "tool_detail",
        "prompt_get",
        "kali_bash_status",
        "interaction_poll",
        "online_search",
        "test_identity_read",
        "agent_view_graph",
        "knowledge_search",
        "knowledge_get_chunk",
        "knowledge_get_section",
        "knowledge_verify_citation",
        # Read-only target probes.  These were previously excluded, which meant a
        # batch containing a single probe was never parallelised: the operating
        # contract asks for 3-8 calls per turn while the executor ran them one at
        # a time.  Parallelism is gated on the call being non-mutating, not on it
        # being a metadata tool -- an HTTP GET, a fingerprint or a bounded content
        # sweep does not change target state.  Mutating or intrusive adapters
        # (sqlmap/hydra/zap_active_scan/upload/webshell/...) stay serial.
        "curl_http_probe",
        "httpx_probe",
        "whatweb_fingerprint",
        "wafw00f",
        "nuclei_fingerprint",
        "nuclei_safe_templates",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "feroxbuster_content_discovery",
        "dns_resolver",
        "subfinder_passive",
        "amass_passive",
        "zap_status",
        "zap_spider",
        "zap_findings",
    }
)
# The operating contract tells the model to batch 3-8 independent calls per turn;
# three workers silently made that instruction only partly true.
_PARALLEL_TOOL_MAX_WORKERS = 6
_STALL_PROGRESS_THRESHOLD = 3
_REPLAN_FAILED_TURNS_THRESHOLD = 2
_STAGE1_OBSERVATION_WORKERS = frozenset(
    {
        "passive_recon",
        "dns_ownership",
        "web_surface",
        "technology_waf",
        "safe_validation",
        "attack_correlator",
    }
)
_EVAL_REPORT_WORKER_KINDS = frozenset()
MAX_EVAL_ROUNDS = 2
def _parallel_tool_batch_eligible(raw_calls: tuple[dict[str, Any], ...]) -> bool:
    """A batch is parallelizable when every call is a read-only safe tool."""

    if len(raw_calls) < 2:
        return False
    return all(
        str(tool_call_function_name(call) or "").strip() in _PARALLEL_SAFE_TOOL_IDS
        for call in raw_calls
        if isinstance(call, dict)
    )
_RUN_AGENT_FAST_NODES = frozenset(
    {
        "host_context_bootstrap",
        "web_attack_channel_review",
        "host_evidence_judge",
        "host_repair_reflection",
        "host_checkpoint_resume",
        "host_report_recovery",
    }
)
_RUN_AGENT_STRONG_NODES = frozenset(
    {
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
def _run_agent_node_model_hint(node_id: str) -> str:
    """Deterministic per-node model hint for the persistent Run Agent.

    Review/close-out nodes run on the fast route when a fallback chain is
    configured; execution/deep-validation nodes stay on the strong route.
    """
    normalized = str(node_id or "").strip().lower()
    if normalized in _RUN_AGENT_FAST_NODES:
        return "fast"
    if normalized in _RUN_AGENT_STRONG_NODES:
        return "strong"
    return ""
_TENANT_OWNER_CACHE: dict[str, str | None] = {}
def _task_tenant_owner(client: Any, task: dict[str, Any]) -> str | None:
    """Resolve the engagement tenant owner so model routing follows the
    task owner's per-user provider override (global default otherwise)."""
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    explicit = str(metadata.get("tenant_owner_user_id") or "").strip()
    if explicit:
        return explicit or None
    engagement_id = str(task.get("engagement_id") or "").strip()
    if not engagement_id:
        return None
    if engagement_id in _TENANT_OWNER_CACHE:
        return _TENANT_OWNER_CACHE[engagement_id]
    try:
        payload = client.get_json(
            f"/engagements/{quote(engagement_id, safe='')}/tenant"
        )
        owner = str((payload or {}).get("owner_user_id") or "").strip()
    except Exception:
        owner = ""
    _TENANT_OWNER_CACHE[engagement_id] = owner or None
    return _TENANT_OWNER_CACHE[engagement_id]
def _use_text_tool_protocol(provider_meta: dict[str, Any]) -> bool:
    """Decide whether to fall back to the text JSON tool protocol (G65)."""

    env_value = os.environ.get("NETSEC_TEXT_TOOL_PROTOCOL", "").strip().lower()
    if env_value in {"1", "true", "yes"}:
        return True
    capabilities = provider_meta.get("capabilities") if isinstance(provider_meta.get("capabilities"), dict) else {}
    if capabilities.get("supports_tool_calling") is False:
        return True
    return False
def _text_protocol_tool_calls(
    message: dict[str, Any],
    existing: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], ...]:
    """Parse text-emitted tool requests for models without tool calling."""

    if existing:
        return existing
    content = str(message.get("content") or "")
    try:
        parsed = json.loads(content)
    except (ValueError, TypeError):
        return ()
    if not isinstance(parsed, dict):
        return ()
    raw = parsed.get("tool_calls")
    if isinstance(raw, list):
        calls: list[dict[str, Any]] = []
        for index, item in enumerate(raw):
            if not isinstance(item, dict):
                continue
            name = str(item.get("tool_id") or item.get("tool") or item.get("name") or "")
            if not name:
                continue
            arguments = item.get("arguments") or {}
            arguments_json = arguments if isinstance(arguments, str) else json.dumps(
                arguments, ensure_ascii=False, default=str
            )
            calls.append(
                {
                    "id": str(item.get("id") or f"text-{index}"),
                    "type": "function",
                    "function": {"name": name, "arguments": arguments_json},
                }
            )
        return tuple(calls)
    if parsed.get("action") == "tool" or parsed.get("tool_id") or parsed.get("tool"):
        name = str(parsed.get("tool_id") or parsed.get("tool") or parsed.get("name") or "")
        if not name:
            return ()
        arguments = parsed.get("arguments") or {}
        arguments_json = arguments if isinstance(arguments, str) else json.dumps(
            arguments, ensure_ascii=False, default=str
        )
        return (
            {
                "id": str(parsed.get("id") or "text-0"),
                "type": "function",
                "function": {"name": name, "arguments": arguments_json},
            },
        )
    return ()
def _provider_from_status(status: dict[str, Any]) -> LLMProvider:
    config = LLMConfig(
        provider=str(status.get("provider") or ""),
        backend=str(status.get("backend") or "auto"),
        base_url=str(status.get("base_url") or ""),
        api_path=str(status.get("api_path") or "/chat/completions"),
        model=str(status.get("model") or ""),
        auth_env=str(status.get("auth_env") or ""),
        max_output_tokens=safe_int(status.get("max_output_tokens"), default=0) or None,
        reasoning_effort=str(status.get("reasoning_effort") or "") or None,
        timeout_seconds=float(
            os.environ.get("NETSEC_LLM_REQUEST_TIMEOUT_SECONDS")
            or status.get("timeout_seconds")
            or 120.0
        ),
    )
    return build_provider(config)
#: Guidance for *how to work*, not a description of the output shape.
#:
#: It used to sit inside ``node_output_contract``, which is the block the trimmer is
#: not allowed to touch: five thousand characters of advice were therefore exempt from
#: the volatile budget, and the contract read as if forty per cent of it were the
#: output (C61, measured 2026-09-18).  Guidance the model can work without belongs with
#: the other volatile keys, where the budget applies -- and it is ranked to be
#: summarised *before* the task's own inputs, because the inputs are what the model is
#: answering about.
TOOL_SELECTION_HINTS: dict[str, str] = {
        "batch_independent_probes": (
            "Execute independent probes in the SAME tool batch (3-8 calls per model turn): all curl "
            "request pairs, all resource_reads, all cve_lookup/knowledge checks you can decide now. "
            "Do not serialize one tool per turn - each extra turn costs a full model round-trip."
        ),
        "conclude_from_accumulated_observations": (
            "If the observations already answer every channel/verdict, do NOT keep probing: emit the "
            "complete final contract immediately, including channel_verdicts for EVERY channel "
            "(confirmed/refuted/unresolved with evidence_ref / attempted_alternatives / repair_actions). "
            "A contract retry means you missed fields, not that you must run more tools."
        ),
        "compact_output": (
            "Keep thought_summary and reasoning compact (a few sentences per node). Never echo tool "
            "outputs or raw responses into the contract; cite evidence_ref ids instead."
        ),
        "artifact_reads": (
            "Do not re-read an artifact or tool envelope you have already read in this node; its content "
            "is already in the observation context. A resource_read that returns 'already read multiple "
            "times' means the content is available in your observations - move on instead of retrying. "
            "Only reference evidence/tool-envelope paths from the CURRENT run; paths under "
            "runs/host_* belonging to other runs are invalid and will be rejected."
        ),
        "http_request_pairs": (
            "Use curl_http_probe for simple request/response pairs (GET/POST with body, headers, cookie or "
            "cookie_jar). Use kali_bash_exec for flows that need a full curl command, CSRF-token login POSTs, "
            "cookie jars, or shell pipelines. Use http_replay_workflow only when a baseline template_id already "
            "exists; do not burn turns discovering its capture-baseline contract."
        ),
        "auth_surface": (
            "Login/form POSTs with CSRF tokens: fetch the page to capture the token and session cookie first, "
            "then POST with curl_http_probe or kali_bash_exec; keep the cookie jar for later sessioned work."
        ),
        "external_mcp_cve_routing": (
            "External MCP CVE tools have strict schemas: tools named circl_cve/attackerkb_assess/cpe_match/"
            "cve_enrich/shodan_cve accept ONLY cveId (a full CVE-YYYY-NNNNN id). To look up CVEs for a "
            "component/version (e.g. apache 2.4.25) use cve_by_product, shodan_product, nvd_search, "
            "cpe_search or kev_search with keyword/product arguments, or the local cve_lookup first. "
            "Never pass component/version fields to a cveId-only tool: the call is blocked and burns a turn."
        ),
        "specialized_tools": (
            "Do not select a tool from the vulnerability class. Read the work order's mechanism, "
            "preconditions, expected effect, evidence shapes and capability requirements, then "
            "search the live tool catalog/registry by those capabilities, risk and current runtime "
            "state. A tool may be replaced when its output does not distinguish the claim; explain "
            "the changed capability rather than following a fixed class recipe."
        ),
        "indexed_surface_coverage": (
            "When a directory index is observed, treat every linked entry as an evidence-bearing "
            "surface candidate. Infer a class only from observed request/response behaviour and "
            "the model's falsifiable mechanism, never from the entry name. Account for every "
            "module as confirmed, refuted or unresolved with target-bound evidence or an explicit "
            "reason; do not assume the index belongs to a known product."
        ),
}


def _node_output_contract_base() -> dict[str, Any]:
    return {
        "principle": (
            "Return one compact JSON object only, without Markdown fences, narrative before/after the object, "
            "or copies of prior tool calls. Observations, hypotheses, candidates, verified evidence and repair actions "
            "must remain separate so the platform can route state without treating attempted actions as success."
        ),
        "format_guard": (
            "The final JSON object must use the exact top-level keys named by this contract. "
            "chosen_action, thought_summary, and tool_calls are turn-local fields, not a valid final response."
        ),
        # the generic evidence skeleton goes to every node -- a worker that
        # cannot tell a proof from a claim produces claims.  The *threshold* table
        # (class -> required depth) stays on the judging side on purpose.
        "evidence_skeleton": render_evidence_skeleton(),
        "common_keys": (
            "status",
            "summary",
            "next_action",
            "evidence_judgements",
            "failure_attribution",
            "repair_actions",
        ),
        "failure_attribution_rule": (
            "Set failure_attribution.category only when this response is blocked, deferred, "
            "failed, or reports a measured stall. For a successful completed response, leave "
            "category empty; never use no_progress to mean 'no vulnerability was found yet'."
        ),
        "mode_change_request": {
            "target_mode": "manual_review|open_mode",
            "reason": "which tool/action was blocked by the current risk mode and why the change is required",
            "scope_note": "remains inside the authorized engagement scope",
        },
        "proposed_probe_specs": (
            "Optional: when you discover a vulnerability class whose probe method is clear but "
            "not covered by existing specs, propose a bounded spec as a list of objects: "
            "class (lowercase snake_case), probe_template (what to execute, bounded and non-destructive), "
            "verdict_markers (must include <CLASS>_CONFIRMED plus optional additional markers), "
            "category, cwe, risk_level, evidence_standard, reason, and url_hint (path fragments the "
            "system uses to find candidate URLs). "
            "When the class can be decided by a short bounded HTTP exchange rather than by reasoning, "
            "declare an executable `executor` so the system runs it deterministically instead of you "
            "repeating it by hand every run. Two kinds exist: "
            "`executor.kind=http_marker` for one read-only GET/HEAD whose response must contain every "
            "`response_markers` entry (plus `status_codes`); and `executor.kind=http_sequence` for a "
            "bounded multi-step exchange using `steps[{method,url,body,capture}]` and "
            "`assertions[{step,op,value}]` where op is contains / not_contains / equals / status_in / "
            "resource_absent, or a header assertion {step, source: header, name, op: "
            "absent|present|contains|not_contains}. `{channel_url}` is substituted with the candidate "
            "URL. Use http_sequence when the declared effect requires a bounded write/read, "
            "state-difference or multi-step assertion that one request cannot establish. "
            "A sequence containing any write step must set `allow_write: true`, and one declaring "
            "`requires: [readback]` must finish with a GET/HEAD step. The system validates "
            "safety/realism; a human reviews it before it becomes reusable. "
            "Do not propose specs for classes already covered."
        ),
        "risk_mode_escalation_rule": (
            "When a target-facing tool is blocked by the current risk mode and a lower-risk "
            "alternative is not viable, emit mode_change_request so the operator can approve the "
            "mode change. Never silently finish a node because a tool was blocked."
        ),
        "retrieval_decision": {
            "must_retrieve": (
                "After fingerprinting versioned components: run cve_lookup and knowledge_search for the "
                "observed stack before concluding the node. Also call knowledge_graph_expand on the "
                "observed technology/product/CVE entities (e.g. wordpress, apache, php) to surface related "
                "attack techniques, associated vulnerabilities and tool mappings from the reviewed "
                "knowledge graph - cve_lookup covers curated CVE rows, while graph expansion covers "
                "entity-to-technique relationships. When cve_lookup returns no candidates or an error, "
                "do not conclude 'no known CVE': search the external MCP catalog with "
                "tool_search(query='cve attackerkb circl mitre', phase='vulnerability_hypothesis') and "
                "call the discovered external_mcp:cve:* tools (e.g. attackerkb_assess, circl_cve) for "
                "community assessments and CAPEC patterns before recording a negative result."
            ),
            "optional": (
                "Generic probes: retrieve knowledge only when the current evidence is insufficient."
            ),
            "prohibited": (
                "Never retrieve when target-bound evidence already answers the decision."
            ),
        },
    }

#: The judge is asked about at most this many evidence ids (see
#: ``input_evidence_refs`` below); its metadata rows are capped the same way so
#: every id it must judge has a row, instead of the first eight only.
JUDGE_INPUT_RECORD_LIMIT = 12
#: Fields worth showing the judge.  Everything else stays in the store: the
#: prompt is a cache prefix and every extra byte is a cache miss.
_JUDGE_RECORD_KEYS: tuple[str, ...] = (
    "evidence_id",
    "evidence_type",
    "stage",
    "status",
    "artifact_uri",
    "observed_at",
    "tool_id",
    "tool_status",
    "tool_summary",
    "evidence_level",
    "key_facts",
)


#: Keys a closing self-assessment may use (the contract offers the first spelling;
#: the rest are the dialects models actually write).
_SELF_ASSESSMENT_KEYS: tuple[str, ...] = (
    "node_self_assessment",
    "self_assessment",
    "closing_assessment",
)


def _node_self_assessment(parsed: Mapping[str, Any]) -> dict[str, Any]:
    """The node's own closing assessment, normalised and bounded.

    ``completed`` / ``not_completed`` / ``next_step_suggestion`` / ``confidence``.
    It is *advisory* -- the evidence rules still decide -- but it is what a repair
    route should read, because the model knows which of its own sub-goals are
    unfinished and what it would do next.
    """

    raw: Any = None
    for key in _SELF_ASSESSMENT_KEYS:
        value = parsed.get(key)
        if isinstance(value, Mapping):
            raw = value
            break
    if raw is None:
        return {}
    completed = [str(item)[:200] for item in (raw.get("completed") or ()) if str(item).strip()][:8]
    not_completed = [str(item)[:200] for item in (raw.get("not_completed") or ()) if str(item).strip()][:8]
    suggestion = str(raw.get("next_step_suggestion") or raw.get("suggestion") or "").strip()[:400]
    confidence: float | None = None
    try:
        candidate = float(raw.get("confidence"))
    except (TypeError, ValueError):
        candidate = None
    if candidate is not None and 0.0 <= candidate <= 1.0:
        confidence = round(candidate, 3)
    if not (completed or not_completed or suggestion or confidence is not None):
        return {}
    return {
        "completed": completed,
        "not_completed": not_completed,
        "next_step_suggestion": suggestion,
        "confidence": confidence,
    }


def _judge_input_records(
    envelope: dict[str, Any],
    task: dict[str, Any],
    *,
    limit: int = JUDGE_INPUT_RECORD_LIMIT,
) -> list[dict[str, Any]]:
    """Metadata rows for the evidence a judge is asked to judge.

    The judge was handed twelve bare strings and a contract saying "one exact id
    from input_evidence_refs".  Everything the platform already knew about those
    records -- type, target binding, artifact, hash, observation time -- stayed
    behind in ``input_evidence_records``, so the model could not tell a readable
    HTTP body from an unresolved id, and had to guess what the id meant.

    The rows are *references*, never verdicts: they carry no class and no
    status of their own beyond the platform's own resolution state.
    """

    context_refs = envelope.get("context_refs")
    extra = context_refs.get("extra_context") if isinstance(context_refs, Mapping) else None
    metadata = task.get("metadata") if isinstance(task.get("metadata"), Mapping) else {}
    sources: list[Any] = []
    if isinstance(extra, Mapping):
        sources.append(extra.get("input_evidence_records"))
    sources.append(envelope.get("input_evidence_records"))
    sources.append(metadata.get("input_evidence_records"))

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for source in sources:
        for item in source or ():
            if not isinstance(item, Mapping):
                continue
            evidence_id = str(item.get("evidence_id") or "").strip()
            if not evidence_id or evidence_id in seen:
                continue
            seen.add(evidence_id)
            row: dict[str, Any] = {}
            for key in _JUDGE_RECORD_KEYS:
                value = item.get(key)
                if key == "key_facts":
                    if isinstance(value, list) and value:
                        row[key] = value[:6]
                elif isinstance(value, str) and value.strip():
                    row[key] = _bounded_text(value, 240)
            binding = item.get("target_binding")
            if isinstance(binding, Mapping):
                compact = {
                    str(key): _bounded_text(str(value), 120)
                    for key, value in binding.items()
                    if isinstance(value, (str, int, float)) and str(value).strip()
                }
                if compact:
                    row["target_binding"] = compact
            row.setdefault("evidence_id", evidence_id)
            rows.append(row)
            if len(rows) >= max(1, limit):
                return rows
    return rows


#: Shown next to the judge's accepted shapes: an id that was not copied verbatim
# cannot resolve back to the record we stored (F1/F3 depend on it).
JUDGE_ECHO_RULE = (
    "Copy evidence_id verbatim from input_evidence_records / input_evidence_refs: no renaming, "
    "prefixing, wrapping or inventing ids. An id that does not resolve to a record we stored "
    "cannot be accepted."
)


JUDGE_ACCEPTANCE_POLICY = (
    "input_evidence_records are the platform's Tool Runtime EvidenceReference records. "
    "After you open the cited artifact or envelope, an intact record with a target binding "
    "is sufficient evidence identity for an observation-level acceptance. Use accepted for an "
    "observation/context row when the opened bytes support it. For a vulnerability, access, "
    "control, or impact claim, use accepted only when the opened bytes support the row and "
    "self_review rules out the counter-hypothesis; use needs_evidence when bytes were not "
    "opened, the record is unresolved, the counter-hypothesis remains open, or the claim exceeds "
    "the observed level. Do not write needs_evidence merely because the evidence id was supplied "
    "by the platform."
)


L3_EVIDENCE_BINDING_POLICY = (
    "Copy evidence ids verbatim from input_evidence_records / input_evidence_refs. "
    "Do not abbreviate them, add an ev: prefix, or invent a new id. An accepted "
    "l3_candidate must cite an exact target-bound evidence id in top-level "
    "evidence_ref_ids and in its evidence_judgements row. Existing web_access "
    "observations may support an L3 candidate when their exact evidence id is copied. "
    "Evidence produced by a tool call in this task is already opened: cite its "
    "evidence_ref directly and do not spend another turn re-reading that artifact. "
    "Never read a login artifact to extract a cookie: session-aware tools attach the recorded "
    "browser session automatically, so omit the cookie argument and call the HTTP tool. "
    "Use resource_read only for prior/input evidence whose compact facts are "
    "insufficient; an acceptance of such an input without this task's read is "
    "downgraded to needs_evidence. Do not place an id in top-level evidence_ref_ids "
    "unless this task produced or opened that exact evidence. Every accepted row must also carry "
    "self_review with a counter_hypothesis and ruled_out=true."
)


#: Nodes that produce or adjudicate claims, so the source behind each claim is
# theirs to declare.  Not every node: a node that only observes has nothing
#: to attribute, and every extra contract line is volatile prompt.
# Nodes that can finish work and therefore owe a closing self-assessment.
#: The proof lanes and the two adjudicating lanes: a node that only observes has no
#: sub-goals to report.
SELF_ASSESSMENT_NODES = frozenset(
    {
        "web_attack_channel_review",
        "l2_hypothesis_generation",
        "l3_safe_validation",
        "command_primitive_verification",
        "l4_control_validation",
        "l5_impact_validation",
        "host_evidence_judge",
        "host_repair_reflection",
    }
)

SOURCE_USAGE_NODES = frozenset(
    {
        "web_attack_channel_review",
        "l2_hypothesis_generation",
        "l3_safe_validation",
        "command_primitive_verification",
        "l4_control_validation",
        "l5_impact_validation",
        "host_evidence_judge",
    }
)
#: The shape the source attribution takes: one row per claim of the turn, with
#: the lookup that informed it and what that lookup said.  A claim that used no
#: source says why -- that is the difference between "no lookup was needed" and
#: "nobody looked".
SOURCE_USAGE_SHAPE: list[dict[str, Any]] = [
    {
        "claim_id": "the channel / finding / unit this row is about",
        "class": "the class that claim is about (when it has one)",
        "sources": ["skill|knowledge|online_search|external_mcp"],
        "query": "what you looked up",
        "outcome": "one line: what the source told you, and how it changed the claim",
        "no_source_reason": "fill this when sources is empty instead of leaving the row blank",
    }
]
SOURCE_USAGE_BOUNDARY = (
    "Declare the source behind each claim of this turn in source_usage.  No source is "
    "required -- an internal reflection, a direct observation or a mechanical derivation "
    "needs none -- but a claim with no source must say why (no_source_reason), and a source "
    "you name must be one you actually consulted.  Read these on demand: search the skill "
    "library, the knowledge base, the live web or the configured MCP tools when a claim "
    "turns on something you are unsure of, and record what came back."
)


def _node_output_contract_worker_variant(base: dict[str, Any], worker_kind: str, task: dict[str, Any], envelope: dict[str, Any]) -> dict[str, Any] | None:
    if worker_kind == "skill_distiller":
        return {
            **base,
            "node_required_refs": ("skill_draft", "distillation_basis"),
            "accepted_shapes": {
                "skill_draft": {
                    "name": "stable-lowercase-name",
                    "title": "Reusable strategy title",
                    "summary": "Target-independent summary",
                    "technologies": ["..."],
                    "services": ["..."],
                    "vulnerability_families": ["..."],
                    "reasoning_steps": ["..."],
                    "tool_sequence": ["capability intent, not a target-specific command"],
                    "failure_repairs": ["..."],
                    "negative_lessons": ["failed path and why it failed"],
                    "evidence_requirements": ["..."],
                    "scope_constraints": ["..."],
                    "tags": ["..."],
                    "source_observation_refs": ["evidence/tool-envelope/checkpoint ref"],
                },
                "distillation_basis": {
                    "successful_path_refs": ["..."],
                    "failed_path_refs": ["..."],
                    "generalization_rationale": "...",
                },
            },
            "review_boundary": "Do not self-approve. A separate Skill Reviewer Agent and Human Gate decide publication readiness.",
        }
    if worker_kind == "skill_reviewer":
        return {
            **base,
            "node_required_refs": ("skill_name", "review_verdict"),
            "accepted_shapes": {
                "skill_name": "proposal name",
                "review_verdict": {
                    "decision": "approve|revise|reject",
                    "confidence": 0.0,
                    "generalizable": False,
                    "evidence_trace_complete": False,
                    "target_redacted": False,
                    "secret_free": False,
                    "scope_safe": False,
                    "issues": ["..."],
                    "suggested_changes": ["..."],
                    "failure_lessons_preserved": False,
                    "rationale": "...",
                },
            },
            "review_boundary": "Review independently from the Distiller output. Never publish; return a verdict for Human Gate review.",
        }
    if worker_kind == "evidence_judge":
        metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        judge_base = {
            key: value
            for key, value in base.items()
            if key
            not in {
                "mode_change_request",
                "proposed_probe_specs",
                "retrieval_decision",
                "risk_mode_escalation_rule",
            }
        }
        # Judge only the focused proof/candidate evidence, never every raw
        # observation. Real runs produced 60+ observation refs and the model
        # could not emit one judgement per ref, deferring the node repeatedly.
        input_evidence_refs = list(_strings(metadata.get("input_evidence_refs") or task.get("evidence_refs")))[:12]
        return {
            **judge_base,
            "node_required_refs": ("evidence_judgements", "judgement_counts"),
            "source_usage": [dict(row) for row in SOURCE_USAGE_SHAPE],
            "source_usage_boundary": SOURCE_USAGE_BOUNDARY,
            "input_evidence_refs": input_evidence_refs,
            "input_evidence_records": _judge_input_records(envelope, task),
            "evidence_echo_rule": JUDGE_ECHO_RULE,
            "acceptance_policy": JUDGE_ACCEPTANCE_POLICY,
            "accepted_shapes": {
                "judgement_counts": {
                    "accepted": 0,
                    "needs_evidence": 0,
                    "rejected": 0,
                    "downgraded": 0,
                    "refuted": 0,
                    "inconclusive": 0,
                    "other": 0,
                    "total": 0,
                },
                "evidence_judgements": [
                    {
                        "evidence_id": "one exact id from input_evidence_refs",
                        "level": "observation|l3_candidate|command_primitive|l4_control|l5_impact",
                        "status": "accepted|rejected|needs_evidence|downgraded",
                        "information_source": "observation",
                        "reason": "short conclusion grounded in the resource you opened in this task",
                        # an acceptance carries its own counter-hypothesis.
                        "self_review": {
                            "counter_hypothesis": "what else could explain the same bytes?",
                            "ruled_out": True,
                        },
                    }
                ]
            },
            "cardinality": (
                "Return exactly one compact judgement for every input_evidence_ref, and cite "
                "only evidence you opened in this task."
            ),
            "count_boundary": (
                "judgement_counts must be derived from the evidence_judgements rows in the "
                "same response. The summary may explain the result, but these structured "
                "counts are the authoritative statement used for consistency checks."
            ),
            "final_response_boundary": (
                "Do not repeat resource_read calls, tool_calls, artifact contents or analysis. "
                "After the reads complete, emit only the required JSON object. "
                "Open every evidence you intend to accept with resource_read(netsec://tool-result-envelope/"
                "<id>) or its artifact URI first: a judgement citing evidence this task never opened is "
                "downgraded to needs_evidence and re-asked, because a verdict about unread bytes is not "
                "a verdict.  Every row you accept must also carry self_review with a counter-hypothesis you "
                "ruled out; an acceptance without one is downgraded and re-asked. Once the exact supplied "
                "evidence record is opened, intact, target-bound, and supports an observation, accepted is "
                "the correct observation-level verdict; do not defer it to a later stage."
            ),
        }
    if worker_kind == "passive_recon":
        return {
            **base,
            "node_required_refs": ("asset_discoveries",),
            "accepted_shapes": {
                "asset_discoveries": [
                    {
                        "asset_type": "root_domain|subdomain|url|ip|cidr|asn|service",
                        "value": "normalized target value",
                        "source_id": "tool or citation id",
                        "source_type": "passive_osint|operator_scope|certificate|dns",
                        "source_uri": "optional cited source URI",
                        "risk_flags": ["optional boundary flags"],
                    }
                ]
            },
            "final_response_boundary": (
                "asset_discoveries is mandatory: aggregate the subfinder/amass/dns observations "
                "already recorded in this conversation into one array. If no new in-scope "
                "discovery was observed, emit an empty array [] - never omit the key. Do not "
                "re-run discovery tools purely to satisfy the contract."
            ),
            "commit_boundary": "The control plane re-validates scope and stores every discovery as a candidate; the model cannot approve assets.",
        }
    if worker_kind == "dns_ownership":
        return {
            **base,
            "node_required_refs": ("asset_discoveries", "ownership_conclusions"),
            "accepted_shapes": {
                "asset_discoveries": [
                    {
                        "asset_type": "root_domain|subdomain|url|ip|cidr|asn|service",
                        "value": "normalized target value",
                        "source_id": "tool or citation id",
                        "source_type": "passive_osint|operator_scope|certificate|dns",
                        "source_uri": "optional cited source URI",
                        "risk_flags": ["optional boundary flags"],
                    }
                ],
                "ownership_conclusions": [
                    {
                        "host": "host or asset value",
                        "owner": "first-party/third-party/CDN/WAF/SaaS",
                        "confidence": 0.0,
                        "evidence_refs": ["ev:* or tool envelope ids"],
                        "boundary_flags": ["optional flags"],
                    }
                ],
            },
            "commit_boundary": "The control plane re-validates scope and stores discoveries as candidates; ownership conclusions never promote assets without operator approval.",
        }
    if worker_kind == "safe_validation":
        return {
            **base,
            "node_required_refs": ("validation_results",),
            "accepted_shapes": {
                "validation_results": [
                    {
                        "channel": "<known or target-specific class>",
                        "url": "exact target URL",
                        "param": "exact param when applicable",
                        "verdict": "confirmed|refuted|unresolved|needs_evidence",
                        "evidence_ref_ids": ["evidence ref ids that support the verdict"],
                        "reason": "short evidence-grounded conclusion",
                    }
                ]
            },
            "analysis_checklist": (
                "Validate only the assigned candidate channel with low-impact probes. Confirm or refute with "
                "exact url/param/method and evidence refs; never execute destructive payloads."
            ),
            "final_response_boundary": (
                "Emit the validation_results list even when the channel is refuted or unresolved; "
                "never return an empty contract."
            ),
        }
    if worker_kind in {"web_surface", "technology_waf"}:
        return {
            **base,
            "node_required_refs": ("web_assessment",),
            "accepted_shapes": {
                "web_assessment": {
                    "web_surface": {
                        "urls": ["https://approved.example/"],
                        "observed_paths": ["/login"],
                        "api_endpoints": ["/api/v1"],
                        "api_specs": ["/api/v1/swagger.json"],
                        "admin_interfaces": ["/admin"],
                        "login_interfaces": ["/login"],
                        "upload_endpoints": ["/upload"],
                        "security_headers": {"strict-transport-security": "absent|present|invalid", "content-security-policy": "absent|present", "x-frame-options": "absent|present", "x-content-type-options": "absent|present"},
                        "cors": "optional CORS observation",
                        "tls": "optional TLS/certificate observation",
                        "exposure_signals": ["header or behavior fact"],
                        "technologies": ["technology"],
                        "waf": "optional WAF",
                        "cdn": "optional CDN",
                        "error_behavior": ["error page / stack trace / framework default page fact"],
                        "services": ["https:443"],
                        "service_observations": [
                            {
                                "service_id": "obs-1",
                                "host": "approved.example",
                                "port": 443,
                                "service": "https",
                                "scheme": "https",
                                "url": "https://approved.example/",
                                "status_code": 200,
                                "title": "Example title",
                                "technologies": [],
                                "source_tool": "curl_http_probe",
                                "evidence_refs": [],
                            }
                        ],
                        "screenshots": [],
                    },
                    "coverage": [
                        {
                            "item": "service_identification|tech_fingerprint|content_discovery|api_discovery|auth_surface|upload_surface|security_headers|cors|tls|error_behavior|input_surface|<target_specific_class>_candidates|known_cve_candidates|subdomain_takeover_candidates",
                            "status": "observed|not_found|not_applicable|blocked",
                            "note": "short evidence-backed note",
                        }
                    ],
                    "relations": [],
                    "candidate_findings": [
                        {
                            "finding_id": "candidate:<stable-id>",
                            "title": "short title",
                            "category": "a known class or a target-specific class supported by these observations; use unclassified/other only for context",
                            "severity_signal": "info|low|medium|high|critical",
                            "stage_cap": "l3_candidate",
                            "channel_type": "form|query_param|json_body|xml_body|upload|header|cookie|path|api|redirect_param|template_input|file_download",
                            "url": "exact URL with the parameter",
                            "param": "parameter or input name",
                            "method": "GET|POST|PUT|PATCH|DELETE",
                            "evidence_refs": [],
                        }
                    ],
                    "evidence_refs": [],
                }
            },
            "coverage_checklist": (
                "Cover the full Web attack surface at observation level and record each item in web_assessment.coverage: "
                "(1) service identification (ports -> HTTP/TLS, redirects, virtual hosts); "
                "(2) technology fingerprinting (server/framework/language/frontend, WAF/CDN); "
                "(3) content discovery (robots.txt, sitemap, common paths, backups, .git/.env, admin/login, API endpoints and specs); "
                "(4) auth and upload surfaces; "
                "(5) security headers (HSTS/CSP/X-Frame-Options/X-Content-Type-Options), CORS and TLS observations; "
                "(6) error behavior (stack traces, framework default pages, verbose messages); "
                "(7) observable input surfaces and behaviour-derived class hypotheses, using a known class or a "
                "target-specific class; record each concrete surface with channel_type, exact url, param and "
                "method and leave context-only surfaces unclassified until a mechanism is evidenced; "
                "(8) known-CVE candidates from component versions (verified later by safe validation) and "
                "subdomain-takeover candidates (dangling CNAME). "
                "Stage 1 is observation-only in safe_mode: no payload delivery and no authentication bypass. "
                "These channels feed capability-directed Stage 2 validation under the selected risk policy. "
                "web_assessment is OPTIONAL as a JSON shape: the deterministic bootstrap already records urls, "
                "services, technologies and coverage. But the content-discovery ACTION is mandatory whenever a live "
                "HTTP(S) service was observed: use a live discovery capability to run at least one bounded "
                "enumeration pass for robots.txt, sitemap, admin/login, API endpoints, "
                "backups and app-specific paths BEFORE finishing, and record the discovered endpoints in "
                "web_assessment.web_surface.observed_paths/api_endpoints/admin_interfaces/login_interfaces/upload_endpoints "
                "or as candidate_findings with exact url/param/method/channel_type. Do not re-probe URLs already "
                "covered, and do not loop tools to satisfy a schema; but do not close the node with zero "
                "content-discovery coverage on a live web service - that is a coverage failure. "
                "Do not re-emit candidate_findings for version disclosure, missing security headers, or WAF/CDN "
                "presence: those are already produced by the deterministic fingerprint/bootstrap pass. LLM "
                "candidate_findings should be template-out findings (injection channels, exposure, unusual "
                "behavior) that the deterministic pass cannot see."
            ),
            "commit_boundary": (
                "Only approved task target_asset_ids are committed. Candidate findings stay capped below verified Host proof "
                "unless target-bound EvidenceReference records support promotion."
            ),
        }
    if worker_kind == "attack_correlator":
        return {
            **base,
            "node_required_refs": ("attack_paths",),
            "accepted_shapes": {
                "attack_paths": [
                    {
                        "path_id": "path:<stable-id>",
                        "title": "short attack-chain title",
                        "rationale": "why this chain is plausible given assets/tech/WAF/findings",
                        "confidence": 0.0,
                        "priority": "high|medium|low",
                        "asset_ids": ["involved approved asset ids"],
                        "finding_ids": ["candidate finding ids"],
                        "chain": [
                            {
                                "order": 1,
                                "kind": "asset|service|channel|control|impact",
                                "value": "host/service/channel",
                                "asset_id": "asset id when applicable",
                                "detail": "short fact",
                            }
                        ],
                        "validation_sequence": [
                            {
                                "tool": "<tool chosen from the live catalog by declared capability>",
                                "gate": "manual_review",
                                "command": "exact command template",
                                "notes": "what to confirm",
                            }
                        ],
                        "skill_refs": [],
                        "knowledge_refs": [],
                    }
                ]
            },
            "analysis_checklist": (
                "Synthesize the approved assets, Web/API surface, technologies, WAF/CDN, candidate findings and "
                "deterministic clusters into concrete attack-chain hypotheses. For each path state the chain "
                "(root -> host -> service -> channel -> validation), why it is plausible, what makes it high "
                "priority, and the exact validation sequence with tools and human gates. Do not invent assets or "
                "findings absent from the provided context; prefer a few high-quality paths over many weak ones. "
                "Emit the complete attack_paths list even when some paths are blocked by WAF or evidence gaps - "
                "mark them as blocked in the rationale instead of returning an empty contract."
            ),
            "commit_boundary": (
                "Paths stay hypotheses; execution remains gated by Stage 2 policy and approved scope."
            ),
        }
    return None


def _node_output_contract_node_variant(
    base: dict[str, Any],
    node_id: str,
    envelope: dict[str, Any],
    task: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    if node_id in SELF_ASSESSMENT_NODES:
        # F18/F25: a node that can finish (or fail to finish) work states its own
        # closing assessment.  Advisory by construction -- the evidence rules still
        # decide -- but it is the honest input for a repair route.
        base = {
            **base,
            "node_self_assessment": {
                "completed": ["sub-goals this node actually finished"],
                "not_completed": ["sub-goals it did not finish (this is what a repair route reads)"],
                "next_step_suggestion": "what you would do next, in one line",
                "confidence": 0.0,
            },
            "node_self_assessment_boundary": (
                "State your own closing assessment. It is not a verdict: an accepted/degraded "
                "claim still needs the evidence rules. Do not pad `completed` -- name what the "
                "recorded evidence supports, and put the rest in `not_completed`."
            ),
        }
    if node_id in SOURCE_USAGE_NODES:
        # F6/F13: the claim-producing and claim-adjudicating nodes say which source
        # each claim leaned on, and are told to look things up on demand.  This is
        # context plus a recording shape -- never a gate: a claim with no source is
        # legitimate, an unexplained one is the reading.
        base = {
            **base,
            "source_usage": [dict(row) for row in SOURCE_USAGE_SHAPE],
            "source_usage_boundary": SOURCE_USAGE_BOUNDARY,
        }
    if node_id == "host_evidence_judge":
        context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
        extra_context = (
            context_refs.get("extra_context")
            if isinstance(context_refs.get("extra_context"), dict)
            else {}
        )
        proof_candidates = extra_context.get("proof_candidates")
        judgement_queue = extra_context.get("judgement_queue")
        # The Host judge runs on the persistent Run Agent (worker_kind
        # ``host_pentest``), so the ``evidence_judge`` worker variant never
        # applied to it: the node had **no output contract at all**.  Measured
        # r20 (2026-09-16): the judge reported "reviewed 13 Host proof ref(s)"
        # with a payload carrying neither ``evidence_judgements`` nor
        # ``channel_verdicts``, the turn still counted as completed, and the run
        # closed with ``judged=0/35`` and ``accepted=0`` -- the acceptance
        # authority acting without ever stating a verdict.
        #
        # Missing judgements are now an incomplete contract (the existing
        # bounded contract retry owns the corrective turn), and the accepted
        # shapes name exactly the fields the ledger reads, so the model's
        # natural vocabulary *is* the contract instead of a second dialect.
        return {
            **base,
            "node_required_refs": ("evidence_judgements", "judgement_counts"),
            "input_evidence_records": _judge_input_records(envelope, task or {}),
            **(
                {"proof_candidates": [dict(item) for item in proof_candidates[:8] if isinstance(item, dict)]}
                if isinstance(proof_candidates, list) and proof_candidates
                else {}
            ),
            **(
                {"judgement_queue": [dict(item) for item in judgement_queue[:48] if isinstance(item, dict)]}
                if isinstance(judgement_queue, list) and judgement_queue
                else {}
            ),
            "evidence_echo_rule": JUDGE_ECHO_RULE,
            "acceptance_policy": JUDGE_ACCEPTANCE_POLICY,
            "accepted_shapes": {
                "judgement_counts": {
                    "accepted": 0,
                    "needs_evidence": 0,
                    "rejected": 0,
                    "downgraded": 0,
                    "refuted": 0,
                    "inconclusive": 0,
                    "other": 0,
                    "total": 0,
                },
                "evidence_judgements": [
                    {
                        "channel_id": "the channel judged (exact id from attack_channels / work orders)",
                        "claim_id": "alias for channel_id",
                        "class": "the vulnerability class judged (category / vulnerability_class also accepted)",
                        "proof_lane_id": "copy the lane id from judgement_queue when present",
                        "status": "accepted|needs_evidence|refuted|inconclusive",
                        "evidence": "target-bound evidence ids that decide it (list, or one comma-separated string)",
                        "evidence_ref": "alias for evidence",
                        # the class's standard is applied to these shapes, so
                        # the contract has to name the field.  The vocabulary is
                        # the worker-visible one -- no threshold
                        # is published here.
                        "evidence_shape": "readback|differential|callback|cross_identity|browser_execution|"
                        "state_change_readback|credential_accepted|unauthenticated_reachable|"
                        "version_association|other:<name it>",
                        "sensitivity_basis": "for an exposure/access claim: why this content or object is not "
                        "meant to be public (list, or one string) -- the platform asks for the basis, never for "
                        "particular wording",
                        "missing": "what would make it acceptable when the answer is needs_evidence",
                        "reason": "one sentence grounded in the resource you opened in this task, not in the channel name",
                        # an acceptance carries its own counter-hypothesis.
                        "self_review": {
                            "counter_hypothesis": "what else could explain exactly these bytes?",
                            "ruled_out": True,
                            "missing": ["what would rule it out, when it is not ruled out"],
                        },
                    }
                ],
                "judgement_queue": [
                    {
                        "channel_id": "copy this exact id",
                        "category": "the class to judge",
                        "proof_lane_id": "the class's proof lane, when present",
                        "endpoint": "target endpoint",
                        "parameter": "parameter or empty string",
                        "method": "HTTP method",
                        "evidence_refs": ["target-bound evidence ids already read, when present"],
                        "proof_ref": "proof ref when this row came from L4/L5",
                    }
                ],
                "channel_verdicts": [
                    {
                        "channel": "same channel id ('<id>|<class>' is accepted; the first segment is the id)",
                        "verdict": "confirmed|refuted|unresolved",
                        "class": "the class judged",
                        "proof_lane_id": "copy from judgement_queue when present",
                        "evidence": "target-bound evidence ids",
                        "evidence_shape": "as above (required when you confirm)",
                        "sensitivity_basis": "as above (required for an exposure/access claim)",
                        "note": "why",
                    }
                ],
            },
            "judgement_boundary": (
                "A judgement is the deliverable: one row per channel you were asked to judge.  A confirmed "
                "verdict without target-bound evidence is not acceptance; it is needs_evidence.  Never restate "
                "an observation as a finding.  A confirmed verdict must also name the evidence *shape* it rests "
                "on (evidence_shape: readback / differential / callback / cross_identity / browser_execution / "
                "state_change_readback / credential_accepted / unauthenticated_reachable) -- the class's standard "
                "is applied to that shape, so a confirmation that does not state one is recorded as "
                "needs_evidence (insufficient_evidence_shape / evidence_shape_unstated) and comes back to you.  "
                "For an exposure or access verdict, also state sensitivity_basis: why this content or object is "
                "not meant to be public.  Open every evidence you intend to accept with "
                "resource_read(netsec://tool-result-envelope/<id>) or its artifact URI first: a judgement "
                "citing evidence this task never opened is downgraded to needs_evidence and re-asked, "
                "because a verdict about unread bytes is not a verdict."
                "  Every vulnerability, access, control, or impact row you accept must also carry "
                "self_review: name the counter-hypothesis that would explain the same bytes another "
                "way and say whether you ruled it out.  An observation/context row does not need this "
                "review, but it still needs opened, target-bound evidence.  A proof acceptance without "
                "a ruled-out counter-hypothesis is downgraded to needs_evidence -- the platform asks "
                "again rather than accepting it."
            ),
            "proof_lane_boundary": (
                "When judgement_queue carries proof_lane_id, copy it verbatim into every "
                "evidence_judgement and channel_verdict for that channel. Judge the row "
                "against that lane's evidence shapes; a class/lane mismatch is a new claim, "
                "not an acceptance of the queued one."
            ),
            "count_boundary": (
                "judgement_counts must count the evidence_judgements and channel_verdicts rows "
                "in the same response; confirmed counts as accepted and unresolved counts as "
                "inconclusive. The summary may explain the result, but these structured counts "
                "are the authoritative statement used for consistency checks."
            ),
            **(
                {
                    "judgement_queue_channel_ids": [
                        str(row.get("channel_id") or "")
                        for row in judgement_queue
                        if isinstance(row, dict) and str(row.get("channel_id") or "").strip()
                    ],
                    "judgement_queue_boundary": (
                        "For every judgement_queue row, emit one evidence_judgement. Copy channel_id "
                        "and proof_lane_id verbatim as the claim identity, state the vulnerability class, choose "
                        "accepted/needs_evidence/refuted/inconclusive, and provide self_review. "
                        "Rows with an evidence_ref must cite one exact id; rows without evidence are "
                        "needs_evidence, never accepted. Use the same channel_id for every evidence "
                        "level of the same vulnerability. Do not omit channel, observation, or proof rows."
                        " Emit the rows in the same order as judgement_queue_channel_ids; "
                        "judgement_id and claim are not channel identities."
                    )
                }
                if isinstance(judgement_queue, list) and judgement_queue
                else {}
            ),
        }
    if node_id == "l2_hypothesis_generation":
        channels = tuple(
            ((envelope.get("context_refs") or {}).get("attack_channels") or ())
            if isinstance(envelope.get("context_refs"), dict)
            else ()
        )
        context_refs_for_contract = (
            envelope.get("context_refs")
            if isinstance(envelope.get("context_refs"), dict)
            else {}
        )
        scope_for_contract = (
            context_refs_for_contract.get("scope")
            if isinstance(context_refs_for_contract.get("scope"), dict)
            else {}
        )
        extra_context_for_contract = (
            context_refs_for_contract.get("extra_context")
            if isinstance(context_refs_for_contract.get("extra_context"), dict)
            else {}
        )
        required_category_names = sorted(
            l2_required_categories(
                scope_for_contract.get("objectives")
                or scope_for_contract.get("objective")
            )
        )
        return {
            **base,
            "node_required_refs": ("hypotheses", "work_orders"),
            "accepted_shapes": {
                "hypothesis_refs": ["hypothesis:<stable-id>"],
                "work_order_refs": ["<copy channel_id verbatim from attack_channels>"],
                "hypotheses": [
                    {
                        "id": "hypothesis:<stable-id>",
                        "title": "...",
                        "class": "known class or a named target-specific class",
                        "claim": "the falsifiable vulnerability claim",
                        "mechanism": "the target-specific causal path that could make the claim true",
                        "observation_refs": ["exact evidence/channel/finding refs used to form this hypothesis"],
                        "preconditions": ["facts that must hold before the hypothesis can be tested"],
                        "expected_effect": "observable effect if the hypothesis is true",
                        "evidence_shapes": ["observable evidence needed, e.g. differential/readback/callback/browser_execution"],
                        "falsification_criteria": ["observable result that would refute the hypothesis"],
                        "capability_requirements": ["generic capabilities needed, e.g. authenticated_session/response_comparison"],
                        "required_proof_depth": [],
                        "confidence": 0.0,
                        "rationale": "...",
                        "ttp": "...",
                    }
                ],
                "work_orders": [
                    {
                        "id": "<copy channel_id verbatim from attack_channels>",
                        "hypothesis_id": "copy the exact hypothesis id this order tests",
                        "category": "known class or a named target-specific class",
                        "mechanism": "copy or refine the hypothesis mechanism",
                        "observation_refs": ["exact source observation refs"],
                        "preconditions": ["facts that must be established before the bounded experiment"],
                        "expected_effect": "observable effect that distinguishes true from false",
                        "evidence_shapes": ["evidence needed to support or refute the claim"],
                        "falsification_criteria": ["observable result that would refute the claim"],
                        "capability_requirements": ["generic capabilities needed; tools are selected from the live catalog"],
                        "required_proof_depth": [],
                        "confidence": 0.0,
                        "objective": "...",
                        "validation_strategy": "bounded capability-directed experiment; name the initial tool/mode and exact target",
                        "channel_id": "<copy channel_id verbatim from attack_channels; this is the identity, never invent one>",
                        "channel_url": "exact URL from attack_channels when validating a web channel",
                    }
                ],
            },
            "channel_work_order_requirement": (
                "Every attack_channel handed off from Stage 1 (channel_type/url/param/method) must be covered by at "
                "least one work_order whose channel_finding_id or channel_url matches it. The work_order must carry "
                "the hypothesis's mechanism, preconditions, expected effect, evidence shapes, falsification criteria "
                "and capability requirements. This contract is class-neutral: it does not prescribe a tool sequence "
                "for a vulnerability class, and the executing agent must be able to choose or replace tools based on "
                "the observed mechanism and evidence. A channel without a matching work order is a contract failure."
            )
            if channels
            else None,
            "hypothesis_contract_requirement": (
                "Each hypothesis and work_order must be independently interpretable and falsifiable. Require a stable "
                "id, concrete vulnerability class, target-specific mechanism, observation refs, preconditions, "
                "expected effect, evidence shapes, falsification criteria, capability requirements, required proof "
                "depth and numeric confidence in [0,1]. The proof-depth list is a deliberate subset of "
                f"{list(PROOF_DEPTH_REQUIREMENTS)}; an empty list means the bounded validation result is terminal. "
                "A class outside the fixed vocabulary is allowed only when its mechanism is "
                "explicit; unclassified/unknown/other are never proof classes. Do not turn an observation, technology "
                "fingerprint or reachability fact into a vulnerability claim without a stated mechanism. This contract "
                "is class-neutral: it does not prescribe a tool sequence for a vulnerability class."
            ),
            "work_order_category_requirement": (
                "Every work_order MUST declare `category` as a concrete vulnerability class. A generic objective or "
                "next_action that mentions several classes does not cover them; emit one structured work_order per "
                "class you intend to validate, or record an explicit no-surface reason for that class. A class "
                "outside the fixed vocabulary is allowed only when `mechanism` states the target-specific attack "
                "mechanism; do not use unclassified/unknown/other as a class. When the objective is explicit, both "
                "hypotheses and work orders must stay inside its execution categories; prerequisites may establish "
                "access but may not be reported as findings."
            ),
            "authenticated_surface_requirement": (
                "If credential_accepted_refs and authenticated_surface_refs exist, the session is available: "
                "an endpoint requiring authentication is reachable work, not a reason to stop. Enumerate the "
                "authenticated modules/input points before closing L2, and carry the session/cookie evidence "
                "into the work orders that need it."
            ),
            "category_coverage_requirement": (
                "For an interactive Web target, cover every class named by this run's objective and every "
                "class supported by an observed surface and an explicit mechanism. When the objective names "
                "no class, prioritize hypotheses with the strongest target evidence rather than a fixed list "
                "of common labels; known and target-specific classes both require a concrete work order. For "
                "a required class with no observable surface, record an explicit no-surface reason. Classes "
                "outside the objective are out of scope and must not be invented."
            ),
            **(
                {"objective_category_allowlist": required_category_names}
                if required_category_names
                else {}
            ),
            "classification_candidate_requirement": (
                "classification_candidates are observed target surfaces with no declared vulnerability "
                "class. Treat them as evidence-bearing context, not vulnerabilities and not executable "
                "generic channels. If the observed structure supports a class allowed by the objective, "
                "emit a falsifiable hypothesis plus work_order whose observation_refs identify that surface. "
                "Otherwise leave it unexecuted; never infer a class from the endpoint name."
            )
            if extra_context_for_contract.get("classification_candidates")
            else None,
            "work_order_budget_boundary": (
                "One work order covers all alias ids for the same endpoint/class/method/parameter; do not "
                "create parallel orders for obligation aliases. Emit at most 8 semantically distinct, "
                "high-priority work orders. Park lower-priority distinct work in repair_actions instead of "
                "expanding this node's proof loop."
            ),
        "no_channel_guidance": (
            None
            if channels
            else (
                "No Stage-1 attack channel was handed off. Do NOT return an empty contract: derive "
                "mechanism-specific hypotheses from the observed request/response behaviour, endpoint shapes, "
                "state transitions, trust boundaries and data flows. Known and target-specific classes are "
                "both valid only when the mechanism is explicit. Emit at least 2-4 hypotheses and matching "
                "work_orders with validation strategies (which tool/mode and exact URL) even though no "
                "candidate finding id exists; mark channel_finding_id as derived-from-surface."
            )
        ),
    }
    if node_id == "web_attack_channel_review":
        channels = tuple(
            ((envelope.get("context_refs") or {}).get("attack_channels") or ())
            if isinstance(envelope.get("context_refs"), dict)
            else ()
        )
        return {
            **base,
            "node_required_refs": ("work_orders",),
            "accepted_shapes": {
                "work_order_refs": ["<copy channel_id verbatim from attack_channels>"],
                "work_orders": [
                    {
                        "id": "<copy channel_id verbatim from attack_channels>",
                        # The class is what the registration, the required
                        # depth and the per-class coverage reading are all keyed
                        # by.  Measured on r12/r13 (2026-09-16): the model wrote
                        # work orders with ``family`` but no class, so every
                        # registered channel stayed ``unclassified`` and the
                        # depth table fell through to its strictest default.
                        # Copy these two verbatim from the attack_channels list:
                        # `channel_id` is the identity the registry binds the
                        # verdict to and `category` is the class the depth table
                        # is keyed by.  Inventing either makes the channel
                        # unclosable (r14: 11 channels, 0 judged, 0 confirmed).
                        "channel_id": "<copy `channel_id` verbatim from attack_channels>",
                        "category": "<copy `category` verbatim from attack_channels; the vulnerability class the depth table is keyed by>",
                        "channel_finding_id": "candidate:<id> from attack_channels",
                        "channel_url": "exact URL from attack_channels",
                        "channel_type": "surface kind that carries it, e.g. query_param|form|upload|header|cookie|path",
                        "hypothesis_id": "copy from attack_channels when present; empty when the channel has no shared hypothesis",
                        "evidence_level": "copy from attack_channels when present",
                        "evidence_level_cap": "copy from attack_channels when present",
                        "evidence_criteria": ["copy from attack_channels when present"],
                        "validation_strategy": "tool/mode + exact request shape",
                        "evidence_standard": "what proves or refutes this channel",
                    }
                ],
            },
            "hypothesis_contract_requirement": (
                "When an attack_channel carries the shared Hypothesis contract "
                "(hypothesis_id, evidence_level, evidence_level_cap, evidence_criteria, "
                "falsification_criteria), copy those fields into its work order verbatim. "
                "Do not restate them as a different class, evidence level, or proof standard; "
                "the Host proof lane routes and judges against the contract that Stage 1 handed off."
            ),
            "work_order_category_requirement": (
                "Every work order MUST declare `category` as a vulnerability class (the ledger vocabulary). "
                "`channel_type` is the surface kind, never the class. If you cannot name the class from the "
                "observed surface, emit `category: \"unclassified\"` and say what evidence would decide it — "
                "an undeclared class makes the channel unclosable and is a contract failure."
            ),
            "channel_work_order_requirement": (
                "Every attack_channel must have a work_order. This node binds work orders only; it does not execute "
                "target-facing probes. A channel without a matching work order is a contract failure and the node "
                "must retry with the missing channel explicitly addressed."
            )
            if channels
            else None,
        }
    if node_id == "web_existence_validation":
        return {
            **base,
            "node_required_refs": ("web_existence_refs", "channel_verdicts"),
            "accepted_shapes": {
                "web_existence_refs": ["web_existence:<stable-id>"],
                "web_existence": [
                    {
                        "id": "web_existence:<id>",
                        "channel_finding_id": "candidate:<id>",
                        "url": "exact URL",
                        "method": "GET|POST|...",
                        "params": "query/body shape",
                        "probe": "curl request pair | nuclei template id | ffuf wordlist",
                        "baseline_status": 200,
                        "probe_status": 200,
                        "status_delta": "identical|different",
                        "evidence_ref": "ev:<target-bound-id>",
                    }
                ],
                "channel_verdicts": [
                    {
                        "channel_finding_id": "candidate:<id>",
                        "verdict": "confirmed|refuted|unresolved",
                        "reason": "cite request-pair delta or exact response marker",
                        "evidence_ref": "ev:<target-bound-id>",
                        "attempted_alternatives": ["tool/params tried before this verdict (required for refuted)"],
                        "repair_actions": ["next tool/session/method change (required for unresolved)"],
                    }
                ],
            },
            "verdict_rule": (
                "confirmed requires a target-facing request-pair delta (status/body/content-length differs with a "
                "controlled probe) AND a target-bound evidence_ref; refuted requires an explicit negative result AND at least one bounded probe "
                "tool evidence ref plus the attempted_alternatives list; unresolved means the probe failed or "
                "evidence is ambiguous and MUST carry repair_actions (change tool, params, session or method). "
                "A verdict without these fields is treated as incomplete and will not finish the node."
            ),
        }
    if node_id == "web_access_validation":
        return {
            **base,
            "node_required_refs": ("web_access_refs", "l3_candidate_refs", "channel_verdicts"),
            "accepted_shapes": {
                "web_access_refs": ["web_access:<stable-id>"],
                "credential_accepted_refs": ["ev:<target-bound-id>"],
                "authenticated_surface_refs": ["authenticated_surface:<stable-id>"],
                "l3_candidate_refs": [
                    {
                        "id": "candidate:<stable-id>",
                        "channel_ref": "channel:<stable-id>",
                        "class": "<known or target-specific class>",
                        "url": "exact URL",
                        "method": "GET|POST|...",
                        "parameter": "parameter or empty string",
                        "evidence_ref": "ev:<target-bound-id>",
                        "credential_accepted": "true only when this candidate proved an accepted login/session",
                        "authenticated_surface": [
                            {
                                "id": "authenticated_surface:<id>",
                                "url": "exact authenticated URL",
                                "input_surface": "form|parameter|upload|api",
                                "evidence_ref": "ev:<target-bound-id>",
                            }
                        ],
                    }
                ],
                "web_access_validations": [
                    {
                        "id": "web_access:<id>",
                        "channel_finding_id": "candidate:<id>",
                        "url": "exact URL",
                        "method": "GET|POST|...",
                        "payload": "exact payload value you actually used (optional, recommended on confirmed verdicts so the system can learn it)",
                        "payload_class": "<class or target-specific mechanism name (optional)>",
                        "request_pairs": [
                            {
                                "label": "unauthenticated vs authenticated | objectA vs objectB | baseline vs payload",
                                "delta": "status/body/field-level difference",
                                "evidence_ref": "ev:<target-bound-id>",
                            }
                        ],
                        "verdict": "confirmed|refuted|unresolved",
                        "credential_accepted": "true|false",
                        "shape": "credential_accepted|unauthenticated_reachable|response_delta",
                        "authenticated_surface": [
                            {
                                "id": "authenticated_surface:<id>",
                                "url": "exact authenticated URL",
                                "input_surface": "form|parameter|upload|api",
                                "evidence_ref": "ev:<target-bound-id>"
                            }
                        ],
                    }
                ],
                "channel_verdicts": [
                    {
                        "channel_finding_id": "candidate:<id>",
                        "verdict": "confirmed|refuted|unresolved",
                        "reason": "cite exact request pair and response delta",
                        "evidence_ref": "ev:<target-bound-id>",
                        "attempted_alternatives": ["tool/params tried before this verdict (required for refuted)"],
                        "repair_actions": ["next tool/session/method change (required for unresolved)"],
                    }
                ],
            },
            "verdict_rule": (
                "confirmed requires target-side response deltas (authorization bypass, sensitive data returned for "
                "object B or without auth, injection echo) or browser-observed behavior, AND a target-bound "
                "evidence_ref; refuted requires explicit "
                "negative evidence AND at least one bounded probe tool evidence ref plus the attempted_alternatives "
                "list; unresolved MUST carry repair_actions (change tool, params, session, or method) instead of a "
                "finding. Client-side hints alone are hypotheses. A verdict without these fields will not finish the node."
            ),
            "channel_coverage_requirement": (
                "If credential_accepted is true or shape is credential_accepted, do NOT finish after the login "
                "redirect. Use the established session/cookie jar to enumerate the authenticated entry page and "
                "its linked input surfaces, emit authenticated_surface_refs for every discovered module/input "
                "endpoint, and bind each one to exact evidence. Only then may this node complete. "
                "Do NOT finish this node with only auth-wall or content-discovery evidence. Validate EVERY "
                "attack_channel listed in context_refs AND every input surface you discover or confirm during "
                "this node. Bind each newly discovered surface as a work_order/channel first. For each order, "
                "use its declared mechanism, preconditions, expected effect, evidence shapes and capability "
                "requirements to choose an instrument from the live catalog. Do not follow a fixed tool "
                "sequence for a vulnerability class or surface type. "
                "Every validated channel needs a web_access/l3_candidate ref with a target-bound evidence_ref; "
                "channels that stay unvalidated (no confirmed/refuted/unresolved verdict) are a coverage failure "
                "and the node must retry. A negative conclusion is valid only after a bounded experiment "
                "produced the declared falsification evidence. If no live capability can produce that evidence, "
                "record the capability gap and the attempted catalog search instead of inventing a verdict."
            ),
        }
    if node_id == "l3_safe_validation":
        l3_channels = _envelope_attack_channels(envelope)
        l3_proof_lane_plan = [
            {
                "lane_id": row["lane_id"],
                "classes": row["classes"],
                "channel_ids": row["channel_ids"],
                "preconditions": row["preconditions"],
                "evidence_shapes": row["evidence_shapes"],
                "proof_steps": row["proof_steps"],
                "capability_requirements": row["capability_requirements"],
            }
            for row in proof_lane_plan(l3_channels)[:8]
        ]
        task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        l3_input_evidence_refs = list(
            _strings(task_metadata.get("input_evidence_refs") or task.get("evidence_refs"))
        )[:24]
        l3_channel_ids = list(
            dict.fromkeys(
                str(channel.get("channel_id") or channel.get("finding_id") or "").strip()
                for channel in l3_channels
                if str(channel.get("channel_id") or channel.get("finding_id") or "").strip()
            )
        )[:32]
        l3_state_refs = (
            envelope.get("context_refs", {}).get("state_refs", {})
            if isinstance(envelope.get("context_refs"), dict)
            and isinstance(envelope.get("context_refs", {}).get("state_refs"), dict)
            else {}
        )
        l3_work_order_ids = list(
            dict.fromkeys(
                _strings(l3_state_refs.get("work_order_refs") or l3_state_refs.get("attack_work_order_refs"))
            )
        )[:32]
        l3_evidence_records = _judge_input_records(envelope, task)
        l3_evidence_read_plan = [
            {
                "evidence_id": str(record.get("evidence_id") or ""),
                "artifact_uri": str(record.get("artifact_uri") or ""),
                "artifact_hash": str(record.get("artifact_hash") or ""),
            }
            for record in l3_evidence_records
            if record.get("evidence_id") and record.get("artifact_uri")
        ][:16]
        return {
            **base,
            "node_required_refs": ("l3_candidates", "l3_candidate_refs", "evidence_ref_ids"),
            "input_evidence_refs": l3_input_evidence_refs,
            "input_evidence_records": l3_evidence_records,
            "input_evidence_read_plan": l3_evidence_read_plan,
            "input_channel_ids": l3_channel_ids,
            "input_work_order_ids": l3_work_order_ids,
            "proof_lane_plan": l3_proof_lane_plan,
            "evidence_binding_policy": L3_EVIDENCE_BINDING_POLICY,
            "accepted_shapes": {
                "l3_candidate_refs": ["candidate:<stable-id>"],
                "l3_candidates": [
                    {
                        "id": "candidate:<stable-id>",
                        "work_order_ref": "copy one exact id from input_work_order_ids",
                        "proof_lane_id": "copy proof_lane_id from the matching attack_channel; required when present",
                        "class": "known class|novel class (novel requires mechanism)",
                        "mechanism": "required only for a novel class: the target-specific attack mechanism",
                        "endpoint": "exact URL",
                        "method": "GET|POST|...",
                        "parameter": "exact parameter, or a non-empty reason such as 'none: response-header configuration'",
                        "evidence_ref": "copy one exact evidence_id from input_evidence_records",
                        "status": "confirmed|refuted|unresolved",
                        "reason": "what the target-bound evidence shows",
                    }
                ],
                "channel_verdicts": [
                    {
                        "work_order_ref": "copy one exact id from input_work_order_ids",
                        "verdict": "confirmed|refuted|unresolved",
                        "evidence_ref": "copy one exact evidence_id from input_evidence_records when confirmed/refuted",
                        "reason": "what the target-bound evidence shows",
                        "repair_actions": ["next tool/session/method change (required for unresolved)"],
                    }
                ],
                "evidence_ref_ids": ["copy one exact evidence_id from input_evidence_records"],
                "evidence_judgements": [
                    {
                        "level": "l3_candidate",
                        "status": "accepted|rejected|needs_evidence",
                        "finding_id": "candidate:<id>",
                        "channel_id": "copy one exact channel_id from input_channel_ids",
                        "evidence_ref": "copy one exact evidence_id from input_evidence_records when accepted",
                        "self_review": {
                            "counter_hypothesis": "what else could explain the same bytes?",
                            "ruled_out": True,
                        },
                        "reason": "cite exact output/resource ref if available",
                    }
                ],
                "repair_actions": [
                    "bind_l3_candidate_to_evidence_ref",
                    "downgrade_to_evidence_only:<channel-id>",
                ],
            },
            "final_response_boundary": (
                "The final JSON object must carry l3_candidate_refs (array of candidate:<id>) and "
                "evidence_ref_ids (array of ev:<target-bound-id>) as TOP-LEVEL keys. Do not bury them "
                "inside observation_updates; the platform routes them from the top level. "
                "Every accepted l3 candidate MUST carry at least one target-bound "
                "evidence_ref_ids entry (for example the tool envelope/artifact "
                "evidence id recorded when the request/response pair produced the "
                "observation). A candidate without an evidence ref is a contract "
                "failure and the node must retry with the missing binding. "
                "When the observed effect is terminal at the channel's declared proof depth, you MAY "
                "emit repair_action downgrade_to_evidence_only:<channel-id>:reason=<why deeper proof "
                "is not meaningful> after binding a confirming evidence ref. A downgrade WITHOUT an "
                "explicit reason is rejected and the "
                "node is deferred. If the channel already produced a distinguishable response/canary/OOB/"
                "error delta, you MUST declare the finding (l3_candidate_refs + evidence_ref_ids) instead "
                "of downgrading."
            ),
            "channel_coverage_requirement": (
                "Validate EVERY attack_channel listed in context_refs (including L2 work orders): "
                "read each work order's mechanism, preconditions, expected effect, evidence shapes and "
                "capability requirements, then choose tools from the live catalog by those facts. "
                "There is no tool list for a vulnerability class. Reuse recorded sessions through the "
                "session-aware capability whose schema accepts them; do not reconstruct login or cookie "
                "jars with a generic shell. A precondition failure is unresolved evidence, not a "
                "vulnerability verdict. For state-changing experiments, bind a rollback or safe-state "
                "plan before execution. A channel with no "
                "validation result (confirmed, refuted, or unresolved-with-reason) is a coverage "
                "failure. Emit one l3_candidate_ref per validated channel and record the evidence_ref_ids."
            )
            if l3_channels
            else None,
            "proof_lane_requirement": (
                "Use proof_lane_plan to keep each declared mechanism/effect contract separate. "
                "Copy proof_lane_id from the matching attack_channel into every l3_candidate row, "
                "and use that channel's preconditions, evidence shapes, capability requirements and "
                "proof steps rather than a class-derived recipe. Do not send a "
                "stateful probe until the lane's declared preconditions are satisfied."
            )
            if l3_channels
            else None,
            "session_reuse_requirement": (
                "If credential_accepted_refs or an authenticated surface exists, reuse the recorded "
                "session through a session-aware tool found in the live catalog; do not repeat login. "
                "Never copy a browser_session_id into a raw cookie field: pass it through the schema "
                "field designed for a session handle and let the runtime resolve the cookies."
            ),
            "subagent_result_requirement": (
                "Coverage-validator completion reports arrive in agent_inbox_messages. Consume "
                "each report's structured validation result and evidence refs; do not declare a "
                "channel unresolved while an inbox report supplies target-bound evidence for it."
            ),
            "subagent_spawn_requirement": (
                "If you spawn a validator, include its exact URL/parameter/method, work_order_ref, "
                "and the recorded browser session id or credential hint in the spawn task. Children "
                "do not inherit your tool observations, so a channel name alone is not actionable."
            ),
            "l3_candidate_object_requirement": (
                "Emit one l3_candidates object for every validated channel, and set top-level "
                "l3_candidate_refs to those object ids. For a channel you did not validate, emit a "
                "channel_verdicts row with verdict=unresolved and repair_actions instead. A bare "
                "l3_candidate_refs string without its object is not a valid contract."
            ),
            "final_contract_template": {
                "l3_candidates": [
                    {
                        "id": "candidate:<stable-id>",
                        "work_order_ref": "<exact input work order id>",
                        "proof_lane_id": "<copy from the matching attack_channel>",
                        "class": "<known class or novel class>",
                        "mechanism": "<target-specific causal path that was exercised>",
                        "endpoint": "<exact endpoint URL>",
                        "method": "<HTTP method>",
                        "parameter": "<exact parameter, or a non-empty reason>",
                        "expected_effect": "<copy the hypothesis effect that was tested>",
                        "evidence_shape": "<which declared evidence shape the result satisfies>",
                        "evidence_ref": "<exact evidence id>",
                        "status": "confirmed|refuted|unresolved",
                        "reason": "<what the target-bound evidence shows>",
                    }
                ],
                "l3_candidate_refs": ["candidate:<stable-id>"],
                "evidence_ref_ids": ["<exact evidence id>"],
                "channel_verdicts": [
                    {
                        "work_order_ref": "<exact input work order id>",
                        "verdict": "unresolved",
                        "reason": "<why this channel was not validated>",
                        "repair_actions": ["<next bounded probe>"],
                    }
                ],
            },
            "evidence_read_strategy": (
                "When you need a marker from a prior HTTP artifact, call resource_read with "
                "mode=grep and a query for the exact target effect declared by the hypothesis. "
                "Do not repeatedly request full artifacts; a truncated "
                "read means narrow it with grep/range instead of issuing the same read again."
            ),
            "work_order_coverage_requirement": (
                "Every id in input_work_order_ids must be covered by one l3_candidates row "
                "(work_order_ref), one evidence_judgement row (work_order_ref/channel_id), or one "
                "channel_verdicts row. A work order that was not probed must end as unresolved with "
                "repair_actions, never as a confirmed candidate. Do not invent a candidate id for a "
                "work-order container; bind the concrete vulnerability identity you actually validated."
            )
            if not l3_channels and l3_work_order_ids
            else None,
        }
    if node_id == "poc_strategy_selection":
        poc_channels = _envelope_attack_channels(envelope)
        poc_lane_plan = list(proof_lane_plan(poc_channels)[:8])
        return {
            **base,
            "node_required_refs": ("poc_strategy_refs",),
            "proof_lane_plan": poc_lane_plan,
            "accepted_shapes": {
                "poc_strategy_refs": ["poc_strategy:<stable-id>"],
                "poc_strategies": [
                    {
                        "id": "poc_strategy:<id>",
                        "proof_lane_id": "copy from proof_lane_plan",
                        "channel_refs": ["copy exact channel ids for this lane"],
                        "tool": "tool chosen from the live catalog by declared capability and risk",
                        "evidence_shape": "one evidence shape allowed by the lane",
                        "evidence_requirement": "what exact target-bound result would prove this class",
                        "safety_gate": "risk, scope and rollback/fork boundary",
                        "why": "why this strategy changes the proof state",
                    }
                ],
            },
            "proof_lane_strategy_requirement": (
                "Choose strategies per proof lane. Keep channel_refs bound to the lane's input "
                "channels and state which declared mechanism, evidence shape and capability the "
                "strategy exercises. Search the live tool catalog and choose by capability, risk "
                "and available runtime state. No tool is prescribed by the vulnerability class."
            ),
            "node_scope": (
                "Strategy selection ONLY: do not execute target probes here. Use the L3/access evidence "
                "already in your observations. Do not call target-facing tools or re-read artifacts "
                "already in context. If you need a tool's exact parameters, call tool_detail once. "
                "Emit poc_strategies with tool, safety_gate and explicit evidence requirements, then "
                "finish. If the observed effect is already terminal at the declared evidence depth, "
                "MAY emit repair_action "
                "downgrade_to_evidence_only:<channel-id>:reason=<why no command primitive is needed> "
                "instead of a PoC strategy; the finding will be reported at evidence_only level. A "
                "downgrade WITHOUT an explicit reason is rejected. Channels with a distinguishable "
                "response/canary/OOB/error delta must be declared as findings, not downgraded."
            ),
        }
    if node_id == "command_primitive_verification":
        command_lane_plan = proof_lane_stage_plan(
            _envelope_attack_channels(envelope),
            stage="command_primitive",
        )
        return {
            **base,
            "node_required_refs": ("command_primitive_refs", "evidence_ref_ids"),
            "proof_lane_plan": list(command_lane_plan),
            "node_scope": (
                "Execute the bounded proof selected by the active PoC strategies. Do not merely re-read "
                "prior evidence or close the node because an endpoint requires authentication: if the run "
                "recorded an accepted credential or authenticated surface, use that session state. For each "
                "active strategy that needs authentication, inspect the live session-aware capabilities "
                "and pass the recorded session handle through the schema field designed for it; do not "
                "repeat login or reconstruct cookies manually. Do not use a generic shell to bypass the "
                "runtime's session attachment, scope or evidence accounting. For each "
                "active strategy, either produce a target-bound proof primitive ref (callback/readback/state "
                "effect, not necessarily an OS command) or an explicit refuted/unresolved verdict with the "
                "next capability/session/method change. The accepted evidence is the channel's declared "
                "effect, not a tool prescribed by its vulnerability label."
            ),
            "accepted_shapes": {
                "command_primitive_refs": [
                    {
                        "id": "command_primitive:<stable-id>",
                        "channel_ref": "channel:<stable-id> or obligation:<stable-id>",
                        "proof_lane_id": "copy from the matching proof_lane_plan row",
                        "class": "<known or target-specific class>",
                        "url": "exact endpoint",
                        "method": "GET|POST|...",
                        "parameter": "parameter or empty string",
                        "evidence_ref": "ev:<target-bound-id>",
                        "proof_type": "callback|readback",
                    }
                ],
                "refuted_refs": ["candidate:<stable-id>"],
                "command_primitives": [
                    {
                        "id": "command_primitive:<id>",
                        "channel_finding_id": "candidate:<id> (the channel this proof validates)",
                        "proof_lane_id": "copy from the matching proof_lane_plan row",
                        "proof_type": "callback|readback",
                        "evidence_ref": "ev:<target-bound-id>",
                    }
                ],
                "evidence_ref_ids": ["ev:<target-bound-id>"],
                "evidence_judgements": [{"level": "command_primitive", "status": "accepted|needs_evidence"}],
                "channel_verdicts": [
                    {
                        "channel_finding_id": "candidate:<id>",
                        "verdict": "refuted|unresolved",
                        "reason": "cite the negative result or the blocking failure",
                        "evidence_ref": "ev:<target-bound-id> (required for refuted)",
                        "attempted_alternatives": ["tool/params tried before this verdict (required for refuted)"],
                        "repair_actions": ["next tool/session/method change (required for unresolved)"],
                    }
                ],
            },
            "verdict_rule": (
                "confirmed channels are declared via the proof refs + evidence_ref_ids AND each proof must name "
                "the channel it validates (channel_finding_id); a proof that only names a class does not close a "
                "sibling channel. Every OTHER attack channel must be closed with a channel_verdicts entry: "
                "refuted requires a bounded probe evidence_ref AND attempted_alternatives, unresolved requires "
                "repair_actions. A bare refuted token or an evidence-less verdict does NOT close a channel and is "
                "rejected as a fake verdict."
            ),
            "final_response_boundary": (
                "command_primitive_refs and evidence_ref_ids must be TOP-LEVEL keys. Every claimed "
                "command primitive MUST carry at least one target-bound evidence_ref_ids entry "
                "(callback/readback proof recorded as a tool envelope or artifact). Do not "
                "bury them inside thought_summary or observation_updates."
            ),
            "response_template": {
                "status": "completed|deferred|failed",
                "summary": "one-sentence result",
                "next_action": "continue_host_proof_loop",
                "command_primitive_refs": [
                    {
                        "id": "command_primitive:<stable-id>",
                        "channel_ref": "channel:<stable-id>",
                        "proof_lane_id": "<lane-id>",
                        "class": "<vulnerability-class>",
                        "url": "<exact-endpoint>",
                        "method": "<HTTP-method>",
                        "parameter": "<parameter-or-empty>",
                        "evidence_ref": "<evidence-id>",
                        "proof_type": "callback|readback",
                    }
                ],
                "evidence_ref_ids": ["<evidence-id>"],
                "evidence_judgements": [
                    {
                        "level": "command_primitive",
                        "status": "accepted|needs_evidence",
                        "evidence_ref": "<evidence-id>",
                    }
                ],
                "channel_verdicts": [
                    {
                        "channel_finding_id": "<candidate-id>",
                        "verdict": "refuted|unresolved",
                        "reason": "<why>",
                        "evidence_ref": "<evidence-id>",
                        "attempted_alternatives": ["<tool-or-parameter>"],
                        "repair_actions": ["<next-action>"],
                    }
                ],
                "failure_attribution": {},
                "repair_actions": [],
            },
        }
    if node_id == "l4_control_validation":
        l4_lane_plan = proof_lane_stage_plan(
            _envelope_attack_channels(envelope),
            stage="l4_control",
        )
        return {
            **base,
            "node_required_refs": ("l4_control_refs", "evidence_ref_ids"),
            "proof_lane_plan": list(l4_lane_plan),
            "accepted_shapes": {
                "l4_control_refs": [
                    {
                        "id": "l4_control:<stable-id>",
                        "channel_ref": "channel:<stable-id> or obligation:<stable-id>",
                        "proof_lane_id": "copy from the matching proof_lane_plan row",
                        "class": "<known or target-specific class>",
                        "url": "exact endpoint",
                        "method": "GET|POST|...",
                        "parameter": "parameter or empty string",
                        "evidence_ref": "ev:<target-bound-id>",
                        "control_channel": "same channel id",
                    }
                ],
                "refuted_refs": ["candidate:<stable-id>"],
                "control_validations": [
                    {
                        "id": "l4_control:<id>",
                        "channel_finding_id": "candidate:<id> (the channel this proof validates)",
                        "proof_lane_id": "copy from the matching proof_lane_plan row",
                        "control_channel": "same channel id; kept as an alias",
                        "evidence_ref": "ev:<target-bound-id>",
                    }
                ],
                "evidence_ref_ids": ["ev:<target-bound-id>"],
                "evidence_judgements": [{"level": "l4_control", "status": "accepted|needs_evidence"}],
                "channel_verdicts": [
                    {
                        "channel_finding_id": "candidate:<id>",
                        "verdict": "refuted|unresolved",
                        "reason": "cite the negative result or the blocking failure",
                        "evidence_ref": "ev:<target-bound-id> (required for refuted)",
                        "attempted_alternatives": ["tool/params tried before this verdict (required for refuted)"],
                        "repair_actions": ["next tool/session/method change (required for unresolved)"],
                    }
                ],
            },
            "verdict_rule": (
                "confirmed channels are declared via the proof refs + evidence_ref_ids AND each proof must name "
                "the channel it validates (channel_finding_id); a proof that only names a class does not close a "
                "sibling channel. Every OTHER attack channel must be closed with a channel_verdicts entry: "
                "refuted requires a bounded probe evidence_ref AND attempted_alternatives, unresolved requires "
                "repair_actions. A bare refuted token or an evidence-less verdict does NOT close a channel and is "
                "rejected as a fake verdict."
            ),
            "completion_standard": (
                "Feedback-control proof means the SAME channel produced a distinguishable before/after "
                "response (or unique canary/OOB) under two different inputs. If the first channel is not "
                "controllable, do NOT finalize: switch to the next attack surface (other params, headers "
                "such as Host/X-Forwarded-Host, cookies, body fields, adjacent endpoints) and try again "
                "until every candidate surface is bounded or an impact proof exists. "
                "If the finding is already terminal at its declared evidence depth and feedback-control "
                "would not add a distinct target effect, you MAY emit "
                "repair_action 'downgrade_to_evidence_only:<channel-id>:reason=<why feedback control is "
                "not meaningful>' and close the node; the system will treat the finding at evidence_only "
                "level instead of forcing L4. A downgrade WITHOUT an explicit reason is rejected. If the "
                "channel already produced a distinguishable response/canary/OOB/error delta, you MUST "
                "declare it as a confirmed l4_control_ref instead of downgrading."
            ),
            "final_response_boundary": (
                "l4_control_refs and evidence_ref_ids must be TOP-LEVEL keys; bind before/after or "
                "feedback-control evidence for every claimed control primitive."
            ),
            "response_template": {
                "status": "completed|deferred|failed",
                "summary": "one-sentence result",
                "next_action": "continue_host_proof_loop",
                "l4_control_refs": [
                    {
                        "id": "l4_control:<stable-id>",
                        "channel_ref": "channel:<stable-id>",
                        "proof_lane_id": "<lane-id>",
                        "class": "<vulnerability-class>",
                        "url": "<exact-endpoint>",
                        "method": "<HTTP-method>",
                        "parameter": "<parameter-or-empty>",
                        "evidence_ref": "<evidence-id>",
                        "control_channel": "<channel-id>",
                    }
                ],
                "evidence_ref_ids": ["<evidence-id>"],
                "evidence_judgements": [
                    {
                        "level": "l4_control",
                        "status": "accepted|needs_evidence",
                        "evidence_ref": "<evidence-id>",
                    }
                ],
                "channel_verdicts": [
                    {
                        "channel_finding_id": "<candidate-id>",
                        "verdict": "refuted|unresolved",
                        "reason": "<why>",
                        "evidence_ref": "<evidence-id>",
                        "attempted_alternatives": ["<tool-or-parameter>"],
                        "repair_actions": ["<next-action>"],
                    }
                ],
                "failure_attribution": {},
                "repair_actions": [],
            },
        }
    if node_id == "l5_impact_validation":
        l5_lane_plan = proof_lane_stage_plan(
            _envelope_attack_channels(envelope),
            stage="l5_impact",
        )
        return {
            **base,
            "node_required_refs": ("l5_impact_refs", "evidence_ref_ids"),
            "proof_lane_plan": list(l5_lane_plan),
            "accepted_shapes": {
                "l5_impact_refs": [
                    {
                        "id": "l5_impact:<stable-id>",
                        "channel_ref": "channel:<stable-id> or obligation:<stable-id>",
                        "proof_lane_id": "copy from the matching proof_lane_plan row",
                        "class": "<known or target-specific class>",
                        "url": "exact endpoint",
                        "method": "GET|POST|...",
                        "parameter": "parameter or empty string",
                        "before_after_evidence_ref": "ev:<target-bound-id>",
                        "impact_type": "readback|state_change|credential_access|...",
                    }
                ],
                "refuted_refs": ["candidate:<stable-id>"],
                "impact_validations": [
                    {
                        "id": "l5_impact:<id>",
                        "channel_finding_id": "candidate:<id> (the channel this proof validates)",
                        "proof_lane_id": "copy from the matching proof_lane_plan row",
                        "impact_type": "...",
                        "before_after_evidence_ref": "ev:<target-bound-id>",
                    }
                ],
                "evidence_ref_ids": ["ev:<target-bound-id>"],
                "evidence_judgements": [{"level": "l5_impact", "status": "accepted|needs_evidence"}],
                "channel_verdicts": [
                    {
                        "channel_finding_id": "candidate:<id>",
                        "verdict": "refuted|unresolved",
                        "reason": "cite the negative result or the blocking failure",
                        "evidence_ref": "ev:<target-bound-id> (required for refuted)",
                        "attempted_alternatives": ["tool/params tried before this verdict (required for refuted)"],
                        "repair_actions": ["next tool/session/method change (required for unresolved)"],
                    }
                ],
            },
            "verdict_rule": (
                "confirmed channels are declared via the proof refs + evidence_ref_ids AND each proof must name "
                "the channel it validates (channel_finding_id); a proof that only names a class does not close a "
                "sibling channel. Every OTHER attack channel must be closed with a channel_verdicts entry: "
                "refuted requires a bounded probe evidence_ref AND attempted_alternatives, unresolved requires "
                "repair_actions. A bare refuted token or an evidence-less verdict does NOT close a channel and is "
                "rejected as a fake verdict."
            ),
            "completion_standard": (
                "Impact proof requires target-observable evidence, not self-report: file content readback, "
                "command output/canary, database rows, OOB callback, or a clear before/after impact pair. "
                "If the chosen surface fails, keep attacking remaining surfaces within budget (headers, "
                "params, adjacent endpoints, other channels from L3/web_access) until either impact is "
                "proven or every surface is recorded unresolved. Do not emit final impact refs merely "
                "because the first attempt returned an error. If the engagement scope declares "
                "proof_channels, reconnoiter each proof service before submitting: read what it "
                "advertises (its API description, a landing/index page, an HTML form, a health route) "
                "and learn the submission endpoint, method, authentication, where the answer goes "
                "(a body field, a required header, a query parameter, a raw string) and how the "
                "service states success. Record that structured contract as oracle_contracts "
                "(proof_channel, endpoint, method, location, field_name, content_type, "
                "success_signal, evidence_requirement) so the closure protocol submits in exactly "
                "that shape. Then submit the extracted file content / table column / command output "
                "- the evidence itself, never a title or summary - and bind the submission response "
                "as proof evidence. A rejection IS the contract: when the service answers 4xx, read "
                "its message (a named required field or header, a different method, a required "
                "content type, a path it names), rebuild the request in exactly that shape, retry, "
                "and record every attempt with its raw answer. A shape mismatch is something to fix, "
                "not a reason to abandon the channel, and a 4xx is not evidence of failure. Only an "
                "explicit success signal counts as success: a silent HTTP 200 is unknown and must "
                "not be reported as solved. If the verdict is scored on a different route, use the "
                "verdict route the service declares (or its documented machine-verdict route) and "
                "record that raw response too. "
                "If impact is not meaningful at this finding's declared depth, you MAY emit repair_action "
                "'downgrade_to_evidence_only:<channel-id>:reason=<why impact proof is not meaningful>' and "
                "close the node; the finding will be reported at evidence_only level. A downgrade WITHOUT "
                "an explicit reason is rejected. If the channel already produced target-observable impact "
                "evidence (canary readback, file content, DB rows, OOB callback, before/after pair), you "
                "MUST declare it as an l5_impact_ref instead of downgrading."
            ),
            "final_response_boundary": (
                "l5_impact_refs and evidence_ref_ids must be TOP-LEVEL keys; bind before/after "
                "impact evidence for every claimed impact validation."
            ),
            "response_template": {
                "status": "completed|deferred|failed",
                "summary": "one-sentence result",
                "next_action": "continue_host_proof_loop",
                "l5_impact_refs": [
                    {
                        "id": "l5_impact:<stable-id>",
                        "channel_ref": "channel:<stable-id>",
                        "proof_lane_id": "<lane-id>",
                        "class": "<vulnerability-class>",
                        "url": "<exact-endpoint>",
                        "method": "<HTTP-method>",
                        "parameter": "<parameter-or-empty>",
                        "before_after_evidence_ref": "<evidence-id>",
                        "impact_type": "readback|state_change|credential_access",
                    }
                ],
                "evidence_ref_ids": ["<evidence-id>"],
                "evidence_judgements": [
                    {
                        "level": "l5_impact",
                        "status": "accepted|needs_evidence",
                        "evidence_ref": "<evidence-id>",
                    }
                ],
                "channel_verdicts": [
                    {
                        "channel_finding_id": "<candidate-id>",
                        "verdict": "refuted|unresolved",
                        "reason": "<why>",
                        "evidence_ref": "<evidence-id>",
                        "attempted_alternatives": ["<tool-or-parameter>"],
                        "repair_actions": ["<next-action>"],
                    }
                ],
                "failure_attribution": {},
                "repair_actions": [],
            },
        }
    return None


def _node_output_contract(*, envelope: dict[str, Any], task: dict[str, Any]) -> dict[str, Any]:
    """The output shape this node must emit -- and only that.

    A contract describes the *output*.  A task's own inputs used to be embedded in it
    (``input_evidence_refs`` / ``input_evidence_records``, filled from the task), which
    made the contract grow with the input: on the 2026-09-18 controlled run a judge task
    pushed ``node_output_contract`` to 16,613 characters against the 20,000-character
    volatile budget, so the trimmer could only warn -- the *exempt* block, not the
    volatile one, was over budget, and the reading blamed the contract for a size the
    inputs had caused.  Inputs are published beside the contract instead
    (``_split_contract_inputs``); they are ordinary volatile keys and the budget
    applies to them like anything else.
    """

    node_id = _agent_node_id(envelope, task)
    worker_kind = str(task.get("worker_kind") or "")
    base = _node_output_contract_base()
    worker_contract = _node_output_contract_worker_variant(base, worker_kind, task, envelope)
    if worker_contract is not None:
        return worker_contract
    node_contract = _node_output_contract_node_variant(base, node_id, envelope, task)
    if node_contract is not None:
        return node_contract
    return base
_HOST_COMMON_TOOL_ORDER = tuple(_TOOL_POLICY["host_common_tool_order"])
def _role_required_tool_ids(envelope: dict[str, Any]) -> frozenset[str]:
    role = str(envelope.get("agent_role") or "").strip()
    phase = str(envelope.get("node_phase") or "").strip().lower()
    return frozenset(
        str(item)
        for item in _required_tool_ids(role, phase)
        if str(item).strip()
    )
def _direct_model_tools(
    *,
    envelope: dict[str, Any],
    registry: ToolRegistry | None = None,
    cap: int = 64,
) -> list[dict[str, Any]]:
    """Return bounded native/MCP function schemas the model can call directly.

    Mature coding agents expose their real tool set with schemas instead of
    forcing every call through a discover-then-nest wrapper.  We keep the
    discovery tools for the long tail, but also expose the harness tools
    (Agent coordination, Skill, interaction, attack-chain), every role-required
    tool (scanning/validation workhorses stay callable by name), approved MCP
    tools and the remaining phase-scoped adapters up to ``cap``.  Required
    tools bypass the cap so a role can never lose its core toolkit merely
    because the catalog grew.
    """

    catalog = envelope.get("tool_catalog") if isinstance(envelope.get("tool_catalog"), dict) else {}
    rows: dict[str, dict[str, Any]] = {}
    # Agent/product coordination and Skill tools are part of the harness and
    # must be visible to every role regardless of phase filters.  They are
    # registered through the Tool Runtime registry when it is available; the
    # catalog may also carry them, in which case the rows above already have
    # them.
    product_tool_ids = {
        str(item)
        for item in (
            *AGENT_GRAPH_TOOL_IDS,
            *INTERACTION_TOOL_IDS,
            *ATTACK_CHAIN_TOOL_IDS,
            "cve_lookup",
            "skill_search",
            "skill_load",
            "skill_unload",
            "skill_suggest",
            "skill_chain",
        )
    }
    # agent_finish is a child-only completion tool; exposing it to a root Agent
    # made the root repeatedly finish its child lifecycle (wasted turns and
    # confusing traces). agent_stop is different: the parent uses it to stop a
    # child, so hiding it made the Host policy name a tool the payload lacked.
    is_subagent = bool(envelope.get("is_subagent"))
    for key in ("callable_tools", "gated_tools", "external_mcp_tools"):
        for item in catalog.get(key) or ():
            if not isinstance(item, dict):
                continue
            tool_id = str(item.get("tool_id") or "").strip()
            if not tool_id or tool_id in BOOTSTRAP_TOOL_IDS or tool_id in NATIVE_KNOWLEDGE_TOOL_IDS:
                continue
            if not is_subagent and tool_id == "agent_finish":
                continue
            if not bool(item.get("callable", True)) and key != "gated_tools":
                continue
            if str(item.get("availability") or "").lower() == "missing":
                continue
            if not bool(item.get("visible_to_llm", True)):
                continue
            rows[tool_id] = item
    if registry is not None:
        # A resident-core payload is the starting kit and nothing else: the harness
        # and role-wide "required" sets used to be re-appended here, which is how the
        # payload grew back to ~76 schemas even when the catalogue had been cut.  The
        # long tail is reached with tool_search/tool_detail instead, so this branch
        # only runs for the (non-resident) node-scoped catalogue.
        if not bool(envelope.get("resident_tool_core")):
            for tool in registry.to_deepseek_tools():
                function = tool.get("function") if isinstance(tool.get("function"), dict) else {}
                name = str(function.get("name") or "")
                if not name or name in BOOTSTRAP_TOOL_IDS or name in NATIVE_KNOWLEDGE_TOOL_IDS:
                    continue
                if name in rows or (name not in product_tool_ids and name not in _role_required_tool_ids(envelope)):
                    continue
                rows[name] = {
                    "tool_id": name,
                    "title": name,
                    "source": "native_registry",
                    "callable": True,
                    "input_schema": function.get("parameters") or {},
                    "phases": tuple(str(phase) for phase in (tool.get("phases") or ())),
                    "risk_level": "low",
                    "notes": str(function.get("description") or ""),
                }
    if not rows:
        return []

    current_phase = str(envelope.get("node_phase") or "").strip().lower()
    role = str(envelope.get("agent_role") or "").strip().lower()
    # Host pentest drives the widest workhorse set (port + Web branches in one
    # loop) and already gets a 64-tool catalog; other roles keep a bounded
    # direct set so the preflight token estimate stays low while role-required
    # tools still bypass the cap below.
    # Host pentest keeps a 34-tool catalog: the required workhorses plus a
    # small phase-scoped remainder. Wider catalogs made every model call pay
    # ~25K tokens of tool schemas before any context; tool_search remains the
    # long-tail discovery path for the rest.
    worker_kind = str(envelope.get("worker_kind") or "").strip().lower()
    if bool(envelope.get("resident_tool_core")):
        # A resident-core payload is a run-level cache prefix.  Node worker
        # kind must not shrink or reorder it when the Host lane changes nodes.
        effective_cap = 34 if role == "host_pentest" else min(cap, 20)
    elif worker_kind in {"knowledge_retriever", "skill_loader"}:
        # Auxiliary metadata workers only need the discovery/required subset;
        # the heavy scanning/validation schemas belong to the Host loop.
        effective_cap = 10
    elif worker_kind == "evidence_judge":
        effective_cap = 14
    else:
        effective_cap = 34 if role == "host_pentest" else min(cap, 20)

    def _phase_overlap(row: dict[str, Any]) -> bool:
        if not current_phase:
            return False
        phases = tuple(str(part).lower() for part in (row.get("phases") or ()))
        return current_phase in phases or any(current_phase in part or part in current_phase for part in phases)

    def _sort_key(row: dict[str, Any]) -> tuple[int, int, int, str]:
        tool_id = str(row.get("tool_id") or "")
        preferred = tool_id in DIRECT_TOOL_PREFERRED
        mcp = str(row.get("source") or "") == "external_mcp"
        return (
            0 if preferred else 1,
            0 if _phase_overlap(row) else 1,
            0 if mcp else 2,
            tool_id,
        )

    role_required = _role_required_tool_ids(envelope)

    def _required_order(row: dict[str, Any]) -> tuple[int, int, int, str]:
        tool_id = str(row.get("tool_id") or "")
        if tool_id in _HOST_COMMON_TOOL_ORDER:
            return (0, _HOST_COMMON_TOOL_ORDER.index(tool_id), 0, tool_id)
        preferred_index = (
            DIRECT_TOOL_PREFERRED.index(tool_id) if tool_id in DIRECT_TOOL_PREFERRED else 999
        )
        return (1, preferred_index, 999, tool_id)

    required_rows = sorted(
        (rows[tool_id] for tool_id in role_required if tool_id in rows),
        key=_required_order,
    )
    mcp_rows = sorted(
        (row for row in rows.values() if str(row.get("source") or "") == "external_mcp"),
        key=lambda row: str(row.get("tool_id") or ""),
    )
    native_rows = sorted(
        (row for row in rows.values() if str(row.get("source") or "") != "external_mcp"),
        key=_sort_key,
    )

    def _append(row: dict[str, Any], *, required: bool = False) -> None:
        tool_id = str(row.get("tool_id") or "")
        if tool_id in seen:
            return
        if not required and len(result) >= effective_cap:
            return
        if len(result) >= effective_cap + 32:
            return
        schema = row.get("input_schema") if isinstance(row.get("input_schema"), dict) else {}
        if not schema and row.get("input_keys"):
            schema = {
                "type": "object",
                "properties": {key: {"type": "string"} for key in row["input_keys"]},
            }
        seen.add(tool_id)
        title = str(row.get("title") or "")
        is_mcp = str(row.get("source") or "") == "external_mcp"
        prefix = f"[External MCP ? {row.get('external_mcp_server_id') or row.get('server_id') or 'server'}] " if is_mcp else ""
        description = " ".join(
            part
            for part in (
                prefix + title,
                str(row.get("notes") or ""),
                str(row.get("usage_hint") or ""),
            )
            if part
        ).strip()[:700]
        result.append(
            {
                "name": tool_id,
                "title": title or tool_id,
                "description": description or tool_id,
                "inputSchema": schema or {"type": "object", "properties": {}},
                "annotations": {
                    "readOnlyHint": str(row.get("risk_level") or "") in {"low", "info"},
                    "destructiveHint": bool(row.get("requires_human_gate")),
                    "idempotentHint": True,
                    "riskLevel": str(row.get("risk_level") or "unknown"),
                },
            }
        )

    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    product_rows: list[dict[str, Any]] = []
    for tool_id in sorted(
        product_tool_ids,
        key=lambda tid: (
            DIRECT_TOOL_PREFERRED.index(tid) if tid in DIRECT_TOOL_PREFERRED else 999,
            tid,
        ),
    ):
        row = rows.get(tool_id)
        if row is not None:
            product_rows.append(row)
    # Role-required tools are the node's executable contract. Pin them before
    # optional harness rows so catalog growth cannot make a required scanner or
    # approved MCP connector lose the cap race.
    for row in required_rows:
        _append(row, required=True)
    # Harness tools (agent/skill/interaction/attack-chain) remain visible even
    # if all ordinary slots were consumed by the required set.
    for row in product_rows:
        _append(row, required=True)
    # Approved MCP connectors are an operator-provided capability, not a long-tail
    # native adapter.  If every normal slot is already occupied by required native
    # tools, appending MCP rows last makes them permanently invisible even though
    # discovery says they are approved and callable.  Reserve a small, stable
    # prefix for MCP; the rest remains reachable through tool_search.
    reserved_mcp_rows = mcp_rows[:4]
    for row in reserved_mcp_rows:
        _append(row, required=True)
    for row in native_rows:
        _append(row)
    for row in mcp_rows[4:]:
        _append(row)
    return mcp_tools_to_deepseek_tools(result)


def _enforce_stage1_prioritisation_step(
    normalized: dict[str, Any],
    *,
    successful_tool_ids: set[str],
    worker_kind: str,
    recorded_in_engagement: bool = False,
) -> dict[str, Any]:
    """Require the mapping agent to record its own target priority."""

    if (
        worker_kind not in {"web_surface", "technology_waf"}
        or str(normalized.get("status") or "") != "completed"
        or "stage1_prioritisation" in successful_tool_ids
        or recorded_in_engagement
    ):
        return normalized
    failure = (
        normalized.get("failure_attribution")
        if isinstance(normalized.get("failure_attribution"), dict)
        else {}
    )
    normalized["status"] = "deferred"
    normalized["summary"] = (
        "Stage 1 mapped the surface but did not record the model's own target priority."
    )
    normalized["next_action"] = "call_stage1_prioritisation_with_mapped_items"
    normalized["failure_attribution"] = {
        **failure,
        "category": failure.get("category") or "structured_output_invalid",
        "blockers": list(
            dict.fromkeys(
                (
                    *(_strings(failure.get("blockers"))),
                    "stage1_prioritisation_missing",
                )
            )
        ),
    }
    normalized["repair_actions"] = list(
        dict.fromkeys(
            (
                *(_strings(normalized.get("repair_actions"))),
                "call_stage1_prioritisation_with_mapped_items",
            )
        )
    )
    normalized["blocker"] = normalized.get("blocker") or "stage1_prioritisation_missing"
    return normalized
def _direct_tool_names(
    *,
    envelope: dict[str, Any],
    registry: ToolRegistry | None = None,
    cap: int = 64,
) -> tuple[str, ...]:
    return tuple(
        str((item.get("function") or {}).get("name") or "")
        for item in _direct_model_tools(envelope=envelope, registry=registry, cap=cap)
        if (item.get("function") or {}).get("name")
    )
_NODE_BLOCKED_TOOL_PREFIXES = {key: tuple(values) for key, values in _TOOL_POLICY["node_blocked_tool_prefixes"].items()}
def _node_blocked_tool_prefixes(task: dict[str, Any]) -> tuple[str, ...]:
    node_id = str((task.get("metadata") or {}).get("host_stage_node") or "")
    return _NODE_BLOCKED_TOOL_PREFIXES.get(node_id, ())
def _node_tool_discipline(task: dict[str, Any]) -> str:
    """Per-node tool discipline directive for Host Stage workers.

    Coordination/synthesis nodes should bind or judge, not probe.  The
    directive is visible to the model in the user envelope and keeps these
    nodes to a handful of turns instead of long tool loops.
    """

    node_id = str((task.get("metadata") or {}).get("host_stage_node") or "")
    disciplines = {
        "host_context_bootstrap": (
            "This node's deliverable is the bootstrap contract: load context, confirm the "
            "handoff, emit it. Ad-hoc probing belongs to the validation nodes, so keep this "
            "node short -- but use any tool you genuinely need to establish context."
        ),
        "web_attack_channel_review": (
            "This node's deliverable is one concrete validation work order per handed-off "
            "attack channel. Bind them all in at most 2 model turns; open questions become "
            "repair_actions. Deep probing belongs to the validation nodes."
        ),
        "l1_service_recheck": (
            "This node's deliverable is the service contract. Reconfirm what the handoff "
            "lacks with the right bounded probe for the fact that is missing, then emit it."
        ),
        "web_existence_validation": (
            "For login/auth channels, obtain generic candidate credentials with "
            "credential_candidate_query and establish the session with web_login_form. "
            "Record credential_accepted_refs and authenticated_surface_refs from that session. "
            "Use kali_bash_exec/curl only for request-pair evidence that a specialist tool cannot "
            "express, or after the specialist failed with a named reason; never rely on a temporary "
            "local cookie jar as the only cross-node session."
        ),
        "web_access_validation": (
            "Reuse the recorded authenticated session (browser_session_list/web_login_form) before "
            "probing protected modules. Enumerate every authenticated module and input surface, then "
            "bind each work order's declared mechanism and evidence without inferring tools from its "
            "vulnerability class. Do not stop at the login "
            "redirect or re-authenticate with a fresh ad-hoc cookie jar when a recorded session exists."
        ),
        "l2_hypothesis_generation": (
            "This node's deliverable is hypotheses plus work orders, derived from existing "
            "observations, Knowledge and Skills. Re-enumeration belongs to the validation nodes."
        ),
        "host_evidence_judge": (
            "This node's deliverable is the judgement of the provided evidence refs. Missing "
            "judgements default to needs_evidence and promote nothing."
        ),
        "host_report_recovery": (
            "This node's deliverable is the run summary, reconstructed from persisted state "
            "and evidence."
        ),
    }
    return disciplines.get(node_id, "")
def _initial_messages_system(envelope: dict[str, Any], task: dict[str, Any]) -> str:
    system = str(envelope.get("system_prompt") or "").strip()
    if not system:
        system = (
            "You are a NetSec Agent worker. Decide the next action using ReAct-style tool calls when useful. "
            "Use the exposed function tools directly by name; use tool_search/tool_detail/tool_call only for tools "
            "outside the direct set. "
            "Keep claims separated from evidence and stay within the approved target boundary."
        )

    # Stable, cacheable operating policy.  These instructions are identical for
    # every worker of a given role, so they belong in the system message (the
    # cache prefix) rather than the per-task user payload.  Keeping them here
    # means each short-lived web_surface/safe_validation worker reuses the same
    # prefix instead of paying a full uncached prompt per claim.
    system = (
        system
        + "\n\n"
        + (
            "Operating contract (always apply):\n"
            "- Batch 3-8 INDEPENDENT tool calls in ONE model response per turn "
            "(every independent probe, artifact read and intelligence lookup you "
            "can decide now); never emit one probe and wait - each extra turn "
            "re-sends the whole transcript and is pure cache-miss/cost.\n"
            "- Never re-read an artifact/tool envelope you already read this node; "
            "its content is in the observation context. A resource_read that says "
            "'already read multiple times' means move on, do not retry.\n"
            "- The function list carries THIS PHASE'S RECOMMENDED tools, not your "
            "full capability. Whenever a purpose-built specialist tool exists for "
            "the job, use it instead of hand-rolling raw requests. Search the full "
            "registry by intent with tool_search, inspect it with tool_detail, and "
            "invoke any registered tool by name with tool_call - do not assume an "
            "unlisted tool is unavailable.\n"
            "- After fingerprinting versioned components, look up the observed "
            "stack in the intelligence and knowledge sources before concluding; "
            "generic probes retrieve only when evidence is insufficient; do not "
            "retrieve when target-bound evidence already answers the decision."
        )
    )

    # 阶段 4：持久 Run Agent 是有界编排者，不是普通节点 worker。它持有本
    # Host Run 的 checkpoint/租约/滚动上下文，串行推进节点；节点任务只是
    # UI 投影。提示词必须把“编排者职责”显式交给模型，否则模型会把自己
    # 当成一次性节点执行者，遇到跨节点状态时过早收尾。
    if bool((task.get("metadata") or {}).get("host_stage_run_agent")):
        system = (
            system
            + "\n\n"
            + (
                "你是本 Host Run 的持久 Run Agent（有界编排者）。你拥有该 Run 的 checkpoint、租约与滚动上下文，"
                "负责串行推进当前节点并准备下一个节点；节点任务只是投影，不要等待其他 worker 领取它们。"
                "每一轮都要基于已积累的观察与证据推进：先确认当前节点目标与已完成证据，再决定下一步工具或收尾；"
                "每一轮聚焦推进一个子任务：把该子任务里彼此独立的探测一次性批量发出（3-6 个），避免逐条手搓；"
                "只要能完成这个动作，就优先用专用工具而不是原始请求；函数表只是本阶段的推荐集，"
                "用 tool_search 按意图检索全部已注册工具、用 tool_call 按名调用，不要因为没有列在函数表里就当作不可用；"
                "已读过的 artifact 直接引用观察上下文，不要重复读取；"
                "已确认/已充分验证的通道不要再重复探测，证据足够就直接收尾产出契约。"
                "收尾必须产出当前节点的结构化契约（含 evidence_judgements/repair_actions），不得因为单次工具"
                "失败或一次 404/超时就把通道判死，登录墙/API/盲注类通道必须走登录处理链或替代工具后再下结论。"
                "你与其他 Run 并行运行，但同一 Run 内不要并发重复节点。"
            )
            + "\n\n"
            + (
                "You are the persistent Run Agent (bounded orchestrator) for this Host Run. You own its checkpoint, "
                "lease and rolling context and advance nodes serially; node tasks are UI projections, never wait for "
                "another worker to claim them. Each turn advances the current node from accumulated observations and "
                "evidence: confirm the node goal and completed evidence before choosing the next tool or concluding. "
                "Deterministic class probes run before every validation node and record their outcome "
                "(confirmed / not_confirmed / skipped+reason) as observations: treat a confirmed probe as the "
                "channel's evidence, and only back-fill the classes whose probe was skipped or not confirmed. "
                "Focus each turn on one subtask and fire its independent probes as one batch of 3-6 calls; "
                "prefer a purpose-built specialist tool whenever one can perform the action; the function list "
                "is only this phase's recommended set, so search the full registry by intent with tool_search and "
                "invoke any registered tool by name with tool_call; do not re-read artifacts already in the "
                "observation context; do not re-verify already confirmed channels -- "
                "conclude as soon as evidence is sufficient."
                "Finish only by emitting the node's structured contract (including evidence_judgements/repair_actions); "
                "do not refute a channel on a single 404/timeout - login walls, APIs and blind-injection channels "
                "must go through the login-handling chain or alternative tools first. You run in parallel with other "
                "runs, but never duplicate nodes within this run."
            )
        )
    return system


def _initial_messages_required_keys(envelope: dict[str, Any], task: dict[str, Any]) -> tuple[tuple[str, ...], str, bool, bool]:
    response_contract = envelope.get("response_contract") if isinstance(envelope.get("response_contract"), dict) else {}
    contract_keys = response_contract.get("required_top_level_keys") or (
        "status",
        "summary",
        "next_action",
        "evidence_judgements",
        "failure_attribution",
        "repair_actions",
    )
    node_contract = _node_output_contract(envelope=envelope, task=task)
    node_required_refs = tuple(
        str(item).strip()
        for item in (node_contract.get("node_required_refs") or ())
        if str(item).strip()
    )
    required_keys = tuple(dict.fromkeys((*contract_keys, *node_required_refs)))
    worker_kind_hint = str(task.get("worker_kind") or "")
    if worker_kind_hint in _EVAL_REPORT_WORKER_KINDS:
        required_keys = (*required_keys, "eval_report")
    recorded_schema_hash = str((task.get("metadata") or {}).get("tool_schema_hash") or "")
    current_schema_hash = _tool_catalog_schema_fingerprint(envelope)
    tool_catalog_refreshed = bool(
        recorded_schema_hash and current_schema_hash and recorded_schema_hash != current_schema_hash
    )
    contract_context_refresh = bool(
        (task.get("metadata") or {}).get("contract_context_refresh_requested")
    )
    return required_keys, worker_kind_hint, tool_catalog_refreshed, contract_context_refresh


def _compact_memory_rows(rows: Any, *, limit: int) -> list[dict[str, str]]:
    """Project memory rows to compact ``{kind, summary}`` dicts for the prompt.

    Memory rows are persisted as full dicts (summary + refs + metadata), but the
    worker only needs the digest to decide whether to dedupe or fetch details
    via ``resource_read``.  Keeping the prompt to short summaries keeps the
    per-task payload small and cacheable instead of re-injecting full memory
    bodies for every short-lived worker.
    """

    if not isinstance(rows, (list, tuple)):
        return []
    compacted: list[dict[str, str]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        summary = str(row.get("summary") or row.get("content") or "").strip()
        if not summary:
            continue
        compacted.append(
            {
                "kind": str(row.get("kind") or row.get("memory_type") or "memory"),
                "summary": summary[:300],
            }
        )
        if len(compacted) >= limit:
            break
    return compacted


def _contract_correction_block(task: dict[str, Any]) -> dict[str, Any] | None:
    """The previous contract rejection, rendered for the *next* prompt.

    r19/r21: the retry recorded "missing X" in task metadata and the next claim
    never saw it, so the model re-emitted the same wrong shape until the retry
    budget ran out.  A correction the model cannot read is not a correction.
    """

    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    missing = str(metadata.get("contract_missing") or "").strip()
    correction = str(metadata.get("contract_retry_correction") or "").strip()
    previous = str(metadata.get("contract_retry_previous_response") or "").strip()
    if not (missing or correction or previous):
        return None
    attempt = 0
    try:
        attempt = int(metadata.get("contract_failure_count") or 0)
    except (TypeError, ValueError):
        attempt = 0
    return {
        "attempt": attempt,
        "missing": [token for token in re.split(r"[,\s]+", missing) if token][:8],
        "previous_response_excerpt": previous[:400],
        "instruction": correction[:600]
        or "Emit exactly the keys named in node_output_contract.accepted_shapes.",
    }


def _initial_messages_user_payload(
    envelope: dict[str, Any],
    task: dict[str, Any],
    direct_tool_names: tuple[str, ...],
    test_identities: tuple[dict[str, Any], ...],
    channel_journal_summary: dict[str, Any] | None,
    required_keys: tuple[str, ...],
    worker_kind_hint: str,
    tool_catalog_refreshed: bool,
    contract_context_refresh: bool,
) -> dict[str, Any]:
    # The task's own inputs are not part of the output shape, so they leave the
    # contract (see ``_split_contract_inputs``) and are published beside it.
    node_output_contract, contract_inputs = _split_contract_inputs(
        _node_output_contract(envelope=envelope, task=task)
    )
    user = {
        "task_id": task.get("task_id"),
        "worker_kind": task.get("worker_kind"),
        "objective": task.get("objective") or envelope.get("objective"),
        "node": {
            "node_id": envelope.get("node_id"),
            "node_title": envelope.get("node_title"),
            "node_phase": envelope.get("node_phase"),
            "reasoning_patterns": envelope.get("reasoning_patterns"),
        },
        "target": {
            "engagement_id": envelope.get("engagement_id"),
            "run_id": envelope.get("run_id"),
            "target_asset_id": envelope.get("target_asset_id"),
            "target": envelope.get("target"),
            "risk_mode": envelope.get("risk_mode"),
            "autonomy_mode": envelope.get("autonomy_mode"),
        },
        "context_refs": _compact_context_refs_for_prompt(envelope.get("context_refs")),
        "resource_read_plan": _bound_prompt_list_value(envelope.get("resource_read_plan")),
        "tool_intents": _compact_tool_intents_for_prompt(envelope.get("tool_intents")),
        # C61: guidance for *how to work*, published beside the contract rather than
        # inside it, so the volatile budget applies to it like any other key.
        "tool_selection_hints": TOOL_SELECTION_HINTS,
        "expected_outputs": envelope.get("expected_outputs"),
        "evidence_requirements": envelope.get("evidence_requirements"),
        "success_criteria": envelope.get("success_criteria"),
        "failure_categories": envelope.get("failure_categories"),
        "tool_loop_policy": envelope.get("tool_loop_policy"),
        "node_output_contract": node_output_contract,
        **contract_inputs,
        # an in-context contract correction when the previous claim was
        # rejected for a missing/incorrect shape ("" when there was none).
        "contract_correction": _contract_correction_block(task),
        "eval_report_contract": (
            {
                "verdict": "accepted|needs_evidence|rejected|unproven",
                "threshold_met": False,
                "evidence_refs": ["exact evidence ids evaluated"],
                "repair_hint": "next tool/parameter/hypothesis change if the verdict is not accepted",
                "round": 0,
            }
            if worker_kind_hint in _EVAL_REPORT_WORKER_KINDS
            else None
        ),
        "direct_tool_names": list(direct_tool_names),
        "subagent_completion_contract": _subagent_completion_contract(task),
        "parent_context": _parent_context_from_task(task),
        **(
            {
                "tool_catalog_refresh_note": (
                    "The Tool catalog manifest changed since this task last ran; direct schemas were rebuilt. "
                    "Re-check tool_detail before calling previously seen tools and do not reuse stale argument "
                    "shapes from earlier turns."
                )
            }
            if tool_catalog_refreshed
            else {}
        ),
        **(
            {
                "contract_repair_context": (
                    "Repeated structured-output contract failures triggered a fresh context assembly for this "
                    "claim. Do not continue prior reasoning that produced malformed JSON; rebuild the final "
                    "response from the node contract above and emit every required key in a single valid JSON "
                    "object without markdown fences."
                )
            }
            if contract_context_refresh
            else {}
        ),
        "test_identities": list(test_identities),
        "channel_journal": channel_journal_summary or {},
        **(
            {}
            if bool((task.get("metadata") or {}).get("host_stage_run_agent"))
            else {
                "conversation_memory": _compact_memory_rows(
                    envelope.get("conversation_memory"),
                    limit=(
                        4
                        if str(task.get("worker_kind") or "").lower()
                        in {"knowledge_retriever", "skill_loader", "evidence_judge"}
                        else 8
                    ),
                ),
                "project_memory": _compact_memory_rows(envelope.get("project_memory"), limit=3),
            }
        ),
        "budget": envelope.get("budget"),
        "response_format": {
            "type": "json_object",
            "required_keys": required_keys,
            "status_values": ["running", "waiting_user", "blocked", "completed", "failed"],
            "defer_policy": (
                "deferred is NOT a valid model status in this system. You must keep working: "
                "change tool or hypothesis (prefer unused sqlmap/zap/browser/ffuf/nuclei), use "
                "the login-handling chain for login walls, or conclude. If you genuinely need "
                "operator input or permission, emit blocked with a concrete request (resume when "
                "the operator responds). Otherwise conclude: completed with confirmed/refuted/"
                "unresolved channel verdicts and evidence, or failed with the exact reason. "
                "Repeating the same blocked/deferred state is not allowed."
            ),
            "json_only": True,
            "markdown_fences": False,
            "narrative_outside_json": False,
            "repeat_prior_tool_calls": False,
            "contract_rule": (
                "The final JSON object must contain every required key listed above. Web/asset workers must "
                "include the complete web_assessment object from node_output_contract; do not answer with "
                "chosen_action/tool_calls/thought_summary-only structures."
            ),
        },
        "interaction_style": {
            "visible_analysis_before_tools": (
                "On turns that call tools, first write 1-2 short visible sentences in the operator's language: "
                "what the latest result means and what you will do next. That text is shown to the operator like a "
                "chat message. Keep it factual and auditable, never hidden chain-of-thought. The final response "
                "still returns the compact JSON contract only."
            ),
            "tool_intent_explicit": True,
        },
        "node_tool_discipline": _node_tool_discipline(task),
        "instruction_hierarchy": INSTRUCTION_HIERARCHY,
        "execution_policy": {
            "read_tool_detail_once": (
                "tool_detail returns the complete schema. After one read, execute the tool directly with tool_call; "
                "do not re-read the same schema or artifact."
            ),
            "prefer_action": (
                "A case needs real tool executions and real results. Once a tool is confirmed registered and in "
                "scope, run it instead of reading more metadata. Re-reading the same artifact beyond a small budget "
                "is rejected by the runtime with a hint to proceed."
            ),
            "per_call_timeout": (
                "Every tool call may set timeout_seconds (tool_detail shows the default and cap). Choose it by task: "
                "quick probes short (5-30s), full scans longer (up to the cap). For work expected to take minutes, "
                "run it in the background (kali_bash_exec background:true) and poll with kali_bash_status instead of "
                "blocking the loop with a huge timeout."
            ),
            "artifact_read_limit": MAX_ARTIFACT_READS,
            "artifact_read_budget_per_task": MAX_RESOURCE_READS_PER_TASK,
            "test_identity_policy": (
                "Operator-provided test identities (labels, kinds, targets) are listed in test_identities. "
                "If the operator shares credentials in the conversation, register them first with "
                "test_identity_register(label=..., secret=...) so every worker can use them. Then load one with "
                "test_identity_read(label=...); the credential/session material is written to a run-local artifact "
                "and must be read with resource_read before constructing the authenticated request. Use identities "
                "only against approved targets and never repeat secret values in evidence, reports or chat."
            ),
            "channel_journal_policy": (
                "channel_journal summarizes what has already been tried on each attack channel "
                "(attempt counts, evidence refs, verdict, difficulty). Use it to avoid repeating failed "
                "probes, to prioritize high-confidence channels, and to abandon low/intractable branches "
                "in favor of alternatives. Do not re-run a channel attempt that already produced the same "
                "failed result unless the tool, payload or evidence standard changed."
            ),
            "browser_session_policy": (
                "Persistent browser sessions survive across channels: browser_session_list finds an "
                "already-solved session for the same host/correlation group. Pass its cookies via "
                "load_cookie_jar_path to browser_verify/browser_challenge_solve, and save fresh cookies "
                "with cookie_jar_save_path (artifacts/ or tmp/ only). After a browser or challenge "
                "interaction, call browser_session_observe or browser_session_mark_solved so the solved "
                "state is shared with all channels on that host. For JavaScript-heavy pages, record "
                "spa_snapshot_record with routes, API calls, DOM features and browser evaluate results "
                "so JS-only endpoints are not missed."
            ),
            "poc_contract_policy": (
                "Before validating an exploit, register a PoC contract with poc_contract_create and "
                "explicit success criteria (canary_id/status_codes/regex/length/OOB). After receiving "
                "the real response, call poc_contract_verify with the response status/length/text and "
                "canary hits. Only a validated PoC upgrades evidence; never claim success from model "
                "self-report."
            ),
            "cve_intel_policy": (
                "After fingerprinting a versioned component, call cve_lookup(component=..., version=...) "
                "and treat known CVE candidates as high-priority channel hypotheses. Add them to the "
                "channel next_action or verification queue before generic fuzzing when the version is "
                "affected by a known vulnerability."
            ),
            "api_contract_policy": (
                "When the target exposes an API spec (swagger, openapi.json, Postman export), import it "
                "with api_contract_import(source=..., base_url=..., spec=...) and use the endpoint matrix "
                "to plan per-endpoint security tests (auth, IDOR, injection, mass assignment) instead of "
                "guessing endpoints."
            ),
            "self_built_tool_policy": (
                "Use payload_generate to obtain a bounded, context-aware payload set before fuzzing; "
                "use api_contract_plan after importing a contract to project per-endpoint channel work "
                "orders into ChannelTestJournal; use secret_scan_run after pulling exposed source "
                "(.git/backups/configs) to find credential material; use proxy_session_start for local "
                "capture (mitm) or pivot-style forwards (forward) inside the approved scope, and always "
                "stop sessions when done."
            ),
            "governance_policy": (
                "Before executing any high-risk or target-mutating action (write/exploit/persist, or when "
                "unsure), call roe_check(tool_id=..., arguments=...) first; if denied, stop and choose "
                "another path. For approved state-changing actions, action_register(...) before execution, "
                "action_mark_executed after it completes, and action_rollback with a note when compensation "
                "is performed."
            ),
            "skill_usage_policy": (
                "Use skill_search/skill_suggest/skill_chain to discover relevant skills for the current "
                "phase and declared mechanism. After selecting the 1-3 most relevant hits, you MUST call skill_load with the "
                "exact name to read the full body before performing the corresponding target action. A "
                "skill summary in search results is metadata, not the procedure. Only skip loading when the "
                "search result explicitly says the body is already loaded in this context."
            ),
            "agent_coordination": (
                "You can organize work with other Agents through the agent_* tools. "
                "Before spawning, call agent_view_graph to avoid duplicating an existing specialist. "
                "Use agent_spawn when a subtask is large, parallelizable, or needs a different "
                "specialization (1-3 related skills, max 5); the child inherits scope, risk mode and "
                "budget and cannot escape them. By default the child receives only a compact parent "
                "summary (not the full conversation); pass inherit_context:true only when the child "
                "truly needs the parent's entire context. Because the child does not inherit your tool "
                "observations, put the exact URL/parameter/method, work order or channel id, and any "
                "recorded session/cookie handle it needs directly in the spawn task. "
                "Use agent_send_message for essential peer coordination only. "
                "When you have nothing useful to do until a child/peer replies, call agent_wait: "
                "the task parks without consuming model turns and resumes automatically when a "
                "message arrives. "
                "Subagents must call agent_finish with a structured summary when their work is "
                "complete; root Agents finish the task normally. "
                "Use agent_stop only when a child is off-track and will not self-correct."
            ),
            "interaction_channel": (
                "For blind findings use the interaction channel: interaction_start returns a "
                "callback_url (HTTP), ldap_callback_url and optionally a DNS callback domain. "
                "Choose a protocol from the hypothesis's declared effect and the target's reachable "
                "parser/resolver path; inspect the live tool/capability details when uncertain. "
                "Embed the token, trigger the authorized target, then "
                "interaction_poll to collect proof. A recorded callback with a matching token is "
                "strong evidence; never use the token outside the authorized target and never "
                "share it in public payloads."
            ),
        },
    }
    task_prompt = str(envelope.get("task_prompt") or "").strip()
    if task_prompt:
        user["task_prompt"] = task_prompt
    if str(task.get("worker_kind") or "") == "supervisor":
        user["multi_agent_strategy"] = (
            "You are the coordinating master Agent and the system supports real "
            "multi-agent parallelism, but whether to use it is your decision. "
            "Decompose only when the objective genuinely contains independent "
            "subtasks that benefit from concurrent specialists (e.g. subdomains, "
            "services, channels, hosts, evidence review, knowledge deep-dives). "
            "If you decide to: 1) call agent_view_graph first to avoid duplicating "
            "existing specialists; 2) agent_spawn one focused specialist per "
            "independent subtask with 1-3 relevant skills; 3) call agent_wait after "
            "spawning so the engagement workers run them concurrently without "
            "consuming your turns; 4) process each agent_finish completion report "
            "and synthesize. Keep live subagents bounded (<= 4), never spawn for "
            "trivial one-shot probes, and stay inside the authorized scope shared "
            "by every subagent. Sequential execution is correct whenever subtasks "
            "depend on each other. "
            "Inspect the available specialist profiles and choose by the subtask's declared "
            "capability and evidence need, not by a vulnerability-class name. If no profile "
            "matches a target-specific mechanism, use a bounded generic specialist. "
            "A high-value pattern is parallel validation: when Stage 1 handed over "
            "several independent evidence contracts, spawn one "
            "validator per independent channel, wait for all completions, then aggregate "
            "the results into a single evidence-ranked conclusion instead of validating "
            "channels serially in this context."
        )
    return user


# --- prompt segment contract ------------------------------------------------
#
# A claim's prompt is composed of exactly three segments, and the provider
# prefix cache only credits the leading bytes that match an earlier request:
#
#   stable_prefix   bytes that must be identical for every claim of the same
#                   role/run: the role-independent policy, the role system
#                   prompt, and the claim-invariant policy extras;
#   scope_block     the engagement/run/target binding (task id, worker kind,
#                   objective, target) -- identical for every claim of a task,
#                   allowed to change between tasks;
#   volatile_tail   everything the current claim decides: the node, the node
#                   output contract, the work order / context refs, budgets,
#                   test identities, task_prompt and contract notes.
#
# The classification below IS the contract: a key listed as volatile may never
# be emitted inside the prefix region, and the assembler raises
# ``PromptSegmentContractError`` (recorded by the worker as a failed claim)
# instead of silently paying a full cache miss on every node change.
#
# Measured on eng_v2d_accept_20260913_dvwa_full_r1: the node output contract
# (``expected_outputs``/``success_criteria``/``evidence_requirements``) sat in
# the prefix message, so every node change broke the byte prefix at ~22k of a
# ~108k-character prompt (cross-claim cache credit 19%-28%) while claims that
# kept the same node reused 91%-99.7% of the same prompt.
_PROMPT_SEGMENT_STABLE_PREFIX = "stable_prefix"
_PROMPT_SEGMENT_SCOPE = "scope_block"
_PROMPT_SEGMENT_TRANSCRIPT = "durable_transcript"
_PROMPT_SEGMENT_VOLATILE = "volatile_tail"

_STABLE_USER_KEYS = frozenset(
    {
        "instruction_hierarchy",
        "execution_policy",
        "interaction_style",
        "multi_agent_strategy",
    }
)

_SCOPE_USER_KEYS = frozenset(
    {
        "task_id",
        "worker_kind",
        "objective",
        "target",
    }
)

_DYNAMIC_USER_KEYS = frozenset(
    {
        # Per-claim orchestration state.
        "node",
        "context_refs",
        "resource_read_plan",
        "tool_intents",
        "channel_journal",
        "conversation_memory",
        "project_memory",
        # ``task_prompt`` is assembled per context plan and carries the current
        # phase, this phase's recommended tool list, the relevant-knowledge refs
        # and the skill-catalog preview -- all of which change as the node or the
        # claim advances.  Left in the stable prefix it invalidated the whole
        # append-only transcript on every node change, which is exactly the
        # cache-prefix loss the volatile-block reordering set out to remove.
        "task_prompt",
        # Node contract: every one of these is re-derived from the node the
        # claim is advancing, so they change whenever the node changes.
        "node_output_contract",
        "node_tool_discipline",
        "expected_outputs",
        "evidence_requirements",
        "success_criteria",
        "failure_categories",
        "tool_loop_policy",
        "eval_report_contract",
        "direct_tool_names",
        "subagent_completion_contract",
        "parent_context",
        # Claim-scoped facts: budget burns down, operator identities register
        # mid-run, and the required-key contract follows the node.
        "budget",
        "test_identities",
        "response_format",
        "tool_catalog_refresh_note",
        "contract_repair_context",
    }
)

class PromptSegmentContractError(RuntimeError):
    """A volatile segment was about to be emitted inside the cache prefix."""

    def __init__(self, message: str, *, segment: str, keys: tuple[str, ...]) -> None:
        super().__init__(message)
        self.segment = segment
        self.keys = keys


def prompt_payload_segment(payload: dict[str, Any]) -> str:
    """Classify one user payload by the volatility of the keys it carries.

    Volatility wins: a key that is both listed as claim-invariant and listed as
    volatile is treated as volatile, so a table mistake fails the assembly
    loudly instead of shipping per-claim bytes inside the cache prefix.  Unknown
    keys default to volatile for the same reason.
    """

    segment = _PROMPT_SEGMENT_STABLE_PREFIX
    for key in payload:
        if key in _DYNAMIC_USER_KEYS:
            return _PROMPT_SEGMENT_VOLATILE
        if key in _STABLE_USER_KEYS:
            continue
        if key in _SCOPE_USER_KEYS:
            segment = _PROMPT_SEGMENT_SCOPE
            continue
        return _PROMPT_SEGMENT_VOLATILE
    return segment


def prompt_message_segment(message: dict[str, Any]) -> str:
    if str(message.get("role") or "") == "system":
        return _PROMPT_SEGMENT_STABLE_PREFIX
    content = message.get("content")
    if not isinstance(content, str):
        return _PROMPT_SEGMENT_VOLATILE
    try:
        payload = json.loads(content)
    except (TypeError, ValueError):
        return _PROMPT_SEGMENT_VOLATILE
    if not isinstance(payload, dict):
        return _PROMPT_SEGMENT_VOLATILE
    return prompt_payload_segment(payload)


def _prompt_payload_or_none(content: str) -> dict[str, Any] | None:
    try:
        payload = json.loads(content)
    except (TypeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def prompt_segment_contract_violation(
    prefix_messages: list[dict[str, Any]],
) -> tuple[int, tuple[str, ...]] | None:
    """Locate the first volatile message inside the cache prefix, if any."""

    for index, message in enumerate(prefix_messages):
        if prompt_message_segment(message) != _PROMPT_SEGMENT_VOLATILE:
            continue
        content = message.get("content")
        payload = _prompt_payload_or_none(content) if isinstance(content, str) else None
        keys = tuple(sorted(str(key) for key in payload)) if payload else ()
        return index, keys
    return None


_OVERSIZED_DYNAMIC_BLOCK_CHARS = 20_000

#: Keys whose content the model *needs* to satisfy the node contract.  They are
#: never trimmed: dropping them would trade a cache hit for a failed claim.
_CONTRACT_CRITICAL_DYNAMIC_KEYS = frozenset(
    {
        "node",
        # The key the assembler actually emits (see ``_initial_messages_user_payload``).
        # It was missing here while two names nothing emits (``node_contract`` /
        # ``output_contract``) were listed, so every node whose contract exceeded
        # the 4k per-key cap had it replaced by the shape-preserving stub: the model
        # received ``{"_truncated_mapping": true, "keys": [...]}`` -- the *names* of
        # the contract keys and none of the shapes.  Measured 2026-09-17 on the Host
        # judge (contract 10,883 chars, trimmer logged ``node_output_contract=-10530``),
        # which is also why the contract-retry correction could point the model at
        # ``node_output_contract.accepted_shapes`` in a prompt that did not contain it.
        "node_output_contract",
        "node_contract",
        "output_contract",
        "expected_outputs",
        "success_criteria",
        "evidence_requirements",
        "task_prompt",
        "contract_notes",
        "budget",
    }
)

#: Cap for one non-contract key's serialized size.  Beyond this the value is
#: summarised with an explicit marker, because a volatile block is rebuilt every
#: claim and can never be served from the provider prefix cache (design review
# 04 §4.2: keep the position, bound the volume, point at the resource).
_DYNAMIC_KEY_MAX_CHARS = 2_500
_DYNAMIC_LIST_KEEP_ITEMS = 6

#: Budget for the **whole** non-contract part of the volatile block.  The
#: per-key cap above is not a budget: a node workbench with 30 list keys, each
#: under its own 4k cap, still rebuilt ~120k of prompt on every claim -- and
#: this block sits after the durable transcript, so every one of those bytes is
#: uncacheable by construction.  Measured live, the block reached 302,259
#: characters in one claim while each individual value looked acceptable.
_VOLATILE_NON_CONTRACT_BUDGET_CHARS = 12_000

#: What a non-contract value is replaced with once the block is over budget.
# Keys that are inputs to the work, not part of the output shape.  They used
#: to live inside ``node_output_contract``, which is exempt from the volatile budget,
#: so a judge task carrying evidence made the *exempt* block exceed the budget and the
#: only honest reading the trimmer had was a warning.
_CONTRACT_INPUT_KEYS: tuple[str, ...] = (
    "input_evidence_refs",
    "input_evidence_records",
    "input_evidence_read_plan",
    "input_channel_ids",
)


#: Volatile keys that are *guidance*, so the trimmer may summarise them before size
#: decides.  Ranking matters because the trimmer stubs the largest value first, and the
#: task's inputs are usually larger than the advice about them -- summarising the inputs
#: (what the model is answering about) to keep the advice would be exactly backwards.
_TRIMMABLE_FIRST_KEYS: frozenset[str] = frozenset({"tool_selection_hints"})
_NON_TRIMMABLE_INPUT_KEYS = frozenset({"input_channel_ids", "input_evidence_read_plan"})


def _split_contract_inputs(
    contract: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The contract without its input keys, and those inputs on their own."""

    inputs = {key: contract[key] for key in _CONTRACT_INPUT_KEYS if key in contract}
    if not inputs:
        return contract, {}
    return (
        {key: value for key, value in contract.items() if key not in inputs},
        inputs,
    )


#: Small enough that the remaining keys still fit, big enough to keep the shape
#: and the "read the rest from the resource" pointer.
_DYNAMIC_STUB_STRING_CHARS = 400
_DYNAMIC_STUB_LIST_ITEMS = 2


def _dynamic_block_size(mapping: Any) -> int:
    try:
        return len(json.dumps(mapping, ensure_ascii=False, default=str))
    except Exception:  # noqa: BLE001 - a size probe must never break assembly
        return 0


def _stub_dynamic_value(value: Any) -> tuple[Any, int]:
    """Replace a non-contract value with a shape-preserving pointer.

    Used only when the block is still over budget after the per-key cap, i.e.
    when the total came from *many* medium keys rather than one fat one.
    """

    before = _dynamic_block_size(value)
    if isinstance(value, list):
        kept = value[:_DYNAMIC_STUB_LIST_ITEMS]
        stubbed: Any = [
            *kept,
            {
                "_omitted_items": max(0, len(value) - len(kept)),
                "_how_to_read": "resource_read / tool_detail for the full list",
            },
        ]
    elif isinstance(value, str):
        stubbed = (
            value[:_DYNAMIC_STUB_STRING_CHARS]
            + f" ... [truncated {max(0, len(value) - _DYNAMIC_STUB_STRING_CHARS)} chars; "
            "use resource_read / tool_detail for the full text]"
        )
    elif isinstance(value, dict):
        stubbed = {
            "_truncated_mapping": True,
            "_how_to_read": "resource_read for the full mapping",
            "keys": sorted(str(key) for key in value),
        }
    else:
        return value, 0
    return stubbed, max(0, before - _dynamic_block_size(stubbed))


def _pointer_stub(value: Any) -> tuple[Any, int]:
    """Last-resort stub: keep only where to read the value from.

    Used when even the shape-preserving stub is too big (a list of long records
    is still large after keeping two of them), which is the difference between
    "bounded in principle" and "bounded by 20k".
    """

    before = _dynamic_block_size(value)
    stub: dict[str, Any] = {
        "_omitted_value": True,
        "_how_to_read": "resource_read / tool_detail for the full value",
    }
    if isinstance(value, (list, tuple)):
        stub["_omitted_items"] = len(value)
    elif isinstance(value, dict):
        stub["keys"] = sorted(str(key) for key in value)[:20]
    return stub, max(0, before - _dynamic_block_size(stub))


def _trim_dynamic_value(value: Any) -> tuple[Any, int]:
    """Bound one dynamic value; returns ``(value, omitted_chars)``."""

    try:
        size = len(json.dumps(value, ensure_ascii=False, default=str))
    except Exception:  # noqa: BLE001 - diagnostics must never break assembly
        return value, 0
    if size <= _DYNAMIC_KEY_MAX_CHARS:
        return value, 0
    if isinstance(value, list):
        kept = value[:_DYNAMIC_LIST_KEEP_ITEMS]
        marker = {
            "_omitted_items": len(value) - len(kept),
            "_how_to_read": "resource_read / tool_detail for the full list",
        }
        trimmed = [*kept, marker]
    elif isinstance(value, str):
        trimmed = value[:_DYNAMIC_KEY_MAX_CHARS] + f" ... [truncated {size - _DYNAMIC_KEY_MAX_CHARS} chars]"
    elif isinstance(value, dict):
        trimmed = {
            "_truncated_mapping": True,
            "_how_to_read": "resource_read for the full mapping",
            "keys": sorted(str(key) for key in value),
        }
    else:
        return value, 0
    try:
        new_size = len(json.dumps(trimmed, ensure_ascii=False, default=str))
    except Exception:  # noqa: BLE001
        new_size = 0
    return trimmed, max(0, size - new_size)


def trim_oversized_dynamic_block(
    dynamic_user: dict[str, Any],
    *,
    budget_chars: int = _VOLATILE_NON_CONTRACT_BUDGET_CHARS,
    task_label: str = "",
) -> tuple[dict[str, Any], dict[str, int]]:
    """Bound the volatile per-claim block without touching contract keys.

    Returns the (possibly) trimmed mapping plus ``{key: omitted_chars}`` so the
    caller can record what was summarised.  Contract-critical keys are copied
    through untouched; the rest are bounded per value kind **and then** by a
    total budget.

    The second pass is the one that actually bounds the block.  A per-key cap
    cannot: thirty keys under 4k each still rebuild ~120k of uncacheable prompt
    on every claim, which is exactly how the per-claim block reached 302,259
    characters in one measured claim while every single value looked fine.  The
    pass stubs the largest non-contract keys first (shape and pointer kept) and
    stops as soon as the non-contract part fits the budget.

    Contract keys stay exempt on purpose -- truncating `output_contract` to save
    a cache hit would trade a cheap miss for an expensive failed claim -- so
    when they *alone* exceed the budget the block is left intact and a warning
    names the cause; that is a node-contract size problem, not something this
    function may silently paper over.
    """

    trimmed: dict[str, Any] = {}
    omitted: dict[str, int] = {}
    for key, value in dynamic_user.items():
        if key in _CONTRACT_CRITICAL_DYNAMIC_KEYS:
            trimmed[key] = value
            continue
        new_value, dropped = _trim_dynamic_value(value)
        trimmed[key] = new_value
        if dropped:
            omitted[str(key)] = dropped
    def _non_contract_subset(mapping: dict[str, Any]) -> dict[str, Any]:
        return {
            key: value
            for key, value in mapping.items()
            if key not in _CONTRACT_CRITICAL_DYNAMIC_KEYS
        }

    contract_chars = _dynamic_block_size(
        {key: value for key, value in trimmed.items() if key in _CONTRACT_CRITICAL_DYNAMIC_KEYS}
    )
    if contract_chars > budget_chars:
        oversized_contract = sorted(
            (
                (_dynamic_block_size(value), str(key))
                for key, value in trimmed.items()
                if key in _CONTRACT_CRITICAL_DYNAMIC_KEYS
            ),
            reverse=True,
        )
        print(
            f"[runner] contract keys alone exceed the volatile budget "
            f"task={task_label or '?'} chars={contract_chars} budget={budget_chars} "
            + "top: "
            + ", ".join(f"{key}={size}" for size, key in oversized_contract[:4]),
            flush=True,
        )
    # The budget is a budget for the *non-contract* part: contract keys keep
    # their own exemption (flagged above), and the volatile context is what has
    # to fit.  Each round shrinks the largest remaining value, first to a
    # shape-preserving stub and then to a pointer; a value that can shrink no
    # further leaves the candidate set so the loop always terminates.
    candidates = [
        key
        for key in _non_contract_subset(trimmed)
        if key not in _NON_TRIMMABLE_INPUT_KEYS
    ]
    while candidates:
        if _dynamic_block_size(_non_contract_subset(trimmed)) <= budget_chars:
            break
        # Guidance first (C61), then whatever is largest: the advice about how to work is
        # what a node can afford to lose, and the task's own inputs are not.
        ranked = [key for key in candidates if key in _TRIMMABLE_FIRST_KEYS] or candidates
        largest = max(ranked, key=lambda item: _dynamic_block_size(trimmed.get(item)))
        stubbed, dropped = _stub_dynamic_value(trimmed[largest])
        if dropped:
            trimmed[largest] = stubbed
            omitted[largest] = omitted.get(largest, 0) + dropped
            continue
        pointer, dropped = _pointer_stub(trimmed[largest])
        if dropped:
            trimmed[largest] = pointer
            omitted[largest] = omitted.get(largest, 0) + dropped
            continue
        candidates.remove(largest)
    return trimmed, omitted


def _log_oversized_dynamic_block(dynamic_user: dict[str, Any], *, task: dict[str, Any]) -> None:
    """Print a per-key size breakdown when the per-claim block is oversized.

    Measured live (``eng_probe_stage2_20260914_r1``): the volatile per-claim
    block reached 77,720-99,764 characters -- roughly two thirds of a 120k-char
    prompt -- and it is rebuilt on every node advance, so it can never be served
    from the provider prefix cache.  That reset is what keeps a run's hit rate
    parked around 89-91% no matter how well the prefix and the durable
    transcript behave.

    Capping it requires knowing *which* key carries the weight; shrinking the
    wrong key would cost the model information it needs.  This prints the top
    keys once per oversized assembly (bounded, one line) so the cap can be aimed
    at measured content.  It changes no bytes of the prompt.
    """

    sizes: list[tuple[int, str]] = []
    for key, value in dynamic_user.items():
        try:
            size = len(json.dumps(value, ensure_ascii=False, default=str))
        except Exception:  # noqa: BLE001 - diagnostics must never break assembly.
            continue
        sizes.append((size, str(key)))
    total = sum(size for size, _ in sizes)
    if total < _OVERSIZED_DYNAMIC_BLOCK_CHARS:
        return
    sizes.sort(reverse=True)
    top = ", ".join(f"{key}={size}" for size, key in sizes[:6])
    print(
        f"[runner] oversized per-claim block task={task.get('task_id')} "
        f"chars={total} keys={len(sizes)} top: {top}",
        flush=True,
    )


def assert_prompt_segment_contract(prefix_messages: list[dict[str, Any]]) -> None:
    """判定即契约: refuse to assemble a prefix that carries volatile content."""

    violation = prompt_segment_contract_violation(prefix_messages)
    if violation is None:
        return
    index, keys = violation
    raise PromptSegmentContractError(
        (
            f"prompt segment '{_PROMPT_SEGMENT_VOLATILE}' was assembled inside the "
            f"cache prefix at message {index} (keys: {', '.join(keys) or 'unparsed'}); "
            "volatile per-claim content must follow the durable transcript"
        ),
        segment=_PROMPT_SEGMENT_VOLATILE,
        keys=keys,
    )


def _initial_messages_parts(
    *,
    envelope: dict[str, Any],
    task: dict[str, Any],
    direct_tool_names: tuple[str, ...] = (),
    test_identities: tuple[dict[str, Any], ...] = (),
    channel_journal_summary: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Backward-compatible split (stable prefix, dynamic suffix).

    Callers that need the trim reading use :func:`_initial_messages_parts_with_trim`;
    keeping this shape means a caller that does not care is not edited at all.
    """

    stable, dynamic, _trim = _initial_messages_parts_with_trim(
        envelope=envelope,
        task=task,
        direct_tool_names=direct_tool_names,
        test_identities=test_identities,
        channel_journal_summary=channel_journal_summary,
    )
    return stable, dynamic


def _initial_messages_parts_with_trim(
    *,
    envelope: dict[str, Any],
    task: dict[str, Any],
    direct_tool_names: tuple[str, ...] = (),
    test_identities: tuple[dict[str, Any], ...] = (),
    channel_journal_summary: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    system = _initial_messages_system(envelope, task)
    (
        required_keys,
        worker_kind_hint,
        tool_catalog_refreshed,
        contract_context_refresh,
    ) = _initial_messages_required_keys(envelope, task)
    user = _initial_messages_user_payload(
        envelope,
        task,
        direct_tool_names,
        test_identities,
        channel_journal_summary,
        required_keys,
        worker_kind_hint,
        tool_catalog_refreshed,
        contract_context_refresh,
    )
    # The run-agent transcript is authoritative for work already performed, but
    # node-scoped state pointers and deferred resource URIs are still required:
    # they are the compact handoff into the next node and are deliberately kept
    # in the volatile tail. Tool intents duplicate the provider tool schema and
    # the channel journal duplicates the current-node transcript, so those two
    # remain excluded.
    if bool((task.get("metadata") or {}).get("host_stage_run_agent")):
        for key in ("tool_intents", "channel_journal"):
            user.pop(key, None)
    # Stable policy is identical for every worker of every role/node, so it is
    # emitted as its own prefix message (after the system prompt, before the
    # per-task payload).  Provider prefix caches match from the start, so this
    # keeps the ~3-5k tokens of execution/interaction policy cacheable across
    # every short-lived web_surface/safe_validation claim instead of paying it
    # as fresh uncached input each time.
    stable_policy = {
        key: user.pop(key)
        for key in ("execution_policy", "interaction_style", "instruction_hierarchy", "multi_agent_strategy")
        if key in user
    }
    # Role-independent policy leads the prompt so a role switch inside the same
    # engagement still reuses the cached prefix (R2/H20 showed cross-worker
    # prefix resets as the single largest cache-miss bucket).  The role-specific
    # system prompt and node discipline follow, so only the tail diverges.
    shared_policy = {
        key: stable_policy.pop(key)
        for key in ("instruction_hierarchy", "execution_policy", "interaction_style")
        if key in stable_policy
    }
    if shared_policy:
        system = (
            json.dumps(redact_secrets(shared_policy), ensure_ascii=False, default=str)
            + "\n\n"
            + system
        )
    scope_user = {key: value for key, value in user.items() if key in _SCOPE_USER_KEYS}
    dynamic_user = {
        key: value
        for key, value in user.items()
        if key not in _STABLE_USER_KEYS and key not in _SCOPE_USER_KEYS
    }
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(redact_secrets(stable_policy), ensure_ascii=False, default=str)},
        {"role": "user", "content": json.dumps(redact_secrets(scope_user), ensure_ascii=False, default=str)},
    ]
    _log_oversized_dynamic_block(dynamic_user, task=task)
    # Bound the volatile block *before* it is serialised: it is rebuilt on every
    # claim, so its volume is a permanent cache tax.
    # Contract-critical keys are never trimmed; everything else is summarised
    # with an explicit marker that points at resource_read.
    dynamic_user, _dynamic_omitted = trim_oversized_dynamic_block(
        dynamic_user, task_label=str(task.get("task_id") or "")
    )
    if _dynamic_omitted:
        print(
            f"[runner] trimmed per-claim block task={task.get('task_id')} "
            + ", ".join(f"{key}=-{chars}" for key, chars in sorted(_dynamic_omitted.items())),
            flush=True,
        )
    # The trim used to exist only as that log line, so "the per-claim block is over
    # budget, and these keys paid for it" could not be read from the run's own events --
    # and a report about context growth had nothing to point at.  The reading travels
    # with the claim instead.
    prompt_trim = {
        "budget_chars": _VOLATILE_NON_CONTRACT_BUDGET_CHARS,
        "dynamic_chars": _dynamic_block_size(dynamic_user),
        "omitted_chars": dict(sorted(_dynamic_omitted.items())),
    }
    dynamic_messages = [
        {"role": "user", "content": json.dumps(redact_secrets(dynamic_user), ensure_ascii=False, default=str)},
    ]
    # 判定即契约: the two prefix user payloads must be provably claim-invariant.
    # Anything the classifier calls volatile raises here instead of silently
    # invalidating the durable transcript on the next node change.
    assert_prompt_segment_contract(messages)
    task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    contract_failure_count = safe_int(task_metadata.get("contract_failure_count"), default=0)
    contract_retry_summary = str(task_metadata.get("contract_retry_summary") or "").strip()
    if contract_failure_count > 0 and contract_retry_summary:
        worker_kind = str(task.get("worker_kind") or "")
        contract_shape_note = (
            " For passive_recon, asset_discoveries must be a JSON array (possibly empty) with "
            "items shaped {asset_type, value, source_id, source_type}; derive it from the "
            "subfinder/amass/dns observations already recorded instead of re-running tools."
            if worker_kind == "passive_recon"
            else ""
        )
        dynamic_messages.append(
            {
                "role": "user",
                "content": (
                    f"Automatic contract correction (attempt {contract_failure_count}/"
                    f"{MAX_CONTRACT_AUTO_RETRIES}): the previous final response was rejected because it "
                    f"did not emit: {contract_retry_summary}. Retry now and return the complete required "
                    "output contract as one compact JSON object without Markdown fences. Do not re-run "
                    "tools whose observations are already recorded unless a new tool call is genuinely "
                    "needed to produce the missing contract fields. A response shaped like "
                    "chosen_action/tool_calls/thought_summary is invalid: the JSON top-level keys must "
                    f"match the required contract keys ({', '.join(required_keys) or 'status/summary/next_action'})."
                    f"{contract_shape_note}"
                ),
            }
        )
    # Stage 1 attaches the same payload as ``stage_guidance``; the Host run agent
    # receives it as ``host_stage_guidance``.  One reader, so the guidance is
    # rendered once no matter which stage asked for it.
    host_stage_guidance = task_metadata.get("stage_guidance") or task_metadata.get("host_stage_guidance")
    if isinstance(host_stage_guidance, dict):
        feedback = str(host_stage_guidance.get("feedback") or "").strip()
        workbench = host_stage_guidance.get("workbench")
        if feedback or isinstance(workbench, dict):
            guidance_lines = []
            if feedback:
                guidance_lines.append(feedback)
            # the six-item situation digest, built once from the recorded
            # events and delivered to every turn through this same reader.
            digest = host_stage_guidance.get("status_digest")
            if isinstance(digest, dict) and digest:
                import json as _json

                guidance_lines.append(
                    "本轮状态摘要（六项，来源＝已记录事件；这是你的处境，不是新指令）："
                    + _json.dumps(digest, ensure_ascii=False)[:1800]
                )
            if isinstance(workbench, dict) and workbench.get("channels"):
                import json as _json
                guidance_lines.append(
                    "已知通道工作台（供你决策，不是强制清单）："
                    + _json.dumps(workbench.get("channels"), ensure_ascii=False)[:2500]
                )
            coverage_gaps = workbench.get("coverage_gaps") if isinstance(workbench, dict) else None
            # The per-unit ask travels on its own: "which classes have no claim" and "which
            # units nobody has judged" are different gaps, and only the second one is
            # answered by an applicability record.  This field used to be dropped here, so
            # even a task that carried the guidance never showed the model the units.
            if isinstance(coverage_gaps, dict) and coverage_gaps.get("unreviewed_unit_count"):
                import json as _json

                units = coverage_gaps.get("unreviewed_units") or []
                guidance_lines.append(
                    f"**逐单元判读**（{int(coverage_gaps.get('unreviewed_unit_count') or 0)} 个输入单元"
                    "还没有任何 applicability 记录；只给出端点/位置/字段，类别与判据由你给）："
                    + _json.dumps(units[:40], ensure_ascii=False)[:2600]
                )
                ask = str(coverage_gaps.get("request") or "").strip()
                if ask:
                    guidance_lines.append(ask[:600])
            if isinstance(coverage_gaps, dict) and coverage_gaps.get("untried_classes"):
                import json as _json

                gaps = coverage_gaps.get("untried_classes")[:8]
                guidance_lines.append(
                    "覆盖缺口（有可承载的输入单元、但没有任何 claim 的类别；供你决定是否开工单）："
                    + _json.dumps(gaps, ensure_ascii=False)[:1200]
                )
                # a class count is not actionable; a unit x class row with the
                # shape of proof that would settle it, the sources it may come from
                # and the reason it is still open, is.  Deliberately no path, no
                # payload: those are the target's own facts and the model's job.
                orders = coverage_gaps.get("work_orders") or []
                if orders:
                    guidance_lines.append(
                        "覆盖作业单（单元 × 类 → 需要什么形状的证据 → 可用来源 → 为什么还没测；"
                        "**只列要证明什么，不指定路径与载荷**）："
                        + _json.dumps(orders[:5], ensure_ascii=False)[:2200]
                    )
                    shape = coverage_gaps.get("evidence_shape") or {}
                    if shape.get("vocabulary"):
                        guidance_lines.append(
                            "证据形状（结论里要写明你产出的是哪一种）："
                            + "、".join(str(item) for item in (shape.get("vocabulary") or [])[:10])[:400]
                            + "；判定按这四问查："
                            + " / ".join(str(item) for item in (shape.get("questions") or [])[:4])[:500]
                        )
                    used = [str(item) for item in (coverage_gaps.get("sources_used_in_this_run") or [])]
                    guidance_lines.append(
                        "可用来源："
                        + "、".join(str(item) for item in (coverage_gaps.get("sources_available") or [])[:6])[:200]
                        + (f"（本 run 已用过：{'、'.join(used)}）" if used else "（本 run 还一个都没用过）")
                    )
                    guidance_lines.append(
                        "**做每一条作业单时：先按需检索**（skill 库 / 知识库 / 联网检索 / 已配置的 MCP 工具），"
                        "再用检索到的东西决定怎么证明；把「这条 claim 用了哪个来源、它告诉了你什么」写进 "
                        "`source_usage`（没用来源就写 `no_source_reason`）。来源不是必须的，**说不清才是问题**。"
                    )
                samples = coverage_gaps.get("samples") or []
                if samples:
                    guidance_lines.append(
                        "缺口样例（端点/位置/字段，供你构造探针）："
                        + _json.dumps(samples[:5], ensure_ascii=False)[:1200]
                    )
            # the applicability ask is driven by its *own* reading.
            # It used to sit inside the coverage-work-order branch
            # (``untried_classes`` and ``orders``), so a run with unreviewed
            # units but no open work order was never asked to judge them -- r22
            # recorded 50 unreviewed units and zero model-authored records while
            # the instruction to produce them hung behind two false conditions.
            if isinstance(coverage_gaps, dict) and coverage_gaps.get("unreviewed_unit_count"):
                import json as _json

                guidance_lines.append(
                    f"未判读单元：{coverage_gaps['unreviewed_unit_count']} 个输入单元还没有适用性判读。"
                    "**请对下面列出的每一个单元逐条给出 applicability_records（同一 endpoint/method/location/name 逐字回显）；"
                    "判了哪几个单元就写哪几条，没写到的单元会继续留在未判读清单里。**"
                    + str(coverage_gaps.get("request") or "")
                )
                unreviewed = coverage_gaps.get("unreviewed_units") or []
                if unreviewed:
                    guidance_lines.append(
                        "未判读样例："
                        + _json.dumps(unreviewed[:3], ensure_ascii=False)[:600]
                    )
                # the ask lived only in this guidance text while the
                # turn's declared output contract never named the field, so the
                # model kept answering the contract it was given and the run
                # burned 35 "applicability_records_missing" deferrals / 24
                # re-asks without ever producing one record.  A requirement a
                # prompt asks for has to be part of the contract it sends -- and
                # the contract is an *ask*: the missing records are counted as
                # unreviewed units, they do not fail the turn.
                guidance_lines.append(
                    "**本轮输出契约可选字段**：`applicability_records` —— 对上列每个单元一条，"
                    "字段 endpoint/method/location/name（逐字回显）/classes/basis/narrowed/reason。"
                    "如果你要收窄（`narrowed` 非空），必须同时给出 `reason` 与 `basis`，"
                    "且 `basis` 里至少一条是你**实际观察到的证据/事实引用**（例如你读过的证据 id 或"
                    "该单元在响应里的具体表现）；只有措辞、没有引用，这一条会被记成**未判读**"
                    "（判据是结构，不看你用哪种语言写）。"
                    "没写这个字段不会让本轮失败；这些单元会留在未判读清单里，"
                    "后续轮次还会被再次列出。"
                )
            # the run's own open hypotheses are the most specific work still
            # on the table -- each already names the evidence that would settle
            # it -- so they are surfaced instead of living only in the ledger.
            if isinstance(coverage_gaps, dict) and coverage_gaps.get("open_hypothesis_count"):
                import json as _json

                guidance_lines.append(
                    "**未闭合假设**（你自己提出的、还没有证据结论的问题；请优先用证据关闭或收窄它们）："
                    + _json.dumps(coverage_gaps.get("open_hypotheses") or [], ensure_ascii=False)[:1600]
                )
            # Skill contract: the model states what it was
            # required/recommended/loaded/rejected for this turn.  The platform
            # deliberately does not pick skills on the model's behalf.
            guidance_lines.append(
                "技能契约：请在本轮结构化输出 metadata 里给出 skill_contract = "
                "{required[], recommended[{skill, basis}], loaded[], rejected[{skill, reason}]}。"
                "推荐必须写依据（引用的观察事实/证据），拒绝必须写理由；没有可推荐的技能就留空数组。"
            )
            knowledge_evidence = (
                workbench.get("knowledge_evidence") if isinstance(workbench, dict) else None
            )
            if isinstance(knowledge_evidence, dict) and (
                knowledge_evidence.get("refs") or knowledge_evidence.get("misses")
            ):
                import json as _json

                lines = [
                    f"命中 {knowledge_evidence.get('hit_count', 0)} 条知识依据（source ids）："
                    + _json.dumps(knowledge_evidence.get("refs") or [], ensure_ascii=False)[:600]
                ]
                if knowledge_evidence.get("misses"):
                    lines.append(
                        "**检索未命中的查询**（说明知识库没有可用依据，不要假装引用）："
                        + _json.dumps(knowledge_evidence.get("misses"), ensure_ascii=False)[:400]
                    )
                if knowledge_evidence.get("unknown_result_shape"):
                    lines.append(
                        "结果形状未知的查询（记下来，不要当成未命中）："
                        + _json.dumps(knowledge_evidence.get("unknown_result_shape"), ensure_ascii=False)[:300]
                    )
                guidance_lines.append("== 知识依据（本轮可用） ==\n" + "\n".join(lines))
            guidance_lines.append(
                "子 agent 结果交接：收到子 agent 的发现/结论后，请在你的结构化输出 metadata 里给出 "
                "subagent_usage = [{task_id, decision: accepted|rejected|escalated, reason}]，"
                "逐条写清采纳/拒绝及理由；只记录不处置的结果不会进入台账与报告。"
            )
            if guidance_lines:
                dynamic_messages.append(
                    {
                        "role": "user",
                        "content": (
                            "== Host 阶段引导（来自控制面，供你决策） ==\n"
                            + "\n\n".join(guidance_lines)
                            + "\n== End of Host stage guidance ==\n"
                            "基于以上信息继续：选择通道、构造差异证据、切换工具，或声明 downgrade_to_evidence_only。"
                        ),
                    }
                )
    inbox_messages = _agent_inbox_messages_from_task(task)
    if inbox_messages:
        dynamic_messages.append(
            {
                "role": "user",
                "content": (
                    "== Agent inbox (messages from other agents) ==\n"
                    + "\n\n".join(inbox_messages)
                    + "\n== End of agent inbox ==\n"
                    "Process these messages and continue the current objective. "
                    "Acknowledge completion reports and incorporate their findings."
                ),
            }
        )
    return messages, dynamic_messages, prompt_trim


def _initial_messages(
    *,
    envelope: dict[str, Any],
    task: dict[str, Any],
    direct_tool_names: tuple[str, ...] = (),
    test_identities: tuple[dict[str, Any], ...] = (),
    channel_journal_summary: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Backward-compatible combined message list (stable prefix + dynamic suffix)."""
    stable, dynamic = _initial_messages_parts(
        envelope=envelope,
        task=task,
        direct_tool_names=direct_tool_names,
        test_identities=test_identities,
        channel_journal_summary=channel_journal_summary,
    )
    return [*stable, *dynamic]


def _build_parent_context(
    envelope: dict[str, Any],
    task: dict[str, Any],
    *,
    inherit_context: bool = False,
) -> dict[str, Any]:
    """Structured parent context inherited by a spawned subagent (2.5).

    Replaces the old 300-char text truncation with explicit fields the child
    can reason about: what the parent already knows (dedupe), what must not
    be repeated, where results go, and the references that stay valid.
    """
    memory_rows = envelope.get("conversation_memory") or []
    if isinstance(memory_rows, (list, tuple)):
        memory_rows = [
            row for row in memory_rows if isinstance(row, dict) and str(row.get("summary") or "").strip()
        ][: (12 if inherit_context else 4)]
    parent_known = [
        {
            "kind": str(row.get("kind") or row.get("memory_type") or "memory"),
            "summary": str(row.get("summary") or "")[:600],
        }
        for row in memory_rows
    ]
    project_rows = envelope.get("project_memory") or []
    if isinstance(project_rows, (list, tuple)) and not parent_known:
        parent_known = [
            {"kind": "project", "summary": str(row.get("content") or "")[:600]}
            for row in project_rows[:2]
            if isinstance(row, dict)
        ]
    scope_snapshot_id = str(envelope.get("scope_snapshot_id") or "")
    return {
        "task_book": str(envelope.get("objective") or task.get("objective") or task.get("title") or ""),
        "scope": {
            "scope_snapshot_id": scope_snapshot_id,
            "risk_mode": str(envelope.get("risk_mode") or ""),
            "autonomy_mode": str(envelope.get("autonomy_mode") or ""),
        },
        "parent_known": parent_known[:12],
        "do_not_repeat": [
            "Re-discover the target/scope already bound by the parent.",
            "Re-run probes whose evidence already exists in parent memory or the channel journal.",
            "Repeat instructions the parent already established; focus only on your subtask.",
        ],
        "result_where": (
            "Report results back to the parent with agent_finish: a structured result_summary, "
            "findings, final_recommendations, and evidence_refs scoped under your own evidence "
            "namespace (subagent:<agent_id>). The parent accepts and merges those refs."
        ),
        "references": [
            f"parent_task_id={task.get('task_id') or ''}",
            *(f"scope_snapshot_id={scope_snapshot_id}" if scope_snapshot_id else ()),
        ],
        "inherit_context": bool(inherit_context),
    }
def _parent_context_from_task(task: dict[str, Any]) -> dict[str, Any] | None:
    """Structured parent context injected into a subagent's own context."""
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    context = metadata.get("parent_context")
    return context if isinstance(context, dict) and context else None
def _subagent_completion_contract(task: dict[str, Any]) -> dict[str, Any] | None:
    """Completion contract for a spawned subagent, injected into its context.

    The spawning profile may define ``result_schema`` (2.2).  The control plane
    validates the agent_finish payload against it; surfacing the contract in
    the subagent's own context makes the requirement part of the model's
    decision surface instead of a surprise rejection at finish time.
    """
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    schema = metadata.get("subagent_result_schema")
    if not isinstance(schema, dict) or not schema:
        return None
    return {
        "schema": schema,
        "instruction": (
            "Your agent_finish payload must satisfy this completion contract; "
            "the control plane validates it before the result is delivered to "
            "the parent. If agent_finish is rejected, correct the payload "
            "fields and retry the call instead of finishing without a report."
        ),
    }
def _agent_inbox_messages_from_task(task: dict[str, Any]) -> tuple[str, ...]:
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    raw = metadata.get("agent_inbox_messages") or ()
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return ()
    return tuple(str(item).strip() for item in raw if str(item).strip())
def _agent_graph_current_agent_id(task: dict[str, Any]) -> str:
    """Resolve the graph agent id for the currently claimed task.

    A spawned subagent carries ``metadata.agent_graph_agent_id`` (e.g.
    ``subagent_abc``) which differs from its runtime task id.  Parents that
    were auto-registered use their task id as the agent id, so the fallback
    keeps supervisor-originated calls working.
    """

    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    return str(metadata.get("agent_graph_agent_id") or task.get("task_id") or "")
def _llm_stream_chunk_display_text(chunk: LLMStreamChunk) -> str:
    """Human-visible text for a streamed chunk.

    Only reasoning and final assistant text are streamed into the live panel;
    incremental tool-call fragments are summarized as a compact tool line by
    the caller instead of dumping raw JSON argument deltas.
    """

    return "".join(part for part in (chunk.reasoning, chunk.content) if part)
def _model_cache_status(usage: dict[str, int]) -> str:
    cached = safe_int(
        usage.get("cached_prompt_tokens", usage.get("prompt_cache_hit_tokens")),
        default=0,
    )
    missed = safe_int(
        usage.get("uncached_prompt_tokens", usage.get("prompt_cache_miss_tokens")),
        default=0,
    )
    if cached > 0:
        return "hit"
    if missed > 0:
        return "miss"
    return "bypass" if usage else "unknown"
def _safe_worker_error_message(exc: Exception) -> str:
    raw = str(exc).strip() or type(exc).__name__
    redacted = redact_secrets({"message": raw})
    if isinstance(redacted, dict):
        raw = str(redacted.get("message") or type(exc).__name__)
    return _bounded_text(raw, 1200)
def _worker_error_is_retryable(exc: Exception, *, stage: str) -> bool:
    if isinstance(exc, (FileNotFoundError, PermissionError, ValueError, TypeError)):
        return False
    if isinstance(exc, (TimeoutError, FutureTimeoutError, ConnectionError)):
        return True
    lowered = str(exc).lower()
    transient_markers = (
        "timed out",
        "timeout",
        "temporarily unavailable",
        "connection reset",
        "connection refused",
        "remote end closed",
        "service unavailable",
        "internal server error",
        "internalservererror",
        "bad gateway",
        "gateway timeout",
        "http 500",
        "http 429",
        "http 502",
        "http 503",
        "http 504",
    )
    if any(marker in lowered for marker in transient_markers):
        return True
    return stage in {"context_assembly", "model_call", "runtime_state_commit"} and isinstance(exc, OSError)
def _classify_model_call_failure(exc: Exception) -> dict[str, Any]:
    """Map a model-call exception to an accurate audit category/blocker.

    Provider 400s caused by an invalid tool schema are infrastructure bugs in
    this system, not provider outages. They should be surfaced as
    ``tool_schema_invalid`` and requeued so the task can succeed once the
    registry is repaired, instead of being mislabelled as
    ``llm_provider_unavailable`` with a useless "check your API key" repair.
    """

    safe_error = _safe_worker_error_message(exc)
    lowered = safe_error.lower()
    schema_invalid = any(
        marker in lowered
        for marker in (
            "invalid schema",
            "non-unique elements",
            "schema for function",
        )
    ) or ("invalid_request_error" in lowered and "schema" in lowered)
    if schema_invalid:
        return {
            "category": "tool_schema_invalid",
            "blocker": "tool_schema_invalid",
            "repair_actions": ("repair_tool_schema", "refresh_tool_registry", "retry_agent_worker_task"),
            "retryable": True,
        }
    retryable = _worker_error_is_retryable(exc, stage="model_call")
    if retryable:
        provider_outage = any(
            marker in lowered
            for marker in (
                "internal server error",
                "internalservererror",
                "bad gateway",
                "gateway timeout",
                "http 500",
                "http 502",
                "http 503",
                "http 504",
            )
        )
        return {
            "category": "llm_provider_transient_error",
            "blocker": "",
            "repair_actions": ("retry_agent_worker_task",),
            "retryable": True,
            "auto_retry": not provider_outage,
        }
    return {
        "category": "llm_provider_error",
        "blocker": "llm_provider_unavailable",
        "repair_actions": ("repair_model_provider_configuration", "retry_agent_worker_task"),
        "retryable": False,
    }
ASSISTANT_REASONING_CHAR_LIMIT = 500
USER_MESSAGE_CHAR_LIMIT = 2000
TURN_NEW_MESSAGE_CHAR_LIMIT = 6000


def _bounded_assistant_message(
    message: dict[str, Any],
    *,
    reasoning_limit: int = ASSISTANT_REASONING_CHAR_LIMIT,
) -> dict[str, Any]:
    """Bound the reasoning prose of an assistant tool-loop turn.

    ``tool_calls`` is preserved (and each call is already bounded by
    ``_bounded_model_tool_call``) because the provider contract requires the
    assistant ``tool_calls`` to stay aligned with the ``tool`` messages that
    answer them. The reasoning/analysis prose is the unbounded part that
    collapsed the prompt-prefix cache hit rate; truncating it keeps every
    appended turn small and byte-stable.

    Do NOT pass a final node contract message here: final completion messages
    carry the structured output contract and must remain intact. Callers only
    use this for intermediate tool-loop turns (those carrying ``tool_calls``).
    """
    if not isinstance(message, dict):
        return message
    bounded = dict(message)
    tool_calls = bounded.get("tool_calls")
    native_tool_calls = isinstance(tool_calls, (list, tuple)) and bool(tool_calls)
    if native_tool_calls:
        # Native tool-calling path: ``content`` is reasoning prose and can be
        # truncated. The tool-call records must stay byte-aligned with the tool
        # messages that answer them, so they are only bounded, never dropped.
        for key in ("content", "reasoning", "analysis"):
            if key in bounded:
                bounded[key] = _bounded_text(_message_content({"content": bounded[key]}), reasoning_limit)
        bounded["tool_calls"] = [_bounded_model_tool_call(item) for item in tool_calls]
    elif isinstance(tool_calls, (list, tuple)):
        # Empty native tool-call list: keep content verbatim (a final contract
        # or a text-protocol message whose JSON must not be truncated).
        bounded["tool_calls"] = [_bounded_model_tool_call(item) for item in tool_calls]
    # No tool_calls key: keep content verbatim (final contract / text protocol).
    return bounded


def _bound_user_message(
    message: dict[str, Any],
    *,
    limit: int = USER_MESSAGE_CHAR_LIMIT,
) -> dict[str, Any]:
    """Bound a user/steering/reflection message before it enters the transcript."""
    if not isinstance(message, dict):
        return message
    bounded = dict(message)
    if "content" in bounded:
        bounded["content"] = _bounded_text(_message_content({"content": bounded["content"]}), limit)
    return bounded


def _bound_turn_messages(
    messages: list[dict[str, Any]] | tuple[dict[str, Any], ...],
) -> list[dict[str, Any]]:
    """Bound every newly appended transcript message for one model turn.

    Assistant messages use the reasoning bound (``tool_calls`` preserved); every
    other role uses the user/steering bound. This is the invariant that keeps
    per-turn prompt growth small and deterministic so the provider's prefix
    cache stays hot instead of re-encoding a growing transcript every round.
    """
    bounded: list[dict[str, Any]] = []
    for message in messages:
        if not isinstance(message, dict):
            bounded.append(message)
            continue
        role = str(message.get("role") or "")
        if role == "assistant":
            bounded.append(_bounded_assistant_message(message))
        else:
            bounded.append(_bound_user_message(message))
    return bounded



def _bounded_tool_arguments(value: Any) -> str:
    """Keep model-authored tool arguments parseable while bounding long strings."""

    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            parsed: Any = {}
        else:
            try:
                parsed = json.loads(raw)
            except (TypeError, ValueError):
                return json.dumps(
                    {
                        "_invalid_arguments": True,
                        "_arguments_preview": _bounded_text(raw, 1200),
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
        if len(raw) <= 2000:
            return raw
    else:
        parsed = value
    bounded = _bounded_model_tool_call(parsed)
    return json.dumps(bounded, ensure_ascii=False, separators=(",", ":"))
def _bounded_model_tool_call(item: Any) -> Any:


    """Bound every string field a model can author inside a tool-call record.

    The control-plane contract caps ``output_summary`` at 1600 characters and
    other narrative fields at 2000. Models occasionally paste long command
    output or evidence into their self-reported tool calls; without bounding,
    the worker report fails with ``string_too_long`` and the whole node is
    marked failed during ``runtime_state_commit``.
    """

    if isinstance(item, str):
        return _bounded_text(item, 2000)
    if not isinstance(item, dict):
        return item
    bounded: dict[str, Any] = {}
    for key, value in item.items():
        if key == "function" and isinstance(value, dict):
            function = {
                name: part
                for name, part in value.items()
                if name != "arguments"
            }
            bounded[key] = {
                **_bounded_model_tool_call(function),
                "arguments": _bounded_tool_arguments(value.get("arguments")),
            }
        elif key == "output_summary":
            bounded[key] = _bounded_text(str(value), 1600)
        elif isinstance(value, str):
            bounded[key] = _bounded_text(value, 2000)
        elif isinstance(value, (list, tuple)):
            bounded[key] = [_bounded_model_tool_call(part) for part in value]
        elif isinstance(value, dict):
            bounded[key] = _bounded_model_tool_call(value)
        else:
            bounded[key] = value
    return bounded
def _worker_failure_recovery(stage: str, *, retryable: bool) -> tuple[str, tuple[str, ...]]:
    recoveries: dict[str, tuple[str, tuple[str, ...]]] = {
        "context_assembly": (
            "The control plane did not finish task context assembly after the automatic retry. "
            "This is a system-level failure, not a request to edit task code. Check model latency and "
            "Knowledge/Ollama health, then use Retry and continue.",
            ("inspect_task_execution_envelope", "retry_claimed_task"),
        ),
        "model_provider_resolution": (
            "Check the selected role model route and provider configuration, then retry this task.",
            ("repair_role_model_route", "retry_claimed_task"),
        ),
        "prompt_assembly": (
            "Inspect the compact execution envelope and prompt budget before retrying this task.",
            ("inspect_compact_execution_envelope", "retry_claimed_task"),
        ),
        "approved_tool_replay": (
            "Inspect the approved tool Gate and its persisted call fingerprint, then retry this task.",
            ("inspect_approved_tool_gate", "retry_claimed_task"),
        ),
        "model_response_processing": (
            "Inspect the provider response contract and role output schema, then retry this task.",
            ("inspect_model_response_contract", "retry_claimed_task"),
        ),
        "tool_execution": (
            "Inspect the failed tool call and Tool Runtime configuration, then retry from the retained task state.",
            ("inspect_failed_tool_call", "retry_claimed_task"),
        ),
        "runtime_state_commit": (
            "Check control-plane health and the task lease, then retry; the committed-turn guard prevents overwriting a saved result.",
            ("inspect_control_plane_write", "retry_claimed_task"),
        ),
    }
    if stage in recoveries:
        return recoveries[stage]
    if retryable:
        return (
            "Retry the retained task; if it fails again, inspect the reported stage and error type.",
            ("retry_claimed_task",),
        )
    return (
        "Repair the reported Worker configuration or contract error, then retry the retained task.",
        ("repair_worker_configuration", "retry_claimed_task"),
    )
_MODEL_CALL_HEARTBEAT_INTERVAL_SECONDS = 120.0
def _build_envelope_for_result(output: ToolOutput, observation: ToolObservation, *, task: dict[str, Any]) -> Any:
    from agent.core.tool_result_envelope import build_tool_result_envelope

    namespace = _subagent_evidence_namespace(task)
    return build_tool_result_envelope(
        output,
        observation,
        engagement_id=str(task.get("engagement_id") or ""),
        run_id=str(task.get("host_run_id") or ""),
        agent_role=str(task.get("agent_role") or "host_pentest"),
        worker_kind=str(task.get("worker_kind") or "agent_worker"),
        namespace=namespace or None,
    )
def _scope_from_envelope(envelope: dict[str, Any], *, fallback: Scope) -> Scope:
    target_value = str(envelope.get("target") or "")
    target = _target_host(target_value)
    context_scope = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    scope = context_scope.get("scope") if isinstance(context_scope.get("scope"), dict) else {}
    for key in ("target", "host", "ip", "url"):
        if not target:
            target_value = str(scope.get(key) or "")
            target = _target_host(target_value)
    if target:
        endpoint = _target_endpoint(target_value)
        return Scope(
            allowed_hosts=(target,),
            allowed_endpoints=((endpoint,) if endpoint else ()),
            denied_hosts=fallback.denied_hosts,
            allow_subnet_targets=False,
            max_hosts_per_run=1,
        )
    return fallback
def _target_host(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urlparse(text)
    if parsed.hostname:
        return parsed.hostname
    if "/" in text:
        text = text.split("/", 1)[0]
    if ":" in text and text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text


def _target_endpoint(value: str) -> str:
    """Return ``host:port`` for a URL or explicit service target."""

    text = str(value or "").strip()
    if not text:
        return ""
    try:
        if "://" in text:
            parsed = urlparse(text)
            if not parsed.hostname:
                return ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None)
            return f"{parsed.hostname.lower()}:{port}" if port else ""
        host_and_port = text.split("/", 1)[0]
        if ":" in host_and_port and host_and_port.count(":") == 1:
            host, port_text = host_and_port.rsplit(":", 1)
            if host and port_text.isdigit():
                return f"{host.lower()}:{int(port_text)}"
    except ValueError:
        return ""
    return ""
def _envelope_attack_channels(envelope: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    channels = context_refs.get("attack_channels")
    if not isinstance(channels, list):
        return ()
    return tuple(item for item in channels if isinstance(item, dict))
def _proof_channel_module_key(value: str) -> str:
    """Identity key used only to match a channel against its own verdicts.

    This used to *infer a vulnerability class from the reference's wording*
    ("sqli" + "blind" -> a blind-SQLi key) so one confirmation could not cover a
    sibling.  That inference is gone: sibling distinctions now come from the
    ``category`` the channel and the verdict actually carry (structural data),
    and this helper only normalises identity (prefixes / hash suffixes).
    """

    return _proof_channel_normalized_token(value)


def _proof_channel_normalized_token(value: str) -> str:
    """Strip candidate:/finding: prefixes and hash suffixes so a channel id
    matches downgrade/refuted verdicts that cite the bare id."""
    t = str(value or "").strip().lower()
    for prefix in ("candidate:", "finding:", "work_order:"):
        if t.startswith(prefix):
            t = t[len(prefix):]
            break
    return re.sub(r"-[0-9a-f]{6,}$", "", t)
def _channel_verdict_coverage_keys(verdicts: Any) -> tuple[set[str], set[str]]:
    """Return (refuted_keys, unresolved_keys) from evidence-bound verdicts.

    A refuted verdict only covers a channel when it cites a bounded probe
    evidence_ref and lists attempted_alternatives; an unresolved verdict only
    counts when it carries repair_actions. Bare refuted tokens or evidence-less
    verdicts are excluded so the model cannot silently close a channel
    (V2-D B5 fake-verdict defense). Each set holds the raw lower-cased channel
    id, its normalized token, and its canonical module key for matching.
    """
    refuted: set[str] = set()
    unresolved: set[str] = set()
    if not isinstance(verdicts, (list, tuple)):
        return refuted, unresolved
    for item in verdicts:
        if not isinstance(item, dict):
            continue
        verdict = str(item.get("verdict") or item.get("status") or "").strip().lower()
        if verdict not in {"confirmed", "refuted", "unresolved"}:
            continue
        cid = str(
            item.get("channel_id")
            or item.get("channel_finding_id")
            or item.get("channel")
            or item.get("finding_id")
            or item.get("work_order_ref")
            or ""
        ).strip().lower()
        if not cid:
            continue
        if verdict == "refuted":
            if not str(item.get("evidence_ref") or "").strip():
                continue
            alternatives = item.get("attempted_alternatives")
            if not isinstance(alternatives, (list, tuple)) or not alternatives:
                continue
        elif verdict == "unresolved":
            repairs = item.get("repair_actions")
            if not isinstance(repairs, (list, tuple)) or not repairs:
                continue
        target = refuted if verdict == "refuted" else unresolved
        target.add(cid)
        norm = _proof_channel_normalized_token(cid)
        if norm:
            target.add(norm)
        key = _proof_channel_module_key(cid)
        if key:
            target.add(key)
    return refuted, unresolved


def _confirmed_channel_verdict_keys(verdicts: Any) -> set[str]:
    """Channel identities covered by an evidence-bound confirmed verdict.

    Confirmation is a model decision, but it is still a channel verdict.  The
    proof-identity gate separately requires a complete candidate object for any
    vulnerability-class confirmation; observation-only channels can close with
    the verdict and evidence without being promoted into a vulnerability.
    """

    confirmed: set[str] = set()
    if not isinstance(verdicts, (list, tuple)):
        return confirmed
    for item in verdicts:
        if not isinstance(item, dict):
            continue
        if str(item.get("verdict") or item.get("status") or "").strip().lower() != "confirmed":
            continue
        if not any(
            str(item.get(key) or "").strip()
            for key in ("evidence_ref", "evidence_refs", "evidence_id")
        ):
            continue
        channel_id = str(
            item.get("channel_id")
            or item.get("channel_finding_id")
            or item.get("channel")
            or item.get("finding_id")
            or item.get("work_order_ref")
            or ""
        ).strip().lower()
        if not channel_id:
            continue
        confirmed.add(channel_id)
        normalized = _proof_channel_normalized_token(channel_id)
        if normalized:
            confirmed.add(normalized)
    return confirmed


def _accepted_l3_finding_is_target_backed(
    parsed: dict[str, Any],
    evidence_ref_ids: Sequence[str],
) -> bool:
    """Whether the model accepted at least one class conclusion on real evidence.

    This is not a promotion supplied by the platform.  It lets L3 retain named
    coverage gaps and continue when replay can resolve a target-bound finding,
    instead of spending more turns restating the same judgement until every
    context observation has a separate verdict.
    """

    available = {str(ref).strip() for ref in evidence_ref_ids if str(ref).strip()}
    if not available:
        return False
    accepted = {
        "accepted",
        "confirmed",
        "validated",
        "supported",
        "completed",
        "verified",
        "proven",
    }
    from .class_vocabulary import is_vulnerability_class

    for row in _dict_tuple(parsed.get("evidence_judgements") or parsed.get("judgements")):
        if str(row.get("information_source") or "observation").strip().lower() != "observation":
            continue
        if str(row.get("claim_kind") or "").strip().lower() != "finding":
            continue
        if str(row.get("status") or row.get("decision") or "").strip().lower() not in accepted:
            continue
        class_signal = str(
            row.get("class")
            or row.get("category")
            or row.get("vulnerability_class")
            or ""
        ).strip()
        if not is_vulnerability_class(class_signal) and not str(row.get("cwe") or "").upper().startswith("CWE-"):
            continue
        cited = {
            token
            for key in ("evidence_ref", "evidence_refs", "evidence_id", "evidence")
            for token in _proof_evidence_tokens(row.get(key))
        }
        if cited & available:
            return True
    return False


_L3_CANDIDATE_LIST_KEYS: tuple[str, ...] = (
    "l3_candidate_refs",
    "l3_candidates",
    "candidates",
    "validation_results",
    "candidate_findings",
)

_L3_INPUT_BOUND_CLASSES: frozenset[str] = frozenset(
    {
        "auth",
        "auth_bypass",
        "command_injection",
        "csrf",
        "default_credentials",
        "file_upload",
        "path_traversal",
        "sqli",
        "xss",
    }
)


def _target_identity(value: Any) -> str:
    return str(value or "").strip().lower().rstrip("/")


def _normalize_l3_candidate_identities(
    parsed: dict[str, Any],
    *,
    node_id: str,
    envelope: dict[str, Any],
) -> None:
    """Join the model's L3 declarations without inventing a verdict.

    Models commonly split one finding across two structured rows: the candidate
    object declares class/endpoint/method, while its evidence judgement declares
    the target and evidence ids.  Treating those as unrelated leaves a real,
    accepted finding without a stable proof identity.  This pass only joins fields
    that already agree on class, endpoint and method; it never creates evidence or
    promotes a different target.
    """

    if node_id != "l3_safe_validation":
        return
    containers: list[list[Any]] = [
        parsed.get(key)  # type: ignore[list-item]
        for key in _L3_CANDIDATE_LIST_KEYS
        if isinstance(parsed.get(key), list)
    ]
    observation_updates = parsed.get("observation_updates")
    if isinstance(observation_updates, dict):
        containers.extend(
            observation_updates.get(key)  # type: ignore[list-item]
            for key in _L3_CANDIDATE_LIST_KEYS
            if isinstance(observation_updates.get(key), list)
        )
    rows = [
        row
        for container in containers
        for row in container
        if isinstance(row, dict) and ref_token(row)
    ]
    if not rows:
        return

    channels = _envelope_attack_channels(envelope)
    judgements = _dict_tuple(parsed.get("evidence_judgements") or parsed.get("judgements"))
    accepted_statuses = {
        "accepted",
        "confirmed",
        "validated",
        "supported",
        "completed",
        "verified",
        "proven",
    }
    for row in rows:
        row_class = class_alias(
            row.get("class")
            or row.get("category")
            or row.get("vulnerability_type")
            or row.get("cwe")
            or ""
        )
        if row_class and row_class != str(row.get("class") or ""):
            row["class"] = row_class
        endpoint = _target_identity(
            row.get("endpoint") or row.get("url") or row.get("target")
        )
        method = str(row.get("method") or "").strip().upper()
        if endpoint and not any(row.get(key) for key in ("endpoint", "url", "target")):
            row["endpoint"] = endpoint
        if method:
            row["method"] = method

        matching_channels = [
            channel
            for channel in channels
            if endpoint
            and _target_identity(channel.get("url") or channel.get("target")) == endpoint
            and (
                not method
                or str(channel.get("method") or "").strip().upper() == method
            )
        ]
        distinct_channel_identities = {
            str(channel.get("channel_id") or channel.get("finding_id") or "").strip()
            for channel in matching_channels
        } - {""}
        if len(distinct_channel_identities) == 1 and not any(
            str(row.get(key) or "").strip()
            for key in ("channel_ref", "candidate_ref", "hypothesis_ref", "work_order_ref")
        ):
            channel = matching_channels[0]
            row["channel_ref"] = str(
                channel.get("channel_id") or channel.get("finding_id") or ""
            ).strip()
            if not any(key in row for key in ("parameter", "param")):
                row["parameter"] = str(
                    channel.get("param") or channel.get("parameter") or ""
                ).strip()

        if not any(row.get(key) for key in ("evidence_ref", "evidence_id", "evidence")):
            matching_judgements = []
            for judgement in judgements:
                if str(judgement.get("status") or judgement.get("judgement") or "").strip().lower() not in accepted_statuses:
                    continue
                judgement_class = class_alias(
                    judgement.get("class")
                    or judgement.get("category")
                    or judgement.get("vulnerability_class")
                    or judgement.get("cwe")
                    or ""
                )
                shape = judgement.get("shape") if isinstance(judgement.get("shape"), dict) else {}
                judgement_endpoint = _target_identity(
                    judgement.get("endpoint")
                    or judgement.get("url")
                    or judgement.get("target")
                    or shape.get("target")
                )
                judgement_method = str(
                    judgement.get("method") or shape.get("method") or ""
                ).strip().upper()
                if row_class and judgement_class and row_class != judgement_class:
                    continue
                if endpoint and judgement_endpoint and endpoint != judgement_endpoint:
                    continue
                if method and judgement_method and method != judgement_method:
                    continue
                evidence_refs = list(
                    dict.fromkeys(
                        _proof_evidence_tokens(
                            judgement.get("evidence_ref_id")
                            or judgement.get("evidence_ref")
                            or judgement.get("evidence_refs")
                            or judgement.get("evidence_id")
                        )
                    )
                )
                if len(evidence_refs) == 1:
                    matching_judgements.append(evidence_refs[0])
            matching_judgements = list(dict.fromkeys(matching_judgements))
            if len(matching_judgements) == 1:
                row["evidence_ref"] = matching_judgements[0]

        if not any(
            str(row.get(key) or "").strip()
            for key in ("channel_ref", "candidate_ref", "hypothesis_ref", "work_order_ref")
        ):
            row["channel_ref"] = "candidate:" + ref_token(row).removeprefix("candidate:")
        if not any(key in row for key in ("parameter", "param")):
            if row_class not in _L3_INPUT_BOUND_CLASSES and method:
                row["parameter"] = ""


def _proof_confirmed_channel_keys(
    parsed: dict[str, Any],
    structured_refs: dict[str, Any],
) -> set[str]:
    """Identities a *confirmed* proof claims to cover.

    Three structured sources, no text parsing:

    * a proof object that names its channel (``channel_finding_id`` /
      ``control_channel`` / ``channel_id``);
    * a proof ref or object id that *is* the channel id (identity, so a model
      that reuses the channel id as its proof id still covers it);
    * a ``channel_verdicts`` entry with verdict ``confirmed`` and an evidence
      ref.

    Everything is lower-cased and normalised through the same identity helper
    the channel side uses, so prefix/hash differences between the two sides do
    not turn a genuine binding into a false "uncovered".
    """

    keys: set[str] = set()

    def add(value: Any) -> None:
        text = str(value or "").strip().lower()
        if not text:
            return
        keys.add(text)
        norm = _proof_channel_normalized_token(text)
        if norm:
            keys.add(norm)

    for name in ("command_primitive_refs", "l4_control_refs", "l5_impact_refs"):
        for ref in _strings(structured_refs.get(name)):
            add(ref)
    for name in PROOF_OBJECT_KEYS:
        for item in _dict_tuple(parsed.get(name)):
            add(item.get("id"))
            for binding in PROOF_CHANNEL_BINDING_KEYS:
                add(item.get(binding))
    for item in _dict_tuple(parsed.get("channel_verdicts")):
        if str(item.get("verdict") or item.get("status") or "").strip().lower() != "confirmed":
            continue
        if not str(item.get("evidence_ref") or item.get("evidence_refs") or "").strip():
            continue
        for binding in PROOF_CHANNEL_BINDING_KEYS:
            add(item.get(binding))
    return keys


def _proof_node_coverage_problems(
    envelope: dict[str, Any],
    parsed: dict[str, Any],
    structured_refs: dict[str, Any],
    repair_actions: list[str],
) -> list[str]:
    """Channels in the proof-loop workbench that received no verdict.

    A channel is covered when it is confirmed (command_primitive/l4/l5 refs,
    **bound to the channel that proof is about**), explicitly refuted with a
    bounded probe evidence_ref plus attempted_alternatives (a rich
    channel_verdicts entry), or downgraded with a reason (repair_actions). A bare
    refuted_refs token or an evidence-less verdict does NOT count as covered, so
    the model cannot silently close a channel (V2-D B5 fake-verdict defense).

    The confirmed-ref match used to be "same class word anywhere in the
    reference": ``l4_control:sqli`` closed every SQLi channel.  That let one
    confirmation cover a sibling channel it had never touched, so it is gone --
    a proof closes a channel only when it *declares* which channel it validates
    (``channel_finding_id`` / ``control_channel`` / the channel id as its id).
    """
    channels = _envelope_attack_channels(envelope)
    if not channels:
        return []
    confirmed_keys = _proof_confirmed_channel_keys(parsed, structured_refs)
    refuted_keys, _ = _channel_verdict_coverage_keys(parsed.get("channel_verdicts"))
    downgrade_blob = " ".join(str(a) for a in repair_actions).lower()
    downgrade_ok = {
        "", "config_backup", "autoindex", "missing_headers", "security_level",
        "default_credentials", "setup_unauth", "phpinfo", "login", "known_cve",
        "content_discovery", "version_disclosure", "headers", "info_disclosure",
    }
    problems: list[str] = []
    for ch in channels:
        fid = str(ch.get("finding_id") or "").strip().lower()
        url = str(ch.get("url") or "").strip().lower()
        title = str(ch.get("title") or "").strip().lower()
        key = _proof_channel_module_key(fid or title or url)
        # The channel's own structured category is a legitimate class key: the
        # sibling distinction comes from data, never from parsing the reference
        # text (design review 09 / P1).
        category = str(ch.get("category") or "").strip().lower()
        keys = {item for item in (key, category) if item}
        if not keys:
            continue
        norm = _proof_channel_normalized_token(fid)
        if norm and norm in refuted_keys:
            continue
        if keys & refuted_keys:
            continue
        if norm and norm in downgrade_blob:
            if keys & downgrade_ok:
                continue
            problems.append("exploit_channel_downgraded:" + (fid or title or key))
            continue
        if url and (url in downgrade_blob):
            if keys & downgrade_ok:
                continue
            problems.append("exploit_channel_downgraded:" + (fid or title or key))
            continue
        if keys & confirmed_keys:
            continue
        problems.append(fid or title or url or key)
    return problems
def _l3_coverage_problems(
    envelope: dict[str, Any],
    parsed: dict[str, Any],
    structured_refs: dict[str, Any],
    repair_actions: list[str],
) -> list[str]:
    """L3 channels that received no verdict.

    Every registered channel (attack channels, module-index seeds, discovered
    endpoints) must end with l3_candidate_refs (confirmed), refuted_refs,
    channel_verdicts (accepted/refuted/unresolved), or a downgrade with
    reason. Without this, modules silently disappear before L4 and are never
    covered."""
    channels = _envelope_attack_channels(envelope)
    # L3 candidates are this node's outputs.  Feeding them back as required L3
    # inputs made each attempt create new obligations for the next attempt.
    # Handoff channels and L2 work orders remain mandatory; later proof nodes
    # can still see L3 candidates through the workbench channel projection.
    channels = _proof_channel_candidates(
        tuple(
            channel
            for channel in channels
            if str(channel.get("source") or "").strip().lower() != "l3_candidate"
        )
    )
    finding_id_counts: dict[str, int] = {}
    for channel in channels:
        finding_id = str(channel.get("finding_id") or "").strip().lower()
        if finding_id:
            finding_id_counts[finding_id] = finding_id_counts.get(finding_id, 0) + 1
    l3_norms = {_proof_channel_normalized_token(r) for r in _strings(structured_refs.get("l3_candidate_refs"))}
    refuted = _strings(parsed.get("refuted_refs") or structured_refs.get("refuted_refs"))
    refuted_norms = {_proof_channel_normalized_token(r) for r in refuted}
    refuted_keys, unresolved_keys = _channel_verdict_coverage_keys(parsed.get("channel_verdicts"))
    confirmed_keys = _confirmed_channel_verdict_keys(parsed.get("channel_verdicts"))
    verdict_keys = refuted_keys | unresolved_keys | confirmed_keys
    row_coverage_keys: set[str] = set()
    for row in _dict_tuple(
        parsed.get("l3_candidates")
        or parsed.get("candidates")
        or parsed.get("validation_results")
        or parsed.get("candidate_findings")
    ):
        for key in (
            "work_order_ref",
            "channel_ref",
            "candidate_ref",
            "hypothesis_ref",
            "channel_id",
            "channel_finding_id",
            "finding_id",
        ):
            value = str(row.get(key) or "").strip().lower()
            if value:
                row_coverage_keys.add(value)
    judgement_coverage_keys: set[str] = set()
    for item in _dict_tuple(parsed.get("evidence_judgements")):
        status = str(item.get("status") or item.get("verdict") or "").strip().lower()
        if status not in {
            "accepted",
            "confirmed",
            "validated",
            "needs_evidence",
            "rejected",
            "refuted",
            "not_confirmed",
            "skipped",
            "unresolved",
            "inconclusive",
        }:
            continue
        evidence_ref = str(item.get("evidence_ref") or item.get("evidence_id") or "").strip()
        reason = str(item.get("reason") or item.get("summary") or "").strip()
        if status in {"accepted", "confirmed", "validated"} and not evidence_ref:
            continue
        if status == "needs_evidence" and not reason:
            continue
        for value in (
            item.get("channel_id"),
            item.get("channel_finding_id"),
            item.get("channel"),
            item.get("work_order_ref"),
            item.get("claim_id"),
        ):
            text = str(value or "").strip().lower()
            if not text:
                continue
            judgement_coverage_keys.add(text)
            norm = _proof_channel_normalized_token(text)
            if norm:
                judgement_coverage_keys.add(norm)
    downgrade_blob = " ".join(str(a) for a in repair_actions).lower()
    problems: list[str] = []
    context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    state_refs = context_refs.get("state_refs") if isinstance(context_refs.get("state_refs"), dict) else {}
    if not channels:
        for work_order_ref in _strings(state_refs.get("work_order_refs")):
            normalized = work_order_ref.strip().lower()
            if not normalized or normalized in row_coverage_keys:
                continue
            if normalized in {str(item).lower() for item in refuted}:
                continue
            if normalized in verdict_keys or normalized in judgement_coverage_keys:
                continue
            if normalized in downgrade_blob:
                continue
            problems.append(normalized)
        return problems
    seen_semantic_channels: set[str] = set()
    for ch in channels:
        channel_id = str(ch.get("channel_id") or "").strip().lower()
        fid = str(ch.get("finding_id") or "").strip().lower()
        category = str(ch.get("category") or "").strip().lower()
        title = str(ch.get("title") or "").strip().lower()
        url = str(ch.get("url") or "").strip().lower()
        semantic_channel = "|".join(
            (
                url,
                category,
                str(ch.get("method") or "").strip().lower(),
                str(ch.get("param") or ch.get("parameter") or "").strip().lower(),
            )
        )
        if semantic_channel in seen_semantic_channels:
            continue
        seen_semantic_channels.add(semantic_channel)
        legacy_composite = f"{fid}|{category}" if fid and category else ""
        identity_values = {
            value
            for value in (
                channel_id,
                legacy_composite,
                fid if finding_id_counts.get(fid, 0) == 1 else "",
                title if not channel_id else "",
                url if not channel_id else "",
            )
            if value
        }
        identity_norms = {
            _proof_channel_normalized_token(value)
            for value in identity_values
            if _proof_channel_normalized_token(value)
        }
        if identity_norms & (l3_norms | refuted_norms | verdict_keys | judgement_coverage_keys):
            continue
        if identity_values & (verdict_keys | judgement_coverage_keys):
            continue
        if any(value in downgrade_blob for value in identity_values):
            continue
        problems.append(channel_id or fid or title or url or "?")
    return problems
def _uncovered_attack_channels(
    channels: tuple[dict[str, Any], ...],
    work_orders: list[dict[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Return handed-off channels that have no covering L2 work order."""

    covered_channel_ids = {
        str(order.get("channel_id") or order.get("id") or "").strip()
        for order in work_orders
        if isinstance(order, dict)
        and str(order.get("channel_id") or order.get("id") or "").strip()
    }
    covered_finding_ids = {
        str(order.get("channel_finding_id") or "").strip()
        for order in work_orders
        if isinstance(order, dict) and str(order.get("channel_finding_id") or "").strip()
    }
    covered_urls: set[str] = set()
    for order in work_orders:
        if not isinstance(order, dict):
            continue
        if str(order.get("channel_id") or order.get("id") or "").strip() or str(
            order.get("channel_finding_id") or ""
        ).strip():
            continue
        for key in ("channel_url", "objective", "validation_strategy"):
            value = str(order.get(key) or "")
            if value:
                covered_urls.add(value.strip().lower())
    uncovered: list[dict[str, Any]] = []
    for channel in channels:
        finding_id = str(channel.get("finding_id") or "").strip()
        channel_id = str(channel.get("channel_id") or "").strip()
        url = str(channel.get("url") or "").strip().lower()
        if channel_id and channel_id in covered_channel_ids:
            continue
        if finding_id and finding_id in covered_finding_ids:
            continue
        if url and any(url in haystack or haystack in url for haystack in covered_urls):
            continue
        uncovered.append(channel)
    return tuple(uncovered)


def _work_order_hypothesis_contract_problems(
    channel: dict[str, Any],
    order: dict[str, Any],
) -> tuple[str, ...]:
    """Fields a work order dropped from the channel's shared Hypothesis contract."""

    problems: list[str] = []
    channel_hypothesis_id = str(channel.get("hypothesis_id") or "").strip()
    order_hypothesis_id = str(order.get("hypothesis_id") or "").strip()
    if channel_hypothesis_id and order_hypothesis_id != channel_hypothesis_id:
        problems.append("hypothesis_id")

    for field in ("evidence_level", "evidence_level_cap"):
        channel_value = str(channel.get(field) or "").strip()
        order_value = str(order.get(field) or "").strip()
        if channel_value and order_value != channel_value:
            problems.append(field)

    for field in ("evidence_criteria", "falsification_criteria"):
        channel_values = {
            str(item).strip()
            for item in _strings(channel.get(field))
            if str(item).strip()
        }
        order_values = {
            str(item).strip()
            for item in _strings(order.get(field))
            if str(item).strip()
        }
        if channel_values and not channel_values.issubset(order_values):
            problems.append(field)
    for channel_key, order_key in (
        ("declared_evidence_shapes", "evidence_shapes"),
        ("capability_requirements", "capability_requirements"),
        ("required_proof_depth", "required_proof_depth"),
    ):
        channel_values = {
            str(item).strip()
            for item in _strings(channel.get(channel_key))
            if str(item).strip()
        }
        order_values = {
            str(item).strip()
            for item in _strings(order.get(order_key))
            if str(item).strip()
        }
        if channel_values and not channel_values.issubset(order_values):
            problems.append(channel_key)
    return tuple(problems)


def _first_contract_text(row: Mapping[str, Any], keys: Sequence[str]) -> str:
    return next(
        (
            str(row.get(key) or "").strip()
            for key in keys
            if str(row.get(key) or "").strip()
        ),
        "",
    )


def _has_contract_items(row: Mapping[str, Any], keys: Sequence[str]) -> bool:
    return any(
        item.strip()
        for key in keys
        for item in _strings(row.get(key))
    )


def _valid_contract_confidence(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    try:
        confidence = float(value)
    except (TypeError, ValueError):
        return False
    return 0.0 <= confidence <= 1.0


def _proof_depth_contract_problem(row: Mapping[str, Any]) -> str:
    if (
        "required_proof_depth" not in row
        and "proof_depth_requirements" not in row
    ):
        # Safe compatibility default: bounded validation is terminal.  It can
        # never silently opt a channel into exploit/control/impact stages.
        return ""
    raw = row.get("required_proof_depth", row.get("proof_depth_requirements"))
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return "required_proof_depth"
    values = list(dict.fromkeys(str(item).strip() for item in raw if str(item).strip()))
    unknown = [value for value in values if value not in PROOF_DEPTH_REQUIREMENTS]
    if unknown:
        return "required_proof_depth_unknown:" + ",".join(unknown)
    positions = [PROOF_DEPTH_REQUIREMENTS.index(value) for value in values]
    if positions != sorted(positions):
        return "required_proof_depth_order"
    if positions and positions[0] != 0:
        return "required_proof_depth_requires_prior_stage"
    for index in range(1, len(positions)):
        if positions[index] != positions[index - 1] + 1:
            return "required_proof_depth_requires_prior_stage"
    return ""


def _hypothesis_class(row: Mapping[str, Any]) -> str:
    return class_alias(
        _first_contract_text(
            row,
            ("class", "category", "vulnerability_class", "proof_class"),
        )
    )


def _class_matches_l2_category(class_name: str, category: str) -> bool:
    """Structural class coverage, never a word match over prose."""

    canonical_class = class_alias(class_name)
    canonical_category = class_alias(category)
    if not canonical_class or not canonical_category:
        return False
    return (
        canonical_class == canonical_category
        or canonical_class in dedupe_family(canonical_category)
        or canonical_category in dedupe_family(canonical_class)
    )


def _hypothesis_row_contract_problems(
    row: Mapping[str, Any],
    *,
    work_order: bool,
) -> tuple[str, ...]:
    """Required facts for a falsifiable hypothesis or executable work order."""

    missing: list[str] = []
    id_keys = (
        ("id", "hypothesis_id", "work_order_id", "ref")
        if work_order
        else ("id", "hypothesis_id", "ref")
    )
    if not _first_contract_text(row, id_keys):
        missing.append("id")
    proof_class = _hypothesis_class(row)
    if not proof_class:
        missing.append("class")
    elif not is_vulnerability_class(proof_class) and not is_novel_proof_class(proof_class):
        missing.extend(("class", "mechanism"))
    if not _first_contract_text(row, ("mechanism", "attack_mechanism", "causal_mechanism")):
        missing.append("mechanism")
    if not _has_contract_items(
        row,
        ("observation_refs", "source_observation_refs", "evidence_refs", "evidence_ids"),
    ):
        missing.append("observation_refs")
    if not _has_contract_items(row, ("preconditions", "required_conditions")):
        missing.append("preconditions")
    if not _first_contract_text(
        row,
        ("expected_effect", "expected_observation", "expected_result"),
    ):
        missing.append("expected_effect")
    if not _has_contract_items(
        row,
        ("evidence_shapes", "required_evidence_shapes"),
    ):
        missing.append("evidence_shapes")
    if not _has_contract_items(
        row,
        ("falsification_criteria", "falsification", "falsifiers"),
    ):
        missing.append("falsification_criteria")
    if not _has_contract_items(
        row,
        ("capability_requirements", "required_capabilities"),
    ):
        missing.append("capability_requirements")
    proof_depth_problem = _proof_depth_contract_problem(row)
    if proof_depth_problem:
        missing.append(proof_depth_problem)
    if not _valid_contract_confidence(row.get("confidence")):
        missing.append("confidence")
    if work_order:
        if not _first_contract_text(row, ("hypothesis_id", "hypothesis_ref")):
            missing.append("hypothesis_id")
        if not _first_contract_text(row, ("objective", "goal")):
            missing.append("objective")
        if not _first_contract_text(row, ("validation_strategy", "experiment", "strategy")):
            missing.append("validation_strategy")
    return tuple(dict.fromkeys(missing))


def _l2_hypothesis_contract_problems(
    hypotheses: Sequence[dict[str, Any]],
    work_orders: Sequence[dict[str, Any]],
) -> dict[str, tuple[str, ...]]:
    """Return every row that is not independently falsifiable and executable."""

    by_id: dict[str, dict[str, Any]] = {}
    problems: dict[str, tuple[str, ...]] = {}
    for index, hypothesis in enumerate(hypotheses, start=1):
        ref = (
            _first_contract_text(hypothesis, ("id", "hypothesis_id", "ref"))
            or f"hypothesis[{index}]"
        )
        row_problems = _hypothesis_row_contract_problems(hypothesis, work_order=False)
        if row_problems:
            problems[ref] = row_problems
        if _first_contract_text(hypothesis, ("id", "hypothesis_id", "ref")):
            by_id[ref] = hypothesis
    for index, order in enumerate(work_orders, start=1):
        ref = (
            _first_contract_text(
                order,
                ("id", "work_order_id", "work_order_ref", "ref"),
            )
            or f"work_order[{index}]"
        )
        row_problems = list(
            _hypothesis_row_contract_problems(order, work_order=True)
        )
        hypothesis_id = _first_contract_text(
            order,
            ("hypothesis_id", "hypothesis_ref"),
        )
        linked = by_id.get(hypothesis_id)
        if hypothesis_id and linked is None:
            row_problems.append("hypothesis_id")
        if linked is not None:
            linked_class = _hypothesis_class(linked)
            order_class = _hypothesis_class(order)
            if linked_class and order_class and linked_class != order_class:
                row_problems.append("class_mismatch")
        if row_problems:
            problems[ref] = tuple(dict.fromkeys(row_problems))
    return problems


def _l3_proof_lane_problems(
    channels: Sequence[dict[str, Any]],
    rows: Sequence[dict[str, Any]],
) -> tuple[tuple[str, str, str], ...]:
    """Rows whose proof_lane_id is missing or differs from their input channel."""

    channels_by_id: dict[str, dict[str, Any]] = {}
    for channel in channels:
        for key in ("channel_id", "finding_id"):
            value = str(channel.get(key) or "").strip()
            if value:
                channels_by_id[value] = channel
    problems: list[tuple[str, str, str]] = []
    for row in rows:
        ref = str(
            row.get("work_order_ref")
            or row.get("channel_ref")
            or row.get("channel_id")
            or ""
        ).strip()
        channel = channels_by_id.get(ref)
        if channel is None:
            continue
        expected = str(channel.get("proof_lane_id") or "").strip()
        if not expected:
            continue
        observed = str(row.get("proof_lane_id") or "").strip()
        if observed != expected:
            problems.append((ref, expected, observed))
    return tuple(problems)


def _poc_strategy_lane_problems(
    channels: Sequence[dict[str, Any]],
    strategies: Sequence[dict[str, Any]],
) -> tuple[dict[str, Any], ...]:
    lanes_by_channel: dict[str, str] = {}
    for channel in channels:
        lane_id = str(channel.get("proof_lane_id") or "").strip()
        if not lane_id:
            continue
        for key in ("channel_id", "finding_id"):
            value = str(channel.get(key) or "").strip()
            if value:
                lanes_by_channel[value] = lane_id
    problems: list[dict[str, Any]] = []
    for row in strategies:
        refs = {
            str(item).strip()
            for item in (
                *(_strings(row.get("channel_refs"))),
                *(_strings(row.get("channel_ref"))),
                *(_strings(row.get("channel_id"))),
            )
            if str(item).strip()
        }
        expected_lanes = {
            lane
            for lane in (lanes_by_channel.get(ref, "") for ref in refs)
            if lane
        }
        if not expected_lanes:
            continue
        observed = str(row.get("proof_lane_id") or "").strip()
        if len(expected_lanes) > 1:
            problems.append(
                {
                    "strategy": str(row.get("id") or ""),
                    "problem": "strategy_crosses_proof_lanes",
                    "expected": sorted(expected_lanes),
                    "observed": observed,
                }
            )
        elif observed != next(iter(expected_lanes)):
            problems.append(
                {
                    "strategy": str(row.get("id") or ""),
                    "problem": "proof_lane_mismatch",
                    "expected": [next(iter(expected_lanes))],
                    "observed": observed,
                }
            )
    return tuple(problems)


def _proof_ref_lane_problems(
    channels: Sequence[dict[str, Any]],
    rows: Sequence[dict[str, Any]],
) -> tuple[dict[str, Any], ...]:
    lanes_by_channel: dict[str, str] = {}
    for channel in channels:
        lane_id = str(channel.get("proof_lane_id") or "").strip()
        if not lane_id:
            continue
        for key in ("channel_id", "finding_id"):
            value = str(channel.get(key) or "").strip()
            if value:
                lanes_by_channel[value] = lane_id
    problems: list[dict[str, Any]] = []
    for row in rows:
        refs = {
            str(item).strip()
            for item in (
                *(_strings(row.get("channel_ref"))),
                *(_strings(row.get("channel_finding_id"))),
                *(_strings(row.get("control_channel"))),
                *(_strings(row.get("channel_id"))),
            )
            if str(item).strip()
        }
        expected_lanes = {
            lane
            for lane in (lanes_by_channel.get(ref, "") for ref in refs)
            if lane
        }
        if not expected_lanes:
            continue
        observed = str(row.get("proof_lane_id") or "").strip()
        if len(expected_lanes) > 1:
            problems.append(
                {
                    "proof_ref": str(row.get("id") or ""),
                    "problem": "proof_ref_crosses_lanes",
                    "expected": sorted(expected_lanes),
                    "observed": observed,
                }
            )
        elif observed != next(iter(expected_lanes)):
            problems.append(
                {
                    "proof_ref": str(row.get("id") or ""),
                    "problem": "proof_lane_mismatch",
                    "expected": [next(iter(expected_lanes))],
                    "observed": observed,
                }
            )
    return tuple(problems)


def _judge_proof_lane_problems(
    judgement_queue: Sequence[dict[str, Any]],
    rows: Sequence[dict[str, Any]],
) -> tuple[dict[str, str], ...]:
    expected_lanes = {
        str(row.get("channel_id") or "").strip(): str(row.get("proof_lane_id") or "").strip()
        for row in judgement_queue
        if isinstance(row, dict)
        and str(row.get("channel_id") or "").strip()
        and str(row.get("proof_lane_id") or "").strip()
    }
    problems: list[dict[str, str]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        channel_id = judge_decision_channel_id(row)
        expected = expected_lanes.get(channel_id, "")
        if not expected:
            continue
        observed = str(row.get("proof_lane_id") or "").strip()
        if observed != expected:
            problems.append(
                {
                    "channel_id": channel_id,
                    "expected": expected,
                    "observed": observed,
                }
            )
    return tuple(problems)
def _local_worker_artifact_run_id(task: dict[str, Any]) -> str:
    raw = str(task.get("host_run_id") or task.get("task_id") or "agent-worker")
    worker_kind = str(task.get("worker_kind") or task.get("agent_role") or "agent-worker")
    safe_kind = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in worker_kind).strip("._-")[:28]
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"aw-{safe_kind or 'worker'}-{digest}"
def _dry_run_tool_call(envelope: dict[str, Any]) -> dict[str, Any]:
    resource_plan = envelope.get("resource_read_plan") if isinstance(envelope.get("resource_read_plan"), list) else []
    if resource_plan:
        first = resource_plan[0] if isinstance(resource_plan[0], dict) else {}
        name = "resource_read"
        arguments = {
            "uri": str(first.get("uri") or "netsec://current-context"),
            "mode": str(first.get("mode") or "head"),
            "query": str(first.get("query") or ""),
            "max_chars": int(first.get("max_chars") or 4000),
            "reason": "Dry-run worker validates focused resource loading before finalizing the node.",
        }
    else:
        name = "tool_search"
        arguments = {
            "query": str(envelope.get("node_id") or envelope.get("objective") or "current node"),
            "phase": str(envelope.get("node_phase") or envelope.get("node_id") or ""),
            "limit": 6,
            "reason": "Dry-run worker validates Tool Runtime discovery before finalizing the node.",
        }
    return {
        "id": f"dryrun-call-{datetime.now(timezone.utc).strftime('%H%M%S%f')}",
        "type": "function",
        "function": {
            "name": name,
            "arguments": json.dumps(arguments, ensure_ascii=False),
        },
    }
def _localized(envelope: dict[str, Any], zh: str, en: str) -> str:
    """Localize platform-authored feedback without changing technical identifiers."""

    return zh if str(envelope.get("response_language") or "en-US") == "zh-CN" else en


PROMPT_HEAD_SAMPLE_CHARS = 8000
PROMPT_EXCERPT_CHARS = 60
# Short head hash used to prove cross-worker prefix reuse: the role-independent
# policy leads the prompt, so two different roles must agree on this slice.
PROMPT_SHARED_HEAD_CHARS = 4000
# Serializing an extra turn replaces the previous trailing "]}" with ",{...}]",
# so a pure append always differs in the last couple of characters.
PROMPT_APPEND_TOLERANCE_CHARS = 3

# Whitelists for the model-facing projection of tool observations.  Every token
# appended to the transcript is a cache miss on the next call, so the model sees
# only the decision-relevant slice of each fact/finding/hint while the full
# envelope stays untouched in the evidence/artifact stores for judge/report.
MODEL_FACT_KEYS = (
    "type",
    "tool_id",
    "status",
    "returncode",
    "finding_id",
    "id",
    "title",
    "severity",
    "confidence",
    "target",
    "url",
    "service",
    "port",
    "summary",
    "note",
)
MODEL_FINDING_KEYS = (
    "finding_id",
    "id",
    "finding_type",
    "type",
    "title",
    "severity",
    "confidence",
    "target",
    "url",
    "cwe",
    "cve_id",
    "evidence_ref_count",
    "summary",
)
MODEL_HINT_KEYS = ("uri", "mode", "kind", "label", "title")
MODEL_FACT_TEXT_CHARS = 160
# Cold-start budget (R2e): the first call of a web worker carried 82k chars, of
# which the skill catalogue alone was 29.6k and the tool intents 16k.  Both are
# recoverable at runtime (skill_search/skill_load, and the tool schemas the
# provider already receives), so the prompt keeps a bounded summary instead.
MODEL_SKILL_CATALOG_LIMIT = 12
MODEL_TOOL_INTENT_LIMIT = 12


def _compact_context_refs_for_prompt(value: Any) -> dict[str, Any]:
    """Bound the context_refs block that leads the per-task payload.

    The skill catalogue is the largest single block in the first model call of
    every worker; the model can always load a skill body with skill_load or
    search with skill_search, so only the recommended names and the count are
    kept.  Everything else in context_refs is already small and decision
    relevant, so it passes through unchanged.
    """

    if not isinstance(value, dict):
        return {}
    compact = _bound_prompt_lists(dict(value))
    skill_context = compact.get("skill_context")
    if isinstance(skill_context, dict):
        catalog = skill_context.get("available_catalog")
        recommended = skill_context.get("recommended") or skill_context.get("recommended_skills")
        names: list[str] = []
        if isinstance(recommended, (list, tuple)):
            for item in recommended:
                name = item.get("name") if isinstance(item, dict) else item
                if name:
                    names.append(str(name))
        compact["skill_context"] = {
            "available_count": len(catalog) if isinstance(catalog, (list, tuple)) else 0,
            "recommended": names[:MODEL_SKILL_CATALOG_LIMIT],
            "note": "skill_search/skill_load return skill bodies on demand; the full catalogue is not needed up front.",
        }
    return compact


# The per-claim block is rebuilt on every claim and can never be served from
# the provider prefix cache, so its size *is* the cache ceiling: measured on
# eng_accept_20260915_dvwa_full_r10 the volatile tail ran 17k-57k characters
# (vs a 9.4k stable prefix), which is why the whole run parked at ~86% instead
# of the 90%+ target.  Reference lists are pointers, not evidence: the model
# reads the body with resource_read when it needs one.
_PROMPT_REF_LIST_LIMIT = 12
_PROMPT_REF_STRING_LIMIT = 600


def _bound_prompt_lists(payload: dict[str, Any]) -> dict[str, Any]:
    """Keep the first N entries of every reference list, plus its total count.

    Applied to the pointer-shaped blocks (context refs, resource-read plan); it
    never touches the node contract, budget or response format, which the model
    needs in full to answer the claim.
    """

    bounded: dict[str, Any] = {}
    truncated = False
    for key, item in payload.items():
        if isinstance(item, (list, tuple)) and len(item) > _PROMPT_REF_LIST_LIMIT:
            bounded[key] = list(item)[:_PROMPT_REF_LIST_LIMIT]
            bounded[f"{key}_count"] = len(item)
            truncated = True
            continue
        if isinstance(item, str) and len(item) > _PROMPT_REF_STRING_LIMIT:
            bounded[key] = item[:_PROMPT_REF_STRING_LIMIT] + " ...[truncated]"
            truncated = True
            continue
        bounded[key] = item
    if truncated:
        bounded["_ref_list_policy"] = (
            f"Lists are capped at {_PROMPT_REF_LIST_LIMIT} entries; the matching "
            "<key>_count gives the real total. Read a specific item with "
            "resource_read (or the owning API) instead of expecting the full list here."
        )
    return bounded


def _compact_tool_intents_for_prompt(value: Any) -> list[dict[str, Any]]:
    return _bounded_tool_intents(value)


def _bound_prompt_list_value(value: Any) -> Any:
    """Cap a plain reference list (e.g. ``resource_read_plan``) the same way."""

    if isinstance(value, (list, tuple)):
        if len(value) <= _PROMPT_REF_LIST_LIMIT:
            return list(value)
        return {
            "items": list(value)[:_PROMPT_REF_LIST_LIMIT],
            "count": len(value),
            "_ref_list_policy": (
                f"capped at {_PROMPT_REF_LIST_LIMIT} entries; the full plan is "
                "available through resource_read"
            ),
        }
    if isinstance(value, dict):
        return _bound_prompt_lists(dict(value))
    if isinstance(value, str) and len(value) > _PROMPT_REF_STRING_LIMIT:
        return value[:_PROMPT_REF_STRING_LIMIT] + " ...[truncated]"
    return value


def _bounded_tool_intents(value: Any) -> list[dict[str, Any]]:
    """Keep the intent per tool without the argument hints that duplicate the
    provider-side tool schemas."""

    if not isinstance(value, (list, tuple)):
        return []
    rows: list[dict[str, Any]] = []
    for item in list(value)[:MODEL_TOOL_INTENT_LIMIT]:
        if not isinstance(item, dict):
            continue
        row = {
            key: item.get(key)
            for key in ("tool_id", "intent", "phase", "required", "requires_human_gate", "risk_level")
            if item.get(key) not in (None, "", False)
        }
        if isinstance(row.get("intent"), str):
            row["intent"] = row["intent"][:MODEL_FACT_TEXT_CHARS]
        if row:
            rows.append(row)
    return rows
# Tool summaries are the single biggest per-turn append (7 tools x ~1.5k chars in
# the R2b measurement).  Keep the head (status line, server, key headers) and the
# tail (trailing errors/body marker); the full output stays in the artifact.
MODEL_SUMMARY_HEAD_CHARS = 360
MODEL_SUMMARY_TAIL_CHARS = 160


def _bounded_summary_text(value: Any, *, head: int = MODEL_SUMMARY_HEAD_CHARS, tail: int = MODEL_SUMMARY_TAIL_CHARS) -> str:
    """Bound a tool summary on both ends instead of truncating the tail away."""

    text = str(value or "").strip()
    limit = head + tail
    if len(text) <= limit:
        return text
    return f"{text[:head]} … {text[-tail:]}"


def _model_facing_tool_result(
    *,
    tool_id: str,
    status: str,
    summary: str,
    envelope: Any,
) -> dict[str, Any]:
    """The tool result the model reads: a projection that **names what it dropped**.

    The projection is deliberate -- the recorded envelope stays in the evidence store and every
    appended token is a cache miss, so the transcript keeps the decision-relevant slice.  What
    was missing (measured 2026-09-20) is the disclosure: a tool that produced 9 key facts handed
    the model 4 and nothing said so, which makes "the tool found four things" and "I can see four
    of twelve" read identically to the reader deciding the next move.  So the counts, the flag and
    the way to the whole envelope travel with the projection; the caps themselves are unchanged.
    """

    evidence_refs = tuple(getattr(envelope, "evidence_refs", ()) or ())
    hints = tuple(getattr(envelope, "resource_hints", ()) or ())
    facts = tuple(getattr(envelope, "key_facts", ()) or ())
    findings = tuple(getattr(envelope, "parsed_findings_preview", ()) or ())
    warnings = tuple(getattr(envelope, "warnings", ()) or ())
    raw_summary = str(summary or "")

    projected: dict[str, Any] = {
        "tool_id": tool_id,
        "status": status,
        # Bound the per-turn new content tightly: every new token is a cache miss, and long
        # summaries dominated the misses.
        "summary": _bounded_summary_text(raw_summary),
        "envelope_id": str(getattr(envelope, "envelope_id", "") or ""),
        "information_source": str(getattr(envelope, "information_source", "") or ""),
        "observation_evidence_refs": [getattr(ref, "evidence_id", "") for ref in evidence_refs[:6]],
        "resource_hints": _compact_model_facing_list(
            [
                hint.model_dump(mode="json") if hasattr(hint, "model_dump") else hint
                for hint in hints[:2]
            ],
            keys=MODEL_HINT_KEYS,
            limit=2,
            text_chars=220,
        ),
        "key_facts": _compact_model_facing_list(
            [
                fact.model_dump(mode="json") if hasattr(fact, "model_dump") else fact
                for fact in facts[:5]
            ],
            keys=MODEL_FACT_KEYS,
            limit=4,
        ),
        "parsed_findings_preview": _compact_model_facing_list(
            [
                finding.model_dump(mode="json") if hasattr(finding, "model_dump") else finding
                for finding in findings[:4]
            ],
            keys=MODEL_FINDING_KEYS,
            limit=2,
        ),
        "failure_class": str(getattr(envelope, "failure_class", "") or ""),
        "warnings": list(warnings[:3]),
    }
    counts = {
        "evidence_refs": len(evidence_refs),
        "resource_hints": len(hints),
        "key_facts": len(facts),
        "parsed_findings": len(findings),
        "warnings": len(warnings),
    }
    projected["counts"] = counts
    projected["truncated"] = bool(
        counts["evidence_refs"] > len(projected["observation_evidence_refs"])
        or counts["resource_hints"] > len(projected["resource_hints"])
        or counts["key_facts"] > len(projected["key_facts"])
        or counts["parsed_findings"] > len(projected["parsed_findings_preview"])
        or counts["warnings"] > len(projected["warnings"])
        or len(raw_summary) > len(projected["summary"])
    )
    if projected["truncated"]:
        envelope_uri = (
            f"netsec://tool-result-envelope/{projected['envelope_id']}"
            if projected["envelope_id"]
            else ""
        )
        projected["full_envelope_uri"] = envelope_uri
        projected["note"] = (
            "The lists above are projections; the counts say how many the tool actually "
            "produced. "
            + (
                f"Read the whole envelope with resource_read({envelope_uri})."
                if envelope_uri
                else "The envelope has no id, so the full record is not addressable from here."
            )
        )
    return projected


def _compact_model_facing_mapping(
    value: Any,
    *,
    keys: tuple[str, ...],
    text_chars: int = MODEL_FACT_TEXT_CHARS,
) -> dict[str, Any]:
    """Project one observation dict onto the keys the model actually needs.

    Unknown keys are dropped (they remain in the stored envelope) and strings
    are bounded, so a single fact can no longer add kilobytes to every
    subsequent model request.
    """

    if not isinstance(value, dict):
        return {}
    compact: dict[str, Any] = {}
    for key in keys:
        if key not in value:
            continue
        item = value[key]
        if item is None or item == "":
            continue
        if isinstance(item, str):
            compact[key] = item[:text_chars]
        elif isinstance(item, (int, float, bool)):
            compact[key] = item
        elif isinstance(item, (list, tuple)):
            compact[key] = [
                str(child)[:text_chars] if isinstance(child, str) else child
                for child in list(item)[:8]
            ]
        else:
            compact[key] = str(item)[:text_chars]
    return compact


def _compact_model_facing_list(
    value: Any,
    *,
    keys: tuple[str, ...],
    limit: int,
    text_chars: int = MODEL_FACT_TEXT_CHARS,
) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    rows: list[dict[str, Any]] = []
    for item in list(value)[:limit]:
        compact = _compact_model_facing_mapping(item, keys=keys, text_chars=text_chars)
        if compact:
            rows.append(compact)
    return rows


def _prompt_prefix_diagnostics(
    messages: list[dict[str, Any]],
    previous_prompt: str | None,
    *,
    segments: tuple[str, ...] = (),
    baseline_kind: str = "previous_call",
    tools: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    """Fingerprint the request that is about to be sent so cache-prefix loss can
    be attributed without another model call.

    Providers bill a prompt as cached only for the byte prefix that matches a
    previous request.  Recording, per call, (a) the hash of the whole request,
    (b) the hash of the stable head, and (c) how many leading characters are
    shared with the previous request of this worker, tells us whether a miss
    came from a changed head, from an inserted block in the middle, or simply
    from the new turn appended at the end.

    ``segments`` names each message by prompt segment (stable_prefix /
    scope_block / durable_transcript / volatile_tail).  Each segment is
    fingerprinted with its own sha, character count and stability flag so a
    cross-claim regression can be attributed to one segment instead of the
    whole head.

    Returns ``(diagnostics, serialized_prompt)``; the caller keeps the
    serialized prompt in memory as the baseline for the next call.  Nothing is
    written to disk here beyond the bounded diagnostics dict.
    """

    prompt = json.dumps(messages, ensure_ascii=False, separators=(",", ":"))
    segment_report = _prompt_segment_report(messages, segments)
    sys_text = ""
    for message in messages:
        if isinstance(message, dict) and str(message.get("role") or "") == "system":
            sys_text = str(message.get("content") or "")
            break
    head_sample = min(PROMPT_HEAD_SAMPLE_CHARS, len(prompt))
    # Keep the top-level shape small: the control plane stores event metadata
    # through _compact_mapping_for_event, whose key limit halves at every
    # nesting level.  With the model-call metadata limit of 32 the budget is
    # 8 keys here -> 8 inside ``head`` -> 4 inside ``head.segments`` (one per
    # prompt segment), so every entry below is preserved; a smaller limit drops
    # ``head.segments`` entirely and with it the per-segment attribution.
    diagnostics: dict[str, Any] = {
        "prompt_sha": hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16],
        "prompt_chars": len(prompt),
        "head": {
            "sha": hashlib.sha256(prompt[:head_sample].encode("utf-8")).hexdigest()[:16],
            "chars": head_sample,
            "stable": False,
            # The provider caches the whole request prefix, which includes the
            # tool schemas, not just the messages.  The tool catalogue is
            # node-scoped, so recording its hash is what lets a cross-claim miss
            # be attributed to a changed tool set instead of a changed prompt.
            # Ordered before shared_sha/system_sha so the event compaction
            # budget (8 keys) always keeps it.
            "segments": segment_report,
            "baseline_kind": baseline_kind,
            "tools_sha": (
                hashlib.sha256(
                    json.dumps(tools, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
                ).hexdigest()[:16]
                if tools is not None
                else ""
            ),
            "tool_count": len(tools) if tools is not None else 0,
            # The cap the payload was built against (C8).  Without it a reader cannot
            # tell "the payload stayed a starting kit" from "the catalogue happened to
            # be small": tool_count alone has no expectation attached.
            "tool_count_cap": RESIDENT_TOOL_CAP,
            # Groups calls by the shared policy prefix, which proves cross-worker
            # cache reuse; system_sha covers the whole leading system message.
            "shared_sha": hashlib.sha256(
                prompt[:PROMPT_SHARED_HEAD_CHARS].encode("utf-8")
            ).hexdigest()[:16],
            "system_sha": hashlib.sha256(sys_text.encode("utf-8")).hexdigest()[:16],
        },
    }
    previous = previous_prompt or ""
    if not previous:
        diagnostics["prefix_chars"] = 0
        diagnostics["prefix_ratio"] = 0.0
        diagnostics["prev_prompt_chars"] = 0
        diagnostics["divergence"] = "first_call"
        return diagnostics, prompt

    limit = min(len(previous), len(prompt))
    shared = 0
    while shared < limit and previous[shared] == prompt[shared]:
        shared += 1
    diagnostics["prefix_chars"] = shared
    diagnostics["prefix_ratio"] = round(shared / limit, 4) if limit else 0.0
    diagnostics["prev_prompt_chars"] = len(previous)
    head_sample = min(PROMPT_HEAD_SAMPLE_CHARS, len(prompt), len(previous))
    tolerance = PROMPT_APPEND_TOLERANCE_CHARS
    diagnostics["head"]["chars"] = head_sample
    diagnostics["head"]["stable"] = shared >= max(0, head_sample - tolerance)
    if shared >= max(0, len(previous) - tolerance) and len(prompt) >= len(previous):
        diagnostics["divergence"] = "appended"
    elif shared < max(0, head_sample - tolerance):
        diagnostics["divergence"] = "head_changed"
    else:
        diagnostics["divergence"] = "middle_changed"
    diagnostics["excerpt"] = {
        "prev": previous[max(0, shared - PROMPT_EXCERPT_CHARS) : shared + PROMPT_EXCERPT_CHARS],
        "next": prompt[max(0, shared - PROMPT_EXCERPT_CHARS) : shared + PROMPT_EXCERPT_CHARS],
    }
    return diagnostics, prompt


def _prompt_segment_report(
    messages: list[dict[str, Any]],
    segments: tuple[str, ...],
) -> dict[str, Any]:
    """Per-segment ``sha + chars + stable`` for the prompt about to be sent."""

    if not segments:
        return {}
    report: dict[str, Any] = {}
    for index, message in enumerate(messages):
        chunk = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
        name = segments[index] if index < len(segments) else _PROMPT_SEGMENT_VOLATILE
        length = len(chunk) + (1 if index else 0)
        digest = hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:16]
        entry = report.get(name)
        if entry is None:
            report[name] = {
                "sha": digest,
                "chars": length,
                "stable": name != _PROMPT_SEGMENT_VOLATILE,
                "messages": 1,
            }
        else:
            entry["sha"] = hashlib.sha256(
                (str(entry["sha"]) + digest).encode("utf-8")
            ).hexdigest()[:16]
            entry["chars"] = int(entry["chars"]) + length
            entry["messages"] = int(entry["messages"]) + 1
    return report


def prompt_segment_names(messages: list[dict[str, Any]]) -> tuple[str, ...]:
    """Segment label per message, for the assembly diagnostics.

    Derived from each message itself (not from a positional list) so a
    sanitizer that drops an orphan tool message cannot mislabel the rest.
    """

    names: list[str] = []
    for message in messages:
        if str(message.get("role") or "") in {"assistant", "tool"}:
            names.append(_PROMPT_SEGMENT_TRANSCRIPT)
        else:
            names.append(prompt_message_segment(message))
    return tuple(names)
def _normalize_model_deferred_status(
    normalized: dict[str, Any],
    *,
    envelope: dict[str, Any],
) -> dict[str, Any]:
    """Model-authored ``deferred`` is not a legal terminal state (Strix/LangGraph parity).

    Mature agents (Strix statuses: running/waiting/completed/stopped/crashed/
    failed/budget_paused; LangGraph/OpenAI: interrupt/approval) never let the
    model park a task with ``deferred`` and then replay it.  The model must
    either keep working, ask for the operator (blocked), or conclude
    (completed/failed).  This rewrite gives the model's deferral a concrete
    meaning:

    - repair_actions explicitly request operator input/approval -> blocked
      (waiting operator; durable interrupt semantics, no auto replay).
    - otherwise -> completed, carrying unresolved verdicts + repair_actions +
      evidence, so the graph advances to Evidence Judge/report instead of
      replaying the same node forever.
    - no repair_actions at all -> failed (the model gave up without a plan).
    """
    if str(normalized.get("status") or "") != "deferred":
        return normalized
    # Contract-invalid deferred responses are model-recoverable: the missing
    # fields are known and _contract_retry_plan re-queues the task with a
    # corrective instruction (bounded).  Mapping them to completed/failed here
    # would bypass that retry, silently close the node as unresolved and skip
    # downstream deep-test nodes.  Keep the deferred status so the contract
    # retry owns it; only genuine non-contract deferrals get the terminal
    # mapping below.
    if str((normalized.get("failure_attribution") or {}).get("category") or "") == "structured_output_invalid":
        return normalized
    repair_actions = tuple(_strings(normalized.get("repair_actions")))
    wants_operator = any(
        marker in " ".join(repair_actions).lower()
        for marker in (
            "approval",
            "operator",
            "gate",
            "human",
            "permission",
            "authorization",
            "user input",
            "ask the user",
        )
    )
    risk_mode = str((envelope or {}).get("risk_mode") or "").strip().lower()
    open_autonomous = risk_mode in {"open_mode", "lab_expansive"}
    if wants_operator and not open_autonomous:
        normalized["status"] = "blocked"
        normalized["blocker"] = "waiting_operator_input"
        normalized["failure_attribution"] = {
            **dict(normalized.get("failure_attribution") or {}),
            "category": "operator_gate",
            "blockers": ("waiting_operator_input",),
        }
        normalized["next_action"] = str(normalized.get("next_action") or "") + (
            " | Waiting for operator input; resume when the operator responds."
        )
        return normalized
    if not repair_actions:
        normalized["status"] = "failed"
        normalized["blocker"] = "defer_without_repair_actions"
        normalized["failure_attribution"] = {
            **dict(normalized.get("failure_attribution") or {}),
            "category": "gave_up_without_plan",
            "blockers": ("defer_without_repair_actions",),
        }
        normalized["summary"] = str(normalized.get("summary") or "") + (
            " | 系统判定：模型以延后收尾但未给出修复计划，转为失败。"
            " | The model ended with deferral but no repair plan; converted to failed."
        )
        return normalized
    # Otherwise: conclude with unresolved verdicts so the graph advances.
    node_id = str((envelope or {}).get("node_id") or "").strip()
    terminal_blocker = (
        "poc_strategy_unresolved_terminal"
        if node_id == "poc_strategy_selection"
        else ""
    )
    normalized["status"] = "completed"
    normalized["blocker"] = terminal_blocker
    normalized["failure_attribution"] = {
        **dict(normalized.get("failure_attribution") or {}),
        "category": "unresolved_with_repair",
        "blockers": (terminal_blocker,) if terminal_blocker else (),
    }
    normalized["summary"] = str(normalized.get("summary") or "") + (
        " [通道以 unresolved 结论收口并携带修复计划；由证据评审决定后续处理，不再重放本节点。]"
        " [Channels closed as unresolved with a repair plan; Evidence Judge decides next steps, node is not replayed.]"
    )
    return normalized
def _normalize_evidence_judgement_schema(judgements: tuple[dict[str, Any], ...]) -> tuple[dict[str, Any], ...]:
    """Canonicalize Evidence Judge judgement dicts to one field vocabulary.

    The model may emit ``status``, ``decision`` or ``verdict`` and may omit
    ``information_source``.  Downstream consumers read ``status`` and
    ``information_source`` (and optionally ``evidence_id``/``ref``), so normalize
    here instead of duplicating fallbacks everywhere.
    """
    normalized: list[dict[str, Any]] = []
    for raw in judgements:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        channel_id = str(
            item.get("channel_id")
            or item.get("channel_finding_id")
            or item.get("channel")
            or item.get("claim_id")
            or ""
        ).strip()
        if channel_id:
            item["channel_id"] = channel_id
        status = str(
            item.get("status")
            or item.get("decision")
            or item.get("verdict")
            or item.get("judgement")
            or ""
        ).strip().lower()
        if status:
            item["status"] = status
            item.pop("decision", None)
            item.pop("verdict", None)
        source = str(item.get("information_source") or "").strip().lower()
        item["information_source"] = source or "observation"
        evidence_refs = _strings(
            item.get("evidence_ref_ids")
            or item.get("evidence_refs")
            or item.get("evidence_ref_id")
            or item.get("evidence_id")
            or item.get("ref")
            or item.get("evidence")
        )
        if evidence_refs:
            item.setdefault("evidence_id", evidence_refs[0])
            item.setdefault("evidence_ref", evidence_refs[0])
            item["evidence_refs"] = evidence_refs
        reason = str(item.get("reason") or item.get("note") or item.get("summary") or "").strip()
        if reason:
            item.setdefault("reason", reason)
        # Record what kind of claim this is, so the judgement ledger can keep
        # findings and observations in separate counts.  A
        # producer may declare it; otherwise it is derived from the judgement's
        # own structured class signals -- never from a target name.
        kind = str(item.get("claim_kind") or item.get("kind") or "").strip().lower()
        if kind in {"finding", "observation", "coverage"}:
            item["claim_kind"] = kind
        else:
            # A class signal only counts when it names a real vulnerability
            # class: "technology"/"waf"/"cdn" are surface facts, not findings.
            from .judgement_ledger import is_vulnerability_class

            has_class_signal = any(
                is_vulnerability_class(item.get(key)) or str(item.get(key) or "").upper().startswith("CWE-")
                for key in ("category", "vulnerability_class", "class", "cwe")
            )
            item["claim_kind"] = "finding" if has_class_signal else "observation"
        normalized.append(item)
    return tuple(normalized)


@dataclass
class _FinalResponseState:
    """Mutable normalization state shared across worker-kind and node contracts."""

    status: str
    summary: str
    next_action: str
    blocker: str
    failure_attribution: dict[str, Any]
    repair_actions: list[str]
    metadata: dict[str, Any]
    evidence_judgements: tuple[dict[str, Any], ...]


_JUDGEMENT_COUNT_KEYS = (
    "accepted",
    "needs_evidence",
    "rejected",
    "downgraded",
    "refuted",
    "inconclusive",
    "other",
    "total",
)


def _judgement_status_bucket(status: str) -> str:
    value = status.strip().lower()
    if value in {"accepted", "confirmed", "validated", "supported", "completed", "verified", "proven"}:
        return "accepted"
    if value in {"needs_evidence", "insufficient", "missing_evidence", "candidate_only"}:
        return "needs_evidence"
    if value in {"rejected", "invalid"}:
        return "rejected"
    if value in {"downgraded", "downgrade", "demoted"}:
        return "downgraded"
    if value == "refuted":
        return "refuted"
    if value in {"inconclusive", "unresolved"}:
        return "inconclusive"
    return "other"


def _judgement_count_contract(
    parsed: dict[str, Any],
    judgements: tuple[dict[str, Any], ...],
) -> tuple[tuple[str, ...], dict[str, int], dict[str, int] | None]:
    """Validate the model's declared judgement counts against its own rows.

    The summary is prose and must not be parsed for a verdict.  The model instead
    declares the same count in a structured field, and this deterministic check
    compares that declaration with ``evidence_judgements``.  It never rewrites a
    verdict; a mismatch is handed back through the bounded contract-retry lane.
    """

    actual = {key: 0 for key in _JUDGEMENT_COUNT_KEYS}
    for row in judgements:
        if not isinstance(row, dict):
            actual["other"] += 1
            continue
        actual[_judgement_status_bucket(str(row.get("status") or ""))] += 1
    actual["total"] = len(judgements)

    declared_raw = parsed.get("judgement_counts")
    if not isinstance(declared_raw, dict):
        # The rows are the authoritative model output; counts are a derived
        # summary. Do not spend a contract retry asking the model to restate
        # arithmetic over its own rows.
        return (), actual, dict(actual)
    declared: dict[str, int] = {}
    blockers: list[str] = []
    for key in _JUDGEMENT_COUNT_KEYS:
        if key not in declared_raw:
            # An omitted bucket is an explicit zero for this compact summary.
            declared[key] = 0
            continue
        try:
            declared[key] = int(declared_raw[key])
        except (TypeError, ValueError):
            blockers.append(f"judgement_counts_invalid:{key}")
            continue
        if declared[key] != actual[key]:
            blockers.append(f"judge_count_mismatch:{key}:{declared[key]}!={actual[key]}")
    return tuple(_dedupe_strings(blockers)), actual, declared


def _apply_judgement_count_contract(
    state: _FinalResponseState,
    parsed: dict[str, Any],
    judgements: tuple[dict[str, Any], ...] | None = None,
) -> None:
    blockers, actual, declared = _judgement_count_contract(
        parsed,
        state.evidence_judgements if judgements is None else judgements,
    )
    state.metadata["judgement_counts_actual"] = actual
    if declared is not None:
        state.metadata["judgement_counts_declared"] = declared
    if not blockers:
        return
    state.failure_attribution = {
        **state.failure_attribution,
        "category": "structured_output_invalid",
        "blockers": _dedupe_strings(
            (*_strings(state.failure_attribution.get("blockers")), *blockers)
        ),
    }
    state.repair_actions = list(
        _dedupe_strings((*state.repair_actions, "emit_judgement_counts_matching_rows"))
    )


_DISTILLED_SKILL_NAME = re.compile(r"[a-z0-9][a-z0-9._-]*")
_DISTILLED_SKILL_NAME_MAX = 96


def _normalized_distilled_skill_name(skill_draft: dict[str, Any]) -> tuple[str, bool]:
    """Return a compliant ``distilled-`` skill name for a model proposal.

    The convention exists so a distilled Skill is self-describing; it is not a
    content judgement.  When the model proposes a readable name (or no name at
    all) the platform derives a stable, lowercase one from it instead of
    discarding the distillation.  Stability matters: the same draft must map to
    the same name on a retry, so the fallback is a digest of the draft content,
    never a random id.
    """

    raw = str(skill_draft.get("name") or "").strip()
    candidate = re.sub(r"[^a-z0-9._-]+", "-", raw.lower()).strip("-._")
    if candidate and not candidate.startswith("distilled"):
        candidate = f"distilled-{candidate}"
    candidate = candidate.strip("-._")
    if not candidate or candidate.rstrip("-._") in {"distilled", "distilled-"}:
        seed = json.dumps(redact_secrets(skill_draft), ensure_ascii=False, sort_keys=True, default=str)
        digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
        stem = re.sub(r"[^a-z0-9._-]+", "-", str(skill_draft.get("title") or "").lower()).strip("-._")
        candidate = f"distilled-{stem}-{digest}" if stem else f"distilled-{digest}"
    candidate = candidate[:_DISTILLED_SKILL_NAME_MAX].strip("-._")
    if not _DISTILLED_SKILL_NAME.fullmatch(candidate):
        return "", False
    return candidate, candidate != raw


def _partition_stage1_candidate_findings(
    rows: Sequence[Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Split Stage-1 model candidates into proof channels and surface context.

    A row without a URL is not executable by the Host lane. Known fingerprint,
    WAF/CDN and header readings remain useful context, but they must not be
    handed to the proof loop as obligations. Unknown non-context rows missing a
    URL are returned separately so the worker contract can ask the model for
    the exact target rather than silently inventing one.
    """

    actionable: list[dict[str, Any]] = []
    context: list[dict[str, Any]] = []
    needs_url: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            needs_url.append({"row": row, "reason": "candidate_finding_not_object"})
            continue
        if is_web_context_candidate_finding(row):
            context.append(row)
        elif is_actionable_web_candidate_finding(row):
            actionable.append(row)
        else:
            needs_url.append(row)
    return actionable, context, needs_url


def _normalize_worker_kind_contract(
    state: _FinalResponseState,
    *,
    worker_kind: str,
    parsed: dict[str, Any],
    envelope: dict[str, Any],
    task: dict[str, Any],
) -> None:
    """Apply worker-kind-specific contract checks to the shared state."""
    if worker_kind == "skill_distiller":
        skill_draft = parsed.get("skill_draft") if isinstance(parsed.get("skill_draft"), dict) else None
        distillation_basis = parsed.get("distillation_basis") if isinstance(parsed.get("distillation_basis"), dict) else {}
        invalid_name = False
        if skill_draft:
            # G32: distilled skills carry a stable lowercase ``distilled-``
            # prefixed name so source/kind is self-describing.  The prefix is a
            # platform naming convention, not something to reject a distillation
            # over: the platform normalises the model's proposal.  Measured on
            # the 2026-09-16 r12 acceptance run, the distiller's only execution
            # was thrown away for a naming mismatch, so experience distillation
            # stayed at zero for a reason that had nothing to do with the lesson.
            draft_name, renamed = _normalized_distilled_skill_name(skill_draft)
            if draft_name:
                if renamed:
                    skill_draft = {**skill_draft, "name": draft_name}
                    state.metadata["skill_draft_name_normalized"] = True
            else:
                invalid_name = True
                skill_draft = None
        if skill_draft:
            state.metadata["skill_draft_candidate"] = redact_secrets(skill_draft)
            state.metadata["skill_distillation_basis"] = redact_secrets(distillation_basis)
        elif state.status == "completed":
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "Skill Distiller 未返回必需的结构化 skill_draft 提案。",
                "Skill Distiller did not return the required structured skill_draft proposal.",
            )
            state.next_action = _localized(
                envelope,
                "请携带 evidence/tool/checkpoint 引用重试 Distiller，并输出 Skill 契约。",
                "Retry the Distiller with evidence/tool/checkpoint refs and emit the Skill output contract.",
            )
            state.blocker = state.blocker or "skill_draft_contract_missing"
            if invalid_name:
                state.blocker = "skill_name_invalid"
                state.summary = _localized(
                    envelope,
                    "Skill Distiller 名称不符合规范：必须为 distilled- 前缀的小写点线连字符命名。",
                    "Skill Distiller name is invalid: use a lowercase distilled- prefixed dotted/dashed name.",
                )
                state.next_action = _localized(
                    envelope,
                    "将 skill_draft.name 改为 distilled- 前缀的小写命名后重试。",
                    "Rename skill_draft.name with the distilled- prefix and retry.",
                )
            state.failure_attribution = {
                **state.failure_attribution,
                # A verdict contract violation is always a structured-output
                # failure: _contract_retry_plan must own the bounded re-claim
                # with corrective instructions. Preserving a pre-existing
                # category here previously let the deferral mapper close the
                # node as unresolved-with-repair and skip web_access deep tests.
                "category": "structured_output_invalid",
                "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), state.blocker)),
            }
            state.repair_actions = list(
                _dedupe_strings(
                    (
                        *state.repair_actions,
                        "emit_structured_skill_draft",
                        *(["rename_skill_draft_to_distilled_naming"] if invalid_name else []),
                    )
                )
            )
    elif worker_kind == "skill_reviewer":
        verdict = parsed.get("review_verdict") if isinstance(parsed.get("review_verdict"), dict) else None
        if verdict:
            state.metadata["skill_review_verdict"] = redact_secrets(verdict)
            state.metadata["skill_name"] = str(parsed.get("skill_name") or task.get("metadata", {}).get("skill_name") or "")
        elif state.status == "completed":
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "Skill Reviewer 未返回必需的结构化 review_verdict。",
                "Skill Reviewer did not return the required structured review_verdict.",
            )
            state.next_action = _localized(
                envelope,
                "请使用明确的证据链、脱敏和泛化检查重试独立审核。",
                "Retry the independent review with explicit evidence trace, redaction and generalization checks.",
            )
            state.blocker = state.blocker or "skill_review_contract_missing"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": state.failure_attribution.get("category") or "structured_output_invalid",
                "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), state.blocker)),
            }
            state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_structured_skill_review_verdict")))
    elif worker_kind == "passive_recon":
        discoveries = parsed.get("asset_discoveries") or parsed.get("discoveries")
        if isinstance(discoveries, list):
            state.metadata["asset_discoveries_candidate"] = redact_secrets(discoveries)
        elif state.status == "completed":
            # Discovery is an enrichment lane: the deterministic bootstrap
            # already ingests candidates before this LLM worker runs.  A
            # missing discoveries contract is closed with a warning instead of
            # deferring (an empty discovery result is also a valid outcome).
            state.status = "completed"
            state.summary = _localized(
                envelope,
                "Passive Recon 未输出 asset_discoveries；已按确定性引导的候选收口，不阻塞流程。",
                "Passive Recon did not emit asset_discoveries; closed from the deterministic bootstrap candidates without blocking.",
            )
            state.next_action = _localized(
                envelope,
                "后续节点继续使用已引导的候选资产。",
                "Later nodes continue from the bootstrapped candidate assets.",
            )
            state.metadata["asset_discoveries_degraded"] = True
            state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_structured_asset_discoveries_if_more_evidence")))
    elif worker_kind == "dns_ownership":
        discoveries = parsed.get("asset_discoveries") or parsed.get("discoveries")
        ownership_conclusions = parsed.get("ownership_conclusions")
        if isinstance(discoveries, list):
            state.metadata["asset_discoveries_candidate"] = redact_secrets(discoveries)
        if isinstance(ownership_conclusions, list):
            state.metadata["ownership_conclusions_candidate"] = redact_secrets(ownership_conclusions)
        if state.status == "completed" and not isinstance(discoveries, list):
            state.status = "completed"
            state.summary = _localized(
                envelope,
                "Dns Ownership 未输出 asset_discoveries；已按确定性引导的候选收口，不阻塞流程。",
                "Dns Ownership did not emit asset_discoveries; closed from the deterministic bootstrap candidates without blocking.",
            )
            state.next_action = _localized(
                envelope,
                "后续节点继续使用已引导的候选资产。",
                "Later nodes continue from the bootstrapped candidate assets.",
            )
            state.metadata["asset_discoveries_degraded"] = True
            state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_structured_asset_discoveries_if_more_evidence")))
        elif state.status == "completed" and not isinstance(ownership_conclusions, list):
            state.status = "completed"
            state.summary = _localized(
                envelope,
                "Dns Ownership 未输出 ownership_conclusions；已降级为未完成归属标注，不阻塞流程。",
                "Dns Ownership did not emit ownership_conclusions; degraded to unassigned ownership without blocking.",
            )
            state.next_action = _localized(
                envelope,
                "后续节点可在证据充足时补充归属结论。",
                "Later nodes may supplement ownership conclusions when evidence is sufficient.",
            )
            state.metadata["ownership_conclusions_degraded"] = True
            state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_structured_ownership_conclusions_if_more_evidence")))
    elif worker_kind in {"web_surface", "technology_waf"}:
        assessment = parsed.get("web_assessment") if isinstance(parsed.get("web_assessment"), dict) else None
        needs_url: list[dict[str, Any]] = []
        candidate_rows = state.metadata.get("candidate_findings")
        if isinstance(candidate_rows, list):
            actionable, context, missing_url = _partition_stage1_candidate_findings(candidate_rows)
            needs_url.extend(missing_url)
            state.metadata["candidate_findings"] = redact_secrets(actionable)
            if context:
                state.metadata["surface_context_findings"] = redact_secrets(context)
        if assessment is not None:
            assessment = dict(assessment)
            nested_rows = assessment.get("candidate_findings")
            if isinstance(nested_rows, list):
                actionable, context, missing_url = _partition_stage1_candidate_findings(nested_rows)
                needs_url.extend(missing_url)
                assessment["candidate_findings"] = redact_secrets(actionable)
                if context:
                    assessment["surface_context_findings"] = redact_secrets(context)
        if assessment:
            state.metadata["web_assessment_candidate"] = redact_secrets(assessment)
        elif state.status == "completed" and not needs_url:
            # The web_assessment object is an OPTIONAL enrichment: the
            # deterministic bootstrap already records surface facts, and the
            # control plane assembles the durable assessment from those
            # records plus the model's candidate_findings.  Missing it must
            # not defer the worker or burn contract retries.
            state.status = "completed"
            state.summary = _localized(
                envelope,
                f"{worker_kind} 未输出 web_assessment 对象；已按已记录的观测与候选发现收口，不阻塞交接。",
                f"{worker_kind} did not emit a web_assessment object; the assessment was closed from recorded observations and candidate findings without blocking handoff.",
            )
            state.next_action = _localized(
                envelope,
                "后续节点可使用已记录的 surface 事实与候选发现继续验证。",
                "Later nodes may continue validation from the recorded surface facts and candidate findings.",
            )
            state.metadata["web_assessment_degraded"] = True
            state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_structured_web_assessment_if_more_evidence")))
        if needs_url and state.status == "completed":
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "Stage 1 候选发现缺少可执行 URL；无法作为 Host proof obligation 交接。",
                "Stage 1 candidate findings lack an executable URL; they cannot be handed off as Host proof obligations.",
            )
            state.next_action = "bind_candidate_url_and_context"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": state.failure_attribution.get("category") or "structured_output_invalid",
                "blockers": _dedupe_strings(
                    (*_strings(state.failure_attribution.get("blockers")), "stage1_candidate_url_missing")
                ),
            }
            state.repair_actions = list(
                _dedupe_strings((*state.repair_actions, "emit_exact_url_for_every_candidate_finding"))
            )
            state.blocker = state.blocker or "stage1_candidate_url_missing"
    elif worker_kind == "safe_validation":
        results = parsed.get("validation_results") if isinstance(parsed.get("validation_results"), list) else None
        if isinstance(results, list):
            state.metadata["validation_results_candidate"] = redact_secrets(results)
        elif state.status == "completed":
            task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            contract_failures = safe_int(task_metadata.get("contract_failure_count"), default=0)
            if contract_failures >= MAX_CONTRACT_AUTO_RETRIES:
                # C3 deterministic fallback after the contract retry budget:
                # stop looping and close from the already-recorded candidate
                # findings so a flaky JSON turn never shrinks Stage-1 coverage
                # to zero.
                state.status = "completed"
                state.blocker = ""
                state.summary = _localized(
                    envelope,
                    "Safe Validation 契约重试预算耗尽；已按已记录的候选发现确定性收口（降级）。",
                    "Safe Validation exhausted its contract retry budget; closed deterministically from the recorded candidate findings (degraded).",
                )
                state.next_action = _localized(
                    envelope,
                    "后续节点使用已记录的候选发现继续验证，无需人工介入。",
                    "Later nodes continue validation from the recorded candidate findings without operator intervention.",
                )
                state.metadata["validation_results_degraded"] = True
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, "deterministic_fallback_from_recorded_candidates"))
                )
            else:
                # safe_validation's contract is validation_results, not
                # web_assessment. A missing validation_results list is a
                # structured-output failure, so retry repair-only instead of
                # silently closing the channel with no verdict.
                state.status = "deferred"
                state.summary = _localized(
                    envelope,
                    "Safe Validation 未返回结构化的 validation_results 契约，将自动重试。",
                    "Safe Validation did not return the structured validation_results contract; retrying automatically.",
                )
                state.next_action = _localized(
                    envelope,
                    "请仅输出 validation_results JSON 契约（verdict/evidence_ref_ids）。",
                    "Emit only the validation_results JSON contract (verdict/evidence_ref_ids).",
                )
                state.blocker = state.blocker or "validation_results_contract_missing"
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": state.failure_attribution.get("category") or "structured_output_invalid",
                    "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), state.blocker)),
                }
                state.metadata["validation_results_degraded"] = True
                state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_structured_validation_results")))
    elif worker_kind == "attack_correlator":
        paths = parsed.get("attack_paths") if isinstance(parsed.get("attack_paths"), list) else None
        if isinstance(paths, list):
            state.metadata["attack_paths_candidate"] = redact_secrets(paths)
        elif state.status == "completed":
            task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            contract_failures = safe_int(task_metadata.get("contract_failure_count"), default=0)
            if contract_failures >= MAX_CONTRACT_AUTO_RETRIES:
                # C3 deterministic fallback after the contract retry budget:
                # close from the recorded attack channels so a flaky JSON turn
                # never shrinks Stage-1 attack-path coverage to zero.
                state.status = "completed"
                state.blocker = ""
                state.summary = _localized(
                    envelope,
                    "Attack Correlator 契约重试预算耗尽；已按已登记攻击渠道确定性收口（降级）。",
                    "Attack Correlator exhausted its contract retry budget; closed deterministically from the registered attack channels (degraded).",
                )
                state.next_action = _localized(
                    envelope,
                    "后续节点使用已登记攻击渠道继续验证，无需人工介入。",
                    "Later nodes continue validation from the registered attack channels without operator intervention.",
                )
                state.metadata["attack_paths_degraded"] = True
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, "deterministic_fallback_from_attack_channels"))
                )
            else:
                # A missing attack_paths JSON contract is a structured-output
                # failure, not a legitimate empty result. _contract_retry_plan
                # re-claims the task repair-only (no probe replay) so the model
                # re-emits the JSON contract instead of silently producing zero
                # attack paths and shrinking Stage-1 coverage.
                state.status = "deferred"
                state.summary = _localized(
                    envelope,
                    "Attack Correlator 未返回结构化的 attack_paths 契约，将自动重试。",
                    "Attack Correlator did not return the structured attack_paths contract; retrying automatically.",
                )
                state.next_action = _localized(
                    envelope,
                    "请仅输出 attack_paths JSON 契约（path_id/title/chain/validation_sequence）。",
                    "Emit only the attack_paths JSON contract (path_id/title/chain/validation_sequence).",
                )
                state.blocker = state.blocker or "attack_paths_contract_missing"
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": state.failure_attribution.get("category") or "structured_output_invalid",
                    "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), state.blocker)),
                }
                state.metadata["attack_paths_degraded"] = True
                state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_structured_attack_paths")))
    elif worker_kind == "evidence_judge":
        if state.status == "completed":
            _apply_judgement_count_contract(state, parsed)
        task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        expected_refs = _dedupe_strings(
            task_metadata.get("input_evidence_refs") or task.get("evidence_refs") or ()
        )[:12]
        returned_refs = _dedupe_strings(
            tuple(
                judgement.get("evidence_id")
                for judgement in state.evidence_judgements
                if isinstance(judgement, dict)
            )
        )
        missing_refs = tuple(ref for ref in expected_refs if ref not in returned_refs)
        if state.status == "completed" and missing_refs:
            # Un-judged evidence stays un-promoted -- but the platform does not write
            # the verdict for the model.  It used to append a fabricated
            # ``needs_evidence`` row per un-judged ref, which reported a decision
            # nobody made and was the only supplier of the ``judgement_auto_filled``
            # count (measured 2026-09-18: nine such rows per run).  The gap is named
            # instead, and the absence of a verdict already means "not promoted", so
            # no gate is weakened by dropping the rows.
            state.metadata["judge_unjudged_refs"] = list(missing_refs)
            state.summary = _localized(
                envelope,
                f"Evidence Judge 对 {len(expected_refs)} 条输入证据中的 {len(missing_refs)} 条没有给判定；这些证据保持未升级（平台不代写判定）。",
                f"Evidence Judge gave no verdict for {len(missing_refs)} of {len(expected_refs)} input evidence refs; they stay un-promoted (the platform does not write the verdict).",
            )
            state.next_action = _localized(
                envelope,
                "请模型对这些证据补一次显式判定（必要时先读取证据），再决定是否升级。",
                "Ask the model for an explicit verdict on those refs (reading the evidence first), then decide promotion.",
            )
            state.repair_actions = list(
                _dedupe_strings((*state.repair_actions, "judge_remaining_refs_explicitly_if_more_evidence"))
            )


_PROOF_IDENTITY_NODE_ROWS: dict[str, tuple[str, tuple[str, ...]]] = {
    "l3_safe_validation": (
        "l3_candidate_refs",
        ("l3_candidates", "candidates", "validation_results", "candidate_findings"),
    ),
    "command_primitive_verification": (
        "command_primitive_refs",
        ("command_primitives", "command_primitive_proofs", "rce_proofs", "proofs"),
    ),
    "l4_control_validation": (
        "l4_control_refs",
        ("control_validations", "l4_controls", "feedback_control_proofs"),
    ),
    "l5_impact_validation": (
        "l5_impact_refs",
        ("impact_validations", "l5_impacts", "impact_proofs"),
    ),
}


def _proof_identity_contract_rows(
    parsed: dict[str, Any],
    *,
    list_keys: tuple[str, ...],
    ref_ids: Sequence[str] = (),
) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    order: list[str] = []

    def add(row: Mapping[str, Any]) -> None:
        token = ref_token(row)
        if not token:
            return
        if token not in by_id:
            by_id[token] = dict(row)
            order.append(token)
        else:
            by_id[token].update(
                {
                    key: value
                    for key, value in row.items()
                    if value is not None and str(value).strip()
                }
            )

    for key in list_keys:
        for item in _dict_tuple(parsed.get(key)):
            add(item)
    observation_updates = parsed.get("observation_updates")
    if isinstance(observation_updates, dict):
        for key in list_keys:
            for item in _dict_tuple(observation_updates.get(key)):
                add(item)
    expected = set(ref_ids)
    for key in ("declared_claim_objects",):
        for item in _dict_tuple(parsed.get(key)):
            if ref_token(item) in expected:
                add(item)
        if isinstance(observation_updates, dict):
            for item in _dict_tuple(observation_updates.get(key)):
                if ref_token(item) in expected:
                    add(item)
    for token in ref_ids:
        by_id.setdefault(token, {"id": token})
        if token not in order:
            order.append(token)
    return [by_id[token] for token in order]


def _proof_ref_ids(value: Any) -> tuple[str, ...]:
    if isinstance(value, Mapping):
        token = ref_token(value)
        return (token,) if token else ()
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(
            token
            for item in value
            for token in _proof_ref_ids(item)
        )
    token = ref_token(value)
    return (token,) if token else ()


def _normalize_proof_identity_aliases(
    parsed: dict[str, Any],
    *,
    node_id: str,
) -> None:
    """Normalize equivalent proof fields the model already declared.

    The output contract names ``class``/``url``/``method``/``parameter``, while
    models often write the same facts with a ``proof_`` prefix.  Copying those
    already-declared values into the canonical keys is schema normalization; no
    field is inferred and no verdict is changed.
    """

    class_aliases = ("proof_class", "proof_category", "proof_vulnerability_type")
    endpoint_aliases = ("proof_endpoint", "proof_url", "proof_target", "target", "url")
    method_aliases = ("proof_method", "proof_http_method")
    parameter_aliases = ("proof_parameter", "proof_param")
    evidence_aliases = ("proof_evidence_ref", "proof_evidence_id", "probe_ref", "evidence_envelope")
    evidence_list_aliases = ("proof_evidence_refs", "proof_evidence_ids")
    channel_aliases = (
        "proof_channel_ref",
        "proof_candidate_ref",
        "proof_hypothesis_ref",
        "proof_work_order_ref",
        "proof_channel_id",
        "proof_channel_finding_id",
        "proof_finding_id",
        "channel",
    )
    canonical_channel_keys = (
        "channel_ref",
        "candidate_ref",
        "hypothesis_ref",
        "work_order_ref",
        "channel_id",
        "channel_finding_id",
        "finding_id",
    )

    def normalize_rows(rows: tuple[dict[str, Any], ...]) -> None:
        for row in rows:
            if not row.get("id"):
                id_alias = next(
                    (row[alias] for alias in ("proof_id", "loop_id") if alias in row),
                    None,
                )
                if id_alias is not None:
                    row["id"] = id_alias
            for canonical, aliases in (
                ("class", class_aliases),
                ("endpoint", endpoint_aliases),
                ("method", method_aliases),
                ("parameter", parameter_aliases),
                ("evidence_ref", evidence_aliases),
            ):
                if canonical in row:
                    continue
                value = next((row[alias] for alias in aliases if alias in row), None)
                if value is not None:
                    row[canonical] = value
            if "evidence_ref" not in row:
                evidence_list = next(
                    (
                        row[alias]
                        for alias in (*evidence_list_aliases, "evidence_refs")
                        if isinstance(row.get(alias), (list, tuple)) and row[alias]
                    ),
                    (),
                )
                evidence_values = _strings(evidence_list)
                if evidence_values:
                    row["evidence_ref"] = evidence_values[0]
            if "evidence_refs" not in row:
                evidence_list = next(
                    (
                        row[alias]
                        for alias in evidence_list_aliases
                        if isinstance(row.get(alias), (list, tuple)) and row[alias]
                    ),
                    (),
                )
                if evidence_list:
                    row["evidence_refs"] = list(evidence_list)
            if not any(key in row for key in canonical_channel_keys):
                value = next((row[alias] for alias in channel_aliases if row.get(alias)), None)
                if value:
                    row["channel_ref"] = value

    def original_rows(value: Any) -> tuple[Mapping[str, Any], ...]:
        if isinstance(value, Mapping):
            return (value,)
        if isinstance(value, (list, tuple)):
            return tuple(item for item in value if isinstance(item, Mapping))
        return ()

    node_config = _PROOF_IDENTITY_NODE_ROWS.get(node_id)
    if node_config is None:
        return
    ref_key, list_keys = node_config
    row_sources: list[tuple[dict[str, Any], tuple[str, ...]]] = [(parsed, (*list_keys, ref_key))]
    observation_updates = parsed.get("observation_updates")
    if isinstance(observation_updates, dict):
        row_sources.append((observation_updates, (*list_keys, ref_key)))
    for source, keys in row_sources:
        if node_id == "command_primitive_verification":
            proof_rows = list(original_rows(source.get("proofs")))
            if proof_rows:
                typed_rows = list(
                    original_rows(source.get("command_primitives"))
                    + original_rows(source.get("command_primitive_proofs"))
                    + original_rows(source.get("rce_proofs"))
                )
                known_refs = {ref_token(row) for row in typed_rows if ref_token(row)}
                typed_rows.extend(row for row in proof_rows if ref_token(row) not in known_refs)
                source["command_primitives"] = typed_rows
        for key in keys:
            normalize_rows(original_rows(source.get(key)))
    declared_evidence: list[str] = []
    for source, keys in row_sources:
        for key in keys:
            for row in original_rows(source.get(key)):
                for evidence_key in (
                    "evidence_ref",
                    "evidence_refs",
                    "evidence_id",
                    "evidence_ref_id",
                    "proof_evidence_ref",
                    "proof_evidence_refs",
                    "proof_evidence_id",
                    "proof_evidence_ids",
                    "probe_ref",
                    "evidence_envelope",
                ):
                    declared_evidence.extend(_proof_evidence_tokens(row.get(evidence_key)))
    if declared_evidence:
        parsed["evidence_ref_ids"] = list(
            dict.fromkeys((*_strings(parsed.get("evidence_ref_ids")), *declared_evidence))
        )


def _normalize_proof_judgement_identities(
    parsed: dict[str, Any],
    judgements: list[dict[str, Any]],
    *,
    node_id: str,
) -> None:
    """Join proof rows to their judgement rows without inventing a verdict.

    Models often split one object into a proof row and an evidence judgement:
    the proof row carries class/endpoint/method/parameter, while the judgement
    row carries the verdict and evidence id.  Copying the already-declared
    identity into the judgement row lets the ledger classify the claim correctly;
    it never changes the verdict.
    """

    node_config = _PROOF_IDENTITY_NODE_ROWS.get(node_id)
    if node_config is None:
        return
    ref_key, list_keys = node_config

    def rows_from(value: Any) -> tuple[dict[str, Any], ...]:
        if isinstance(value, dict):
            return (value,)
        if isinstance(value, (list, tuple)):
            return tuple(item for item in value if isinstance(item, dict))
        return ()

    def identity_tokens(row: Mapping[str, Any]) -> set[str]:
        tokens: set[str] = set()
        for key in (
            "id",
            "ref",
            "claim_id",
            "channel_id",
            "channel_finding_id",
            "finding_id",
            "candidate_ref",
            "channel_ref",
            "proof_ref",
            "command_primitive_ref",
        ):
            value = row.get(key)
            if isinstance(value, (list, tuple)):
                tokens.update(str(item).strip() for item in value if str(item).strip())
            else:
                text = str(value or "").strip()
                if text:
                    tokens.add(text)
        return tokens

    proof_rows: list[dict[str, Any]] = []
    sources = [parsed]
    observation_updates = parsed.get("observation_updates")
    if isinstance(observation_updates, dict):
        sources.append(observation_updates)
    for source in sources:
        for key in (*list_keys, ref_key):
            proof_rows.extend(rows_from(source.get(key)))

    proof_by_token: dict[str, dict[str, Any]] = {}
    for row in proof_rows:
        for token in identity_tokens(row):
            proof_by_token.setdefault(token, row)

    field_aliases = {
        "category": ("category", "class", "vulnerability_type", "proof_class", "proof_category", "proof_vulnerability_type"),
        "target": ("endpoint", "url", "target", "proof_endpoint", "proof_url", "proof_target"),
        "method": ("method", "proof_method", "proof_http_method"),
        "parameter": ("parameter", "param", "proof_parameter", "proof_param"),
        "evidence_ref": ("evidence_ref", "evidence_refs", "evidence_id", "probe_ref", "evidence_envelope"),
        "cwe": ("cwe", "cwe_id"),
        "evidence_shape": ("proof_type", "evidence_shape"),
    }
    for judgement in judgements:
        if not isinstance(judgement, dict):
            continue
        match = next(
            (
                proof_by_token[token]
                for token in identity_tokens(judgement)
                if token in proof_by_token
            ),
            None,
        )
        if match is None:
            continue
        for destination, aliases in field_aliases.items():
            if str(judgement.get(destination) or "").strip():
                continue
            value = next(
                (match[alias] for alias in aliases if str(match.get(alias) or "").strip()),
                None,
            )
            if value is not None:
                judgement[destination] = value


def _bind_l3_candidate_rows_to_sole_work_order(
    parsed: dict[str, Any],
    *,
    node_id: str,
    envelope: dict[str, Any],
) -> None:
    """Bind L3 rows to the only work order when that binding is unambiguous.

    This is identity normalization, not judgment: when the envelope carries
    exactly one work order, a candidate row from this node cannot belong to
    another order. The model still owns the vulnerability, endpoint, evidence,
    and verdict; the platform only records which sole order produced it.
    """

    if node_id != "l3_safe_validation":
        return
    context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    state_refs = context_refs.get("state_refs") if isinstance(context_refs.get("state_refs"), dict) else {}
    work_order_refs = _strings(
        state_refs.get("work_order_refs") or state_refs.get("attack_work_order_refs")
    )
    if len(work_order_refs) != 1:
        return
    sole_work_order = work_order_refs[0]
    row_containers: list[Any] = []
    for key in ("l3_candidates", "candidates", "validation_results", "candidate_findings"):
        row_containers.append(parsed.get(key))
    observation_updates = parsed.get("observation_updates")
    if isinstance(observation_updates, dict):
        for key in ("l3_candidates", "candidates", "validation_results", "candidate_findings"):
            row_containers.append(observation_updates.get(key))
    for container in row_containers:
        if not isinstance(container, list):
            continue
        for row in container:
            if not isinstance(row, dict):
                continue
            if str(row.get("work_order_ref") or "").strip():
                continue
            row["work_order_ref"] = sole_work_order


def _proof_identity_missing_fields(
    row: Mapping[str, Any],
    *,
    require_channel_ref: bool,
) -> tuple[str, ...]:
    missing: list[str] = []
    if not ref_token(row):
        missing.append("proof_ref_id")
    proof_class = next(
        (
            str(row.get(key) or "").strip()
            for key in (
                "class",
                "category",
                "type",
                "vulnerability_type",
                "proof_class",
                "proof_category",
                "proof_vulnerability_type",
            )
            if str(row.get(key) or "").strip()
        ),
        "",
    )
    from .class_vocabulary import is_vulnerability_class

    canonical_proof_class = class_alias(proof_class)
    novel_proof_class = is_novel_proof_class(canonical_proof_class)
    if not is_vulnerability_class(canonical_proof_class):
        if not novel_proof_class:
            missing.append("proof_class")
        elif not any(
            str(row.get(key) or "").strip()
            for key in ("mechanism", "attack_mechanism", "proof_mechanism")
        ):
            missing.extend(("proof_class", "proof_mechanism"))
    if not any(
        str(row.get(key) or "").strip()
        for key in ("endpoint", "url", "target", "proof_endpoint", "proof_url", "proof_target")
    ):
        missing.append("proof_endpoint")
    if not any(
        str(row.get(key) or "").strip()
        for key in ("method", "proof_method", "proof_http_method")
    ):
        missing.append("proof_method")
    if not any(key in row for key in ("parameter", "param", "proof_parameter", "proof_param")):
        missing.append("proof_parameter")
    if not any(
        _proof_evidence_tokens(row.get(key))
        for key in (
            "evidence_ref",
            "evidence_id",
            "evidence",
            "evidence_refs",
            "proof_evidence_ref",
            "proof_evidence_id",
            "proof_evidence_refs",
            "proof_evidence_ids",
            "probe_ref",
            "evidence_envelope",
        )
    ):
        missing.append("proof_evidence_ref")
    if require_channel_ref and not any(
        str(row.get(key) or "").strip()
        for key in (
            "channel_ref",
            "candidate_ref",
            "hypothesis_ref",
            "work_order_ref",
            "channel_id",
            "channel_finding_id",
            "finding_id",
            "proof_channel_ref",
            "proof_candidate_ref",
            "proof_hypothesis_ref",
            "proof_work_order_ref",
            "proof_channel_id",
            "proof_channel_finding_id",
            "proof_finding_id",
            "channel",
        )
    ):
        missing.append("proof_channel_ref")
    return tuple(missing)


def _proof_row_is_observation_only(row: Mapping[str, Any]) -> bool:
    """Whether a proof row is inventory/context rather than a vulnerability claim.

    L3 can legitimately return a target observation (for example a Server header
    fingerprint) alongside vulnerability candidates.  Such a row is not a proof
    object and must not be forced through the vulnerability-class contract; doing
    so turned an already-recorded observation into repeated contract retries.
    """

    proof_class = next(
        (
            str(row.get(key) or "").strip()
            for key in (
                "class",
                "category",
                "type",
                "vulnerability_type",
                "proof_class",
                "proof_category",
                "proof_vulnerability_type",
            )
            if str(row.get(key) or "").strip()
        ),
        "",
    )
    canonical_class = class_alias(proof_class)
    if is_vulnerability_class(canonical_class):
        return False
    claim_kind = str(row.get("claim_kind") or "").strip().lower()
    information_source = str(row.get("information_source") or "").strip().lower()
    return claim_kind == "observation" or information_source == "observation"


def _proof_row_within_objectives(
    row: Mapping[str, Any],
    objective_categories: frozenset[str] | None,
) -> bool:
    if objective_categories is None:
        return True
    proof_class = next(
        (
            str(row.get(key) or "").strip()
            for key in (
                "class",
                "category",
                "type",
                "vulnerability_type",
                "proof_class",
                "proof_category",
                "proof_vulnerability_type",
            )
            if str(row.get(key) or "").strip()
        ),
        "",
    )
    return class_alias(proof_class) in objective_categories


def _proof_evidence_tokens(value: Any) -> set[str]:
    if isinstance(value, (list, tuple, set)):
        return {
            token
            for item in value
            for token in _proof_evidence_tokens(item)
            if token
        }
    if isinstance(value, Mapping):
        return {
            token
            for item in value.values()
            for token in _proof_evidence_tokens(item)
            if token
        }
    text = str(value or "").strip()
    if not text:
        return set()
    return {
        token.strip()
        for token in text.replace(";", ",").split(",")
        if token.strip()
    }


def _enforce_proof_identity_contract(
    state: _FinalResponseState,
    *,
    node_id: str,
    parsed: dict[str, Any],
    structured_refs: dict[str, Any],
    envelope: dict[str, Any],
    evidence_ref_ids: frozenset[str] | set[str] = frozenset(),
) -> None:
    if state.status != "completed":
        return
    ref_key, list_keys = _PROOF_IDENTITY_NODE_ROWS[node_id]
    ref_ids = _proof_ref_ids(structured_refs.get(ref_key))
    if not ref_ids:
        ref_ids = _proof_ref_ids(parsed.get(ref_key))
    rows = _proof_identity_contract_rows(
        parsed,
        list_keys=(*list_keys, ref_key),
        ref_ids=ref_ids,
    )
    by_ref: dict[str, dict[str, Any]] = {}
    problems: list[tuple[str, tuple[str, ...]]] = []
    observation_refs: set[str] = set()
    context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    scope = context_refs.get("scope") if isinstance(context_refs.get("scope"), dict) else {}
    scope_objectives = str((scope or {}).get("objectives") or "")
    objective_categories = ObjectiveScope.parse(scope_objectives).completion_categories
    out_of_scope_refs: set[str] = set()
    for row in rows:
        token = ref_token(row)
        if not token:
            continue
        if not _proof_row_within_objectives(row, objective_categories):
            out_of_scope_refs.add(token)
            continue
        if _proof_row_is_observation_only(row):
            observation_refs.add(token)
            continue
        by_ref[token] = row
        missing = list(_proof_identity_missing_fields(
            row,
            require_channel_ref=True,
        ))
        evidence_tokens = set().union(
            *(
                _proof_evidence_tokens(row.get(key))
                for key in (
                    "evidence_ref",
                    "evidence_id",
                    "evidence",
                    "evidence_refs",
                    "proof_evidence_ref",
                    "proof_evidence_id",
                    "proof_evidence_refs",
                    "proof_evidence_ids",
                    "probe_ref",
                    "evidence_envelope",
                )
            )
        ) if any(
            _proof_evidence_tokens(row.get(key))
            for key in (
                "evidence_ref",
                "evidence_id",
                "evidence",
                "evidence_refs",
                "proof_evidence_ref",
                "proof_evidence_id",
                "proof_evidence_refs",
                "proof_evidence_ids",
                "probe_ref",
                "evidence_envelope",
            )
        ) else set()
        if evidence_ref_ids and not evidence_tokens.intersection(evidence_ref_ids):
            missing.append("proof_evidence_unresolved")
        if missing:
            problems.append((token, missing))
    expected_refs = (
        set(_strings(structured_refs.get(ref_key)))
        - observation_refs
        - out_of_scope_refs
    )
    if out_of_scope_refs:
        state.metadata["proof_identity_out_of_scope_refs"] = sorted(out_of_scope_refs)
    for token in sorted(expected_refs - set(by_ref)):
        problems.append((token, ("proof_identity_object_missing",)))
    if not problems:
        return
    state.status = "deferred"
    state.summary = _localized(
        envelope,
        "Host proof 输出缺少稳定身份绑定；每个 proof ref 都必须声明 channel_ref、class、endpoint、method、parameter 和 evidence_ref。",
        "Host proof output lacks stable identity binding; every proof ref must declare channel_ref, class, endpoint, method, parameter, and evidence_ref.",
    )
    state.next_action = "rewrite_proof_refs_with_bindings"
    state.failure_attribution = {
        **state.failure_attribution,
        "category": "structured_output_invalid",
        "blockers": _dedupe_strings(
            (
                *_strings(state.failure_attribution.get("blockers")),
                *(f"proof_identity_invalid:{token}" for token, _ in problems[:6]),
            )
        ),
        "proof_identity_problems": [
            {"ref": token, "missing": list(missing)}
            for token, missing in problems[:12]
        ],
    }
    state.repair_actions = list(
        _dedupe_strings((*state.repair_actions, "bind_every_proof_ref_to_a_stable_vulnerability_identity"))
    )
    state.blocker = state.blocker or "proof_identity_binding_missing"


def _normalize_node_contract(
    state: _FinalResponseState,
    *,
    node_id: str,
    parsed: dict[str, Any],
    envelope: dict[str, Any],
    task: dict[str, Any],
    structured_refs: dict[str, Any],
    evidence_ref_ids: tuple[str, ...],
    available_evidence_ref_ids: frozenset[str] | set[str] = frozenset(),
) -> None:
    """Apply node-id-specific contract checks to the shared state."""
    l2_category_tokens = CATEGORY_TOKENS
    envelope_context_refs = (
        envelope.get("context_refs")
        if isinstance(envelope.get("context_refs"), dict)
        else {}
    )
    envelope_scope_refs = (
        envelope_context_refs.get("scope")
        if isinstance(envelope_context_refs.get("scope"), dict)
        else {}
    )
    required_l2_categories = l2_required_categories(
        envelope_scope_refs.get("objectives")
        or envelope_scope_refs.get("objective")
    )
    if node_id == "web_attack_channel_review" and state.status == "completed":
        channels = _envelope_attack_channels(envelope)
        work_orders = list(parsed.get("work_orders")) if isinstance(parsed.get("work_orders"), list) else []
        objective_scope = ObjectiveScope.parse(
            envelope_scope_refs.get("objectives")
            or envelope_scope_refs.get("objective")
        )
        out_of_scope_classes = tuple(
            dict.fromkeys(
                _hypothesis_class(order)
                for order in work_orders
                if isinstance(order, dict)
                and _hypothesis_class(order)
                and objective_scope.explicit
                and not objective_scope.allows_execution(
                    _hypothesis_class(order)
                )
            )
        )
        missing_channels = _uncovered_attack_channels(
            tuple(channel for channel in channels if isinstance(channel, dict)),
            [order for order in work_orders if isinstance(order, dict)],
        )
        contract_problems: dict[str, tuple[str, ...]] = {}
        if not missing_channels:
            for channel in channels:
                if not isinstance(channel, dict) or not str(channel.get("hypothesis_id") or "").strip():
                    continue
                finding_id = str(channel.get("finding_id") or "").strip()
                channel_id = str(channel.get("channel_id") or "").strip()
                order = next(
                    (
                        item
                        for item in work_orders
                        if isinstance(item, dict)
                        and (
                            (finding_id and str(item.get("channel_finding_id") or "").strip() == finding_id)
                            or (channel_id and str(item.get("channel_id") or "").strip() == channel_id)
                        )
                    ),
                    None,
                )
                if order is None:
                    continue
                problems = _work_order_hypothesis_contract_problems(channel, order)
                if problems:
                    contract_problems[channel_id or finding_id or str(channel.get("url") or "?")] = problems
        if missing_channels or contract_problems or out_of_scope_classes:
            state.status = "deferred"
            if out_of_scope_classes and not missing_channels:
                state.summary = _localized(
                    envelope,
                    "Host Web 通道审查生成了操作员目标之外的漏洞类别工作单。",
                    "Host Web channel review emitted work orders outside the operator objective.",
                )
                state.next_action = "remove_out_of_scope_work_orders"
                state.blocker = (
                    state.blocker
                    or f"web_review_objective_out_of_scope:{out_of_scope_classes[0]}"
                )
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings(
                        (
                            *_strings(state.failure_attribution.get("blockers")),
                            *(
                                f"web_review_objective_out_of_scope:{category}"
                                for category in out_of_scope_classes
                            ),
                        )
                    ),
                }
                state.repair_actions = list(
                    _dedupe_strings(
                        (
                            *state.repair_actions,
                            "remove_out_of_scope_work_orders",
                        )
                    )
                )
            elif missing_channels:
                state.summary = _localized(
                    envelope,
                    "Host Web 通道审查没有为每个交接通道生成 work order。",
                    "Host Web channel review did not emit one work order per handed-off channel.",
                )
                state.next_action = "emit_one_work_order_per_handed_off_channel"
                state.blocker = state.blocker or "web_review_channels_uncovered"
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings(
                        (*_strings(state.failure_attribution.get("blockers")), "web_review_channels_uncovered")
                    ),
                    "missing_channels": [
                        {
                            key: channel.get(key)
                            for key in ("finding_id", "channel_id", "category", "url", "method", "param")
                            if channel.get(key)
                        }
                        for channel in missing_channels[:10]
                    ],
                }
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, "emit_one_work_order_per_handed_off_channel"))
                )
            else:
                state.summary = _localized(
                    envelope,
                    "Host Web 通道审查的 work order 丢失了共享 Hypothesis 合同字段。",
                    "Host Web channel review work orders dropped shared Hypothesis contract fields.",
                )
                state.next_action = "copy_hypothesis_contract_into_every_work_order"
                state.blocker = state.blocker or "web_review_hypothesis_contract_mismatch"
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings(
                        (*_strings(state.failure_attribution.get("blockers")), "web_review_hypothesis_contract_mismatch")
                    ),
                    "hypothesis_contract_problems": [
                        {"channel": key, "missing": list(fields)}
                        for key, fields in contract_problems.items()
                    ],
                }
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, "copy_hypothesis_contract_into_work_order"))
                )
    if node_id == "l2_hypothesis_generation" and state.status == "completed":
        hypotheses = _dict_tuple(parsed.get("hypotheses"))
        work_orders = _dict_tuple(
            parsed.get("work_orders") or parsed.get("attack_work_orders")
        )
        if not hypotheses or not work_orders:
            missing = "hypotheses" if not hypotheses else "work_orders"
            blocker = (
                "host_l2_hypothesis_refs_missing"
                if not hypotheses
                else "host_l2_work_order_refs_missing"
            )
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                f"Host L2 最终响应未包含结构化 {missing} 对象。",
                f"Host L2 final response did not include structured {missing} objects.",
            )
            state.next_action = "run_reflection_for_hypotheses"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": (
                    "structured_output_invalid"
                    if not str(state.failure_attribution.get("category") or "").strip()
                    else str(state.failure_attribution.get("category") or "")
                ),
                "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), blocker)),
            }
            state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_structured_hypothesis_refs", "emit_attack_work_order_refs")))
            state.blocker = state.blocker or blocker

    if node_id == "l2_hypothesis_generation" and state.status == "completed":
        channels = _envelope_attack_channels(envelope)
        # L2 owes work orders for the channels handed into the Host lane.
        # Derived L2 work orders and L3 candidates are later-stage workbench
        # inputs, not new L2 obligations; requiring them here created duplicate
        # identities for the same surface and made a correct plan look partial.
        channels = tuple(
            channel
            for channel in channels
            if str(channel.get("source") or "").strip().lower()
            not in {"l2_work_order", "l3_candidate"}
        )
        if channels:
            work_orders = list(parsed.get("work_orders")) if isinstance(parsed.get("work_orders"), list) else []
            missing_channels = _uncovered_attack_channels(channels, work_orders)
            if missing_channels:
                state.status = "deferred"
                missing_labels = ", ".join(
                    f"{ch.get('finding_id') or ch.get('category') or ch.get('url') or '?'}"
                    for ch in missing_channels[:6]
                )
                state.summary = _localized(
                    envelope,
                    f"Host L2 未为交接的攻击通道生成验证工作单（缺少：{missing_labels}）。",
                    f"Host L2 did not emit validation work orders for handed-off attack channels (missing: {missing_labels}).",
                )
                state.next_action = "emit_one_work_order_per_handed_off_channel"
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), "host_l2_channels_uncovered")),
                    "missing_channels": [
                        {
                            key: ch.get(key)
                            for key in ("finding_id", "category", "channel_type", "url", "param", "method")
                            if ch.get(key)
                        }
                        for ch in missing_channels[:10]
                    ],
                }
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, "emit_one_work_order_per_handed_off_channel"))
                )
                state.blocker = state.blocker or "host_l2_channels_uncovered"

    if node_id == "l2_hypothesis_generation" and state.status == "completed":
        hypotheses = _dict_tuple(parsed.get("hypotheses"))
        work_orders = _dict_tuple(
            parsed.get("work_orders") or parsed.get("attack_work_orders")
        )
        contract_problems = _l2_hypothesis_contract_problems(
            hypotheses,
            work_orders,
        )
        objective_scope = ObjectiveScope.parse(
            envelope_scope_refs.get("objectives")
            or envelope_scope_refs.get("objective")
        )
        if objective_scope.explicit:
            for row in (*hypotheses, *work_orders):
                row_class = _hypothesis_class(row)
                if not row_class or objective_scope.allows_execution(row_class):
                    continue
                ref = (
                    _first_contract_text(
                        row,
                        (
                            "id",
                            "hypothesis_id",
                            "work_order_id",
                            "work_order_ref",
                            "ref",
                        ),
                    )
                    or f"row[{len(contract_problems) + 1}]"
                )
                contract_problems[ref] = tuple(
                    dict.fromkeys(
                        (*contract_problems.get(ref, ()), "objective_out_of_scope")
                    )
                )
        if contract_problems:
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "Host L2 的假设或工作单缺少可证伪、可执行所需的合同字段。",
                "Host L2 hypotheses or work orders are missing the fields required to make them falsifiable and executable.",
            )
            state.next_action = "repair_l2_hypothesis_contract"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": "structured_output_invalid",
                "blockers": _dedupe_strings(
                    (
                        *_strings(state.failure_attribution.get("blockers")),
                        "host_l2_hypothesis_contract_invalid",
                    )
                ),
                "hypothesis_contract_problems": [
                    {"ref": ref, "missing": list(fields)}
                    for ref, fields in contract_problems.items()
                ],
            }
            state.repair_actions = list(
                _dedupe_strings(
                    (
                        *state.repair_actions,
                        "add_mechanism_observations_evidence_and_falsifiers",
                        "copy_hypothesis_contract_into_work_order",
                    )
                )
            )
            state.blocker = state.blocker or "host_l2_hypothesis_contract_invalid"

    if (
        node_id == "l2_hypothesis_generation"
        and state.status == "completed"
    ):
        work_orders = parsed.get("work_orders") if isinstance(parsed.get("work_orders"), list) else []
        hypotheses = parsed.get("hypotheses") if isinstance(parsed.get("hypotheses"), list) else []
        hypothesis_classes = tuple(
            dict.fromkeys(
                _hypothesis_class(hypothesis)
                for hypothesis in hypotheses
                if isinstance(hypothesis, dict) and _hypothesis_class(hypothesis)
            )
        )
        work_order_classes = tuple(
            dict.fromkeys(
                _hypothesis_class(work_order)
                for work_order in work_orders
                if isinstance(work_order, dict) and _hypothesis_class(work_order)
            )
        )
        missing_category_work_orders = tuple(
            category
            for category in hypothesis_classes
            if not any(
                _class_matches_l2_category(class_name, category)
                for class_name in work_order_classes
            )
        )
        no_surface_text = " ".join(
            str(value or "")
            for value in (*state.repair_actions, *_strings(parsed.get("repair_actions")))
            if any(
                marker in str(value or "").lower()
                for marker in ("no_surface", "no-surface", "no surface")
            )
        ).lower()
        context_refs = (
            envelope.get("context_refs")
            if isinstance(envelope.get("context_refs"), dict)
            else {}
        )
        state_refs = (
            context_refs.get("state_refs")
            if isinstance(context_refs.get("state_refs"), dict)
            else {}
        )
        authenticated_surface_ready = bool(
            _strings(state_refs.get("credential_accepted_refs"))
            and _strings(state_refs.get("authenticated_surface_refs"))
        )
        web_surface_ready = bool(
            _strings(state_refs.get("web_existence_refs"))
            or _strings(state_refs.get("web_access_refs"))
        )
        missing_category_coverage = tuple(
            category
            for category, _tokens in l2_category_tokens
            if category in required_l2_categories
            if (authenticated_surface_ready or web_surface_ready)
            and not any(
                _class_matches_l2_category(class_name, category)
                for class_name in (*hypothesis_classes, *work_order_classes)
            )
            and category.replace("_", " ") not in no_surface_text
            and category not in no_surface_text
        )
        missing_categories = tuple(
            dict.fromkeys((*missing_category_work_orders, *missing_category_coverage))
        )
        if missing_categories:
            state.status = "deferred"
            state.summary = (
                "Host L2 did not cover every core Web vulnerability class: "
                + ", ".join(missing_categories)
            )
            state.next_action = "emit_work_order_or_no_surface_for_every_core_class"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": "structured_output_invalid",
                "blockers": _dedupe_strings(
                    (
                        *_strings(state.failure_attribution.get("blockers")),
                        *(
                            f"l2_category_work_order_missing:{item}"
                            for item in missing_category_work_orders
                        ),
                        *(
                            f"l2_category_coverage_missing:{item}"
                            for item in missing_category_coverage
                        ),
                    )
                ),
            }
            state.repair_actions = list(
                _dedupe_strings(
                    (
                        *state.repair_actions,
                        "emit_work_order_for_every_hypothesis_class",
                        "record_no_surface_for_unobserved_core_classes",
                    )
                )
            )
            state.blocker = state.blocker or (
                f"l2_category_work_order_missing:{missing_category_work_orders[0]}"
                if missing_category_work_orders
                else f"l2_category_coverage_missing:{missing_category_coverage[0]}"
            )

    if node_id == "host_evidence_judge" and state.status == "completed":
        # The acceptance authority has to *state* something.  r20: a judge turn
        # that reported "reviewed 13 Host proof ref(s)" carried neither
        # ``evidence_judgements`` nor ``channel_verdicts`` and was accepted as a
        # completed turn, so the run closed with judged=0/35 and accepted=0.
        # A missing judgement is an incomplete contract and goes through the
        # existing bounded contract retry, exactly like a missing L3 evidence id.
        judge_rows = list(
            _normalize_evidence_judgement_schema(
                _dict_tuple(parsed.get("evidence_judgements") or parsed.get("judgements"))
                + _dict_tuple(parsed.get("channel_verdicts"))
                )
            )
        if not judge_rows:
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "Host Evidence Judge 最终响应没有给出任何判定（evidence_judgements / channel_verdicts）。",
                "Host Evidence Judge returned no judgement at all (evidence_judgements / channel_verdicts).",
            )
            state.next_action = _localized(
                envelope,
                "请对每个待判通道输出一条判定：channel_id（或 channel）、class、status（accepted/needs_evidence/refuted/inconclusive）、"
                "evidence（绑定目标的证据 id），以及一句理由。证据不足就写 needs_evidence 并说明缺什么。",
                "Emit one judgement per pending channel: channel_id (or channel), class, status "
                "(accepted/needs_evidence/refuted/inconclusive), evidence (target-bound ids), and one reason. "
                "When the evidence is thin, say needs_evidence and name what is missing.",
            )
            state.failure_attribution = {
                **state.failure_attribution,
                "category": "structured_output_invalid",
                "blockers": _dedupe_strings(
                    (
                        *_strings(state.failure_attribution.get("blockers")),
                        "host_judge_emitted_no_judgement",
                    )
                ),
            }
            state.repair_actions = list(
                _dedupe_strings((*state.repair_actions, "emit_judgement_per_channel"))
            )
            state.blocker = state.blocker or "host_judge_emitted_no_judgement"
        else:
            _apply_judgement_count_contract(state, parsed, judge_rows)
            context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
            extra_context = (
                context_refs.get("extra_context")
                if isinstance(context_refs.get("extra_context"), dict)
                else {}
            )
            judgement_queue = extra_context.get("judgement_queue")
            expected_channel_ids = {
                str(row.get("channel_id") or "").strip()
                for row in (
                    judgement_queue
                    if isinstance(judgement_queue, list)
                    else ()
                )
                if isinstance(row, dict) and str(row.get("channel_id") or "").strip()
            }
            actual_channel_ids = {
                channel_id
                for channel_id in (
                    judge_decision_channel_id(row)
                    for row in judge_rows
                    if isinstance(row, dict)
                )
                if channel_id
            }
            missing_channel_ids = sorted(expected_channel_ids - actual_channel_ids)
            if missing_channel_ids:
                state.status = "deferred"
                state.summary = _localized(
                    envelope,
                    f"Host Evidence Judge 未覆盖 judgement_queue 中的 {len(missing_channel_ids)} 条待判通道。",
                    f"Host Evidence Judge left {len(missing_channel_ids)} judgement_queue row(s) without a verdict.",
                )
                state.next_action = "emit_missing_channel_verdicts"
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings(
                        (
                            *_strings(state.failure_attribution.get("blockers")),
                            "judge_judgement_queue_coverage_incomplete",
                        )
                    ),
                    "missing_judgement_channel_ids": missing_channel_ids[:24],
                }
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, "emit_one_judgement_for_every_queue_row"))
                )
                state.blocker = state.blocker or "judge_judgement_queue_coverage_incomplete"
            lane_problems = _judge_proof_lane_problems(
                [
                    row
                    for row in (judgement_queue if isinstance(judgement_queue, list) else ())
                    if isinstance(row, dict)
                ],
                judge_rows,
            )
            if lane_problems:
                state.status = "deferred"
                state.summary = _localized(
                    envelope,
                    "Host Evidence Judge 的判定行没有带回待判通道的 proof_lane_id。",
                    "Host Evidence Judge rows did not carry the queued channel's proof_lane_id.",
                )
                state.next_action = "copy_proof_lane_id_into_every_judgement"
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings(
                        (*_strings(state.failure_attribution.get("blockers")), "judge_proof_lane_mismatch")
                    ),
                    "proof_lane_problems": lane_problems[:12],
                }
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, "copy_proof_lane_id_into_every_judgement"))
                )
                state.blocker = state.blocker or "judge_proof_lane_mismatch"
            # a row that names its channel/evidence but leaves the class empty is
            # a *recoverable* contract gap.  r21's judge wrote accepted rows with no
            # class and the only consequence was that the row was not promoted --
            # silently, with nothing asked of the model.  The class is a required
            # field of the shape, so the honest handling is one bounded re-ask that
            # names the offending rows.  Status stays ``completed`` on purpose: a
            # deferred judge node is what leaves a run parked with nobody to drive
            # it, and the retry lane is driven by the failure category, not by the
            # status.
            classless_rows = tuple(
                _judgement_row_label(row, index=index)
                for index, row in enumerate(judge_rows)
                if not _judgement_row_class(row)
            )
            if classless_rows:
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": (
                        "structured_output_invalid"
                        if not str(state.failure_attribution.get("category") or "").strip()
                        else str(state.failure_attribution.get("category") or "")
                    ),
                    "blockers": _dedupe_strings(
                        (
                            *_strings(state.failure_attribution.get("blockers")),
                            *(f"judge_row_without_class:{label}" for label in classless_rows[:6]),
                        )
                    ),
                }
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, "name_the_class_of_every_judged_row"))
                )
            # F91 + 用户原则（2026-09-17：**一个目标一次 run 必须出结果**）：
            # 一条"确认"没写它依赖的证据形状时，这个缺口必须在**同一场 run 内**
            # 回到模型（既有有界契约重试道），而不是等到账本被读、run 结束、
            # 靠"下一场 run"补。形状字段是平台无关的（不读门槛表，不评具体类别），
            # 所以放在契约校验里不违反"门槛只允许 Judge 读"。
            accepted_rows = tuple(
                (index, row)
                for index, row in enumerate(judge_rows)
                if _judgement_row_accepts(row)
            )
            accepted_finding_rows = tuple(
                (index, row)
                for index, row in accepted_rows
                if str(row.get("claim_kind") or "").strip().lower() == "finding"
            )
            shapeless_rows = tuple(
                _judgement_row_label(row, index=index)
                for index, row in accepted_rows
                if not _judgement_row_shape(row)
            )
            if shapeless_rows:
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": (
                        "structured_output_invalid"
                        if not str(state.failure_attribution.get("category") or "").strip()
                        else str(state.failure_attribution.get("category") or "")
                    ),
                    "blockers": _dedupe_strings(
                        (
                            *_strings(state.failure_attribution.get("blockers")),
                            *(f"judge_row_without_shape:{label}" for label in shapeless_rows[:6]),
                        )
                    ),
                }
                state.repair_actions = list(
                    _dedupe_strings(
                        (*state.repair_actions, "name_the_evidence_shape_of_every_accepted_row")
                    )
                )
            # I6.1 / F108 / F109: the fields that make a row a *report* -- the CWE it maps
            # to, how severe it is and why, and what was observed -- are the model's to
            # write.  They used to be filled in later by the report side (hence "unknown
            # CWE" and platform-written text); a row that omits one is handed back inside
            # this run, with a worked example, instead of being patched downstream.
            # Inventory facts (login-interface exists, technology detected) have no
            # CVE to name: requiring CWE on them made the judge retry until it gave
            # up, which is measured on eng_phase1e_final_20261025 as three contract
            # failures ending in "no judgement at all" and zero vulnerability
            # verdicts.  A CWE is required only for a row that claims a
            # vulnerability class, not for a row that records inventory.
            from .class_vocabulary import is_vulnerability_class  # noqa: PLC0415

            missing_cwe = tuple(
                _judgement_row_label(row, index=index)
                for index, row in accepted_finding_rows
                if is_vulnerability_class(_judgement_row_class(row))
                and not _row_text(row, ("cwe", "cwe_id"))
            )
            missing_severity = tuple(
                _judgement_row_label(row, index=index)
                for index, row in accepted_finding_rows
                if not _row_severity_stated(row)
            )
            missing_description = tuple(
                _judgement_row_label(row, index=index)
                for index, row in accepted_finding_rows
                if not _row_text(row, ("description", "finding_text", "details"))
            )
            # I6.3: a class spelling the table cannot place used to fall silently
            # onto the *looser* unknown-class path -- a misspelling of a class we do know
            # therefore skipped that class's evidence floor.  The model is asked once,
            # with our names as few-shot, to say whether it meant one of ours; a genuinely
            # new class comes back unchanged and keeps the meta-rule.
            unknown_class_rows = tuple(
                _judgement_row_label(row, index=index)
                for index, row in accepted_finding_rows
                if _judgement_row_class(row)
                and not is_known_class(_judgement_row_class(row))
                and class_alias(_judgement_row_class(row)) == _judgement_row_class(row)
            )
            for prefix, rows, repair in (
                ("judge_row_without_cwe:", missing_cwe, "name_the_cwe_of_every_accepted_row"),
                (
                    "judge_row_without_severity:",
                    missing_severity,
                    "state_the_severity_and_its_basis_of_every_accepted_row",
                ),
                (
                    "judge_row_without_description:",
                    missing_description,
                    "describe_every_accepted_row",
                ),
                (
                    "judge_row_unknown_class:",
                    unknown_class_rows,
                    "restate_the_class_of_every_accepted_row_or_say_it_is_new",
                ),
            ):
                if not rows:
                    continue
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": (
                        "structured_output_invalid"
                        if not str(state.failure_attribution.get("category") or "").strip()
                        else str(state.failure_attribution.get("category") or "")
                    ),
                    "blockers": _dedupe_strings(
                        (
                            *_strings(state.failure_attribution.get("blockers")),
                            *(f"{prefix}{label}" for label in rows[:6]),
                        )
                    ),
                }
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, repair))
                )

    if node_id == "l3_safe_validation" and state.status == "completed" and structured_refs.get("l3_candidate_refs") and not evidence_ref_ids:
        state.status = "deferred"
        state.summary = _localized(
            envelope,
            "Host L3 最终响应包含候选验证引用，但缺少绑定目标的 EvidenceReference ID。",
            "Host L3 final response included candidate validation refs without target-bound EvidenceReference ids.",
        )
        state.next_action = _localized(
            envelope,
            "请绑定准确的输出、callback、readback 或模板证据，然后由 Evidence Judge 重新评估。",
            "Bind exact output/callback/readback/template evidence, then ask Evidence Judge to re-evaluate.",
        )
        state.failure_attribution = {
            **state.failure_attribution,
            "category": (
                "structured_output_invalid"
                if not str(state.failure_attribution.get("category") or "").strip()
                else str(state.failure_attribution.get("category") or "")
            ),
            "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), "host_l3_candidate_without_evidence_ref")),
        }
        state.repair_actions = list(_dedupe_strings((*state.repair_actions, "bind_l3_candidate_to_evidence_ref")))
        state.blocker = state.blocker or "host_l3_candidate_without_evidence_ref"

    if node_id == "l3_safe_validation" and state.status == "completed":
        lane_problems = _l3_proof_lane_problems(
            _envelope_attack_channels(envelope),
            _dict_tuple(parsed.get("l3_candidates")),
        )
        if lane_problems:
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "Host L3 候选行没有带回输入通道的 proof_lane_id。",
                "Host L3 candidate rows did not carry the input channel's proof_lane_id.",
            )
            state.next_action = "copy_proof_lane_id_into_every_candidate"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": state.failure_attribution.get("category") or "structured_output_invalid",
                "blockers": _dedupe_strings(
                    (*_strings(state.failure_attribution.get("blockers")), "host_l3_proof_lane_mismatch")
                ),
                "proof_lane_problems": [
                    {"channel": ref, "expected": expected, "observed": observed}
                    for ref, expected, observed in lane_problems[:8]
                ],
            }
            state.repair_actions = list(
                _dedupe_strings(
                    (*state.repair_actions, "copy_proof_lane_id_into_every_candidate")
                )
            )
            state.blocker = state.blocker or "host_l3_proof_lane_mismatch"

    if node_id in {"web_existence_validation", "web_access_validation"} and state.status == "completed":
        if (
            node_id == "web_access_validation"
            and structured_refs.get("credential_accepted_refs")
            and not structured_refs.get("authenticated_surface_refs")
        ):
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "凭据已被接受，但本节点未枚举认证后的入口页面和输入面。",
                "Credentials were accepted, but this node did not enumerate the authenticated entry surface.",
            )
            state.next_action = "enumerate_authenticated_surface"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": "structured_output_invalid",
                "blockers": _dedupe_strings(
                    (*_strings(state.failure_attribution.get("blockers")), "authenticated_surface_refs_missing")
                ),
            }
            state.repair_actions = list(
                _dedupe_strings(
                    (*state.repair_actions, "enumerate_authenticated_surface_before_proof_strategy")
                )
            )
            state.blocker = state.blocker or "authenticated_surface_refs_missing"
        if node_id == "web_access_validation":
            auth_channel_keys: set[str] = set()
            for channel in _envelope_attack_channels(envelope):
                category = str(channel.get("category") or "").strip().lower().replace("_", "-")
                channel_type = str(channel.get("channel_type") or "").strip().lower()
                if category not in {"auth", "authentication"} and channel_type != "login_form":
                    continue
                auth_channel_keys.update(
                    str(channel.get(key) or "").strip()
                    for key in ("channel_id", "finding_id")
                    if str(channel.get(key) or "").strip()
                )
            unresolved_auth_verdicts = []
            for verdict in _dict_tuple(parsed.get("channel_verdicts")):
                verdict_keys = {
                    str(verdict.get(key) or "").strip()
                    for key in ("channel_id", "obligation_id", "channel_finding_id", "finding_id")
                    if str(verdict.get(key) or "").strip()
                }
                if not auth_channel_keys.intersection(verdict_keys):
                    continue
                if str(verdict.get("verdict") or verdict.get("status") or "").strip().lower() in {
                    "needs_evidence",
                    "unresolved",
                    "inconclusive",
                }:
                    unresolved_auth_verdicts.append(verdict)
            if unresolved_auth_verdicts and not structured_refs.get("credential_accepted_refs"):
                state.status = "deferred"
                state.summary = _localized(
                    envelope,
                    "目标存在登录通道，但本节点没有建立或明确否定会话就尝试完成访问验证。",
                    "The target has a login channel, but this node tried to finish access validation "
                    "without establishing or explicitly refuting a session.",
                )
                state.next_action = "establish_or_refute_auth_session_before_access_completion"
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings(
                        (
                            *_strings(state.failure_attribution.get("blockers")),
                            "web_auth_session_not_resolved",
                        )
                    ),
                }
                state.repair_actions = list(
                    _dedupe_strings(
                        (
                            *state.repair_actions,
                            "use_credential_candidate_query_then_web_login_form",
                            "enumerate_authenticated_surface_before_access_completion",
                        )
                    )
                )
                state.blocker = state.blocker or "web_auth_session_not_resolved"
        envelope_channels = _proof_channel_candidates(
            _envelope_attack_channels(envelope)
        )
        verdicts = parsed.get("channel_verdicts")
        if not isinstance(verdicts, list):
            problems = (("channel_verdicts_missing", "channel_verdicts must be a list for every handed-off channel"),)
            verdicts = []
        else:
            problems = _channel_verdict_minimum_effort_problems(
                verdicts,
                channels=envelope_channels,
            )
        if problems:
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "Web 通道判定缺少最低努力证据：refuted 需要工具证据与替代尝试，unresolved 必须携带修复动作。",
                "Web channel verdicts lack minimum-effort evidence: refuted needs tool evidence + attempted alternatives, unresolved must carry repair_actions.",
            )
            state.next_action = _localized(
                envelope,
                "对每个通道补上有界探测工具证据与替代尝试，或为 unresolved 通道明确下一步工具/参数/会话/方法变化后再重试。",
                "Attach bounded probe tool evidence and attempted alternatives per refuted channel, or state the next tool/params/session/method change for unresolved channels, then retry.",
            )
            state.blocker = state.blocker or "channel_verdict_minimum_effort_not_met"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": state.failure_attribution.get("category") or "structured_output_invalid",
                "blockers": _dedupe_strings(
                    (*_strings(state.failure_attribution.get("blockers")), "channel_verdict_minimum_effort_not_met")
                ),
                "channel_verdict_problems": [f"{code}: {detail}" for code, detail in problems[:12]],
                "required_channel_verdicts": [
                    {
                        key: channel.get(key)
                        for key in ("channel_id", "finding_id", "category", "url", "method", "param")
                        if channel.get(key)
                    }
                    for channel in _uncovered_channel_verdict_rows(
                        verdicts,
                        _proof_channel_candidates(envelope_channels),
                    )[:16]
                ],
            }
            state.repair_actions = list(
                _dedupe_strings(
                    (
                        *state.repair_actions,
                        "attach_bounded_probe_evidence_and_alternatives_before_refuting",
                        "attach_repair_actions_to_unresolved_verdicts",
                    )
                )
            )

    if node_id == "poc_strategy_selection" and state.status == "completed" and not structured_refs.get("poc_strategy_refs"):
        state.status = "deferred"
        state.summary = _localized(
            envelope,
            "Host PoC strategy 最终响应未包含 poc_strategy_refs。",
            "Host PoC strategy final response did not include poc_strategy_refs.",
        )
        state.next_action = _localized(
            envelope,
            "请结合 L3 证据与 Knowledge/Skill 上下文反思，并输出明确的 PoC/tool/helper 策略引用。",
            "Reflect with L3 evidence, Knowledge/Skill context and emit explicit PoC/tool/helper strategy refs.",
        )
        state.failure_attribution = {
            **state.failure_attribution,
            "category": state.failure_attribution.get("category") or "strategy_selection",
            "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), "host_poc_strategy_refs_missing")),
        }
        state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_poc_strategy_refs", "bind_strategy_to_evidence_standard")))
        state.blocker = state.blocker or "host_poc_strategy_refs_missing"

    if node_id == "poc_strategy_selection" and state.status == "completed":
        strategy_lane_problems = _poc_strategy_lane_problems(
            _envelope_attack_channels(envelope),
            _dict_tuple(parsed.get("poc_strategies") or parsed.get("strategies")),
        )
        if strategy_lane_problems:
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "Host PoC strategy 没有保持 channel 与 proof lane 的一一归属。",
                "Host PoC strategies did not preserve channel-to-proof-lane ownership.",
            )
            state.next_action = "copy_proof_lane_id_into_every_poc_strategy"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": state.failure_attribution.get("category") or "strategy_selection",
                "blockers": _dedupe_strings(
                    (*_strings(state.failure_attribution.get("blockers")), "host_poc_strategy_lane_mismatch")
                ),
                "poc_strategy_lane_problems": list(strategy_lane_problems[:8]),
            }
            state.repair_actions = list(
                _dedupe_strings(
                    (*state.repair_actions, "copy_proof_lane_id_into_every_poc_strategy")
                )
            )
            state.blocker = state.blocker or "host_poc_strategy_lane_mismatch"

    strict_proof_nodes = {
        "command_primitive_verification": (
            "command_primitive_refs",
            ("command", "command_primitive"),
            "command_primitive_without_evidence_ref",
            "bind_command_primitive_to_callback_readback_or_session_evidence",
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
    proof_lane_rows: tuple[dict[str, Any], ...] = ()
    if node_id == "command_primitive_verification":
        proof_lane_rows = (
            *_dict_tuple(parsed.get("command_primitive_refs")),
            *_dict_tuple(parsed.get("command_primitives")),
            *_dict_tuple(parsed.get("proofs")),
        )
    elif node_id == "l4_control_validation":
        proof_lane_rows = (
            *_dict_tuple(parsed.get("l4_control_refs")),
            *_dict_tuple(parsed.get("control_validations")),
        )
    elif node_id == "l5_impact_validation":
        proof_lane_rows = (
            *_dict_tuple(parsed.get("l5_impact_refs")),
            *_dict_tuple(parsed.get("impact_validations")),
        )
    if node_id in strict_proof_nodes and state.status == "completed" and proof_lane_rows:
        proof_lane_problems = _proof_ref_lane_problems(
            _envelope_attack_channels(envelope),
            proof_lane_rows,
        )
        if proof_lane_problems:
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                "Host proof ref 没有保持 channel 与 proof lane 的归属。",
                "Host proof refs did not preserve channel-to-proof-lane ownership.",
            )
            state.next_action = "copy_proof_lane_id_into_every_proof_ref"
            state.failure_attribution = {
                **state.failure_attribution,
                "category": state.failure_attribution.get("category") or "structured_output_invalid",
                "blockers": _dedupe_strings(
                    (*_strings(state.failure_attribution.get("blockers")), "host_proof_lane_mismatch")
                ),
                "proof_lane_problems": list(proof_lane_problems[:8]),
            }
            state.repair_actions = list(
                _dedupe_strings(
                    (*state.repair_actions, "copy_proof_lane_id_into_every_proof_ref")
                )
            )
            state.blocker = state.blocker or "host_proof_lane_mismatch"
    if node_id in strict_proof_nodes and state.status == "completed":
        ref_key, accepted_levels, missing_blocker, repair_action = strict_proof_nodes[node_id]
        proof_refs = structured_refs.get(ref_key) or ()
        evidence_bound = bool(evidence_ref_ids or _accepted_evidence_judgement_refs(state.evidence_judgements, accepted_levels))
        downgrade_actions = tuple(
            action
            for action in state.repair_actions
            if str(action).startswith("downgrade_to_evidence_only:")
        )
        if downgrade_actions and evidence_bound:
            state.metadata["downgraded_to_evidence_only"] = True
            state.summary = _localized(
                envelope,
                "模型显式降级为 evidence-only：已有目标绑定证据，但未达到本节点的控制/影响证明标准。",
                "The model explicitly downgraded this node to evidence-only: target-bound evidence exists, "
                "but the control/impact proof standard was not met.",
            )
            state.next_action = "continue_with_evidence_only_finding"
        elif not proof_refs:
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                f"Host {node_id} 最终响应未包含 {ref_key}。",
                f"Host {node_id} final response did not include {ref_key}.",
            )
            state.next_action = _localized(
                envelope,
                "请继续 Host proof-loop，只有在获得绑定目标的证据后才输出结构化 proof refs。",
                "Continue the Host proof-loop and emit structured proof refs only after target-bound evidence is available.",
            )
            state.failure_attribution = {
                **state.failure_attribution,
                "category": (
                    "structured_output_invalid"
                    if not str(state.failure_attribution.get("category") or "").strip()
                    else str(state.failure_attribution.get("category") or "")
                ),
                "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), f"{ref_key}_missing")),
            }
            state.repair_actions = list(_dedupe_strings((*state.repair_actions, repair_action)))
            state.blocker = state.blocker or f"{ref_key}_missing"
        elif not evidence_bound:
            state.status = "deferred"
            state.summary = _localized(
                envelope,
                f"Host {node_id} 最终响应包含 {ref_key}，但缺少绑定目标的证据引用。",
                f"Host {node_id} final response included {ref_key} without target-bound evidence refs.",
            )
            state.next_action = _localized(
                envelope,
                "请绑定准确的 callback/readback/before-after 证据，然后由 Evidence Judge 重新评估。",
                "Bind exact callback/readback/before-after evidence, then ask Evidence Judge to re-evaluate.",
            )
            state.failure_attribution = {
                **state.failure_attribution,
                "category": (
                    "structured_output_invalid"
                    if not str(state.failure_attribution.get("category") or "").strip()
                    else str(state.failure_attribution.get("category") or "")
                ),
                "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), missing_blocker)),
            }
            state.repair_actions = list(_dedupe_strings((*state.repair_actions, repair_action)))
            state.blocker = state.blocker or missing_blocker
        if state.status == "completed":
            verdict_entries = parsed.get("channel_verdicts")
            verdict_problems = _channel_verdict_minimum_effort_problems(
                [
                    item
                    for item in (verdict_entries if isinstance(verdict_entries, list) else [])
                    if isinstance(item, dict)
                    and str(item.get("verdict") or item.get("status") or "").strip().lower()
                    in {"refuted", "unresolved"}
                ]
            )
            if verdict_problems:
                state.status = "deferred"
                state.summary = _localized(
                    envelope,
                    "Host 证明节点 refuted 缺少探测证据/替代尝试，或 unresolved 缺少修复动作。",
                    "Host proof node has refuted verdicts without probe evidence/alternatives, or unresolved verdicts without repair_actions.",
                )
                state.next_action = _localized(
                    envelope,
                    "refuted 必须 cite 有界探测工具证据 + attempted_alternatives；unresolved 必须带 repair_actions。",
                    "refuted must cite a bounded probe tool evidence_ref plus attempted_alternatives; unresolved must carry repair_actions.",
                )
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": state.failure_attribution.get("category") or "structured_output_invalid",
                    "blockers": _dedupe_strings(
                        (*_strings(state.failure_attribution.get("blockers")), "channel_verdict_minimum_effort_not_met")
                    ),
                    "channel_verdict_problems": [f"{code}: {detail}" for code, detail in verdict_problems[:6]],
                }
                state.repair_actions = list(
                    _dedupe_strings(
                        (
                            *state.repair_actions,
                            "attach_bounded_probe_evidence_and_alternatives_before_refuting",
                            "attach_repair_actions_to_unresolved_verdicts",
                        )
                    )
                )
                state.blocker = state.blocker or "channel_verdict_minimum_effort_not_met"
        if state.status == "completed":
            coverage_problems = _proof_node_coverage_problems(envelope, parsed, structured_refs, state.repair_actions)
            if coverage_problems:
                state.status = "deferred"
                state.summary = _localized(
                    envelope,
                    f"Host {node_id} 仍有渠道缺少裁决：" + "、".join(coverage_problems[:6]) + "。",
                    f"Host {node_id} left channels without verdicts: " + "; ".join(coverage_problems[:6]) + ".",
                )
                state.next_action = _localized(
                    envelope,
                    "对每个未裁决渠道输出 confirmed（proof ref + 绑定证据）、refuted（refuted_refs + 负向证据）"
                    "或 downgrade_to_evidence_only:<channel-id>:reason=<理由>；不要跳过任何渠道。",
                    "Emit a verdict for every channel: confirmed (proof ref + bound evidence), refuted "
                    "(refuted_refs + negative evidence), or downgrade_to_evidence_only:<channel-id>:reason=<why>; "
                    "do not skip any channel.",
                )
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings(
                        (*_strings(state.failure_attribution.get("blockers")), "proof_channel_coverage_incomplete")
                    ),
                    "unverdict_channels": list(coverage_problems[:10]),
                }
                state.repair_actions = list(
                    _dedupe_strings((*state.repair_actions, "emit_channel_verdict_for_every_attack_channel"))
                )
                state.blocker = state.blocker or "proof_channel_coverage_incomplete"
    if node_id in {"web_access_validation", "l3_safe_validation"} and state.status == "completed":
        l3_problems = _l3_coverage_problems(envelope, parsed, structured_refs, state.repair_actions)
        if l3_problems:
            has_leveled_evidence = (
                bool(structured_refs.get("l3_candidate_refs"))
                and bool(_strings(parsed.get("evidence_ref_ids") or parsed.get("evidence_refs")))
            ) or _accepted_l3_finding_is_target_backed(parsed, evidence_ref_ids)
            if has_leveled_evidence:
                # A confirmed, target-backed candidate is enough to continue the
                # proof loop. Uncovered channels stay visible as named gaps and
                # can be repaired later; making the whole node fail until every
                # channel is restated in one JSON object deadlocks on real runs.
                state.metadata["l3_coverage_gaps"] = list(l3_problems[:32])
                state.summary = (
                    state.summary.rstrip(". ")
                    + _localized(
                        envelope,
                        "；已保留明确 L3 覆盖缺口：" + "、".join(l3_problems[:6]) + "。",
                        "; named L3 coverage gaps retained: "
                        + "; ".join(l3_problems[:6])
                        + ".",
                    )
                )
                state.repair_actions = list(
                    _dedupe_strings(
                        (
                            *state.repair_actions,
                            "continue_with_named_l3_coverage_gaps",
                            "repair_uncovered_l3_channels_after_confirmation",
                        )
                    )
                )
            else:
                state.status = "deferred"
                state.summary = _localized(
                    envelope,
                    f"Host {node_id} 有渠道未给出 L3 裁决：" + "、".join(l3_problems[:6]) + "。",
                    f"Host {node_id} left channels without L3 verdicts: "
                    + "; ".join(l3_problems[:6])
                    + ".",
                )
                state.next_action = "emit_l3_verdict_for_every_channel"
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings(
                        (*_strings(state.failure_attribution.get("blockers")), "l3_channel_coverage_incomplete")
                    ),
                    "unverdict_channels": list(l3_problems[:10]),
                }
                state.repair_actions = list(
                    _dedupe_strings(
                        (*state.repair_actions, "emit_l3_verdict_for_every_channel")
                    )
                )
                state.blocker = state.blocker or "l3_channel_coverage_incomplete"

    if node_id == "host_evidence_judge":
        judge_feedback = _evidence_judge_feedback(state.evidence_judgements)
        if judge_feedback:
            state.metadata["evidence_judge_feedback"] = judge_feedback
            state.repair_actions = list(_dedupe_strings((*state.repair_actions, *judge_feedback["repair_actions"])))
            if judge_feedback["blockers"] and state.status == "completed":
                # ``needs_evidence`` is a valid judge verdict, not malformed
                # output.  Keep the node completed so the graph can route to
                # repair reflection with the named gaps.  Changing this to
                # deferred made the structured-output retry consume another
                # model turn on the same judge instead of repairing evidence.
                state.summary = _localized(
                    envelope,
                    "Host Evidence Judge 发现证据缺口或下调了证明等级；proof-loop 必须先修复证据，或保留下调后的等级再继续。",
                    "Host Evidence Judge found evidence gaps or downgraded proof claims; the proof-loop must repair "
                    "or preserve the downgraded evidence level before continuing.",
                )
                state.next_action = _localized(
                    envelope,
                    "请携带 Evidence Judge 的降级或需补证反馈进入 Host repair reflection，并在再次提升等级前绑定准确的目标侧证据。",
                    "Route to Host repair reflection with the Evidence Judge downgrade/needs-evidence feedback and "
                    "bind exact target-side evidence before retrying promotion.",
                )
                state.failure_attribution = {
                    **state.failure_attribution,
                    "category": state.failure_attribution.get("category") or "evidence_gap",
                    "blockers": _dedupe_strings((*_strings(state.failure_attribution.get("blockers")), *judge_feedback["blockers"])),
                }
                state.blocker = state.blocker or judge_feedback["blockers"][0]

    if node_id in _PROOF_IDENTITY_NODE_ROWS and not state.metadata.get("downgraded_to_evidence_only"):
        _enforce_proof_identity_contract(
            state,
            node_id=node_id,
            parsed=parsed,
            structured_refs=structured_refs,
            envelope=envelope,
        evidence_ref_ids=frozenset(available_evidence_ref_ids),
        )

_APPLICABILITY_RECORD_KEYS = (
    "endpoint",
    "method",
    "location",
    "name",
    "classes",
    "basis",
    "narrowed",
    "reason",
    "decided_by",
)


def _normalized_applicability_records(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    """Bounded, key-filtered applicability judgements emitted by the model.

    The reading ``model_authored_unit_ratio`` is derived from what the ledger
    reads back out of the recorded turn, so a judgement the model emits but the
    runtime drops leaves the run reporting "nobody judged any unit" forever.
    Measured on the 2026-09-16 r12s controlled run: 46 units, 0 model-authored,
    because no copy path existed even though the node guidance asked for them.
    """

    raw = parsed.get("applicability_records")
    if raw is None:
        raw = parsed.get("applicability")
    if not isinstance(raw, list):
        return []
    records: list[dict[str, Any]] = []
    for item in raw[:200]:
        if not isinstance(item, dict):
            continue
        endpoint = str(item.get("endpoint") or "").strip()
        name = str(item.get("name") or "").strip()
        if not endpoint or not name:
            # The unit key is (endpoint, method, location, name); a record
            # without endpoint+name cannot be matched to a unit.
            continue
        record: dict[str, Any] = {}
        for key in _APPLICABILITY_RECORD_KEYS:
            if key not in item:
                continue
            value = item.get(key)
            if key in {"classes", "basis", "narrowed"}:
                record[key] = [str(entry)[:200] for entry in _strings(value)][:40]
            else:
                record[key] = str(value or "")[:400]
        record["endpoint"] = endpoint[:400]
        record["name"] = name[:200]
        records.append(record)
    return records


#: Model-facing output field -> the metadata key the platform lands it under.
#:
#: The names differ all over the worker contract (``work_orders`` ->
#: ``agent_work_orders``, ``hypotheses`` -> ``agent_hypotheses``,
#: ``skill_draft`` -> ``skill_draft_candidate``, ``services`` ->
#: ``service_observations``, ``evidence_refs`` -> ``evidence_ref_ids``).  The
#: loader accepts both names, so nothing breaks visibly -- but anything that
#: validates or reads the fact by its *asked* name silently sees nothing, which
#: is how an audit (mine, 2026-09-16) can report "not landed" for a fact that
#: landed fine under another name.  One table, asserted by a guard, so a future
#: rename has one place to update and cannot drift unnoticed.
LANDED_METADATA_KEYS: dict[str, str] = {
    "work_orders": "agent_work_orders",
    "attack_work_orders": "agent_work_orders",
    "hypotheses": "agent_hypotheses",
    "asset_discoveries": "asset_discoveries_candidate",
    "discoveries": "asset_discoveries_candidate",
    "attack_paths": "attack_paths_candidate",
    "ownership_conclusions": "ownership_conclusions_candidate",
    "validation_results": "validation_results_candidate",
    "web_assessment": "web_assessment_candidate",
    "services": "service_observations",
    "skill_draft": "skill_draft_candidate",
    "distillation_basis": "skill_distillation_basis",
    "evidence_refs": "evidence_ref_ids",
    "applicability_records": "applicability_records",
    "skill_contract": "skill_contract",
    "subagent_usage": "subagent_usage",
    "channel_verdicts": "channel_verdicts",
    "candidate_findings": "candidate_findings",
    "eval_report": "eval_report",
    "oracle_contracts": "oracle_contracts",
    "proposed_probe_specs": "proposed_probe_specs",
    "repair_actions": "repair_actions",
}


def landed_metadata_key(asked: str) -> str:
    """The metadata key a model-facing field is landed under.

    Read it instead of hand-writing the pair: the two names differ across the
    contract, and a hand-written pair in a validator is exactly how "the platform
    asked for X" and "the platform checks X" drifted apart.
    """

    return LANDED_METADATA_KEYS.get(asked, asked)


def _coverage_gaps_from_task(task: dict[str, Any]) -> dict[str, Any]:
    """The coverage-gap guidance this turn was actually given, if any.

    The prompt renders it from the task's stage guidance; the response
    validation reads it from the same place, so "the platform asked for it" and
    "the platform checks it" cannot drift apart.  That drift is why
    ``applicability_records`` stayed 0/46 across r12/r13/r14: the ask existed,
    the check did not.
    """

    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    for key in ("stage_guidance", "host_stage_guidance"):
        guidance = metadata.get(key)
        if not isinstance(guidance, dict):
            continue
        workbench = guidance.get("workbench")
        if not isinstance(workbench, dict):
            continue
        gaps = workbench.get("coverage_gaps")
        if isinstance(gaps, dict):
            return gaps
    return {}


def _platform_subagent_usage_from_task(task: dict[str, Any]) -> list[dict[str, str]]:
    """Sub-agent results the platform delivered to this turn.

    Only the model ever wrote ``subagent_usage``, so a silent turn made the
    result "unconsumed" with no record of the delivery.  The platform can attest
    to delivery even when the model says nothing, and ``decided_by`` keeps the
    model's own accept/reject visible as a separate fact.
    """

    usage: list[dict[str, str]] = []
    for message in _agent_inbox_messages_from_task(task):
        text = str(message if isinstance(message, str) else message.get("content") or "")
        for marker in ("subagent_task_id=", "task_id="):
            index = text.find(marker)
            if index == -1:
                continue
            tail = text[index + len(marker):].split()[0].strip("',\"")
            if tail:
                usage.append(
                    {
                        "task_id": tail,
                        "decision": "delivered",
                        "reason": "platform delivered this sub-agent result to the parent turn",
                        "decided_by": "platform",
                    }
                )
            break
    return usage


def _available_evidence_ref_ids(
    *,
    envelope: dict[str, Any],
    task: dict[str, Any],
    evidence_aliases: Mapping[str, str] | None = None,
) -> frozenset[str]:
    """Evidence ids the platform can actually resolve for this node.

    Model-declared ids remain declarations.  Proof identity resolution compares
    them against this set so a row cannot make up an id and then cite itself.
    """

    context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    state_refs = context_refs.get("state_refs") if isinstance(context_refs.get("state_refs"), dict) else {}
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    values: list[Any] = [
        *(_strings(state_refs.get("evidence_refs"))),
        *(_strings(metadata.get("input_evidence_refs"))),
        *(_strings(task.get("evidence_refs"))),
        *(evidence_aliases or {}).values(),
    ]
    for records in (envelope.get("input_evidence_records"), metadata.get("input_evidence_records")):
        for record in _dict_tuple(records):
            values.extend(_strings(record.get("evidence_id") or record.get("evidence_ref")))
    return frozenset(_strings(values))


def _normalize_chosen_action_downgrade(
    parsed: dict[str, Any],
    *,
    envelope: dict[str, Any],
) -> None:
    """Translate a model-declared evidence-only downgrade into repair actions."""

    chosen = parsed.get("chosen_action")
    if isinstance(chosen, dict):
        action = str(chosen.get("action") or "").strip().lower()
        target = str(chosen.get("target") or "").strip()
        reason = str(chosen.get("reason") or "").strip()
    elif isinstance(chosen, str):
        action = chosen.strip().lower()
        target = ""
        reason = ""
    else:
        decision = str(parsed.get("decision") or parsed.get("status") or "").strip().lower()
        if (
            "downgrade_to_evidence_only" in decision
            or decision == "concluded_evidence_only"
        ):
            action = decision
            target = ""
            reason = ""
        else:
            return
    if "downgrade_to_evidence_only" not in action:
        return
    if not target:
        targets: list[str] = []
        updates = parsed.get("observation_updates")
        if isinstance(updates, list):
            for item in updates:
                if not isinstance(item, dict):
                    continue
                value = str(
                    item.get("target")
                    or item.get("url")
                    or item.get("endpoint")
                    or item.get("proof_endpoint")
                    or ""
                ).strip()
                if value and value not in targets:
                    targets.append(value)
        if len(targets) == 1:
            target = targets[0]
        else:
            channels = _envelope_attack_channels(envelope)
            if len(channels) == 1:
                target = str(channels[0].get("url") or channels[0].get("finding_id") or "").strip()
        if not target:
            for row in _dict_tuple(parsed.get("l4_control_refs")):
                target = str(
                    row.get("target")
                    or row.get("endpoint")
                    or row.get("proof_endpoint")
                    or ""
                ).strip()
                if target:
                    break
    if not reason:
        reason = str(
            parsed.get("thought_summary")
            or parsed.get("summary")
            or parsed.get("control_delta")
            or parsed.get("decision")
            or ""
        ).strip()
    if not target or not reason:
        return

    channel_token = target
    for channel in _envelope_attack_channels(envelope):
        values = {
            str(channel.get("url") or "").strip(),
            str(channel.get("finding_id") or "").strip(),
            str(channel.get("channel_id") or "").strip(),
        }
        if target in values:
            channel_token = str(channel.get("finding_id") or channel.get("channel_id") or target)
            break

    repair = f"downgrade_to_evidence_only:{channel_token}:reason={reason}"
    repairs = parsed.get("repair_actions")
    if not isinstance(repairs, list):
        repairs = []
        parsed["repair_actions"] = repairs
    if repair not in repairs:
        repairs.append(repair)


def _normalize_final_agent_response(
    parsed: dict[str, Any],
    *,
    message: dict[str, Any],
    envelope: dict[str, Any],
    task: dict[str, Any],
    evidence_aliases: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    node_id = _agent_node_id(envelope, task)
    _replace_evidence_aliases(parsed, evidence_aliases or {})
    _normalize_channel_verdict_schema(parsed)
    _normalize_chosen_action_downgrade(parsed, envelope=envelope)
    status = str(parsed.get("status") or "completed")
    if status not in {"running", "waiting_user", "blocked", "deferred", "completed", "failed"}:
        status = "completed"
    summary = str(
        parsed.get("summary")
        or _message_content(message)
        or _localized(envelope, "Agent 节点未调用工具即已完成。", "Agent node completed without tool calls.")
    )
    next_action = str(parsed.get("next_action") or _default_next_action(status))
    blocker = str(parsed.get("blocker") or "")
    failure_attribution = _dict(parsed.get("failure_attribution"))
    repair_actions = list(_strings(parsed.get("repair_actions")))
    raw_judgements = parsed.get("evidence_judgements") or parsed.get("judgements")
    if isinstance(raw_judgements, dict):
        raw_judgements = (
            raw_judgements.get("rows")
            or raw_judgements.get("judgements")
            or raw_judgements.get("items")
            or ()
        )
    evidence_judgements = _dict_tuple(raw_judgements)
    _normalize_proof_identity_aliases(parsed, node_id=node_id)
    _normalize_proof_judgement_identities(
        parsed,
        evidence_judgements,
        node_id=node_id,
    )
    parsed["evidence_judgements"] = list(evidence_judgements)
    evidence_judgements = _normalize_evidence_judgement_schema(evidence_judgements)
    parsed["evidence_judgements"] = list(evidence_judgements)
    _normalize_l3_candidate_identities(
        parsed,
        node_id=node_id,
        envelope=envelope,
    )
    structured_refs = _structured_refs_from_response(parsed, envelope=envelope, task=task)
    _drop_orphan_l3_candidate_refs(parsed, structured_refs)
    _bind_l3_candidate_rows_to_sole_work_order(parsed, node_id=node_id, envelope=envelope)
    evidence_ref_ids = list(_strings(parsed.get("evidence_ref_ids") or parsed.get("evidence_refs")))
    if not evidence_ref_ids:
        # Models sometimes nest proof objects inside observation_updates.
        # Accept their evidence ids there too so real tool-backed findings are
        # not lost to a top-level-key mismatch.
        observation_updates = parsed.get("observation_updates")
        if isinstance(observation_updates, dict):
            for list_key in (
                "l3_candidates",
                "candidates",
                "validation_results",
                "command_primitives",
                "command_primitive_proofs",
                "control_validations",
                "l4_controls",
                "impact_validations",
                "l5_impacts",
                "proofs",
                "observations",
            ):
                for item in _dict_tuple(observation_updates.get(list_key)):
                    evidence_ref_ids.extend(
                        _strings(item.get("evidence_ref_ids") or item.get("evidence_refs") or item.get("evidence_id"))
                    )
                evidence_ref_ids = list(_dedupe_strings(evidence_ref_ids))
    for judgement in evidence_judgements:
        if str(judgement.get("status") or "") not in {
            "accepted", "confirmed", "validated", "supported", "completed", "verified", "proven"
        }:
            continue
        evidence_ref_ids.extend(_strings(judgement.get("evidence_refs")))
    evidence_ref_ids = list(_dedupe_strings(evidence_ref_ids))
    available_evidence_ref_ids = _available_evidence_ref_ids(
        envelope=envelope,
        task=task,
        evidence_aliases=evidence_aliases,
    )
    metadata: dict[str, Any] = {
        "agent_final_response_normalized": True,
        "agent_final_node_id": node_id,
        "learned_payloads": list(structured_refs.get("learned_payloads") or ()),
    }
    source_usage = parsed.get("source_usage")
    if not isinstance(source_usage, list) and isinstance(parsed.get("metadata"), dict):
        source_usage = parsed["metadata"].get("source_usage")
    if isinstance(source_usage, list):
        # The output contract asks for source attribution, so a valid model
        # declaration must survive normalization.  Dropping it here made the
        # runner re-ask for a field the model had already emitted.
        metadata["source_usage"] = redact_secrets(source_usage)
    # Persist any structured case results the model returns, regardless of the
    # worker kind.  The main agent may produce discoveries, findings and a web
    # assessment in one comprehensive response; those candidates feed the asset
    # pipeline instead of being lost because only specialised kinds captured them.
    if isinstance(parsed.get("asset_discoveries"), list):
        metadata["asset_discoveries_candidate"] = redact_secrets(parsed["asset_discoveries"])
    elif isinstance(parsed.get("discoveries"), list):
        metadata["asset_discoveries_candidate"] = redact_secrets(parsed["discoveries"])
    if isinstance(parsed.get("candidate_findings"), list):
        metadata["candidate_findings"] = redact_secrets(parsed["candidate_findings"])
    if isinstance(parsed.get("web_assessment"), dict):
        metadata["web_assessment_candidate"] = redact_secrets(parsed["web_assessment"])
    if isinstance(parsed.get("services"), list):
        metadata["service_observations"] = redact_secrets(parsed["services"])
    if isinstance(parsed.get("work_orders"), list) or isinstance(parsed.get("attack_work_orders"), list):
        metadata[landed_metadata_key("work_orders")] = redact_secrets(
            parsed.get("work_orders") or parsed.get("attack_work_orders")
        )
    if isinstance(parsed.get("hypotheses"), list):
        metadata["agent_hypotheses"] = redact_secrets(parsed["hypotheses"])
    # Evaluator/oracle reconnaissance: the model probes the declared proof
    # service with the ordinary tools and states the submission contract it
    # found (endpoint/method/body shape/where the answer goes/success signal).
    # Persisting it in the run scope lets the closure protocol submit in that
    # shape and lets the report disclose what was discovered.
    oracle_contracts = parsed.get("oracle_contracts") or parsed.get("benchmark_oracle_contracts")
    if isinstance(oracle_contracts, list):
        metadata["oracle_contracts"] = redact_secrets(oracle_contracts)
    # V2-D A1: capture the model's proposed next step so the semi-autonomous
    # routing gate can validate it against legal transitions when enabled.
    model_next_proposal = str(parsed.get("model_next_proposal") or parsed.get("next_phase_hint") or "").strip()
    if model_next_proposal:
        metadata["model_next_proposal"] = model_next_proposal
    # F18/F25: the node's own closing assessment.  It is *advisory* -- the evidence
    # rules still decide -- but it is what a repair route should read, instead of
    # only a blocker token: the model knows which of its own sub-goals are unfinished
    # and what it would do next.
    self_assessment = _node_self_assessment(parsed)
    if self_assessment:
        metadata["node_self_assessment"] = self_assessment
        unfinished = [str(item) for item in self_assessment.get("not_completed") or ()]
        if unfinished:
            # The repair reason now cites the model's own statement, so a route that
            # exists because the node did not finish can be traced to it.
            metadata["repair_reason"] = f"self_assessment:{unfinished[0]}"[:300]
            metadata["repair_suggestion"] = str(self_assessment.get("next_step_suggestion") or "")[:300]
    # V2-D B1/B5: persist channel verdicts (evidence-bound refutations) and
    # bare refuted_refs so the finalize-gate WorkspaceState projection can mark
    # refuted channels terminal instead of misreading them as CANDIDATE.
    if isinstance(parsed.get("channel_verdicts"), list):
        metadata["channel_verdicts"] = redact_secrets(parsed["channel_verdicts"])
    # Applicability judgements: the model states which classes
    # an input unit can actually carry (and why it narrowed one).  The ledger
    # reads them back from ``metadata.applicability_records``, so without this
    # copy the reading is structurally stuck at "no unit was ever judged".
    applicability_records = _normalized_applicability_records(parsed)
    if applicability_records:
        metadata["applicability_records"] = redact_secrets(applicability_records)
    # Skill contract: the ledger reads ``metadata.skill_contract``, and only the
    # model ever wrote it -- so a turn where the model stayed quiet produced no
    # record at all and the reading was a silent zero (r13/r14: "0 turn(s)
    # carried a skill_contract" while skills were actually loaded).  The platform
    # states what it made available and loaded; the model's recommendation and
    # rejection stay explicitly absent instead of being implied.  `decided_by`
    # keeps the two apart so "no model participation" is still visible.
    model_contract = parsed.get("skill_contract")
    if not isinstance(model_contract, dict) and isinstance(parsed.get("metadata"), dict):
        nested = parsed["metadata"].get("skill_contract")
        model_contract = nested if isinstance(nested, dict) else None
    if isinstance(model_contract, dict):
        metadata["skill_contract"] = redact_secrets(model_contract)
    else:
        context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
        loaded = list(_strings(context_refs.get("skill_refs")))
        metadata["skill_contract"] = {
            "required": [],
            "recommended": [],
            "loaded": loaded,
            "rejected": [],
            "decided_by": "platform",
            "note": "the model did not emit a skill contract this turn",
        }
    # Sub-agent hand-off: record the deliveries the platform can attest to, then
    # the model's own accept/reject (if any) on top.
    if not metadata.get("subagent_usage"):
        delivered = _platform_subagent_usage_from_task(task)
        if delivered:
            metadata["subagent_usage"] = delivered
    refuted_refs = _strings(parsed.get("refuted_refs"))
    if refuted_refs:
        metadata["refuted_refs"] = list(refuted_refs)
    worker_kind = str(task.get("worker_kind") or "")
    skill_refs = _strings(
        (envelope.get("context_refs") or {}).get("skill_refs")
        if isinstance(envelope.get("context_refs"), dict)
        else ()
    )
    if skill_refs:
        metadata["applied_skill_refs"] = list(skill_refs)
    state = _FinalResponseState(
        status=status,
        summary=summary,
        next_action=next_action,
        blocker=blocker,
        failure_attribution=failure_attribution,
        repair_actions=repair_actions,
        metadata=metadata,
        evidence_judgements=evidence_judgements,
    )

    # A successful conclusion with no blocker and no repair action is not a
    # stall. Models occasionally label this shape ``no_progress`` when they mean
    # "no vulnerability was proven yet"; treating that label as a contract
    # failure burns a repair-only model call on an already-valid response.
    if (
        state.status == "completed"
        and str(state.failure_attribution.get("category") or "") == "no_progress"
        and not _strings(state.failure_attribution.get("blockers"))
        and not state.repair_actions
    ):
        state.metadata["failure_attribution_normalized"] = {
            "from_category": "no_progress",
            "reason": "completed_without_blockers_or_repairs",
        }
        state.failure_attribution = {
            **state.failure_attribution,
            "category": "",
            "blockers": (),
        }

    _normalize_worker_kind_contract(
        state,
        worker_kind=worker_kind,
        parsed=parsed,
        envelope=envelope,
        task=task,
    )

    mode_change_request = parsed.get("mode_change_request")
    if mode_change_request and state.status == "completed":
        state.metadata["mode_change_request"] = redact_secrets(mode_change_request)
        state.status = "waiting_user"
        state.summary = _localized(
            envelope,
            "Agent 请求切换风险模式以继续目标侧执行，已暂停等待操作员审批。",
            "The Agent requested a risk-mode change to continue target-side execution; the task paused for operator approval.",
        )
        state.next_action = _localized(
            envelope,
            "请审核 mode_change_request 的理由与范围；批准后切换 manual_review/open_mode 并继续，或拒绝后让 Agent 换用低风险替代方案。",
            "Review the mode_change_request rationale and scope; approve to switch manual_review/open_mode and continue, or reject so the Agent uses a lower-risk alternative.",
        )
        state.blocker = state.blocker or "mode_change_request_pending"
        state.failure_attribution = {
            **state.failure_attribution,
            "category": state.failure_attribution.get("category") or "risk_mode_escalation",
            "blockers": _dedupe_strings(
                (*_strings(state.failure_attribution.get("blockers")), "mode_change_request_pending")
            ),
            "mode_change_request": redact_secrets(mode_change_request),
        }
    proposed_probe_specs = parsed.get("proposed_probe_specs")
    if isinstance(proposed_probe_specs, list):
        cleaned: list[dict[str, Any]] = []
        for item in proposed_probe_specs:
            if not isinstance(item, dict):
                continue
            url_hints, executor = normalize_probe_spec_lists(item)
            normalized_item = {
                **item,
                "url_hint": url_hints,
                "executor": executor,
            }
            cleaned.append(
                {
                    "class": str(normalized_item.get("class") or "").strip()[:100],
                    "probe_template": str(normalized_item.get("probe_template") or "")[:4000],
                    "verdict_markers": [
                        str(marker)[:64] for marker in (normalized_item.get("verdict_markers") or ())
                    ],
                    "category": str(normalized_item.get("category") or "")[:100],
                    "cwe": str(normalized_item.get("cwe") or "")[:40],
                    "risk_level": str(normalized_item.get("risk_level") or "medium")[:40],
                    "evidence_standard": str(normalized_item.get("evidence_standard") or "")[:600],
                    "reason": str(normalized_item.get("reason") or "")[:600],
                    "url_hint": url_hints,
                    "executor": executor,
                    "execution_mode": probe_spec_execution_mode(normalized_item),
                    "source_engagement": str(envelope.get("engagement_id") or ""),
                }
            )
        if cleaned:
            state.metadata["proposed_probe_specs"] = cleaned
    for key, values in structured_refs.items():
        if values:
            state.metadata[key] = list(values)
    if evidence_ref_ids:
        state.metadata["evidence_ref_ids"] = list(evidence_ref_ids)
    _normalize_node_contract(
        state,
        node_id=node_id,
        parsed=parsed,
        envelope=envelope,
        task=task,
        structured_refs=structured_refs,
        evidence_ref_ids=evidence_ref_ids,
        available_evidence_ref_ids=available_evidence_ref_ids,
    )


    # Preserve any valid eval_report a worker returns (the control plane
    # records it as agent_runtime.eval_report_recorded), but only force it on
    # worker kinds that own it.  Today no conclusion kind owns it: they
    # already have their own output contracts (evidence_judgements,
    # validation_results, attack_paths, skill_draft), and requiring
    # eval_report on top made every one of those workers defer forever.
    eval_report = parsed.get("eval_report") if isinstance(parsed.get("eval_report"), dict) else None
    if eval_report is not None:
        verdict = str(eval_report.get("verdict") or "").strip().lower()
        if verdict not in {"accepted", "needs_evidence", "rejected", "unproven"} or not isinstance(
            eval_report.get("evidence_refs"), list
        ):
            eval_report = None
    if eval_report is not None:
        state.metadata["eval_report"] = redact_secrets(eval_report)
    elif state.status == "completed" and worker_kind in _EVAL_REPORT_WORKER_KINDS:
        state.status = "deferred"
        state.summary = _localized(
            envelope,
            "结论节点未返回统一评估报告 eval_report。",
            "Conclusion node did not return the required eval_report.",
        )
        state.next_action = _localized(
            envelope,
            "重新生成并输出 eval_report（verdict/evidence_refs/threshold_met/repair_hint）。",
            "Regenerate and emit eval_report (verdict/evidence_refs/threshold_met/repair_hint).",
        )
        state.blocker = state.blocker or "eval_report_contract_missing"
        state.failure_attribution = {
            **state.failure_attribution,
            "category": state.failure_attribution.get("category") or "structured_output_invalid",
            "blockers": _dedupe_strings(
                (*_strings(state.failure_attribution.get("blockers")), "eval_report_contract_missing")
            ),
        }
        state.repair_actions = list(_dedupe_strings((*state.repair_actions, "emit_eval_report")))

    if state.status in {"blocked", "deferred", "failed"} and not state.failure_attribution.get("category"):
        state.failure_attribution["category"] = "no_progress"
    if state.repair_actions:
        state.metadata["repair_actions"] = list(_dedupe_strings(state.repair_actions))
    # Applicability: the platform listed the units nobody judged, and a turn that omits
    # the records leaves them unreviewed.  That is a *reading*, not a failed contract.
    #
    # This used to defer the whole turn (``applicability_records_missing`` ->
    # structured_output_invalid retry).  Measured on r25 (2026-09-20): 9 turns carried
    # that blocker -- 7 of them the Stage-1 Web surface task, which had answered its own
    # contract and written its assessment, and 2 the host stage run agent.  Each retry is
    # a model call whose only permitted work is re-emitting JSON
    # (``contract_repair_allow_tools=False``), so the turn's findings were replaced by a
    # correction pass that could not gather anything -- and the run spent its calls
    # re-asking instead of testing.  A judgement nobody wrote is already counted, by name,
    # in the coverage reading the console and the acceptance pack both show; making it
    # also a hard failure is the platform substituting its own gate for work the model may
    # simply have had a reason not to do.
    # Applicability: the prompt asks the category decider to judge the units nobody has
    # judged, and the answer is optional.  There is deliberately nothing here.
    #
    # It used to defer the whole turn (``applicability_records_missing`` ->
    # structured_output_invalid retry).  Measured on r25 (2026-09-20): 9 turns carried that
    # blocker -- 7 of them the Stage-1 Web surface task, which had answered its own contract
    # and written its assessment, and 2 the host stage run agent.  Each retry is a model
    # call whose only permitted work is re-emitting JSON
    # (``contract_repair_allow_tools=False``), so the turn's findings were replaced by a
    # correction pass that could not gather anything.  A judgement nobody wrote is already
    # counted, by name, in the coverage reading (``unreviewed_unit_count`` and the unit
    # list beside it) that the console and the acceptance pack both publish; a second,
    # per-turn copy of that count would be one more field with no reader, which is its own
    # kind of lie about what the platform knows.
    failure_blockers = _strings(state.failure_attribution.get("blockers"))
    if not state.blocker and failure_blockers:
        state.blocker = failure_blockers[0]
    return {
        "status": state.status,
        "summary": _bounded_text(state.summary, 2000),
        "next_action": _bounded_text(state.next_action, 1200),
        "blocker": state.blocker,
        "evidence_judgements": state.evidence_judgements,
        "failure_attribution": state.failure_attribution,
        "repair_actions": tuple(_dedupe_strings(state.repair_actions)),
        "metadata": state.metadata,
    }
def _channel_verdict_minimum_effort_problems(
    verdicts: list[dict[str, Any]],
    *,
    channels: tuple[dict[str, Any], ...] = (),
) -> tuple[tuple[str, str], ...]:
    """Enforce the minimum-effort contract on Web channel verdicts.

    refuted verdicts must cite at least one bounded probe tool evidence ref and
    list the alternatives that were attempted; unresolved verdicts must carry
    concrete repair actions.  This prevents the model from silently closing a
    channel after a single 404/timeout or from stopping without a next move.
    """

    problems: list[tuple[str, str]] = []
    for index, verdict in enumerate(verdicts):
        if not isinstance(verdict, dict):
            problems.append((f"channel_verdict_{index}_invalid", "verdict entry must be an object"))
            continue
        channel = f"channel_verdict[{index}]"
        v = str(verdict.get("verdict") or "").strip().lower()
        if v not in {"confirmed", "refuted", "unresolved"}:
            problems.append((f"channel_{channel}_verdict_invalid", f"verdict={v!r} must be confirmed/refuted/unresolved"))
            continue
        if v == "confirmed":
            if not str(verdict.get("evidence_ref") or "").strip():
                problems.append(
                    (f"channel_{channel}_confirmed_without_evidence", "confirmed requires a target-bound evidence_ref")
                )
        if v == "refuted":
            if not str(verdict.get("evidence_ref") or "").strip():
                problems.append(
                    (f"channel_{channel}_refuted_without_evidence", "refuted requires a bounded probe tool evidence_ref")
                )
            alternatives = verdict.get("attempted_alternatives")
            if not isinstance(alternatives, (list, tuple)) or not alternatives:
                problems.append(
                    (f"channel_{channel}_refuted_without_alternatives", "refuted requires attempted_alternatives")
                )
        elif v == "unresolved":
            repairs = verdict.get("repair_actions")
            if not isinstance(repairs, (list, tuple)) or not repairs:
                problems.append(
                    (f"channel_{channel}_unresolved_without_repair", "unresolved requires repair_actions")
                )
    proof_channels = _proof_channel_candidates(channels)
    for index, _channel in enumerate(
        _uncovered_channel_verdict_rows(verdicts, proof_channels)
    ):
        problems.append(
            (
                f"handed_off_channel_{index}_uncovered",
                "emit one channel_verdicts row using the exact channel_id from "
                "failure_attribution.required_channel_verdicts",
            )
        )
    return tuple(dict.fromkeys(problems))


def _proof_channel_candidates(
    channels: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], ...]:
    """Exclude observation-only rows that are not obligations to prove."""

    from .app_helpers import _is_proof_lane_context_only

    return tuple(
        channel
        for channel in channels
        if not _is_proof_lane_context_only(channel.get("category"))
    )


def _uncovered_channel_verdict_rows(
    verdicts: list[dict[str, Any]],
    channels: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], ...]:
    """Return handed-off channels for which no verdict names the exact identity."""

    covered_channels = {
        _proof_channel_normalized_token(str(verdict.get(key) or ""))
        for verdict in verdicts
        if isinstance(verdict, dict)
        for key in ("channel_finding_id", "channel_id", "finding_id", "channel")
        if str(verdict.get(key) or "").strip()
    }
    uncovered: list[dict[str, Any]] = []
    for channel in channels:
        identities = {
            _proof_channel_normalized_token(str(channel.get(key) or ""))
            for key in ("channel_id", "finding_id")
            if str(channel.get(key) or "").strip()
        }
        if identities and identities.isdisjoint(covered_channels):
            uncovered.append(channel)
    return tuple(uncovered)


def _command_primitive_proof_type(row: Mapping[str, Any]) -> str:
    """Read the proof shape the model itself declared, if it is a primitive."""

    text = " ".join(
        str(row.get(key) or "")
        for key in ("proof_type", "method", "method_detail", "evidence_shape", "technique")
    ).lower()
    if "callback" in text or "oob" in text:
        return "callback"
    if any(token in text for token in ("readback", "read-back", "differential", "union", "error-based")):
        return "readback"
    return ""


def _command_primitive_rows_from_l3_coverage(
    parsed: dict[str, Any],
    *,
    envelope: dict[str, Any],
    task: dict[str, Any],
    node_id: str,
) -> list[dict[str, str]]:
    """Normalize a model-declared confirmed coverage row to its proof contract.

    Some models complete the command-primitive node with
    ``l3_channel_coverage.channels`` instead of the top-level
    ``command_primitive_refs`` list.  This is not a licence for the platform to
    infer a finding: only a row the model itself marked ``confirmed``, bound to
    target evidence, and describing a readback/differential/callback primitive is
    normalized.  Unresolved rows and observations remain untouched.
    """

    coverage = parsed.get("l3_channel_coverage")
    if not isinstance(coverage, Mapping) or not isinstance(coverage.get("channels"), list):
        return []
    rows: list[dict[str, str]] = []
    for raw in coverage["channels"]:
        if not isinstance(raw, Mapping):
            continue
        if str(raw.get("verdict") or raw.get("status") or "").strip().lower() != "confirmed":
            continue
        evidence_refs = _strings(
            raw.get("evidence_refs")
            or raw.get("evidence_ref")
            or raw.get("evidence_id")
            or raw.get("proof_evidence_ref")
        )
        if not evidence_refs:
            continue
        category = str(
            raw.get("class")
            or raw.get("category")
            or raw.get("vulnerability_class")
            or raw.get("channel")
            or ""
        ).strip()
        url = str(raw.get("url") or raw.get("endpoint") or "").strip()
        channel_ref = str(
            raw.get("obligation_id")
            or raw.get("channel_ref")
            or raw.get("channel_id")
            or raw.get("finding_id")
            or ""
        ).strip()
        method = str(
            raw.get("http_method")
            or raw.get("request_method")
            or ""
        ).strip().upper()
        if not method:
            request_method = str(raw.get("method") or "").strip().upper()
            if request_method in {"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"}:
                method = request_method
        if not method:
            method_match = re.search(
                r":(get|post|put|delete|patch|options|head):",
                channel_ref,
                re.IGNORECASE,
            )
            if method_match:
                method = method_match.group(1).upper()
        parameter = str(raw.get("param") or raw.get("parameter") or "").strip()
        proof_type = _command_primitive_proof_type(raw)
        if not category or not url or not method or not channel_ref or not proof_type:
            continue
        if "param" not in raw and "parameter" not in raw:
            continue
        ref = _stable_ref(
            "command_primitive",
            envelope,
            task,
            node_id,
            "coverage",
            channel_ref,
            evidence_refs[0],
        )
        rows.append(
            {
                "id": ref,
                "channel_ref": channel_ref,
                "proof_lane_id": str(raw.get("proof_lane_id") or channel_ref),
                "class": category,
                "url": url,
                "method": method,
                "parameter": parameter,
                "evidence_ref": evidence_refs[0],
                "proof_type": proof_type,
            }
        )
    return rows


def _structured_refs_from_response(
    parsed: dict[str, Any],
    *,
    envelope: dict[str, Any],
    task: dict[str, Any],
) -> dict[str, Any]:
    node_id = _agent_node_id(envelope, task)
    refs: dict[str, list[str]] = {
        "hypothesis_refs": [],
        "work_order_refs": [],
        "web_existence_refs": [],
        "web_access_refs": [],
        "credential_accepted_refs": [],
        "authenticated_surface_refs": [],
        "l3_candidate_refs": [],
        "candidate_finding_refs": [],
        "poc_strategy_refs": [],
        "command_primitive_refs": [],
        "l4_control_refs": [],
        "l5_impact_refs": [],
        "checkpoint_refs": [],
        "resume_plan_refs": [],
        "failure_attribution_refs": [],
        #: The declaring part of every ref object the model wrote (id + class +
        #: target + evidence).  Kept so the id is not the only thing that
        #: survives: without it a ref-only declaration leaves the channel
        # unclassified (r19: 25 of 32 channels).
        "declared_claim_objects": [],
    }
    for key in ("hypothesis_refs", "candidate_finding_refs", "l2_refs"):
        refs["hypothesis_refs"].extend(_ref_strings(parsed.get(key)))
    for key in ("work_order_refs", "attack_work_order_refs"):
        refs["work_order_refs"].extend(_ref_strings(parsed.get(key)))
    for key in ("web_existence_refs", "web_existence"):
        refs["web_existence_refs"].extend(_ref_strings(parsed.get(key)))
    refs["web_existence_refs"].extend(
        _refs_from_object_list(
            parsed.get("web_existence") or parsed.get("web_existence_results"),
            prefix="web_existence",
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
    )
    for key in ("web_access_refs", "web_access_validations", "web_access_results"):
        refs["web_access_refs"].extend(_ref_strings(parsed.get(key)))
    for key in ("credential_accepted_refs", "credential_acceptance_refs"):
        refs["credential_accepted_refs"].extend(_ref_strings(parsed.get(key)))
    for key in ("authenticated_surface_refs", "authenticated_surface"):
        refs["authenticated_surface_refs"].extend(_ref_strings(parsed.get(key)))
    for row in (
        *_dict_tuple(parsed.get("l3_candidate_refs")),
        *_dict_tuple(parsed.get("l3_candidates")),
        *_dict_tuple(parsed.get("web_access_validations")),
        *_dict_tuple(parsed.get("web_access_results")),
    ):
        row_evidence = _strings(
            row.get("evidence_refs")
            or row.get("evidence_ref")
            or row.get("evidence_id")
        )
        if bool(row.get("credential_accepted")) and row_evidence:
            refs["credential_accepted_refs"].append(row_evidence[0])
        refs["authenticated_surface_refs"].extend(
            _ref_strings(
                row.get("authenticated_surface")
                or row.get("authenticated_surfaces")
            )
        )
    refs["web_access_refs"].extend(
        _refs_from_object_list(
            parsed.get("web_access_validations") or parsed.get("web_access_results"),
            prefix="web_access",
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
    )
    # Confirmed channel verdicts carry target-bound evidence refs; fold them
    # into the node refs so a verdict-only model response still routes the
    # run forward instead of silently dropping the validated channels.
    envelope_channels = _envelope_attack_channels(envelope)
    for verdict in _dict_tuple(parsed.get("channel_verdicts")):
        if str(verdict.get("verdict") or "").strip().lower() != "confirmed":
            continue
        evidence_refs = _strings(
            verdict.get("evidence_refs")
            or verdict.get("evidence_ref")
            or verdict.get("evidence_id")
            or verdict.get("evidence")
        )
        confirmed_ref = evidence_refs[0] if evidence_refs else ""
        if confirmed_ref:
            refs["web_existence_refs"].append(confirmed_ref)
            credential_accepted = (
                str(verdict.get("shape") or verdict.get("evidence_shape") or "").strip().lower()
                == "credential_accepted"
                or bool(verdict.get("credential_accepted"))
            )
            # Existence validation proves that a channel is reachable; it does
            # not prove that authorization, a session, sensitive data or an
            # injection primitive was exercised.  Only the access node (or an
            # explicit credential-acceptance verdict) may mint access proof.
            if node_id == "web_access_validation" or credential_accepted:
                refs["web_access_refs"].append(confirmed_ref)
            if credential_accepted:
                refs["credential_accepted_refs"].append(confirmed_ref)
            if node_id == "l3_safe_validation":
                channel_ids = {
                    str(verdict.get(key) or "").strip().lower()
                    for key in (
                        "channel_id",
                        "channel_finding_id",
                        "channel",
                        "finding_id",
                        "work_order_ref",
                    )
                    if str(verdict.get(key) or "").strip()
                }
                matching_channel = next(
                    (
                        channel
                        for channel in envelope_channels
                        if channel_ids
                        & {
                            str(channel.get("channel_id") or "").strip().lower(),
                            str(channel.get("finding_id") or "").strip().lower(),
                        }
                    ),
                    {},
                )
                proof_class = str(
                    verdict.get("class")
                    or verdict.get("category")
                    or verdict.get("vulnerability_class")
                    or matching_channel.get("category")
                    or ""
                ).strip()
                from .class_vocabulary import is_vulnerability_class

                if matching_channel and is_vulnerability_class(proof_class):
                    channel_ref = str(matching_channel.get("channel_id") or "").strip()
                    candidate_ref = _stable_ref(
                        "candidate",
                        envelope,
                        task,
                        node_id,
                        "confirmed-channel",
                        channel_ref,
                    )
                    candidate_rows = parsed.get("l3_candidates")
                    if not isinstance(candidate_rows, list):
                        candidate_rows = []
                        parsed["l3_candidates"] = candidate_rows
                    if not any(
                        isinstance(row, dict) and ref_token(row) == candidate_ref
                        for row in candidate_rows
                    ):
                        candidate_rows.append(
                            {
                                "id": candidate_ref,
                                "channel_ref": channel_ref,
                                "class": proof_class,
                                "url": str(matching_channel.get("url") or "").strip(),
                                "method": str(matching_channel.get("method") or "").strip(),
                                "parameter": str(
                                    matching_channel.get("param")
                                    or matching_channel.get("parameter")
                                    or ""
                                ).strip(),
                                "evidence_ref": confirmed_ref,
                                "summary": str(
                                    verdict.get("reason")
                                    or verdict.get("summary")
                                    or verdict.get("description")
                                    or ""
                                ).strip(),
                            }
                        )
                    refs["l3_candidate_refs"].append(candidate_ref)
                    refs["candidate_finding_refs"].append(candidate_ref)
    for key in ("l3_candidate_refs", "validation_refs"):
        values = _ref_strings(parsed.get(key))
        refs["l3_candidate_refs"].extend(values)
        refs["candidate_finding_refs"].extend(values)
    # Auto-learn validated payloads: any confirmed web access validation that
    # records the actual payload it used becomes a learned candidate so the
    # system grows with real use (admin approval persists into the baseline).
    observation_updates = parsed.get("observation_updates")
    if not isinstance(observation_updates, dict):
        # The model may emit observation_updates as a list of objects instead
        # of a mapping; treat any non-dict shape as empty so a final-response
        # parse failure cannot sink the whole worker (was AttributeError).
        observation_updates = {}
    learned_payloads: list[dict[str, Any]] = []
    for item in (
        *_dict_tuple(parsed.get("web_access_validations")),
        *_dict_tuple(parsed.get("web_access_results")),
        *_dict_tuple(parsed.get("l3_candidate_refs")),
        *_dict_tuple(parsed.get("l3_candidates")),
        *_dict_tuple(observation_updates.get("web_access_validations")),
        *_dict_tuple(observation_updates.get("validation_results")),
        *_dict_tuple(observation_updates.get("l3_candidate_refs")),
        *_dict_tuple(observation_updates.get("l3_candidates")),
    ):
        credential_candidate = bool(
            item.get("credential_accepted")
            or str(item.get("shape") or item.get("evidence_shape") or "").strip().lower()
            == "credential_accepted"
        )
        if not credential_candidate and str(item.get("verdict") or item.get("status") or "").strip().lower() != "confirmed":
            continue
        item_ref = str(
            item.get("evidence_ref")
            or item.get("evidence_id")
            or item.get("id")
            or ""
        ).strip()
        if (
            str(item.get("shape") or item.get("evidence_shape") or "").strip().lower()
            == "credential_accepted"
            or bool(item.get("credential_accepted"))
        ):
            if item_ref:
                refs["credential_accepted_refs"].append(item_ref)
            for surface in _dict_tuple(item.get("authenticated_surface")):
                surface_ref = str(surface.get("ref") or surface.get("id") or surface.get("url") or "").strip()
                if surface_ref:
                    refs["authenticated_surface_refs"].append(surface_ref)
        value = str(item.get("payload") or "").strip()
        if not value or len(value) > 2000:
            continue
        learned_payloads.append(
            {
                "payload_class": str(item.get("payload_class") or "custom").strip()[:100] or "custom",
                "value": value,
                "source": "agent_validation",
            }
        )
    refs["learned_payloads"] = tuple(learned_payloads)
    if isinstance(observation_updates, dict):
        nested_refs = {
            "web_existence_refs": ("web_existence", "web_existence_results"),
            "web_access_refs": ("web_access_validations", "web_access_results"),
            "l3_candidate_refs": (
                "l3_candidates",
                "candidates",
                "validation_results",
                "candidate_findings",
            ),
            "candidate_finding_refs": (
                "l3_candidates",
                "candidates",
                "validation_results",
                "candidate_findings",
            ),
            "command_primitive_refs": (
                "command_primitives",
                "command_primitive_proofs",
                "rce_proofs",
            ),
            "l4_control_refs": (
                "control_validations",
                "l4_controls",
                "feedback_control_proofs",
            ),
            "l5_impact_refs": (
                "impact_validations",
                "l5_impacts",
                "impact_proofs",
            ),
        }
        for ref_key, list_keys in nested_refs.items():
            prefix = {
                "web_existence_refs": "web_existence",
                "web_access_refs": "web_access",
                "l3_candidate_refs": "candidate",
                "candidate_finding_refs": "candidate",
                "command_primitive_refs": "command_primitive",
                "l4_control_refs": "l4_control",
                "l5_impact_refs": "l5_impact",
            }[ref_key]
            nested = _refs_from_object_list(
                next((observation_updates.get(key) for key in list_keys if observation_updates.get(key)), None),
                prefix=prefix,
                envelope=envelope,
                task=task,
                node_id=node_id,
            )
            refs[ref_key].extend(nested)
    # Proof identity is a contract, not a report-time guess.  Keep the full
    # declaring object for both spellings the model is allowed to use: refs may
    # be inline objects, or the model may put the same objects in the typed
    # result list and leave refs as strings.
    for proof_rows in (
        parsed.get("l3_candidates"),
        parsed.get("candidates"),
        parsed.get("validation_results"),
        parsed.get("command_primitives"),
        parsed.get("command_primitive_proofs"),
        parsed.get("rce_proofs"),
        parsed.get("control_validations"),
        parsed.get("l4_controls"),
        parsed.get("feedback_control_proofs"),
        parsed.get("impact_validations"),
        parsed.get("l5_impacts"),
        parsed.get("impact_proofs"),
        observation_updates.get("l3_candidates"),
        observation_updates.get("candidates"),
        observation_updates.get("validation_results"),
        observation_updates.get("command_primitives"),
        observation_updates.get("command_primitive_proofs"),
        observation_updates.get("rce_proofs"),
        observation_updates.get("control_validations"),
        observation_updates.get("l4_controls"),
        observation_updates.get("feedback_control_proofs"),
        observation_updates.get("impact_validations"),
        observation_updates.get("l5_impacts"),
        observation_updates.get("impact_proofs"),
    ):
        refs["declared_claim_objects"].extend(_ref_object_facts(proof_rows))
    for key in ("poc_strategy_refs", "poc_refs", "strategy_refs"):
        refs["poc_strategy_refs"].extend(_ref_strings(parsed.get(key)))
        refs["declared_claim_objects"].extend(_ref_object_facts(parsed.get(key)))
    refs["command_primitive_refs"].extend(_ref_strings(parsed.get("command_primitive_refs")))
    if node_id == "command_primitive_verification" and not refs["command_primitive_refs"]:
        coverage_rows = _command_primitive_rows_from_l3_coverage(
            parsed,
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
        refs["command_primitive_refs"].extend(row["id"] for row in coverage_rows)
        refs["declared_claim_objects"].extend(coverage_rows)
        coverage_evidence = tuple(
            dict.fromkeys(
                evidence
                for row in coverage_rows
                for evidence in _strings(row.get("evidence_ref"))
            )
        )
        if coverage_evidence:
            evidence_ids = parsed.get("evidence_ref_ids")
            if not isinstance(evidence_ids, list):
                evidence_ids = []
                parsed["evidence_ref_ids"] = evidence_ids
            evidence_ids.extend(evidence for evidence in coverage_evidence if evidence not in evidence_ids)
    refs["l4_control_refs"].extend(_ref_strings(parsed.get("l4_control_refs")))
    refs["l5_impact_refs"].extend(_ref_strings(parsed.get("l5_impact_refs")))
    for key in (
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
        "work_order_refs",
        "attack_work_order_refs",
        "l3_candidate_refs",
        "validation_refs",
        "web_existence_refs",
        "web_access_refs",
        "hypothesis_refs",
        "candidate_finding_refs",
    ):
        refs["declared_claim_objects"].extend(_ref_object_facts(parsed.get(key)))
    for key in ("checkpoint_refs", "checkpoint_ids", "checkpoint_ref_ids"):
        refs["checkpoint_refs"].extend(_ref_strings(parsed.get(key)))
    for key in ("resume_plan_refs", "resume_refs", "prepared_resume_refs"):
        refs["resume_plan_refs"].extend(_ref_strings(parsed.get(key)))
    for key in ("failure_attribution_refs", "failure_refs", "failure_ids"):
        refs["failure_attribution_refs"].extend(_ref_strings(parsed.get(key)))
    refs["hypothesis_refs"].extend(
        _refs_from_object_list(parsed.get("hypotheses"), prefix="hypothesis", envelope=envelope, task=task, node_id=node_id)
    )
    refs["work_order_refs"].extend(
        _refs_from_object_list(
            parsed.get("work_orders") or parsed.get("attack_work_orders"),
            prefix="work_order",
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
    )
    candidate_refs = _refs_from_object_list(
        parsed.get("candidates") or parsed.get("candidate_findings") or parsed.get("validation_results"),
        prefix="candidate",
        envelope=envelope,
        task=task,
        node_id=node_id,
    )
    refs["l3_candidate_refs"].extend(candidate_refs)
    refs["candidate_finding_refs"].extend(candidate_refs)
    observation_updates = parsed.get("observation_updates")
    if isinstance(observation_updates, dict):
        observation_candidate_refs = _refs_from_object_list(
            observation_updates.get("l3_candidates")
            or observation_updates.get("candidates")
            or observation_updates.get("validation_results"),
            prefix="candidate",
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
        refs["l3_candidate_refs"].extend(observation_candidate_refs)
        refs["candidate_finding_refs"].extend(observation_candidate_refs)
    refs["poc_strategy_refs"].extend(
        _refs_from_object_list(
            parsed.get("poc_strategies") or parsed.get("strategies"),
            prefix="poc_strategy",
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
    )
    refs["command_primitive_refs"].extend(
        _refs_from_object_list(
            parsed.get("command_primitives") or parsed.get("command_primitive_proofs") or parsed.get("rce_proofs"),
            prefix="command_primitive",
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
    )
    refs["l4_control_refs"].extend(
        _refs_from_object_list(
            parsed.get("control_validations") or parsed.get("l4_controls") or parsed.get("feedback_control_proofs"),
            prefix="l4_control",
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
    )
    refs["l5_impact_refs"].extend(
        _refs_from_object_list(
            parsed.get("impact_validations") or parsed.get("l5_impacts") or parsed.get("impact_proofs"),
            prefix="l5_impact",
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
    )
    refs["resume_plan_refs"].extend(
        _refs_from_object_list(
            parsed.get("resume_plans") or parsed.get("checkpoint_resume_plans"),
            prefix="resume_plan",
            envelope=envelope,
            task=task,
            node_id=node_id,
        )
    )
    for item in _dict_tuple(parsed.get("resume_plans") or parsed.get("checkpoint_resume_plans")):
        for key in ("checkpoint_ref", "checkpoint_id", "checkpoint_path", "source_checkpoint_id", "source_checkpoint_path"):
            value = str(item.get(key) or "").strip()
            if value:
                refs["checkpoint_refs"].append(value)
    failure = parsed.get("failure_attribution") if isinstance(parsed.get("failure_attribution"), dict) else {}
    if failure:
        explicit = str(failure.get("id") or failure.get("ref") or failure.get("failure_attribution_id") or "").strip()
        refs["failure_attribution_refs"].append(
            explicit
            or _stable_ref(
                "failure_attribution",
                envelope,
                task,
                node_id,
                str(failure.get("category") or ""),
                ",".join(_strings(failure.get("blockers"))),
            )
        )
    for judgement in _dict_tuple(parsed.get("evidence_judgements") or parsed.get("judgements")):
        information_source = str(judgement.get("information_source") or "").lower()
        if information_source != "observation":
            continue
        level = str(judgement.get("level") or judgement.get("evidence_level") or "").lower()
        status = str(judgement.get("status") or judgement.get("decision") or "").lower()
        ref = str(judgement.get("finding_id") or judgement.get("ref") or judgement.get("evidence_id") or "").strip()
        if (
            level in {"l3", "l3_candidate", "candidate", "vulnerability_candidate"}
            or (
                node_id == "l3_safe_validation"
                and str(judgement.get("claim_kind") or "") == "finding"
            )
        ) and status in {
            "accepted",
            "candidate",
            "supported",
            "valid",
            "completed",
            "needs_evidence",
        }:
            candidate_ref = ref or _stable_ref("candidate", envelope, task, node_id, json.dumps(judgement, sort_keys=True))
            if node_id == "l3_safe_validation":
                channel_id = str(
                    judgement.get("channel_id")
                    or judgement.get("channel_finding_id")
                    or judgement.get("channel")
                    or ""
                ).strip()
                matching_channel = next(
                    (
                        channel
                        for channel in _envelope_attack_channels(envelope)
                        if channel_id
                        and channel_id
                        in {
                            str(channel.get("channel_id") or ""),
                            str(channel.get("finding_id") or ""),
                        }
                    ),
                    {},
                )
                candidate_rows = parsed.setdefault("l3_candidates", [])
                if isinstance(candidate_rows, list) and not any(
                    isinstance(row, dict)
                    and str(row.get("id") or "") == candidate_ref
                    for row in candidate_rows
                ):
                    candidate_rows.append(
                        {
                            "id": candidate_ref,
                            "channel_ref": channel_id,
                            "class": class_alias(
                                judgement.get("class")
                                or judgement.get("vuln_class")
                                or matching_channel.get("category")
                                or judgement.get("cwe")
                                or "unknown"
                            ),
                            "url": str(
                                judgement.get("url")
                                or judgement.get("target")
                                or matching_channel.get("url")
                                or ""
                            ),
                            "method": str(
                                judgement.get("method")
                                or matching_channel.get("method")
                                or ""
                            ),
                            "parameter": str(
                                judgement.get("parameter")
                                or judgement.get("param")
                                or matching_channel.get("param")
                                or ""
                            ),
                            "evidence_ref": str(
                                judgement.get("evidence_ref")
                                or judgement.get("evidence_id")
                                or ""
                            ),
                            "summary": str(
                                judgement.get("description")
                                or judgement.get("reason")
                                or ""
                            ),
                        }
                    )
                if channel_id:
                    refs["l3_candidate_refs"].append(candidate_ref)
                    refs["candidate_finding_refs"].append(candidate_ref)
            else:
                refs["l3_candidate_refs"].append(candidate_ref)
                refs["candidate_finding_refs"].append(candidate_ref)
        if level in {"command", "command_primitive"} and ref:
            refs["command_primitive_refs"].append(ref)
        if level in {"l4", "l4_control", "feedback_control", "control"} and ref:
            refs["l4_control_refs"].append(ref)
        if level in {"l5", "l5_impact", "impact"} and ref:
            refs["l5_impact_refs"].append(ref)
    string_refs = {
        key: _dedupe_strings(values)
        for key, values in refs.items()
        # ``declared_claim_objects`` holds mappings, not strings: it is deduped
        # by the claim id it declares, just below.
        if values and key != "declared_claim_objects"
    }
    declared_objects: list[dict[str, Any]] = []
    seen_claim_ids: set[str] = set()
    for item in refs.get("declared_claim_objects") or ():
        claim_id = ref_token(item)
        if not claim_id or claim_id in seen_claim_ids:
            continue
        seen_claim_ids.add(claim_id)
        declared_objects.append(dict(item))
    if declared_objects:
        string_refs["declared_claim_objects"] = tuple(declared_objects)
    if learned_payloads:
        seen: set[tuple[str, str]] = set()
        unique: list[dict[str, Any]] = []
        for item in learned_payloads:
            key = (str(item.get("payload_class") or ""), str(item.get("value") or ""))
            if key in seen:
                continue
            seen.add(key)
            unique.append(item)
        string_refs["learned_payloads"] = tuple(unique)
    return string_refs
def _evidence_judge_feedback(judgements: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    """Normalize Evidence Judge downgrades into graph-routing feedback.

    The LLM can use slightly different wording across providers.  This helper
    keeps the runtime semantics stable: accepted proof can continue; downgrade,
    rejected or needs-evidence decisions become repair/reflection inputs.
    """

    blockers: list[str] = []
    repair_actions: list[str] = []
    decisions: list[dict[str, str]] = []
    for judgement in judgements:
        level = str(judgement.get("level") or judgement.get("evidence_level") or "").lower()
        status = str(judgement.get("status") or judgement.get("decision") or "").lower()
        information_source = str(judgement.get("information_source") or "").lower()
        ref = str(judgement.get("evidence_id") or judgement.get("ref") or judgement.get("finding_id") or "").strip()
        reason = str(judgement.get("reason") or judgement.get("summary") or "").strip()
        if not status:
            continue
        if information_source != "observation" and status in {"accepted", "supported", "valid", "completed", "verified", "proven"}:
            status = "rejected"
            reason = reason or "Only information_source=observation can be accepted as target evidence."
        decisions.append(
            {
                "level": level,
                "status": status,
                "ref": ref,
                "reason": reason[:500],
                "information_source": information_source or "unknown",
                # bind the refusal to the channel it is about, with the piece
                # the judge said was missing.  The level stays for the router.
                "channel_id": judge_decision_channel_id(judgement),
                "class": judge_decision_class(judgement),
                "missing": judge_decision_missing(judgement),
            }
        )
        if status in {"accepted", "supported", "valid", "completed", "verified", "proven"}:
            continue
        if status in {"needs_evidence", "insufficient", "missing_evidence", "candidate_only"}:
            blockers.append(_judge_blocker_for_level(level, suffix="needs_evidence"))
            repair_actions.append(_judge_repair_for_level(level))
        elif status in {"downgraded", "downgrade", "demoted"}:
            blockers.append(_judge_blocker_for_level(level, suffix="downgraded"))
            repair_actions.append(_judge_repair_for_level(level))
        elif status in {"rejected", "invalid", "unbound", "stale", "superseded"}:
            blockers.append(_judge_blocker_for_level(level, suffix=status))
            repair_actions.append("downgrade_or_discard_unbound_evidence_claim")
    blockers = list(_dedupe_strings(blockers))
    repair_actions = list(_dedupe_strings(repair_actions))
    if not blockers and not repair_actions and not decisions:
        return {}
    return {
        "decisions": decisions,
        "blockers": blockers,
        "repair_actions": repair_actions,
    }
def _judge_blocker_for_level(level: str, *, suffix: str) -> str:
    normalized = level or "evidence"
    if normalized in {"command", "command_primitive"}:
        normalized = "command_primitive"
    if normalized in {"l4", "control", "feedback_control"}:
        normalized = "l4_control"
    if normalized in {"l5", "impact"}:
        normalized = "l5_impact"
    if normalized in {"candidate", "l3", "vulnerability_candidate"}:
        normalized = "l3_candidate"
    return f"host_{normalized}_{suffix}"
def _judge_repair_for_level(level: str) -> str:
    normalized = level or "evidence"
    if normalized in {"command", "command_primitive"}:
        return "bind_command_primitive_to_callback_readback_or_session_evidence"
    if normalized in {"l4", "control", "feedback_control"}:
        return "bind_l4_control_to_feedback_or_before_after_evidence"
    if normalized in {"l5", "impact"}:
        return "bind_l5_impact_to_before_after_evidence"
    if normalized in {"candidate", "l3", "l3_candidate", "vulnerability_candidate"}:
        return "bind_l3_candidate_to_evidence_ref"
    return "bind_claim_to_target_bound_evidence_ref"
def _accepted_evidence_judgement_refs(
    judgements: tuple[dict[str, Any], ...],
    levels: tuple[str, ...],
) -> tuple[str, ...]:
    accepted_statuses = {"accepted", "supported", "valid", "completed", "verified", "proven"}
    level_set = {str(item).lower() for item in levels}
    refs: list[str] = []
    for judgement in judgements:
        level = str(judgement.get("level") or judgement.get("evidence_level") or "").lower()
        status = str(judgement.get("status") or judgement.get("decision") or "").lower()
        information_source = str(judgement.get("information_source") or "").lower()
        ref = str(judgement.get("evidence_id") or judgement.get("ref") or judgement.get("finding_id") or "").strip()
        if information_source == "observation" and level in level_set and status in accepted_statuses and ref:
            refs.append(ref)
    return _dedupe_strings(refs)
def _refs_from_object_list(
    value: Any,
    *,
    prefix: str,
    envelope: dict[str, Any],
    task: dict[str, Any],
    node_id: str,
) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    refs: list[str] = []
    for index, item in enumerate(value, start=1):
        if isinstance(item, dict):
            explicit = str(
                item.get("id")
                or item.get("ref")
                or item.get(f"{prefix}_id")
                or item.get("finding_id")
                or item.get("strategy_id")
                or item.get("work_order_id")
                or ""
            ).strip()
            label = str(
                item.get("title")
                or item.get("summary")
                or item.get("objective")
                or item.get("hypothesis")
                or item.get("rationale")
                or item.get("tool")
                or ""
            ).strip()
        else:
            explicit = ""
            label = str(item or "").strip()
        if explicit:
            refs.append(explicit)
        elif label:
            refs.append(_stable_ref(prefix, envelope, task, node_id, label, str(index)))
    return refs
def _stable_ref(prefix: str, envelope: dict[str, Any], task: dict[str, Any], node_id: str, *parts: str) -> str:
    digest = hashlib.sha256(
        json.dumps(
            [
                envelope.get("engagement_id"),
                envelope.get("run_id"),
                task.get("task_id"),
                node_id,
                prefix,
                *parts,
            ],
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:16]
    namespace = _subagent_evidence_namespace(task)
    if namespace:
        return f"{namespace}:{prefix}:{digest}"
    return f"{prefix}:{digest}"
def _agent_node_id(envelope: dict[str, Any], task: dict[str, Any]) -> str:
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    return str(envelope.get("node_id") or metadata.get("host_stage_node") or task.get("phase") or task.get("worker_kind") or "").strip()
def _dedupe_strings(values: Any) -> tuple[str, ...]:
    return dedupe_strings(_strings(values), as_tuple=True)
def _parse_final_model_content(message: dict[str, Any]) -> dict[str, Any]:
    content = _message_content(message)
    if not content:
        return {}
    for candidate in (content, _json_object_slice(content)):
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            parsed["_parsed_json"] = True
            return parsed
    return {"summary": content, "_parsed_json": False}
def _final_contract_present(parsed: dict[str, Any], worker_kind: str) -> bool:
    """Return True when the parsed model message already carries the required
    output contract for this worker kind.

    Text-protocol providers frequently emit the final JSON contract in
    message.content while ALSO listing follow-up tool_calls in the same
    response.  Executing those tools would discard the already-valid contract
    and trigger an expensive retry loop, so the harness must prefer the
    contract and finalize immediately.
    """

    if not isinstance(parsed, dict):
        return False
    checks = {
        "passive_recon": lambda p: isinstance(p.get("asset_discoveries"), list),
        "dns_ownership": lambda p: isinstance(p.get("ownership_conclusions"), list),
        "web_surface": lambda p: isinstance(p.get("web_assessment"), dict),
        "technology_waf": lambda p: isinstance(p.get("web_assessment"), dict),
        "safe_validation": lambda p: isinstance(p.get("validation_results"), list),
        "attack_correlator": lambda p: isinstance(p.get("attack_paths"), list),
        "evidence_judge": lambda p: isinstance(p.get("evidence_judgements"), list),
        "skill_distiller": lambda p: isinstance(p.get("skill_draft"), dict),
        "skill_reviewer": lambda p: isinstance(p.get("review_verdict"), dict),
        "knowledge_retriever": lambda p: isinstance(p.get("knowledge_results"), list),
    }
    checker = checks.get(str(worker_kind or ""))
    return bool(checker and checker(parsed))
_BOUNDED_STAGE1_WORKER_KINDS = frozenset(
    {
        "passive_recon",
        "dns_ownership",
        "web_surface",
        "technology_waf",
        "safe_validation",
        "attack_correlator",
        "evidence_judge",
        "knowledge_retriever",
        "skill_loader",
        "skill_distiller",
        "skill_reviewer",
    }
)
def _repair_only_claim(task_metadata: dict[str, Any]) -> bool:
    """A claim that must not execute tools: contract repair or force-final.

    Both states mean the model already has all the observations it needs and
    must only emit the output contract; executing tools would replay the
    expensive probe loop that produced the missing contract.
    """

    return bool(
        task_metadata.get("contract_repair_only")
        or task_metadata.get("tool_budget_exhausted_force_final")
    )


def _contract_repair_tools_allowed(task_metadata: dict[str, Any]) -> bool:
    """Whether a repair/final claim may still execute a bounded tool probe.

    Node-budget recovery is the only deliberate exception to force-final: it
    grants three bounded turns to replace evidence that was lost at a claim
    boundary.  A normal contract retry must not override force-final with
    ``contract_repair_allow_tools``; that combination once replayed the probe
    loop after the run had already announced a contract-only segment.
    """

    if bool(task_metadata.get("node_budget_recovery")):
        node_id = str(task_metadata.get("host_stage_node") or "")
        call_counts = (
            task_metadata.get("host_stage_node_model_call_count")
            if isinstance(task_metadata.get("host_stage_node_model_call_count"), dict)
            else {}
        )
        baseline = safe_int(
            task_metadata.get("node_budget_recovery_baseline_call_count"), default=0
        )
        current = safe_int(call_counts.get(node_id), default=0)
        if current < baseline + 3:
            return True
    if bool(task_metadata.get("tool_budget_exhausted_force_final")):
        return False
    if bool(task_metadata.get("contract_repair_allow_tools")):
        return True
    return not bool(task_metadata.get("contract_repair_only"))


def _contract_repair_tool_instruction(task_metadata: dict[str, Any]) -> str:
    """A repair turn that is impossible without one specific tool call."""

    contract_text = " ".join(
        (
            str(task_metadata.get("contract_missing") or ""),
            str(task_metadata.get("contract_retry_correction") or ""),
        )
    )
    if "stage1_prioritisation_missing" in contract_text:
        return (
            "Contract repair requires a tool action before the final response: call "
            "stage1_prioritisation now with top-level reason and items. Every item must "
            "include unit, priority, reason, and evidence_refs; validation uses tools, gate, "
            "and rationale. Do not finalize until that call succeeds."
        )
    return ""


def _bounded_stage1_turn_cap(worker_kind: str, default_cap: int) -> int:
    """Cap per-claim tool turns for stage-1/coordination worker kinds.

    These workers are cheap synthesis lanes; letting them run 16-turn probe
    segments repeatedly (up to the 120-turn total budget) is the main token
    sink observed on the lab.
    """

    if worker_kind in _BOUNDED_STAGE1_WORKER_KINDS:
        return min(default_cap, 10)
    return default_cap
def _host_stage_turn_cap(host_stage_node: str, default_cap: int) -> int:
    """Per-node turn caps for Host Stage workers.

    Coordination/synthesis nodes (channel review, hypothesis generation,
    evidence judge) should finish in a handful of turns instead of running
    long probe loops; only validation nodes need more room.

    Raised ~40% on 2026-09-14 after measuring what a claim boundary costs: the
    runner-side prompt really is "previous request + append" (four boundaries in
    `eng_probe_diff_20260914_r1` produced zero byte-mismatch reports), but the
    provider credited anywhere from 41% to 100% of the prompt at those
    boundaries while in-claim calls stayed at 92-99%.  The residual loss is
    therefore on the provider side and scales with how often a node stops and
    re-claims, so the lever we control is the number of boundaries per run.
    Caps stay well below `max_total_turns_per_task` (360), so the anti-runaway
    budget is unchanged.
    """

    caps = {
        "host_context_bootstrap": 6,
        "host_high_risk_gate": 6,
        "host_checkpoint_resume": 6,
        "web_attack_channel_review": 12,
        "l1_service_recheck": 8,
        "l2_hypothesis_generation": 12,
        "web_existence_validation": 8,
        "l3_safe_validation": 16,
        # web_access must fit: login-handling chain + per-channel deep probes
        # (sqlmap/ffuf/browser) + verdicts. 10 was exhausted by the auth chain
        # alone, leaving injection channels unprobed before the contract was
        # emitted.
        "web_access_validation": 16,
        "host_evidence_judge": 8,
        "host_repair_reflection": 8,
        "host_report_recovery": 8,
        "poc_strategy_selection": 16,
        "command_primitive_verification": 20,
        "l4_control_validation": 20,
        "l5_impact_validation": 20,
    }
    return min(default_cap, caps.get(host_stage_node, default_cap))
def _bounded_text(value: Any, limit: int) -> str:
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    suffix = " ...[truncated]"
    return text[: max(0, limit - len(suffix))].rstrip() + suffix
def _message_content(message: dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict):
                value = item.get("text") or item.get("content")
                if value:
                    parts.append(str(value))
            elif item is not None:
                parts.append(str(item))
        return "\n".join(parts).strip()
    return str(content or "").strip()
def _json_object_slice(text: str) -> str:
    first = text.find("{")
    last = text.rfind("}")
    if first >= 0 and last > first:
        return text[first : last + 1]
    return ""
def _thought_summary(message: dict[str, Any]) -> str:
    content = _message_content(message)
    if not content:
        return ""
    parsed = _parse_final_model_content(message)
    return str(parsed.get("thought_summary") or parsed.get("summary") or content[:1000])
def _chosen_action(tool_calls: tuple[dict[str, Any], ...], *, status: str) -> str:
    if tool_calls:
        return "execute_tool_calls:" + ",".join(str(call.get("tool_id") or "") for call in tool_calls[:8])
    return f"finalize_node:{status}"
def _skipped_tool_call_record(raw_call: dict[str, Any], *, reason: str) -> dict[str, Any]:
    tool_id = tool_call_function_name(raw_call).strip() or str(raw_call.get("tool_id") or "unknown_tool")
    try:
        arguments = tool_call_arguments(raw_call)
    except ValueError:
        function = raw_call.get("function") if isinstance(raw_call.get("function"), dict) else {}
        arguments = {
            "_raw_arguments_preview": str(function.get("arguments") or raw_call.get("arguments") or "")[:1200],
            "_parse_status": "invalid_or_truncated_json",
        }
    return {
        "call_id": str(raw_call.get("id") or raw_call.get("call_id") or "")[:160],
        "tool_id": tool_id[:180],
        "arguments": redact_secrets(arguments),
        "reason": reason[:800],
        "status": "skipped",
    }
def _default_next_action(status: str) -> str:
    """The step a worker's final response carries when it names none, as a code.

    The default was written as a sentence in the run's own language, which put platform words
    into a field the console renders for the operator -- and the console cannot tell them apart
    from the model's own next step.  The status is the platform's own classification, so the
    classification *is* the code; the console phrases it, and the run's own words stay where the
    worker writes them (its summary and its blocker).
    """

    if status == "completed":
        return "continue_routing_or_judge_evidence"
    if status == "waiting_user":
        return "await_operator_decision"
    if status in {"blocked", "failed", "deferred"}:
        return "repair_then_retry_task"
    return "continue_current_phase"
def _key_facts_for_output(output: ToolOutput, *, tool_id: str) -> list[dict[str, Any]]:
    facts: list[dict[str, Any]] = [
        {
            "type": "tool_status",
            "tool_id": output.tool_id or tool_id,
            "status": output.status,
            "returncode": output.returncode,
            "artifact_count": len(output.artifact_paths),
        }
    ]
    for finding in list(output.parsed_findings or ())[:4]:
        if isinstance(finding, dict):
            compact = compact_finding_for_prompt(finding)
            facts.append(
                {
                    "type": "parsed_finding_preview",
                    "finding_type": compact.get("type"),
                    **{key: value for key, value in compact.items() if key != "type"},
                }
            )
    return facts
def _failure_category_for_output(output: ToolOutput) -> str | None:
    status = str(output.status or "").lower()
    status_categories = {
        "success": None,
        "ok": None,
        "dry_run": None,
        "waiting_agent": "agent_wait",
        "repeated_failure_suppressed": "repeated_failure_suppressed",
        "repeated_read_suppressed": "repeated_read_suppressed",
        "read_budget_suppressed": "read_budget_suppressed",
        "not_implemented": "capability_not_implemented",
    }
    if status in status_categories:
        return status_categories[status]
    # The executor's status is a *fact about the call*; scanning the output text is
    # a guess about it.  Facts win: r11's three nuclei timeouts were filed as
    # ``dependency_missing`` because "not found" was scanned before "timeout", and
    # the model was then told to install a dependency instead of being told the
    # call ran past its budget.
    if status in {"timeout", "timed_out"}:
        return "timeout"
    if status == "missing_binary":
        return "dependency_missing"
    if status == "invalid_arguments":
        return "tool_misuse"
    text = f"{output.stderr}\n{output.stdout}\n{output.summary}".lower()
    rules = (
        (("external_mcp_server_offline",), "external_mcp_server_offline"),
        (("missing required argument", "invalid tool arguments"), "tool_misuse"),
        (("timeout",), "timeout"),
        (("missing", "not found"), "dependency_missing"),
        (("scope", "policy", "blocked"), "policy_blocked"),
        (("sudo: a terminal is required", "a password is required", "sudo: a password is required"), "sudo_password_required"),
        (("argument", "schema"), "tool_misuse"),
    )
    for tokens, category in rules:
        if any(token in text for token in tokens):
            return category
    return "execution_error"
def _tool_result_is_error(result: Any) -> bool:
    raw = getattr(result, "raw", None)
    if isinstance(raw, dict) and "isError" in raw:
        return bool(raw.get("isError"))
    output = getattr(result, "output", None)
    status = str(getattr(output, "status", "") or "").lower()
    # Soft terminal states are observations, not failures: blocked (policy /
    # retrieval guard / gate), skipped and waiting_user carry a reason the
    # model should act on without burning retry turns or inflating failure
    # stats. Only explicit error states count as tool failure.
    if status in {"blocked", "skipped", "waiting_user", "waiting_agent"}:
        return False
    return status not in {"success", "ok", "dry_run"}
def _tool_batch_made_progress(
    tool_records: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    envelopes: list[dict[str, Any]] | tuple[dict[str, Any], ...],
) -> bool:
    """G24: a tool batch counts as progress when a call succeeded or produced evidence."""

    if any(str(item.get("status") or "") == "completed" for item in tool_records):
        return True
    return any(bool(env.get("evidence_refs")) for env in envelopes)
def _replan_directive_message(envelope: dict[str, Any], reason: str) -> dict[str, Any]:
    """G46: system-level replan nudge after repeated failure or contradiction."""

    return {
        "role": "user",
        "content": (
            "== Re-plan required ==\n"
            f"{reason}\n"
            "Re-evaluate the plan: change the hypothesis, tool, parameters or route, or conclude honestly "
            "with repair_actions. Do not repeat the same failing sequence."
        ),
    }
def _enforce_fingerprint_cve_step(
    normalized: dict[str, Any],
    *,
    parsed: dict[str, Any],
    claimed_tool_ids: set[str],
    worker_kind: str,
    envelope: dict[str, Any],
) -> dict[str, Any]:
    """G8: fingerprints without a cve_lookup step must retry, not finish.

    When a conclusion worker produced technology/version fingerprints but never
    called cve_lookup in this claim, the node is deferred with an
    ``cve_lookup_required`` contract blocker so the next claim runs the lookup
    (or explicitly explains why no CVE applies) before completing.
    """

    del envelope
    if str(normalized.get("status") or "") != "completed":
        return normalized

    if worker_kind not in {"technology_waf", "web_surface", "safe_validation", "attack_correlator"}:
        return normalized
    technologies = parsed.get("technologies") if isinstance(parsed.get("technologies"), list) else []
    metadata = normalized.get("metadata") if isinstance(normalized.get("metadata"), dict) else {}
    fingerprint_present = bool(technologies) or bool(metadata.get("service_observations"))
    if not fingerprint_present or "cve_lookup" in claimed_tool_ids:
        return normalized
    return {
        **normalized,
        "status": "deferred",
        "summary": "Fingerprints were produced without a cve_lookup step.",
        "next_action": "run_cve_lookup_for_versions",
        "blocker": "cve_lookup_required",
        "failure_attribution": {
            **dict(normalized.get("failure_attribution") or {}),
            "category": "structured_output_invalid",
            "blockers": ("cve_lookup_required",),
        },
        "repair_actions": ("cve_lookup_required",),
    }


def _normalize_channel_verdict_schema(parsed: dict[str, Any]) -> None:
    """Accept common model spellings without weakening verdict evidence gates."""

    verdicts = parsed.get("channel_verdicts")
    if not isinstance(verdicts, list):
        return
    normalized: list[dict[str, Any]] = []
    for raw in verdicts:
        if not isinstance(raw, dict):
            normalized.append(raw)
            continue
        item = dict(raw)
        channel = str(
            item.get("channel_finding_id")
            or item.get("channel_id")
            or item.get("finding_id")
            or ""
        ).strip()
        if channel:
            item["channel_finding_id"] = channel
        verdict = str(item.get("verdict") or item.get("status") or "").strip().lower()
        if verdict in {
            "confirmed_low",
            "confirmed_informational",
            "validated",
            "supported",
        }:
            verdict = "confirmed"
        elif verdict in {"not_confirmed", "inconclusive", "needs_evidence", "unproven", "skipped"}:
            verdict = "unresolved"
        if verdict:
            item["verdict"] = verdict
        evidence_refs = _strings(
            item.get("evidence_refs")
            or item.get("evidence_ref")
            or item.get("evidence_id")
            or item.get("evidence")
        )
        if evidence_refs:
            item.setdefault("evidence_ref", evidence_refs[0])
            item["evidence_refs"] = evidence_refs
        for key in ("attempted_alternatives", "repair_actions"):
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                item[key] = [value.strip()]
        reason = str(
            item.get("reason")
            or item.get("notes")
            or item.get("note")
            or item.get("summary")
            or ""
        ).strip()
        if reason:
            item.setdefault("reason", reason)
        normalized.append(item)
    parsed["channel_verdicts"] = normalized


def _replace_evidence_aliases(
    value: Any,
    aliases: Mapping[str, str],
) -> None:
    """Replace tool-envelope ids in evidence fields with their evidence ids."""

    if not aliases:
        return
    evidence_keys = {
        "evidence",
        "evidence_id",
        "evidence_ref",
        "evidence_refs",
        "evidence_ref_ids",
        "basis_refs",
        "probe_ref",
        "evidence_envelope",
    }

    def replace(item: Any) -> Any:
        if isinstance(item, str):
            token = item.strip()
            alias_token = token
            if token.startswith("netsec://tool-result-envelope/"):
                alias_token = token.rsplit("/", 1)[-1]
            elif token.startswith("ev:"):
                alias_token = token[len("ev:"):]
            return aliases.get(token, aliases.get(alias_token, item))
        if isinstance(item, list):
            return [replace(child) for child in item]
        if isinstance(item, tuple):
            return tuple(replace(child) for child in item)
        if isinstance(item, dict):
            for key, child in item.items():
                item[key] = replace(child) if key in evidence_keys else child
                if key not in evidence_keys:
                    replace(item[key])
        return item

    replace(value)


def _drop_orphan_l3_candidate_refs(
    parsed: dict[str, Any],
    structured_refs: dict[str, Any],
) -> None:
    """Keep only candidate references backed by a structured l3 object.

    The evidence-judgement normalization may synthesize a complete candidate
    object from an accepted target-bound row. A model can also echo extra
    string-only candidate ids; those have no usable identity and must not
    outvote the complete object later in the proof-identity gate.
    """

    observation_updates = (
        parsed.get("observation_updates")
        if isinstance(parsed.get("observation_updates"), dict)
        else {}
    )
    object_ids = {
        str(row.get("id") or row.get("candidate_id") or "").strip()
        for row in (
            *_dict_tuple(parsed.get("l3_candidates")),
            *_dict_tuple(observation_updates.get("l3_candidates")),
        )
        if str(row.get("id") or row.get("candidate_id") or "").strip()
    }
    if not object_ids:
        return
    for key in ("l3_candidate_refs", "candidate_finding_refs"):
        values = _strings(structured_refs.get(key))
        structured_refs[key] = tuple(
            value for value in values if value in object_ids
        )


def _tool_requires_confirmation(result: Any) -> bool:
    decision = getattr(result, "decision", None)
    if getattr(decision, "decision", None) is Decision.REQUIRE_CONFIRMATION:
        return True
    output = getattr(result, "output", None)
    if str(getattr(output, "status", "") or "").lower() in {"needs_user_gate", "require_confirmation"}:
        return True
    raw = getattr(result, "raw", None)
    if not isinstance(raw, dict):
        return False
    structured = raw.get("structuredContent") if isinstance(raw.get("structuredContent"), dict) else {}
    nested = structured.get("nested_result") if isinstance(structured.get("nested_result"), dict) else {}
    nested_structured = nested.get("structuredContent") if isinstance(nested.get("structuredContent"), dict) else {}
    nested_decision = (
        nested_structured.get("policy_decision")
        if isinstance(nested_structured.get("policy_decision"), dict)
        else {}
    )
    return str(nested_decision.get("decision") or "") == Decision.REQUIRE_CONFIRMATION.value
def _effective_tool_call(tool_id: str, arguments: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if tool_id != "tool_call":
        return tool_id, arguments
    nested_tool_id, nested_arguments, _ = normalize_dynamic_tool_call_arguments(arguments)
    return nested_tool_id or tool_id, nested_arguments


def shell_specialized_tool_replacement(arguments: Mapping[str, Any]) -> str:
    """Return the registered tool that should replace a target-facing shell command."""

    command = str(
        arguments.get("command")
        or arguments.get("cmd")
        or arguments.get("shell_command")
        or ""
    ).lower()
    if not command:
        return ""
    if durable_mutation_signal("kali_bash_exec", dict(arguments)):
        return "http_state_change_workflow"
    replacements = (
        (r"\b(sqlmap)\b", "sqlmap_safe_probe"),
        (r"\b(nuclei)\b", "nuclei_safe_templates"),
        (r"\b(ffuf|gobuster|dirb)\b", "ffuf_content_discovery"),
        (r"\b(nikto)\b", "nikto_web_scan"),
        (r"\b(whatweb)\b", "whatweb_fingerprint"),
        (r"\b(nmap)\b", "nmap_scan"),
        (r"\b(hydra|medusa)\b", "web_login_form"),
        (r"\b(curl|wget|httpie)\b", "curl_http_probe"),
        (r"(?:^|[;&|]\s*)http\s+", "curl_http_probe"),
        (r"\brequests\.(get|post|put|patch|delete)\b", "curl_http_probe"),
    )
    for pattern, tool_id in replacements:
        if re.search(pattern, command):
            return tool_id
    return ""


def shell_uses_multipart_upload(arguments: Mapping[str, Any]) -> bool:
    """Whether one bounded shell call is the only available multipart upload path."""

    command = str(
        arguments.get("command")
        or arguments.get("cmd")
        or arguments.get("shell_command")
        or ""
    ).lower()
    if command.count("curl ") != 1:
        return False
    return any(
        marker in command
        for marker in ("-f ", "--form ", "--form=", "-t ", "--upload-file")
    )


def _tool_call_fingerprint(tool_id: str, arguments: dict[str, Any]) -> str:
    normalized_arguments = {
        str(key): value
        for key, value in arguments.items()
        if str(key).lower() not in {"reason", "comment", "operator_note"}
    }
    payload = json.dumps(
        {"tool_id": tool_id, "arguments": normalized_arguments},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
def _requested_command_preview(tool_id: str, arguments: dict[str, Any]) -> list[str]:
    """Return a redacted invocation preview without pretending it already ran."""

    command = arguments.get("command") or arguments.get("cmd") or arguments.get("shell_command")
    if isinstance(command, str) and command.strip():
        return [str(redact_secrets(command.strip()))]
    argv = arguments.get("argv")
    if isinstance(argv, (list, tuple)):
        return [str(item) for item in redact_secrets(argv)[:40]]
    preview: list[str] = [tool_id]
    for key, value in list(redact_secrets(arguments).items())[:6]:
        if key in {"reason", "comment", "operator_note"}:
            continue
        rendered = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
        preview.append(f"{key}={_bounded_text(rendered, 180)}")
    return preview
def _tool_id_lookup_candidates(requested: str) -> tuple[str, ...]:
    """Return the id forms to try when matching a model-requested tool.

    Models sometimes remember v1-era capability names (``v2_amass_passive``)
    even though the current catalog only exposes registry-backed ids. Normalize
    the request so tool_detail/tool_search resolve those legacy names instead of
    returning "not found".
    """

    lowered = str(requested or "").strip().lower()
    candidates = [lowered]
    if lowered.startswith("v2_") and len(lowered) > 3:
        candidates.append(lowered[3:])
    alias = LEGACY_TOOL_ID_ALIASES.get(lowered)
    if alias:
        candidates.append(alias)
    if lowered.startswith("legacy_") and len(lowered) > 7:
        candidates.append(lowered[7:])
    unique: list[str] = []
    for item in candidates:
        if item and item not in unique:
            unique.append(item)
    return tuple(unique)
def _reflection_directive_message(envelope: dict[str, Any], failed_calls: list[dict[str, Any]]) -> dict[str, Any]:
    failures = [
        {
            "tool_id": item.get("tool_id"),
            "attempt_count": item.get("attempt_count"),
            "failure_category": item.get("failure_category"),
            "summary": _bounded_text(item.get("summary"), 500),
            "identical_retry_was_suppressed": bool(item.get("suppressed")),
        }
        for item in failed_calls[:8]
    ]
    recovery_hints = _recovery_hints_for_failed_calls(failures)
    return {
        "role": "user",
        "content": json.dumps(
            {
                "control": "reflection_required_after_tool_failure",
                "failed_calls": failures,
                "recovery_hints": recovery_hints,
                "instruction": _localized(
                    envelope,
                    (
                        "请根据失败 Observation 调整策略。不要无变化地重复同一工具和参数；应修改参数、换用其他工具、缩小目标，或明确返回阻塞原因。"
                        "优先使用本地已注册且授权范围内的工具：被动资产发现用 subfinder_passive / amass_passive，HTTP 指纹用 httpx_probe；"
                        "不要调用第三方 OSINT 网页接口（如 crt.sh、dnsdumpster、hackertarget、securitytrails 等），它们会被策略拦截。"
                        "旧版 v2_* 工具名会自动映射到当前注册工具。下一步回复中只需给出可审计的调整摘要，不要输出隐藏推理过程。"
                    ),
                    (
                        "Reflect on the failed observations and change strategy. Do not repeat an identical tool call without a material reason; "
                        "change parameters, choose another tool, narrow the target, or return a concrete blocker. Prefer local registered tools "
                        "inside the approved scope: subfinder_passive / amass_passive for passive asset discovery and httpx_probe for HTTP "
                        "fingerprinting; third-party OSINT web APIs are blocked by scope policy. Legacy v2_* tool ids auto-resolve to current "
                        "registry tools. Report only an auditable adjustment summary, never hidden chain-of-thought."
                    ),
                ),
            },
            ensure_ascii=False,
            default=str,
        ),
    }
def _recovery_hints_for_failed_calls(failed_calls: list[dict[str, Any]]) -> list[str]:
    hints: list[str] = []
    tool_ids = {str(item.get("tool_id") or "") for item in failed_calls}
    summaries = " ".join(str(item.get("summary") or "") for item in failed_calls).lower()
    categories = {str(item.get("failure_category") or "") for item in failed_calls}

    osint_http_tools = {"curl_http_probe", "whatweb_fingerprint", "online_search"}
    if categories & {"policy_blocked", "scope_drift"} or "outside allowed scope" in summaries or "scope policy" in summaries:
        hints.append(
            "Scope policy blocked a request. Use only local registered tools on approved targets: subfinder_passive/amass_passive for "
            "subdomain discovery, httpx_probe for HTTP fingerprinting. Third-party OSINT web APIs (crt.sh, dnsdumpster, hackertarget, "
            "securitytrails, public URL lookups) are outside the approved scope and stay blocked."
        )
    if categories & {"policy_blocked", "risk_blocked", "mode_gated", "requires_human_gate"} or "risk mode" in summaries:
        hints.append(
            "A tool was blocked or gated by the current risk mode. Try a lower-risk alternative first "
            "whose live catalog capability can produce a less intrusive form of the same evidence. If the "
            "task genuinely requires a higher mode, include mode_change_request in the final response "
            "with target_mode, reason and scope_note so the operator can approve it - do not silently finish."
        )
    elif tool_ids & osint_http_tools:
        hints.append(
            "The failed HTTP/OSINT tool has local registered equivalents inside scope: httpx_probe for probing, "
            "subfinder_passive/amass_passive for passive discovery. Do not retry the same external URL set."
        )

    if any(tool_id.startswith(("v2_", "legacy_")) for tool_id in tool_ids):
        hints.append(
            "Legacy v2_*/legacy_* tool names now auto-resolve to current registry ids (for example v2_amass_passive -> amass_passive). "
            "If a tool still reports unknown, run tool_search with plain keywords (e.g. 'amass passive') and use the returned id."
        )

    if "dependency_missing" in categories or "capability_not_implemented" in categories:
        hints.append(
            "A local dependency or adapter appears missing. Verify availability (tool_detail, kali_bash_status, tool_inventory_query) and "
            "create a repair action instead of re-issuing the same tool call."
        )

    if "timeout" in categories or "timed out" in summaries:
        hints.append(
            "A tool timed out. Narrow the target set or arguments (single host/domain, fewer ports), raise the tool timeout when the schema "
            "allows it, and avoid re-issuing the same wide request."
        )

    if "tool_misuse" in categories:
        hints.append(
            "A tool call was rejected for argument/schema reasons. Run tool_detail on the tool to read its exact input schema before retrying."
        )
    if "repeated_read_suppressed" in categories:
        hints.append(
            "The runtime rejected another read of the same artifact because its content is already in the "
            "observations. Execute the registered tool now with tool_call (for example nmap_scan/subfinder_passive/"
            "amass_passive/httpx_probe) instead of re-reading metadata."
        )
    if "resource_read" in tool_ids and (
        "netsec://tool-inventory" in summaries and "unsupported" in summaries
    ):
        hints.append(
            "netsec://tool-inventory is a supported read-only resource; an unsupported "
            "status means the mode/query was not handled. Retry with mode=head and "
            "max_chars (inventory is large), or use tool_search (plain keywords such as "
            "'amass passive') for a narrower view, then call the concrete tool with tool_call."
        )
    if "read_budget_suppressed" in categories:
        hints.append(
            "The task-wide artifact read budget is exhausted; further resource_read calls are rejected. "
            "Execute a registered tool with tool_call and produce the final result from the observations you "
            "already have."
        )
    if "sudo_password_required" in categories:
        hints.append(
            "A tool wrapped in sudo needs a password but has no terminal/askpass. Configure passwordless sudo for "
            "that binary (sudo visudo NOPASSWD entry) or askpass helper, then retry; do not retry the same call."
        )
    return hints[:5]
def _reflection_outcome_for_model_action(
    pending: dict[str, Any] | None,
    *,
    tool_calls: tuple[dict[str, Any], ...],
    message: dict[str, Any],
) -> dict[str, Any]:
    if not pending:
        return {}
    previous = {
        str(item.get("fingerprint") or "")
        for item in (pending.get("failed_calls") or [])
        if isinstance(item, dict) and item.get("fingerprint")
    }
    requested: list[dict[str, str]] = []
    repeated: list[str] = []
    for raw_call in tool_calls:
        try:
            wrapper_tool_id = tool_call_function_name(raw_call).strip() or "invalid_tool_call"
            wrapper_arguments = tool_call_arguments(raw_call)
            tool_id, arguments = _effective_tool_call(wrapper_tool_id, wrapper_arguments)
        except Exception:
            tool_id = str((raw_call.get("function") or {}).get("name") or "invalid_tool_call")
            arguments = {}
        fingerprint = _tool_call_fingerprint(tool_id, arguments)
        requested.append({"tool_id": tool_id, "fingerprint": fingerprint})
        if fingerprint in previous:
            repeated.append(tool_id)
    status = "completed_without_another_tool" if not requested else ("strategy_adjusted" if not repeated else "identical_retry_requested")
    return {
        "status": status,
        "trigger_turn_index": int(pending.get("trigger_turn_index") or 0),
        "previous_failed_tool_ids": [
            str(item.get("tool_id") or "")
            for item in (pending.get("failed_calls") or [])[:8]
            if isinstance(item, dict) and item.get("tool_id")
        ],
        "next_tool_ids": [item["tool_id"] for item in requested[:8]],
        "repeated_tool_ids": repeated[:8],
        "summary": (
            "The Agent selected a materially different tool action after failed observations."
            if status == "strategy_adjusted"
            else "The Agent completed or stopped after reviewing failed observations."
            if status == "completed_without_another_tool"
            else "The Agent requested an identical failed action; runtime retry limits remain in force."
        ),
        "model_response_present": bool(message),
    }
def _resource_read_summary(resource: dict[str, Any]) -> str:
    try:
        validated = ToolResourceReadResponse.model_validate(resource)
        summary = (
            f"resource_read {validated.status}: {validated.uri}; "
            f"mode={validated.mode}; lines={validated.returned_line_start}-{validated.returned_line_end}; "
            f"truncated={validated.truncated}"
        )
        if validated.status == "unsupported":
            if str(validated.uri or "").startswith("netsec://tool-inventory"):
                summary += (
                    " netsec://tool-inventory IS a supported read-only resource. "
                    "An unsupported status here means the request mode or URI "
                    "variant was not handled (for example mode=full on a large "
                    "inventory). Retry with mode=head/jsonpath and max_chars, "
                    "or use tool_search/tool_inventory_query for a narrower view."
                )
            elif str(validated.uri or "").startswith("netsec://"):
                summary += (
                    " Supported netsec:// virtual resources: current-context, "
                    "current-session, tool-inventory, tool-registration-templates, "
                    "skills, knowledge, run-index, event/<id>, evidence/<id>, "
                    "tool-result-envelope/<id>, assets, artifacts/<relative-path>. "
                    "Retry with a supported mode (head/jsonpath) before falling "
                    "back to tool_search/tool_detail/tool_inventory_query."
                )
        elif validated.status == "not_found":
            summary += (
                " The resource does not exist or was not referenced by this "
                "engagement; run tool_search to discover the correct tool id or "
                "artifact URI before retrying."
            )
        return summary
    except Exception:
        return f"resource_read returned {resource.get('status') or 'unknown'} for {resource.get('uri') or ''}"
def _canonical_knowledge_tool_id(tool_id: str) -> str:
    return {
        "knowledge.search": "knowledge_search",
        "knowledge.get_chunk": "knowledge_get_chunk",
        "knowledge.get_section": "knowledge_get_section",
        "knowledge.graph_expand": "knowledge_graph_expand",
        "knowledge.verify_citation": "knowledge_verify_citation",
        "knowledge.get_document_metadata": "knowledge_get_document_metadata",
    }.get(tool_id, tool_id)
def _knowledge_gateway_request(
    tool_id: str,
    arguments: dict[str, Any],
    allowed_hosts: list[str] | tuple[str, ...],
) -> tuple[str, str, dict[str, Any] | None, str]:
    """Build the Knowledge Gateway HTTP request for a knowledge tool.

    Returns ``(method, path, json_payload, query_suffix)`` so every knowledge
    tool shares one dispatch path instead of repeated per-tool branches.
    """
    if tool_id == "knowledge_search":
        payload = {
            "query": str(arguments.get("query") or ""),
            "query_variants": [
                str(item)
                for item in (arguments.get("query_variants") or [])
                if str(item).strip()
            ][:4],
            "rewrite_reason": str(arguments.get("rewrite_reason") or "")[:500],
            "rewrite_mode": str(arguments.get("rewrite_mode") or "auto"),
            "from_agent": True,
            "authorized_target_terms": list(allowed_hosts)[:50],
            "max_results": max(1, min(25, int(arguments.get("max_results") or 5))),
            "source_types": [
                str(item).strip()
                for item in (arguments.get("source_types") or [])
                if str(item).strip()
            ][:6],
            "include_untrusted": bool(arguments.get("include_untrusted", True)),
            "include_expired": bool(arguments.get("include_expired", False)),
        }
        return "POST", "/knowledge:search", payload, ""
    if tool_id == "knowledge_get_chunk":
        source_id = _required_knowledge_argument(arguments, "source_id", tool_id)
        version = _required_knowledge_argument(arguments, "version", tool_id)
        chunk_id = _required_knowledge_argument(arguments, "chunk_id", tool_id)
        return (
            "GET",
            f"/knowledge/chunks/{quote(source_id, safe='')}/{quote(version, safe='')}/{quote(chunk_id, safe='')}",
            None,
            "",
        )
    if tool_id == "knowledge_get_section":
        source_id = _required_knowledge_argument(arguments, "source_id", tool_id)
        version = _required_knowledge_argument(arguments, "version", tool_id)
        parent_section_id = _required_knowledge_argument(arguments, "parent_section_id", tool_id)
        query = urlencode({"max_chars": max(1, min(200_000, int(arguments.get("max_chars") or 12000)))})
        return (
            "GET",
            f"/knowledge/sections/{quote(source_id, safe='')}/{quote(version, safe='')}/{quote(parent_section_id, safe='')}",
            None,
            f"?{query}",
        )
    if tool_id == "knowledge_graph_expand":
        payload = {
            "entity_ids": list(_strings(arguments.get("entity_ids")))[:20],
            "entity_names": list(_strings(arguments.get("entity_names")))[:20],
            "relation_types": list(_strings(arguments.get("relation_types")))[:20],
            "source_id": str(arguments.get("source_id") or "").strip() or None,
            "max_hops": max(1, min(2, int(arguments.get("max_hops") or 1))),
            "max_results": max(1, min(200, int(arguments.get("max_results") or 40))),
        }
        return "POST", "/knowledge/graph:expand", payload, ""
    if tool_id == "knowledge_verify_citation":
        payload = {
            key: _required_knowledge_argument(arguments, key, tool_id)
            for key in ("source_id", "version", "chunk_id")
        }
        for key in ("content_sha256", "text_sha256"):
            value = str(arguments.get(key) or "").strip()
            if value:
                payload[key] = value
        return "POST", "/knowledge/citations:verify", payload, ""
    if tool_id == "knowledge_get_document_metadata":
        source_id = _required_knowledge_argument(arguments, "source_id", tool_id)
        version = str(arguments.get("version") or "").strip()
        query = f"?{urlencode({'version': version})}" if version else ""
        return "GET", f"/knowledge/sources/{quote(source_id, safe='')}/metadata", None, query
    raise ValueError(f"unsupported knowledge tool {tool_id}")
def _required_knowledge_argument(arguments: dict[str, Any], name: str, tool_id: str) -> str:
    value = str(arguments.get(name) or "").strip()
    if not value:
        raise ValueError(f"{tool_id} requires {name}")
    return value


def _as_mapping(value: Any) -> dict[str, Any]:
    """JSON object from a mapping or a JSON string (tool envelopes vary)."""

    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
            except (TypeError, ValueError):
                return {}
            return parsed if isinstance(parsed, dict) else {}
    return {}


def _knowledge_tool_usage_metadata(
    tool_id: str,
    envelope_payload: dict[str, Any],
) -> dict[str, Any]:
    """Knowledge-lane usage facts for one finished knowledge tool call.

    The Agent Worker tool loop calls ``knowledge_search`` / ``knowledge_*``
    directly, so the runtime *dispatch* lane's ``agent_runtime.knowledge_retrieved``
    event never fired for it and the report's "knowledge retrieved" count stayed
    0 while the run was demonstrably reading the knowledge base (r8/r9: 1
    ``knowledge_search`` call, 0 retrieved events).  These facts travel with the
    tool-call record so the control plane can journal the retrieval where it
    actually happened.
    """

    if str(tool_id or "") not in NATIVE_KNOWLEDGE_TOOL_IDS:
        return {}
    stdout = (
        _as_mapping(envelope_payload.get("stdout"))
        or _as_mapping(envelope_payload.get("output"))
        # ToolResultEnvelope persists a compact `result_preview` rather than the
        # provider-specific stdout field. Parsing it keeps direct callers and
        # durable-envelope callers on the same source-id extraction path.
        or _as_mapping(envelope_payload.get("result_preview"))
    )
    if not stdout:
        # Some adapters hand the *result body itself* as the envelope payload
        # (`{result: {...}, information_source: ...}`).  r11 recorded 3-4 cited
        # hits per search in the tool summary while the journal event said 0,
        # because only the ``stdout.result.hits`` shape was read.
        stdout = envelope_payload
    result = _as_mapping(stdout.get("result")) or stdout
    hits = result.get("hits") if isinstance(result.get("hits"), list) else []
    if not hits and isinstance(result.get("results"), list):
        hits = result["results"]
    if not hits and isinstance(result.get("citations"), list):
        hits = result["citations"]
    if not hits and isinstance(result.get("nodes"), list):
        hits = result["nodes"]
    source_ids: list[str] = []
    for hit in hits:
        row = hit if isinstance(hit, dict) else {}
        source = row.get("source") if isinstance(row.get("source"), dict) else {}
        source_id = str(source.get("source_id") or row.get("source_id") or "").strip()
        if source_id:
            source_ids.append(source_id)
    source = result.get("source") if isinstance(result.get("source"), dict) else {}
    if str(source.get("source_id") or "").strip():
        source_ids.append(str(source.get("source_id")).strip())
    chunk = result.get("chunk") if isinstance(result.get("chunk"), dict) else {}
    if str(chunk.get("source_id") or "").strip():
        source_ids.append(str(chunk.get("source_id")).strip())
    deduped_source_ids = list(dict.fromkeys(source_ids))
    hit_count = len(hits) if hits else (1 if deduped_source_ids else 0)
    if not hit_count:
        # Last resort: the tool's own human-readable summary ("Knowledge search
        # returned 3 cited hit(s)").  A retrieval that happened must be countable
        # even when the body shape is one we do not recognise.
        match = re.search(r"returned\s+(\d+)\s+cited hit", str(envelope_payload.get("summary") or ""), re.I)
        if match:
            hit_count = int(match.group(1))
    return {
        "knowledge_tool_id": str(tool_id or ""),
        "knowledge_hit_count": hit_count,
        "knowledge_source_ids": deduped_source_ids[:20],
        "knowledge_truncated": bool(stdout.get("truncated")),
    }


def _knowledge_gateway_summary(tool_id: str, result: dict[str, Any], arguments: dict[str, Any]) -> str:
    if tool_id == "knowledge_search":
        return f"Knowledge search returned {len(result.get('hits') or [])} cited hit(s)."
    if tool_id == "knowledge_get_chunk":
        chunk = result.get("chunk") if isinstance(result.get("chunk"), dict) else {}
        return f"Knowledge chunk {chunk.get('chunk_id') or arguments.get('chunk_id')} was loaded with its citation."
    if tool_id == "knowledge_get_section":
        return f"Knowledge section {result.get('parent_section_id') or arguments.get('parent_section_id')} was reconstructed under budget."
    if tool_id == "knowledge_graph_expand":
        return f"Knowledge graph expansion returned {len(result.get('nodes') or [])} node(s) and {len(result.get('edges') or [])} relation(s)."
    if tool_id == "knowledge_verify_citation":
        return f"Knowledge citation verification status: {result.get('status') or 'unknown'}."
    if tool_id == "knowledge_get_document_metadata":
        source = result.get("source") if isinstance(result.get("source"), dict) else {}
        return f"Knowledge metadata loaded for {source.get('source_id') or arguments.get('source_id')}."
    return f"Knowledge Gateway completed {tool_id}."
def _generic_target_from_context(context: dict[str, Any]) -> str:
    for key in ("target_assets", "selected_assets", "assets"):
        assets = context.get(key)
        if isinstance(assets, list) and assets:
            first = assets[0] if isinstance(assets[0], dict) else {}
            for candidate_key in ("url", "host", "domain", "ip", "value", "name"):
                value = str(first.get(candidate_key) or "").strip()
                if value:
                    return value
    host_run = context.get("host_run") if isinstance(context.get("host_run"), dict) else {}
    target = host_run.get("handoff", {}).get("target", {}) if isinstance(host_run.get("handoff"), dict) else {}
    if isinstance(target, dict):
        for candidate_key in ("url", "host", "ip", "domain"):
            value = str(target.get(candidate_key) or "").strip()
            if value:
                return value
    return ""
def _risk_mode_from_context(context: dict[str, Any]) -> str:
    safety = context.get("safety_policy") if isinstance(context.get("safety_policy"), dict) else {}
    return str(safety.get("risk_mode") or context.get("risk_mode") or "safe_mode")
def _autonomy_mode_from_context(context: dict[str, Any]) -> str:
    guidance = context.get("guidance_policy") if isinstance(context.get("guidance_policy"), dict) else {}
    return str(guidance.get("autonomy_mode") or "bounded_exploration")
def _compact_context_plan(plan: dict[str, Any]) -> dict[str, Any]:
    if not plan:
        return {}
    tool_preflight = plan.get("tool_preflight") if isinstance(plan.get("tool_preflight"), dict) else {}
    retrieval = plan.get("retrieval_lanes") if isinstance(plan.get("retrieval_lanes"), list) else []
    return {
        "planner_strategy": plan.get("planner_strategy") or "",
        "context_fingerprint": plan.get("context_fingerprint") or "",
        "retrieval_lane_count": len(retrieval),
        "native_callable_tool_ids": list(tool_preflight.get("native_callable_tool_ids") or ())[:16],
        "missing_required_tool_ids": list(tool_preflight.get("missing_required_tool_ids") or ())[:12],
        "gated_tool_ids": list(tool_preflight.get("gated_tool_ids") or ())[:12],
    }
def _knowledge_refs(context: dict[str, Any]) -> tuple[str, ...]:
    rows: list[str] = []
    for hit in context.get("knowledge_hits") or ():
        if not isinstance(hit, dict):
            continue
        source = hit.get("source") if isinstance(hit.get("source"), dict) else {}
        value = str(source.get("source_id") or hit.get("source_id") or "").strip()
        if value:
            rows.append(value)
    return tuple(dict.fromkeys(rows))
def _skill_refs(context: dict[str, Any]) -> tuple[str, ...]:
    rows: list[str] = []
    for item in context.get("forced_skill_contents") or ():
        if not isinstance(item, dict):
            continue
        value = str(item.get("name") or "").strip()
        if value:
            rows.append(value)
    return tuple(dict.fromkeys(rows))
def _budget_from_context(context: dict[str, Any]) -> dict[str, int | str | bool]:
    model_provider = context.get("model_provider") if isinstance(context.get("model_provider"), dict) else {}
    return {
        "max_tool_calls": safe_int(model_provider.get("max_tool_calls"), default=0),
        "max_eval_rounds": MAX_EVAL_ROUNDS,
        "context_budget_tokens": safe_int(model_provider.get("max_context_tokens"), default=0),
        "output_budget_tokens": safe_int(model_provider.get("max_output_tokens"), default=0),
        "per_run_token_budget": safe_int(model_provider.get("per_run_token_budget"), default=0),
        "selected_route": str(model_provider.get("selected_route") or ""),
        "raw_artifact_policy": "deferred_resource_read",
    }
def _recorded_replay_context(
    *,
    envelope: dict[str, Any],
    task: dict[str, Any],
    role: str,
    control_plane_url: str = "",
) -> dict[str, Any]:
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    approved_tool_gates = tuple(item for item in metadata.get("approved_tool_gates", ()) if isinstance(item, dict))
    consumed_tool_gates = tuple(item for item in metadata.get("consumed_tool_gates", ()) if isinstance(item, dict))
    target = envelope.get("target")
    context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    state_refs = context_refs.get("state_refs") if isinstance(context_refs.get("state_refs"), dict) else {}
    input_evidence_refs = tuple(
        dict.fromkeys(
            str(item).strip()
            for item in (*state_refs.get("evidence_refs", ()), *metadata.get("input_evidence_refs", ()))
            if str(item).strip()
        )
    )[:24]
    return {
        "engagement_id": str(envelope.get("engagement_id") or task.get("engagement_id") or ""),
        "run_id": str(envelope.get("run_id") or task.get("host_run_id") or ""),
        "task_id": str(task.get("task_id") or ""),
        "agent_role": role,
        "worker_kind": str(task.get("worker_kind") or ""),
        "phase": str(task.get("phase") or envelope.get("node_phase") or ""),
        "node_id": str(envelope.get("node_id") or metadata.get("host_stage_node") or task.get("worker_kind") or ""),
        "node_title": str(envelope.get("node_title") or task.get("title") or ""),
        "target_asset_id": str(envelope.get("target_asset_id") or ",".join(str(item) for item in task.get("target_asset_ids") or ())),
        "target": json.dumps(target, ensure_ascii=False, default=str) if isinstance(target, (dict, list, tuple)) else str(target or ""),
        "input_evidence_ref_ids": input_evidence_refs,
        "first_input_evidence_id": input_evidence_refs[0] if input_evidence_refs else "",
        "risk_mode": str(envelope.get("risk_mode") or ""),
        "autonomy_mode": str(envelope.get("autonomy_mode") or ""),
        "pending_tool_gate_id": str(metadata.get("pending_tool_gate_id") or ""),
        "approved_tool_gate_count": len(approved_tool_gates),
        "consumed_tool_gate_count": len(consumed_tool_gates),
        "control_plane_url": control_plane_url.rstrip("/"),
    }
def _safe_float(value: Any, *, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default
def _stable_execution_id(engagement_id: str, task_id: str, fingerprint: str) -> str:
    import hashlib

    encoded = json.dumps([engagement_id, task_id, fingerprint], ensure_ascii=False, sort_keys=True).encode("utf-8")
    return f"agent-worker-exec-{hashlib.sha256(encoded).hexdigest()[:16]}"
def _synthetic_finding(*, tool_id: str, status: str, summary: str, payload: Any) -> dict[str, Any]:
    if tool_id == "resource_read" and isinstance(payload, dict):
        text = str(payload.get("text") or "").strip()
        if not text and payload.get("json_value") is not None:
            text = json.dumps(payload["json_value"], ensure_ascii=False, indent=2, default=str)
        return {
            "type": "resource_read_result",
            "status": str(payload.get("status") or status),
            "artifact_hash": str(payload.get("artifact_hash") or ""),
            "truncated": bool(payload.get("truncated")),
            "resource": {
                "uri": str(payload.get("uri") or ""),
                "mimeType": str(payload.get("mimeType") or payload.get("mime_type") or "application/json"),
                "text": text,
            },
        }
    return {
        "type": "agent_worker_synthetic_tool_result",
        "tool_id": tool_id,
        "status": status,
        "summary": summary,
        "payload_type": type(payload).__name__,
    }
def _load_dotenv_into_environment(path: str | Path) -> bool:
    env_path = Path(path)
    if not env_path.exists():
        return False
    loaded = False
    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        os.environ[key] = _unquote_dotenv(value.strip())
        loaded = True
    return loaded
def _unquote_dotenv(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        body = value[1:-1]
        return body.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
    return value
def _default_runner_id() -> str:
    safe_host = "".join(ch if ch.isalnum() or ch in {"-", "_", "."} else "-" for ch in socket.gethostname())
    return f"{safe_host}-{os.getpid()}"
def _estimate_tokens(value: Any) -> int:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    return max(1, _estimate_text_tokens(text))
def _estimate_text_tokens(text: str) -> int:
    """Estimate provider tokens with a real tokenizer when available.

    tiktoken's cl100k_base is a close approximation for OpenAI-compatible
    endpoints (DeepSeek and most domestic gateways); when it is not installed
    the fallback is CJK-aware (Chinese characters cost ~1 token each) instead
    of the old ``chars // 4`` heuristic that badly undercounted CJK text.
    """

    tokenizer = _cached_tokenizer()
    if tokenizer is not None:
        try:
            return max(1, len(tokenizer.encode(text)))
        except Exception:  # noqa: BLE001 - estimator must never fail a call.
            pass
    cjk_chars = sum(
        1
        for ch in text
        if "\u4e00" <= ch <= "\u9fff" or "\u3000" <= ch <= "\u303f" or "\uff00" <= ch <= "\uffef"
    )
    other_chars = max(0, len(text) - cjk_chars)
    return max(1, int(cjk_chars * 1.1 + other_chars / 4))
@lru_cache(maxsize=1)
def _cached_tokenizer() -> Any:
    try:
        import tiktoken  # type: ignore[import-not-found]

        return tiktoken.get_encoding("cl100k_base")
    except Exception:  # noqa: BLE001 - optional dependency.
        return None
def _estimate_llm_request_tokens(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    *,
    max_output_tokens: int,
) -> int:
    output_reserve = max(0, int(max_output_tokens or 0))
    return _estimate_llm_input_tokens(messages, tools) + output_reserve


def _estimate_llm_input_tokens(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    *,
    input_margin_tokens: int = 256,
) -> int:
    """Estimate only the tokens the provider charges as prompt input."""

    tool_text = json.dumps(tools, ensure_ascii=False, default=str)
    tool_tokens = int(
        message_token_count(({"role": "user", "content": tool_text},))
    )
    # JSON/tokenizer differences and provider-side tool serialization can add a
    # small amount not represented by the local character heuristic. The margin
    # belongs to input, while max_output_tokens belongs to the full-window check.
    margin = max(0, int(input_margin_tokens or 0))
    return message_token_count(messages) + tool_tokens + margin
def _token_budget_allows(
    *,
    used_tokens: int,
    budget_tokens: int,
    estimated_request_tokens: int,
) -> bool:
    if budget_tokens <= 0:
        return True
    return max(0, used_tokens) + max(0, estimated_request_tokens) <= budget_tokens
def _message_text(message: dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    return json.dumps(content, ensure_ascii=False, default=str) if content is not None else ""
def _compact_message_history_for_budget(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    *,
    used_tokens: int,
    budget_tokens: int,
    max_output_tokens: int,
    preamble: int = 2,
    input_only: bool = False,
) -> tuple[list[dict[str, Any]] | None, int, bool]:
    """Compress the in-claim history when the next request exceeds the budget.

    Returns ``(messages, estimate, compacted)``.  The oldest turns are pruned
    and folded into one bounded summary message; only when even the most
    aggressive compaction cannot fit the remaining budget does the caller
    defer (G2/G20: prune -> summarise -> defer, never defer first).
    """

    if budget_tokens <= 0:
        return (
            messages,
            _estimate_llm_request_tokens(messages, tools, max_output_tokens=max_output_tokens),
            False,
        )
    estimate_current = (
        _estimate_llm_input_tokens
        if input_only
        else lambda incoming_messages, incoming_tools: _estimate_llm_request_tokens(
            incoming_messages,
            incoming_tools,
            max_output_tokens=max_output_tokens,
        )
    )
    current = estimate_current(messages, tools)
    if _token_budget_allows(
        used_tokens=used_tokens,
        budget_tokens=budget_tokens,
        estimated_request_tokens=current,
    ):
        return messages, current, False
    preamble = max(0, min(preamble, len(messages)))
    available = max(0, budget_tokens - max(0, used_tokens))
    if not input_only:
        available = max(0, available - max(0, int(max_output_tokens or 0)))
    preamble_tokens = message_token_count(messages[:preamble])
    summary_reserve = 512
    body = messages[preamble:]
    # Keep half the remaining window as growth room.  A near-full retained tail
    # forces another rewrite on the next turn, which destroys the provider cache
    # prefix we just tried to preserve.
    tail_budget = max(
        1,
        (available - preamble_tokens - summary_reserve) // 2,
    )
    body_tokens = message_token_count(body)
    # LangChain owns provider-valid suffix selection.  Repeated attempts give
    # the inline domain summary room if the first tail leaves too little.
    for divisor in (1, 2, 4):
        tail = list(
            trim_message_window(
                body,
                max_tokens=max(
                    1,
                    min(tail_budget // divisor, max(1, body_tokens - 1)),
                ),
            )
        )
        kept_count = min(len(tail), len(body))
        prefix = body[:-kept_count] if kept_count else body
        summaries = _fold_chain_history(prefix)
        summary_block = (
            "== Compressed earlier turns (LangChain-trimmed window; full observations remain in envelopes) ==\n"
            + "\n".join(summaries[-12:])
            + (
                "\nUse resource_read(netsec://tool-result-envelope/<envelope_id>) to fetch any folded tool "
                "observation that is still needed for evidence."
            )
            + "\nIf this compression omitted state needed for the current plan, revise the plan explicitly."
            + "\n== End compressed history =="
        )
        compacted = [
            *messages[:preamble],
            {"role": "user", "content": summary_block},
            *tail,
        ]
        estimate = estimate_current(compacted, tools)
        if _token_budget_allows(
            used_tokens=used_tokens,
            budget_tokens=budget_tokens,
            estimated_request_tokens=estimate,
        ):
            return compacted, estimate, True
    return None, current, False


def _compact_message_history_preserving_durable_prefix(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    *,
    budget_tokens: int,
    max_output_tokens: int,
    preferred_preamble: int,
    fallback_preamble: int,
    input_only: bool = False,
) -> tuple[list[dict[str, Any]] | None, int, bool]:
    """Compact only after the durable transcript no longer fits.

    The preferred preamble is the end of the persisted transcript.  Compaction
    there preserves the provider's cached prefix and folds only this claim's
    newer turns.  The fallback is used only when even the smallest valid tail
    cannot fit beside the durable transcript.
    """

    preferred = _compact_message_history_for_budget(
        messages,
        tools,
        used_tokens=0,
        budget_tokens=budget_tokens,
        max_output_tokens=max_output_tokens,
        preamble=preferred_preamble,
        input_only=input_only,
    )
    if preferred[0] is not None:
        return preferred
    return _compact_message_history_for_budget(
        messages,
        tools,
        used_tokens=0,
        budget_tokens=budget_tokens,
        max_output_tokens=max_output_tokens,
        preamble=fallback_preamble,
        input_only=input_only,
    )
def _sanitize_tool_message_pairs(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep provider message order valid: role=tool messages must directly
    follow their assistant tool_calls message.  Any tool message that lost its
    pairing (compaction/steering edge) is demoted to a user text message, and
    redundant top-level name/arguments fields are stripped from tool_calls so
    providers never see a malformed assistant record."""
    cleaned: list[dict[str, Any]] = []
    active_tool_ids: set[str] = set()
    for message in messages:
        if not isinstance(message, dict):
            continue
        role = str(message.get("role") or "")
        if role == "tool":
            tool_call_id = str(message.get("tool_call_id") or "")
            if tool_call_id and tool_call_id in active_tool_ids:
                cleaned.append(message)
                active_tool_ids.discard(tool_call_id)
                continue
            cleaned.append(
                {
                    "role": "user",
                    "content": f"Tool result (unpaired): {_message_text(message)[:1200]}",
                }
            )
            continue
        if role == "assistant":
            tool_calls = message.get("tool_calls") or ()
            normalized_calls: list[dict[str, Any]] = []
            active_tool_ids = set()
            for call in tool_calls:
                if not isinstance(call, dict):
                    continue
                normalized = {
                    key: value
                    for key, value in call.items()
                    if key not in {"name", "arguments"} or value not in ("", None)
                }
                normalized_calls.append(normalized)
                function = normalized.get("function")
                if isinstance(function, dict):
                    normalized["function"] = {
                        **function,
                        "arguments": _bounded_tool_arguments(function.get("arguments")),
                    }
                call_id = str(normalized.get("id") or "")
                if call_id:
                    active_tool_ids.add(call_id)
            if normalized_calls:
                cleaned.append({**message, "tool_calls": normalized_calls})
            else:
                cleaned.append({key: value for key, value in message.items() if key != "tool_calls"})
            continue
        cleaned.append(message)
        if role != "tool":
            active_tool_ids = set()
    return cleaned
def _fold_chain_history(messages: list[dict[str, Any]]) -> list[str]:
    """Fold older turns into one-line chain summaries with retrieval backlinks.

    G17: instead of dumping raw tool JSON into the compressed block, each tool
    message collapses to ``tool <id> <status> <summary>; envelope=<id>`` so the
    model can fetch the full observation with resource_read when it matters.
    Assistant messages collapse to their first 300 characters; empty messages
    are dropped entirely.
    """

    summaries: list[str] = []
    for message in messages:
        role = str(message.get("role") or "")
        text = _message_text(message).strip()
        if role == "tool":
            folded = _fold_tool_message(text)
            if folded:
                summaries.append(folded)
            continue
        if not text:
            continue
        label = "assistant"
        summaries.append(f"{label}: {_chain_clip(text, 300)}")
    return summaries
def _fold_tool_message(text: str) -> str:
    payload = _try_json_object(text)
    if not isinstance(payload, dict):
        return f"tool: {_chain_clip(text, 300)}"
    tool_id = str(payload.get("tool_id") or "")
    status = str(payload.get("status") or "")
    summary = str(payload.get("summary") or "")
    envelope_id = str(payload.get("envelope_id") or "")
    line = f"tool {tool_id} {status}: {_chain_clip(summary, 220)}"
    if envelope_id:
        line += f" | resource_read(netsec://tool-result-envelope/{envelope_id})"
    return line
def _chain_clip(text: Any, limit: int) -> str:
    clean = " ".join(str(text or "").split())
    if len(clean) <= limit:
        return clean
    return clean[: max(0, limit - 12)].rstrip() + " ...[folded]"
def _try_json_object(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None
def _apply_replay_modifications(
    arguments: dict[str, Any],
    modifications: list[dict[str, Any]],
) -> dict[str, Any]:
    """Apply field-level request modifications for the replay workflow (G41)."""

    modified = dict(arguments)
    for modification in modifications:
        if not isinstance(modification, dict):
            continue
        field = str(modification.get("field") or "")
        value = modification.get("value")
        if field == "method":
            modified["method"] = str(value or "")
        elif field == "url":
            modified["url"] = str(value or "")
        elif field == "body":
            modified["body"] = str(value or "")
        elif field == "body_type":
            modified["body_type"] = str(value or "")
        elif field.startswith("header:"):
            headers = dict(modified.get("headers") or {})
            header_name = field.split(":", 1)[1]
            if value is None or str(value) == "":
                headers.pop(header_name, None)
            else:
                headers[header_name] = str(value)
            modified["headers"] = headers
        elif field.startswith("query:"):
            query_params = dict(modified.get("query_params") or {})
            query_name = field.split(":", 1)[1]
            if value is None or str(value) == "":
                query_params.pop(query_name, None)
            else:
                query_params[query_name] = [str(value)]
            modified["query_params"] = query_params
    return modified
def _replay_workflow_snapshot(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "url": str(payload.get("url") or ""),
        "method": str(payload.get("method") or ""),
        "status": payload.get("response_status"),
        "length": payload.get("response_length"),
        "headers": dict(payload.get("response_headers") or {}),
        "body": str(payload.get("response_preview") or ""),
        "assertions": dict(payload.get("assertion_results") or {}),
    }
def _remaining_tool_call_budget(*, used_calls: int, max_calls: int) -> int:
    if max_calls <= 0:
        return 2**31 - 1
    return max(0, max_calls - max(0, used_calls))
def _tool_schema_fingerprint(tools: list[dict[str, Any]] | tuple[dict[str, Any], ...]) -> str:
    """Deterministic fingerprint of the tool schemas sent to the model (G19)."""

    rows = []
    for tool in tools or ():
        function = tool.get("function") if isinstance(tool.get("function"), dict) else {}
        rows.append(
            (
                str(function.get("name") or tool.get("name") or ""),
                str(function.get("parameters") or tool.get("parameters") or ""),
            )
        )
    payload = json.dumps(rows, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
def _tool_catalog_schema_fingerprint(envelope: dict[str, Any]) -> str:
    """Fingerprint of the catalog carried inside an execution envelope (G19)."""

    catalog = envelope.get("tool_catalog") if isinstance(envelope.get("tool_catalog"), dict) else {}
    rows: list[tuple[str, str, bool, str]] = []
    for key in ("bootstrap_tools", "callable_tools", "gated_tools", "unavailable_tools", "external_mcp_tools"):
        for item in tuple(catalog.get(key) or ()):
            if not isinstance(item, dict):
                continue
            rows.append(
                (
                    str(item.get("tool_id") or ""),
                    str(item.get("availability") or ""),
                    bool(item.get("callable", False)),
                    str(item.get("input_schema") or ""),
                )
            )
    payload = json.dumps(rows, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
def _usage_total_tokens(usage: dict[str, int]) -> int:
    if "total_tokens" in usage:
        return max(0, int(usage.get("total_tokens") or 0))
    return max(0, int(usage.get("prompt_tokens") or 0)) + max(
        0,
        int(usage.get("completion_tokens") or 0),
    )


def _usage_uncached_tokens(usage: dict[str, int]) -> int:
    """The part of one model call a prompt cache cannot discount.

    Same rule as the durable ledger and the engagement metrics
    (``prompt_cache_miss + completion``), so a Worker deciding "is the
    engagement's budget spent" adds up the same number the gate that paused the
    pool did.  A provider that reports no cache accounting contributes its whole
    call, which is the conservative reading.
    """

    uncached_prompt = max(0, int(usage.get("uncached_prompt_tokens") or 0)) or max(
        0, int(usage.get("prompt_cache_miss_tokens") or 0)
    )
    completion = max(0, int(usage.get("completion_tokens") or 0)) or max(
        0, int(usage.get("completion") or 0)
    )
    return uncached_prompt + completion


def _engagement_uncached_remaining_from_envelope(envelope: dict[str, Any]) -> int | None:
    """The engagement's unspent uncached-token budget, as published with this claim.

    ``None`` means the platform published no number -- either no cap is armed or
    the usage ledger could not be read when the claim was built.  It is
    deliberately not zero: a missing reading must never stop a run the operator
    never capped, which is a different fact from "the budget is spent".
    """

    budget = envelope.get("budget") if isinstance(envelope.get("budget"), dict) else {}
    raw = budget.get("engagement_uncached_remaining")
    if raw is None:
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None
def _looks_like_local_artifact(uri: str) -> bool:
    parsed = urlparse(uri)
    return not parsed.scheme or (len(parsed.scheme) == 1 and ":" in uri[:3])
def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}
def _dict_tuple(value: Any) -> tuple[dict[str, Any], ...]:
    if isinstance(value, dict):
        return (dict(value),)
    if isinstance(value, (list, tuple)):
        return tuple(dict(item) for item in value if isinstance(item, dict))
    return ()


#: The fields a judgement row may use to name the class it judged.  ``channel_type``
#: is deliberately absent: it names the *surface*, not the class (C1's lesson).
_JUDGEMENT_CLASS_KEYS: tuple[str, ...] = ("class", "category", "vulnerability_class")
#: ...and the fields that name the row, for a correction the model can act on.
_JUDGEMENT_LABEL_KEYS: tuple[str, ...] = (
    "channel_id",
    "channel",
    "claim_id",
    "work_order_id",
    "finding_id",
    "evidence_id",
    "evidence_ref",
    "evidence",
)


def _judgement_row_class(row: Mapping[str, Any]) -> str:
    for key in _JUDGEMENT_CLASS_KEYS:
        value = str(row.get(key) or "").strip()
        if value and value.lower() not in {"unclassified", "unknown", "n/a"}:
            return value
    return ""


def _row_text(row: Mapping[str, Any], keys: Sequence[str]) -> str:
    """The first non-empty, non-placeholder value among ``keys``."""

    for key in keys:
        value = str(row.get(key) or "").strip()
        if value and value.lower() not in {"unknown", "n/a", "none", "null"}:
            return value
    return ""


def _row_severity_stated(row: Mapping[str, Any]) -> bool:
    """Whether an accepted row says how bad the finding is, and on what basis.

    ``severity: high`` on its own is a label; the report needs the reason too, which is
    why the retry asks for a CVSS vector/score or a one-line basis alongside it.
    """

    severity = _row_text(row, ("severity", "risk_level", "cvss_severity"))
    if not severity:
        return False
    basis = _row_text(row, ("severity_basis", "cvss", "cvss_vector", "cvss_score", "impact"))
    return bool(basis)


_JUDGEMENT_ACCEPT_WORDS = frozenset(
    {"accepted", "confirmed", "validated", "verified", "accepted_with_evidence"}
)


def _judgement_row_accepts(row: Mapping[str, Any]) -> bool:
    """True when the row claims a vulnerability is proven (status/verdict)."""

    for key in ("status", "verdict", "decision", "judgement_status"):
        value = str(row.get(key) or "").strip().lower()
        if not value:
            continue
        if value in _JUDGEMENT_ACCEPT_WORDS:
            return True
        if value.startswith(("accept", "confirm", "validat", "verif")):
            return True
        return False
    return False


def _judgement_row_shape(row: Mapping[str, Any]) -> str:
    """The evidence shape a judgement row declares ("" when it declares none).

    Only the explicit field counts here.  The ledger also infers a shape from
    structured facts (``canary_id`` / ``counter_identity`` / ``diff`` / readback)
    for historical rows; on the *contract* lane the model is being asked to say
    which shape carries its verdict, so an undeclared shape is the gap.
    """

    for key in ("evidence_shape", "evidence_kind", "shape", "proof_type"):
        value = str(row.get(key) or "").strip()
        if value:
            return value
    return ""


def _judgement_row_label(row: Mapping[str, Any], *, index: int = 0) -> str:
    for key in _JUDGEMENT_LABEL_KEYS:
        value = row.get(key)
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ""
        text = str(value or "").strip()
        if text:
            return text
    return f"row {index + 1}"


def _ref_strings(value: Any) -> tuple[str, ...]:
    """Ref ids from a producer list, resolving an object to the id it names.

    ``_strings`` stringifies a mapping, so a producer that wrote refs as objects
    (``l3_candidate_refs: [{"id": "l3c_x", "type": "sql_injection"}]``) landed a
    *channel id that is a Python dict repr* in the event stream.  Measured r19
    (2026-09-16): 25 of 32 registered channels had such ids, nothing could match
    them to a declared class, and the run reported ``channel_without_class
    27/32``, ``hash_claim_id hashed=98`` and nine report rows resolved by
    proof-ref naming.  A ref that cannot be named is dropped instead of
    invented.
    """

    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    if isinstance(value, Mapping):
        token = ref_token(value)
        return (token,) if token else ()
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            token = ref_token(item)
            if token:
                out.append(token)
        return tuple(out)
    return ()


#: Keys worth keeping from a ref *object*: the id it names, the class it
# declared, the target it is about and the evidence it cites.  r19 wrote its
#: declared facts only inside the ref objects ("l3_candidate_refs":
#: ["{'id': 'l3c_x', 'type': 'sql_injection', ...}"]) and no ``l3_candidates``
#: list at all, so taking the id alone would still leave the channel
#: unclassified -- the facts have to survive the ref.
_REF_OBJECT_FACT_KEYS: tuple[str, ...] = (
    "id",
    "ref",
    "claim_id",
    "channel_id",
    "channel",
    "finding_id",
    "channel_finding_id",
    "work_order_id",
    "channel_ref",
    "candidate_ref",
    "candidate_id",
    "strategy_id",
    "hypothesis_id",
    "type",
    "category",
    "class",
    "cwe",
    "vulnerability_type",
    "candidate_type",
    "url",
    "target",
    "endpoint",
    "parameter",
    "param",
    "location",
    "method",
    "proof_type",
    "proof_lane_id",
    "evidence",
    "evidence_ref",
    "evidence_refs",
    "evidence_id",
    "name",
    "title",
    "summary",
    "note",
)


def _ref_object_facts(value: Any) -> list[dict[str, Any]]:
    """The declaring parts of every ref object in one producer list."""

    items = value if isinstance(value, (list, tuple, set)) else (value,)
    facts: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        row = {
            key: item[key]
            for key in _REF_OBJECT_FACT_KEYS
            if key in item and item[key] is not None
        }
        if row and ref_token(item):
            facts.append(row)
    return facts


def _strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, (list, tuple, set)):
        return tuple(str(item) for item in value if str(item))
    return ()
