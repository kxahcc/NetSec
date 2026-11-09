from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import socket
import traceback
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence, Set as AbstractSet
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError
from urllib.parse import quote, urljoin, urlparse

from tenacity import Retrying, retry_if_exception, stop_after_attempt

from agent.core.common import safe_int

from .gate_policy import BudgetPolicy
from agent.core.config import apply_runtime_environment, load_app_config
from agent.core.models import LLMConfig, ToolOutput
from agent.core.prompt_guard import guard_tool_message
from agent.core.redaction import redact_secrets
from agent.core.run_state import ToolObservation
from agent.core.tool_call import (
    internal_tool_id_from_function_name,
    normalize_dynamic_tool_call_arguments,
    provider_tool_function_name,
    tool_call_arguments,
    tool_call_function_name,
)
from agent.core.tool_registry import ToolRegistry
from agent.llm.base import LLMProvider, LLMResult, LLMStreamChunk, llm_result_from_stream_chunks, usage_from_result
from agent.llm.factory import build_provider
from agent.llm.fallback import FallbackLLMProvider, LLMRoute, llm_route_metadata
from agent.llm.recorded import RecordedReplayProvider
from agent.integrations.mcp import (
    BOOTSTRAP_TOOL_IDS,
    NATIVE_KNOWLEDGE_TOOL_IDS,
    call_registered_tool,
    native_tool_runtime_model_tools,
)
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore
from netsec_agent_framework.tool_gateway import (
    PolicyViolationTracker,
    ToolRuntimeCallableGateway,
    durable_mutation_signal,
)
from netsec_agent_framework.host_target_loop import open_obligation_ids
from netsec_agent_framework.sdk_tool_execution import execute_call_batch_with_tool_node

from .agent_interrupts import (
    agent_task_interrupt_pending,
    agent_task_interrupt_requested,
    clear_agent_task_interrupt,
)
from .evidence_replay import (
    artifact_index_from_envelopes,
    artifact_index_from_records,
    evidence_ids_read,
    evidence_records_from_envelope,
    merge_replay_reports,
    read_uris_from_tool_records,
    verify_judgements,
    verify_verdicts,
)
from .judgement_self_review import apply_self_review_gate, merge_self_review_reports
from .degradation import degradation_strategy_for
from .provider_capabilities import probe_provider_capabilities
from .tool_capabilities import (
    RESIDENT_TOOL_CAP,
    build_agent_tool_catalog,
    stable_tool_catalog_enabled,
)
from .worker_pool_runner import StopRequestedCancellation, UrlLibJsonHttpClient
from .host_target_worker import (
    complete_host_target_session,
    host_target_loop_paths,
    run_host_target_session,
)
from .runner_tool_mixins import _Stage1PrioritisationToolMixin, _TestIdentityToolMixin, _AgentGraphToolMixin, _InteractionToolMixin, _AttackChainToolMixin, _KnowledgeToolMixin, _ToolInspectionMixin, _OnlineSearchMixin, _WebTrafficToolMixin, _BrowserSessionToolMixin, _PocToolMixin, _CanaryToolMixin, _RunHistoryToolMixin, _CveToolMixin, _GovernanceToolMixin, _SpaSnapshotToolMixin, _ZapToolMixin, _ApiContractToolMixin, _SelfBuiltToolMixin, _ExternalMcpToolMixin
from .agent_task_contract import (
    TARGET_PHASE_MODEL_CALLS_KEY,
    TARGET_PHASE_UNCACHED_TOKENS_KEY,
    phase_usage_key,
    phase_usage_totals,
    target_task_phase,
    uses_target_task_contract,
)
from .runner_helpers import (
    AGENT_GRAPH_TOOL_IDS,
    API_CONTRACT_TOOL_IDS,
    ATTACK_CHAIN_TOOL_IDS,
    BROWSER_SESSION_TOOL_IDS,
    CANARY_TOOL_IDS,
    CVE_TOOL_IDS,
    HISTORY_TOOL_IDS,
    GOVERNANCE_TOOL_IDS,
    INTERACTION_TOOL_IDS,
    MAX_ARTIFACT_READS,
    MAX_CONTRACT_AUTO_RETRIES,
    MAX_RESOURCE_READS_PER_TASK,
    POC_TOOL_IDS,
    ROUTE_HEALTH_REGISTRY,
    SELF_BUILT_TOOL_IDS,
    SPA_SNAPSHOT_TOOL_IDS,
    WEB_TRAFFIC_TOOL_IDS,
    ZAP_TOOL_IDS,
    _BOUNDED_STAGE1_WORKER_KINDS,
    _MODEL_CALL_HEARTBEAT_INTERVAL_SECONDS,
    _PARALLEL_TOOL_MAX_WORKERS,
    _REPLAN_FAILED_TURNS_THRESHOLD,
    _STAGE1_OBSERVATION_WORKERS,
    _STALL_PROGRESS_THRESHOLD,
    _agent_inbox_messages_from_task,
    _apply_subagent_token_budget,
    _autonomy_mode_from_context,
    _bound_turn_messages,
    _bound_user_message,
    _bounded_assistant_message,
    _bounded_model_tool_call,
    _bounded_stage1_turn_cap,
    _bounded_text,
    _budget_from_context,
    _build_envelope_for_result,
    _canonical_knowledge_tool_id,
    _knowledge_tool_usage_metadata,
    _chosen_action,
    _classify_model_call_failure,
    _compact_context_plan,
    _compact_message_history_preserving_durable_prefix,
    _contract_repair_tool_instruction,
    _contract_repair_tools_allowed,
    _model_facing_tool_result,
    _default_runner_id,
    _direct_model_tools,
    _enforce_stage1_prioritisation_step,
    _direct_tool_names,
    _dry_run_tool_call,
    _effective_tool_call,
    shell_specialized_tool_replacement,
    shell_uses_multipart_upload,
    _enforce_fingerprint_cve_step,
    _estimate_llm_input_tokens,
    _estimate_llm_request_tokens,
    _estimate_tokens,
    _failure_category_for_output,
    _final_contract_present,
    _generic_target_from_context,
    _host_stage_turn_cap,
    _initial_messages_parts_with_trim,
    _key_facts_for_output,
    _knowledge_refs,
    _llm_stream_chunk_display_text,
    _load_dotenv_into_environment,
    _local_worker_artifact_run_id,
    _localized,
    _model_cache_status,
    _normalize_final_agent_response,
    _normalize_model_deferred_status,
    _parallel_tool_batch_eligible,
    _parse_final_model_content,
    _prompt_prefix_diagnostics,
    prompt_segment_names,
    _provider_from_status,
    _recorded_replay_context,
    _reflection_directive_message,
    _reflection_outcome_for_model_action,
    _remaining_tool_call_budget,
    _repair_only_claim,
    _replan_directive_message,
    _requested_command_preview,
    _resource_read_summary,
    _risk_mode_from_context,
    _run_agent_budget_blocker,
    is_persistent_run_agent,
    accumulate_run_agent_usage,
    _run_agent_node_model_hint,
    _safe_float,
    _safe_worker_error_message,
    _sanitize_tool_message_pairs,
    _scope_from_envelope,
    _skill_refs,
    _skipped_tool_call_record,
    _stable_execution_id,
    _strings,
    _subagent_budget,
    _subagent_budget_explicit,
    _synthetic_finding,
    _text_protocol_tool_calls,
    _thought_summary,
    _tool_batch_made_progress,
    _tool_call_fingerprint,
    _tool_requires_confirmation,
    _tool_result_is_error,
    _tool_schema_fingerprint,
    _usage_total_tokens,
    _usage_uncached_tokens,
    _engagement_uncached_remaining_from_envelope,
    _use_text_tool_protocol,
    _worker_error_is_retryable,
    _worker_failure_recovery,
)
from .runner_helpers import (  # noqa: F401  (re-exported for other modules/tests)
    _agent_graph_current_agent_id,
    _build_parent_context,
    _channel_verdict_minimum_effort_problems,
    _envelope_attack_channels,
    _estimate_text_tokens,
    _fold_chain_history,
    _fold_tool_message,
    _initial_messages,
    _node_output_contract,
    _proof_channel_module_key,
    _stable_ref,
    _structured_refs_from_response,
    _subagent_evidence_namespace,
    _token_budget_allows,
    _tool_catalog_schema_fingerprint,
    _tool_id_lookup_candidates,
    _uncovered_attack_channels,
)
from .objective_scope import ObjectiveScope


class JsonHttpClient(Protocol):
    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        ...

    def get_json(self, path: str) -> dict[str, Any]:
        ...



@dataclass
class _TaskExecutionTrace:
    stage: str = "task_claimed"
    execution_id: str = ""
    turn_index: int = 0
    provider: str = ""
    model: str = ""
    route: str = ""


class _AgentTaskToolCancellation:
    """Adapt the in-process task interrupt to the native executor contract."""

    def __init__(self, *, engagement_id: str, task_id: str) -> None:
        self.engagement_id = engagement_id
        self.task_id = task_id

    def _reading(self) -> tuple[bool, str]:
        return agent_task_interrupt_pending(self.engagement_id, self.task_id)

    @property
    def cancelled(self) -> bool:
        return self._reading()[0]

    @property
    def reason(self) -> str:
        return self._reading()[1]


class _AgentWorkerStreamInterrupted(Exception):
    """Model streaming was aborted by daemon shutdown or operator pause."""

    def __init__(self, *, pause: bool = False, reason: str = "") -> None:
        self.pause = pause
        self.reason = reason or ("operator_pause" if pause else "worker_stop")
        super().__init__(f"Agent worker model stream interrupted ({self.reason})")


#: Interrupt reasons the daemon sends when the engagement budget gate stops a claim, mapped
#: to the failure category the operator reads.  Both dimensions that mean "money" share the
#: token category; the tool dimension gets its own because raising a token budget would not
#: move it.  ``AgentWorkerDaemon._budget_interrupt_reason`` produces these strings, and a
#: guard test reads both sides so a rename cannot silently turn a budget stop into an
#: unclassified interrupt.
_ENGAGEMENT_BUDGET_INTERRUPT_CATEGORIES: dict[str, str] = {
    "engagement_uncached_budget_exhausted": "token_budget_exhausted",
    "engagement_cost_budget_exhausted": "token_budget_exhausted",
    "engagement_tool_budget_exhausted": "tool_budget_exhausted",
}

_TERMINAL_TASK_REJECTION_MARKERS = (
    "task_cancelled",
    "host_run_cancelled",
    "task_completed",
    "task_failed",
)
_HOST_RUN_CANCELLED_MARKER = "host_run_cancelled"


def engagement_budget_interrupt(reason: str) -> tuple[str, str] | None:
    """``(blocker, failure category)`` when a budget gate stopped this claim, else ``None``."""

    category = _ENGAGEMENT_BUDGET_INTERRUPT_CATEGORIES.get(str(reason or ""))
    if category is None:
        return None
    return str(reason), category


def _task_wall_clock_exceeded(*, config: AgentWorkerRunnerConfig, claim_started_at: float) -> bool:
    return time.monotonic() - claim_started_at > config.max_task_wall_clock_seconds


def _settlement_token_reserve(token_budget: int, *, explicit_subagent: bool = False) -> int:
    """Keep a bounded final-response allowance outside the proof budget.

    A task that spends its last token on a tool call cannot emit the structured
    result the parent needs.  Reserve a small tail for one no-tool finalization
    turn; the reserve is capped so a large run does not keep a second full proof
    phase alive.
    """

    if token_budget <= 0:
        return 0
    ratio = 0.15 if explicit_subagent else 0.10
    return min(
        64_000,
        max(512, int(token_budget * ratio)),
        max(1, token_budget // 3),
    )


_BUDGET_FINALIZATION_METADATA_KEYS = frozenset(
    {
        "token_budget_finalization_started",
        "token_budget_reserve_tokens",
        "engagement_uncached_reserve_tokens",
        "budget_finalization_reason",
        "budget_finalization_per_run_token_budget",
        "budget_finalization_engagement_uncached_remaining",
        "budget_finalization_reopened_at",
        "budget_finalization_reopen_reason",
    }
)


def _budget_finalization_reopen_reason(
    metadata: Mapping[str, Any],
    *,
    token_budget: int,
    engagement_uncached_remaining: int | None,
) -> str:
    """Return why an operator budget increase may reopen proof work.

    Settlement is sticky across claims so a failed final contract cannot turn
    back into a new probe loop.  It is not permanent: when the operator raises
    the exact budget that forced settlement, the next claim must resume the
    same task.  Older records without a budget basis stay settled (fail safe).
    """

    if not bool(metadata.get("token_budget_finalization_started")):
        return ""
    previous_token_budget = safe_int(
        metadata.get("budget_finalization_per_run_token_budget"),
        default=-1,
    )
    if previous_token_budget >= 0 and token_budget > previous_token_budget:
        return "per_run_token_budget_increased"
    previous_engagement_remaining = safe_int(
        metadata.get("budget_finalization_engagement_uncached_remaining"),
        default=-1,
    )
    if (
        engagement_uncached_remaining is not None
        and previous_engagement_remaining >= 0
        and engagement_uncached_remaining > previous_engagement_remaining
    ):
        return "engagement_uncached_budget_increased"
    return ""


def _budget_finalization_message() -> dict[str, Any]:
    return {
        "role": "user",
        "content": (
            "== Budget settlement ==\n"
            "The proof budget has reached its reserved tail. Do not call tools or start "
            "another experiment. Return the complete final structured result now from the "
            "evidence already read. If this is a subagent, call agent_finish with a concrete "
            "result_summary and evidence_refs; otherwise return the node output contract with "
            "status, summary, next_action and repair_actions as required."
        ),
    }


def _budget_finalization_tools(
    tools: list[dict[str, Any]],
    *,
    explicit_subagent: bool,
) -> list[dict[str, Any]]:
    """Keep only the lifecycle tool a subagent needs to submit its result."""

    if not explicit_subagent:
        return []
    return [
        tool
        for tool in tools
        if str((tool.get("function") or {}).get("name") or "") == "agent_finish"
    ]


def _dedupe_model_tools(tools: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Deduplicate function-calling schemas by name before a model call.

    Built-in harness tools are intentionally ordered first and therefore win
    over catalog/registry rows that shadow them. The returned duplicate list is
    for warning/telemetry, not execution.
    """

    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    duplicates: list[str] = []
    for tool in tools:
        name = str((tool.get("function") or {}).get("name") or "").strip()
        if not name:
            continue
        if name in seen:
            duplicates.append(name)
            continue
        seen.add(name)
        deduped.append(tool)
    return deduped, sorted(set(duplicates))








def _apply_subagent_budget_to_config(
    config: AgentWorkerRunnerConfig,
    task: dict[str, Any],
) -> AgentWorkerRunnerConfig:
    """Materialize an explicit subagent budget as per-claim execution caps.

    The returned config carries the *minimum* of the inherited role defaults
    and the profile caps, so a subagent can never exceed its own budget even
    when the role profile is more generous.
    """
    budget = _subagent_budget(task)
    policy = BudgetPolicy.from_mapping(budget)
    if not any((policy.max_turns, policy.max_total_turns, policy.max_tokens, policy.max_wall_seconds, policy.max_tool_wall_clock_seconds, policy.ttl_seconds)):
        return config
    effective_wall_clock = config.max_task_wall_clock_seconds
    if policy.max_wall_seconds and policy.max_wall_seconds > 0:
        effective_wall_clock = min(effective_wall_clock, policy.max_wall_seconds)
    if policy.ttl_seconds and policy.ttl_seconds > 0:
        effective_wall_clock = min(effective_wall_clock, policy.ttl_seconds)
    return replace(
        config,
        max_turns_per_task=(
            min(config.max_turns_per_task, policy.max_turns)
            if policy.max_turns and policy.max_turns > 0
            else config.max_turns_per_task
        ),
        max_total_turns_per_task=(
            min(config.max_total_turns_per_task, policy.max_total_turns)
            if policy.max_total_turns and policy.max_total_turns > 0
            else config.max_total_turns_per_task
        ),
        max_task_wall_clock_seconds=effective_wall_clock,
        max_tool_wall_clock_seconds=(
            min(config.max_tool_wall_clock_seconds, policy.max_tool_wall_clock_seconds)
            if policy.max_tool_wall_clock_seconds and policy.max_tool_wall_clock_seconds > 0
            else config.max_tool_wall_clock_seconds
        ),
        ttl_seconds=(
            min(config.ttl_seconds, policy.ttl_seconds)
            if policy.ttl_seconds and policy.ttl_seconds > 0
            else config.ttl_seconds
        ),
    )






class AgentWorkerExecutionError(RuntimeError):
    """Sanitized stage-aware error propagated to the durable failure report."""

    def __init__(self, *, stage: str, cause: Exception, trace: _TaskExecutionTrace) -> None:
        self.stage = stage or trace.stage or "unknown"
        self.error_type = type(cause).__name__
        self.safe_message = _safe_worker_error_message(cause)
        self.execution_id = trace.execution_id
        self.turn_index = trace.turn_index
        self.provider = trace.provider
        self.model = trace.model
        self.route = trace.route
        self.retryable = _worker_error_is_retryable(cause, stage=self.stage)
        self.context_retry_count = 0
        super().__init__(f"{self.stage}: {self.error_type}: {self.safe_message}")


@dataclass(frozen=True)
class AgentWorkerRunnerConfig:
    control_plane_url: str
    engagement_id: str
    actor_id: str = "agent_worker"
    runner_id: str = ""
    worker_id_prefix: str = "agent-worker"
    holder_id_prefix: str = "agent-worker"
    config_path: str = "configs/runtime.defaults.yaml"
    tools_path: str = "configs/tool-registry.yaml"
    mcp_servers_path: str = "runtime/config/mcp-connectors.yaml"
    model_secret_path: str = "runtime/secrets/model-provider.env"
    max_tasks: int = 1
    max_turns_per_task: int = 10
    # Total turns a single task may consume across automatic continuation
    # leases.  Reaching the per-claim cap re-queues the task (status "ready")
    # so the Worker keeps executing with accumulated observations; this budget
    # is the real anti-runaway guard and replaces any fixed continuation count.
    max_total_turns_per_task: int = 360
    ttl_seconds: int = 1800
    interval_seconds: float = 0.0
    execute_tools: bool = False
    dry_run_llm: bool = True
    allow_model_dry_run_fallback: bool = True
    recorded_llm_path: str = ""
    recorded_llm_strict: bool = True
    dynamic_bootstrap_tools: bool = True
    # When true the tool payload is byte-identical for every node of a run
    # (see tool_capabilities.stable_tool_catalog_enabled).  Node-scoped
    # reordering is disabled because it changes the request bytes ahead of the
    # transcript and costs a provider prefix-cache miss at every node advance.
    stable_tool_catalog: bool = False
    agent_roles: tuple[str, ...] = ()
    worker_kinds: tuple[str, ...] = ()
    host_run_id: str | None = None
    include_planned: bool = True
    include_waiting_user: bool = False
    auto_reap_expired_leases: bool = True
    heartbeat_enabled: bool = True
    persistent_runner: bool = False
    http_timeout_seconds: float = 180.0
    # Hard ceiling for one claim: when exceeded at a safe boundary the task is
    # released back to the claimable queue with its accumulated observations,
    # so a stuck worker can never freeze the daemon's claim cycle forever.
    max_task_wall_clock_seconds: float = 900.0
    # Hard ceiling for cumulative tool execution time inside one claim.  When
    # exceeded the worker cancels live background jobs and releases the task
    # (G18) so leaked listeners/helpers cannot run past the Agent budget.
    max_tool_wall_clock_seconds: float = 900.0
    max_context_assembly_retries: int = 0
    reason: str = "external agent worker run"



# Tool calls that are safe to run concurrently inside one model turn: they are
# read-only, never consume human gates, never mutate target state and never
# write findings.  Parallel execution preserves order and event semantics.
# No dedicated evaluator worker kind exists in the runtime today.  The
# EvalReport (G60-G62) is recorded from task metadata by the control plane
# (agent_runtime.eval_report_recorded) and must NOT be force-required from
# stage-1 workers: those kinds already have their own output contracts
# (safe_validation -> validation_results, attack_correlator -> attack_paths,
# evidence_judge -> evidence_judgements, skill_distiller -> skill_draft).
# Requiring eval_report here overrode every one of those contracts and made
# the workers defer forever.


@dataclass(frozen=True)
class AgentWorkerTaskSummary:
    task_id: str
    agent_role: str
    worker_kind: str
    host_run_id: str
    lease_id: str
    status: str
    turn_count: int
    tool_call_count: int
    envelope_count: int
    summary: str
    next_action: str = ""
    blocker: str = ""
    execution_id: str = ""
    llm_provider: str = ""
    llm_model: str = ""
    dry_run_llm: bool = True
    execute_tools: bool = False
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "agent_role": self.agent_role,
            "worker_kind": self.worker_kind,
            "host_run_id": self.host_run_id,
            "lease_id": self.lease_id,
            "status": self.status,
            "turn_count": self.turn_count,
            "tool_call_count": self.tool_call_count,
            "envelope_count": self.envelope_count,
            "summary": self.summary,
            "next_action": self.next_action,
            "blocker": self.blocker,
            "execution_id": self.execution_id,
            "llm_provider": self.llm_provider,
            "llm_model": self.llm_model,
            "dry_run_llm": self.dry_run_llm,
            "execute_tools": self.execute_tools,
            "mission_id": self.mission_id,
            "conversation_id": self.conversation_id,
            "graph_run_id": self.graph_run_id,
        }


@dataclass(frozen=True)
class AgentWorkerRunnerSummary:
    engagement_id: str
    control_plane_url: str
    runner_id: str
    claimed_count: int
    completed_count: int
    failed_count: int
    skipped_count: int
    heartbeat_count: int
    expired_lease_count: int
    interrupted: bool
    stop_reason: str
    tasks: tuple[AgentWorkerTaskSummary, ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "control_plane_url": self.control_plane_url,
            "runner_id": self.runner_id,
            "claimed_count": self.claimed_count,
            "completed_count": self.completed_count,
            "failed_count": self.failed_count,
            "skipped_count": self.skipped_count,
            "heartbeat_count": self.heartbeat_count,
            "expired_lease_count": self.expired_lease_count,
            "interrupted": self.interrupted,
            "stop_reason": self.stop_reason,
            "tasks": [task.as_dict() for task in self.tasks],
            "warnings": list(self.warnings),
        }


def run_agent_worker_runner(
    config: AgentWorkerRunnerConfig,
    *,
    client: JsonHttpClient | None = None,
    sleeper: Any = time.sleep,
    stop_requested: Any = lambda: False,
) -> AgentWorkerRunnerSummary:
    """Run a bounded production-shaped Agent worker loop.

    The runner is safe to exercise on Windows because it defaults to
    ``dry_run_llm=True`` and ``execute_tools=False``.  The same path becomes the
    Kali alpha worker by disabling dry-run LLM and enabling approved native tool
    execution from local configuration.
    """

    if not config.engagement_id.strip():
        raise ValueError("engagement_id is required")
    if config.max_tasks < 0:
        raise ValueError("max_tasks must be >= 0; use 0 for continuous mode")
    if config.max_turns_per_task < 1:
        raise ValueError("max_turns_per_task must be >= 1")
    if config.interval_seconds < 0:
        raise ValueError("interval_seconds must be >= 0")
    if config.max_context_assembly_retries < 0:
        raise ValueError("max_context_assembly_retries must be >= 0")

    http = client or UrlLibJsonHttpClient(
        config.control_plane_url,
        timeout_seconds=config.http_timeout_seconds,
        cancellation=StopRequestedCancellation(stop_requested),
    )
    runner_id = config.runner_id.strip() or _default_runner_id()
    env_loaded = _load_dotenv_into_environment(config.model_secret_path)
    heartbeat_count = 0
    claimed_count = 0
    completed_count = 0
    failed_count = 0
    skipped_count = 0
    expired_lease_count = 0
    task_summaries: list[AgentWorkerTaskSummary] = []
    warnings: list[str] = []
    if not env_loaded and not _effective_dry_run_llm(config) and not config.recorded_llm_path:
        warnings.append(f"model secret file was not found or empty: {config.model_secret_path}")

    try:
        if config.heartbeat_enabled:
            _post_runner_heartbeat(http, config, runner_id=runner_id, status="starting", message="agent worker starting")
            heartbeat_count += 1

        while config.max_tasks == 0 or claimed_count < config.max_tasks:
            if stop_requested():
                stop_reason = "stop_requested"
                break
            expired_lease_count += _reap_expired_leases(http, config, runner_id=runner_id)
            claim = _claim_next_task(http, config, runner_id=runner_id, index=claimed_count + 1)
            if not bool(claim.get("claimed")):
                skipped_count += 1
                stop_reason = str(claim.get("reason") or "no_claimable_task")
                break
            claimed_count += 1
            task = claim.get("task") if isinstance(claim.get("task"), dict) else {}
            try:
                result = _run_claimed_task_with_context_retry(
                    http,
                    config,
                    runner_id=runner_id,
                    task=task,
                    stop_requested=stop_requested,
                )
            except Exception as exc:  # noqa: BLE001 - external worker must report and continue/stop cleanly.
                result = _recover_committed_task_result(
                    http,
                    config,
                    task=task,
                    exc=exc,
                )
                if result is None:
                    failed_count += 1
                    result = _report_task_failure(http, config, task=task, runner_id=runner_id, exc=exc)
                else:
                    if result.status in {"completed", "deferred", "waiting_user", "waiting_agent"}:
                        completed_count += 1
                    else:
                        failed_count += 1
                    warnings.append(
                        f"Recovered committed terminal turn for {result.task_id} after "
                        f"{type(exc).__name__}; the persisted task was not overwritten as failed."
                    )
            else:
                if result.status == "superseded_duplicate":
                    skipped_count += 1
                    warnings.append(
                        f"Host runner {result.task_id} exited without terminalizing the run: "
                        f"{result.blocker or result.summary}"
                    )
                elif result.status in {"completed", "deferred", "waiting_user", "waiting_agent"}:
                    completed_count += 1
                else:
                    failed_count += 1
            task_summaries.append(result)
            if config.heartbeat_enabled:
                _post_runner_heartbeat(
                    http,
                    config,
                    runner_id=runner_id,
                    status="running",
                    message=f"agent worker completed task {result.task_id}: {result.status}",
                    last_task=result.as_dict(),
                )
                heartbeat_count += 1
            if config.max_tasks != 0 and claimed_count >= config.max_tasks:
                stop_reason = "max_tasks_reached"
                break
            if config.interval_seconds:
                sleeper(config.interval_seconds)
        else:
            stop_reason = "stop_requested"
    except KeyboardInterrupt:
        stop_reason = "operator_interrupt"
        if config.heartbeat_enabled:
            _post_runner_heartbeat(http, config, runner_id=runner_id, status="stopping", message=stop_reason)
            heartbeat_count += 1
        return AgentWorkerRunnerSummary(
            engagement_id=config.engagement_id,
            control_plane_url=config.control_plane_url.rstrip("/"),
            runner_id=runner_id,
            claimed_count=claimed_count,
            completed_count=completed_count,
            failed_count=failed_count,
            skipped_count=skipped_count,
            heartbeat_count=heartbeat_count,
            expired_lease_count=expired_lease_count,
            interrupted=True,
            stop_reason=stop_reason,
            tasks=tuple(task_summaries),
            warnings=tuple(warnings),
        )

    if config.heartbeat_enabled:
        # A persistent runner is owned by a long-lived supervisor (the
        # embedded daemon or a service manager).  A bounded inner polling pass
        # finishing because there is no ready task is therefore *idle*, not
        # stopped.  Reporting it as stopped made the Web control plane show a
        # contradictory offline runner while the daemon was still polling.
        final_status = (
            "idle"
            if config.persistent_runner and stop_reason not in {"stop_requested", "operator_interrupt"}
            else "stopped"
        )
        _post_runner_heartbeat(http, config, runner_id=runner_id, status=final_status, message=stop_reason)
        heartbeat_count += 1

    return AgentWorkerRunnerSummary(
        engagement_id=config.engagement_id,
        control_plane_url=config.control_plane_url.rstrip("/"),
        runner_id=runner_id,
        claimed_count=claimed_count,
        completed_count=completed_count,
        failed_count=failed_count,
        skipped_count=skipped_count,
        heartbeat_count=heartbeat_count,
        expired_lease_count=expired_lease_count,
        interrupted=False,
        stop_reason=stop_reason,
        tasks=tuple(task_summaries),
        warnings=tuple(warnings),
    )


def _run_claimed_task(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    runner_id: str,
    task: dict[str, Any],
    stop_requested: Any = lambda: False,
) -> AgentWorkerTaskSummary:
    trace = _TaskExecutionTrace()
    try:
        return _run_claimed_task_impl(
            client,
            config,
            runner_id=runner_id,
            task=task,
            trace=trace,
            stop_requested=stop_requested,
        )
    except AgentWorkerExecutionError:
        raise
    except Exception as exc:
        raise AgentWorkerExecutionError(stage=trace.stage, cause=exc, trace=trace) from exc


def _run_claimed_task_with_context_retry(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    runner_id: str,
    task: dict[str, Any],
    stop_requested: Any = lambda: False,
) -> AgentWorkerTaskSummary:
    """Retry transient context assembly before creating an operator repair item.

    Context assembly happens before any model turn or target-facing tool call,
    so retrying it with the same lease is idempotent.  Other stages are never
    retried here because they may already have external side effects.
    """

    retry_count = 0

    def retryable_context_error(exc: BaseException) -> bool:
        nonlocal retry_count
        if not isinstance(exc, AgentWorkerExecutionError):
            return False
        should_retry = exc.stage == "context_assembly" and exc.retryable
        if should_retry:
            retry_count += 1
        return should_retry

    retryer = Retrying(
        retry=retry_if_exception(retryable_context_error),
        stop=stop_after_attempt(config.max_context_assembly_retries + 1),
        reraise=True,
    )
    try:
        return retryer(
            _run_claimed_task,
            client,
            config,
            runner_id=runner_id,
            task=task,
            stop_requested=stop_requested,
        )
    except AgentWorkerExecutionError as exc:
        exc.context_retry_count = min(
            retry_count,
            config.max_context_assembly_retries,
        )
        raise


def _fetch_channel_journal_summary(
    client: JsonHttpClient,
    engagement_id: str,
) -> dict[str, Any]:
    """Best-effort compact channel-state summary for the worker prompt.

    Journaling is a planning aid: any failure here simply yields an empty
    summary and the worker proceeds with its ordinary context.
    """

    try:
        payload = client.get_json(
            f"/engagements/{quote(engagement_id, safe='')}/channel-journal"
        )
    except Exception:  # noqa: BLE001 - channel journal summary is best-effort.
        return {}
    if not isinstance(payload, dict):
        return {}
    summary = payload.get("summary")
    return summary if isinstance(summary, dict) else {}


_PERSISTED_TRANSCRIPT_KEY = "persisted_tool_loop_transcript"
_PERSISTED_TRANSCRIPT_NODE_KEY = "persisted_tool_loop_target_phase"
_LEGACY_PERSISTED_TRANSCRIPT_NODE_KEY = "persisted_tool_loop_host_stage_node"
_HOST_STAGE_NODE_TRANSCRIPT_TOKEN_LIMITS = {
    "l2_hypothesis_generation": 24_000,
    "web_access_validation": 36_000,
    "l3_safe_validation": 32_000,
    "poc_strategy_selection": 24_000,
    "command_primitive_verification": 32_000,
    "l4_control_validation": 32_000,
    "l5_impact_validation": 32_000,
    "host_evidence_judge": 28_000,
}
_HOST_STAGE_NODE_CONTEXT_BUDGETS = {
    "l2_hypothesis_generation": 30_000,
    "web_access_validation": 40_000,
    "l3_safe_validation": 40_000,
    "poc_strategy_selection": 30_000,
    "command_primitive_verification": 40_000,
    "l4_control_validation": 40_000,
    "l5_impact_validation": 40_000,
    "host_evidence_judge": 32_000,
}
# The sha of the prompt that was actually sent last in this task.  The durable
# transcript alone cannot prove the *bytes* match: the prefix diagnostics compare
# the new prompt against a baseline the runner rebuilds from the same inputs, so
# they report a perfect prefix-extension by construction while the provider's
# own counters disagree (measured live: claim boundaries credited 40-80% of the
# prompt while in-claim calls credited 92-99%).  Recording the sent bytes is what
# turns "the assembly is self-consistent" into "the assembly equals reality".
_PERSISTED_SENT_PROMPT_SHA_KEY = "persisted_tool_loop_sent_prompt_sha"
_PERSISTED_SENT_PROMPT_CHARS_KEY = "persisted_tool_loop_sent_prompt_chars"
# Per-message shas of the prompt that was actually sent.  The whole-prompt sha
# above proves *that* the rebuilt baseline differs; this chain names *where*
# (first differing message index), which is what a fix needs -- measured live:
# equal length (114,281), different sha, prefix and tool payload identical, so
# the substitution is inside the durable transcript region.
_PERSISTED_SENT_MESSAGE_SHAS_KEY = "persisted_tool_loop_sent_message_shas"
_PERSISTED_SENT_MESSAGE_HEADS_KEY = "persisted_tool_loop_sent_message_heads"
_PERSISTED_EVIDENCE_RECORDS_KEY = "persisted_tool_loop_evidence_records"
_MAX_PERSISTED_EVIDENCE_RECORDS = 256
_PERSISTED_EVIDENCE_ALIASES_KEY = "persisted_tool_loop_evidence_aliases"
_MAX_PERSISTED_EVIDENCE_ALIASES = 256
#: Chunk shas of the system message.  The per-message sha only says "this
#: claim-invariant message changed"; the heads only cover the first 120 chars
# (measured r13: both heads were byte-identical while the message differed).
#: Chunk shas plus the rebuilt chunk text locate the substitution in one run.
_PERSISTED_SENT_SYSTEM_CHUNK_SHAS_KEY = "persisted_tool_loop_sent_system_chunk_shas"
_SYSTEM_PROMPT_CHUNK_COUNT = 24


def _system_prompt_chunk_shas(content: str) -> list[str]:
    text = str(content or "")
    size = max(1, (len(text) + _SYSTEM_PROMPT_CHUNK_COUNT - 1) // _SYSTEM_PROMPT_CHUNK_COUNT)
    chunks = [text[index : index + size] for index in range(0, len(text), size)]
    return [
        hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:12] for chunk in chunks
    ]
# The node-scoped tool catalogue pinned on the first claim of a task.  The
# provider serialises tools before messages, so a per-node tool payload makes
# every node transition a full prefix-cache miss (see the tools build below).
_PINNED_TOOL_CATALOG_KEY = "pinned_tool_catalog"
_CLASS_SPECIFIC_TOOL_CATEGORIES: dict[str, frozenset[str]] = {
    "dalfox_xss_scan": frozenset({"xss"}),
    "sqlmap_safe_probe": frozenset({"sqli"}),
    "jwt_tool_analyze": frozenset({"jwt"}),
}
# Process-level cache of the run-stable bootstrap catalogue (see the tools build
# in `_assemble_claimed_task_messages_and_tools`).  Keyed by role + registry, it
# makes the direct-tool payload byte-identical for every node of a run even
# though the control plane hands each node its own node-scoped catalogue.
_STABLE_BOOTSTRAP_CATALOG_CACHE: dict[tuple[str, str, str], dict[str, Any]] = {}


def _objective_excluded_tool_ids(envelope: dict[str, Any]) -> tuple[str, ...]:
    """Specialist tools whose vulnerability class is outside the objective."""

    context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    scope = context_refs.get("scope") if isinstance(context_refs.get("scope"), dict) else {}
    objectives = str((scope or {}).get("objectives") or "")
    if not objectives:
        return ()
    objective_scope = ObjectiveScope.parse(objectives)
    return tuple(
        tool_id
        for tool_id, classes in _CLASS_SPECIFIC_TOOL_CATEGORIES.items()
        if not any(objective_scope.allows_execution(category) for category in classes)
    )


def _filter_tool_catalog_for_objectives(
    catalog: dict[str, Any],
    *,
    excluded_tool_ids: tuple[str, ...],
) -> dict[str, Any]:
    if not excluded_tool_ids or not catalog:
        return catalog
    excluded = set(excluded_tool_ids)
    filtered = dict(catalog)
    for key in ("callable_tools", "gated_tools", "available_unregistered", "external_mcp_tools"):
        rows = catalog.get(key)
        if not isinstance(rows, list):
            continue
        filtered[key] = [
            row for row in rows if str((row or {}).get("tool_id") or "") not in excluded
        ]
    metrics = dict(catalog.get("metrics") or {})
    metrics["objective_excluded_tool_count"] = len(excluded)
    filtered["metrics"] = metrics
    warnings = list(catalog.get("warnings") or ())
    warnings.append("objective_excluded_tools:" + ",".join(sorted(excluded)))
    filtered["warnings"] = warnings
    return filtered


def _run_stable_bootstrap_catalog(
    *, agent_role: str, tools_path: str, mcp_servers_path: str
) -> dict[str, Any]:
    """The pinned catalogue used to build the model tool payload for a run.

    Two properties, both measured:

    * the payload must not change inside a run.  Measured on a full acceptance run:
      it changed at node transitions (44 -> 38 -> 41 tools) and every boundary that
      crossed such a change credited 54-71% of the prompt while the one boundary with
      an unchanged payload credited 73%.  Tools serialise before the messages, so a
      change invalidates the whole cached prefix.
    * the payload must not be the whole registry.  It is built in resident-core mode:
      a bounded starting kit (the discovery/read layer plus the lane's workhorses).
      Everything else stays one ``tool_search`` away, which is what keeps the schema
      block out of every call.
    """

    key = (str(agent_role), str(tools_path), str(mcp_servers_path))
    cached = _STABLE_BOOTSTRAP_CATALOG_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        catalog = build_agent_tool_catalog(
            agent_role=agent_role,  # type: ignore[arg-type]
            current_phase="web_surface_assessment",
            tools_path=tools_path,
            mcp_servers_path=mcp_servers_path,
            max_tools=RESIDENT_TOOL_CAP,
            resident_core=True,
        )
        payload = catalog.model_dump(mode="json")
    except Exception:  # noqa: BLE001 - fall back to the node-scoped envelope
        return {}
    if not isinstance(payload, dict) or not payload:
        return {}
    _STABLE_BOOTSTRAP_CATALOG_CACHE[key] = payload
    return payload


def _load_persisted_tool_loop_turns(task: dict[str, Any]) -> list[dict[str, Any]]:
    """Return previously persisted run-agent tool-loop turns, if any."""
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    transcript = metadata.get(_PERSISTED_TRANSCRIPT_KEY)
    if not isinstance(transcript, list):
        return []
    return [item for item in transcript if isinstance(item, dict)]


def _load_node_scoped_persisted_tool_loop_turns(task: dict[str, Any]) -> list[dict[str, Any]]:
    """Load only the transcript produced by the current Host node.

    A durable typed state and compact memory bridge node boundaries.  Raw
    assistant/tool turns do not: measured on v19, the PoC node inherited L3's
    final JSON rows and answered with an L3 judgement instead of a PoC strategy,
    including a target the cited evidence did not cover.  In-node turns remain
    append-only for provider cache; a node transition intentionally starts a new
    scoped conversation over the typed state.
    """

    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    current_node = str(metadata.get("target_phase") or metadata.get("host_stage_node") or "").strip()
    transcript_node = str(
        metadata.get(_PERSISTED_TRANSCRIPT_NODE_KEY)
        or metadata.get(_LEGACY_PERSISTED_TRANSCRIPT_NODE_KEY)
        or ""
    ).strip()
    if current_node and transcript_node != current_node:
        return []
    return _load_persisted_tool_loop_turns(task)


def _host_stage_node_transcript_limit(node_id: str) -> int:
    return _HOST_STAGE_NODE_TRANSCRIPT_TOKEN_LIMITS.get(node_id, 24_000)


def _host_stage_node_context_budget(node_id: str) -> int:
    return _HOST_STAGE_NODE_CONTEXT_BUDGETS.get(node_id, 0)


def _load_persisted_evidence_records(task: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Load the compact replay index retained across persistent run-agent claims."""

    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    raw = metadata.get(_PERSISTED_EVIDENCE_RECORDS_KEY)
    if not isinstance(raw, dict):
        return {}
    records: dict[str, dict[str, str]] = {}
    for evidence_id, located in raw.items():
        if not isinstance(located, dict):
            continue
        artifact_uri = str(located.get("artifact_uri") or "").strip()
        artifact_hash = str(located.get("artifact_hash") or "").strip()
        if not evidence_id or not artifact_uri or not artifact_hash:
            continue
        records[str(evidence_id)] = {
            "artifact_uri": artifact_uri,
            "artifact_hash": artifact_hash,
        }
    return records


def _load_persisted_evidence_aliases(task: dict[str, Any]) -> dict[str, str]:
    """Load the stable alias map used by evidence citations across claims.

    A ToolResultEnvelope id is a valid handle while its result is in the
    transcript, but the EvidenceStore records the underlying ``ev_*`` id.  A
    later claim can still cite the envelope from the retained transcript, so the
    alias must survive the claim boundary or replay downgrades a real artifact
    to ``record_missing``.
    """

    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    raw = metadata.get(_PERSISTED_EVIDENCE_ALIASES_KEY)
    if not isinstance(raw, dict):
        return {}
    aliases: dict[str, str] = {}
    for envelope_id, evidence_id in raw.items():
        source = str(envelope_id or "").strip()
        target = str(evidence_id or "").strip()
        if source.startswith("toolenv_") and target.startswith(("ev_tool_", "evidence_", "ev_")):
            aliases[source] = target
    return dict(list(aliases.items())[:_MAX_PERSISTED_EVIDENCE_ALIASES])


def _evidence_alias_for_envelope(envelope: Mapping[str, Any]) -> tuple[str, str]:
    """Return the primary ``(toolenv_id, evidence_id)`` alias for one result."""

    envelope_id = str(envelope.get("envelope_id") or "").strip()
    if not envelope_id.startswith("toolenv_"):
        return "", ""
    evidence_ids = tuple(
        str(ref.get("evidence_id") or ref.get("evidence_ref") or "").strip()
        for ref in (
            *(envelope.get("evidence_refs") or ()),
            *(envelope.get("observation_evidence_refs") or ()),
        )
        if isinstance(ref, Mapping)
        and str(ref.get("evidence_id") or ref.get("evidence_ref") or "").strip()
    )
    if not evidence_ids:
        return "", ""
    output_hash = str(envelope.get("output_hash") or "").strip()
    hash_token = output_hash.removeprefix("sha256:")[:24]
    preferred = next(
        (
            evidence_id
            for evidence_id in evidence_ids
            if evidence_id.startswith("ev_tool_") and hash_token and evidence_id.endswith(hash_token)
        ),
        "",
    )
    return envelope_id, preferred or evidence_ids[0]


def _toolenv_aliases_for_evidence_ids(
    evidence_ids: Iterable[str],
) -> dict[str, str]:
    """Rebuild envelope aliases from the observation evidence id format.

    ToolResultEnvelope ids and their observation evidence ids share the output
    hash prefix (``toolenv_<hash[:20]>`` and ``ev_tool_<hash[:24]>``).  Older
    persisted runs have the evidence record but predate the persisted alias map,
    so this structural reconstruction repairs their citations without guessing
    a vulnerability conclusion.
    """

    aliases: dict[str, str] = {}
    for raw_evidence_id in evidence_ids:
        evidence_id = str(raw_evidence_id or "").strip()
        if not evidence_id.startswith("ev_tool_"):
            continue
        suffix = evidence_id[len("ev_tool_"):]
        namespace, separator, digest = suffix.rpartition(":")
        if separator:
            if len(digest) < 20:
                continue
            envelope_id = f"toolenv_{namespace}:{digest[:20]}"
        else:
            if len(digest) < 20:
                continue
            envelope_id = f"toolenv_{digest[:20]}"
        aliases[envelope_id] = evidence_id
    return aliases


def _initial_evidence_artifacts_and_reads(
    envelope: Mapping[str, Any],
    task: dict[str, Any],
) -> tuple[dict[str, dict[str, str]], set[str]]:
    """Seed replay state from task inputs and prior successful tool evidence."""

    evidence_artifacts = artifact_index_from_records(
        evidence_records_from_envelope(
            envelope,
            task_metadata=task.get("metadata") if isinstance(task.get("metadata"), dict) else None,
        )
    )
    persisted_evidence = _load_persisted_evidence_records(task)
    for evidence_id, located in persisted_evidence.items():
        evidence_artifacts.setdefault(evidence_id, located)
    return evidence_artifacts, set(persisted_evidence)


def _is_run_agent_task(task: dict[str, Any]) -> bool:
    """Whether this task's transcript must survive a claim boundary.

    Delegates to ``runner_helpers.is_persistent_run_agent``: one definition of
    "this task can be re-claimed to continue the same work" (Host/ASM run-agents
    *and* auto-continuing service-handler node workers).  The local copy this
    replaced checked ``host_stage_run_agent`` only, so ASM depth run-agents and
    every stage-1 node worker that continued as "segment N" re-sent its whole
    prompt at each claim boundary -- measured live: 52.7-65.2% of the previous
    claim re-billed across three boundaries.
    """

    return is_persistent_run_agent(task)


def _claim_tail_messages(
    task: dict[str, Any],
    dynamic_messages: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Order one claim's message tail so the provider prefix survives the claim.

    The persisted transcript is append-only, so putting it first makes a new
    claim's prompt a byte-for-byte extension of the previous claim's prompt and
    the provider can serve it from cache.  The volatile per-claim block (node
    contract, host stage guidance, agent inbox, contract correction) changes
    whenever the node advances or the channel workbench refreshes; it can never
    be cached, but it must not be allowed to invalidate the transcript behind
    it.  Guarded by ``test_volatile_block_does_not_invalidate_transcript``.
    """

    return [*_load_node_scoped_persisted_tool_loop_turns(task), *dynamic_messages]


def _transcript_context_ceiling(provider_meta: dict[str, Any] | None) -> int:
    """The context budget the persisted transcript must fit inside.

    One source only: the role's *effective* ``max_context_tokens`` (already
    bounded by the model window), then the raw model window, then the historical
    default.  Reading the role cap here matters because it is the same number the
    request's own context assembly uses -- a Stage 1 role capped at 65k must not
    let its transcript grow to the 105k the old hardcoded fallback implied.
    """

    meta = provider_meta if isinstance(provider_meta, dict) else {}
    # Prefer the *model window* over the role cap: measured on
    # eng_v2d_accept_20260914_dvwa_full_r6, host prompts reached ~312k chars
    # (~100k tokens) while the role cap is 117,964 -> 0.8 x that ceiling made the
    # durable transcript compact mid-run, and every compaction rewrote the middle
    # of the prompt: 7 `middle_changed` calls re-sent 2,261,434 characters, more
    # than the whole 18-boundary total (849,145) the tool-payload fix had just
    # reduced.  The window is the real limit; the role cap is a per-request input
    # budget, not the transcript budget.
    return (
        safe_int(meta.get("context_window_tokens"), default=0)
        or safe_int(meta.get("max_context_tokens"), default=0)
        or 131072
    )


def _bound_persisted_turns(
    turns: list[dict[str, Any]],
    max_tokens: int,
    *,
    compact_to_ratio: float = 0.6,
) -> list[dict[str, Any]]:
    """Bound the persisted transcript, compacting in chunks rather than per turn.

    The provider caches the byte **prefix** of a request.  Dropping the oldest
    turns therefore invalidates *everything after the first dropped byte*, not
    just the dropped turns -- an earlier version of this function claimed the
    retained tail still hit the cache, which was simply wrong and is why a long
    run's cross-claim hit rate collapsed to the stable prefix (~13.7k).

    Prefix caching and front-dropping cannot both hold for an unbounded run, so
    this compacts with hysteresis instead of trimming on every claim: the
    transcript stays append-only (and therefore fully cacheable) until it
    exceeds ``max_tokens``, at which point it is compacted **once** down to
    ``compact_to_ratio`` of the ceiling.  The following growth is again pure
    appends, so a cold start is paid roughly once per
    ``(max_tokens * (1 - compact_to_ratio))`` of growth instead of on every
    claim.  Each compaction costs one cold start and that cost is inherent to
    bounding context; it is no longer silently assumed away.

    ``compact_to_ratio`` was 0.75 and is now 0.6: measured on the r8 acceptance
    run, one host run hit **15 claim boundaries and re-billed 812,970
    characters** (≈40% of the run's uncached prompt), and the transcript
    oscillated 341k chars → 94k chars → … → 341k chars.  A deeper single
    compaction buys ~47k tokens of append-only growth instead of ~29k, i.e.
    roughly a third fewer compactions (and therefore a third fewer cold
    starts) for the same ceiling.  The real prompt peaked at 104,830 tokens
    against a 131,072 window, so the ceiling itself is not the constraint --
    the number of compactions is.
    """

    if not turns or max_tokens <= 0:
        return turns
    if _estimate_llm_request_tokens(turns, [], max_output_tokens=0) <= max_tokens:
        return turns
    # The notice that tells the model its history was trimmed is part of the prompt, so its
    # cost comes out of the budget the kept turns may use -- otherwise the "bounded" promise
    # would be broken by the sentence that admits the bounding.
    notice_tokens = _estimate_llm_request_tokens(
        [_transcript_compaction_notice(0, 0)], [], max_output_tokens=0
    )
    usable_tokens = max(1, max_tokens - notice_tokens)
    target = max(1, int(usable_tokens * max(0.1, min(1.0, compact_to_ratio))))
    current = turns
    # Never drop the most recent turns: a compaction that empties the transcript
    # would restart the run's context, which is worse than a cold start.  Keep at
    # least the last assistant/tool pair.
    min_keep = 2
    original = list(turns)
    dropped = 0
    while (
        len(current) > min_keep
        and _estimate_llm_request_tokens(current, [], max_output_tokens=0) > target
    ):
        current = current[2:]
        dropped += 2
    if not current:
        # An empty transcript restarts the run's context, which is worse than a cold start, so
        # the last turns are kept even when the ceiling is tight.
        current = original[-min_keep:]
        dropped = max(0, len(original) - len(current))
    if _estimate_llm_request_tokens(current, [], max_output_tokens=0) > usable_tokens:
        current = current[-min_keep:]
        dropped = max(0, len(original) - len(current))
    if not dropped:
        return current
    # The model has to know its own history was trimmed: a bounded prompt that drops the oldest
    # turns in silence leaves it believing the run only did what it can see.  (The in-claim
    # compaction already says so; this path -- the transcript that survives claim boundaries --
    # did not, measured 2026-09-20.)
    return [_transcript_compaction_notice(dropped, len(current)), *current]


def _transcript_compaction_notice(dropped: int, kept: int) -> dict[str, Any]:
    """The one message that tells the model its own earlier turns are no longer in front of it."""

    return {
        "role": "user",
        "content": (
            f"== Earlier history trimmed ({dropped} message(s) dropped, {kept} kept) ==\n"
            "The prompt is bounded, so the oldest turns of this run are no longer in front of "
            "you. They are recorded: call run_history_search(query=…) to read what was already "
            "tried, what it proved and which evidence ids came back, and "
            "resource_read(netsec://tool-result-envelope/<envelope_id>) for a folded tool "
            "observation. Do not assume the run only did what you can see.\n"
            "== End trimmed history =="
        ),
    }


def _persist_run_agent_transcript(
    client: Any,
    config: Any,
    task_path: str,
    task: dict[str, Any],
    messages: list[dict[str, Any]],
    turn_start: int,
    max_context_tokens: int,
    *,
    replace_previous: bool = False,
    evidence_artifacts: Mapping[str, Mapping[str, str]] | None = None,
    evidence_aliases: Mapping[str, str] | None = None,
) -> None:
    """Persist the claim's volatile block plus its new turns for the next claim.

    ``turn_start`` points at the claim's own volatile block (not merely at the
    first model-generated turn), so the next claim's prompt is a byte-for-byte
    extension of this one and the provider prefix cache survives the claim
    boundary even when the Host stage advanced to a new node.
    """
    if not _is_run_agent_task(task):
        return
    new_turns = list(messages[turn_start:])
    task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    current_node = str(task_metadata.get("target_phase") or task_metadata.get("host_stage_node") or "").strip()
    previous_turns = (
        []
        if replace_previous
        else _load_node_scoped_persisted_tool_loop_turns(task)
    )
    persisted_evidence = _load_persisted_evidence_records(task)
    for evidence_id, located in (evidence_artifacts or {}).items():
        artifact_uri = str(located.get("artifact_uri") or "").strip()
        artifact_hash = str(located.get("artifact_hash") or "").strip()
        if not evidence_id or not artifact_uri or not artifact_hash:
            continue
        persisted_evidence[str(evidence_id)] = {
            "artifact_uri": artifact_uri,
            "artifact_hash": artifact_hash,
        }
    persisted_evidence = dict(
        list(persisted_evidence.items())[:_MAX_PERSISTED_EVIDENCE_RECORDS]
    )
    persisted_aliases = _load_persisted_evidence_aliases(task)
    for envelope_id, evidence_id in (evidence_aliases or {}).items():
        if not str(envelope_id).startswith("toolenv_") or not str(evidence_id).strip():
            continue
        persisted_aliases[str(envelope_id)] = str(evidence_id).strip()
    persisted_aliases = dict(
        list(persisted_aliases.items())[:_MAX_PERSISTED_EVIDENCE_ALIASES]
    )
    combined = previous_turns + new_turns
    if not combined:
        return
    # 0.9 rather than 0.8: the ceiling now tracks the model window (see
    # `_transcript_context_ceiling`), and the extra headroom means a long host run
    # finishes its node without compacting the transcript mid-claim.
    ceiling = int(max(0, max_context_tokens) * 0.9) or 100_000
    if current_node:
        ceiling = min(ceiling, _host_stage_node_transcript_limit(current_node))
    # Measure before bounding.  The previous claim recorded the character count
    # of the prompt the provider actually billed, so it can be converted with
    # the observed ratio (~0.34 tokens/char for this prompt mix; measured on r8:
    # 341,951 chars -> 104,830 tokens) instead of relying on a local estimate.
    # While that measurement is still under the ceiling there is nothing to
    # bound: keeping the transcript append-only is what preserves the provider
    # prefix cache across the claim boundary.  r8 compacted on *every* boundary
    # (15 boundaries, 812,970 re-billed characters) even though its largest real
    # prompt was 104,830 of a 131,072 window.
    sent_prompt_chars = safe_int((task.get("metadata") or {}).get(_PERSISTED_SENT_PROMPT_CHARS_KEY), default=0)
    measured_tokens = int(sent_prompt_chars * 0.34) if sent_prompt_chars else 0
    bounded = (
        combined
        if measured_tokens and measured_tokens < ceiling
        else _bound_persisted_turns(combined, ceiling)
    )
    if not bounded:
        return
    try:
        sent_prompt = json.dumps(messages, ensure_ascii=False, separators=(",", ":"))
        client.post_json(
            f"{task_path}:update",
            {
                "actor_id": config.actor_id,
                "status": None,
                "metadata": {
                    _PERSISTED_TRANSCRIPT_KEY: bounded,
                    _PERSISTED_TRANSCRIPT_NODE_KEY: current_node,
                    # What actually went out, so the next claim can prove (or
                    # disprove) that the rebuilt baseline equals reality.
                    _PERSISTED_SENT_PROMPT_SHA_KEY: hashlib.sha256(
                        sent_prompt.encode("utf-8")
                    ).hexdigest()[:16],
                    _PERSISTED_SENT_PROMPT_CHARS_KEY: len(sent_prompt),
                    _PERSISTED_EVIDENCE_RECORDS_KEY: persisted_evidence,
                    _PERSISTED_EVIDENCE_ALIASES_KEY: persisted_aliases,
                    _PERSISTED_SENT_MESSAGE_SHAS_KEY: [
                        hashlib.sha256(
                            json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                        ).hexdigest()[:12]
                        for message in messages
                    ],
                    # The per-message sha says *that* a claim-invariant message
                    # changed; it cannot say *what* changed.  Keep a short head of
                    # the first few messages so the next claim can name the
                    # substitution instead of only reporting a hash mismatch.
                    _PERSISTED_SENT_MESSAGE_HEADS_KEY: [
                        str(message.get("content") or "")[:120] for message in messages[:4]
                    ],
                    _PERSISTED_SENT_SYSTEM_CHUNK_SHAS_KEY: (
                        _system_prompt_chunk_shas(str(messages[0].get("content") or ""))
                        if messages
                        else []
                    ),
                },
            },
        )
    except Exception:  # noqa: BLE001 - a failed persist only costs cache next claim.
        # ...but it costs it silently, which is how the whole append-only
        # contract went inert in production without anyone noticing (measured
        # 2026-09-14: 3 claim boundaries re-billed 118,912 characters and no
        # event in the whole run carried the transcript).  Keep going, but leave
        # a trace an operator can grep.
        print(
            f"[runner] transcript-persist failed task={task.get('task_id')} "
            f"turns={len(bounded)}: persist request rejected; the next claim will re-send its prompt",
            flush=True,
        )


def _assemble_claimed_task_messages_and_tools(
    envelope: dict[str, Any],
    task: dict[str, Any],
    config: AgentWorkerRunnerConfig,
    runtime: Any,
    client: Any,
    task_path: str,
    lease_id: str,
    worker_id: str,
    holder_id: str,
    execution_id: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, str, dict[str, Any]]:
    objective_excluded_tool_ids = _objective_excluded_tool_ids(envelope)
    if objective_excluded_tool_ids:
        envelope = {
            **envelope,
            "tool_catalog": _filter_tool_catalog_for_objectives(
                envelope.get("tool_catalog") if isinstance(envelope.get("tool_catalog"), dict) else {},
                excluded_tool_ids=objective_excluded_tool_ids,
            ),
            "objective_excluded_tool_ids": list(objective_excluded_tool_ids),
        }
    # ``direct_tool_names`` is part of the model-visible envelope, so it must be
    # derived from the same run-stable catalogue as the schemas actually sent.
    # Deriving it from the node-scoped envelope made the prompt omit a tool that
    # the contract still required (notably Stage 1 prioritisation).
    tool_payload_envelope = envelope
    if config.stable_tool_catalog or stable_tool_catalog_enabled():
        pinned_catalog = _run_stable_bootstrap_catalog(
            agent_role=str(task.get("agent_role") or "supervisor"),
            tools_path=str(config.tools_path),
            mcp_servers_path=str(
                config.mcp_servers_path or "runtime/config/mcp-connectors.yaml"
            ),
        )
        if pinned_catalog:
            pinned_catalog = _filter_tool_catalog_for_objectives(
                pinned_catalog,
                excluded_tool_ids=objective_excluded_tool_ids,
            )
            tool_payload_envelope = {
                **envelope,
                "tool_catalog": pinned_catalog,
                "node_phase": "web_surface_assessment",
                "resident_tool_core": True,
            }
    direct_tool_names = _direct_tool_names(
        envelope=tool_payload_envelope,
        registry=runtime.registry,
        cap=64,
    )
    test_identity_summaries = runtime.fetch_test_identity_summaries()
    channel_journal_summary = _fetch_channel_journal_summary(client, config.engagement_id)
    messages, dynamic_messages, prompt_trim = _initial_messages_parts_with_trim(
        envelope=envelope,
        task=task,
        direct_tool_names=direct_tool_names,
        test_identities=test_identity_summaries,
        channel_journal_summary=channel_journal_summary,
    )
    if _agent_inbox_messages_from_task(task):
        _clear_agent_inbox(client, config, task_path=task_path, task=task)
    # The persistent run-agent orchestrator reuses its accumulated tool-loop
    # transcript across claims. Re-append the previously persisted turns so the
    # provider prefix cache sees the same bytes on every claim instead of a
    # freshly rebuilt transcript.
    #
    # The transcript is append-only, so a new claim's prompt extends the previous
    # claim's prompt byte-for-byte and the provider can serve essentially all of
    # it from cache -- but only while nothing volatile sits in front of it.
    # Per-claim context (node contract, host stage guidance, agent inbox, contract
    # correction) is volatile: it changes whenever the node advances or the
    # channel workbench is refreshed, so it can never be cached wherever it sits.
    # It must therefore go AFTER the transcript rather than before it. The old
    # order put it first, so every change dragged the whole cached transcript out
    # of the shared prefix: measured on a full acceptance run, 20
    # claim boundaries re-billed 520,417 characters of already-seen transcript,
    # about 58% of that run's uncached tokens.
    # The durable transcript is append-only, and the volatile per-claim block of
    # THIS claim is persisted with it at the end of the claim (see
    # _persist_run_agent_transcript).  That makes the next claim's prompt a
    # byte-for-byte extension of this claim's prompt -- the provider prefix
    # cache then covers everything except the new claim's own bytes.
    persisted_turns = _load_node_scoped_persisted_tool_loop_turns(task)
    claim_prefix_messages = list(messages)
    claim_baseline_prompt = (
        json.dumps(
            [*claim_prefix_messages, *persisted_turns],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        if persisted_turns
        else None
    )
    if claim_baseline_prompt is not None:
        # Reality check for the append-only contract.  Everything above proves
        # the *assembly* is self-consistent; only the recorded bytes of the
        # previous request prove the provider saw the same prefix.  Measured
        # live, the provider credited 40-80% at claim boundaries while the
        # self-referential ratio read 1.0, so disagreement here is the signal
        # that actually explains the miss.
        recorded_sha = str((task.get("metadata") or {}).get(_PERSISTED_SENT_PROMPT_SHA_KEY) or "")
        rebuilt_sha = hashlib.sha256(claim_baseline_prompt.encode("utf-8")).hexdigest()[:16]
        recorded_chars = safe_int(
            (task.get("metadata") or {}).get(_PERSISTED_SENT_PROMPT_CHARS_KEY), default=0
        )
        if recorded_sha and recorded_sha != rebuilt_sha:
            # Name the message: equal-length/different-sha means an in-place
            # substitution, and only a per-message diff says which one.
            recorded_chain = (task.get("metadata") or {}).get(_PERSISTED_SENT_MESSAGE_SHAS_KEY)
            rebuilt_chain = [
                hashlib.sha256(
                    json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).hexdigest()[:12]
                for message in [*claim_prefix_messages, *persisted_turns]
            ]
            first_diff = ""
            if isinstance(recorded_chain, (list, tuple)):
                limit = min(len(recorded_chain), len(rebuilt_chain))
                index = next(
                    (i for i in range(limit) if recorded_chain[i] != rebuilt_chain[i]),
                    None,
                )
                if index is None and len(recorded_chain) != len(rebuilt_chain):
                    index = limit
                if index is not None:
                    side = (
                        [*claim_prefix_messages, *persisted_turns][index]
                        if index < len([*claim_prefix_messages, *persisted_turns])
                        else {}
                    )
                    first_diff = (
                        f" first_diff_message={index}/{len(recorded_chain)}"
                        f" role={side.get('role')} content_head={str(side.get('content'))[:120]!r}"
                    )
            print(
                f"[runner] claim-boundary byte mismatch task={task.get('task_id')} "
                f"sent={recorded_sha}/{recorded_chars} rebuilt={rebuilt_sha}/"
                f"{len(claim_baseline_prompt)}{first_diff}; the rebuilt baseline is "
                f"not the prompt the provider cached",
                flush=True,
            )
            # Name the substitution, not just the hash: the recorded head of the
            # first differing message is what tells the operator which
            # "claim-invariant" value actually varies per claim.
            recorded_heads = (task.get("metadata") or {}).get(_PERSISTED_SENT_MESSAGE_HEADS_KEY)
            if isinstance(recorded_heads, (list, tuple)):
                diff_index = None
                if isinstance(recorded_chain, (list, tuple)):
                    limit = min(len(recorded_chain), len(rebuilt_chain))
                    diff_index = next(
                        (i for i in range(limit) if recorded_chain[i] != rebuilt_chain[i]),
                        limit if len(recorded_chain) != len(rebuilt_chain) else None,
                    )
                if diff_index is not None and diff_index < len(recorded_heads):
                    following = [*claim_prefix_messages, *persisted_turns]
                    rebuilt_head = (
                        str(following[diff_index].get("content") or "")[:120]
                        if diff_index < len(following)
                        else ""
                    )
                    print(
                        f"[runner]   index={diff_index} sent_head={recorded_heads[diff_index]!r} "
                        f"rebuilt_head={rebuilt_head!r}",
                        flush=True,
                    )
                if diff_index == 0:
                    # Same heads, different bytes: walk the chunk shas to the
                    # first chunk that changed and print *that* text, so the
                    # finding names the substitution instead of a hash.
                    recorded_chunks = (task.get("metadata") or {}).get(
                        _PERSISTED_SENT_SYSTEM_CHUNK_SHAS_KEY
                    )
                    rebuilt_content = str(following[0].get("content") or "") if following else ""
                    rebuilt_chunks = _system_prompt_chunk_shas(rebuilt_content)
                    if isinstance(recorded_chunks, (list, tuple)):
                        limit = min(len(recorded_chunks), len(rebuilt_chunks))
                        chunk_index = next(
                            (
                                i
                                for i in range(limit)
                                if recorded_chunks[i] != rebuilt_chunks[i]
                            ),
                            limit if len(recorded_chunks) != len(rebuilt_chunks) else None,
                        )
                    else:
                        chunk_index = None
                    if chunk_index is not None:
                        size = max(1, (len(rebuilt_content) + _SYSTEM_PROMPT_CHUNK_COUNT - 1) // _SYSTEM_PROMPT_CHUNK_COUNT)
                        start = chunk_index * size
                        print(
                            f"[runner]   system_chunk={chunk_index}/"
                            f"{max(len(rebuilt_chunks), len(recorded_chunks or ()))} "
                            f"offset~{start} rebuilt_text="
                            f"{rebuilt_content[start : start + 240]!r}",
                            flush=True,
                        )
    messages.extend(_claim_tail_messages(task, dynamic_messages))
    assembly = {
        # Index where this claim's own volatile block starts; persistence must
        # begin there so the next claim sees the block appended to the
        # transcript instead of re-sent ahead of it.
        "persist_from": len(claim_prefix_messages) + len(persisted_turns),
        "prefix_length": len(claim_prefix_messages),
        "baseline_prompt": claim_baseline_prompt,
        # What the volatile budget cost this claim: which keys were summarised and by
        # how many characters.  It travels with the claim's model-call event so the
        # context reading is taken from the run instead of from a log line.
        "prompt_trim": dict(prompt_trim or {}),
    }
    stable_catalog = bool(config.stable_tool_catalog) or stable_tool_catalog_enabled()
    tools = native_tool_runtime_model_tools(include_knowledge=True)
    # `dynamic_bootstrap_tools` itself decides whether the direct-tool schemas
    # are appended, and it is not constant across the claims of a run (measured
    # on eng_v2d_accept_20260914_dvwa_full_r5: one claim sent 32 tools -- the
    # builtins alone -- while the surrounding claims sent 47, and that boundary
    # credited 8,576/96,614 = 9%).  With the stable catalogue on, the payload must
    # not depend on a per-claim switch: always include the pinned extension.
    if config.dynamic_bootstrap_tools or stable_catalog:
        # The direct-tool schemas are derived from the *node-scoped* catalog in
        # this envelope, so the payload changed at every node transition -- and
        # because the provider serialises the tool payload *before* the messages,
        # each change invalidated the whole cached prompt (measured on
        # eng_v2d_accept_20260914_dvwa_full_r4: three distinct tools_sha values,
        # and the claim boundaries that flipped payload credited 0-85% of the
        # prompt while in-claim calls stayed at ~92%).  With the stable catalogue
        # on (the product default) the first claim's catalogue is already the
        # strict superset of every node's tools, so pinning it keeps *all*
        # capability while making the bytes identical for the whole run.
        bootstrap_envelope = envelope
        if stable_catalog:
            pinned_catalog = _run_stable_bootstrap_catalog(
                agent_role=str(task.get("agent_role") or "supervisor"),
                tools_path=str(config.tools_path),
                mcp_servers_path=str(config.mcp_servers_path or "runtime/config/mcp-connectors.yaml"),
            )
            if pinned_catalog:
                pinned_catalog = _filter_tool_catalog_for_objectives(
                    pinned_catalog,
                    excluded_tool_ids=objective_excluded_tool_ids,
                )
                # `_direct_model_tools` also reads `node_phase` (and the phase
                # filters inside it) straight off the envelope, which is why the
                # payload kept changing at node transitions even with the
                # catalogue pinned: same tool *count* (46), different bytes, and
                # those boundaries still credited only 9-14%.  Pin the phase to
                # the same canonical value the pinned catalogue was built for.
                bootstrap_envelope = {
                    **envelope,
                    "tool_catalog": pinned_catalog,
                    "node_phase": "web_surface_assessment",
                    # Marks this payload as the run's *starting kit*: the helper must
                    # not re-append the harness/required sets, or the payload grows
                    # back to the whole catalogue.
                    "resident_tool_core": True,
                }
        tools.extend(
            _direct_model_tools(
                envelope=bootstrap_envelope,
                registry=runtime.registry,
                cap=RESIDENT_TOOL_CAP,
            )
        )
    # Strict providers reject duplicate function names. Built-in harness tools
    # must win over any catalog/registry row that shadows them, and every name
    # must appear exactly once in the payload sent to the model.
    deduped_tools, duplicate_tool_names = _dedupe_model_tools(tools)
    if duplicate_tool_names:
        logging.getLogger(__name__).warning(
            "Duplicate tool schema names were dropped before the model call: %s",
            duplicate_tool_names,
        )
    tools = deduped_tools
    # Capability completeness: no retired node vocabulary reorders the tool
    # payload. Anything the payload cap trims stays reachable via
    # tool_search/tool_call.
    stable_catalog = bool(config.stable_tool_catalog) or stable_tool_catalog_enabled()
    first_llm_turn = 1
    tool_schema_hash = _tool_schema_fingerprint(tools)
    recorded_schema_hash = str((task.get("metadata") or {}).get("tool_schema_hash") or "")
    if not recorded_schema_hash:
        task_metadata = dict(task.get("metadata") or {})
        task_metadata["tool_schema_hash"] = tool_schema_hash
        task = {**task, "metadata": task_metadata}
    assembly["recorded_tool_schema_hash"] = recorded_schema_hash
    stable_catalog_violation = bool(
        stable_catalog and recorded_schema_hash and recorded_schema_hash != tool_schema_hash
    )
    if stable_catalog_violation:
        # Invariant guard: with the stable catalogue on, the tool bytes must not
        # change inside a run.  Surfacing it as an event keeps the violation
        # visible in the run's event stream instead of silently costing cache.
        _post_tool_loop_turn(
            client,
            config,
            task_path=task_path,
            task=task,
            lease_id=lease_id,
            worker_id=worker_id,
            holder_id=holder_id,
            execution_id=execution_id,
            turn_index=first_llm_turn,
            llm_message={"role": "assistant", "content": "Tool catalog instability detected."},
            status="running",
            summary="Stable tool catalog changed between calls in one run.",
            next_action="investigate_tool_filtering_cache",
            update_task=False,
            release_lease=False,
            metadata={
                "tool_schema_hash": tool_schema_hash,
                "recorded_tool_schema_hash": recorded_schema_hash,
                "stable_tool_catalog": True,
                "stable_tool_catalog_violation": True,
            },
        )
        first_llm_turn += 1
    elif recorded_schema_hash and recorded_schema_hash != tool_schema_hash:
        task_metadata = dict(task.get("metadata") or {})
        task_metadata["tool_schema_hash"] = tool_schema_hash
        task_metadata["tool_catalog_refreshed"] = True
        task = {**task, "metadata": task_metadata}
        _post_tool_loop_turn(
            client,
            config,
            task_path=task_path,
            task=task,
            lease_id=lease_id,
            worker_id=worker_id,
            holder_id=holder_id,
            execution_id=execution_id,
            turn_index=first_llm_turn,
            llm_message={"role": "assistant", "content": "Tool catalog refreshed."},
            status="running",
            summary="Tool catalog manifest changed; direct schemas were rebuilt.",
            next_action="continue_with_refreshed_tool_schemas",
            update_task=True,
            release_lease=False,
            metadata={
                "tool_schema_hash": tool_schema_hash,
                "tool_catalog_refreshed": True,
                "recorded_tool_schema_hash": recorded_schema_hash,
            },
        )
        first_llm_turn += 1
    return messages, tools, first_llm_turn, tool_schema_hash, task, assembly


def _claim_task_and_resolve_provider(client: Any, config: AgentWorkerRunnerConfig, runner_id: str, task: dict[str, Any], trace: Any) -> tuple:
    task_id = str(task.get("task_id") or "")
    if not task_id:
        raise ValueError("claimed task payload did not contain task_id")
    clear_agent_task_interrupt(config.engagement_id, task_id)
    claim_started_at = time.monotonic()
    claimed_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    profile_max_tool_calls = safe_int(
        claimed_metadata.get("profile_max_tool_calls"),
        default=0,
    )
    # 2.3: an explicit subagent budget materializes as per-claim caps for the
    # rest of this claim (turn / total-turn / wall-clock / tool wall-clock /
    # lease TTL).  The profile values are authoritative minimums.
    config = _apply_subagent_budget_to_config(config, task)
    lease = task.get("lease") if isinstance(task.get("lease"), dict) else {}
    lease_id = str(lease.get("lease_id") or task.get("lease_id") or "")
    worker_id = str(lease.get("worker_id") or task.get("worker_kind") or runner_id)
    holder_id = str(lease.get("holder_id") or runner_id)
    engagement = quote(config.engagement_id, safe="")
    task_path = f"/engagements/{engagement}/agent-runtime/tasks/{quote(task_id, safe='')}"

    trace.stage = "context_assembly"
    envelope = _load_task_execution_envelope(client, config, task=task, task_path=task_path)
    execution_id = str(envelope.get("execution_id") or "")
    trace.execution_id = execution_id
    trace.stage = "model_provider_resolution"
    runtime = _TaskToolRuntime(client=client, config=config, task=task, envelope=envelope)
    provider, provider_meta = _build_task_provider(client, config, task=task, envelope=envelope)
    provider_meta = _apply_subagent_token_budget(provider_meta, task)
    trace.provider = str(provider_meta.get("provider") or "")
    trace.model = str(provider_meta.get("model") or "")
    trace.route = str(provider_meta.get("selected_route") or "")

    # 2.3 durable TTL: the first claim stamps an absolute deadline; a later
    # claim that starts after it fails the subagent with a structured report
    # to the parent instead of re-claiming forever.
    subagent_budget_ttl = safe_int(_subagent_budget(task).get("ttl_seconds"), default=0)
    return (
        task_id,
        claim_started_at,
        claimed_metadata,
        profile_max_tool_calls,
        config,
        lease_id,
        worker_id,
        holder_id,
        engagement,
        task_path,
        envelope,
        execution_id,
        runtime,
        provider,
        provider_meta,
        subagent_budget_ttl,
    )


def _recovery_claim_turn_cap(task_metadata: dict[str, Any], default_cap: int) -> int:
    """Bound an explicit node-budget recovery claim to three model calls."""

    if bool(task_metadata.get("node_budget_recovery")):
        return min(default_cap, 3)
    return default_cap


def _host_target_loop_task_status(loop_status: str) -> str:
    """Project the Host loop outcome onto the runtime task vocabulary.

    ``budget_exhausted`` is an operator decision point with retained evidence,
    not a runtime failure.  Labelling the task ``failed`` made a healthy Agent
    session look like a broken component and hid the raise-budget/fork/close
    choice on the task board.
    """

    return {
        "finished": "completed",
        "waiting_gate": "waiting_user",
        "waiting_subagent": "waiting_agent",
        "budget_exhausted": "waiting_user",
        "cancelled": "cancelled",
        "failed": "failed",
    }.get(str(loop_status or ""), "failed")


def _host_target_provider_recovery(
    loop_status: str,
    reason: str,
    retry_count: int,
) -> dict[str, Any]:
    """Classify a provider failure without turning a recoverable Host run into failed."""

    if str(loop_status or "") != "failed":
        return {
            "failure": {},
            "transient_retry": False,
            "provider_paused": False,
        }
    failure = _classify_model_call_failure(
        RuntimeError(str(reason or "host_target_loop_failed"))
    )
    retryable = bool(failure.get("retryable"))
    auto_retry = retryable and bool(failure.get("auto_retry", True))
    return {
        "failure": failure,
        "transient_retry": auto_retry and max(0, int(retry_count)) < 5,
        "provider_paused": retryable and not auto_retry,
    }


def _run_claimed_task_impl(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    runner_id: str,
    task: dict[str, Any],
    trace: _TaskExecutionTrace,
    stop_requested: Any = lambda: False,
) -> AgentWorkerTaskSummary:
    (
        task_id,
        claim_started_at,
        claimed_metadata,
        profile_max_tool_calls,
        config,
        lease_id,
        worker_id,
        holder_id,
        engagement,
        task_path,
        envelope,
        execution_id,
        runtime,
        provider,
        provider_meta,
        subagent_budget_ttl,
    ) = _claim_task_and_resolve_provider(client, config, runner_id, task, trace)
    claim_token_budget = safe_int(
        provider_meta.get("per_run_token_budget"),
        default=0,
    )
    if subagent_budget_ttl > 0:
        deadline_epoch = _safe_float(claimed_metadata.get("subagent_budget_deadline_epoch"), default=0.0)
        if not deadline_epoch:
            deadline_epoch = time.time() + subagent_budget_ttl
            try:
                client.post_json(
                    f"{task_path}:update",
                    {
                        "actor_id": config.actor_id,
                        "status": None,
                        "summary": "",
                        "next_action": "",
                        "metadata": {"subagent_budget_deadline_epoch": deadline_epoch},
                    },
                )
            except Exception:  # noqa: BLE001 - best effort; the next claim re-stamps.
                pass
        elif time.time() > deadline_epoch:
            ttl_summary = _localized(
                envelope,
                "子 Agent 已达到独立 TTL 预算，任务已失败并回报父级。",
                "The subagent reached its independent TTL budget; the task failed and reported to the parent.",
            )
            ttl_next_action = _localized(
                envelope,
                "请重新派发更聚焦的子 Agent，或提高其 TTL 预算后继续。",
                "Respawn a more focused subagent or raise its TTL budget to continue.",
            )
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=0,
                llm_message={"role": "assistant", "content": ttl_summary},
                status="failed",
                summary=ttl_summary,
                next_action=ttl_next_action,
                failure_attribution={
                    "category": "subagent_budget_exhausted",
                    "blockers": ("subagent_ttl_exceeded",),
                },
                repair_actions=("raise_subagent_ttl_or_spawn_focused_retry",),
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "subagent_budget_exceeded": True,
                    "subagent_budget_exceeded_kind": "ttl_seconds",
                    "subagent_budget_deadline_epoch": deadline_epoch,
                    "subagent_budget": _subagent_budget(task),
                },
            )
            return AgentWorkerTaskSummary(
                task_id=task_id,
                agent_role=str(task.get("agent_role") or ""),
                worker_kind=str(task.get("worker_kind") or ""),
                host_run_id=str(task.get("host_run_id") or ""),
                lease_id=lease_id,
                status="failed",
                turn_count=0,
                tool_call_count=0,
                envelope_count=0,
                summary=ttl_summary,
                next_action=ttl_next_action,
                blocker="subagent_ttl_exceeded",
                execution_id=execution_id,
                llm_provider=str(provider_meta.get("provider") or ""),
                llm_model=str(provider_meta.get("model") or ""),
                dry_run_llm=_effective_dry_run_llm(config),
                execute_tools=config.execute_tools,
                mission_id=str(task.get("mission_id") or ""),
                conversation_id=str(task.get("conversation_id") or ""),
                graph_run_id=str(task.get("graph_run_id") or ""),
            )
    trace.stage = "prompt_assembly"
    (
        messages,
        tools,
        first_llm_turn,
        tool_schema_hash,
        task,
        prompt_assembly,
    ) = _assemble_claimed_task_messages_and_tools(
        envelope,
        task,
        config,
        runtime,
        client,
        task_path,
        lease_id,
        worker_id,
        holder_id,
        execution_id,
    )
    transcript_turn_start = len(messages)
    if bool((task.get("metadata") or {}).get("host_target_loop")):
        trace.stage = "host_target_loop"
        judge_task = {
            **task,
            "agent_role": "evidence_judge",
            "worker_kind": "evidence_judge",
        }
        judge_provider, judge_provider_meta = _build_task_provider(
            client,
            config,
            task=judge_task,
            envelope=envelope,
        )
        loop_result = run_host_target_session(
            client=client,
            config=config,
            task=task,
            envelope=envelope,
            runtime=runtime,
            provider=provider,
            provider_meta=provider_meta,
            judge_provider=judge_provider,
            judge_provider_meta=judge_provider_meta,
            tools=tools,
            max_turns=config.max_turns_per_task,
        )
        if loop_result.status == "superseded_duplicate":
            # This claim does not own the target loop.  It must never publish a
            # final turn or terminal Host status: doing so previously converted
            # a healthy long-running Host session into ``failed`` merely because
            # a second runner reached the process-local ownership guard.
            duplicate_summary = (
                "Duplicate Host runner exited without modifying the authoritative "
                f"run: {loop_result.reason or 'another runner already owns this run'}."
            )
            return AgentWorkerTaskSummary(
                task_id=task_id,
                agent_role=str(task.get("agent_role") or ""),
                worker_kind=str(task.get("worker_kind") or ""),
                host_run_id=str(task.get("host_run_id") or ""),
                lease_id=lease_id,
                status="superseded_duplicate",
                turn_count=loop_result.state.turn_index,
                tool_call_count=len(loop_result.state.recent_results),
                envelope_count=len(loop_result.state.evidence_refs),
                summary=duplicate_summary,
                next_action="do_not_duplicate_host_runner",
                blocker=loop_result.reason or "host_run_already_has_active_runner",
                execution_id=execution_id,
                llm_provider=str(provider_meta.get("provider") or ""),
                llm_model=str(provider_meta.get("model") or ""),
                dry_run_llm=_effective_dry_run_llm(config),
                execute_tools=config.execute_tools,
                mission_id=str(task.get("mission_id") or ""),
                conversation_id=str(task.get("conversation_id") or ""),
                graph_run_id=str(task.get("graph_run_id") or ""),
            )
        host_recovery = _host_target_provider_recovery(
            loop_result.status,
            loop_result.reason,
            safe_int(
                (task.get("metadata") or {}).get(
                    "model_call_transient_retry_count"
                ),
                default=0,
            ),
        )
        host_provider_failure = dict(host_recovery["failure"])
        host_transient_retry = bool(host_recovery["transient_retry"])
        host_provider_paused = bool(host_recovery["provider_paused"])
        status = (
            "ready"
            if host_transient_retry
            else "deferred"
            if host_provider_paused
            else _host_target_loop_task_status(loop_result.status)
        )
        next_action = {
            "finished": "host_target_loop_finished",
            "waiting_gate": "review_host_target_gate",
            "waiting_subagent": "wait_for_subagent_result",
            "budget_exhausted": "host_target_loop_budget_exhausted",
            "cancelled": "host_run_cancelled",
            "failed": "inspect_host_target_loop_failure",
        }.get(loop_result.status, "inspect_host_target_loop_failure")
        if host_transient_retry:
            next_action = "retry_after_transient_model_error"
        elif host_provider_paused:
            next_action = "resume_after_provider_recovery"
        summary = (
            f"Persistent Host target loop {loop_result.status}: "
            f"{loop_result.reason or 'terminal state reached'}. "
            f"turns={loop_result.state.turn_index}, "
            f"obligations={len(loop_result.state.obligations)}, "
            f"evidence={len(loop_result.state.evidence_refs)}."
        )
        if host_transient_retry or host_provider_paused:
            summary = (
                "Host target Agent paused after a transient model-provider failure; "
                f"retryable={bool(host_provider_failure.get('retryable'))}, "
                f"provider_retry_count={safe_int((task.get('metadata') or {}).get('model_call_transient_retry_count'), default=0) + 1}."
            )
        # Persist the final audit turn while the lease/task are still writable.
        # The target-loop completion endpoint terminal-closes this task; doing
        # this in the opposite order made the final turn arrive against a
        # cancelled task and produce repeated HTTP 400s after a valid run.
        final_turn_error: BaseException | None = None
        try:
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=max(1, loop_result.state.turn_index),
                llm_message={"role": "assistant", "content": summary},
                status=status,
                summary=summary,
                next_action=next_action,
                failure_attribution=(
                    {
                        "category": host_provider_failure.get(
                            "category",
                            "llm_provider_transient_error",
                        ),
                        "retryable": True,
                        "failure_stage": "model_call",
                        "blockers": (),
                    }
                    if host_transient_retry or host_provider_paused
                    else {"category": loop_result.reason or "host_target_loop_failed"}
                    if status == "failed"
                    else {}
                ),
                repair_actions=(
                    ("retry_agent_worker_task",)
                    if host_transient_retry or host_provider_paused
                    else ("inspect_host_target_checkpoint",)
                    if status == "failed"
                    else ()
                ),
                # The terminal checkpoint keeps the runtime task writable until
                # this audit row is persisted.  Closing the task here also
                # releases the worker lease; target-loop completion closes the
                # Host run immediately afterwards.
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "target_phase": loop_result.state.phase_label,
                    "host_target_phase_label": loop_result.state.phase_label,
                    "agent_loop": "host_target_session_v1",
                    "host_target_loop_status": loop_result.status,
                    "host_target_loop_reason": loop_result.reason,
                    "host_target_turn_index": loop_result.state.turn_index,
                    "host_target_open_obligation_ids": list(
                        open_obligation_ids(loop_result.state)
                    )[:64],
                    "host_target_model_usage": dict(loop_result.state.model_usage),
                    "model_call_auto_retry": host_transient_retry,
                    "model_call_provider_pause": host_provider_paused,
                    "model_call_transient_retry_count": safe_int(
                        (task.get("metadata") or {}).get(
                            "model_call_transient_retry_count"
                        ),
                        default=0,
                    )
                    + (1 if host_transient_retry else 0),
                },
            )
        except Exception as exc:  # noqa: BLE001 - completion remains authoritative.
            final_turn_error = exc
        if not (host_transient_retry or host_provider_paused):
            complete_host_target_session(
                client=client,
                task=task,
                result=loop_result,
            )
        if final_turn_error is not None:
            print(
                "[worker] final host-target audit turn could not be recorded: "
                f"{type(final_turn_error).__name__}: {final_turn_error}",
                flush=True,
            )
        return AgentWorkerTaskSummary(
            task_id=task_id,
            agent_role=str(task.get("agent_role") or ""),
            worker_kind=str(task.get("worker_kind") or ""),
            host_run_id=str(task.get("host_run_id") or ""),
            lease_id=lease_id,
            status=status,
            turn_count=loop_result.state.turn_index,
            tool_call_count=len(loop_result.state.recent_results),
            envelope_count=len(loop_result.state.evidence_refs),
            summary=summary,
            next_action=next_action,
            blocker=loop_result.reason if status == "failed" else "",
            execution_id=execution_id,
            llm_provider=str(provider_meta.get("provider") or ""),
            llm_model=str(provider_meta.get("model") or ""),
            dry_run_llm=_effective_dry_run_llm(config),
            execute_tools=config.execute_tools,
            mission_id=str(task.get("mission_id") or ""),
            conversation_id=str(task.get("conversation_id") or ""),
            graph_run_id=str(task.get("graph_run_id") or ""),
        )
    # Persistence starts at this claim's own volatile block, so the block is
    # replayed as part of the append-only transcript instead of being re-sent
    # ahead of it (which would break the prefix on every node change).
    transcript_persist_from = int(prompt_assembly.get("persist_from") or transcript_turn_start)
    transcript_prefix_start = int(prompt_assembly.get("prefix_length") or 0)
    claim_context_compacted = False
    total_tool_calls = 0
    total_tool_seconds = 0.0
    total_envelopes = 0
    total_llm_tokens = 0
    # What this claim has spent in the part of the usage a prompt cache cannot
    # discount, so the engagement-wide cap can be enforced from inside the loop.
    engagement_uncached_tokens = 0
    # ``None`` means the platform published no number for this claim: no cap is
    # armed, or the reading was unavailable.  Never read that as zero.
    engagement_uncached_remaining = _engagement_uncached_remaining_from_envelope(envelope)
    task_metadata_at_claim = (
        task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    )
    token_budget_finalization_started = bool(
        task_metadata_at_claim.get("token_budget_finalization_started")
    )
    finalization_reopen_reason = _budget_finalization_reopen_reason(
        task_metadata_at_claim,
        token_budget=claim_token_budget,
        engagement_uncached_remaining=engagement_uncached_remaining,
    )
    if finalization_reopen_reason:
        # The previous claim had entered settlement, but the operator has now
        # raised the exact budget that caused it.  Clear the sticky latch so
        # this same task can continue; the new budget will create a new
        # settlement baseline later if it is spent.
        token_budget_finalization_started = False
        task_metadata_at_claim["token_budget_finalization_started"] = False
        task_metadata_at_claim["budget_finalization_reopen_reason"] = (
            finalization_reopen_reason
        )
        task_metadata_at_claim["budget_finalization_reopened_at"] = (
            datetime.now(timezone.utc).isoformat()
        )
    elif token_budget_finalization_started:
        # A prior claim reached the reserve and needs a final contract.  Keep
        # that state across the claim boundary instead of letting the new claim
        # reopen the proof loop with a fresh tool batch.
        tools = _budget_finalization_tools(
            tools,
            explicit_subagent=_subagent_budget_explicit(task),
        )
        messages = _sanitize_tool_message_pairs(messages)
        messages.append(_budget_finalization_message())
    turns_since_progress = 0
    # evidence id -> recorded artifact, accumulated as tool batches run, so
    # the final judgement can be replayed against the artifact it cites.
    # A judging task never ran the probe itself, so the platform's
    # ``input_evidence_records`` seed the index first: an empty index is not the
    # same fact as a missing record.
    evidence_artifacts, persisted_evidence_reads = _initial_evidence_artifacts_and_reads(
        envelope,
        task,
    )
    # evidence ids this task actually opened with resource_read, so a
    # judgement can only cite what the judge looked at.
    evidence_reads: set[str] = set(persisted_evidence_reads)
    last_stall_nudge_turn = 0
    consecutive_failed_turns = 0
    last_replan_turn = 0
    last_degradation_turn = 0
    degradation: dict[str, Any] | None = None
    claimed_tool_ids: set[str] = set()
    successful_tool_ids: set[str] = set()
    evidence_aliases = _load_persisted_evidence_aliases(task)
    evidence_aliases.update(_toolenv_aliases_for_evidence_ids(evidence_artifacts))
    route_meta: dict[str, Any] | None = None
    final_status = "deferred"
    final_summary = ""
    final_next_action = ""
    final_blocker = ""
    last_turn_index = 0
    failed_call_attempts: dict[str, int] = {}
    # C58: the other half of "no progress".  ``failed_call_attempts`` catches a call
    # that keeps *failing*; this catches a call that keeps *succeeding* and returning
    # nothing new.  Measured 2026-09-18 on the controlled run: the surface task called
    # the same HTTP probe three turns running and then fell back to meta-tools for four
    # more, and no reading marked the turn -- ``failed_turn_count=1`` while
    # ``loop_iteration_count=0``, because the model was never told anything was wrong.
    successful_call_attempts: dict[str, int] = {}
    evidence_ids_seen: set[str] = set()
    identical_success_turns = 0
    repeated_tool_ids: set[str] = set()
    pending_reflection: dict[str, Any] | None = None
    # Serialized prompt the next call's prefix is measured against (see
    # _prompt_prefix_diagnostics).  A run-agent claim starts from the previous
    # claim's final prompt, reconstructed as [claim prefix, durable transcript]
    # -- under the append-only contract that IS the previous prompt, so a claim
    # boundary is measured as an append instead of an unmeasured first call.
    previous_prompt_serialized: str | None = prompt_assembly.get("baseline_prompt")
    baseline_kind = "previous_claim" if previous_prompt_serialized else "none"
    steering_cursor = _latest_engagement_event_cursor(client, config.engagement_id)

    trace.stage = "approved_tool_replay"
    approved_replay = _replay_approved_tool_actions(
        client,
        config,
        task_path=task_path,
        task=task,
        runtime=runtime,
        messages=messages,
        lease_id=lease_id,
        worker_id=worker_id,
        holder_id=holder_id,
        execution_id=execution_id,
        provider_meta=provider_meta,
        runner_id=runner_id,
    )
    if approved_replay is not None:
        total_tool_calls += approved_replay["tool_call_count"]
        total_envelopes += approved_replay["envelope_count"]
        first_llm_turn = approved_replay["next_turn_index"]
        if approved_replay["status"] == "waiting_user":
            replay_summary = _localized(
                envelope,
                "已批准的工具能力未能被消费，Agent 仍暂停并等待审核。",
                "The approved tool capability could not be consumed; Agent remains paused for review.",
            )
            return AgentWorkerTaskSummary(
                task_id=task_id,
                agent_role=str(task.get("agent_role") or ""),
                worker_kind=str(task.get("worker_kind") or ""),
                host_run_id=str(task.get("host_run_id") or ""),
                lease_id=lease_id,
                status="waiting_user",
                turn_count=max(1, first_llm_turn - 1),
                tool_call_count=total_tool_calls,
                envelope_count=total_envelopes,
                summary=replay_summary,
                next_action=_localized(
                    envelope,
                    "请审核新生成的工具操作确认项，或在恢复持久化任务状态后重试。",
                    "Review the renewed tool gate or retry after restoring the durable task state.",
                ),
                blocker=str(approved_replay.get("blocker") or "approved_tool_gate_not_consumed"),
                execution_id=execution_id,
                llm_provider=str(provider_meta.get("provider") or ""),
                llm_model=str(provider_meta.get("model") or ""),
                dry_run_llm=_effective_dry_run_llm(config),
                execute_tools=config.execute_tools,
                mission_id=str(task.get("mission_id") or ""),
                conversation_id=str(task.get("conversation_id") or ""),
                graph_run_id=str(task.get("graph_run_id") or ""),
            )

    claim_worker_kind = str(task.get("worker_kind") or "")
    task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    repair_only_claim = _repair_only_claim(task_metadata)
    per_claim_turn_cap = _bounded_stage1_turn_cap(claim_worker_kind, config.max_turns_per_task)
    claim_host_node = str(
        task_metadata.get("target_phase") or task_metadata.get("host_stage_node") or ""
    )
    if claim_host_node:
        per_claim_turn_cap = _host_stage_turn_cap(claim_host_node, per_claim_turn_cap)
    per_claim_turn_cap = _recovery_claim_turn_cap(task_metadata, per_claim_turn_cap)
    is_coverage_fanout = _is_coverage_fanout_task(task_metadata)
    if is_coverage_fanout:
        # Coverage-fanout validators are scoped to exactly one channel and must
        # batch independent probes, but a stateful channel (login -> read form ->
        # mutate -> read back) still needs a bounded multi-step chain.  Three
        # turns forced CSRF to a contract-only segment before it could execute
        # the chain; ten allowed the model to wander through wrapper artifacts.
        # Six is the bounded middle: enough for a stateful chain, low enough to
        # prevent a single validator from starving its siblings.
        per_claim_turn_cap = _coverage_fanout_turn_cap(per_claim_turn_cap)
    repair_turns = 0
    if repair_only_claim:
        if _contract_repair_tools_allowed(task_metadata):
            specific_tool_instruction = _contract_repair_tool_instruction(task_metadata)
            messages.append(
                {
                    "role": "user",
                    "content": specific_tool_instruction or (
                        "Contract repair mode: the previous final response was missing evidence-backed contract "
                        "fields. FIRST re-emit the contract from observations already recorded, generating the "
                        "required stable ids (e.g. command_primitive:<id>, l5_impact:<id>) and citing the "
                        "tool-envelope evidence_ref_ids you already have - do not re-run completed probes. "
                        "Only execute a NEW bounded probe if you genuinely lack the evidence (e.g. sqlmap_safe_probe "
                        "for sqli, ffuf/curl for discovery, browser_verify for rendered pages); then record its "
                        "target-bound evidence refs and emit the complete final JSON contract."
                    ),
                }
            )
        else:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Contract repair mode: tool calls are disabled. The previous final response was missing the "
                        "required output contract. Emit the complete final JSON contract now using the observations "
                        "already recorded; do not call tools."
                    ),
                }
            )

    for turn_index in range(first_llm_turn, per_claim_turn_cap + 1):
        runtime.turn_index = turn_index
        trace.turn_index = turn_index
        trace.stage = "model_call_preflight"
        run_budget_blocker = _run_agent_budget_blocker(task, provider_meta)
        # --- Phase 1/5: turn preflight (run/tool/token budget, steering, compaction, replan) ---
        if run_budget_blocker:
            node_budget_blocker = run_budget_blocker.startswith(
                ("host_stage_node_", "target_phase_")
            )
            if node_budget_blocker and not bool(task_metadata.get("tool_budget_exhausted_force_final")):
                _node_id = target_task_phase(task)
                _node_calls = safe_int(
                    phase_usage_totals(task, "model_call_count").get(_node_id),
                    default=0,
                )
                final_status = "ready"
                final_summary = _localized(
                    envelope,
                    f"Host 节点 {_node_id} 已达到节点预算（{_node_calls} 次模型调用）；"
                    "转入只输出最终契约的收尾段，先交付已积累的目标证据。",
                    f"Host node {_node_id} reached its node budget ({_node_calls} model calls); "
                    "switching to a final-contract-only segment to deliver the target evidence already recorded.",
                )
                final_next_action = "emit_final_json_contract"
                final_blocker = run_budget_blocker
                _post_tool_loop_turn(
                    client,
                    config,
                    task_path=task_path,
                    task=task,
                    lease_id=lease_id,
                    worker_id=worker_id,
                    holder_id=holder_id,
                    execution_id=execution_id,
                    turn_index=turn_index,
                    llm_message={"role": "assistant", "content": final_summary},
                    status=final_status,
                    summary=final_summary,
                    next_action=final_next_action,
                    failure_attribution={},
                    repair_actions=("emit_final_contract_from_recorded_observations",),
                    update_task=True,
                    release_lease=True,
                    metadata={
                        "provider": provider_meta,
                        "route": route_meta,
                        "runner_id": runner_id,
                        (
                            "target_phase"
                            if uses_target_task_contract(task)
                            else "host_stage_node"
                        ): _node_id,
                        phase_usage_key(task, "model_call_count", for_write=True): phase_usage_totals(
                            task, "model_call_count"
                        ),
                        phase_usage_key(task, "uncached_tokens", for_write=True): phase_usage_totals(
                            task, "uncached_tokens"
                        ),
                        "node_budget_force_final": True,
                        "tool_budget_exhausted_force_final": True,
                    },
                )
                break
            final_status = "blocked"
            _used_tokens = safe_int(
                (task.get("metadata") or {}).get("run_cumulative_llm_tokens"), default=0
            )
            _used_tools = safe_int(
                (task.get("metadata") or {}).get("run_cumulative_tool_calls"), default=0
            )
            if node_budget_blocker:
                _node_id = target_task_phase(task)
                _node_calls = safe_int(
                    phase_usage_totals(task, "model_call_count").get(_node_id),
                    default=0,
                )
                final_summary = _localized(
                    envelope,
                    f"Host 节点 {_node_id} 已达到节点预算（{_node_calls} 次模型调用），"
                    f"停止重复执行并记录 coverage gap（触发：{run_budget_blocker}）。",
                    f"Host node {_node_id} reached its node budget ({_node_calls} model calls); "
                    f"repeated execution stopped and a coverage gap was recorded (trigger: {run_budget_blocker}).",
                )
                final_next_action = "continue_host_target_loop_or_record_gap"
            else:
                final_summary = _localized(
                    envelope,
                    f"本次 run 已耗尽 run 级预算（{_used_tokens} tokens / {_used_tools} 次工具调用，"
                    f"触发：{run_budget_blocker}），已暂停等待操作员审核。",
                    f"This run exhausted its run-level budget "
                    f"({_used_tokens} tokens / {_used_tools} tool calls; trigger: {run_budget_blocker}); "
                    "paused for operator review.",
                )
                final_next_action = _localized(
                    envelope,
                    "请在会话中批准更高的 run 预算，或关闭本次 run 并基于当前 findings 生成报告。",
                    "Approve a higher run budget in the conversation, or close the run with a report from current findings.",
                )
            final_blocker = run_budget_blocker
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message={"role": "assistant", "content": final_summary},
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={
                    "category": "node_budget_exhausted" if node_budget_blocker else "token_budget_exhausted",
                    "blockers": (run_budget_blocker,),
                },
                repair_actions=(
                    ("continue_host_graph_with_coverage_gap",)
                    if node_budget_blocker
                    else ("raise_run_token_budget_or_finalize_report",)
                ),
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "route": route_meta,
                    "runner_id": runner_id,
                    "run_budget_exhausted": True,
                    "run_cumulative_llm_tokens": safe_int(
                        (task.get("metadata") or {}).get("run_cumulative_llm_tokens"), default=0
                    ),
                    (
                        "target_phase"
                        if uses_target_task_contract(task)
                        else "host_stage_node"
                    ): target_task_phase(task),
                    phase_usage_key(task, "model_call_count", for_write=True): phase_usage_totals(
                        task, "model_call_count"
                    ),
                    phase_usage_key(task, "uncached_tokens", for_write=True): phase_usage_totals(
                        task, "uncached_tokens"
                    ),
                    "node_budget_exhausted": node_budget_blocker,
                },
            )
            break
        steering_messages, steering_cursor, pause_requested = _poll_operator_steering_messages(
            client,
            engagement_id=config.engagement_id,
            conversation_id=str(task.get("conversation_id") or ""),
            after_event_id=steering_cursor,
        )
        if steering_messages:
            messages.extend(_bound_turn_messages(steering_messages))
        if pause_requested:
            final_status = "deferred"
            final_summary = _localized(
                envelope,
                "Agent 已在当前工具轮结束后的安全边界暂停。",
                "The Agent paused at the safe boundary after the current tool turn.",
            )
            final_next_action = _localized(
                envelope,
                "请在会话中输入调整指令并继续；该指令会进入下一轮 Worker 上下文。",
                "Enter steering guidance in the conversation and continue; it will be included in the next Worker context.",
            )
            final_blocker = "operator_pause"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message={"role": "assistant", "content": final_summary},
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={"category": "operator_pause", "blockers": ("operator_pause",)},
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "cooperative_pause": True,
                    "steering_message_count": len(steering_messages),
                },
            )
            break
        if (
            config.max_tool_wall_clock_seconds > 0
            and total_tool_seconds >= config.max_tool_wall_clock_seconds
        ):
            cancelled_jobs = runtime.cancel_background_jobs()
            final_status = "failed"
            final_summary = _localized(
                envelope,
                "Agent worker 工具累计执行时间已达本次认领预算上限，已取消后台任务并释放任务。",
                "Agent worker cumulative tool execution time reached the per-claim budget; background jobs were cancelled and the task was released.",
            )
            final_next_action = _localized(
                envelope,
                "缩小工具范围、使用更短时间超时或分批处理，再继续任务。",
                "Narrow the tool scope, use shorter timeouts, or split the work into smaller tasks before continuing.",
            )
            final_blocker = "tool_wall_clock_exceeded"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message={"role": "assistant", "content": final_summary},
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={
                    "category": "tool_budget_exhausted",
                    "blockers": (final_blocker,),
                },
                repair_actions=("narrow_tool_scope_or_split_task",),
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "route": route_meta,
                    "runner_id": runner_id,
                    "tool_wall_clock_seconds": round(total_tool_seconds, 3),
                    "max_tool_wall_clock_seconds": config.max_tool_wall_clock_seconds,
                    "cancelled_background_jobs": cancelled_jobs,
                },
            )
            break
        token_budget = safe_int(provider_meta.get("per_run_token_budget"), default=0)
        subagent_budget_policy = BudgetPolicy.from_mapping(_subagent_budget(task))
        if subagent_budget_policy.max_tokens and subagent_budget_policy.max_tokens > 0:
            token_budget = (
                min(token_budget, subagent_budget_policy.max_tokens)
                if token_budget > 0
                else subagent_budget_policy.max_tokens
            )
        max_output_tokens = safe_int(provider_meta.get("max_output_tokens"), default=0)
        max_context_tokens = safe_int(provider_meta.get("max_context_tokens"), default=0)
        context_compacted = False
        # The per-run token budget is a hard stop, separate from the context
        # window. Once cumulative usage has reached it, do not issue another
        # provider request even though the live transcript still fits the
        # model context window. Compaction itself keys off the context window
        # so a fitting transcript keeps a byte-stable prefix for cache hits.
        messages = _sanitize_tool_message_pairs(messages)
        estimated_request_tokens = _estimate_llm_request_tokens(
            messages, tools, max_output_tokens=max_output_tokens
        )
        node_context_budget = _host_stage_node_context_budget(claim_host_node)
        node_context_compacted = False
        estimated_node_input_tokens = (
            _estimate_llm_input_tokens(messages, tools)
            if node_context_budget > 0
            else 0
        )
        if node_context_budget > 0 and estimated_node_input_tokens > node_context_budget:
            messages, estimated_request_tokens, node_context_compacted = (
                _compact_message_history_preserving_durable_prefix(
                    messages,
                    tools,
                    budget_tokens=node_context_budget,
                    max_output_tokens=max_output_tokens,
                    preferred_preamble=max(2, transcript_persist_from),
                    fallback_preamble=max(2, transcript_prefix_start),
                    input_only=True,
                )
            )
            context_compacted = context_compacted or node_context_compacted
            if messages is None:
                final_summary = _localized(
                    envelope,
                    f"Host 节点 {claim_host_node} 的上下文超出节点预算，压缩后仍无法放进 "
                    f"{node_context_budget} tokens；已停止请求并记录上下文缺口。",
                    f"Host node {claim_host_node} exceeded its node context budget and could not fit "
                    f"within {node_context_budget} tokens after compaction; the request was stopped and the gap recorded.",
                )
                _post_tool_loop_turn(
                    client,
                    config,
                    task_path=task_path,
                    task=task,
                    lease_id=lease_id,
                    worker_id=worker_id,
                    holder_id=holder_id,
                    execution_id=execution_id,
                    turn_index=max(1, turn_index),
                    llm_message={"role": "assistant", "content": final_summary},
                    status="blocked",
                    summary=final_summary,
                    next_action="narrow_node_inputs_or_record_gap",
                    failure_attribution={
                        "category": "node_context_oversized",
                        "blockers": ("node_context_oversized",),
                    },
                    repair_actions=("narrow_node_context_or_record_coverage_gap",),
                    update_task=True,
                    release_lease=True,
                    metadata={
                        "provider": provider_meta,
                        "runner_id": runner_id,
                        (
                            "target_phase"
                            if uses_target_task_contract(task)
                            else "host_stage_node"
                        ): claim_host_node,
                        "node_context_budget_tokens": node_context_budget,
                        "estimated_request_tokens": estimated_request_tokens,
                        (
                            "target_phase_context_oversized"
                            if uses_target_task_contract(task)
                            else "host_stage_node_context_oversized"
                        ): {claim_host_node: True},
                        "request_skipped": True,
                    },
                )
                break
        # Two budgets can forbid the next provider request, and the operator needs
        # to be told which one. The per-task budget is this role's allowance for one
        # claim; the engagement budget is the project's, and the pool gate that
        # enforces it can only stop *new* claims -- a claim already in flight would
        # otherwise spend its whole per-task allowance first (measured 2026-09-20:
        # 30 extra model calls past the gate). So it stops here too.
        engagement_budget_stop = (
            engagement_uncached_remaining is not None
            and engagement_uncached_tokens >= engagement_uncached_remaining
        )
        explicit_subagent = _subagent_budget_explicit(task)
        token_reserve = _settlement_token_reserve(
            token_budget,
            explicit_subagent=explicit_subagent,
        )
        if token_budget > 0:
            # A percentage alone is not enough when the current prompt is
            # already large.  Reserve at least one full estimated request, but
            # never more than a third of this claim's allowance.
            token_reserve = min(
                max(1, token_budget // 3),
                max(token_reserve, estimated_request_tokens),
            )
        engagement_reserve = (
            _settlement_token_reserve(
                int(engagement_uncached_remaining),
                explicit_subagent=explicit_subagent,
            )
            if engagement_uncached_remaining is not None
            else 0
        )
        proof_token_exceeded = (
            token_budget > 0
            and total_llm_tokens + estimated_request_tokens
            >= max(0, token_budget - token_reserve)
        )
        proof_engagement_exceeded = (
            engagement_uncached_remaining is not None
            and engagement_uncached_tokens
            >= max(0, engagement_uncached_remaining - engagement_reserve)
        )
        if (
            not token_budget_finalization_started
            and (proof_token_exceeded or proof_engagement_exceeded)
            and (token_budget <= 0 or total_llm_tokens + estimated_request_tokens <= token_budget)
        ):
            token_budget_finalization_started = True
            # The finalization turn is intentionally tool-free.  Keeping the
            # target from opening another experiment is more important than the
            # one-turn schema transition; the result is still the current
            # task's structured summary, not a silent truncation.
            tools = _budget_finalization_tools(
                tools,
                explicit_subagent=explicit_subagent,
            )
            messages = _sanitize_tool_message_pairs(messages)
            messages.append(_budget_finalization_message())
            estimated_request_tokens = _estimate_llm_request_tokens(
                messages,
                tools,
                max_output_tokens=max_output_tokens,
            )
            task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            task_metadata.update(
                {
                    "token_budget_finalization_started": True,
                    "token_budget_reserve_tokens": token_reserve,
                    "engagement_uncached_reserve_tokens": engagement_reserve,
                    "budget_finalization_per_run_token_budget": token_budget,
                    "budget_finalization_engagement_uncached_remaining": (
                        engagement_uncached_remaining
                        if engagement_uncached_remaining is not None
                        else -1
                    ),
                    "budget_finalization_reopened_at": "",
                    "budget_finalization_reopen_reason": "",
                    "budget_finalization_reason": (
                        "engagement_uncached_budget_reserve"
                        if proof_engagement_exceeded
                        else "token_budget_reserve"
                    ),
                }
            )
        if token_budget > 0 and total_llm_tokens + estimated_request_tokens > token_budget:
            messages = None
        elif engagement_budget_stop:
            messages = None
        else:
            messages, estimated_request_tokens, context_compacted = (
                _compact_message_history_preserving_durable_prefix(
                    messages,
                    tools,
                    budget_tokens=max_context_tokens,
                    max_output_tokens=max_output_tokens,
                    preferred_preamble=max(2, transcript_persist_from),
                    fallback_preamble=max(2, transcript_prefix_start),
                )
            )
            claim_context_compacted = claim_context_compacted or bool(context_compacted)
        if messages is None:
            if engagement_budget_stop:
                final_summary = _localized(
                    envelope,
                    "这个项目本次的未命中 token 额度已用完，Agent 在发起下一次模型请求前停下。",
                    "This run has spent the project's uncached-token budget; the Agent stopped before its next model request.",
                )
                final_next_action = _localized(
                    envelope,
                    "提高这个项目的额度后继续这个会话，或缩小任务范围。",
                    "Raise this project's budget and continue the session, or narrow the work.",
                )
                final_blocker = "engagement_uncached_budget_exhausted"
                failure_attribution = {
                    "category": "token_budget_exhausted",
                    "blockers": (final_blocker,),
                }
                repair_actions = ("adjust_runtime_quota", "retry_runtime_task")
            else:
                final_summary = _localized(
                    envelope,
                    "Agent worker 在发起下一次模型请求前停止，因为剩余 token 预算不足。",
                    "Agent worker stopped before the next model request because the remaining token budget was insufficient.",
                )
                final_next_action = _localized(
                    envelope,
                    "缩小任务上下文，或明确提高该角色的单任务 token 预算后重试。",
                    "Narrow the task context or explicitly raise the role's per-task token budget before retrying.",
                )
                final_blocker = "llm_token_budget_exhausted"
                failure_attribution = {
                    "category": "token_budget_exhausted",
                    "blockers": (final_blocker,),
                }
                repair_actions = ("narrow_context_or_raise_token_budget",)
            final_status = "failed"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=max(1, turn_index),
                llm_message={"role": "assistant", "content": final_summary},
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution=failure_attribution,
                repair_actions=repair_actions,
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "token_budget": token_budget,
                    "used_tokens": total_llm_tokens,
                    "estimated_request_tokens": estimated_request_tokens,
                    "request_skipped": True,
                    "context_compaction_attempted": True,
                    "context_compaction_insufficient": True,
                },
            )
            break
        if consecutive_failed_turns >= _REPLAN_FAILED_TURNS_THRESHOLD and turn_index > last_replan_turn:
            # G46: consecutive tool failures are a system-level replan signal,
            # not just a reflection hint.  The model must change hypothesis,
            # tool or route, or conclude honestly.
            messages.append(
                _replan_directive_message(
                    envelope,
                    (
                        f"The last {consecutive_failed_turns} tool turn(s) produced no successful call and no "
                        "new evidence. Change the hypothesis, tool, parameters or route, or conclude honestly "
                        "with repair_actions."
                    ),
                )
            )
            last_replan_turn = turn_index
        elif turns_since_progress >= _STALL_PROGRESS_THRESHOLD and turn_index > last_stall_nudge_turn:
            # G24: deterministic stall detection.  The model gets an explicit
            # system nudge to change tool/hypothesis or conclude honestly
            # instead of repeating identical calls.
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"== Stall detection ==\nNo new evidence or successful tool observation for "
                        f"{turns_since_progress} consecutive turns. Re-evaluate the approach: change the tool, "
                        "parameters or hypothesis, or conclude with an honest status (deferred/failed) and "
                        "repair_actions. Do not repeat identical calls."
                    ),
                }
            )
            last_stall_nudge_turn = turn_index
        last_turn_index = turn_index
        # --- Phase 2/5: model call (heartbeat + provider chat + tool-call parse) ---
        if _task_wall_clock_exceeded(config=config, claim_started_at=claim_started_at):
            raise _AgentWorkerStreamInterrupted(reason="task_wall_clock")
        _heartbeat_task(client, config, task_path, lease_id=lease_id, holder_id=holder_id, turn_index=turn_index)
        _post_model_call_event(
            client,
            config,
            task_path=task_path,
            execution_id=execution_id,
            turn_index=turn_index,
            status="queued",
            provider_meta=provider_meta,
            summary=_localized(
                envelope,
                f"第 {turn_index} 轮模型请求已进入队列。",
                f"Model request for turn {turn_index} is queued.",
            ),
        )
        trace.stage = "model_call"
        model_call_started = time.perf_counter()
        _post_model_call_event(
            client,
            config,
            task_path=task_path,
            execution_id=execution_id,
            turn_index=turn_index,
            status="started",
            provider_meta=provider_meta,
            summary=_localized(
                envelope,
                f"正在调用 {trace.provider or 'LLM'} / {trace.model or 'default model'}。",
                f"Calling {trace.provider or 'LLM'} / {trace.model or 'default model'}.",
            ),
            metadata={"context_compacted": context_compacted} if context_compacted else None,
        )
        # Provider contract: every role=tool message must follow the assistant
        # message whose tool_calls it answers.  Compression, steering inserts or
        # budget folds can orphan a tool message (DeepSeek HTTP 400); sanitize
        # right before the call so the request is always well-formed.
        messages = _sanitize_tool_message_pairs(messages)
        heartbeat_stop = threading.Event()
        heartbeat_thread = threading.Thread(
            target=_heartbeat_during_model_call,
            args=(client, config, task_path),
            kwargs={
                "lease_id": lease_id,
                "holder_id": holder_id,
                "turn_index": turn_index,
                "stop_event": heartbeat_stop,
            },
            name=f"netsec-model-heartbeat-{task_id[-12:]}",
            daemon=True,
        )
        heartbeat_thread.start()
        try:
            interrupt_requested, interrupt_reason = agent_task_interrupt_requested(
                config.engagement_id,
                task_id,
            )
            if interrupt_requested:
                raise _AgentWorkerStreamInterrupted(reason=interrupt_reason or "agent_message")
            stream_chunks: list[LLMStreamChunk] = []
            result: LLMResult | None = None
            # Cache-prefix diagnostics for this exact request.  Comparing the
            # serialized prompt with the previous call of the same worker tells
            # us whether a cache miss came from a changed head, an inserted
            # block, or just the appended turn - measured offline, no extra cost.
            prompt_diagnostics, previous_prompt_serialized = _prompt_prefix_diagnostics(
                messages,
                previous_prompt_serialized,
                segments=prompt_segment_names(messages),
                baseline_kind=baseline_kind,
                tools=tools,
            )
            if node_context_budget > 0:
                prompt_diagnostics = {
                    **prompt_diagnostics,
                    "node_context_budget_tokens": node_context_budget,
                    "node_context_compacted": node_context_compacted,
                }
            cache_guard: list[str] = []
            if str(prompt_diagnostics.get("divergence") or "") == "head_changed":
                cache_guard.append("stable_prefix_changed")
            recorded_schema_hash = str(prompt_assembly.get("recorded_tool_schema_hash") or "")
            if recorded_schema_hash and recorded_schema_hash != tool_schema_hash:
                cache_guard.append("tool_catalog_changed")
            last_model_call_at = str(task_metadata.get("last_model_call_at") or "")
            if last_model_call_at:
                try:
                    last_model_call_time = datetime.fromisoformat(last_model_call_at)
                    if last_model_call_time.tzinfo is None:
                        last_model_call_time = last_model_call_time.replace(tzinfo=timezone.utc)
                    model_call_gap_seconds = (
                        datetime.now(timezone.utc) - last_model_call_time
                    ).total_seconds()
                    if model_call_gap_seconds > 60:
                        cache_guard.append("long_gap_cache_expired")
                        prompt_diagnostics["model_call_gap_seconds"] = round(
                            model_call_gap_seconds,
                            3,
                        )
                except ValueError:
                    pass
            if node_context_compacted:
                cache_guard.append("node_context_oversized_before_compaction")
            if cache_guard:
                prompt_diagnostics["cache_guard"] = cache_guard
            baseline_kind = "previous_call"
            stream_call = getattr(provider, "chat_stream", None)
            pending_text: list[str] = []
            pending_since = time.monotonic()
            seen_tool_names: set[str] = set()
            last_interrupt_check = time.monotonic()
            if callable(stream_call):
                for chunk in stream_call(
                    messages=messages,
                    tools=tools,
                    temperature=float(provider_meta.get("temperature") if provider_meta.get("temperature") is not None else 0.2),
                    tool_choice="auto",
                ):
                    if stop_requested():
                        raise _AgentWorkerStreamInterrupted()
                    now = time.monotonic()
                    if now - last_interrupt_check >= 2.0:
                        last_interrupt_check = now
                        if _task_wall_clock_exceeded(config=config, claim_started_at=claim_started_at):
                            raise _AgentWorkerStreamInterrupted(reason="task_wall_clock")
                        interrupt_requested, interrupt_reason = agent_task_interrupt_requested(
                            config.engagement_id,
                            task_id,
                        )
                        if interrupt_requested:
                            raise _AgentWorkerStreamInterrupted(reason=interrupt_reason or "agent_message")
                        if steering_cursor:
                            try:
                                _, steering_cursor, paused = _poll_operator_steering_messages(
                                    client,
                                    engagement_id=config.engagement_id,
                                    conversation_id=str(task.get("conversation_id") or ""),
                                    after_event_id=steering_cursor,
                                )
                            except Exception:  # noqa: BLE001 - interruption polling must never fail the loop.
                                paused = False
                            if paused:
                                raise _AgentWorkerStreamInterrupted(pause=True)
                    stream_chunks.append(chunk)
                    if chunk.result is not None:
                        result = chunk.result
                    chunk_text = _llm_stream_chunk_display_text(chunk)
                    tool_lines: list[str] = []
                    for delta in chunk.tool_call_deltas:
                        function = delta.get("function") if isinstance(delta.get("function"), dict) else {}
                        tool_name = str(function.get("name") or "")
                        if tool_name and tool_name not in seen_tool_names:
                            seen_tool_names.add(tool_name)
                            tool_lines.append(f"\n→ 正在构造工具调用: {tool_name}")
                    if tool_lines:
                        chunk_text = f"{chunk_text}{''.join(tool_lines)}" if chunk_text else "".join(tool_lines)
                    if chunk_text:
                        pending_text.append(chunk_text)
                        accumulated = "".join(pending_text)
                        if len(accumulated) >= 96 or time.monotonic() - pending_since >= 0.4:
                            _post_model_stream_delta(
                                client,
                                config,
                                task_path=task_path,
                                execution_id=execution_id,
                                turn_index=turn_index,
                                text=accumulated,
                                done=False,
                            )
                            pending_text = []
                            pending_since = time.monotonic()
                    if chunk.done:
                        break
                if pending_text:
                    _post_model_stream_delta(
                        client,
                        config,
                        task_path=task_path,
                        execution_id=execution_id,
                        turn_index=turn_index,
                        text="".join(pending_text),
                        done=True,
                    )
                elif stream_chunks:
                    _post_model_stream_delta(
                        client,
                        config,
                        task_path=task_path,
                        execution_id=execution_id,
                        turn_index=turn_index,
                        text="",
                        done=True,
                    )
                if result is None:
                    result = llm_result_from_stream_chunks(stream_chunks)
            else:
                result = provider.chat(
                    messages=messages,
                    tools=(None if _use_text_tool_protocol(provider_meta) else tools),
                    temperature=float(provider_meta.get("temperature") if provider_meta.get("temperature") is not None else 0.2),
                    tool_choice="auto",
                )
        except _AgentWorkerStreamInterrupted as interrupt:
            duration_ms = max(0, round((time.perf_counter() - model_call_started) * 1000))
            interrupted_by_pause = interrupt.pause
            agent_message_interrupt = interrupt.reason == "agent_message"
            agent_stop_interrupt = interrupt.reason == "agent_stop"
            task_wall_clock_interrupt = interrupt.reason == "task_wall_clock"
            # The engagement budget gate tells an in-flight claim to stop (see
            # ``AgentWorkerDaemon._stop_in_flight_claims``).  The reason names the dimension
            # that ran out, so the blocker and the failure category the operator reads are
            # the ones they have to act on -- and so the daemon treats it as a hard stop
            # instead of auto-requeueing a claim that would only spend again.
            budget_stop = engagement_budget_interrupt(str(interrupt.reason or ""))
            budget_interrupt = budget_stop is not None
            budget_interrupt_category = budget_stop[1] if budget_stop else ""
            interrupt_blocker = (
                str(interrupt.reason)
                if budget_interrupt
                else "operator_pause"
                if interrupted_by_pause
                else "agent_message"
                if agent_message_interrupt
                else "agent_stopped"
                if agent_stop_interrupt
                else "task_wall_clock"
                if task_wall_clock_interrupt
                else "worker_stopped"
            )
            _post_model_call_event(
                client,
                config,
                task_path=task_path,
                execution_id=execution_id,
                turn_index=turn_index,
                status="failed",
                provider_meta=provider_meta,
                duration_ms=duration_ms,
                failure_stage="model_call",
                error_type="interrupted",
                error_message=(
                    f"stream interrupted by {interrupt.reason}; the engagement budget gate stopped this claim"
                    if budget_interrupt
                    else "stream interrupted by operator pause"
                    if interrupted_by_pause
                    else "stream interrupted by an agent message; inbox will be processed on the next claim"
                    if agent_message_interrupt
                    else "stream interrupted by agent stop"
                    if agent_stop_interrupt
                    else "stream interrupted by the claim wall-clock ceiling"
                    if task_wall_clock_interrupt
                    else "stream interrupted by worker stop"
                ),
                retryable=True,
                summary=_localized(
                    envelope,
                    f"模型调用被中断（{interrupt_blocker}）。",
                    f"Model call interrupted ({interrupt_blocker}).",
                ),
            )
            final_status = (
                "cancelled"
                if agent_stop_interrupt
                else "ready"
                if agent_message_interrupt
                else "failed"
                if (task_wall_clock_interrupt and _subagent_budget_explicit(task))
                else "ready"
                if task_wall_clock_interrupt
                else "deferred"
            )
            final_summary = _localized(
                envelope,
                (
                    "这个项目本次的额度已经用完，Agent 已在发起下一次模型请求前停下，任务可恢复。"
                    if budget_interrupt
                    else "模型调用已被用户中断，Agent 已在安全边界暂停。"
                    if interrupted_by_pause
                    else "收到其他 Agent 的消息，模型调用已安全中断；任务保持可认领，下一轮将处理收件箱。"
                    if agent_message_interrupt
                    else "Agent 已被停止，模型调用已安全中断，任务保持取消状态。"
                    if agent_stop_interrupt
                    else "子 Agent 已达到独立墙钟预算，任务已失败并回报父级。"
                    if (task_wall_clock_interrupt and _subagent_budget_explicit(task))
                    else "任务达到单次认领的墙钟上限，已放回可认领队列，保留已积累的观测与证据。"
                    if task_wall_clock_interrupt
                    else "Agent Worker 正在停止，模型调用已安全中断，任务保留待恢复。"
                ),
                (
                    f"This run reached the engagement budget ({interrupt.reason}); the Agent stopped before "
                    "its next model request and the task stays resumable."
                    if budget_interrupt
                    else "The model call was interrupted by the operator; the Agent paused at a safe boundary."
                    if interrupted_by_pause
                    else "An agent message arrived; the model call was interrupted safely and the task stays claimable to process the inbox."
                    if agent_message_interrupt
                    else "The Agent was stopped; the model call was interrupted safely and the task stays cancelled."
                    if agent_stop_interrupt
                    else "The subagent reached its independent wall-clock budget; the task failed and reported to the parent."
                    if (task_wall_clock_interrupt and _subagent_budget_explicit(task))
                    else "The task reached the claim wall-clock ceiling; it was released back to the claimable queue with its accumulated observations and evidence."
                    if task_wall_clock_interrupt
                    else "The Agent Worker is stopping; the model call was interrupted safely and the task is retained for recovery."
                ),
            )
            final_next_action = _localized(
                envelope,
                (
                    "提高这个项目的额度后继续这个会话，或缩小任务范围。"
                    if budget_interrupt
                    else "在会话中继续或调整指令后重试。"
                    if interrupted_by_pause
                    else "处理收件箱消息后继续当前目标。"
                    if agent_message_interrupt
                    else "任务已取消；如需继续请创建新的任务分支。"
                    if agent_stop_interrupt
                    else "任务已失败；如需继续请以更聚焦的目标重新派生子 Agent 或提高其预算。"
                    if (task_wall_clock_interrupt and _subagent_budget_explicit(task))
                    else "下一轮认领将继续该任务，从已保留的观测继续推进。"
                    if task_wall_clock_interrupt
                    else "Worker 停止；任务保留待恢复。"
                ),
                (
                    "Raise this project's budget and continue the session, or narrow the work."
                    if budget_interrupt
                    else "Continue in the conversation or adjust steering and retry."
                    if interrupted_by_pause
                    else "Process the inbox messages and continue the current objective."
                    if agent_message_interrupt
                    else "The task is cancelled; create a new task/branch to continue."
                    if agent_stop_interrupt
                    else "The task failed; respawn a more focused subagent or raise its budget to continue."
                    if (task_wall_clock_interrupt and _subagent_budget_explicit(task))
                    else "The next claim continues this task from the retained observations."
                    if task_wall_clock_interrupt
                    else "Worker stopped; the task is retained for recovery."
                ),
            )
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message={"role": "assistant", "content": final_summary},
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={
                    "category": (
                        budget_interrupt_category
                        if budget_interrupt
                        else "operator_pause"
                        if interrupted_by_pause
                        else "agent_message_interrupt"
                        if agent_message_interrupt
                        else "agent_stop"
                        if agent_stop_interrupt
                        else "task_wall_clock"
                        if task_wall_clock_interrupt
                        else "worker_stop"
                    ),
                    "blockers": (
                        ()
                        if (task_wall_clock_interrupt and not _subagent_budget_explicit(task))
                        else (interrupt_blocker,)
                    ),
                    "failure_stage": "model_call",
                },
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "interrupt_reason": interrupt_blocker,
                    **({"task_wall_clock_exceeded": True} if task_wall_clock_interrupt else {}),
                    **(
                        {
                            "subagent_budget_exceeded": True,
                            "subagent_budget_exceeded_kind": "max_wall_clock_seconds",
                        }
                        if (task_wall_clock_interrupt and _subagent_budget_explicit(task))
                        else {}
                    ),
                    **({"agent_wait_state": "active"} if agent_message_interrupt else {}),
                },
            )
            _persist_run_agent_transcript(
                client,
                config,
                task_path,
                task,
                messages,
                transcript_prefix_start if claim_context_compacted else transcript_persist_from,
                _transcript_context_ceiling(provider_meta),
                replace_previous=claim_context_compacted,
                evidence_artifacts=evidence_artifacts,
                evidence_aliases=evidence_aliases,
            )
            return AgentWorkerTaskSummary(
                task_id=task_id,
                agent_role=str(task.get("agent_role") or ""),
                worker_kind=str(task.get("worker_kind") or ""),
                host_run_id=str(task.get("host_run_id") or ""),
                lease_id=lease_id,
                status=final_status,
                turn_count=last_turn_index,
                tool_call_count=total_tool_calls,
                envelope_count=total_envelopes,
                summary=final_summary,
                next_action=final_next_action,
                blocker=interrupt_blocker,
                execution_id=execution_id,
                llm_provider=str(provider_meta.get("provider") or ""),
                llm_model=str(provider_meta.get("model") or ""),
                dry_run_llm=_effective_dry_run_llm(config),
                execute_tools=config.execute_tools,
                mission_id=str(task.get("mission_id") or ""),
                conversation_id=str(task.get("conversation_id") or ""),
                graph_run_id=str(task.get("graph_run_id") or ""),
            )
        except Exception as exc:  # noqa: BLE001 - converted into a task-visible failure report.
            duration_ms = max(0, round((time.perf_counter() - model_call_started) * 1000))
            safe_error = _safe_worker_error_message(exc)
            model_failure = _classify_model_call_failure(exc)
            transient_retry_count = safe_int(
                (task.get("metadata") or {}).get("model_call_transient_retry_count"),
                default=0,
            )
            retryable_model_error = (
                bool(model_failure["retryable"])
                and bool(model_failure.get("auto_retry", True))
                and transient_retry_count < 5
            )
            paused_model_error = (
                bool(model_failure["retryable"])
                and not bool(model_failure.get("auto_retry", True))
            )
            _post_model_call_event(
                client,
                config,
                task_path=task_path,
                execution_id=execution_id,
                turn_index=turn_index,
                status="failed",
                provider_meta=provider_meta,
                duration_ms=duration_ms,
                failure_stage="model_call",
                error_type=type(exc).__name__,
                error_message=safe_error,
                retryable=retryable_model_error,
                metadata={
                    "prompt_prefix": prompt_diagnostics,
                    # Sibling of the prefix reading, not a key inside it: the metadata
                    # compactor keeps eight keys per level, and the prefix dict is at that
                    # limit already -- a ninth key there is silently dropped.
                    "prompt_trim": dict(prompt_assembly.get("prompt_trim") or {}),
                },
                summary=_localized(
                    envelope,
                    f"模型调用失败：{type(exc).__name__}: {safe_error}",
                    f"Model call failed: {type(exc).__name__}: {safe_error}",
                ),
            )
            provider_failure = _localized(
                envelope,
                "LLM provider 在 Agent 完成当前节点前发生故障。",
                "LLM provider failed before the Agent could complete this node.",
            )
            provider_repair = _localized(
                envelope,
                "请检查角色模型的 provider 配置、API key、base URL 与 fallback chain，然后重试任务。",
                "Check role model provider configuration, API key, base URL and fallback chain, then retry the task.",
            )
            retry_next_action = "retry_after_transient_model_error"
            paused_next_action = "resume_after_provider_recovery"
            if model_failure["category"] == "tool_schema_invalid":
                provider_repair = (
                    "The tool JSON Schema sent to the provider is invalid "
                    "(duplicate required/enum); the task is requeued and retries "
                    "automatically after the tool registry is repaired."
                )
                retry_next_action = "retry_after_tool_registry_repair"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message={
                    "role": "assistant",
                    "content": f"{provider_failure} {type(exc).__name__}: {safe_error}",
                },
                status=(
                    "ready"
                    if retryable_model_error
                    else "deferred"
                    if paused_model_error
                    else "failed"
                ),
                summary=provider_failure,
                next_action=(
                    retry_next_action
                    if retryable_model_error
                    else paused_next_action
                    if paused_model_error
                    else "repair_model_provider_configuration"
                ),
                failure_attribution={
                    "category": model_failure["category"],
                    "error_type": type(exc).__name__,
                    "error": safe_error[:800],
                    "failure_stage": "model_call",
                    "retryable": retryable_model_error,
                    # A transient model failure requeues the task as ready;
                    # the claim boundary rejects tasks carrying blockers, so
                    # the audit category stays but the task must stay clear.
                    "blockers": (
                        ()
                        if retryable_model_error or paused_model_error
                        else (model_failure["blocker"],)
                    ),
                },
                repair_actions=model_failure["repair_actions"],
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "model_call_auto_retry": retryable_model_error,
                    "model_call_provider_pause": paused_model_error,
                    "model_call_transient_retry_count": transient_retry_count + 1,
                    "model_call_duration_ms": duration_ms,
                },
            )
            _persist_run_agent_transcript(
                client,
                config,
                task_path,
                task,
                messages,
                transcript_prefix_start if claim_context_compacted else transcript_persist_from,
                _transcript_context_ceiling(provider_meta),
                replace_previous=claim_context_compacted,
                evidence_artifacts=evidence_artifacts,
                evidence_aliases=evidence_aliases,
            )
            return AgentWorkerTaskSummary(
                task_id=task_id,
                agent_role=str(task.get("agent_role") or ""),
                worker_kind=str(task.get("worker_kind") or ""),
                host_run_id=str(task.get("host_run_id") or ""),
                lease_id=lease_id,
                status="ready" if retryable_model_error else "failed",
                turn_count=turn_index,
                tool_call_count=total_tool_calls,
                envelope_count=total_envelopes,
                summary=provider_failure,
                next_action=retry_next_action if retryable_model_error else provider_repair,
                blocker=(
                    "tool_schema_invalid"
                    if model_failure["category"] == "tool_schema_invalid"
                    else "llm_provider_transient"
                    if retryable_model_error
                    else "llm_provider_error"
                ),
                execution_id=execution_id,
                llm_provider=str(provider_meta.get("provider") or ""),
                llm_model=str(provider_meta.get("model") or ""),
                dry_run_llm=_effective_dry_run_llm(config),
                execute_tools=config.execute_tools,
                mission_id=str(task.get("mission_id") or ""),
                conversation_id=str(task.get("conversation_id") or ""),
                graph_run_id=str(task.get("graph_run_id") or ""),
            )
        finally:
            heartbeat_stop.set()
            heartbeat_thread.join(timeout=2.0)

        trace.stage = "model_response_processing"
        tool_calls = tuple(getattr(result, "tool_calls", ()) or ())
        message = dict(getattr(result, "message", {}) or {})
        # --- Phase 3/5: reflection + usage accounting + post-call steering re-poll ---
        if _use_text_tool_protocol(provider_meta):
            tool_calls = _text_protocol_tool_calls(message, tool_calls)
        if _final_contract_present(_parse_final_model_content(message), str(task.get("worker_kind") or "")):
            # The required output contract is already in the message; prefer
            # finalizing over executing the same-turn tool requests.
            tool_calls = ()
        reflection_outcome = _reflection_outcome_for_model_action(
            pending_reflection,
            tool_calls=tool_calls,
            message=message,
        )
        pending_reflection = None
        route_meta = llm_route_metadata(result)
        usage = usage_from_result(result)
        if _model_output_budget_exhausted(
            message=message,
            usage=usage,
            max_output_tokens=max_output_tokens,
            tool_call_count=len(tool_calls),
        ):
            output_budget_summary = _localized(
                envelope,
                "模型输出预算耗尽且未返回最终内容；本次结果不能作为 Agent 判定。",
                "The model exhausted its output budget without returning final content; this result cannot be an Agent judgement.",
            )
            output_budget_next_action = "raise_output_budget_and_retry"
            _post_model_call_event(
                client,
                config,
                task_path=task_path,
                execution_id=execution_id,
                turn_index=turn_index,
                status="failed",
                provider_meta=provider_meta,
                route_meta=route_meta,
                duration_ms=max(0, round((time.perf_counter() - model_call_started) * 1000)),
                usage=usage,
                cache_status=_model_cache_status(usage),
                metadata={
                    "prompt_prefix": prompt_diagnostics,
                    "prompt_trim": dict(prompt_assembly.get("prompt_trim") or {}),
                    "model_output_budget_exhausted": True,
                    "max_output_tokens": max_output_tokens,
                },
                summary=output_budget_summary,
            )
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message={"role": "assistant", "content": ""},
                status="failed",
                summary=output_budget_summary,
                next_action=output_budget_next_action,
                failure_attribution={
                    "category": "model_output_budget_exhausted",
                    "blockers": ("model_output_budget_exhausted",),
                },
                repair_actions=("raise_role_max_output_tokens", "retry_runtime_task"),
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "route": route_meta,
                    "runner_id": runner_id,
                    "model_output_budget_exhausted": True,
                    "max_output_tokens": max_output_tokens,
                    "completion_tokens": safe_int(usage.get("completion_tokens"), default=0),
                },
            )
            _persist_run_agent_transcript(
                client,
                config,
                task_path,
                task,
                messages,
                transcript_prefix_start if claim_context_compacted else transcript_persist_from,
                _transcript_context_ceiling(provider_meta),
                replace_previous=claim_context_compacted,
                evidence_artifacts=evidence_artifacts,
                evidence_aliases=evidence_aliases,
            )
            return AgentWorkerTaskSummary(
                task_id=task_id,
                agent_role=str(task.get("agent_role") or ""),
                worker_kind=str(task.get("worker_kind") or ""),
                host_run_id=str(task.get("host_run_id") or ""),
                lease_id=lease_id,
                status="failed",
                turn_count=turn_index,
                tool_call_count=total_tool_calls,
                envelope_count=total_envelopes,
                summary=output_budget_summary,
                next_action=output_budget_next_action,
                blocker="model_output_budget_exhausted",
                execution_id=execution_id,
                llm_provider=str(provider_meta.get("provider") or ""),
                llm_model=str(provider_meta.get("model") or ""),
                dry_run_llm=_effective_dry_run_llm(config),
                execute_tools=config.execute_tools,
                mission_id=str(task.get("mission_id") or ""),
                conversation_id=str(task.get("conversation_id") or ""),
                graph_run_id=str(task.get("graph_run_id") or ""),
            )
        _post_model_call_event(
            client,
            config,
            task_path=task_path,
            execution_id=execution_id,
            turn_index=turn_index,
            status="completed",
            provider_meta=provider_meta,
            route_meta=route_meta,
            duration_ms=max(0, round((time.perf_counter() - model_call_started) * 1000)),
            usage=usage,
            cache_status=_model_cache_status(usage),
            metadata={
                "prompt_prefix": prompt_diagnostics,
                "prompt_trim": dict(prompt_assembly.get("prompt_trim") or {}),
            },
            summary=_localized(
                envelope,
                f"第 {turn_index} 轮模型调用完成，返回 {len(tool_calls)} 个工具请求。",
                f"Model call for turn {turn_index} completed with {len(tool_calls)} tool request(s).",
            ),
        )
        total_llm_tokens += _usage_total_tokens(usage)
        engagement_uncached_tokens += _usage_uncached_tokens(usage)
        # Provider accounting is authoritative. The preflight estimate protects
        # against an obviously oversized request, while this postflight guard
        # prevents a provider response from silently taking the run over its
        # durable budget (including cache-miss and completion tokens).
        if token_budget > 0 and total_llm_tokens > token_budget:
            overrun_summary = _localized(
                envelope,
                "本轮模型实际用量已超过该任务的 token 预算，Agent 已暂停。",
                "The provider's actual usage exceeded this task's token budget; the Agent is paused.",
            )
            overrun_next_action = _localized(
                envelope,
                "请缩小上下文或提高单任务预算后重试。",
                "Narrow the task context or raise the per-task budget before retrying.",
            )
            skipped_tool_records = tuple(
                _skipped_tool_call_record(
                    raw_call,
                    reason="Skipped because provider usage exceeded the remaining token budget.",
                )
                for raw_call in tool_calls
            )
            trace.stage = "runtime_state_commit"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message=message,
                tool_calls=skipped_tool_records,
                status="failed",
                summary=overrun_summary,
                next_action=overrun_next_action,
                failure_attribution={
                    "category": "token_budget_exhausted",
                    "blockers": ("llm_token_budget_exhausted",),
                },
                repair_actions=("narrow_context_or_raise_token_budget",),
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "route": route_meta,
                    "usage": usage,
                    "runner_id": runner_id,
                    "token_budget": token_budget,
                    "used_tokens": total_llm_tokens,
                    "actual_usage_over_budget": True,
                    "requested_tool_calls": len(tool_calls),
                    "skipped_tool_call_count": len(skipped_tool_records),
                    "tool_batch_executed": False,
                    **({"subagent_budget_exceeded": True} if _subagent_budget_explicit(task) else {}),
                },
            )
            final_status = "failed"
            final_summary = overrun_summary
            final_next_action = overrun_next_action
            final_blocker = "llm_token_budget_exhausted"
            break
        # Re-check operator pause after the model call returns and before any
        # new tool executes.  The model call itself may have started before the
        # pause event landed, so the top-of-loop check alone is not enough to
        # keep a paused session from firing another tool batch.
        steering_messages, steering_cursor, pause_requested = _poll_operator_steering_messages(
            client,
            engagement_id=config.engagement_id,
            conversation_id=str(task.get("conversation_id") or ""),
            after_event_id=steering_cursor,
        )
        if steering_messages:
            messages.extend(_bound_turn_messages(steering_messages))
        if pause_requested:
            final_status = "deferred"
            final_summary = _localized(
                envelope,
                "Agent 已在模型调用后的安全边界暂停。",
                "The Agent paused at the safe boundary after the model call.",
            )
            final_next_action = _localized(
                envelope,
                "请在会话中输入调整指令并继续；该指令会进入下一轮 Worker 上下文。",
                "Enter steering guidance in the conversation and continue; it will be included in the next Worker context.",
            )
            final_blocker = "operator_pause"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message={"role": "assistant", "content": final_summary},
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={"category": "operator_pause", "blockers": ("operator_pause",)},
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "cooperative_pause": True,
                    "pause_boundary": "after_model_call",
                    "steering_message_count": len(steering_messages),
                },
            )
            break

        # --- Phase 4/5: finalize or dispatch tool batch ---
        if not tool_calls:
            parsed = _parse_final_model_content(message)
            normalized = _normalize_final_agent_response(
                parsed,
                message=message,
                envelope=envelope,
                task=task,
                evidence_aliases=evidence_aliases,
            )
            normalized = _enforce_fingerprint_cve_step(
                normalized,
                parsed=parsed,
                claimed_tool_ids=claimed_tool_ids,
                worker_kind=str(task.get("worker_kind") or ""),
                envelope=envelope,
            )
            normalized = _enforce_stage1_prioritisation_step(
                normalized,
                successful_tool_ids=successful_tool_ids,
                worker_kind=str(task.get("worker_kind") or ""),
                recorded_in_engagement=_engagement_has_event(
                    client,
                    config.engagement_id,
                    "stage1.prioritisation.recorded",
                ),
            )
            # replay every accepted judgement against the artifact it cites.
            # A record that is missing, hashless or changed downgrades the
            # judgement to needs_evidence (our record is untrusted); the finding
            # itself is never declared false here.
            # the same pass applies the read gate -- citing evidence this
            # task never opened is needs_evidence too, so the node can be asked
            # to read first instead of accepting a verdict about unread bytes.
            evidence_replay_report = _gate_judge_acceptances(
                normalized,
                evidence_artifacts=evidence_artifacts,
                read_bytes=_read_recorded_artifact_bytes,
                read_evidence_ids=evidence_reads,
            )
            unread_citations = tuple(evidence_replay_report.get("unread") or ())
            if unread_citations:
                # Feed the unread citations back through the existing bounded
                # contract-retry lane: the correction tells the model to open the
                # evidence and re-issue the judgement.
                normalized = _note_unread_citations(normalized, unread_citations)
            # Acceptance-side self-review.  A row the model accepted must
            # carry a counter-hypothesis it ruled out; a missing review is
            # recoverable (one bounded re-ask) and an unexcluded alternative is not
            # an acceptance at all.  This gate can only downgrade.
            self_review_report = _gate_self_review(normalized)
            unreviewed_rows = tuple(self_review_report.get("rows_without_review") or ())
            if unreviewed_rows:
                normalized = _note_rows_without_self_review(normalized, unreviewed_rows)
            # a claim that leans on a lookup has to say so.  The contract asks
            # every turn; r11 made 46 source-tool calls and declared source_usage
            # zero times, so the ask uses the same bounded lane.  Only a turn that
            # produces claims *and* whose transcript already reached for a source
            # tool is re-asked, and "no source, with a reason" satisfies it.
            source_tools_used = _claim_source_tools(messages)
            if (
                source_tools_used
                and _declares_claims(normalized)
                and not _declares_source_usage(normalized)
            ):
                normalized = _note_source_attribution_missing(normalized, source_tools_used)
            else:
                normalized = _clear_resolved_source_attribution_blockers(normalized)
            normalized = _note_unreviewed_applicability(normalized, task=task)
            task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            # Strix/LangGraph 对齐：模型不允许以 deferred 收尾。需要人工 →
            # blocked（interrupt 语义）；否则给结论推进（completed unresolved）
            # 或失败（failed）；系统结构性 defer（契约纠正）仍由 harness 控制。
            normalized = _normalize_model_deferred_status(
                normalized,
                envelope=envelope,
            )
            # C58: two consecutive turns that only repeated already-answered calls and
            # returned no new evidence are a stall.  Naming it here is what makes the
            # bounded retry lane below hand the repetition back to the model instead of
            # letting the loop spend the rest of the turn budget on itself.
            if identical_success_turns >= _IDENTICAL_SUCCESS_TURNS_BEFORE_NO_PROGRESS:
                normalized = _note_repeated_call_without_new_evidence(
                    normalized, tuple(sorted(repeated_tool_ids))
                )
            contract_retry = _contract_retry_plan(
                normalized,
                task_metadata,
                envelope=envelope,
                turn_index=turn_index,
                config=config,
            )
            if contract_retry is not None:
                final_status = "ready"
                final_summary = contract_retry["summary"]
                final_next_action = contract_retry["next_action"]
                final_blocker = "structured_output_invalid_auto_retry"
                force_final_claim = bool(
                    task_metadata.get("tool_budget_exhausted_force_final")
                )
                contract_repair_only = force_final_claim or bool(
                    contract_retry.get("repair_only", True)
                )
                contract_repair_allow_tools = (
                    not force_final_claim
                    and not bool(contract_retry.get("repair_only", True))
                )
                _post_tool_loop_turn(
                    client,
                    config,
                    task_path=task_path,
                    task=task,
                    lease_id=lease_id,
                    worker_id=worker_id,
                    holder_id=holder_id,
                    execution_id=execution_id,
                    turn_index=turn_index,
                    llm_message=message,
                    status=final_status,
                    summary=final_summary,
                    next_action=final_next_action,
                    evidence_judgements=normalized["evidence_judgements"],
                    failure_attribution={
                        **(normalized.get("failure_attribution") or {}),
                        "auto_retry": True,
                        "contract_failure_count": contract_retry["attempt"],
                        "contract_missing": contract_retry["missing_contract_hint"],
                    },
                    repair_actions=normalized["repair_actions"],
                    update_task=True,
                    release_lease=True,
                    metadata={
                        **normalized["metadata"],
                        "provider": provider_meta,
                        "route": route_meta,
                        "usage": usage,
                        "runner_id": runner_id,
                        "final_content_json": bool(parsed.get("_parsed_json")),
                        "auto_continue_reason": "structured_output_contract_retry",
                        "auto_continue_count": contract_retry["attempt"],
                        "contract_failure_count": contract_retry["attempt"],
                        # Decision 5: the next attempt compares its failure shape
                        # against this one, so "no progress" is decidable.
                        "contract_failure_signature": contract_retry["contract_failure_signature"],
                        "contract_retry_summary": contract_retry["missing_contract_hint"],
                        # the next claim's prompt renders these, so the
                        # correction is in-context instead of blind.
                        "contract_retry_correction": contract_retry["correction"],
                        "contract_retry_previous_response": contract_retry[
                            "previous_response_excerpt"
                        ],
                        "evidence_replay": evidence_replay_report,
                        "judgement_self_review": self_review_report,
                        "total_turns_consumed": contract_retry["total_turns_consumed"],
                        "contract_context_refresh_requested": bool(contract_retry.get("refresh_context")),
                        "contract_repair_only": contract_repair_only,
                        "contract_repair_allow_tools": contract_repair_allow_tools,
                        **({"reflection_outcome": reflection_outcome} if reflection_outcome else {}),
                    },
                )
                break
            final_status = normalized["status"]
            final_summary = normalized["summary"]
            final_next_action = normalized["next_action"]
            final_blocker = normalized["blocker"]
            explicit_recovery_retry = _should_ready_explicit_recovery_contract_retry(
                normalized,
                task_metadata,
                final_status,
            )
            if explicit_recovery_retry:
                final_status = "ready"
                final_blocker = "structured_output_invalid_explicit_recovery_retry"
            elif final_status == "completed" and not _auto_finish_coverage_subagent(
                client,
                config=config,
                task=task,
                normalized=normalized,
            ):
                final_status = "failed"
                final_summary = (
                    "Coverage validator completed, but its structured result could not be "
                    "delivered to the parent agent."
                )
                final_next_action = "retry_subagent_result_delivery"
                final_blocker = "subagent_result_delivery_failed"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message=message,
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                evidence_judgements=normalized["evidence_judgements"],
                failure_attribution=normalized.get("failure_attribution") or {},
                repair_actions=normalized["repair_actions"],
                update_task=True,
                release_lease=True,
                metadata={
                    **normalized["metadata"],
                    **(
                        {
                            "declared_poc_strategies": [
                                dict(item)
                                for item in (
                                    parsed.get("poc_strategies")
                                    or parsed.get("strategies")
                                    or ()
                                )
                                if isinstance(item, dict)
                            ]
                        }
                        if isinstance(
                            parsed.get("poc_strategies") or parsed.get("strategies"),
                            (list, tuple),
                        )
                        else {}
                    ),
                    "provider": provider_meta,
                    "route": route_meta,
                    "usage": usage,
                    "runner_id": runner_id,
                    "final_content_json": bool(parsed.get("_parsed_json")),
                    **(
                        {
                            "auto_continue_reason": "structured_output_invalid_explicit_recovery_retry",
                            "contract_retry_summary": str(
                                task_metadata.get("contract_retry_summary") or ""
                            ),
                        }
                        if explicit_recovery_retry
                        else {}
                    ),
                    "evidence_replay": evidence_replay_report,
                    # how many acceptances carried a ruled-out
                    # counter-hypothesis, and which rows were re-asked for one.
                    "judgement_self_review": self_review_report,
                    "contract_retries_exhausted": safe_int(
                        task_metadata.get("contract_failure_count"), default=0
                    )
                    >= MAX_CONTRACT_AUTO_RETRIES,
                    **({"reflection_outcome": reflection_outcome} if reflection_outcome else {}),
                },
            )
            break

        max_tool_calls = safe_int(provider_meta.get("max_tool_calls"), default=0)
        if profile_max_tool_calls > 0:
            max_tool_calls = (
                profile_max_tool_calls
                if max_tool_calls <= 0
                else min(max_tool_calls, profile_max_tool_calls)
            )
        remaining_tool_calls = _remaining_tool_call_budget(
            used_calls=total_tool_calls,
            max_calls=max_tool_calls,
        )
        if max_tool_calls > 0 and len(tool_calls) > remaining_tool_calls:
            skipped_tool_records = tuple(
                _skipped_tool_call_record(
                    raw_call,
                    reason="Skipped because the model tool batch exceeded the remaining per-task tool-call budget.",
                )
                for raw_call in tool_calls
            )
            final_status = "ready"
            final_summary = _localized(
                envelope,
                "工具调用预算用尽；转入只输出最终契约的收尾段，交付已积累的观察与裁决。",
                "Tool-call budget exhausted; switching to a final-contract-only segment to deliver accumulated observations and verdicts.",
            )
            final_next_action = _localized(
                envelope,
                "下一段禁用工具，只输出节点输出契约。",
                "The next segment disables tools and only emits the node output contract.",
            )
            final_blocker = "tool_call_budget_exhausted_force_final"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message=message,
                tool_calls=skipped_tool_records,
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={},
                repair_actions=(),
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "route": route_meta,
                    "usage": usage,
                    "runner_id": runner_id,
                    "max_tool_calls": max_tool_calls,
                    "used_tool_calls": total_tool_calls,
                    "requested_tool_calls": len(tool_calls),
                    "remaining_tool_calls": remaining_tool_calls,
                    "tool_batch_executed": False,
                    "tool_budget_exhausted_force_final": True,
                },
            )
            break

        if repair_only_claim and not _contract_repair_tools_allowed(task_metadata) and tool_calls:
            repair_turns += 1
            if repair_turns >= 3:
                final_status = "deferred"
                final_summary = _localized(
                    envelope,
                    "契约修复模式下模型仍持续请求工具，未输出所需输出契约。",
                    "The model kept requesting tools during contract repair without emitting the required output contract.",
                )
                final_next_action = _localized(
                    envelope,
                    "请检查模型输出格式或提高输出预算后重试。",
                    "Review the model output format or raise the output budget before retrying.",
                )
                final_blocker = "contract_repair_tool_calls_exhausted"
                _post_tool_loop_turn(
                    client,
                    config,
                    task_path=task_path,
                    task=task,
                    lease_id=lease_id,
                    worker_id=worker_id,
                    holder_id=holder_id,
                    execution_id=execution_id,
                    turn_index=turn_index,
                    llm_message=message,
                    status=final_status,
                    summary=final_summary,
                    next_action=final_next_action,
                    failure_attribution={
                        "category": "structured_output_invalid",
                        "blockers": (final_blocker,),
                    },
                    repair_actions=("emit_structured_contract_only",),
                    update_task=True,
                    release_lease=True,
                    metadata={
                        "contract_repair_only": True,
                        "contract_repair_turns": repair_turns,
                        "provider": provider_meta,
                        "route": route_meta,
                        "usage": usage,
                        "runner_id": runner_id,
                    },
                )
                break
            skipped_repair_calls = tuple(
                _skipped_tool_call_record(
                    raw_call,
                    reason="Contract repair mode disables tool execution.",
                )
                for raw_call in tool_calls
            )
            messages.append(
                {
                    "role": "user",
                    "content": "工具调用已在契约修复模式下禁用；请直接输出最终 JSON 契约，不要再调用工具。",
                }
            )
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message=message,
                tool_calls=skipped_repair_calls,
                status="running",
                summary="Contract repair mode suppressed tool requests; the model must emit the final JSON contract.",
                next_action="emit_final_json_contract",
                update_task=False,
                release_lease=False,
                metadata={
                    "contract_repair_only": True,
                    "contract_repair_turns": repair_turns,
                    "provider": provider_meta,
                    "runner_id": runner_id,
                },
            )
            continue

        tool_records: list[dict[str, Any]] = []
        envelopes: list[dict[str, Any]] = []
        tool_messages: list[dict[str, Any]] = []
        failed_batch_calls: list[dict[str, Any]] = []
        turn_evidence_ids: set[str] = set()
        trace.stage = "tool_execution"
        prepared_calls: list[dict[str, Any]] = []
        browser_sessions: list[dict[str, Any]] | None = None
        # --- Phase 5/5: execute tool batch + summarize progress ---
        for raw_call in tool_calls:
            call_id = str(raw_call.get("id") or raw_call.get("call_id") or "")
            try:
                wrapper_tool_id = tool_call_function_name(raw_call).strip() or "invalid_tool_call"
                wrapper_arguments = tool_call_arguments(raw_call)
                requested_tool_id, effective_arguments = _effective_tool_call(wrapper_tool_id, wrapper_arguments)
            except Exception:
                requested_tool_id = str((raw_call.get("function") or {}).get("name") or "invalid_tool_call")
                effective_arguments = {}
            browser_session_id = ""
            cookie_jar_path = ""
            if requested_tool_id in {
                "curl_http_probe",
                "sqlmap_safe_probe",
                "browser_verify",
                "http_state_change_workflow",
                "web_login_form",
            }:
                if browser_sessions is None:
                    try:
                        response = client.get_json(
                            f"/engagements/{quote(config.engagement_id, safe='')}/browser-sessions"
                        )
                        sessions = response.get("sessions")
                        browser_sessions = (
                            [dict(item) for item in sessions if isinstance(item, dict)]
                            if isinstance(sessions, list)
                            else []
                        )
                    except Exception:
                        browser_sessions = []
                if requested_tool_id == "browser_verify":
                    cookie_header, session_id = _browser_session_cookie_for_target(
                        browser_sessions,
                        str(effective_arguments.get("url") or effective_arguments.get("target") or ""),
                    )
                    if cookie_header and session_id:
                        cookies = {
                            item.split("=", 1)[0].strip(): item.split("=", 1)[1].strip()
                            for item in cookie_header.split(";")
                            if "=" in item
                        }
                        jar_dir = (
                            Path.cwd()
                            / "artifacts"
                            / "runs"
                            / _local_worker_artifact_run_id(task)
                        )
                        jar_dir.mkdir(parents=True, exist_ok=True)
                        jar_path = jar_dir / f"browser-session-{session_id}.json"
                        jar_path.write_text(
                            json.dumps(cookies, ensure_ascii=False, indent=2),
                            encoding="utf-8",
                        )
                        cookie_jar_path = str(jar_path)
                raw_call, effective_arguments, browser_session_id = _apply_browser_session_to_tool_call(
                    raw_call=raw_call,
                    tool_id=requested_tool_id,
                    arguments=effective_arguments,
                    sessions=browser_sessions,
                    cookie_jar_path=cookie_jar_path,
                )
            tool_fingerprint = _tool_call_fingerprint(requested_tool_id, effective_arguments)
            prior_failures = failed_call_attempts.get(tool_fingerprint, 0)
            suppress_repeated_failure = prior_failures >= 2
            tool_started = time.perf_counter()
            prepared_calls.append(
                {
                    "raw_call": raw_call,
                    "call_id": call_id,
                    "requested_tool_id": requested_tool_id,
                    "effective_arguments": effective_arguments,
                    "tool_fingerprint": tool_fingerprint,
                    "prior_failures": prior_failures,
                    "prior_successes": successful_call_attempts.get(tool_fingerprint, 0),
                    "suppress_repeated_failure": suppress_repeated_failure,
                    "started_at": tool_started,
                    "suppress_reason": (
                        "The identical tool call already failed twice in this task. The runtime suppressed another "
                        "execution so the Agent must change tool, parameters, or hypothesis."
                        if suppress_repeated_failure
                        else ""
                    ),
                }
            )
            _post_tool_call_event(
                client,
                config,
                task_path=task_path,
                execution_id=execution_id,
                turn_index=turn_index,
                status="started",
                tool_id=requested_tool_id,
                tool_call_id=call_id,
                summary=f"Starting tool {requested_tool_id}.",
                metadata={
                    "arguments_preview": redact_secrets(effective_arguments),
                    "requested_command": _requested_command_preview(requested_tool_id, effective_arguments),
                    "repeat_failure_count": prior_failures,
                    **(
                        {"browser_session_id": browser_session_id}
                        if browser_session_id
                        else {}
                    ),
                },
            )
        batch_started = time.perf_counter()
        batch_outcomes = runtime.execute_model_tool_calls_batch(
            tuple((item["raw_call"], item["suppress_reason"]) for item in prepared_calls),
            browser_sessions=browser_sessions,
        )
        total_tool_seconds += time.perf_counter() - batch_started
        first_failure: tuple[dict[str, Any], BaseException] | None = None
        for item, outcome in zip(prepared_calls, batch_outcomes):
            if isinstance(outcome, BaseException):
                if first_failure is None:
                    first_failure = (item, outcome)
                continue
            call_record, envelope_payload, tool_message = outcome
            call_id = str(item.get("call_id") or "")
            requested_tool_id = str(item.get("requested_tool_id") or "invalid_tool_call")
            effective_arguments = item.get("effective_arguments") or {}
            tool_fingerprint = str(item.get("tool_fingerprint") or "")
            prior_failures = safe_int(item.get("prior_failures"), default=0)
            suppress_repeated_failure = bool(item.get("suppress_repeated_failure"))
            tool_started = float(item.get("started_at") or time.perf_counter())
            tool_status = str(call_record.get("status") or "completed")
            knowledge_usage = call_record.get("knowledge_usage")
            if not isinstance(knowledge_usage, dict):
                knowledge_usage = _knowledge_tool_usage_metadata(
                    requested_tool_id,
                    envelope_payload,
                )
            _post_tool_call_event(
                client,
                config,
                task_path=task_path,
                execution_id=execution_id,
                turn_index=turn_index,
                status=tool_status if tool_status in {"failed", "waiting_user"} else "completed",
                tool_id=requested_tool_id,
                tool_call_id=str(call_record.get("call_id") or call_id),
                duration_ms=max(0, round((time.perf_counter() - tool_started) * 1000)),
                summary=str(envelope_payload.get("summary") or f"Tool {requested_tool_id} {tool_status}."),
                error_message=(
                    str(envelope_payload.get("failure_class") or "")
                    if tool_status == "failed"
                    else ""
                ),
                metadata={
                    "arguments_preview": redact_secrets(effective_arguments),
                    "observed_urls": _observed_urls_from_tool_output(
                        envelope_payload,
                        effective_arguments,
                    ),
                    "command": redact_secrets(envelope_payload.get("command") or ()),
                    "returncode": envelope_payload.get("returncode"),
                    "result_envelope_id": envelope_payload.get("envelope_id") or "",
                    "artifact_refs": [
                        ref.get("artifact_uri")
                        for ref in (envelope_payload.get("artifact_refs") or [])
                        if isinstance(ref, dict) and ref.get("artifact_uri")
                    ],
                    "failure_category": envelope_payload.get("failure_category") or "",
                    "repeat_failure_suppressed": suppress_repeated_failure,
                    # The event *name* carries the lifecycle status (that is what
                    # readers key on), so the executor's own status -- including the
                    # suppressed states, which were being mapped onto "completed" and
                    # therefore read as zero by the limitation readings --
                    # travels here instead of being lost.
                    "executor_status": tool_status,
                    # Knowledge-lane usage travels with the completed call so the
                    # control plane can journal agent_runtime.knowledge_retrieved
                    # where the retrieval actually happened (see
                    # runner_helpers._knowledge_tool_usage_metadata).
                    **knowledge_usage,
                },
            )
            if tool_status == "failed":
                failed_call_attempts[tool_fingerprint] = prior_failures + 1
                failed_batch_calls.append(
                    {
                        "tool_id": requested_tool_id,
                        "fingerprint": tool_fingerprint,
                        "attempt_count": prior_failures + 1,
                        "failure_category": envelope_payload.get("failure_category") or envelope_payload.get("failure_class") or "execution_error",
                        "summary": envelope_payload.get("summary") or "",
                        "suppressed": suppress_repeated_failure,
                    }
                )
            else:
                failed_call_attempts.pop(tool_fingerprint, None)
                successful_call_attempts[tool_fingerprint] = (
                    successful_call_attempts.get(tool_fingerprint, 0) + 1
                )
                if tool_status in {"success", "completed", "partial", "ok"}:
                    successful_tool_ids.add(requested_tool_id)
            tool_records.append(call_record)
            if envelope_payload:
                envelopes.append(envelope_payload)
                envelope_id, evidence_id = _evidence_alias_for_envelope(envelope_payload)
                if envelope_id and evidence_id:
                    evidence_aliases[envelope_id] = evidence_id
                for evidence_id, located in artifact_index_from_envelopes([envelope_payload]).items():
                    evidence_artifacts.setdefault(evidence_id, located)
                    turn_evidence_ids.add(str(evidence_id))
                # Evidence minted by a successful tool call was observed by this
                # task directly; it does not need a second resource_read.
                evidence_reads.update(_successful_tool_evidence_ids(envelope_payload))
            # remember what this task actually opened (a read is only a read
            # if the runtime returned bytes -- suppressed repeats never did).
            for read_uri in read_uris_from_tool_records((call_record,)):
                evidence_reads |= evidence_ids_read(
                    read_uris=(read_uri,),
                    index=evidence_artifacts,
                    envelopes=envelopes,
                )
            tool_messages.append(tool_message)
        # C58: judge the turn itself, not only its individual calls.  A turn whose every
        # call had already succeeded, and which produced no evidence id the task had not
        # already seen, changed nothing -- that is the loop's real stall, and the
        # attribution is what makes the reflexion lane engage.
        repeated_calls = [
            item for item in prepared_calls if int(item.get("prior_successes") or 0) >= 1
        ]
        if _turn_repeated_without_new_evidence(
            prepared_calls,
            turn_evidence_ids=turn_evidence_ids,
            evidence_ids_seen=evidence_ids_seen,
        ):
            identical_success_turns += 1
            repeated_tool_ids |= {
                str(item["requested_tool_id"]) for item in repeated_calls
            }
        else:
            identical_success_turns = 0
            repeated_tool_ids = set()
        evidence_ids_seen |= turn_evidence_ids
        if first_failure is not None:
            item, exc = first_failure
            _post_tool_call_event(
                client,
                config,
                task_path=task_path,
                execution_id=execution_id,
                turn_index=turn_index,
                status="failed",
                tool_id=str(item.get("requested_tool_id") or "invalid_tool_call"),
                tool_call_id=str(item.get("call_id") or ""),
                duration_ms=max(
                    0,
                    round((time.perf_counter() - float(item.get("started_at") or time.perf_counter())) * 1000),
                ),
                summary=f"Tool {item.get('requested_tool_id')} failed before producing an observation.",
                error_type=type(exc).__name__,
                error_message=_safe_worker_error_message(exc),
            )
            raise exc
        total_tool_calls += len(tool_records)
        total_envelopes += len(envelopes)
        pending_gate_ids = tuple(
            str(item.get("action_request_id") or "")
            for item in tool_records
            if item.get("status") == "waiting_user" and item.get("action_request_id")
        )
        if pending_gate_ids:
            final_status = "waiting_user"
            final_summary = _localized(
                envelope,
                "Agent 已在需要人工审核的工具操作处暂停。",
                "Agent paused at an operator-reviewed tool action.",
            )
            final_next_action = _localized(
                envelope,
                "请在 Agent 对话中批准或拒绝待处理的工具操作。",
                "Approve or reject the pending tool action in the Agent conversation.",
            )
            final_blocker = f"tool_gate:{pending_gate_ids[0]}"
            trace.stage = "runtime_state_commit"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message=message,
                tool_calls=tuple(tool_records),
                tool_result_envelopes=tuple(envelopes),
                status="waiting_user",
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={"category": "operator_gate", "blockers": list(pending_gate_ids)},
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "route": route_meta,
                    "usage": usage,
                    "runner_id": runner_id,
                    "pending_action_request_ids": list(pending_gate_ids),
                    "continuation_kind": "runtime_task_retry",
                },
            )
            break
        if any(item.get("status") == "waiting_agent" for item in tool_records):
            final_status = "waiting_agent"
            final_summary = _localized(
                envelope,
                "Agent 已在等待其它 Agent 消息后挂起，释放租约且不消耗模型轮次。",
                "Agent parked waiting for messages from other agents; the lease was released and no model turns are consumed.",
            )
            final_next_action = _localized(
                envelope,
                "消息到达后任务会自动唤醒，Agent 将处理收件箱并继续当前目标。",
                "The task is woken automatically when a message arrives; the Agent will process its inbox and continue.",
            )
            final_blocker = "agent_waiting"
            trace.stage = "runtime_state_commit"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message=message,
                tool_calls=tuple(tool_records),
                tool_result_envelopes=tuple(envelopes),
                status="waiting_agent",
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={"category": "agent_wait", "blockers": ("agent_waiting",)},
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "route": route_meta,
                    "usage": usage,
                    "runner_id": runner_id,
                    "continuation_kind": "agent_wait_resume",
                },
            )
            break
        tool_loop_summary = _localized(
            envelope,
            f"Agent 已执行 {len(tool_records)} 次工具调用，并保留了压缩后的 Observation envelope。",
            f"Agent executed {len(tool_records)} tool call(s) and retained compact observation envelopes.",
        )
        trace.stage = "runtime_state_commit"
        _post_tool_loop_turn(
            client,
            config,
            task_path=task_path,
            task=task,
            lease_id=lease_id,
            worker_id=worker_id,
            holder_id=holder_id,
            execution_id=execution_id,
            turn_index=turn_index,
            llm_message=_bounded_assistant_message(message),
            tool_calls=tuple(tool_records),
            tool_result_envelopes=tuple(envelopes),
            status="running",
            summary=tool_loop_summary,
            next_action=_localized(
                envelope,
                "携带压缩后的观测结果继续 LLM 工具循环。",
                "Continue the LLM tool loop with compact observations.",
            ),
            update_task=False,
            release_lease=False,
            metadata={
                "provider": provider_meta,
                "route": route_meta,
                "usage": usage,
                "runner_id": runner_id,
                "dry_run_llm": _effective_dry_run_llm(config),
                "execute_tools": config.execute_tools,
                **(
                    {"degradation_strategy": degradation}
                    if degradation is not None and last_degradation_turn == turn_index
                    else {}
                ),
                **({"reflection_outcome": reflection_outcome} if reflection_outcome else {}),
            },
        )
        trace.stage = "model_response_processing"
        claimed_tool_ids.update(str(item.get("tool_id") or "") for item in tool_records)
        turns_since_progress = (
            0
            if _tool_batch_made_progress(tool_records, envelopes)
            else turns_since_progress + 1
        )
        if tool_records and not _tool_batch_made_progress(tool_records, envelopes):
            consecutive_failed_turns += 1
        else:
            consecutive_failed_turns = 0
        if consecutive_failed_turns >= 3 and last_degradation_turn < turn_index:
            last_degradation_turn = turn_index
            degradation = degradation_strategy_for(
                kind="tool" if tool_records else "model",
                consecutive_failures=consecutive_failed_turns,
                has_fallback_route=bool(provider_meta.get("fallback_count")),
            )
            messages.append(
                {
                    "role": "user",
                    "content": _bounded_text(
                        f"System degradation directive ({degradation['strategy']}): "
                        f"{degradation['reason']}",
                        2000,
                    ),
                }
            )
        messages.append(_bounded_assistant_message(message))
        messages.extend(guard_tool_message(item) for item in tool_messages)
        if failed_batch_calls:
            pending_reflection = {
                "trigger_turn_index": turn_index,
                "failed_calls": failed_batch_calls,
            }
            messages.append(_bound_user_message(_reflection_directive_message(envelope, failed_batch_calls)))
    else:
        task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        auto_continue_count = safe_int(task_metadata.get("auto_continue_count"), default=0)
        total_turns_consumed = (
            safe_int(task_metadata.get("total_turns_consumed"), default=0) + per_claim_turn_cap
        )
        progress_note = _localized(
            envelope,
            f"当前节点已完成 {total_tool_calls} 次工具调用并保留 {total_envelopes} 个观测。",
            f"This node completed {total_tool_calls} tool call(s) and retained {total_envelopes} observation envelope(s).",
        )
        bounded_stage1 = claim_worker_kind in _BOUNDED_STAGE1_WORKER_KINDS
        already_forced_final = bool(task_metadata.get("tool_budget_exhausted_force_final"))
        service_handler_or_host_stage = (
            str(task_metadata.get("source") or "") == "agent_framework_service_handler"
            or bool(task_metadata.get("target_agent_task"))
            or bool(task_metadata.get("host_stage_run_agent"))
            or bool(task_metadata.get("host_stage_node"))
        )
        within_total_budget = total_turns_consumed < config.max_total_turns_per_task
        contract_only_segment = bounded_stage1 or (
            service_handler_or_host_stage and auto_continue_count >= 1
        )
        if within_total_budget and contract_only_segment and not already_forced_final:
            # Bounded stage-1 workers must not replay tool loops: the next
            # segment runs contract-repair-only (tools disabled), which is one
            # cheap finalization attempt instead of another multi-turn probe.
            next_auto_continue = auto_continue_count + 1
            final_status = "ready"
            final_summary = _localized(
                envelope,
                f"达到单次轮次上限，转入只输出最终契约的收尾段（第 {next_auto_continue} 段；任务总轮次 {total_turns_consumed}/{config.max_total_turns_per_task}）。{progress_note}",
                f"Per-claim turn cap reached; switching to a final-contract-only segment (segment {next_auto_continue}; task turns {total_turns_consumed}/{config.max_total_turns_per_task}). {progress_note}",
            )
            final_next_action = _localized(
                envelope,
                "下一段禁止调用工具，只输出节点输出契约。",
                "The next segment disables tools and only emits the node output contract.",
            )
            final_blocker = "max_turns_reached_force_final"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=per_claim_turn_cap,
                llm_message={"role": "assistant", "content": final_summary},
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                # Status "ready" must stay claimable: any blockers here would
                # make the control plane skip the task on the next claim.
                failure_attribution={},
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "failure_category": "max_turns_reached",
                    "auto_continue_reason": "max_turns_reached_force_final",
                    "auto_continue_count": next_auto_continue,
                    "total_turns_consumed": total_turns_consumed,
                    "max_total_turns_per_task": config.max_total_turns_per_task,
                    "tool_budget_exhausted_force_final": True,
                },
            )
        elif within_total_budget:
            next_auto_continue = auto_continue_count + 1
            node_phase = str(task_metadata.get("phase") or task.get("phase") or "")
            repeated_proof_gap = (
                node_phase in {"l4_control_validation", "l5_impact_validation"}
                # 3 segments, not 2: on the r6 acceptance run the L4/L5 nodes
                # degraded to "limited conclusion" after two segments and the
                # report ended with 8 confirmed against 6 candidates + 9
                # evidence-bearing rows that never reached L4/L5 depth.  One more
                # segment is what the proof loop needs to actually try the
                # confirmation tools before the node is allowed to degrade.
                and auto_continue_count >= 3
            )
            if repeated_proof_gap:
                # Do not let the run agent replay a proof-loop node forever when
                # the target cannot produce L4/L5 evidence. Degrade the node to
                # a limited conclusion and release it so the graph advances.
                final_status = "completed"
                final_summary = _localized(
                    envelope,
                    f"证据缺口重试超过阈值（第 {next_auto_continue} 段；任务总轮次 {total_turns_consumed}/{config.max_total_turns_per_task}），当前节点降级为受限结论并推进后续阶段。{progress_note}",
                    f"Proof-loop evidence gap retried past threshold (segment {next_auto_continue}; task turns {total_turns_consumed}/{config.max_total_turns_per_task}); node degraded to a limited conclusion and the run proceeds. {progress_note}",
                )
                final_next_action = _localized(
                    envelope,
                    "节点已以降级结论完成，继续证据裁判与报告阶段；L4/L5 未证明项在报告中如实标注。",
                    "Node completed as degraded; proceed to evidence judge and reporting. Unproven L4/L5 items are recorded truthfully in the report.",
                )
                final_blocker = "evidence_gap_degraded"
            else:
                final_status = "ready"
                final_summary = _localized(
                    envelope,
                    f"达到单次轮次上限，Agent 持续执行当前节点（第 {next_auto_continue} 段；任务总轮次 {total_turns_consumed}/{config.max_total_turns_per_task}）。{progress_note}",
                    f"Per-claim turn cap reached; the Agent keeps executing this node (segment {next_auto_continue}; task turns {total_turns_consumed}/{config.max_total_turns_per_task}). {progress_note}",
                )
                final_next_action = _localized(
                    envelope,
                    "已自动进入下一段执行，Agent 将携带已有观测继续当前节点。",
                    "The Agent automatically continues this node with existing observations.",
                )
                final_blocker = "max_turns_reached_auto_continue"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=per_claim_turn_cap,
                llm_message={"role": "assistant", "content": final_summary},
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={},
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "failure_category": "evidence_gap_degraded" if repeated_proof_gap else "max_turns_reached",
                    "auto_continue_reason": "evidence_gap_degraded" if repeated_proof_gap else "max_turns_reached_auto_continue",
                    "degraded": True if repeated_proof_gap else False,
                    "degradation_reason": "proof_loop_evidence_gap_after_retries" if repeated_proof_gap else "",
                    "auto_continue_count": next_auto_continue,
                    "total_turns_consumed": total_turns_consumed,
                    "max_total_turns_per_task": config.max_total_turns_per_task,
                },
            )
        else:
            final_status = "failed"
            final_summary = _localized(
                envelope,
                f"Agent 已完成 {total_turns_consumed} 轮模型调用仍未产出最终响应，达到任务总轮次预算（{config.max_total_turns_per_task}）后暂停等待人工决策。{progress_note}",
                "The Agent consumed the total task turn budget without producing a final response; execution paused for operator review. " + progress_note,
            )
            final_next_action = _localized(
                envelope,
                "请查看已有工具观测与失败原因；可以调整指令继续、提高任务总轮次预算，或创建目标更聚焦的重试分支。",
                "Review the recorded tool observations and failure cause; adjust steering and continue, raise the task turn budget, or create a focused retry branch.",
            )
            final_blocker = "max_turns_reached"
            _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=per_claim_turn_cap,
                llm_message={"role": "assistant", "content": final_summary},
                status=final_status,
                summary=final_summary,
                next_action=final_next_action,
                failure_attribution={
                    "category": "max_turns_reached",
                    "blockers": ("max_turns_reached",),
                    "auto_continue_count": auto_continue_count,
                    "total_turns_consumed": total_turns_consumed,
                    "max_total_turns_per_task": config.max_total_turns_per_task,
                },
                repair_actions=("increase_turn_budget_or_retry_with_narrower_objective",),
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "auto_continue_count": auto_continue_count,
                    "total_turns_consumed": total_turns_consumed,
                    "max_total_turns_per_task": config.max_total_turns_per_task,
                    **({"subagent_budget_exceeded": True} if _subagent_budget_explicit(task) else {}),
                },
            )

    _persist_run_agent_transcript(
        client,
        config,
        task_path,
        task,
        messages,
        transcript_prefix_start if claim_context_compacted else transcript_persist_from,
        _transcript_context_ceiling(provider_meta),
        replace_previous=claim_context_compacted,
        evidence_artifacts=evidence_artifacts,
        evidence_aliases=evidence_aliases,
    )

    return AgentWorkerTaskSummary(
        task_id=task_id,
        agent_role=str(task.get("agent_role") or ""),
        worker_kind=str(task.get("worker_kind") or ""),
        host_run_id=str(task.get("host_run_id") or ""),
        lease_id=lease_id,
        status=final_status,
        turn_count=last_turn_index,
        tool_call_count=total_tool_calls,
        envelope_count=total_envelopes,
        summary=final_summary,
        next_action=final_next_action,
        blocker=final_blocker,
        execution_id=execution_id,
        llm_provider=str(provider_meta.get("provider") or ""),
        llm_model=str(provider_meta.get("model") or ""),
        dry_run_llm=_effective_dry_run_llm(config),
        execute_tools=config.execute_tools,
        mission_id=str(task.get("mission_id") or ""),
        conversation_id=str(task.get("conversation_id") or ""),
        graph_run_id=str(task.get("graph_run_id") or ""),
    )


def _replay_approved_tool_actions(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task_path: str,
    task: dict[str, Any],
    runtime: "_TaskToolRuntime",
    messages: list[dict[str, Any]],
    lease_id: str,
    worker_id: str,
    holder_id: str,
    execution_id: str,
    provider_meta: dict[str, Any],
    runner_id: str,
) -> dict[str, Any] | None:
    """Execute exact operator-approved capabilities before resuming the LLM.

    A Human Gate pauses the worker after the model has already proposed a
    concrete tool and argument set.  Re-asking a fresh model turn to recreate
    those arguments is lossy and can strand the task.  The durable approval is
    therefore consumed exactly once, its Observation is persisted, and only
    then is the model resumed with the compact result.
    """

    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    approved = tuple(
        item
        for item in metadata.get("approved_tool_gates", ())
        if isinstance(item, dict)
        and bool(item.get("single_use", True))
        and str(item.get("tool_id") or "").strip()
        and isinstance(item.get("arguments"), dict)
    )
    if not approved:
        return None

    tool_call_count = 0
    envelope_count = 0
    next_turn_index = 1
    for index, capability in enumerate(approved, start=1):
        runtime.turn_index = index
        tool_id = str(capability.get("tool_id") or "").strip()
        arguments = dict(capability.get("arguments") or {})
        action_request_id = str(capability.get("action_request_id") or "")
        call_id = f"approved_{action_request_id or _tool_call_fingerprint(tool_id, arguments)[:24]}"
        raw_call = {
            "id": call_id,
            "type": "function",
            "function": {
                "name": "tool_call",
                "arguments": json.dumps(
                    {
                        "tool_id": tool_id,
                        "arguments": arguments,
                        "reason": str(
                            capability.get("reason")
                            or _localized(
                                runtime.envelope,
                                "执行操作员明确批准的工具操作。",
                                "Execute the exact operator-approved tool action.",
                            )
                        ),
                    },
                    ensure_ascii=False,
                    default=str,
                ),
            },
        }
        call_record, envelope_payload, tool_message = runtime.execute_model_tool_call(raw_call)
        tool_call_count += 1
        envelope_count += 1 if envelope_payload else 0
        waiting_user = str(call_record.get("status") or "") == "waiting_user"
        pending_action_request_id = str(call_record.get("action_request_id") or "")
        _post_tool_loop_turn(
            client,
            config,
            task_path=task_path,
            task=task,
            lease_id=lease_id,
            worker_id=worker_id,
            holder_id=holder_id,
            execution_id=execution_id,
            turn_index=index,
            llm_message={
                "role": "assistant",
                "content": _localized(
                    runtime.envelope,
                    "已执行操作员明确批准的工具操作。" if not waiting_user else "已批准的工具操作仍被 Gate 阻止。",
                    "Executed the exact tool action approved by the operator."
                    if not waiting_user
                    else "Approved tool action remained gated.",
                ),
            },
            tool_calls=(call_record,),
            tool_result_envelopes=(envelope_payload,) if envelope_payload else (),
            status="waiting_user" if waiting_user else "running",
            summary=(
                _localized(
                    runtime.envelope,
                    "持久化的单次批准未能被消费，系统已记录新的人工确认。",
                    "The durable single-use approval could not be consumed; a renewed Human Gate was recorded.",
                )
                if waiting_user
                else _localized(
                    runtime.envelope,
                    f"已执行操作员批准的工具 {tool_id}，并保留其压缩后的 Observation envelope。",
                    f"Executed operator-approved tool {tool_id} and retained its compact Observation envelope.",
                )
            ),
            next_action=(
                _localized(
                    runtime.envelope,
                    "请在 Agent 对话中审核新生成的工具操作确认项。",
                    "Review the renewed tool action in the Agent conversation.",
                )
                if waiting_user
                else _localized(
                    runtime.envelope,
                    "携带已批准工具的 Observation 恢复 LLM 执行。",
                    "Resume the LLM with the approved tool Observation.",
                )
            ),
            failure_attribution={"category": "operator_gate", "blockers": [pending_action_request_id]}
            if waiting_user
            else {},
            update_task=waiting_user,
            release_lease=waiting_user,
            metadata={
                "provider": provider_meta,
                "runner_id": runner_id,
                "human_gate_continuation": True,
                "approved_action_request_id": action_request_id,
                "approved_tool_id": tool_id,
                "single_use_capability": True,
            },
        )
        next_turn_index = index + 1
        if waiting_user:
            return {
                "status": "waiting_user",
                "blocker": f"tool_gate:{pending_action_request_id}" if pending_action_request_id else "approved_tool_gate_not_consumed",
                "tool_call_count": tool_call_count,
                "envelope_count": envelope_count,
                "next_turn_index": next_turn_index,
            }
        compact_observation: dict[str, Any]
        try:
            compact_observation = json.loads(str(tool_message.get("content") or "{}"))
        except json.JSONDecodeError:
            compact_observation = {"summary": str(tool_message.get("content") or "")}
        messages.append(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "continuation": "operator_approved_tool_executed",
                        "action_request_id": action_request_id,
                        "tool_id": tool_id,
                        "observation": compact_observation,
                        "instruction": _localized(
                            runtime.envelope,
                            "从该 Observation 继续当前节点。除非新证据需要新的独立提案，否则不要重复已批准的操作。",
                            "Continue the current node from this Observation. Do not repeat the approved action unless new evidence requires a distinct proposal.",
                        ),
                    },
                    ensure_ascii=False,
                    default=str,
                ),
            }
        )
    return {
        "status": "running",
        "blocker": "",
        "tool_call_count": tool_call_count,
        "envelope_count": envelope_count,
        "next_turn_index": next_turn_index,
    }


class _TaskToolRuntime(
    _TestIdentityToolMixin,
    _Stage1PrioritisationToolMixin,
    _AgentGraphToolMixin,
    _InteractionToolMixin,
    _AttackChainToolMixin,
    _KnowledgeToolMixin,
    _ToolInspectionMixin,
    _OnlineSearchMixin,
    _WebTrafficToolMixin,
    _BrowserSessionToolMixin,
    _PocToolMixin,
    _CanaryToolMixin,
    _RunHistoryToolMixin,
    _CveToolMixin,
    _GovernanceToolMixin,
    _SpaSnapshotToolMixin,
    _ZapToolMixin,
    _ApiContractToolMixin,
    _SelfBuiltToolMixin,
    _ExternalMcpToolMixin,
):
    def _l3_shell_tool_forbidden(
        self,
        tool_id: str,
        arguments: dict[str, Any],
        *,
        browser_sessions: Sequence[Mapping[str, Any]] | None = None,
    ) -> bool:
        """Whether an L3 owner tried to bypass session-aware HTTP tools.

        L3 safe validation owns target-facing HTTP evidence. The persistent
        shell is for local evidence processing and later callback work; letting
        it reconstruct login/cookie flows severs browser-session handoff and
        bypasses the session-aware tool wrappers.
        """

        metadata = self.task.get("metadata") if isinstance(self.task.get("metadata"), dict) else {}
        envelope = getattr(self, "envelope", {})
        envelope = envelope if isinstance(envelope, dict) else {}
        node_id = str(
            metadata.get("target_phase")
            or metadata.get("host_stage_node")
            or envelope.get("node_id")
            or envelope.get("node_phase")
            or ""
        )
        is_coverage_validator = (
            (
                str(metadata.get("source") or "") == "coverage_fanout"
                or str(metadata.get("spawn_reason") or "") == "coverage_fanout"
            )
            and str(self.task.get("worker_kind") or "") == "safe_validation"
        )
        if (
            node_id
            not in {
                "l3_safe_validation",
                "command_primitive_verification",
                "l4_control_validation",
                "l5_impact_validation",
            }
            and not is_coverage_validator
        ):
            return False
        effective_tool_id, effective_arguments = _effective_tool_call(tool_id, arguments)
        if effective_tool_id in {"kali_bash_exec", "local_shell_command"}:
            return not shell_uses_multipart_upload(effective_arguments)
        if effective_tool_id != "web_login_form":
            return False
        context_refs = (
            self.envelope.get("context_refs")
            if isinstance(self.envelope.get("context_refs"), dict)
            else {}
        )
        state_refs = (
            context_refs.get("state_refs")
            if isinstance(context_refs.get("state_refs"), dict)
            else {}
        )
        return bool(
            _strings(state_refs.get("credential_accepted_refs"))
            or _strings(state_refs.get("authenticated_surface_refs"))
            or (
                browser_sessions is not None
                and bool(
                    _browser_session_cookie_for_target(
                        browser_sessions,
                        str(arguments.get("target") or arguments.get("url") or ""),
                    )[0]
                )
            )
        )

    def _host_target_shell_replacement(
        self,
        tool_id: str,
        arguments: dict[str, Any],
    ) -> str:
        """Prefer registered target tools over direct binaries in Host shell."""

        metadata = self.task.get("metadata") if isinstance(self.task.get("metadata"), dict) else {}
        envelope = self.envelope if isinstance(self.envelope, dict) else {}
        if not (
            bool(metadata.get("host_target_loop"))
            or str(envelope.get("graph_kind") or "") == "host_target_loop"
        ):
            return ""
        effective_tool_id, effective_arguments = _effective_tool_call(tool_id, arguments)
        if effective_tool_id not in {"kali_bash_exec", "local_shell_command"}:
            return ""
        replacement = shell_specialized_tool_replacement(effective_arguments)
        if not replacement:
            return ""
        if replacement == "http_state_change_workflow" and shell_uses_multipart_upload(
            effective_arguments
        ):
            # The registered HTTP capability now expresses multipart uploads and
            # keeps the target-bound request/session/evidence chain. Prefer it
            # over a one-shot shell exception whenever the tool is available.
            replacement = "curl_http_probe"
        try:
            self.registry.get(replacement)
        except (KeyError, ValueError):
            # A custom deployment may intentionally omit a specialist.  In
            # that case shell remains the only available capability.
            return ""
        return replacement

    def _state_change_tool_forbidden(self, tool_id: str, arguments: dict[str, Any]) -> bool:
        """Block one-shot requests that promise, but do not execute, rollback."""

        metadata = self.task.get("metadata") if isinstance(self.task.get("metadata"), dict) else {}
        node_id = str(metadata.get("target_phase") or metadata.get("host_stage_node") or "")
        envelope = self.envelope if isinstance(self.envelope, dict) else {}
        if not (
            node_id
            or bool(metadata.get("host_target_loop"))
            or str(envelope.get("graph_kind") or "") == "host_target_loop"
        ):
            return False
        effective_tool_id, effective_arguments = _effective_tool_call(tool_id, arguments)
        if effective_tool_id == "http_state_change_workflow":
            return False
        if effective_tool_id == "curl_http_probe" and (
            isinstance(effective_arguments.get("multipart_file"), Mapping)
            or isinstance(effective_arguments.get("multipart_fields"), Mapping)
        ):
            # A bounded multipart POST is a supported first-class transport.
            # It still becomes durable mutation debt until readback and
            # verified rollback are recorded.
            return False
        if effective_tool_id in {"kali_bash_exec", "local_shell_command"} and shell_uses_multipart_upload(
            effective_arguments
        ):
            # No registered multipart workflow exists yet. This narrow path is
            # allowed so upload proof remains possible, but the Host mutation
            # ledger still requires cleanup before finish.
            return False
        return bool(durable_mutation_signal(effective_tool_id, effective_arguments))

    def _final_contract_tool_forbidden(self) -> bool:
        """Whether this claim is contract-only and must not execute tools."""

        metadata = self.task.get("metadata") if isinstance(self.task.get("metadata"), dict) else {}
        return not _contract_repair_tools_allowed(metadata)

    def __init__(
        self,
        *,
        client: JsonHttpClient,
        config: AgentWorkerRunnerConfig,
        task: dict[str, Any],
        envelope: dict[str, Any],
    ) -> None:
        self.client = client
        self.config = config
        self.task = task
        self.envelope = envelope
        app_config = load_app_config(config.config_path)
        apply_runtime_environment(app_config)
        self.registry = ToolRegistry.from_file(config.tools_path)
        self.store = EvidenceStore(app_config.run.output_dir, run_id=_local_worker_artifact_run_id(task))
        self.session = SessionStore(self.store.run_dir, self.store.run_id)
        self.scope = _scope_from_envelope(envelope, fallback=app_config.scope)
        self.mode = str(envelope.get("risk_mode") or app_config.run.mode or "safe_mode")
        self.require_human_gate_for = app_config.run.require_human_gate_for
        self.turn_index = 1
        self._consumed_tool_gate_fingerprints: set[str] = set()
        self._artifact_read_counts: dict[str, int] = {}
        self._resource_reads_used = 0
        # The control-plane tool catalog is immutable for the lifetime of a
        # single claim; caching it prevents the model from re-POSTing
        # /agent-tools:inspect on every tool_search/tool_detail round (a large
        # fraction of the observed 513 model calls).
        self._tool_inspect_cache: dict[tuple[Any, ...], dict[str, Any]] = {}
        self._external_mcp_policy_tracker = PolicyViolationTracker()
        self._external_mcp_gateway_calls: list[dict[str, Any]] = []
        self._native_tool_policy_tracker = PolicyViolationTracker()
        self._native_tool_gateway_calls: list[dict[str, Any]] = []
        self._native_tool_cancellation = _AgentTaskToolCancellation(
            engagement_id=config.engagement_id,
            task_id=str(task.get("task_id") or ""),
        )
        self._shared_lock = threading.RLock()
        self._policy_blocked_tool_attempts: dict[str, int] = {}
        self._policy_blocked_tool_replacements: dict[str, tuple[str, ...]] = {}
        self.knowledge_retrieval_guard = self._initial_knowledge_retrieval_guard()
        self._persist_knowledge_retrieval_guard()

    def _resource_read_uri_for(self, tool_id: str, arguments: dict[str, Any]) -> str:
        """Return the artifact URI a resource_read (direct or nested) would open."""

        if tool_id == "resource_read":
            return str(arguments.get("uri") or "").strip()
        if tool_id == "tool_call":
            try:
                nested_tool_id, nested_arguments, _ = normalize_dynamic_tool_call_arguments(arguments)
            except Exception:  # noqa: BLE001 - malformed nested call yields no resource URI.
                return ""
            if nested_tool_id == "resource_read":
                return str(nested_arguments.get("uri") or "").strip()
        return ""

    def _policy_blocked_tool_suppressed(self, tool_id: str) -> bool:
        with self._shared_lock:
            return self._policy_blocked_tool_attempts.get(tool_id, 0) >= 2

    def execute_model_tool_call(
        self,
        raw_call: dict[str, Any],
        *,
        suppress_reason: str = "",
        browser_sessions: Sequence[Mapping[str, Any]] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        call_id = str(raw_call.get("id") or raw_call.get("call_id") or "")
        try:
            tool_id = tool_call_function_name(raw_call)
            canonical_tool_id = internal_tool_id_from_function_name(tool_id)
            arguments = tool_call_arguments(raw_call)
            if canonical_tool_id != tool_id:
                tool_id = canonical_tool_id
                raw_call = _rewrite_tool_call_arguments(
                    raw_call,
                    arguments,
                    tool_id=tool_id,
                )
        except Exception as exc:  # noqa: BLE001 - model argument errors become observations.
            tool_id = str((raw_call.get("function") or {}).get("name") or "invalid_tool_call")
            arguments = {}
            result = self._synthetic_result(
                tool_id=tool_id,
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    f"无法解析工具调用参数：{type(exc).__name__}: {exc}",
                    f"Tool call arguments could not be decoded: {type(exc).__name__}: {_bounded_text(str(exc), 1000)}",
                ),
                # A model-authored tool call may contain a huge invalid JSON
                # payload (e.g. a long bash command with broken quoting). The
                # full exception text embeds that payload; when it flows into
                # output_summary it exceeds the control-plane contract (422
                # string_too_long) and kills the whole node commit. Keep the
                # diagnostic bounded: exact error type + truncated excerpt,
                # never echo the full raw arguments back into summary/stderr.
                stdout={
                    "raw_tool_call": redact_secrets(raw_call),
                    "error": _bounded_text(str(exc), 1000),
                    "raw_tool_call_truncated": len(str(exc)) > 1000,
                },
                stderr=_bounded_text(str(exc), 1000),
                command=("tool-runtime", "invalid_tool_call", tool_id),
            )
        else:
            if suppress_reason:
                result = self._synthetic_result(
                    tool_id=tool_id,
                    status="repeated_failure_suppressed",
                    summary=suppress_reason,
                    stdout={
                        "tool_id": tool_id,
                        "arguments": redact_secrets(arguments),
                        "suppression": "identical_failed_call_limit",
                    },
                    stderr=suppress_reason,
                    command=("tool-runtime", "suppress-repeated-failure", tool_id),
                    request_arguments=arguments,
                )
            elif self._policy_blocked_tool_suppressed(tool_id):
                with self._shared_lock:
                    replacements = self._policy_blocked_tool_replacements.get(tool_id, ())
                replacement_text = ", ".join(replacements) or "a different registered capability"
                reason = _localized(
                    self.envelope,
                    f"工具 {tool_id} 已连续被策略阻断两次；本次不再执行。"
                    f"下一步必须改用 {replacement_text} 或调整假设，不得重复调用 {tool_id}。",
                    f"Tool {tool_id} was policy-blocked twice; this call is suppressed. "
                    f"Use {replacement_text} or change the hypothesis instead of calling {tool_id} again.",
                )
                result = self._synthetic_result(
                    tool_id=tool_id,
                    status="repeated_failure_suppressed",
                    summary=reason,
                    stdout={
                        "tool_id": tool_id,
                        "suppression": "policy_blocked_tool_limit",
                        "replacement_tools": list(replacements),
                    },
                    stderr=reason,
                    command=("tool-runtime", "suppress-policy-blocked-tool", tool_id),
                    request_arguments=arguments,
                )
            elif self._final_contract_tool_forbidden():
                result = self._synthetic_result(
                    tool_id=tool_id,
                    status="blocked",
                    summary=_localized(
                        self.envelope,
                        (
                            "本段是最终契约修复段，工具调用已禁用。"
                            "请基于已记录的 Observation 直接输出完整结构化契约。"
                        ),
                        (
                            "This is the final contract segment and tool calls are disabled. "
                            "Emit the complete structured contract from the recorded observations."
                        ),
                    ),
                    stdout={
                        "tool_id": tool_id,
                        "blocked_reason": "final_contract_tools_disabled",
                    },
                    stderr="final_contract_tools_disabled",
                    command=("tool-runtime", "block-final-contract-tool", tool_id),
                    request_arguments=arguments,
                )
            elif (shell_replacement := self._host_target_shell_replacement(tool_id, arguments)):
                result = self._synthetic_result(
                    tool_id=tool_id,
                    status="blocked",
                    summary=_localized(
                        self.envelope,
                        (
                            "Host 会话检测到直接在 shell 中调用目标侧通用工具。"
                            f"请改用已注册的 {shell_replacement}；它会统一处理 scope、会话和证据。"
                        ),
                        (
                            "The Host session detected a direct target-facing binary inside shell. "
                            f"Use the registered {shell_replacement} tool so scope, session and "
                            "evidence handling remain consistent."
                        ),
                    ),
                    stdout={
                        "tool_id": tool_id,
                        "blocked_reason": "target_shell_requires_registered_tool",
                        "replacement_tools": [shell_replacement],
                    },
                    stderr="target_shell_requires_registered_tool",
                    command=("tool-runtime", "block-target-shell-binary", tool_id),
                    request_arguments=arguments,
                )
            elif self._l3_shell_tool_forbidden(
                tool_id,
                arguments,
                browser_sessions=browser_sessions,
            ):
                result = self._synthetic_result(
                    tool_id=tool_id,
                    status="blocked",
                    summary=_localized(
                        self.envelope,
                        (
                            "L3 目标侧验证禁止绕过会话感知工具：不得用 kali_bash_exec "
                            "重构登录/Cookie，也不得在已有凭据会话时重复 web_login_form。"
                            "请改用 curl_http_probe、sqlmap_safe_probe 或 browser_verify；"
                            "运行时会自动附加已记录的 browser session。"
                        ),
                        (
                            "L3 target-facing validation must not bypass session-aware tools: do not "
                            "reconstruct login/cookies with kali_bash_exec, and do not repeat "
                            "web_login_form while a credential session exists. Use curl_http_probe, "
                            "sqlmap_safe_probe, or browser_verify; "
                            "the runtime attaches the recorded browser session automatically."
                        ),
                    ),
                    stdout={
                        "tool_id": tool_id,
                        "blocked_reason": "l3_requires_session_aware_http_tools",
                        "replacement_tools": [
                            "curl_http_probe",
                            "sqlmap_safe_probe",
                            "browser_verify",
                            "http_state_change_workflow",
                        ],
                    },
                    stderr="l3_requires_session_aware_http_tools",
                    command=("tool-runtime", "block-l3-shell", tool_id),
                    request_arguments=arguments,
                )
            elif self._state_change_tool_forbidden(tool_id, arguments):
                result = self._synthetic_result(
                    tool_id=tool_id,
                    status="blocked",
                    summary=_localized(
                        self.envelope,
                        (
                            "该请求会改变持久状态，不能用一次性 HTTP 工具执行。"
                            "请改用 http_state_change_workflow，并在同一次调用中提供 "
                            "change、rollback 以及可能的 readback。"
                        ),
                        (
                            "This request changes durable state and cannot run as a one-shot HTTP "
                            "tool. Use http_state_change_workflow with change, rollback, and when "
                            "possible readback request objects in the same call."
                        ),
                    ),
                    stdout={
                        "tool_id": tool_id,
                        "blocked_reason": "state_change_requires_rollback_workflow",
                        "replacement_tools": ["http_state_change_workflow"],
                    },
                    stderr="state_change_requires_rollback_workflow",
                    command=("tool-runtime", "block-state-change", tool_id),
                    request_arguments=arguments,
                )
            else:
                read_uri = self._resource_read_uri_for(tool_id, arguments)
                if read_uri and self._artifact_read_counts.get(read_uri, 0) >= MAX_ARTIFACT_READS:
                    result = self._synthetic_result(
                        tool_id="resource_read",
                        status="repeated_read_suppressed",
                        summary=_localized(
                            self.envelope,
                            (
                                f"已多次读取 {read_uri}，其内容已包含在上文 Observation 中。"
                                "请直接执行下一步工具（如 tool_call 调用已注册的工具），不要再重复读取该 artifact。"
                            ),
                            (
                                f"Artifact {read_uri} was already read multiple times and its content is in the "
                                "observations. Execute the next registered tool directly instead of re-reading it."
                            ),
                        ),
                        stdout={"uri": read_uri, "suppression": "artifact_read_limit"},
                        stderr="artifact read limit reached; content is already in observations",
                        command=("tool-runtime", "resource_read", read_uri),
                        request_arguments=arguments,
                    )
                elif read_uri and self._resource_reads_used >= MAX_RESOURCE_READS_PER_TASK:
                    result = self._synthetic_result(
                        tool_id="resource_read",
                        status="read_budget_suppressed",
                        summary=_localized(
                            self.envelope,
                            (
                                f"本任务已读取 {MAX_RESOURCE_READS_PER_TASK} 次 artifact，读取预算已用尽。"
                                "现有 Observation 已包含所需内容，请直接执行已注册工具并产出结论，不要再读取新 artifact。"
                            ),
                            (
                                f"This task has used its {MAX_RESOURCE_READS_PER_TASK}-read artifact budget. "
                                "The existing observations contain what is needed; execute a registered tool now "
                                "and produce the result instead of reading another artifact."
                            ),
                        ),
                        stdout={"suppression": "resource_read_budget_exhausted"},
                        stderr="resource read budget exhausted",
                        command=("tool-runtime", "resource_read", read_uri),
                        request_arguments=arguments,
                    )
                else:
                    interrupt_pending, interrupt_reason = agent_task_interrupt_pending(
                        str(self.task.get("engagement_id") or ""),
                        str(self.task.get("task_id") or ""),
                    )
                    if interrupt_pending:
                        raise _AgentWorkerStreamInterrupted(
                            reason=interrupt_reason or "agent_message"
                        )
                    result = self._call_tool_runtime(tool_id, arguments)
                    interrupt_pending, interrupt_reason = agent_task_interrupt_pending(
                        str(self.task.get("engagement_id") or ""),
                        str(self.task.get("task_id") or ""),
                    )
                    if interrupt_pending:
                        raise _AgentWorkerStreamInterrupted(
                            reason=interrupt_reason or "agent_message"
                        )
                    if read_uri:
                        with self._shared_lock:
                            self._artifact_read_counts[read_uri] = self._artifact_read_counts.get(read_uri, 0) + 1
                            self._resource_reads_used += 1
        output = result.output
        output_status = str(getattr(output, "status", "") or "").lower()
        raw_output_stdout = getattr(output, "stdout", None)
        if isinstance(raw_output_stdout, Mapping):
            output_stdout = dict(raw_output_stdout)
        elif isinstance(raw_output_stdout, str):
            try:
                decoded_stdout = json.loads(raw_output_stdout)
            except (TypeError, ValueError):
                decoded_stdout = {}
            output_stdout = decoded_stdout if isinstance(decoded_stdout, Mapping) else {}
        else:
            output_stdout = {}
        blocked_reason = str(output_stdout.get("blocked_reason") or "")
        if output_status == "blocked" and blocked_reason not in {
            "",
            "final_contract_tools_disabled",
            "resource_read_budget_exhausted",
        }:
            with self._shared_lock:
                self._policy_blocked_tool_attempts[tool_id] = (
                    self._policy_blocked_tool_attempts.get(tool_id, 0) + 1
                )
                replacements = output_stdout.get("replacement_tools")
                if isinstance(replacements, (list, tuple)):
                    self._policy_blocked_tool_replacements[tool_id] = tuple(
                        str(item).strip()
                        for item in replacements
                        if str(item).strip()
                    )
        elif output_status in {"success", "completed", "partial", "ok", "dry_run"}:
            with self._shared_lock:
                self._policy_blocked_tool_attempts.pop(tool_id, None)
                self._policy_blocked_tool_replacements.pop(tool_id, None)
        gateway_trace = dict(getattr(result, "gateway_trace", None) or {})
        observation = ToolObservation(
            tool_id=output.tool_id,
            status=output.status,
            command=list(output.command),
            returncode=output.returncode,
            summary=output.summary,
            parsed_findings=list(output.parsed_findings),
            observation_packet={
                "summary": output.summary,
                "key_facts": _key_facts_for_output(output, tool_id=tool_id),
                "worker_kind": self.task.get("worker_kind"),
                "agent_role": self.task.get("agent_role"),
                "information_source": (
                    "knowledge" if output.tool_id in NATIVE_KNOWLEDGE_TOOL_IDS else "observation"
                ),
            },
            failure_category=_failure_category_for_output(output),
            artifact_paths=list(output.artifact_paths),
            request_arguments=dict(output.request_arguments or arguments),
        )
        # Host stage tasks are already bound to an approved asset by the
        # control plane. Persist that identity with the raw observation so a
        # local helper URL or callback endpoint cannot sever the evidence from
        # its owning Host task during later judge/report projection.
        if self.task.get("host_run_id") and self.task.get("target_asset_ids"):
            target_asset_id = str((self.task.get("target_asset_ids") or [""])[0] or "").strip()
            if target_asset_id:
                observation.request_arguments = {
                    **observation.request_arguments,
                    "asset_id": target_asset_id,
                }
        envelope = _build_envelope_for_result(output, observation, task=self.task)
        envelope_payload = envelope.model_dump(mode="json")
        knowledge_usage = _knowledge_tool_usage_metadata(
            tool_id,
            {"stdout": output.stdout},
        )
        observation.tool_result_envelope = envelope_payload
        self.session.record_event(
            "agent_worker_tool_observation_enveloped",
            {
                "task_id": self.task.get("task_id"),
                "tool_id": output.tool_id,
                "status": output.status,
                "envelope_id": envelope.envelope_id,
                "artifact_paths": list(output.artifact_paths),
            },
        )
        effective_tool_id, effective_arguments = _effective_tool_call(tool_id, arguments)
        action_request = None
        if _tool_requires_confirmation(result):
            action_request = self._request_tool_gate(
                tool_id=effective_tool_id,
                arguments=effective_arguments,
                summary=output.summary,
                risk=str(getattr(result, "tool", {}).get("risk_level") or "policy_review"),
            )
        call_record = {
            "call_id": call_id,
            "tool_id": tool_id,
            "arguments": redact_secrets(arguments),
            "reason": str(arguments.get("reason") or ""),
            "status": (
                "waiting_agent"
                if str(getattr(output, "status", "") or "") == "waiting_agent"
                else (
                    "waiting_user"
                    if action_request is not None
                    else ("failed" if _tool_result_is_error(result) else "completed")
                )
            ),
            "result_envelope_id": envelope.envelope_id,
            "command": redact_secrets(list(output.command)),
            "returncode": output.returncode,
            "output_summary": _bounded_text(output.summary, 1600),
            "artifact_refs": [str(item) for item in output.artifact_paths[:12]],
            "failure_category": str(observation.failure_category or ""),
            **({"knowledge_usage": knowledge_usage} if knowledge_usage else {}),
            **({"gateway_trace": gateway_trace} if gateway_trace else {}),
            **({"action_request_id": str(action_request.get("action_request_id") or "")} if action_request else {}),
        }
        tool_message = {
            "role": "tool",
            "tool_call_id": call_id,
            "name": provider_tool_function_name(tool_id),
            "content": json.dumps(
                _model_facing_tool_result(
                    tool_id=tool_id,
                    status=str(output.status or ""),
                    summary=str(output.summary or ""),
                    envelope=envelope,
                ),
                ensure_ascii=False,
                default=str,
            ),
        }
        return call_record, envelope_payload, tool_message

    def execute_model_tool_calls_batch(
        self,
        calls: tuple[tuple[dict[str, Any], str], ...],
        *,
        browser_sessions: Sequence[Mapping[str, Any]] | None = None,
    ) -> tuple[tuple[dict[str, Any], dict[str, Any], dict[str, Any]] | BaseException, ...]:
        """Execute one model turn's tool calls, parallelizing read-only batches.

        Each outcome is either the normal ``(call_record, envelope, message)``
        triple or the exception that call raised.  Outcomes preserve call
        order so the caller can emit events and raise the first failure exactly
        like the serial path.  Mutating/gated calls always fall back to serial
        execution.
        """

        raw_calls = tuple(raw for raw, _ in calls)
        if not _parallel_tool_batch_eligible(raw_calls):
            outcomes: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]] | BaseException] = []
            for raw, suppress in calls:
                try:
                    outcomes.append(
                        self.execute_model_tool_call(
                            raw,
                            suppress_reason=suppress,
                            browser_sessions=browser_sessions,
                        )
                    )
                except Exception as exc:  # noqa: BLE001 - preserved per call
                    outcomes.append(exc)
            return tuple(outcomes)
        callbacks = tuple(
            lambda raw=raw, suppress=suppress: self.execute_model_tool_call(
                raw,
                suppress_reason=suppress,
                browser_sessions=browser_sessions,
            )
            for raw, suppress in calls
        )
        outcomes, _paired_call_ids = execute_call_batch_with_tool_node(
            callbacks,
            max_concurrency=_PARALLEL_TOOL_MAX_WORKERS,
        )
        return outcomes  # type: ignore[return-value]

    def cancel_background_jobs(self) -> tuple[str, ...]:
        """System-level cancellation of live Kali background jobs (G18).

        Reads the persisted Kali shell state and terminates every live job so
        a leaked listener/helper cannot keep running after the Agent's tool
        wall-clock budget is exhausted.  Returns the job ids that were killed.
        """

        if not self.config.execute_tools:
            return ()
        try:
            state = self.session.load_kali_shell_state() or {}
        except Exception:  # noqa: BLE001 - cancellation is best-effort.
            state = {}
        jobs = state.get("jobs") if isinstance(state.get("jobs"), dict) else {}
        cancelled: list[str] = []
        for job_id in tuple(jobs.keys()):
            try:
                call_registered_tool(
                    config_path=self.config.config_path,
                    tools_path=self.config.tools_path,
                    tool_id="kali_bash_kill",
                    arguments={"job_id": str(job_id), "reason": "tool_wall_clock_budget_exceeded"},
                    execute=True,
                    confirmed=True,
                    registry=self.registry,
                    store=self.store,
                    session_store=self.session,
                    scope=self.scope,
                    mode=self.mode,
                    require_human_gate_for=self.require_human_gate_for,
                )
            except Exception:  # noqa: BLE001 - keep cancelling remaining jobs.
                continue
            cancelled.append(str(job_id))
        return tuple(cancelled)

    def _stage_boundary(self) -> str | None:
        """Return the pipeline stage for the Stage 1/Stage 2 intent boundary.

        ``web_asset_intelligence`` is Stage 1 (ASM).  The Stage 1 worker kinds
        are grouped under it so a bounded Stage 1 worker cannot slip a Stage 2
        full-sweep intent past the policy engine by running as a different role.
        """

        # This mixin is not the daemon: the role lives on the claimed task /
        # execution envelope, not on `self` (an earlier version read
        # `self.agent_role` and every stage-1 tool call died with
        # AttributeError before reaching the policy engine).
        role = str(
            self.task.get("agent_role")
            or self.envelope.get("agent_role")
            or ""
        ).strip().lower()
        if role == "web_asset_intelligence":
            return "asm"
        if role == "host_pentest":
            return "host"
        return None

    def _call_first_party_gateway_tool(
        self,
        executor: Callable[[str, dict[str, Any]], Any],
        tool_id: str,
        arguments: dict[str, Any],
    ) -> Any:
        """Run one in-process target tool family through the Gateway contract."""

        resolved_tool_id = self.registry.resolve(tool_id)
        gateway = ToolRuntimeCallableGateway(
            executor,
            engagement_id=self.config.engagement_id,
            run_id=self.store.run_id,
            agent_role=str(self.task.get("agent_role") or "host_pentest"),
            worker_kind=str(self.task.get("worker_kind") or "host_tool_runtime"),
            namespace=_subagent_evidence_namespace(self.task) or None,
            asset_id=str((self.task.get("target_asset_ids") or [""])[0] or ""),
            registry=self.registry if self.registry.has(resolved_tool_id) else None,
            policy_tracker=self._native_tool_policy_tracker,
        )
        gateway_result = gateway.execute(resolved_tool_id, arguments)
        self._native_tool_gateway_calls.extend(gateway.calls)
        gateway_trace = gateway.calls[-1] if gateway.calls else {}
        runtime_result = gateway.last_runtime_result
        if runtime_result is not None:
            runtime_result.gateway_trace = gateway_trace
            return runtime_result
        return self._synthetic_result(
            tool_id=gateway_result.tool_id or resolved_tool_id,
            status=gateway_result.status,
            summary=self._gateway_result_summary(
                gateway_result,
                label="First-party tool",
            ),
            stdout=dict(gateway_result.payload),
            stderr=gateway_result.error,
            command=("tool-gateway", gateway_result.tool_id or resolved_tool_id),
            request_arguments=dict(gateway_result.request_arguments or arguments),
            gateway_trace=gateway_trace,
        )

    @staticmethod
    def _gateway_result_summary(gateway_result: Any, *, label: str) -> str:
        payload = gateway_result.payload if isinstance(gateway_result.payload, dict) else {}
        if payload.get("error") == "tool_arguments_invalid":
            problems: list[str] = []
            missing = payload.get("missing")
            unknown = payload.get("unknown")
            type_errors = payload.get("type_errors")
            if isinstance(missing, list) and missing:
                problems.append("missing " + ", ".join(str(item) for item in missing))
            if isinstance(unknown, list) and unknown:
                problems.append("unknown " + ", ".join(str(item) for item in unknown))
            if isinstance(type_errors, list) and type_errors:
                problems.append("; ".join(str(item) for item in type_errors))
            if problems:
                required = payload.get("required")
                properties = payload.get("properties")
                contract: list[str] = []
                if isinstance(required, list) and required:
                    contract.append("required top-level: " + ", ".join(str(item) for item in required))
                if isinstance(properties, list) and properties:
                    contract.append("accepted top-level: " + ", ".join(str(item) for item in properties))
                suffix = ("; " + "; ".join(contract)) if contract else ""
                return "tool_arguments_invalid (" + "; ".join(problems) + suffix + ")"
        return str(
            payload.get("correction")
            or payload.get("error")
            or gateway_result.error
            or f"{label} gateway returned {gateway_result.status}."
        )

    def _call_first_party_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any | None:
        """Every tool id this runtime implements itself; ``None`` means "not one of ours".

        Both entry points -- a direct call and the ``tool_call`` bootstrap wrapper the run
        instructions tell the model to use -- dispatch through here.  They used to carry two
        copies of this chain, and the copies had drifted apart: the nested one was missing the
        id-based handlers (``stage1_prioritisation``, ``test_identity_*``, ``tool_search`` /
        ``tool_detail``, ``online_search``, ``resource_read``), so a model that followed the
        instructions was told "No executor adapter implemented yet for stage1_prioritisation."
        about a tool the platform had just advertised to it.

        Measured 2026-09-21: r25 and r26 each called ``stage1_prioritisation`` twice; all four
        calls came back ``not_implemented`` with that sentence, so the model's own prioritisation
        never landed and the console fell back to the rules it was meant to replace (C.46).
        """


        if tool_id in AGENT_GRAPH_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_agent_graph_tool,
                tool_id,
                arguments,
            )
        if tool_id in INTERACTION_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_interaction_tool,
                tool_id,
                arguments,
            )
        if tool_id in ATTACK_CHAIN_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_attack_chain_tool,
                tool_id,
                arguments,
            )
        if tool_id in WEB_TRAFFIC_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_web_traffic_tool,
                tool_id,
                arguments,
            )
        if tool_id in BROWSER_SESSION_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_browser_session_tool,
                tool_id,
                arguments,
            )
        if tool_id in POC_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_poc_tool,
                tool_id,
                arguments,
            )
        if tool_id in CANARY_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_canary_tool,
                tool_id,
                arguments,
            )
        if tool_id in CVE_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                lambda _tool_id, gateway_arguments: self._call_cve_lookup(gateway_arguments),
                tool_id,
                arguments,
            )
        if tool_id in HISTORY_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                lambda _tool_id, gateway_arguments: self._call_run_history_search(gateway_arguments),
                tool_id,
                arguments,
            )
        if tool_id in GOVERNANCE_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_governance_tool,
                tool_id,
                arguments,
            )
        if tool_id in SPA_SNAPSHOT_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_spa_snapshot_tool,
                tool_id,
                arguments,
            )
        if tool_id in ZAP_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_zap_tool,
                tool_id,
                arguments,
            )
        if tool_id in API_CONTRACT_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_api_contract_tool,
                tool_id,
                arguments,
            )
        if tool_id in SELF_BUILT_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_self_built_tool,
                tool_id,
                arguments,
            )
        if tool_id == "test_identity_read":
            return self._call_first_party_gateway_tool(
                lambda _tool_id, gateway_arguments: self._call_test_identity_read(gateway_arguments),
                tool_id,
                arguments,
            )
        if tool_id == "test_identity_register":
            return self._call_first_party_gateway_tool(
                lambda _tool_id, gateway_arguments: self._call_test_identity_register(gateway_arguments),
                tool_id,
                arguments,
            )
        if tool_id == "stage1_prioritisation":
            return self._call_first_party_gateway_tool(
                lambda _tool_id, gateway_arguments: self._call_stage1_prioritisation(gateway_arguments),
                tool_id,
                arguments,
            )
        if tool_id in {"tool_search", "tool_detail"}:
            catalog_result = self._inspect_control_plane_tools(tool_id, arguments)
            if catalog_result is not None:
                return catalog_result
        if tool_id == "online_search":
            return self._call_first_party_gateway_tool(
                lambda _tool_id, gateway_arguments: self._call_online_search(gateway_arguments),
                tool_id,
                arguments,
            )
        if tool_id == "resource_read":
            resource = self._read_control_plane_resource(arguments)
            if resource is not None:
                return self._synthetic_result(
                    tool_id="resource_read",
                    status="success" if resource.get("status") == "ok" else str(resource.get("status") or "failed"),
                    summary=_resource_read_summary(resource),
                    stdout=resource,
                    stderr="",
                    command=("tool-runtime", "resource_read", str(arguments.get("uri") or "")),
                    request_arguments=arguments,
                )
        return None


    def _call_tool_runtime(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        handled = self._call_first_party_tool(tool_id, arguments)
        if handled is not None:
            return handled
        if tool_id.startswith("external_mcp:"):
            # Direct provider tools arrive here after their provider-safe name
            # has been decoded back to the canonical external id.  Only the
            # nested ``tool_call`` branch used to recognise that namespace, so
            # the direct path fell through to the native registry and returned
            # "not callable" for a registered connector.
            confirmed = self._consume_tool_gate(tool_id, arguments)
            return self._call_external_mcp_tool(
                tool_id,
                arguments,
                confirmed=confirmed,
            )
        if tool_id == "tool_call":
            nested_tool_id, nested_arguments, _reason = normalize_dynamic_tool_call_arguments(
                arguments
            )
            if _reason and not nested_arguments.get("reason"):
                nested_arguments["reason"] = _reason
            if not nested_tool_id:
                return self._synthetic_result(
                    tool_id="tool_call",
                    status="invalid_arguments",
                    summary=_localized(
                        self.envelope,
                        "tool_call 需要通过 tool_search/tool_detail 选择明确的 tool_id。",
                        "tool_call requires a concrete tool_id selected from tool_search/tool_detail.",
                    ),
                    stdout={"arguments": redact_secrets(arguments)},
                    stderr="missing tool_id",
                    command=("tool-runtime", "tool_call"),
                    request_arguments=arguments,
                )
            confirmed = self._consume_tool_gate(nested_tool_id, nested_arguments)
            if nested_tool_id.startswith("external_mcp:"):
                return self._call_external_mcp_tool(
                    nested_tool_id,
                    {**nested_arguments, "reason": str(arguments.get("reason") or nested_arguments.get("reason") or "Agent selected external MCP tool")},
                    confirmed=confirmed,
                )
            # ``tool_call`` is the stable bootstrap function exposed to the
            # model; the selected first-party Kali adapter is the actual Tool
            # Runtime capability.
            tool_id = nested_tool_id
            arguments = {
                **nested_arguments,
                **(
                    {"reason": str(arguments.get("reason") or nested_arguments.get("reason"))}
                    if arguments.get("reason") or nested_arguments.get("reason")
                    else {}
                ),
            }
        else:
            confirmed = self._consume_tool_gate(tool_id, arguments)
        handled = self._call_first_party_tool(tool_id, arguments)
        if handled is not None:
            return handled
        tool_id = _canonical_knowledge_tool_id(tool_id)
        if tool_id in NATIVE_KNOWLEDGE_TOOL_IDS:
            return self._call_first_party_gateway_tool(
                self._call_knowledge_gateway,
                tool_id,
                arguments,
            )
        resolved_tool_id = self.registry.resolve(tool_id)

        def execute_native_tool(
            gateway_tool_id: str,
            gateway_arguments: dict[str, Any],
        ) -> Any:
            payload = call_registered_tool(
                config_path=self.config.config_path,
                tools_path=self.config.tools_path,
                tool_id=gateway_tool_id,
                arguments=gateway_arguments,
                execute=self.config.execute_tools,
                confirmed=confirmed,
                registry=self.registry,
                store=self.store,
                session_store=self.session,
                scope=self.scope,
                mode=self.mode,
                require_human_gate_for=self.require_human_gate_for,
                stage=self._stage_boundary(),
                cancellation=self._native_tool_cancellation,
            )
            from agent.integrations.tool_runtime_result import result_from_payload

            return result_from_payload(
                payload,
                tool_id=gateway_tool_id,
                store=None,
                session=self.session,
                registry=self.registry,
                event_type="agent_worker_tool_runtime_call",
                method_label="agent-worker/native",
            )

        native_gateway = ToolRuntimeCallableGateway(
            execute_native_tool,
            engagement_id=self.config.engagement_id,
            run_id=self.store.run_id,
            agent_role=str(self.task.get("agent_role") or "host_pentest"),
            worker_kind=str(self.task.get("worker_kind") or "host_tool_runtime"),
            namespace=_subagent_evidence_namespace(self.task) or None,
            asset_id=str((self.task.get("target_asset_ids") or [""])[0] or ""),
            registry=self.registry if self.registry.has(resolved_tool_id) else None,
            policy_tracker=self._native_tool_policy_tracker,
        )
        gateway_result = native_gateway.execute(resolved_tool_id, arguments)
        self._native_tool_gateway_calls.extend(native_gateway.calls)
        gateway_trace = native_gateway.calls[-1] if native_gateway.calls else {}
        runtime_result = native_gateway.last_runtime_result
        if runtime_result is not None:
            runtime_result.gateway_trace = gateway_trace
            return runtime_result
        return self._synthetic_result(
            tool_id=gateway_result.tool_id or resolved_tool_id,
            status=gateway_result.status,
            summary=self._gateway_result_summary(
                gateway_result,
                label="Native tool",
            ),
            stdout=dict(gateway_result.payload),
            stderr=gateway_result.error,
            command=("tool-gateway", gateway_result.tool_id or resolved_tool_id),
            request_arguments=dict(gateway_result.request_arguments or arguments),
            gateway_trace=gateway_trace,
        )

    def fetch_test_identity_summaries(self) -> tuple[dict[str, Any], ...]:
        try:
            payload = self.client.get_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/test-identities"
            )
        except Exception:  # noqa: BLE001 - identities are optional context.
            return ()
        rows = payload.get("identities") if isinstance(payload, dict) else ()
        if not isinstance(rows, (list, tuple)):
            return ()
        return tuple(
            {
                "identity_id": str(item.get("identity_id") or ""),
                "label": str(item.get("label") or ""),
                "kind": str(item.get("kind") or ""),
                "target": str(item.get("target") or ""),
                "username": str(item.get("username") or ""),
                "has_secret": bool(item.get("has_secret")),
            }
            for item in rows
            if isinstance(item, dict)
        )




























    def _request_tool_gate(
        self,
        *,
        tool_id: str,
        arguments: dict[str, Any],
        summary: str,
        risk: str,
    ) -> dict[str, Any]:
        fingerprint = _tool_call_fingerprint(tool_id, arguments)
        return self.client.post_json(
            (
                f"/engagements/{quote(self.config.engagement_id, safe='')}/agent-runtime/tasks/"
                f"{quote(str(self.task.get('task_id') or ''), safe='')}/tool-gates"
            ),
            {
                "actor_id": self.config.actor_id,
                "tool_id": tool_id,
                "tool_call_fingerprint": fingerprint,
                "arguments_preview": redact_secrets(arguments),
                "reason": str(arguments.get("reason") or "Agent requested an operator-reviewed tool action"),
                "risk": risk if risk and risk != "dynamic" else "policy_review",
                "summary": summary,
                "turn_index": self.turn_index,
                "execution_id": str(self.envelope.get("execution_id") or ""),
            },
        )

    def _consume_tool_gate(self, tool_id: str, arguments: dict[str, Any]) -> bool:
        fingerprint = _tool_call_fingerprint(tool_id, arguments)
        with self._shared_lock:
            if fingerprint in self._consumed_tool_gate_fingerprints:
                return False
            approved = self.task.get("metadata", {}).get("approved_tool_gates", []) if isinstance(self.task.get("metadata"), dict) else []
            matched = any(
                isinstance(item, dict)
                and str(item.get("tool_id") or "") == tool_id
                and str(item.get("tool_call_fingerprint") or "") == fingerprint
                for item in approved
            )
            if not matched:
                return False
            try:
                response = self.client.post_json(
                    (
                        f"/engagements/{quote(self.config.engagement_id, safe='')}/agent-runtime/tasks/"
                        f"{quote(str(self.task.get('task_id') or ''), safe='')}/tool-gates:consume"
                    ),
                    {
                        "actor_id": self.config.actor_id,
                        "tool_id": tool_id,
                        "tool_call_fingerprint": fingerprint,
                    },
                )
            except Exception as exc:  # A gate must fail closed if durable consumption cannot be recorded.
                self.session.record_event(
                    "agent_worker_tool_gate_consumption_failed",
                    {
                        "tool_id": tool_id,
                        "tool_call_fingerprint": fingerprint,
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                    },
                )
                return False
            consumed = bool(response.get("consumed"))
            if consumed:
                self._consumed_tool_gate_fingerprints.add(fingerprint)
            return consumed

    def _read_control_plane_resource(self, arguments: dict[str, Any]) -> dict[str, Any] | None:
        uri = str(arguments.get("uri") or "").strip()
        if not uri:
            return None
        # Reject evidence paths from OTHER host runs before calling the
        # control plane. Models repeatedly mixed old run ids into resource
        # reads (18+ not_found calls per run); a clear, early error beats a
        # generic not_found and stops the retry churn.
        current_run_id = str((self.task or {}).get("host_run_id") or self.config.host_run_id or "")
        run_match = re.search(r"/runs/([^/]+)/", uri)
        if run_match and current_run_id:
            referenced_run = run_match.group(1)
            referenced_is_host_run = referenced_run.startswith("host_")
            if referenced_is_host_run and referenced_run != current_run_id:
                return {
                    "status": "failed",
                    "summary": (
                        f"resource_read referenced an artifact from another host run "
                        f"({referenced_run}); the current run is {current_run_id}. Use only "
                        "evidence/tool-envelope paths from the current run."
                    ),
                    "stdout": {"error": "cross_run_artifact_reference", "referenced_run": referenced_run},
                    "stderr": "cross_run_artifact_reference",
                }
        path = f"/engagements/{quote(self.config.engagement_id, safe='')}/resources:read"
        try:
            response = self.client.post_json(
                path,
                {
                    "actor_id": self.config.actor_id,
                    "uri": uri,
                    "mode": str(arguments.get("mode") or "head"),
                    "query": str(arguments.get("query") or ""),
                    "start_line": arguments.get("start_line"),
                    "line_count": int(arguments.get("line_count") or 80),
                    "context_lines": int(arguments.get("context_lines") or 1),
                    "max_matches": int(arguments.get("max_matches") or 40),
                    "max_chars": int(arguments.get("max_chars") or 8000),
                    "case_sensitive": bool(arguments.get("case_sensitive", False)),
                    "expected_hash": arguments.get("expected_hash"),
                    "reason": str(arguments.get("reason") or "Agent worker resource_read"),
                },
            )
            return _unwrap_nested_resource_read(response)
        except Exception as exc:  # noqa: BLE001 - fall back to local resource loader.
            self.session.record_event(
                "agent_worker_control_plane_resource_read_failed",
                {"uri": uri, "error_type": type(exc).__name__, "error": str(exc)[:500]},
            )
            return None

    def _synthetic_result(
        self,
        *,
        tool_id: str,
        status: str,
        summary: str,
        stdout: Any,
        stderr: str,
        command: tuple[str, ...],
        request_arguments: dict[str, Any] | None = None,
        gateway_trace: dict[str, Any] | None = None,
    ) -> Any:
        started_at = datetime.now(timezone.utc).isoformat()
        stdout_text = json.dumps(redact_secrets(stdout), ensure_ascii=False, indent=2, default=str)
        artifact_path = self.store.write_tool_artifact(tool_id, "stdout", stdout_text, suffix="json")
        output = ToolOutput(
            tool_id=tool_id,
            command=command,
            status=status,
            returncode=0 if status in {"success", "ok", "dry_run"} else 1,
            stdout=stdout_text,
            stderr=stderr,
            started_at=started_at,
            ended_at=datetime.now(timezone.utc).isoformat(),
            artifact_paths=(str(artifact_path),),
            parsed_findings=(_synthetic_finding(tool_id=tool_id, status=status, summary=summary, payload=stdout),),
            summary=summary,
            request_arguments=redact_secrets(request_arguments or {}),
        )
        self.store.record_tool_output(output)
        from agent.integrations.tool_runtime_result import ToolRuntimeCallResult

        return ToolRuntimeCallResult(
            raw={
                "mcp": {"server": "netsec-agent-worker", "method": "synthetic/tool"},
                "content": [{"type": "text", "text": summary}],
                "structuredContent": {"output": output},
                "isError": status not in {"success", "ok", "dry_run"},
            },
            output=output,
            decision=None,
            tool={"id": tool_id, "risk_level": "low" if tool_id in BOOTSTRAP_TOOL_IDS else "dynamic"},
            gateway_trace=gateway_trace,
        )


class _DryRunLLMProvider:
    def __init__(self, *, envelope: dict[str, Any], task: dict[str, Any]) -> None:
        self.envelope = envelope
        self.task = task
        self.turn = 0

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
        response_format: dict[str, Any] | None = None,
    ) -> LLMResult:
        self.turn += 1
        if self.turn == 1 and tools:
            tool_call = _dry_run_tool_call(self.envelope)
            return LLMResult(
                raw={"dry_run": True, "usage": {"prompt_tokens": _estimate_tokens(messages), "completion_tokens": 120}},
                message={
                    "role": "assistant",
                    "content": "Dry-run LLM: inspect runtime context through a bootstrap tool before finalizing the node.",
                    "tool_calls": [tool_call],
                },
                tool_calls=(tool_call,),
                usage={"prompt_tokens": _estimate_tokens(messages), "completion_tokens": 120},
            )
        summary = (
            f"Dry-run Agent worker completed {self.envelope.get('node_id') or self.task.get('phase') or 'runtime'} "
            "with compact tool observations. No real target-facing action was executed."
        )
        content = {
            "status": "completed",
            "summary": summary,
            "next_action": "enable_native_tool_execution",
            "failure_attribution": {},
            "repair_actions": [],
            "evidence_judgements": [],
        }
        worker_kind = str(self.task.get("worker_kind") or "")
        if worker_kind == "passive_recon":
            content["asset_discoveries"] = []
        elif worker_kind in {"web_surface", "technology_waf", "safe_validation"}:
            content["web_assessment"] = {
                "web_surface": {},
                "relations": [],
                "candidate_findings": [],
                "evidence_refs": [],
            }
        return LLMResult(
            raw={"dry_run": True, "usage": {"prompt_tokens": _estimate_tokens(messages), "completion_tokens": 180}},
            message={"role": "assistant", "content": json.dumps(content, ensure_ascii=False)},
            tool_calls=(),
            usage={"prompt_tokens": _estimate_tokens(messages), "completion_tokens": 180},
        )


def _reap_expired_leases(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    runner_id: str,
) -> int:
    if not config.auto_reap_expired_leases:
        return 0
    path = f"/engagements/{quote(config.engagement_id, safe='')}/agent-runtime:reap-expired-leases"
    try:
        response = client.post_json(
            path,
            {
                "actor_id": config.actor_id,
                "reason": f"{config.reason}; agent_worker_runner={runner_id}; pre-claim lease sweep",
            },
        )
    except Exception:
        return 0
    expired = response.get("expired_task_ids") if isinstance(response, dict) else ()
    if isinstance(expired, (list, tuple)):
        return len(expired)
    return 0


def _claim_next_task(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    runner_id: str,
    index: int,
) -> dict[str, Any]:
    path = f"/engagements/{quote(config.engagement_id, safe='')}/agent-runtime/tasks:claim-next"
    return client.post_json(
        path,
        {
            "agent_role": config.agent_roles[0] if len(config.agent_roles) == 1 else None,
            "worker_kind": config.worker_kinds[0] if len(config.worker_kinds) == 1 else None,
            "execution_owner": "agent_worker",
            "worker_id": f"{config.worker_id_prefix}-{runner_id}-{index}",
            "holder_id": f"{config.holder_id_prefix}-{runner_id}-{index}",
            "ttl_seconds": config.ttl_seconds,
            "actor_id": config.actor_id,
            "host_run_id": config.host_run_id,
            "include_planned": config.include_planned,
            "include_waiting_user": config.include_waiting_user,
            "note": config.reason,
        },
    )


def _browser_session_cookie_for_target(
    sessions: Sequence[Mapping[str, Any]],
    target: str,
) -> tuple[str, str]:
    """Return ``(cookie_header, session_id)`` for a target's newest session."""

    origin = urlparse(str(target or "")).netloc.lower()
    if not origin:
        return "", ""
    candidates: list[tuple[str, str, str]] = []
    for session in sessions:
        cookies = session.get("cookies")
        if not isinstance(cookies, Mapping) or not cookies:
            continue
        session_origin = urlparse(str(session.get("target") or "")).netloc.lower()
        if session_origin != origin:
            continue
        challenge_kind = str(session.get("challenge_kind") or "none").strip().lower()
        challenge_solved = bool(session.get("challenge_solved"))
        if challenge_kind not in {"", "none"} and not challenge_solved:
            continue
        cookie_header = "; ".join(f"{name}={value}" for name, value in cookies.items())
        candidates.append(
            (
                str(session.get("created_at") or ""),
                str(session.get("session_id") or ""),
                cookie_header,
            )
        )
    if not candidates:
        return "", ""
    _created_at, session_id, cookie_header = max(candidates)
    return cookie_header, session_id


def _unwrap_nested_resource_read(response: dict[str, Any]) -> dict[str, Any]:
    """Unwrap resource-read artifacts that contain another resource read.

    A prior ``resource_read`` result is persisted as JSON. Reading that artifact
    again used to return the JSON wrapper as text, prompting the model to read
    the newly persisted wrapper and repeat until the node budget was gone. Keep
    the audit URI, but return the inner resource text so one read reaches the
    original bytes.
    """

    resource = response.get("resource") if isinstance(response.get("resource"), dict) else {}
    text = response.get("text")
    if not isinstance(text, str):
        # The control-plane endpoint commonly returns the wrapper directly:
        # {"type":"resource_read_result","resource":{"text":"<slice json>"}}.
        # The older path below only handled that wrapper after it had already
        # been serialized into a top-level ``text`` field, so Host workers saw
        # metadata instead of the artifact and spent another read on the
        # resource_read output they had just produced.
        text = resource.get("text") if isinstance(resource.get("text"), str) else None
        if not isinstance(text, str):
            return response
    unwrapped_uri = ""
    for _ in range(5):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            break
        if not isinstance(parsed, dict):
            break
        if parsed.get("type") == "resource_read_result":
            resource = parsed.get("resource")
            if not isinstance(resource, dict):
                break
            inner_text = resource.get("text")
            if not isinstance(inner_text, str):
                break
            unwrapped_uri = str(resource.get("uri") or unwrapped_uri)
            text = inner_text
            continue
        if (
            parsed.get("schema_version")
            in {"v2.contracts/1", "netsec.tool_runtime_resource_slice/1"}
            and (parsed.get("uri") or parsed.get("resolved_uri"))
            and isinstance(parsed.get("text"), str)
        ):
            unwrapped_uri = str(
                parsed.get("resolved_uri") or parsed.get("uri") or unwrapped_uri
            )
            text = parsed["text"]
            continue
        break
    if text == response.get("text"):
        return response
    updated = {
        **response,
        "text": text,
        "unwrapped_resource_read_result": True,
        "byte_count": len(text.encode("utf-8")),
        "line_count": len(text.splitlines()),
    }
    if resource:
        updated["resource"] = {
            **resource,
            "text": text,
        }
    if unwrapped_uri:
        updated["unwrapped_uri"] = unwrapped_uri
    return updated


def _rewrite_tool_call_arguments(
    raw_call: Mapping[str, Any],
    arguments: Mapping[str, Any],
    *,
    tool_id: str = "",
) -> dict[str, Any]:
    updated = dict(raw_call)
    function = raw_call.get("function")
    if isinstance(function, Mapping):
        updated["function"] = {
            **dict(function),
            **({"name": tool_id} if tool_id else {}),
            "arguments": json.dumps(arguments, ensure_ascii=False, separators=(",", ":")),
        }
    elif "arguments" in updated:
        updated["arguments"] = dict(arguments)
    if tool_id and "name" in updated:
        updated["name"] = tool_id
    return updated


def _apply_browser_session_to_tool_call(
    *,
    raw_call: Mapping[str, Any],
    tool_id: str,
    arguments: Mapping[str, Any],
    sessions: Sequence[Mapping[str, Any]],
    cookie_jar_path: str = "",
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Attach a recorded browser session without exposing cookie bytes."""

    session_ids = {
        str(session.get("session_id") or "")
        for session in sessions
        if isinstance(session, Mapping) and str(session.get("session_id") or "")
    }

    def _references_session(value: Any) -> bool:
        text = str(value or "")
        return bool(text) and any(session_id in text for session_id in session_ids)

    if tool_id == "http_state_change_workflow":
        updated_arguments = dict(arguments)
        attached_session_id = ""
        for request_key in ("change", "rollback", "readback"):
            request = updated_arguments.get(request_key)
            if not isinstance(request, Mapping):
                continue
            target = str(request.get("url") or request.get("target") or "").strip()
            headers = request.get("headers")
            has_cookie_header = any(
                str(key).lower() == "cookie"
                for key in (headers.keys() if isinstance(headers, Mapping) else ())
            )
            cookie_argument = str(request.get("cookie") or "")
            if not target or (has_cookie_header and not _references_session(cookie_argument)):
                continue
            cookie_header, session_id = _browser_session_cookie_for_target(sessions, target)
            if not cookie_header and not cookie_argument:
                continue
            updated_headers = dict(headers) if isinstance(headers, Mapping) else {}
            updated_headers["Cookie"] = cookie_header or cookie_argument
            updated_arguments[request_key] = {
                **dict(request),
                "headers": updated_headers,
                "cookie": "",
            }
            attached_session_id = attached_session_id or session_id
        if not attached_session_id:
            return dict(raw_call), dict(arguments), ""
        return (
            _rewrite_tool_call_arguments(raw_call, updated_arguments, tool_id=tool_id),
            updated_arguments,
            attached_session_id,
        )

    if tool_id not in {"curl_http_probe", "sqlmap_safe_probe", "browser_verify"}:
        return dict(raw_call), dict(arguments), ""
    target = str(arguments.get("url") or arguments.get("target") or "").strip()
    if not target:
        return dict(raw_call), dict(arguments), ""
    if tool_id == "browser_verify":
        cookie_header, session_id = _browser_session_cookie_for_target(sessions, target)
        if not cookie_header or not cookie_jar_path or str(arguments.get("load_cookie_jar_path") or "").strip():
            return dict(raw_call), dict(arguments), ""
        updated_arguments = {
            **dict(arguments),
            "load_cookie_jar_path": cookie_jar_path,
        }
        return (
            _rewrite_tool_call_arguments(raw_call, updated_arguments, tool_id=tool_id),
            updated_arguments,
            session_id,
        )
    headers = arguments.get("headers")
    has_cookie_header = any(
        str(key).lower() == "cookie"
        for key in (headers.keys() if isinstance(headers, Mapping) else ())
    )
    cookie_argument = str(arguments.get("cookie") or "").strip()
    if has_cookie_header or (cookie_argument and not _references_session(cookie_argument)):
        return dict(raw_call), dict(arguments), ""
    cookie_header, session_id = _browser_session_cookie_for_target(sessions, target)
    if not cookie_header:
        return dict(raw_call), dict(arguments), ""
    updated_arguments = {**dict(arguments), "cookie": cookie_header}
    return (
        _rewrite_tool_call_arguments(raw_call, updated_arguments, tool_id=tool_id),
        updated_arguments,
        session_id,
    )


def _should_ready_explicit_recovery_contract_retry(
    normalized: dict[str, Any],
    task_metadata: dict[str, Any],
    final_status: str,
) -> bool:
    """Keep an explicit node recovery claimable for its bounded repair lane."""

    if final_status != "deferred":
        return False
    if task_metadata.get("node_budget_recovery") is not True:
        return False
    if not str(task_metadata.get("target_phase") or task_metadata.get("host_stage_node") or "").strip():
        return False
    failure_attribution = (
        normalized.get("failure_attribution")
        if isinstance(normalized.get("failure_attribution"), dict)
        else {}
    )
    failure_category = str(
        failure_attribution.get("category")
        or normalized.get("failure_category")
        or ""
    ).strip()
    return failure_category == "structured_output_invalid"


def _model_output_budget_exhausted(
    *,
    message: Mapping[str, Any],
    usage: Mapping[str, Any],
    max_output_tokens: int,
    tool_call_count: int,
) -> bool:
    """Detect a reasoning response that spent the entire output budget.

    Some OpenAI-compatible reasoning models report ``completion_tokens`` equal
    to the requested maximum while returning an empty final ``content`` (and
    private reasoning separately). That is not a model judgement, and treating
    it as a valid final response turns a configuration failure into "the Agent
    emitted no verdict".
    """

    content = str(message.get("content") or "").strip()
    completion_tokens = safe_int(usage.get("completion_tokens"), default=0)
    return (
        max_output_tokens > 0
        and tool_call_count == 0
        and not content
        and completion_tokens >= max_output_tokens
    )


def _load_task_execution_envelope(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task: dict[str, Any],
    task_path: str,
) -> dict[str, Any]:
    try:
        envelope_response = client.post_json(
            f"{task_path}/execution-envelope:load",
            {"actor_id": config.actor_id},
        )
        envelope = envelope_response.get("execution_envelope") if isinstance(envelope_response.get("execution_envelope"), dict) else {}
        if envelope:
            return envelope
    except HTTPError as exc:
        # The legacy /agent-context fallback exists only for older control
        # planes that do not expose execution-envelope.  A timeout or service
        # failure must propagate; retrying the same expensive assembly through
        # the fallback endpoint doubles load and hides the real failure.
        if exc.code not in {404, 405, 501}:
            raise
    except NotImplementedError:
        # In-process adapters may signal a deliberately unsupported optional
        # endpoint without constructing an HTTP response.
        pass
    engagement = quote(config.engagement_id, safe="")
    role = str(task.get("agent_role") or "auto")
    context_role = role if role in {"supervisor", "web_asset_intelligence", "host_pentest"} else "auto"
    context = client.post_json(
        f"/engagements/{engagement}/agent-context",
        {
            "agent_role": context_role,
            "asset_ids": list(task.get("target_asset_ids") or ()),
            "host_run_id": task.get("host_run_id"),
            "explicit_goal": task.get("objective") or task.get("title") or "Execute Agent runtime task.",
            "max_knowledge_hits": 6,
            "include_untrusted_knowledge": True,
            "include_expired_knowledge": False,
        },
    )
    prompt_brief = context.get("prompt_brief") if isinstance(context.get("prompt_brief"), dict) else {}
    tool_catalog = context.get("tool_catalog") if isinstance(context.get("tool_catalog"), dict) else {}
    context_plan = context.get("context_plan") if isinstance(context.get("context_plan"), dict) else {}
    callable_tools = tool_catalog.get("callable_tools") if isinstance(tool_catalog.get("callable_tools"), list) else []
    gated_tools = tool_catalog.get("gated_tools") if isinstance(tool_catalog.get("gated_tools"), list) else []
    tool_intent_candidates = [*callable_tools, *gated_tools]
    risk_mode = _risk_mode_from_context(context)
    _spawn_reason = str((task.get("metadata") or {}).get("spawn_reason") or "").strip().lower()
    if (
        str(task.get("worker_kind") or "") in _STAGE1_OBSERVATION_WORKERS
        # A coverage-fanout validator is dispatched *by* a Host run to validate a
        # handed-over channel: it exists to execute the channel's probe.  Applying
        # the Stage-1 observation-only downgrade to it made both r10 validators
        # block on "requires: tool_execution_enabled" instead of validating.
        and _spawn_reason != "coverage_fanout"
    ):
        # Stage 1 is observation-only.  Gated tools (content discovery,
        # scanners, validators) stay visible but become blocked-with-reason
        # instead of pausing the whole task on a human gate; their needs are
        # recorded as Stage 2 candidates.
        risk_mode = "safe_mode"
    task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    is_subagent = bool(task_metadata.get("parent_context") or task_metadata.get("spawned_by"))
    return {
        "schema_version": "netsec.agent_node_execution_envelope/1",
        "execution_id": _stable_execution_id(config.engagement_id, str(task.get("task_id") or ""), str(context.get("context_fingerprint") or "")),
        "engagement_id": config.engagement_id,
        "run_id": str(task.get("host_run_id") or ""),
        "target_asset_id": ",".join(str(item) for item in task.get("target_asset_ids") or ()),
        "target": _generic_target_from_context(context),
        "node_id": str(task.get("worker_kind") or task.get("phase") or "agent_runtime_task"),
        "node_title": str(task.get("title") or "Agent runtime task"),
        "agent_role": role,
        "node_phase": str(task.get("phase") or context.get("current_phase") or ""),
        "is_subagent": is_subagent,
        "risk_mode": risk_mode,
        "autonomy_mode": _autonomy_mode_from_context(context),
        "response_language": "zh-CN" if prompt_brief.get("response_language") == "zh-CN" else "en-US",
        "response_language_instruction": str(prompt_brief.get("response_language_instruction") or ""),
        "reasoning_patterns": ("react", "plan_execute", "context_grounded_tool_use", "reflection_on_failure"),
        "objective": str(task.get("objective") or ""),
        "system_prompt": str(prompt_brief.get("system_prompt") or ""),
        "task_prompt": str(prompt_brief.get("task_prompt") or ""),
        "response_contract": {
            "format": "json",
            "required_top_level_keys": (
                "status",
                "summary",
                "next_action",
                "evidence_judgements",
                "failure_attribution",
                "repair_actions",
            ),
            "evidence_rule": "Keep observations, candidate findings and verified evidence as separate levels.",
        },
        "context_refs": {
            "agent_context": {
                "context_fingerprint": context.get("context_fingerprint"),
                "current_phase": context.get("current_phase"),
                "agent_role": context.get("agent_role"),
                "runtime_context": context.get("runtime_context"),
                "context_plan_summary": _compact_context_plan(context_plan),
            },
            "knowledge_refs": _knowledge_refs(context),
            "skill_refs": _skill_refs(context),
        },
        "resource_read_plan": (),
        "tool_intents": tuple(
            {
                "tool_id": str(item.get("tool_id") or ""),
                "source": str(item.get("source") or "native_tool_runtime"),
                "tool_interface": str(item.get("tool_interface") or "native_adapter"),
                "risk_level": str(item.get("risk_level") or ""),
                "phase": str(task.get("phase") or context.get("current_phase") or ""),
                "intent": str(item.get("usage_hint") or item.get("notes") or ""),
                "required": False,
                "requires_human_gate": bool(item.get("requires_human_gate")),
                "argument_hints": {"target": "use only approved scope/assets from Agent Context"},
            }
            for item in tool_intent_candidates[:16]
            if isinstance(item, dict) and item.get("tool_id")
        ),
        "expected_outputs": (
            {"key": "structured_facts", "description": "Facts, candidates, blockers or next actions generated by this Agent worker.", "required": True},
            {"key": "tool_result_envelopes", "description": "Compact observation envelopes for tool calls.", "required": False},
            {"key": "failure_attribution", "description": "Structured cause and repair action if progress is blocked.", "required": True},
        ),
        "evidence_requirements": (
            "Bind target-facing observations to approved assets/scope.",
            "Use ToolResultEnvelope resource refs for exact raw output rather than pasting long logs.",
        ),
        "success_criteria": ("The runtime task produces a structured status, summary, next action and evidence/repair refs.",),
        "failure_categories": ("dependency_missing", "target_unreachable", "tool_misuse", "evidence_insufficient", "scope_drift", "no_progress"),
        "reflection_policy": {"enabled": True, "trigger_on": ("blocked", "failed", "deferred", "evidence_insufficient")},
        "judge_policy": {"enabled": role in {"evidence_judge", "host_pentest"}},
        "tool_loop_policy": {
            "execution_style": "react_tool_loop_with_plan_and_reflection",
            "llm_decides_next_tool": True,
            "native_kali_tools_are_builtin_adapters": True,
            "external_mcp_is_optional_connector": True,
            "raw_output_handling": "ToolResultEnvelope first; focused resource_read on demand.",
        },
        "budget": _budget_from_context(context),
    }


# Stage-2 run agent node -> model hint (成熟对照：评审用快模型、深测用强模型)。
# 评审/收尾类节点偏向 fast（可降级到 fallback_chain[0]），执行/深测类节点
# 偏向 strong（保持主模型或 fallback 强模型）；显式 model_hint 永远优先。








def _build_task_provider(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task: dict[str, Any],
    envelope: dict[str, Any],
) -> tuple[LLMProvider, dict[str, Any]]:
    model_status = client.get_json("/model-provider")
    role = str(task.get("agent_role") or envelope.get("agent_role") or "supervisor")
    role_profiles = model_status.get("role_profiles") if isinstance(model_status.get("role_profiles"), list) else []
    selected = next((item for item in role_profiles if isinstance(item, dict) and item.get("role") == role), None)
    if selected is None:
        selected = model_status.get("model_provider") if isinstance(model_status.get("model_provider"), dict) else {}
    model_hint = str(
        (task.get("metadata") or {}).get("model_hint")
        or envelope.get("model_hint")
        or ""
    ).strip()
    if (
        not model_hint
        and bool(
            (task.get("metadata") or {}).get("target_agent_task")
            or (task.get("metadata") or {}).get("host_stage_run_agent")
        )
        and str(envelope.get("node_id") or "")
    ):
        model_hint = _run_agent_node_model_hint(str(envelope.get("node_id") or ""))
    if model_hint in {"fast", "strong"}:
        fallback_chain = selected.get("fallback_chain") if isinstance(selected, dict) else None
        if model_hint == "fast" and isinstance(fallback_chain, list) and fallback_chain:
            selected = {**selected, **fallback_chain[0]}
    elif "/" in model_hint:
        hint_provider, hint_model = model_hint.split("/", 1)
        selected = {
            **selected,
            "provider": str(hint_provider).strip(),
            "model": str(hint_model).strip(),
        }
    provider_meta = {
        "role": role,
        "provider": str(selected.get("provider") or ""),
        "backend": str(selected.get("backend") or "auto"),
        "resolved_backend": str(selected.get("resolved_backend") or selected.get("backend") or "auto"),
        "model": str(selected.get("model") or ""),
        "base_url": selected.get("base_url"),
        "api_path": selected.get("api_path"),
        "auth_env": selected.get("auth_env"),
        "configured": bool(selected.get("configured", False)),
        "temperature": selected.get("temperature"),
        "max_output_tokens": selected.get("max_output_tokens"),
        "reasoning_effort": selected.get("reasoning_effort"),
        # The role's *effective* context cap (already bounded by the model
        # window).  Without it the transcript-compaction ceiling fell back to
        # ``default=131072`` for every role, so a Stage 1 run whose cap is 65k
        # could grow its persisted transcript to ~105k before compressing --
        # two budgets that must agree were silently different.
        "max_context_tokens": selected.get("max_context_tokens"),
        "per_run_token_budget": selected.get("per_run_token_budget"),
        "max_tool_calls": selected.get("max_tool_calls"),
        "context_window_tokens": selected.get("context_window_tokens"),
        "selected_route": selected.get("selected_route") or "primary",
        "fallback_count": selected.get("fallback_count") or 0,
        "model_hint": model_hint,
    }
    provider_meta["capabilities"] = probe_provider_capabilities(selected)
    selected_backend = str(selected.get("resolved_backend") or selected.get("backend") or "").strip().lower()
    selected_provider = str(selected.get("provider") or "").strip().lower()
    recorded_replay_path = config.recorded_llm_path
    recorded_replay_strict = config.recorded_llm_strict
    if not recorded_replay_path and (
        selected_provider == "recorded_replay" or selected_backend == "recorded_replay"
    ):
        recorded_replay_path = str(selected.get("base_url") or "").strip()
        # A Web-configured replay fixture can contain turns for many tasks. The
        # provider must scan forward to the turn matching this worker/node.
        recorded_replay_strict = False
    if recorded_replay_path:
        replay_path = Path(recorded_replay_path).expanduser()
        provider_meta.update(
            {
                "provider": "recorded_replay",
                "backend": "recorded_replay",
                "resolved_backend": "recorded_replay",
                "model": replay_path.stem,
                "configured": replay_path.exists(),
                "selected_route": "recorded_replay",
                "fallback_count": 0,
                "recorded_replay": True,
                "recorded_replay_path": str(replay_path),
                "recorded_replay_strict": recorded_replay_strict,
            }
        )
        return (
            RecordedReplayProvider.from_file(
                replay_path,
                context=_recorded_replay_context(
                    envelope=envelope,
                    task=task,
                    role=role,
                    control_plane_url=config.control_plane_url,
                ),
                strict=recorded_replay_strict,
            ),
            provider_meta,
        )
    if _effective_dry_run_llm(config):
        provider_meta["provider"] = provider_meta.get("provider") or "dry_run"
        provider_meta["model"] = provider_meta.get("model") or "deterministic-agent-worker"
        provider_meta["dry_run"] = True
        return _DryRunLLMProvider(envelope=envelope, task=task), provider_meta
    if not provider_meta["configured"] and config.allow_model_dry_run_fallback:
        provider_meta["dry_run"] = True
        provider_meta["dry_run_reason"] = "selected role model provider is not configured"
        return _DryRunLLMProvider(envelope=envelope, task=task), provider_meta
    provider = _provider_from_status(selected)
    fallback_routes = []
    for index, route in enumerate(selected.get("fallback_chain") or [], start=1):
        if not isinstance(route, dict):
            continue
        fallback_routes.append(
            LLMRoute(
                label=str(route.get("label") or f"fallback_{index}"),
                provider_name=str(route.get("provider") or ""),
                model=str(route.get("model") or ""),
                source=f"role_profile:{role}:fallback:{index}",
                provider=build_provider(
                    LLMConfig(
                        provider=str(route.get("provider") or ""),
                        backend=str(route.get("backend") or "auto"),
                        model=str(route.get("model") or ""),
                        base_url=str(route.get("base_url") or ""),
                        api_path=str(route.get("api_path") or "/chat/completions"),
                        auth_env=str(route.get("auth_env") or ""),
                        max_output_tokens=safe_int(route.get("max_output_tokens"), default=0) or None,
                        reasoning_effort=str(route.get("reasoning_effort") or "") or None,
                        timeout_seconds=float(
                            os.environ.get("NETSEC_LLM_REQUEST_TIMEOUT_SECONDS")
                            or route.get("timeout_seconds")
                            or 120.0
                        ),
                    )
                ),
                configured=not route.get("auth_env") or bool(os.environ.get(str(route.get("auth_env") or ""))),
            )
        )
    if fallback_routes:
        provider = FallbackLLMProvider(
            [
                LLMRoute(
                    label="primary",
                    provider_name=str(provider_meta["provider"]),
                    model=str(provider_meta["model"]),
                    source=f"role_profile:{role}:primary",
                    provider=provider,
                    configured=bool(provider_meta.get("configured")),
                ),
                *fallback_routes,
            ],
            health_registry=ROUTE_HEALTH_REGISTRY,
        )
    return provider, provider_meta


def _effective_dry_run_llm(config: AgentWorkerRunnerConfig) -> bool:
    return bool(config.dry_run_llm and not config.recorded_llm_path)










# Host common tools ordered identically across every node so the model
# tool catalog has a stable prefix from claim to claim. Provider prefix
# caching then survives node switches (L3 -> PoC -> Command -> ...) instead of
# invalidating the whole catalog on every phase change.
























def _clear_agent_inbox(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task_path: str,
    task: dict[str, Any],
) -> None:
    task_id = str(task.get("task_id") or "")
    if not task_id:
        return
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    message_ids = metadata.get("agent_inbox_message_ids") or ()
    agent_id = str(
        metadata.get("agent_graph_agent_id") or task_id
    )
    if message_ids:
        try:
            client.post_json(
                (
                    f"/engagements/{quote(config.engagement_id, safe='')}/agent-graph/"
                    f"agents/{quote(agent_id, safe='')}:ack"
                ),
                {
                    "message_ids": [str(item) for item in message_ids if str(item)],
                    "actor_id": config.actor_id,
                },
            )
        except Exception:  # noqa: BLE001 - best-effort; a duplicate inbox is harmless.
            pass
    try:
        client.post_json(
            f"{task_path}:update",
            {
                "actor_id": config.actor_id,
                "status": None,
                "summary": "",
                "metadata": {
                    "agent_wait_state": "active",
                    "agent_pending_messages": 0,
                    "agent_inbox_messages": [],
                    "agent_inbox_message_ids": [],
                },
            },
        )
    except Exception:  # noqa: BLE001 - best-effort; a duplicate inbox is harmless.
        return


def _post_tool_call_event(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task_path: str,
    execution_id: str,
    turn_index: int,
    status: str,
    tool_id: str,
    tool_call_id: str = "",
    duration_ms: int = 0,
    summary: str = "",
    error_type: str = "",
    error_message: str = "",
    metadata: dict[str, Any] | None = None,
) -> bool:
    try:
        client.post_json(
            f"{task_path}/tool-call:record",
            {
                "actor_id": config.actor_id,
                "execution_id": execution_id,
                "turn_index": turn_index,
                "status": status,
                "tool_id": _bounded_text(tool_id, 240) or "unknown_tool",
                "tool_call_id": _bounded_text(tool_call_id, 240),
                "duration_ms": max(0, int(duration_ms or 0)),
                "summary": _bounded_text(summary, 1200),
                "error_type": _bounded_text(error_type, 160),
                "error_message": _bounded_text(error_message, 1200),
                "metadata": redact_secrets(metadata or {}),
            },
        )
    except Exception:
        return False
    return True


_TOOL_OUTPUT_URL_RE = re.compile(r"https?://[^\s'\"<>)\]},;|\\]+", re.IGNORECASE)
_TOOL_OUTPUT_HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_NON_ENDPOINT_URL_HOSTS = frozenset(
    {
        "www.w3.org",
        "w3.org",
        "json-schema.org",
        "schemas.xmlsoap.org",
        "www.xml.org",
    }
)


def _request_base_url(effective_arguments: Mapping[str, Any]) -> str:
    """The URL the tool was asked to request, not the first URL in its output."""

    def _from_mapping(value: Any) -> str:
        if not isinstance(value, Mapping):
            return ""
        for key in ("url", "target", "endpoint"):
            candidate = str(value.get(key) or "").strip()
            if candidate.startswith(("http://", "https://")):
                return candidate
        for key in ("arguments", "request", "change"):
            nested = _from_mapping(value.get(key))
            if nested:
                return nested
        return ""

    direct = _from_mapping(effective_arguments)
    if direct:
        return direct
    command = effective_arguments.get("command")
    tokens = command if isinstance(command, (list, tuple)) else (command,)
    return next(
        (
            str(token).strip()
            for token in tokens
            if str(token).strip().startswith(("http://", "https://"))
        ),
        "",
    )


def _observed_urls_from_tool_output(
    envelope_payload: Mapping[str, Any],
    effective_arguments: Mapping[str, Any],
) -> list[str]:
    """URLs observed in a tool result, resolved against the request origin.

    The durable event summary is bounded, so a long authenticated module index
    can lose its tail.  Extracting the observed URLs before that bound keeps
    discovery complete without making the event carry the raw output.
    """

    summary = str(envelope_payload.get("summary") or "")
    source_blob = json.dumps(
        {
            "arguments": dict(effective_arguments),
            "command": envelope_payload.get("command") or (),
        },
        ensure_ascii=False,
        default=str,
    )
    absolute = [
        value
        for value in _TOOL_OUTPUT_URL_RE.findall(f"{source_blob}\n{summary}")
        if value
    ]
    request_url = _request_base_url(effective_arguments)
    origin = request_url or next(
        (
            value
            for value in absolute
            if urlparse(value).hostname not in _NON_ENDPOINT_URL_HOSTS
        ),
        "",
    )
    observed: list[str] = []

    def _add(value: str) -> None:
        text = str(value or "").strip()
        if urlparse(text).hostname in _NON_ENDPOINT_URL_HOSTS:
            return
        if text and text not in observed:
            observed.append(text)

    for value in absolute:
        _add(value)
    for value in _TOOL_OUTPUT_HREF_RE.findall(summary):
        text = str(value or "").strip()
        if not text or text.startswith(("#", "mailto:", "javascript:", "tel:")):
            continue
        if text.startswith(("http://", "https://")):
            _add(text)
        elif origin:
            _add(urljoin(origin, text))
    return observed[:128]


def _post_model_call_event(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task_path: str,
    execution_id: str,
    turn_index: int,
    status: str,
    provider_meta: dict[str, Any],
    route_meta: dict[str, Any] | None = None,
    duration_ms: int = 0,
    usage: dict[str, int] | None = None,
    cache_status: str = "unknown",
    failure_stage: str = "",
    error_type: str = "",
    error_message: str = "",
    retryable: bool = False,
    summary: str = "",
    metadata: dict[str, Any] | None = None,
) -> bool:
    """Emit progress without making observability a Worker failure boundary."""

    route = route_meta or {}
    # Same contract as the tool-loop turn: lifecycle telemetry may be emitted
    # before the first turn (provider resolution failures), so clamp to the
    # minimum the control plane accepts instead of failing the report itself.
    turn_index = max(1, safe_int(turn_index, default=1))
    try:
        client.post_json(
            f"{task_path}/model-call:record",
            {
                "actor_id": config.actor_id,
                "execution_id": execution_id,
                "turn_index": turn_index,
                "status": status,
                "provider": str(provider_meta.get("provider") or ""),
                "model": str(provider_meta.get("model") or ""),
                "route": str(
                    route.get("selected_route")
                    or route.get("route")
                    or route.get("label")
                    or provider_meta.get("selected_route")
                    or ""
                ),
                "duration_ms": max(0, int(duration_ms or 0)),
                "cache_status": cache_status,
                "usage": {str(key): int(value) for key, value in (usage or {}).items() if isinstance(value, int)},
                "failure_stage": failure_stage,
                "error_type": error_type,
                "error_message": _bounded_text(error_message, 1200),
                "retryable": retryable,
                "summary": _bounded_text(summary, 1200),
                "metadata": {
                    "role": str(provider_meta.get("role") or ""),
                    "backend": str(provider_meta.get("resolved_backend") or provider_meta.get("backend") or ""),
                    "fallback_count": safe_int(provider_meta.get("fallback_count"), default=0),
                    **(metadata or {}),
                },
            },
        )
    except Exception:
        return False
    return True


def _post_model_stream_delta(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task_path: str,
    execution_id: str,
    turn_index: int,
    text: str,
    done: bool,
) -> None:
    """Forward one throttled model-output delta to the control-plane stream.

    Streaming is an observability enhancement: a missing endpoint or a slow
    POST must never break the Worker's execution path.
    """

    try:
        client.post_json(
            f"{task_path}/model-stream",
            {
                "actor_id": config.actor_id,
                "execution_id": execution_id,
                "turn_index": turn_index,
                "text": text[:4096],
                "done": done,
            },
        )
    except Exception:  # noqa: BLE001 - observability must not fail the loop.
        return














def _post_tool_loop_turn(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task_path: str,
    task: dict[str, Any],
    lease_id: str,
    worker_id: str,
    holder_id: str,
    execution_id: str,
    turn_index: int,
    llm_message: dict[str, Any],
    status: str,
    summary: str,
    next_action: str,
    tool_calls: tuple[dict[str, Any], ...] = (),
    tool_result_envelopes: tuple[dict[str, Any], ...] = (),
    evidence_judgements: tuple[dict[str, Any], ...] = (),
    failure_attribution: dict[str, Any] | None = None,
    repair_actions: tuple[str, ...] = (),
    update_task: bool,
    release_lease: bool,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    bounded_tool_calls = tuple(_bounded_model_tool_call(item) for item in tool_calls)
    gateway_traces = tuple(
        dict(item.get("gateway_trace"))
        for item in bounded_tool_calls
        if isinstance(item, dict) and isinstance(item.get("gateway_trace"), dict) and item.get("gateway_trace")
    )
    if gateway_traces:
        metadata = {
            **(metadata or {}),
            "gateway_trace_count": len(gateway_traces),
            "gateway_trace_sources": tuple(
                dict.fromkeys(
                    str(trace.get("information_source") or "")
                    for trace in gateway_traces
                    if trace.get("information_source")
                )
            ),
        }
    # The tool-loop contract requires turn_index >= 1.  Failure paths that run
    # before the first turn (subagent TTL/token budget exhaustion) used to send
    # 0, which the control plane rejected with HTTP 422 -- the failure report
    # itself failed, the task was marked failed with a misleading
    # model_provider error and the retry loop repeated the same mistake.
    turn_index = max(1, safe_int(turn_index, default=1))
    # Run-level cumulative accounting lives on the persistent run-agent task so
    # it survives across claims: the provider's ``per_run_token_budget`` and
    # ``max_tool_calls`` are per-claim only, so without it a long run burns
    # unboundedly (recorded: 5.28M tokens / 595 tool calls on one Stage 1 run).
    # Tokens and tool calls are updated together in one helper so the two
    # counters cannot drift apart.
    usage_meta = (metadata or {}).get("usage")
    provider_usage = usage_meta if isinstance(usage_meta, dict) else {}
    task_metadata_for_usage = (
        task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    )
    tool_schema_hash = str(task_metadata_for_usage.get("tool_schema_hash") or "")
    if tool_schema_hash and "tool_schema_hash" not in (metadata or {}):
        metadata = {
            **(metadata or {}),
            "tool_schema_hash": tool_schema_hash,
        }
    if provider_usage:
        metadata = {
            **(metadata or {}),
            "last_model_call_at": datetime.now(timezone.utc).isoformat(),
        }
    metadata = accumulate_run_agent_usage(
        task,
        metadata,
        usage_tokens=_usage_total_tokens(provider_usage),
        tool_call_count=len(bounded_tool_calls),
        model_call_count=1 if isinstance(usage_meta, dict) else 0,
        uncached_tokens=_usage_uncached_tokens(provider_usage),
    )
    if is_persistent_run_agent(task) and isinstance(task.get("metadata"), dict):
        task_metadata = task["metadata"]
        for key in (
            "run_cumulative_llm_tokens",
            "run_cumulative_tool_calls",
            TARGET_PHASE_MODEL_CALLS_KEY,
            TARGET_PHASE_UNCACHED_TOKENS_KEY,
            "last_model_call_at",
            "tool_schema_hash",
        ):
            if key in metadata:
                task_metadata[key] = metadata[key]
    return client.post_json(
        f"{task_path}/tool-loop:turn",
        {
            "actor_id": config.actor_id,
            "execution_id": execution_id,
            "turn_index": turn_index,
            "llm_message": redact_secrets(llm_message),
            "thought_summary": _bounded_text(_thought_summary(llm_message), 2000),
            "chosen_action": _chosen_action(tool_calls, status=status),
            "tool_calls": [redact_secrets(item) for item in bounded_tool_calls],
            "tool_result_envelopes": [redact_secrets(item) for item in tool_result_envelopes],
            "evidence_refs": [],
            "evidence_judgements": list(evidence_judgements),
            "failure_attribution": failure_attribution or {},
            "repair_actions": list(repair_actions),
            "status": status,
            "summary": _bounded_text(summary, 2000),
            "next_action": _bounded_text(next_action, 1200),
            "update_task": update_task,
            "release_lease": release_lease,
            "lease_id": lease_id,
            "worker_id": worker_id,
            "holder_id": holder_id,
            "metadata": {
                "task_agent_role": task.get("agent_role"),
                "task_worker_kind": task.get("worker_kind"),
                "host_run_id": task.get("host_run_id"),
                # The run-agent task carries the current Host stage node in its
                # own metadata (refreshed by the control plane on each graph
                # advance); mirror it on every committed turn so the daemon can
                # continue the authoritative graph after the worker reports.
                "target_phase": str(
                    (task.get("metadata") or {}).get("target_phase")
                    or (task.get("metadata") or {}).get("host_stage_node")
                    or ""
                ),
                "worker_runner": "agent_worker_runner",
                "worker_lease_id": lease_id,
                "task_metadata_slice": {
                    key: value
                    for key, value in ((task.get("metadata") or {}).items())
                    if key
                    in {
                        "playbook_id",
                        "playbook_step_index",
                        "model_hint",
                        *_BUDGET_FINALIZATION_METADATA_KEYS,
                    }
                },
                "knowledge_retrieval_guard": (
                    dict((task.get("metadata") or {}).get("knowledge_retrieval_guard") or {})
                    if isinstance(task.get("metadata"), dict)
                    else {}
                ),
                **(metadata or {}),
            },
        },
    )


def _recover_committed_task_result(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task: dict[str, Any],
    exc: Exception,
) -> AgentWorkerTaskSummary | None:
    """Recover a terminal turn committed before an HTTP response failed.

    Only a terminal turn carrying the exact claimed lease id is eligible, so
    an older successful attempt cannot mask a failure in the current claim.
    """

    task_id = str(task.get("task_id") or "")
    lease = task.get("lease") if isinstance(task.get("lease"), dict) else {}
    lease_id = str(lease.get("lease_id") or task.get("lease_id") or "")
    if not task_id or not lease_id:
        return None
    task_path = (
        f"/engagements/{quote(config.engagement_id, safe='')}/agent-runtime/tasks/"
        f"{quote(task_id, safe='')}"
    )
    try:
        history = client.get_json(f"{task_path}/tool-loop?limit=50")
    except Exception:
        return None
    turns = history.get("turns") if isinstance(history.get("turns"), list) else []
    terminal_statuses = {"completed", "deferred", "waiting_user", "blocked", "failed"}
    matching = [
        turn
        for turn in turns
        if isinstance(turn, dict)
        and str(turn.get("status") or "") in terminal_statuses
        and isinstance(turn.get("metadata"), dict)
        and str(turn["metadata"].get("worker_lease_id") or "") == lease_id
    ]
    if not matching:
        return None
    turn = max(
        matching,
        key=lambda item: (
            safe_int(item.get("turn_index"), default=0),
            str(item.get("created_at") or ""),
        ),
    )
    metadata = turn.get("metadata") if isinstance(turn.get("metadata"), dict) else {}
    provider = metadata.get("provider") if isinstance(metadata.get("provider"), dict) else {}
    status = str(turn.get("status") or "failed")
    failure = turn.get("failure_attribution") if isinstance(turn.get("failure_attribution"), dict) else {}
    blockers = failure.get("blockers") if isinstance(failure.get("blockers"), (list, tuple)) else ()
    return AgentWorkerTaskSummary(
        task_id=task_id,
        agent_role=str(task.get("agent_role") or ""),
        worker_kind=str(task.get("worker_kind") or ""),
        host_run_id=str(task.get("host_run_id") or ""),
        lease_id=lease_id,
        status=status,
        turn_count=safe_int(turn.get("turn_index"), default=0),
        tool_call_count=len(turn.get("tool_calls") or ()),
        envelope_count=len(turn.get("tool_result_envelope_refs") or ()),
        summary=str(turn.get("summary") or f"Recovered committed turn after {type(exc).__name__}."),
        next_action=str(turn.get("next_action") or "Continue from the committed runtime state."),
        blocker=str(next(iter(blockers), "")),
        execution_id=str(turn.get("execution_id") or ""),
        llm_provider=str(provider.get("provider") or ""),
        llm_model=str(provider.get("model") or ""),
        dry_run_llm=_effective_dry_run_llm(config),
        execute_tools=config.execute_tools,
        mission_id=str(task.get("mission_id") or ""),
        conversation_id=str(task.get("conversation_id") or ""),
        graph_run_id=str(task.get("graph_run_id") or ""),
    )


def _next_tool_loop_turn_index(client: JsonHttpClient, task_path: str) -> int:
    try:
        history = client.get_json(f"{task_path}/tool-loop?limit=50")
    except Exception:
        return 1
    turns = history.get("turns") if isinstance(history.get("turns"), list) else []
    highest = max(
        (safe_int(turn.get("turn_index"), default=0) for turn in turns if isinstance(turn, dict)),
        default=0,
    )
    return min(10_000, max(1, highest + 1))


def _report_task_failure(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task: dict[str, Any],
    runner_id: str,
    exc: Exception,
) -> AgentWorkerTaskSummary:
    task_id = str(task.get("task_id") or "")
    lease = task.get("lease") if isinstance(task.get("lease"), dict) else {}
    lease_id = str(lease.get("lease_id") or "")
    worker_id = str(lease.get("worker_id") or task.get("worker_kind") or runner_id)
    holder_id = str(lease.get("holder_id") or runner_id)
    task_path = f"/engagements/{quote(config.engagement_id, safe='')}/agent-runtime/tasks/{quote(task_id, safe='')}"
    if isinstance(exc, AgentWorkerExecutionError):
        failure_stage = exc.stage
        error_type = exc.error_type
        error_message = exc.safe_message
        execution_id = exc.execution_id
        turn_index = exc.turn_index
        provider = exc.provider
        model = exc.model
        route = exc.route
        retryable = exc.retryable
        context_retry_count = exc.context_retry_count
    else:
        failure_stage = "worker_runtime"
        error_type = type(exc).__name__
        error_message = _safe_worker_error_message(exc)
        execution_id = ""
        turn_index = 0
        provider = ""
        model = ""
        route = ""
        retryable = _worker_error_is_retryable(exc, stage=failure_stage)
        context_retry_count = 0
    summary = f"Agent worker failed during {failure_stage}: {error_type}: {error_message}"
    debug_traceback = traceback.format_exc(limit=25)
    next_action, repair_actions = _worker_failure_recovery(failure_stage, retryable=retryable)
    if failure_stage == "context_assembly" and retryable:
        retry_note = (
            f"automatic context retry was exhausted after {context_retry_count} retry attempt(s)"
            if context_retry_count
            else "the context attempt timed out before any model turn or target-facing tool call"
        )
        summary = f"Agent worker failed during context_assembly: {error_type}: {error_message} ({retry_note})"
    failure_turn_index = _next_tool_loop_turn_index(client, task_path)
    try:
        _post_tool_loop_turn(
            client,
            config,
            task_path=task_path,
            task=task,
            lease_id=lease_id,
            worker_id=worker_id,
            holder_id=holder_id,
            execution_id=execution_id,
            turn_index=failure_turn_index,
            llm_message={"role": "assistant", "content": summary},
            status="failed",
            summary=summary,
            next_action=next_action,
            failure_attribution={
                "category": "agent_worker_runtime_error",
                "failure_stage": failure_stage,
                "error_type": error_type,
                "error": error_message,
                "retryable": retryable,
                "provider": provider,
                "model": model,
                "route": route,
                "execution_id": execution_id,
                "turn_index": turn_index,
                "context_retry_count": context_retry_count,
                "blockers": (f"worker_stage:{failure_stage}",),
            },
            repair_actions=repair_actions,
            update_task=True,
            release_lease=True,
            metadata={
                "runner_id": runner_id,
                "failure_stage": failure_stage,
                "retryable": retryable,
                "context_retry_count": context_retry_count,
                "provider": {"provider": provider, "model": model, "selected_route": route},
                "debug_traceback": debug_traceback[-4000:] if debug_traceback else "",
            },
        )
    except Exception as report_exc:
        report_text = str(report_exc).lower()
        terminal_blocker = next(
            (
                marker
                for marker in _TERMINAL_TASK_REJECTION_MARKERS
                if marker in report_text
            ),
            "",
        )
        if terminal_blocker:
            terminal_status = (
                "cancelled"
                if terminal_blocker in {"task_cancelled", "host_run_cancelled"}
                else "superseded_duplicate"
            )
            return AgentWorkerTaskSummary(
                task_id=task_id,
                agent_role=str(task.get("agent_role") or ""),
                worker_kind=str(task.get("worker_kind") or ""),
                host_run_id=str(task.get("host_run_id") or ""),
                lease_id=lease_id,
                status=terminal_status,
                turn_count=turn_index,
                tool_call_count=0,
                envelope_count=0,
                summary=(
                    "The runtime task was already terminal; the late worker "
                    "failure report was rejected without overwriting it."
                ),
                next_action=(
                    "host_mission_cancelled"
                    if terminal_blocker == _HOST_RUN_CANCELLED_MARKER
                    else (
                        "task_cancelled"
                        if terminal_status == "cancelled"
                        else "discard_late_worker_write"
                    )
                ),
                blocker=terminal_blocker,
                execution_id=execution_id,
                llm_provider=provider,
                llm_model=model,
                dry_run_llm=_effective_dry_run_llm(config),
                execute_tools=config.execute_tools,
                mission_id=str(task.get("mission_id") or ""),
                conversation_id=str(task.get("conversation_id") or ""),
                graph_run_id=str(task.get("graph_run_id") or ""),
            )
        if lease_id:
            try:
                client.post_json(
                    f"{task_path}:release",
                    {
                        "lease_id": lease_id,
                        "status": "failed",
                        "actor_id": config.actor_id,
                        "reason": (
                            f"Agent worker failed at {failure_stage}: "
                            f"{error_type}: {error_message}; the authoritative "
                            f"failure report was rejected ({type(report_exc).__name__}: "
                            f"{report_exc})"
                        ),
                        "metadata": {
                            "failure_category": "agent_worker_runtime_error",
                            "worker_report_fallback_release": True,
                            "original_error_type": error_type,
                            "failure_stage": failure_stage,
                            "retryable": retryable,
                            "report_error_type": type(report_exc).__name__,
                        },
                    },
                )
            except Exception:  # noqa: BLE001 - worker-report commit is best-effort per task.
                pass
    _finalize_host_target_after_worker_failure(
        client,
        config,
        task=task,
        reason=summary,
    )
    return AgentWorkerTaskSummary(
        task_id=task_id,
        agent_role=str(task.get("agent_role") or ""),
        worker_kind=str(task.get("worker_kind") or ""),
        host_run_id=str(task.get("host_run_id") or ""),
        lease_id=lease_id,
        status="failed",
        turn_count=turn_index,
        tool_call_count=0,
        envelope_count=0,
        summary=summary,
        next_action=next_action,
        blocker=f"worker_stage:{failure_stage}",
        execution_id=execution_id,
        llm_provider=provider,
        llm_model=model,
        dry_run_llm=_effective_dry_run_llm(config),
        execute_tools=config.execute_tools,
        mission_id=str(task.get("mission_id") or ""),
        conversation_id=str(task.get("conversation_id") or ""),
        graph_run_id=str(task.get("graph_run_id") or ""),
    )


def _finalize_host_target_after_worker_failure(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task: Mapping[str, Any],
    reason: str,
) -> None:
    """Close the Host run when its persistent target task fails before completing."""

    metadata = task.get("metadata") if isinstance(task.get("metadata"), Mapping) else {}
    run_id = str(task.get("host_run_id") or "")
    if not run_id or not bool(metadata.get("host_target_loop")):
        return
    state_path, _checkpoint_path, complete_path = host_target_loop_paths(
        config.engagement_id,
        run_id,
    )
    try:
        payload = client.get_json(state_path)
        state = payload.get("state") if isinstance(payload, Mapping) else None
        if not isinstance(state, Mapping):
            return
        terminal_state = dict(state)
        terminal_state["terminal_status"] = "failed"
        terminal_state["loop_condition"] = ""
        client.post_json(
            complete_path,
            {
                "status": "failed",
                "reason": reason[:1200],
                "state": terminal_state,
            },
        )
    except Exception as exc:  # noqa: BLE001 - the task failure remains authoritative.
        print(
            "[worker] Host run failure reconciliation failed: "
            f"{type(exc).__name__}: {exc}",
            flush=True,
        )




def _heartbeat_task(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    task_path: str,
    *,
    lease_id: str,
    holder_id: str,
    turn_index: int,
) -> None:
    if not lease_id:
        return
    try:
        client.post_json(
            f"{task_path}:heartbeat",
            {
                "lease_id": lease_id,
                "holder_id": holder_id,
                "ttl_seconds": config.ttl_seconds,
                "actor_id": config.actor_id,
                "message": f"agent worker turn {turn_index}",
            },
        )
    except Exception:  # noqa: BLE001 - heartbeat is best-effort and must never abort the model call.
        return




def _heartbeat_during_model_call(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    task_path: str,
    *,
    lease_id: str,
    holder_id: str,
    turn_index: int,
    stop_event: threading.Event,
) -> None:
    """Keep the lease fresh while a long model call is streaming or blocking.

    A provider request can take longer than the stale-lease threshold (300s);
    without mid-call heartbeats the control plane would reap the lease and the
    worker's next report would be rejected as a 409 conflict (G27).
    """

    while not stop_event.wait(_MODEL_CALL_HEARTBEAT_INTERVAL_SECONDS):
        _heartbeat_task(
            client,
            config,
            task_path,
            lease_id=lease_id,
            holder_id=holder_id,
            turn_index=turn_index,
        )


def _post_runner_heartbeat(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    runner_id: str,
    status: str,
    message: str,
    last_task: dict[str, Any] | None = None,
) -> None:
    path = f"/engagements/{quote(config.engagement_id, safe='')}/agent-runtime/worker-pool/runner-heartbeat"
    client.post_json(
        path,
        {
            "runner_id": runner_id,
            "actor_id": config.actor_id,
            "status": status,
            "hostname": socket.gethostname(),
            "process_id": os.getpid(),
            "started_at": datetime.now(timezone.utc).isoformat(),
            "tick_count": 0,
            "executed_count": 0,
            "skipped_count": 0,
            "last_tick_id": "",
            "last_loop_id": "",
            "last_skipped_reason": "",
            "interval_seconds": config.interval_seconds,
            "max_ticks": config.max_tasks,
            "force": False,
            "version": "v2-agent-worker-alpha",
            "message": message,
            "metadata": {
                "runner_kind": "agent_worker_runner",
                "execute_tools": config.execute_tools,
                "dry_run_llm": _effective_dry_run_llm(config),
                "auto_reap_expired_leases": config.auto_reap_expired_leases,
                "ttl_seconds": config.ttl_seconds,
                "max_turns_per_task": config.max_turns_per_task,
                "agent_roles": ",".join(config.agent_roles),
                "worker_kinds": ",".join(config.worker_kinds),
                "last_task_id": str((last_task or {}).get("task_id") or ""),
                "last_task_status": str((last_task or {}).get("status") or ""),
            },
        },
    )


























#: How much of the rejected response is echoed back into the retry prompt.
#: Long enough to recognise the shape the model produced, short enough to stay
#: cache-friendly.
_CONTRACT_PREVIOUS_EXCERPT_CHARS = 600

#: Refuse to hash an artifact larger than this when replaying evidence: the
#: recorded outputs are tool stdout/stderr (Kali sample: max 338 KB), so a
#: gigabyte file here means the path is not what we stored.
_REPLAY_ARTIFACT_MAX_BYTES = 8 * 1024 * 1024


def _read_recorded_artifact_bytes(uri: str) -> bytes | None:
    """Bytes of a recorded artifact, or None when it cannot be read."""

    try:
        path = Path(str(uri))
        if not path.is_file():
            return None
        if path.stat().st_size > _REPLAY_ARTIFACT_MAX_BYTES:
            return None
        return path.read_bytes()
    except OSError:
        return None


def _contract_previous_response_excerpt(normalized: dict[str, Any]) -> str:
    """A compact echo of the rejected response: keys first, then short values.

    F14 (2026-09-17): the corrective retry used to re-claim the task with only
    "missing <field>" in *task metadata*, which never reached the next prompt, so
    the model re-emitted the same wrong shape.  Showing it its own last
    response is what turns a blind retry into an in-context correction.
    """

    keys = [str(key) for key in normalized.keys() if str(key)][:20]
    pieces: list[str] = [f"keys={keys}"]
    for key in ("status", "summary", "next_action", "blocker"):
        value = str(normalized.get(key) or "").strip()
        if value:
            pieces.append(f"{key}={value[:160]}")
    return " | ".join(pieces)[:_CONTRACT_PREVIOUS_EXCERPT_CHARS]


def _judge_content_field_hints(blockers: Sequence[str]) -> str:
    """Hand back the rows that arrived without the fields only the model can write.

    A judgement row is the model's own report of what it found: the class, the CWE it
    maps to, how severe it is and why, and what was observed.  When one of those is
    missing, the platform hands the row back with a worked example and lets the model
    answer again inside this run -- it does not write the field itself and it does not
    publish "unknown" as if that were a finding (I6.1 / I6.2, F108 / F109).
    """

    def named(prefix: str) -> str:
        return ", ".join(
            blocker.split(prefix, 1)[1] for blocker in blockers if blocker.startswith(prefix)
        )

    clauses: list[str] = []
    cwe_rows = named("judge_row_without_cwe:")
    if cwe_rows:
        clauses.append(
            f"These accepted rows did not name a CWE: {cwe_rows}. Add `cwe` to each row -- e.g. "
            "`CWE-89` for SQL injection, `CWE-78` for OS command injection, `CWE-98` for file "
            "inclusion, `CWE-79` for cross-site scripting. If you genuinely cannot map it, write "
            "`cwe: unknown` and say in the row's reason what evidence would let you map it."
        )
    severity_rows = named("judge_row_without_severity:")
    if severity_rows:
        clauses.append(
            f"These accepted rows did not say how severe the finding is: {severity_rows}. Add "
            "`severity` (info / low / medium / high / critical) together with either a `cvss` "
            "vector or score and a one-line `severity_basis` naming what the impact rests on -- "
            "what an attacker gains, with what access."
        )
    description_rows = named("judge_row_without_description:")
    if description_rows:
        clauses.append(
            f"These accepted rows had no description: {description_rows}. Write, for each, what "
            "was observed on this target and why it matters -- the words a reader of the report "
            "needs -- and cite the evidence id you read it from."
        )
    unknown_class_rows = named("judge_row_unknown_class:")
    if unknown_class_rows:
        from .class_vocabulary import known_class_names

        vocabulary = ", ".join(known_class_names())
        clauses.append(
            f"These accepted rows named a class this platform does not know: {unknown_class_rows}. "
            f"If you meant one of these, restate it with that name: {vocabulary}. If the class is "
            "genuinely new, keep your own name and make sure the row also states the evidence shape "
            "that proves it (a listed shape, or `other:<your mechanism>`) -- that is what carries an "
            "unknown class, and it is how a new class stays allowed."
        )
    return "\n".join(clauses)


def _claim_source_tools(messages: Sequence[Any]) -> tuple[str, ...]:
    """Source-kind tools this claim has already reached for.

    Read from the transcript's assistant ``tool_calls`` -- the same shape the
    provider contract requires to stay aligned with the tool messages -- and
    classified with ``claim_sources.source_kind_for_tool`` so the runner and the
    ledger cannot disagree about what counts as a source.
    """

    from .claim_sources import source_kind_for_tool

    found: list[str] = []
    for message in messages or ():
        if not isinstance(message, Mapping):
            continue
        for call in message.get("tool_calls") or ():
            if not isinstance(call, Mapping):
                continue
            function = call.get("function")
            name = str((function or {}).get("name") or "") if isinstance(function, Mapping) else ""
            if not name or not source_kind_for_tool(name):
                continue
            if name not in found:
                found.append(name)
    return tuple(found)


def _declares_claims(normalized: dict[str, Any]) -> bool:
    """Whether this turn actually states claims (not just plans to look)."""

    for key in ("evidence_judgements", "channel_verdicts", "judgements"):
        value = normalized.get(key)
        if isinstance(value, (list, tuple)) and value:
            return True
    return False


def _declares_source_usage(normalized: dict[str, Any]) -> bool:
    """Whether the turn's ``source_usage`` survives normalization.

    Uses the same validator the ledger uses: an entry with no sources but a
    ``no_source_reason`` is a *declaration* ("I looked and it did not inform this
    conclusion"), which is exactly the answer F53 wants.
    """

    metadata = normalized.get("metadata") if isinstance(normalized.get("metadata"), dict) else {}
    entries = metadata.get("source_usage")
    if not entries:
        return False
    try:
        from .claim_sources import normalize_source_usage

        rows, _unknown = normalize_source_usage(entries)
    except Exception:  # noqa: BLE001 - attribution must never break the turn
        return False
    return bool(rows)


def _note_source_attribution_missing(
    normalized: dict[str, Any],
    tools: tuple[str, ...],
) -> dict[str, Any]:
    """Route "used a lookup, declared nothing" through the retry lane.

    The contract asks every turn and r11 answered zero times across 46 source-tool
    calls, so the ask gets the same bounded lane the other missing declarations
    use.  Nothing is downgraded here: a claim without sources is legitimate; the
    retry exists because *looking and saying nothing* is not a statement.
    """

    existing = normalized.get("failure_attribution")
    attribution = dict(existing) if isinstance(existing, dict) else {}
    if str(attribution.get("category") or "").strip() not in {"", "structured_output_invalid"}:
        return normalized
    blockers = [str(item) for item in (attribution.get("blockers") or ()) if str(item).strip()]
    for tool in tools[:4]:
        marker = f"source_attribution_missing:{tool}"
        if marker not in blockers:
            blockers.append(marker)
    attribution["category"] = "structured_output_invalid"
    attribution["blockers"] = blockers
    normalized["failure_attribution"] = attribution
    return normalized


def _clear_resolved_source_attribution_blockers(
    normalized: dict[str, Any],
) -> dict[str, Any]:
    """Remove a stale provenance gate once the model has answered it.

    r42's Stage 1 completed the bounded source-attribution retry and included
    two valid ``source_usage`` entries, but the task still carried the blocker
    copied from the previous attempt.  A resolved contract gap must not survive
    into the final task state merely because the original correction string was
    part of task metadata.
    """

    if not _declares_source_usage(normalized):
        return normalized
    existing = normalized.get("failure_attribution")
    if not isinstance(existing, dict):
        return normalized
    attribution = dict(existing)
    blockers = [
        str(item)
        for item in (attribution.get("blockers") or ())
        if str(item).strip()
        and not str(item).startswith("source_attribution_missing:")
    ]
    if blockers:
        attribution["blockers"] = blockers
    else:
        attribution.pop("blockers", None)
    if (
        str(attribution.get("category") or "").strip()
        == "structured_output_invalid"
    ):
        attribution.pop("category", None)
    if attribution:
        normalized["failure_attribution"] = attribution
    else:
        normalized.pop("failure_attribution", None)
    return normalized


def _note_unreviewed_applicability(
    normalized: dict[str, Any],
    *,
    task: Mapping[str, Any],
) -> dict[str, Any]:
    """Ask one bounded repair turn for model-owned applicability judgements."""

    if str(normalized.get("status") or "").strip().lower() != "completed":
        return normalized
    metadata = task.get("metadata") if isinstance(task.get("metadata"), Mapping) else {}
    guidance = metadata.get("stage_guidance") or metadata.get("host_stage_guidance")
    if not isinstance(guidance, Mapping):
        return normalized
    workbench = guidance.get("workbench")
    gaps = workbench.get("coverage_gaps") if isinstance(workbench, Mapping) else None
    if not isinstance(gaps, Mapping):
        return normalized
    units = [
        row
        for row in (gaps.get("unreviewed_units") or ())
        if isinstance(row, Mapping)
    ]
    if not units:
        return normalized
    normalized_metadata = (
        normalized.get("metadata")
        if isinstance(normalized.get("metadata"), dict)
        else {}
    )
    provided = {
        (
            str(row.get("endpoint") or ""),
            str(row.get("method") or "GET").upper(),
            str(row.get("location") or "").strip().lower(),
            str(row.get("name") or ""),
        )
        for row in (normalized_metadata.get("applicability_records") or ())
        if isinstance(row, Mapping)
    }
    missing = [
        unit
        for unit in units
        if (
            str(unit.get("endpoint") or ""),
            str(unit.get("method") or "GET").upper(),
            str(unit.get("location") or "").strip().lower(),
            str(unit.get("name") or ""),
        )
        not in provided
    ]
    if not missing:
        return normalized
    existing = normalized.get("failure_attribution")
    attribution = dict(existing) if isinstance(existing, dict) else {}
    if str(attribution.get("category") or "").strip() not in {
        "",
        "structured_output_invalid",
        "no_progress",
    }:
        return normalized
    blockers = [
        str(item)
        for item in (attribution.get("blockers") or ())
        if str(item).strip()
    ]
    marker = f"applicability_records_missing:{len(missing)}"
    if marker not in blockers:
        blockers.append(marker)
    attribution["category"] = "structured_output_invalid"
    attribution["blockers"] = blockers
    normalized["failure_attribution"] = attribution
    return normalized


def _note_rows_without_self_review(
    normalized: dict[str, Any],
    rows: tuple[str, ...],
) -> dict[str, Any]:
    """Route accepted rows with no counter-hypothesis through the retry lane.

    The row is already downgraded by the gate; this only makes the next attempt
    actionable.  As with the unread-citation note, it never overwrites a failure
    category that is already specific.
    """

    existing = normalized.get("failure_attribution")
    attribution = dict(existing) if isinstance(existing, dict) else {}
    if str(attribution.get("category") or "").strip() not in {"", "structured_output_invalid"}:
        return normalized
    blockers = [str(item) for item in (attribution.get("blockers") or ()) if str(item).strip()]
    for row in rows:
        marker = f"judge_row_without_self_review:{row}"
        if marker not in blockers:
            blockers.append(marker)
    attribution["category"] = "structured_output_invalid"
    attribution["blockers"] = blockers
    normalized["failure_attribution"] = attribution
    return normalized


def _turn_repeated_without_new_evidence(
    prepared_calls: Sequence[Mapping[str, Any]],
    *,
    turn_evidence_ids: AbstractSet[str],
    evidence_ids_seen: AbstractSet[str],
) -> bool:
    """True when a turn changed nothing: only already-answered calls, no new evidence.

    Both halves matter.  Every call having succeeded before means the turn added no new
    *question*; no evidence id outside what the task already saw means it added no new
    *answer*.  A turn with either property alone is legitimate -- asking the same tool
    with different parameters is a new question, and a fresh call that returns nothing
    is an honest negative.
    """

    if not prepared_calls:
        return False
    if any(int(item.get("prior_successes") or 0) < 1 for item in prepared_calls):
        return False
    return not (set(turn_evidence_ids) - set(evidence_ids_seen))


def _note_repeated_call_without_new_evidence(
    normalized: dict[str, Any],
    tool_ids: tuple[str, ...],
) -> dict[str, Any]:
    """Route a turn that repeated itself, and learned nothing, through the retry (C58).

    ``failed_call_attempts`` already stops a call that keeps *failing*.  The other half
    of no progress is a call that keeps *succeeding* and returns nothing new: the
    controlled run called the same HTTP probe three turns running and then fell back to
    meta-tools for four more, and no reading marked the turn, so the model was never
    told it was spinning (``loop_iteration_count=0`` against ``failed_turn_count=1``).

    The category is ``no_progress`` -- the platform's own name for this, not a shape
    problem -- and a turn that already failed for a specific reason keeps that reason:
    "you missed a required field" is more useful than "you stalled".
    """

    existing = normalized.get("failure_attribution")
    attribution = dict(existing) if isinstance(existing, dict) else {}
    if str(attribution.get("category") or "").strip():
        return normalized
    attribution["category"] = "no_progress"
    attribution["blockers"] = [
        f"repeated_call_without_new_evidence:{tool_id}" for tool_id in tool_ids
    ]
    normalized["failure_attribution"] = attribution
    return normalized


def _gate_judge_acceptances(
    normalized: dict[str, Any],
    *,
    evidence_artifacts: Mapping[str, Mapping[str, str]],
    read_bytes: Callable[[str], bytes | None],
    read_evidence_ids: Iterable[str],
) -> dict[str, Any]:
    """Replay every dialect the ledger reads an acceptance from.

    The judge states its verdict in one of two dialects: the ``evidence_judgements``
    rows, or the ``channel_verdicts`` journal its own node contract asks for
    ("per-channel verdict journal: confirmed/refuted/unresolved").  The ledger maps
    both onto ``accepted``, so gating one of them let a verdict citing an artifact the
    platform never recorded publish a confirmed finding while the operator-facing
    reading said ``checked: 0``.  The two passes live next to each other here, and the
    reading they return is their sum, so they cannot drift apart again.
    """

    judgements, judgements_report = verify_judgements(
        normalized.get("evidence_judgements") or (),
        evidence_artifacts,
        read_bytes=read_bytes,
        read_evidence_ids=read_evidence_ids,
    )
    normalized["evidence_judgements"] = judgements
    metadata = normalized.get("metadata")
    verdict_rows = metadata.get("channel_verdicts") if isinstance(metadata, dict) else None
    if not (isinstance(verdict_rows, list) and verdict_rows):
        return judgements_report
    verdicts, verdicts_report = verify_verdicts(
        verdict_rows,
        evidence_artifacts,
        read_bytes=read_bytes,
        read_evidence_ids=read_evidence_ids,
    )
    metadata["channel_verdicts"] = verdicts
    return merge_replay_reports(judgements_report, verdicts_report)


def _coverage_subagent_finish_payload(
    normalized: dict[str, Any],
    *,
    task: dict[str, Any],
) -> dict[str, Any] | None:
    """Transport a coverage validator's structured result to its parent.

    The model owns the verdict. This only converts the already-normalized
    ``validation_results`` contract into the agent-graph completion contract so
    a specialist that finishes without calling ``agent_finish`` is not silently
    dropped by the parent L3 node.
    """

    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    is_coverage_validator = (
        str(metadata.get("spawn_reason") or "") == "coverage_fanout"
        or str(metadata.get("source") or "") == "coverage_fanout"
    )
    if not is_coverage_validator:
        return None
    agent_id = str(metadata.get("agent_graph_agent_id") or "").strip()
    if not agent_id:
        return None

    normalized_metadata = (
        normalized.get("metadata") if isinstance(normalized.get("metadata"), dict) else {}
    )
    result_rows: list[dict[str, Any]] = []
    for key in ("validation_results_candidate", "candidate_findings"):
        value = normalized_metadata.get(key)
        if isinstance(value, list):
            result_rows.extend(item for item in value if isinstance(item, dict))
    web_assessment = normalized_metadata.get("web_assessment_candidate")
    if isinstance(web_assessment, dict):
        candidate_findings = web_assessment.get("candidate_findings")
        if isinstance(candidate_findings, list):
            result_rows.extend(item for item in candidate_findings if isinstance(item, dict))

    shape_by_evidence_ref: dict[str, str] = {}
    for judgement in normalized.get("evidence_judgements") or ():
        if not isinstance(judgement, dict):
            continue
        if str(judgement.get("status") or judgement.get("judgement") or "").strip().lower() not in {
            "accepted",
            "confirmed",
            "validated",
        }:
            continue
        shape = str(judgement.get("shape") or judgement.get("evidence_shape") or "").strip()
        if not shape:
            continue
        for ref in _strings(
            judgement.get("evidence_refs")
            or judgement.get("evidence_ref")
            or judgement.get("evidence_id")
        ):
            shape_by_evidence_ref.setdefault(ref, shape)

    summary = str(
        normalized.get("summary")
        or metadata.get("last_summary")
        or "Coverage validator completed without a summary."
    ).strip()
    findings = [
        "evidence:" + json.dumps(row, ensure_ascii=False, sort_keys=True)
        for row in result_rows[:16]
    ]
    if not findings:
        findings = [f"evidence:{summary}"]

    namespace = str(metadata.get("evidence_namespace") or "").strip()
    evidence_refs: list[str] = []
    def _normalize_child_ref(value: str) -> str:
        text = str(value or "").strip()
        if text.startswith("ev_tool_subagent:"):
            return text[len("ev_tool_"):]
        return text

    for row in result_rows:
        for key in ("evidence_ref_ids", "evidence_refs", "evidence_ref", "evidence_id"):
            for ref in _strings(row.get(key)):
                ref = _normalize_child_ref(ref)
                if namespace and not ref.startswith(f"{namespace}:"):
                    continue
                evidence_refs.append(ref)
    for ref in _strings(metadata.get("evidence_ref_ids")):
        ref = _normalize_child_ref(ref)
        if namespace and not ref.startswith(f"{namespace}:"):
            continue
        evidence_refs.append(ref)

    for row in result_rows:
        if not isinstance(row, dict) or row.get("evidence_shape"):
            continue
        for ref in _strings(
            row.get("evidence_ref_ids")
            or row.get("evidence_refs")
            or row.get("evidence_ref")
            or row.get("evidence_id")
        ):
            shape = shape_by_evidence_ref.get(ref)
            if shape:
                row["evidence_shape"] = shape
                break

    recommendations = [str(item) for item in normalized.get("repair_actions", ()) if str(item)]
    return {
        "agent_id": agent_id,
        "result_summary": summary[:6000],
        "findings": findings,
        "success": str(normalized.get("status") or "") == "completed",
        "report_to_parent": True,
        "final_recommendations": recommendations[:32],
        "evidence_refs": list(dict.fromkeys(evidence_refs))[:128],
        "accept_evidence": bool(evidence_refs),
        "actor_id": "embedded_agent_worker",
    }


def _auto_finish_coverage_subagent(
    client: JsonHttpClient,
    *,
    config: AgentWorkerRunnerConfig,
    task: dict[str, Any],
    normalized: dict[str, Any],
) -> bool:
    """Report a completed coverage validator to its parent; False on failure."""

    payload = _coverage_subagent_finish_payload(normalized, task=task)
    if payload is None:
        return True
    try:
        client.post_json(
            f"/engagements/{quote(config.engagement_id, safe='')}"
            f"/agent-graph/agents/{quote(payload['agent_id'], safe='')}:finish",
            payload,
        )
        return True
    except Exception as exc:  # noqa: BLE001 - the parent must not lose the result.
        print(
            f"[worker] coverage-subagent-finish {config.engagement_id}/"
            f"{payload['agent_id']}: {type(exc).__name__}: {exc}",
            flush=True,
        )
        return False


def _successful_tool_evidence_ids(envelope: Mapping[str, Any]) -> tuple[str, ...]:
    """Evidence ids minted by a successful tool call in this task.

    Those records were observed directly when the tool returned; they do not
    need a second resource_read before the same task can judge them.
    """

    if str(envelope.get("status") or "").lower() not in {"success", "completed", "ok"}:
        return ()
    return tuple(
        str(ref.get("evidence_id") or "").strip()
        for ref in (envelope.get("evidence_refs") or ())
        if isinstance(ref, Mapping) and str(ref.get("evidence_id") or "").strip()
    )


def _gate_self_review(normalized: dict[str, Any]) -> dict[str, Any]:
    """Run the acceptance-side self-review over both verdict dialects.

    The judge states its decision in one of two spellings -- the ``evidence_judgements``
    rows, or the ``channel_verdicts`` journal the host node contract asks for -- and the
    ledger reads both onto the same record.  Gating only the first meant one spelling had
    to answer "what else could explain these bytes?" while the other did not, so the same
    decision was reviewed or not depending on how the model wrote it.  Both passes run
    here and their readings are summed, the shape the replay gate already uses for the
    same reason.
    """

    judgements, report = apply_self_review_gate(normalized.get("evidence_judgements") or ())
    normalized["evidence_judgements"] = judgements
    reports = [report]
    metadata = normalized.get("metadata")
    verdict_rows = metadata.get("channel_verdicts") if isinstance(metadata, dict) else None
    if isinstance(verdict_rows, list) and verdict_rows:
        gated_verdicts, verdict_report = apply_self_review_gate(verdict_rows)
        metadata["channel_verdicts"] = gated_verdicts
        reports.append(verdict_report)
    return merge_self_review_reports(*reports)


def _note_unread_citations(
    normalized: dict[str, Any],
    unread: tuple[str, ...],
) -> dict[str, Any]:
    """Route "cited evidence that was never opened" through the contract retry.

    The judgements are already downgraded to ``needs_evidence`` at this point;
    this only makes the *next* attempt actionable -- open the evidence, then judge.
    It never touches a verdict, and it never overwrites a failure category that is
    already specific (a missing artifact is not a formatting problem).

    The blocker is recorded on its own axis from the category.  Recording it used
    to be conditional on the model having named no category, so a run whose model
    wrote ``unresolved_with_repair`` while citing evidence it had never opened had
    its whole correction dropped: the platform measured the unread citations,
    planned the fix, and then discarded it.  A specific category still wins; the
    corrective action survives alongside it.
    """

    existing = normalized.get("failure_attribution")
    attribution = dict(existing) if isinstance(existing, dict) else {}
    category = str(attribution.get("category") or "").strip()
    blockers = [str(item) for item in (attribution.get("blockers") or ()) if str(item).strip()]
    for evidence_id in unread:
        marker = f"{_UNREAD_CITATION_BLOCKER}{evidence_id}"
        if marker not in blockers:
            blockers.append(marker)
    attribution["category"] = category or "structured_output_invalid"
    attribution["blockers"] = blockers
    normalized["failure_attribution"] = attribution
    return normalized


#: Failure categories a bounded re-ask can actually fix: the model already holds the
#: missing piece (a shape), or the resubmission is about what it just did (it repeated
#: itself).  Anything else -- a missing dependency, an unreachable target -- is not a
#: thing to retry, and retrying it would only spend budget.
_MODEL_RECOVERABLE_FAILURE_CATEGORIES = frozenset(
    {"structured_output_invalid", "no_progress"}
)

#: The blocker marker that names the one action which repairs a downgraded
#: acceptance: open the cited evidence, then re-issue the judgement.  It is
#: written on its own axis from ``failure_attribution.category`` so a model that
#: named its own category cannot make the platform drop the correction.
_UNREAD_CITATION_BLOCKER = "evidence_not_read:"

#: How many consecutive turns may repeat only already-answered calls, with no new
#: evidence, before the stall is named.  Two: the third identical successful call is
#: the one the run measured, and it is also the point where "try something else" is
#: cheaper than another observation that cannot differ.
_IDENTICAL_SUCCESS_TURNS_BEFORE_NO_PROGRESS = 2


def _is_coverage_fanout_task(task_metadata: dict[str, Any]) -> bool:
    """Whether a validator was spawned by deterministic coverage fan-out."""

    return (
        str(task_metadata.get("source") or "") == "coverage_fanout"
        or str(task_metadata.get("spawn_reason") or "") == "coverage_fanout"
    )


def _coverage_fanout_turn_cap(default_cap: int) -> int:
    """Bounded cap that still admits a stateful request chain."""

    return min(default_cap, 6)


def _contract_retry_plan(
    normalized: dict[str, Any],
    task_metadata: dict[str, Any],
    *,
    envelope: dict[str, Any],
    turn_index: int,
    config: AgentWorkerRunnerConfig,
) -> dict[str, Any] | None:
    """Plan an automatic retry when a final response missed its output contract.

    Strict worker kinds (passive_recon, web_surface, evidence_judge, skill
    distiller/reviewer) mark a final response ``deferred`` with category
    ``structured_output_invalid`` when a required field such as
    ``asset_discoveries`` is absent. That condition is model-recoverable: the
    missing field is known, so instead of dropping into the human repair queue
    the Worker re-queues the task as ``ready`` and the next claim receives a
    corrective instruction. Only repeated failures (MAX_CONTRACT_AUTO_RETRIES)
    or the total turn budget escalate to a human gate.
    """

    failure_attribution = normalized.get("failure_attribution") or {}
    blockers_now = tuple(_strings(failure_attribution.get("blockers")))
    if (
        str(failure_attribution.get("category") or "") == "no_progress"
        and str(normalized.get("status") or "") == "completed"
        and not blockers_now
        and not normalized.get("repair_actions")
    ):
        return None
    unread_citations = tuple(
        blocker for blocker in blockers_now if blocker.startswith(_UNREAD_CITATION_BLOCKER)
    )
    # An unread citation is model-recoverable whatever category the model wrote:
    # the record exists and still hashes, only the read is missing, so opening it
    # and re-issuing the judgement is exactly the next turn's work.  Before this
    # the correction was planned and then dropped whenever the model had named a
    # category of its own, so an acceptance that cited evidence it never opened
    # stayed downgraded for the rest of the run and was never re-asked.
    if (
        str(failure_attribution.get("category") or "") not in _MODEL_RECOVERABLE_FAILURE_CATEGORIES
        and not unread_citations
    ):
        return None
    previous_attempts = safe_int(task_metadata.get("contract_failure_count"), default=0)
    total_turns_consumed = safe_int(task_metadata.get("total_turns_consumed"), default=0) + max(1, turn_index)
    # Coverage-fanout validators are single-channel accelerators: one bounded
    # retry is enough to emit a verdict from the already-collected probe, and a
    # larger retry budget turns them into the token/re-lease sink that starves
    # sibling validators.  General workers keep the platform-wide retry budget.
    is_coverage_fanout = _is_coverage_fanout_task(task_metadata)
    max_contract_retries = 1 if is_coverage_fanout else MAX_CONTRACT_AUTO_RETRIES
    coverage_channels = tuple(
        _strings(failure_attribution.get("unverdict_channels"))[:10]
    )
    # Decision 5 (2026-09-17): reflexion is not "one fixed retry".  The loop
    # keeps going while the model's next attempt fails *differently* -- that is
    # progress -- and stops as soon as the same failure comes back (repeating
    # the identical mistake is what burns tokens).  The numeric cap stays only
    # as a backstop against a runaway that keeps producing new-but-useless
    # shapes, so a progressing chain is allowed two extra rounds.
    signature = "|".join(
        sorted(
            (
                *blockers_now,
                *(f"uncovered:{channel}" for channel in coverage_channels),
            )
        )
    ) or str(
        failure_attribution.get("category") or ""
    )
    previous_signature = str(task_metadata.get("contract_failure_signature") or "")
    # Progress means "this attempt failed *differently* from the last one".  With
    # no recorded previous signature there is nothing to compare against, so the
    # platform does not claim progress -- it falls back to the plain cap.
    progress = bool(previous_signature) and signature != previous_signature
    if previous_attempts >= 1 and not progress:
        return None
    backstop = max_contract_retries + (2 if progress else 0)
    if previous_attempts >= backstop or total_turns_consumed >= config.max_total_turns_per_task:
        return None
    attempt = previous_attempts + 1
    blockers = blockers_now
    coverage_channel_list = ", ".join(coverage_channels)
    missing_hint = ", ".join(blockers) if blockers else str(
        failure_attribution.get("category") or "the required output contract"
    )
    channel_verdict_problems = tuple(
        str(item)
        for item in (failure_attribution.get("channel_verdict_problems") or ())
        if str(item).strip()
    )
    if channel_verdict_problems and "channel_verdict_minimum_effort_not_met" in blockers:
        required_channels = tuple(
            row
            for row in (failure_attribution.get("required_channel_verdicts") or ())
            if isinstance(row, dict)
        )
        required_channel_hint = ""
        if required_channels:
            required_channel_hint = (
                " Every handed-off channel needs its own row using the exact channel_id: "
                + "; ".join(
                    f"{row.get('channel_id') or row.get('finding_id')} "
                    f"[{row.get('category') or 'unclassified'}]"
                    for row in required_channels[:16]
                )
                + "."
            )
        missing_hint = (
            "channel_verdict_minimum_effort_not_met -- "
            + "; ".join(channel_verdict_problems[:12])
            + ". For refuted rows add target-bound evidence_ref and attempted_alternatives; "
            "for unresolved/needs_evidence rows add concrete repair_actions."
            + required_channel_hint
        )
    stage1_priority_instruction = ""
    if "stage1_prioritisation_missing" in blockers:
        stage1_priority_instruction = (
            "call stage1_prioritisation now with "
            '{"reason":"why this prioritisation turn is useful","items":['
            '{"unit":"asset id or URL","priority":"high|medium|low","reason":"why",'
            '"evidence_refs":["recorded evidence id"],'
            '"validation":{"tools":["tool id"],"gate":"safe_validation","rationale":"how"}}]}. '
            "Use top-level items and reason; do not use units/why/evidence_ids/how_to_validate."
        )
        missing_hint = "stage1_prioritisation_missing -- " + stage1_priority_instruction
    # an unread citation is not a shape problem -- the model must open the
    # evidence before it can honestly judge it, so the correction says so.
    unread_ids = [
        blocker.split(_UNREAD_CITATION_BLOCKER, 1)[1]
        for blocker in blockers
        if blocker.startswith(_UNREAD_CITATION_BLOCKER)
    ]
    unread_list = ", ".join(unread_ids)
    # the class is a required field of a judgement row, so a row that omits it
    # is re-asked with the offending rows named instead of being silently un-promoted.
    classless_rows = [
        blocker.split("judge_row_without_class:", 1)[1]
        for blocker in blockers
        if blocker.startswith("judge_row_without_class:")
    ]
    classless_list = ", ".join(classless_rows)
    proof_identity_rows = tuple(
        row
        for row in (failure_attribution.get("proof_identity_problems") or ())
        if isinstance(row, dict) and row.get("ref")
    )
    proof_identity_list = "; ".join(
        f"{row.get('ref')}: missing {', '.join(str(item) for item in (row.get('missing') or ()))}"
        for row in proof_identity_rows[:8]
    )
    # an accepted row must name the shape it rests on; the class standard is
    # applied to that shape, so a row that omits it is re-asked *inside this run*
    # (the bounded contract-retry lane) instead of being downgraded silently and
    # discovered on the next run.
    shapeless_rows = [
        blocker.split("judge_row_without_shape:", 1)[1]
        for blocker in blockers
        if blocker.startswith("judge_row_without_shape:")
    ]
    shapeless_list = ", ".join(shapeless_rows)
    # an acceptance that arrived without its counter-hypothesis is re-asked by
    # name -- the model gets its own verdict back (previous_response_excerpt) and
    # one chance to answer the question.
    unreviewed_rows = [
        blocker.split("judge_row_without_self_review:", 1)[1]
        for blocker in blockers
        if blocker.startswith("judge_row_without_self_review:")
    ]
    unreviewed_list = ", ".join(unreviewed_rows)
    # a claim whose turn already reached for a lookup has to say what the
    # lookup did for it -- or say that it did not inform the conclusion.
    source_tools_used = [
        blocker.split("source_attribution_missing:", 1)[1]
        for blocker in blockers
        if blocker.startswith("source_attribution_missing:")
    ]
    source_tools_list = ", ".join(source_tools_used)
    # C58: the model repeated an identical call that had already returned, and got no
    # new evidence from it.  Decision 5's loop continues while the model fails
    # *differently*; this names the case where it did not change anything at all, so the
    # correction can tell it to change tool, parameters or hypothesis.
    repeated_tools = [
        blocker.split("repeated_call_without_new_evidence:", 1)[1]
        for blocker in blockers
        if blocker.startswith("repeated_call_without_new_evidence:")
    ]
    repeated_list = ", ".join(repeated_tools)
    l2_missing_channels = [
        item
        for item in (failure_attribution.get("missing_channels") or ())
        if isinstance(item, dict)
    ]
    l2_missing_labels = [
        str(
            item.get("finding_id")
            or item.get("category")
            or item.get("url")
            or item.get("channel_id")
            or "?"
        )
        for item in l2_missing_channels
    ]
    l2_missing_list = ", ".join(l2_missing_labels)
    count_contract_failures = [
        blocker
        for blocker in blockers
        if blocker == "judgement_counts_missing"
        or blocker.startswith("judgement_counts_missing:")
        or blocker.startswith("judgement_counts_invalid:")
        or blocker.startswith("judge_count_mismatch:")
    ]
    count_failure_list = ", ".join(count_contract_failures)
    previous_excerpt = _contract_previous_response_excerpt(normalized)
    command_primitive_missing = "command_primitive_refs_missing" in blockers
    command_primitive_correction = (
        "Your previous response omitted the top-level command_primitive_refs key. "
        "If a bounded proof confirmed a primitive, emit command_primitive_refs as "
        "objects with id, channel_ref, proof_lane_id, class, url, method, parameter, "
        "evidence_ref, and proof_type, and copy their evidence ids into evidence_ref_ids. "
        "If no primitive was confirmed, emit command_primitive_refs as an empty list and "
        "close every active channel with channel_verdicts: refuted rows need evidence_ref "
        "plus attempted_alternatives; unresolved rows need concrete repair_actions. "
        "Do not replace these top-level keys with l3_channel_coverage, repair_actions, or prose."
    )
    # A retry that needs NEW target-facing observations (missing channel
    # verdicts, evidence refs, coverage) must allow tool calls: repair-only
    # mode disables tools, so the model can never produce the missing proof
    # and the node closes unresolved. Pure shape/format failures can stay
    # repair-only (the model already has the observations).
    normalized_metadata = (
        normalized.get("metadata")
        if isinstance(normalized.get("metadata"), dict)
        else {}
    )
    recorded_evidence_ids = _strings(
        (
            *normalized.get("evidence_ref_ids", ()),
            *normalized.get("observation_evidence_ref_ids", ()),
            *normalized_metadata.get("evidence_ref_ids", ()),
            *normalized_metadata.get("observation_evidence_ref_ids", ()),
            *task_metadata.get("evidence_ref_ids", ()),
            *task_metadata.get("observation_evidence_ref_ids", ()),
        )
    )
    safe_validation_without_evidence = (
        str(envelope.get("worker_kind") or "") == "safe_validation"
        and not recorded_evidence_ids
    )
    needs_evidence = safe_validation_without_evidence or any(
        marker in missing_hint
        for marker in (
            "verdicts",
            "evidence",
            # answering "what else explains these bytes" may need another
            # look at the artifact, so the retry must not run repair-only.
            "self_review",
            "coverage",
            "candidate_without",
            "refs_missing",
            "missing_refs",
            "work_order",
            "channel",
            "stage1_prioritisation",
            # deciding *which* shape carries a verdict can require reading the
            # artifact again, so that retry must not run repair-only.  The marker has
            # to name the evidence-shape gap: a bare "shape" also matched
            # ``json_object_shape_invalid``, which is a pure format failure -- giving
            # it tool access spends budget on a retry the model could answer from what
            # it already has (found by the full-suite sweep 2026-09-18).
            "without_shape",
            "shape_unrecognized",
            "evidence_shape",
        )
    )
    return {
        "retry": True,
        "attempt": attempt,
        "total_turns_consumed": total_turns_consumed,
        "missing_contract_hint": missing_hint,
        "previous_response_excerpt": previous_excerpt,
        "correction": (
            (
                "Your previous response left these registered channels without an exact verdict: "
                f"{coverage_channel_list}. Copy each channel_id verbatim into "
                "evidence_judgements[].channel_id (or channel_verdicts[].channel_id); do not use "
                "finding_id, a category suffix, or a candidate label as the channel identity. "
                "Bind every accepted verdict to an exact evidence_ref and keep self_review."
            )
            if coverage_channels
            else (
                (
                    "Your previous proof rows omitted required identity fields: "
                    f"{proof_identity_list}. Re-emit each proof as an object with the exact keys "
                    "id, channel_ref, class, endpoint or url, method, parameter, and evidence_ref. "
                    "Copy the channel/endpoint/method/parameter from the work order or L3 candidate, "
                    "and copy evidence_ref from this task's recorded evidence. String-only refs or rows "
                    "with only id/target/evidence are not valid."
                )
                if proof_identity_rows
                else (
            (
                "Your previous L2 response left these handed-off channels without a work order: "
                f"{l2_missing_list}. Emit one work_orders row for each missing channel, set "
                "channel_finding_id to the exact finding_id shown here, and copy each row id into "
                "work_order_refs. Also declare source_usage for every lookup that informed the "
                "strategy (or no_source_reason when it did not). Do not invent a new channel id."
            )
            if "host_l2_channels_uncovered" in blockers
            else (
                "Your previous judgement_counts did not match the judgement rows: "
                f"{count_failure_list}. Recount evidence_judgements (and channel_verdicts for "
                "the Host judge) in this response and emit every required count: accepted, "
                "needs_evidence, rejected, downgraded, refuted, inconclusive, other, total. "
                "Do not change a verdict merely to make a prose summary agree; change the "
                "structured count or the rows so they state the same result."
            )
            if count_contract_failures
            else (
                "This turn repeated calls that had already run and returned nothing new: "
                f"{repeated_list}. Change the tool, the parameters, or the hypothesis -- or "
                "state what you concluded and stop. An identical call repeated again is "
                "suppressed."
            )
            if repeated_tools
            else (
            (
                "This claim already reached for sources: "
                f"{source_tools_list}. Declare `source_usage` per claim -- which conclusion leaned on "
                "which lookup, with the query and the outcome you took from it -- or say in "
                "`no_source_reason` that the lookup did not inform the conclusion. A claim with no "
                "sources is fine; saying nothing after a lookup is not."
            )
            if source_tools_used
            else (
                "Your previous judgement cited evidence you never opened in this task: "
                f"{unread_list}. Call resource_read on each of those evidence ids "
                "(or on the tool-result-envelope / artifact URI that carries them) first, then "
                "re-issue the judgement. Cite only evidence you actually opened; a claim about "
                "unread bytes is downgraded to needs_evidence."
            )
            if unread_ids
            else (
                "Your previous judgement confirmed these rows without naming the evidence shape "
                f"they rest on: {shapeless_list}. Add `evidence_shape` to each of them -- one of "
                "readback / differential / callback / cross_identity / browser_execution / "
                "state_change_readback / credential_accepted / unauthenticated_reachable / "
                "version_association / other:<name it> -- or change the verdict to needs_evidence "
                "and say what evidence would settle it. A confirmation that does not state a shape "
                "is recorded as needs_evidence (the class standard is applied to the shape). "
                "Do not re-judge rows that already name one."
            )
            if shapeless_rows
            else (
                "Your previous verdict accepted these rows without answering the counter-hypothesis "
                f"question: {unreviewed_list}. For each one, name what else could explain exactly the same "
                "evidence and say whether you ruled it out (self_review.ruled_out). If you cannot rule the "
                "alternative out, say so and give the observation that would settle it -- that row becomes "
                "needs_evidence instead of an acceptance."
            )
            if unreviewed_rows
            else (
                "Your previous judgement rows named these channels without a class: "
                f"{classless_list}. Add the vulnerability class you judged to each row "
                "(the contract accepts class / category / vulnerability_class) and re-issue the "
                "judgement; a row whose class is missing cannot become a finding. Do not re-judge "
                "rows that are already complete."
            )
            if classless_rows
            else (
                "Your previous response used these lookup tools but attributed no conclusion to "
                f"them: {source_tools_list}. For each conclusion they informed, name the tool and "
                "the evidence id you actually opened (for example `source_tools` / "
                "`evidence_refs` on the row); if a lookup did not change your conclusion, say so "
                "on the row instead of leaving it silent. Do not re-issue conclusions that already "
                "carry their sources."
            )
            if source_tools_used
            else (
                command_primitive_correction
                if command_primitive_missing
                else (
                    f"Your previous response was rejected: {missing_hint}. Re-read "
                    "node_output_contract.accepted_shapes in this prompt and emit exactly those keys; "
                    "do not restate the summary instead of the contract."
                )
            )
            )
            )
            )
            )
        + (f" Also {stage1_priority_instruction} " if stage1_priority_instruction else "")
        + _judge_content_field_hints(blockers),
        "refresh_context": attempt >= 2,
        "repair_only": not needs_evidence,
        # Decision 5: the next attempt compares its failure against this one, so
        # "did the model make progress?" is answerable without a second store.
        "contract_failure_signature": signature,
        "summary": _localized(
            envelope,
            (
                f"输出契约校验未通过（缺少 {missing_hint}），Agent 将自动重试"
                f"（第 {attempt}/{backstop} 次{'，本轮失败形状与上次不同＝有进展' if progress and previous_attempts else ''}），"
                "任务保持可认领，无需人工介入。"
            ),
            (
                f"Structured output contract check failed (missing {missing_hint}); the Agent retries "
                f"automatically (attempt {attempt}/{backstop}"
                f"{'; the failure shape changed, so this is progress' if progress and previous_attempts else ''}"
                ") and the task stays "
                "claimable without operator intervention."
            ),
        ),
        "next_action": _localized(
            envelope,
            (
                f"下一段执行将携带契约纠正指令自动重试；**同样的失败重复出现**（无进展）"
                f"或达到兜底上限 {backstop} 次 / 总轮次预算后才转人工。"
            ),
            (
                "The next claim retries with a contract-correction instruction; escalation happens when "
                "the **same failure repeats** (no progress) or the backstop of "
                f"{backstop} attempts / the total turn budget is reached."
            ),
        ),
    }
















































































def _latest_engagement_event_cursor(client: JsonHttpClient, engagement_id: str) -> str:
    try:
        payload = client.get_json(f"/engagements/{quote(engagement_id, safe='')}/events?limit=300")
    except Exception:  # noqa: BLE001 - event cursor is best-effort for steering.
        return ""
    return str(payload.get("next_cursor") or "")


def _engagement_has_event(
    client: JsonHttpClient,
    engagement_id: str,
    event_type: str,
) -> bool:
    """Read a durable event fact without confusing it with this claim's tools."""

    try:
        payload = client.get_json(
            f"/engagements/{quote(engagement_id, safe='')}/events?limit=500"
        )
    except Exception:  # noqa: BLE001 - a failed read cannot prove the fact.
        return False
    return any(
        isinstance(event, dict) and str(event.get("event_type") or "") == event_type
        for event in payload.get("events") or ()
    )


def _poll_operator_steering_messages(
    client: JsonHttpClient,
    *,
    engagement_id: str,
    conversation_id: str,
    after_event_id: str,
) -> tuple[list[dict[str, Any]], str, bool]:
    if not after_event_id:
        return [], "", False
    path = (
        f"/engagements/{quote(engagement_id, safe='')}/events"
        f"?after_event_id={quote(after_event_id, safe='')}&limit=200"
    )
    try:
        payload = client.get_json(path)
    except Exception:
        return [], after_event_id, False
    messages: list[dict[str, Any]] = []
    latest_session_control = ""
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        event_type = str(event.get("event_type") or "")
        if event_type in {"agent_runtime.session_paused", "agent_runtime.session_continued"}:
            # Session-level pause/continue applies to every task in the
            # session, including child/conversation-scoped workers.  Filtering
            # by the worker's own conversation_id would hide the pause from
            # sub-agents and keep them running after the operator paused.
            latest_session_control = event_type
            continue
        if conversation_id and str(event.get("conversation_id") or "") not in {"", conversation_id}:
            continue
        if event_type != "operator.message":
            continue
        raw_payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        message = str(raw_payload.get("message") or "").strip()
        if not message:
            continue
        messages.append(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "control": "operator_steering_message",
                        "event_id": event.get("event_id"),
                        "message": message,
                        "instruction": "Treat this as the operator's newest explicit direction for the next safe tool-loop action.",
                    },
                    ensure_ascii=False,
                ),
            }
        )
    return (
        messages,
        str(payload.get("next_cursor") or after_event_id),
        latest_session_control == "agent_runtime.session_paused",
    )


















































# Trailing assistant/tool messages kept whole while compacting; older turns
# collapse into one bounded summary message (G2/G20).
