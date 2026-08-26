from __future__ import annotations

import json
import os
import re
import socket
import traceback
import threading
import time
import hashlib
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlparse

from agent.core.common import dedupe_strings, safe_int
from agent.core.config import apply_runtime_environment, load_app_config
from agent.core.models import Decision, LLMConfig, Scope, ToolOutput
from agent.core.prompt_slimming import compact_finding_for_prompt
from agent.core.prompt_guard import INSTRUCTION_HIERARCHY, guard_tool_message
from agent.core.redaction import redact_secrets
from agent.core.run_state import ToolObservation
from agent.core.tool_call import (
    normalize_dynamic_tool_call_arguments,
    tool_call_arguments,
    tool_call_function_name,
)
from agent.core.tool_registry import LEGACY_TOOL_ID_ALIASES, ToolRegistry
from agent.llm.base import LLMProvider, LLMResult, LLMStreamChunk, llm_result_from_stream_chunks, usage_from_result
from agent.llm.factory import build_provider
from agent.llm.fallback import FallbackLLMProvider, LLMRoute, llm_route_metadata
from agent.llm.recorded import RecordedReplayProvider
from agent.integrations.mcp import (
    BOOTSTRAP_TOOL_IDS,
    NATIVE_KNOWLEDGE_TOOL_IDS,
    call_registered_tool,
    mcp_tools_to_deepseek_tools,
    native_tool_runtime_model_tools,
)
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore
from netsec_v2_contracts import ToolResourceReadResponse

from .agent_graph import AgentGraphSnapshot, render_graph_text
from .external_policy import load_tool_policy
from .agent_interrupts import agent_task_interrupt_requested, clear_agent_task_interrupt
from .context_planner import _required_tool_ids
from .degradation import degradation_strategy_for
from .provider_capabilities import probe_provider_capabilities
from .route_health import RouteHealthRegistry
from .worker_pool_runner import UrlLibJsonHttpClient


class JsonHttpClient(Protocol):
    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        ...

    def get_json(self, path: str) -> dict[str, Any]:
        ...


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
WEB_TRAFFIC_TOOL_IDS = frozenset({"http_replay", "http_intruder", "http_replay_workflow"})
BROWSER_SESSION_TOOL_IDS = frozenset(
    {
        "browser_session_create",
        "browser_session_observe",
        "browser_session_mark_solved",
        "browser_session_list",
    }
)
POC_TOOL_IDS = frozenset(
    {
        "poc_contract_create",
        "poc_contract_verify",
        "poc_contract_list",
    }
)
CVE_TOOL_IDS = frozenset({"cve_lookup"})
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

@dataclass
class _TaskExecutionTrace:
    stage: str = "task_claimed"
    execution_id: str = ""
    turn_index: int = 0
    provider: str = ""
    model: str = ""
    route: str = ""


class _AgentWorkerStreamInterrupted(Exception):
    """Model streaming was aborted by daemon shutdown or operator pause."""

    def __init__(self, *, pause: bool = False, reason: str = "") -> None:
        self.pause = pause
        self.reason = reason or ("operator_pause" if pause else "worker_stop")
        super().__init__(f"Agent worker model stream interrupted ({self.reason})")


def _task_wall_clock_exceeded(*, config: AgentWorkerRunnerConfig, claim_started_at: float) -> bool:
    return time.monotonic() - claim_started_at > config.max_task_wall_clock_seconds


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
    if not budget:
        return config
    max_turns = safe_int(budget.get("max_turns"), default=0)
    max_total_turns = safe_int(budget.get("max_total_turns"), default=0)
    max_tokens = safe_int(budget.get("max_tokens"), default=0)
    max_wall_clock = _safe_float(budget.get("max_wall_clock_seconds"), default=0.0)
    max_tool_wall_clock = _safe_float(budget.get("max_tool_wall_clock_seconds"), default=0.0)
    ttl_seconds = safe_int(budget.get("ttl_seconds"), default=0)
    if not any((max_turns, max_total_turns, max_tokens, max_wall_clock, max_tool_wall_clock, ttl_seconds)):
        return config
    effective_wall_clock = config.max_task_wall_clock_seconds
    if max_wall_clock > 0:
        effective_wall_clock = min(effective_wall_clock, max_wall_clock)
    if ttl_seconds > 0:
        effective_wall_clock = min(effective_wall_clock, ttl_seconds)
    return replace(
        config,
        max_turns_per_task=(
            min(config.max_turns_per_task, max_turns) if max_turns > 0 else config.max_turns_per_task
        ),
        max_total_turns_per_task=(
            min(config.max_total_turns_per_task, max_total_turns)
            if max_total_turns > 0
            else config.max_total_turns_per_task
        ),
        max_task_wall_clock_seconds=effective_wall_clock,
        max_tool_wall_clock_seconds=(
            min(config.max_tool_wall_clock_seconds, max_tool_wall_clock)
            if max_tool_wall_clock > 0
            else config.max_tool_wall_clock_seconds
        ),
        ttl_seconds=(
            min(config.ttl_seconds, ttl_seconds) if ttl_seconds > 0 else config.ttl_seconds
        ),
    )


def _run_agent_budget_blocker(task: dict[str, Any], provider_meta: dict[str, Any]) -> str:
    """Return a blocker when the persistent run agent exceeded its run budget.

    The provider ``per_run_token_budget`` is per-claim only; a Host run is a
    sequence of claims, so without run-level accounting a run can burn many
    claims' worth of tokens uncontrolled.  Run budget defaults to 3x the
    per-claim budget (Strix-style budget_pause), applied only to the
    host_stage_run_agent task whose metadata persists across claims.
    """
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    if not metadata.get("host_stage_run_agent"):
        return ""
    per_claim = safe_int(provider_meta.get("per_run_token_budget"), default=0)
    if per_claim <= 0:
        return ""
    used = safe_int(metadata.get("run_cumulative_llm_tokens"), default=0)
    if used >= per_claim * 3:
        return "run_token_budget_exhausted"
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
    model_secret_path: str = "runtime/secrets/model-provider.env"
    max_tasks: int = 1
    max_turns_per_task: int = 16
    # Total turns a single task may consume across automatic continuation
    # leases.  Reaching the per-claim cap re-queues the task (status "ready")
    # so the Worker keeps executing with accumulated observations; this budget
    # is the real anti-runaway guard and replaces any fixed continuation count.
    max_total_turns_per_task: int = 120
    ttl_seconds: int = 1800
    interval_seconds: float = 0.0
    execute_tools: bool = False
    dry_run_llm: bool = True
    allow_model_dry_run_fallback: bool = True
    recorded_llm_path: str = ""
    recorded_llm_strict: bool = True
    dynamic_bootstrap_tools: bool = True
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
    max_task_wall_clock_seconds: float = 1500.0
    # Hard ceiling for cumulative tool execution time inside one claim.  When
    # exceeded the worker cancels live background jobs and releases the task
    # (G18) so leaked listeners/helpers cannot run past the Agent budget.
    max_tool_wall_clock_seconds: float = 900.0
    max_context_assembly_retries: int = 0
    reason: str = "external agent worker run"


MAX_CONTRACT_AUTO_RETRIES = 3
MAX_ARTIFACT_READS = 3
MAX_RESOURCE_READS_PER_TASK = 15
ROUTE_HEALTH_REGISTRY = RouteHealthRegistry()

# Tool calls that are safe to run concurrently inside one model turn: they are
# read-only, never consume human gates, never mutate target state and never
# write findings.  Parallel execution preserves order and event semantics.
_PARALLEL_SAFE_TOOL_IDS = frozenset(
    {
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
    }
)
_PARALLEL_TOOL_MAX_WORKERS = 3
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
# No dedicated evaluator worker kind exists in the runtime today.  The
# EvalReport (G60-G62) is recorded from task metadata by the control plane
# (agent_runtime.eval_report_recorded) and must NOT be force-required from
# stage-1 workers: those kinds already have their own output contracts
# (safe_validation -> validation_results, attack_correlator -> attack_paths,
# evidence_judge -> evidence_judgements, skill_distiller -> skill_draft).
# Requiring eval_report here overrode every one of those contracts and made
# the workers defer forever.
_EVAL_REPORT_WORKER_KINDS = frozenset()
MAX_EVAL_ROUNDS = 2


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
                if result.status in {"completed", "deferred", "waiting_user", "waiting_agent"}:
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

    retries = 0
    while True:
        try:
            return _run_claimed_task(
                client,
                config,
                runner_id=runner_id,
                task=task,
                stop_requested=stop_requested,
            )
        except AgentWorkerExecutionError as exc:
            if (
                exc.stage != "context_assembly"
                or not exc.retryable
                or retries >= config.max_context_assembly_retries
            ):
                exc.context_retry_count = retries
                raise
            retries += 1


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


def _parallel_tool_batch_eligible(raw_calls: tuple[dict[str, Any], ...]) -> bool:
    """A batch is parallelizable when every call is a read-only safe tool."""

    if len(raw_calls) < 2:
        return False
    return all(
        str(tool_call_function_name(call) or "").strip() in _PARALLEL_SAFE_TOOL_IDS
        for call in raw_calls
        if isinstance(call, dict)
    )


def _run_claimed_task_impl(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    runner_id: str,
    task: dict[str, Any],
    trace: _TaskExecutionTrace,
    stop_requested: Any = lambda: False,
) -> AgentWorkerTaskSummary:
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
    direct_tool_names = _direct_tool_names(envelope=envelope, registry=runtime.registry, cap=64)
    test_identity_summaries = runtime.fetch_test_identity_summaries()
    channel_journal_summary = _fetch_channel_journal_summary(client, config.engagement_id)
    messages = _initial_messages(
        envelope=envelope,
        task=task,
        direct_tool_names=direct_tool_names,
        test_identities=test_identity_summaries,
        channel_journal_summary=channel_journal_summary,
    )
    if _agent_inbox_messages_from_task(task):
        _clear_agent_inbox(client, config, task_path=task_path, task=task)
    tools = native_tool_runtime_model_tools(include_knowledge=True)
    if config.dynamic_bootstrap_tools:
        tools.extend(_direct_model_tools(envelope=envelope, registry=runtime.registry, cap=64))
    # Strict providers reject duplicate function names. Built-in harness tools
    # must win over any catalog/registry row that shadows them, and every name
    # must appear exactly once in the payload sent to the model.
    seen_tool_names: set[str] = set()
    deduped_tools: list[dict[str, Any]] = []
    for tool in tools:
        tool_name = str((tool.get("function") or {}).get("name") or "").strip()
        if not tool_name or tool_name in seen_tool_names:
            continue
        seen_tool_names.add(tool_name)
        deduped_tools.append(tool)
    tools = deduped_tools
    blocked_prefixes = _node_blocked_tool_prefixes(task)
    if blocked_prefixes:
        tools = [
            tool
            for tool in tools
            if not any(
                str((tool.get("function") or {}).get("name") or "").startswith(prefix)
                for prefix in blocked_prefixes
            )
        ]
    first_llm_turn = 1
    tool_schema_hash = _tool_schema_fingerprint(tools)
    recorded_schema_hash = str((task.get("metadata") or {}).get("tool_schema_hash") or "")
    if recorded_schema_hash and recorded_schema_hash != tool_schema_hash:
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
            next_action="Continue with the refreshed tool schemas; re-check tool_detail for changed tools.",
            update_task=True,
            release_lease=False,
            metadata={
                "tool_schema_hash": tool_schema_hash,
                "tool_catalog_refreshed": True,
                "recorded_tool_schema_hash": recorded_schema_hash,
            },
        )
        first_llm_turn += 1
    total_tool_calls = 0
    total_tool_seconds = 0.0
    total_envelopes = 0
    total_llm_tokens = 0
    turns_since_progress = 0
    last_stall_nudge_turn = 0
    consecutive_failed_turns = 0
    last_replan_turn = 0
    last_degradation_turn = 0
    degradation: dict[str, Any] | None = None
    claimed_tool_ids: set[str] = set()
    route_meta: dict[str, Any] | None = None
    final_status = "deferred"
    final_summary = ""
    final_next_action = ""
    final_blocker = ""
    last_turn_index = 0
    failed_call_attempts: dict[str, int] = {}
    pending_reflection: dict[str, Any] | None = None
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
    claim_host_node = str(task_metadata.get("host_stage_node") or "")
    if claim_host_node:
        per_claim_turn_cap = _host_stage_turn_cap(claim_host_node, per_claim_turn_cap)
    repair_turns = 0
    if repair_only_claim:
        if bool(task_metadata.get("contract_repair_allow_tools")):
            messages.append(
                {
                    "role": "user",
                    "content": (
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
        if run_budget_blocker:
            final_status = "blocked"
            final_summary = _localized(
                envelope,
                f"Host run 已耗尽 run 级 token 预算（{safe_int((task.get('metadata') or {}).get('run_cumulative_llm_tokens'), default=0)} tokens），已暂停等待操作员审核。",
                f"Host run exhausted its run-level token budget "
                f"({safe_int((task.get('metadata') or {}).get('run_cumulative_llm_tokens'), default=0)} tokens); paused for operator review.",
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
                    "category": "token_budget_exhausted",
                    "blockers": (run_budget_blocker,),
                },
                repair_actions=("raise_run_token_budget_or_finalize_report",),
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
            messages.extend(steering_messages)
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
            final_status = "failed" if _subagent_budget_explicit(task) else "deferred"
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
        max_output_tokens = safe_int(provider_meta.get("max_output_tokens"), default=0)
        context_compacted = False
        messages, estimated_request_tokens, context_compacted = _compact_message_history_for_budget(
            messages,
            tools,
            used_tokens=total_llm_tokens,
            budget_tokens=token_budget,
            max_output_tokens=max_output_tokens,
        )
        if messages is None:
            final_status = "failed" if _subagent_budget_explicit(task) else "deferred"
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
                failure_attribution={
                    "category": "token_budget_exhausted",
                    "blockers": (final_blocker,),
                },
                repair_actions=("narrow_context_or_raise_token_budget",),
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
            interrupt_blocker = (
                "operator_pause"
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
                    "stream interrupted by operator pause"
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
                    "模型调用已被用户中断，Agent 已在安全边界暂停。"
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
                    "The model call was interrupted by the operator; the Agent paused at a safe boundary."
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
                    "在会话中继续或调整指令后重试。"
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
                    "Continue in the conversation or adjust steering and retry."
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
                        "operator_pause"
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
            retryable_model_error = bool(model_failure["retryable"])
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
            retry_next_action = _localized(
                envelope,
                "LLM 调用暂时失败（超时或网络异常），任务已回到可认领队列，等待随后自动重试。",
                "The LLM call failed transiently (timeout or network error); the task is back in the claimable queue and retries automatically.",
            )
            if model_failure["category"] == "tool_schema_invalid":
                provider_repair = (
                    "The tool JSON Schema sent to the provider is invalid "
                    "(duplicate required/enum); the task is requeued and retries "
                    "automatically after the tool registry is repaired."
                )
                retry_next_action = (
                    "The tool schema was invalid; the task is back in the "
                    "claimable queue and will retry after the registry fix."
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
                llm_message={
                    "role": "assistant",
                    "content": f"{provider_failure} {type(exc).__name__}: {safe_error}",
                },
                status="ready" if retryable_model_error else "failed",
                summary=provider_failure,
                next_action=retry_next_action if retryable_model_error else provider_repair,
                failure_attribution={
                    "category": model_failure["category"],
                    "error_type": type(exc).__name__,
                    "error": safe_error[:800],
                    "failure_stage": "model_call",
                    "retryable": retryable_model_error,
                    # A transient model failure requeues the task as ready;
                    # the claim boundary rejects tasks carrying blockers, so
                    # the audit category stays but the task must stay clear.
                    "blockers": () if retryable_model_error else (model_failure["blocker"],),
                },
                repair_actions=model_failure["repair_actions"],
                update_task=True,
                release_lease=True,
                metadata={
                    "provider": provider_meta,
                    "runner_id": runner_id,
                    "model_call_auto_retry": retryable_model_error,
                    "model_call_duration_ms": duration_ms,
                },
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
            summary=_localized(
                envelope,
                f"第 {turn_index} 轮模型调用完成，返回 {len(tool_calls)} 个工具请求。",
                f"Model call for turn {turn_index} completed with {len(tool_calls)} tool request(s).",
            ),
        )
        total_llm_tokens += _usage_total_tokens(usage)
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
                status="failed" if _subagent_budget_explicit(task) else "deferred",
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
            final_status = "failed" if _subagent_budget_explicit(task) else "deferred"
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
            messages.extend(steering_messages)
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

        if not tool_calls:
            parsed = _parse_final_model_content(message)
            normalized = _normalize_final_agent_response(
                parsed,
                message=message,
                envelope=envelope,
                task=task,
            )
            normalized = _enforce_fingerprint_cve_step(
                normalized,
                parsed=parsed,
                claimed_tool_ids=claimed_tool_ids,
                worker_kind=str(task.get("worker_kind") or ""),
                envelope=envelope,
            )
            task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            # Strix/LangGraph 对齐：模型不允许以 deferred 收尾。需要人工 →
            # blocked（interrupt 语义）；否则给结论推进（completed unresolved）
            # 或失败（failed）；系统结构性 defer（契约纠正）仍由 harness 控制。
            normalized = _normalize_model_deferred_status(
                normalized,
                envelope=envelope,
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
                        **normalized["failure_attribution"],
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
                        "contract_retry_summary": contract_retry["missing_contract_hint"],
                        "total_turns_consumed": contract_retry["total_turns_consumed"],
                        "contract_context_refresh_requested": bool(contract_retry.get("refresh_context")),
                        "contract_repair_only": bool(contract_retry.get("repair_only", True)),
                        "contract_repair_allow_tools": not bool(contract_retry.get("repair_only", True)),
                        **({"reflection_outcome": reflection_outcome} if reflection_outcome else {}),
                    },
                )
                break
            final_status = normalized["status"]
            final_summary = normalized["summary"]
            final_next_action = normalized["next_action"]
            final_blocker = normalized["blocker"]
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
                failure_attribution=normalized["failure_attribution"],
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
            final_status = "failed" if _subagent_budget_explicit(task) else "deferred"
            final_summary = _localized(
                envelope,
                "模型返回的工具批次超过了该角色的单任务工具调用预算。",
                "The model returned a tool batch that exceeded the role's remaining per-task tool-call budget.",
            )
            final_next_action = _localized(
                envelope,
                "将下一步缩小为预算内的最少工具调用，或明确提高工具预算。",
                "Retry with a narrower next action or explicitly raise the role's tool-call budget.",
            )
            final_blocker = "tool_call_budget_exceeded"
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
                failure_attribution={
                    "category": "tool_budget_exhausted",
                    "blockers": (final_blocker,),
                },
                repair_actions=("narrow_tool_batch_or_raise_tool_budget",),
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
                },
            )
            break

        if repair_only_claim and not bool(task_metadata.get("contract_repair_allow_tools")) and tool_calls:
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
                next_action="Emit the complete final JSON contract without tool calls.",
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
        trace.stage = "tool_execution"
        prepared_calls: list[dict[str, Any]] = []
        for raw_call in tool_calls:
            call_id = str(raw_call.get("id") or raw_call.get("call_id") or "")
            try:
                wrapper_tool_id = tool_call_function_name(raw_call).strip() or "invalid_tool_call"
                wrapper_arguments = tool_call_arguments(raw_call)
                requested_tool_id, effective_arguments = _effective_tool_call(wrapper_tool_id, wrapper_arguments)
            except Exception:
                requested_tool_id = str((raw_call.get("function") or {}).get("name") or "invalid_tool_call")
                effective_arguments = {}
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
                },
            )
        batch_started = time.perf_counter()
        batch_outcomes = runtime.execute_model_tool_calls_batch(
            tuple((item["raw_call"], item["suppress_reason"]) for item in prepared_calls)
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
            tool_records.append(call_record)
            if envelope_payload:
                envelopes.append(envelope_payload)
            tool_messages.append(tool_message)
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
            llm_message=message,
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
                    "content": (
                        f"System degradation directive ({degradation['strategy']}): "
                        f"{degradation['reason']}"
                    ),
                }
            )
        messages.append(message)
        messages.extend(guard_tool_message(item) for item in tool_messages)
        if failed_batch_calls:
            pending_reflection = {
                "trigger_turn_index": turn_index,
                "failed_calls": failed_batch_calls,
            }
            messages.append(_reflection_directive_message(envelope, failed_batch_calls))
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
        within_total_budget = total_turns_consumed < config.max_total_turns_per_task
        if within_total_budget and bounded_stage1 and not already_forced_final:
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
                and auto_continue_count >= 2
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
            final_status = "failed" if _subagent_budget_explicit(task) else "deferred"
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
                    "持久化的单次批准未能被消费，系统已记录新的 Human Gate。",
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


class _TaskToolRuntime:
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
        self._shared_lock = threading.RLock()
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

    def execute_model_tool_call(
        self,
        raw_call: dict[str, Any],
        *,
        suppress_reason: str = "",
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        call_id = str(raw_call.get("id") or raw_call.get("call_id") or "")
        try:
            tool_id = tool_call_function_name(raw_call)
            arguments = tool_call_arguments(raw_call)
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
                    result = self._call_tool_runtime(tool_id, arguments)
                    if read_uri:
                        with self._shared_lock:
                            self._artifact_read_counts[read_uri] = self._artifact_read_counts.get(read_uri, 0) + 1
                            self._resource_reads_used += 1
        output = result.output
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
            **({"action_request_id": str(action_request.get("action_request_id") or "")} if action_request else {}),
        }
        tool_message = {
            "role": "tool",
            "tool_call_id": call_id,
            "name": tool_id,
            "content": json.dumps(
                {
                    "tool_id": tool_id,
                    "status": output.status,
                    # Bound the per-turn new content tightly: every new token
                    # is a cache miss, and long summaries dominated the misses.
                    "summary": _bounded_text(str(output.summary or ""), 1200),
                    "envelope_id": envelope.envelope_id,
                    "information_source": envelope.information_source,
                    "observation_evidence_refs": [
                        ref.evidence_id for ref in envelope.evidence_refs[:6]
                    ],
                    "resource_hints": [
                        hint.model_dump(mode="json") if hasattr(hint, "model_dump") else hint
                        for hint in envelope.resource_hints[:2]
                    ],
                    "key_facts": [
                        fact.model_dump(mode="json") if hasattr(fact, "model_dump") else fact
                        for fact in envelope.key_facts[:5]
                    ],
                    "parsed_findings_preview": [
                        finding.model_dump(mode="json") if hasattr(finding, "model_dump") else finding
                        for finding in envelope.parsed_findings_preview[:4]
                    ],
                    "failure_class": envelope.failure_class,
                    "warnings": list(envelope.warnings)[:3],
                },
                ensure_ascii=False,
                default=str,
            ),
        }
        return call_record, envelope_payload, tool_message

    def execute_model_tool_calls_batch(
        self,
        calls: tuple[tuple[dict[str, Any], str], ...],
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
                    outcomes.append(self.execute_model_tool_call(raw, suppress_reason=suppress))
                except Exception as exc:  # noqa: BLE001 - preserved per call
                    outcomes.append(exc)
            return tuple(outcomes)
        outcomes = [None] * len(calls)
        with ThreadPoolExecutor(
            max_workers=_PARALLEL_TOOL_MAX_WORKERS,
            thread_name_prefix="netsec-tool-parallel",
        ) as pool:
            futures = [
                pool.submit(self.execute_model_tool_call, raw, suppress_reason=suppress)
                for raw, suppress in calls
            ]
            for index, future in enumerate(futures):
                try:
                    outcomes[index] = future.result()
                except Exception as exc:  # noqa: BLE001 - preserved per call
                    outcomes[index] = exc
        return tuple(outcomes)  # type: ignore[return-value]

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

    def _call_tool_runtime(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        if tool_id in AGENT_GRAPH_TOOL_IDS:
            return self._call_agent_graph_tool(tool_id, arguments)
        if tool_id in INTERACTION_TOOL_IDS:
            return self._call_interaction_tool(tool_id, arguments)
        if tool_id in ATTACK_CHAIN_TOOL_IDS:
            return self._call_attack_chain_tool(tool_id, arguments)
        if tool_id in WEB_TRAFFIC_TOOL_IDS:
            return self._call_web_traffic_tool(tool_id, arguments)
        if tool_id in BROWSER_SESSION_TOOL_IDS:
            return self._call_browser_session_tool(tool_id, arguments)
        if tool_id in POC_TOOL_IDS:
            return self._call_poc_tool(tool_id, arguments)
        if tool_id in CVE_TOOL_IDS:
            return self._call_cve_lookup(arguments)
        if tool_id in GOVERNANCE_TOOL_IDS:
            return self._call_governance_tool(tool_id, arguments)
        if tool_id in SPA_SNAPSHOT_TOOL_IDS:
            return self._call_spa_snapshot_tool(tool_id, arguments)
        if tool_id in ZAP_TOOL_IDS:
            return self._call_zap_tool(tool_id, arguments)
        if tool_id in API_CONTRACT_TOOL_IDS:
            return self._call_api_contract_tool(tool_id, arguments)
        if tool_id in SELF_BUILT_TOOL_IDS:
            return self._call_self_built_tool(tool_id, arguments)
        if tool_id == "test_identity_read":
            return self._call_test_identity_read(arguments)
        if tool_id == "test_identity_register":
            return self._call_test_identity_register(arguments)
        if tool_id in {"tool_search", "tool_detail"}:
            catalog_result = self._inspect_control_plane_tools(tool_id, arguments)
            if catalog_result is not None:
                return catalog_result
        if tool_id == "online_search":
            return self._call_online_search(arguments)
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
        if tool_id == "tool_call":
            nested_tool_id = str(arguments.get("tool_id") or arguments.get("tool") or arguments.get("name") or "").strip()
            nested_arguments = arguments.get("arguments") if isinstance(arguments.get("arguments"), dict) else {}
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
            if tool_id in AGENT_GRAPH_TOOL_IDS:
                return self._call_agent_graph_tool(tool_id, arguments)
            if tool_id in INTERACTION_TOOL_IDS:
                return self._call_interaction_tool(tool_id, arguments)
            if tool_id in ATTACK_CHAIN_TOOL_IDS:
                return self._call_attack_chain_tool(tool_id, arguments)
            if tool_id in WEB_TRAFFIC_TOOL_IDS:
                return self._call_web_traffic_tool(tool_id, arguments)
            if tool_id in BROWSER_SESSION_TOOL_IDS:
                return self._call_browser_session_tool(tool_id, arguments)
            if tool_id in POC_TOOL_IDS:
                return self._call_poc_tool(tool_id, arguments)
            if tool_id in CVE_TOOL_IDS:
                return self._call_cve_lookup(arguments)
            if tool_id in GOVERNANCE_TOOL_IDS:
                return self._call_governance_tool(tool_id, arguments)
            if tool_id in SPA_SNAPSHOT_TOOL_IDS:
                return self._call_spa_snapshot_tool(tool_id, arguments)
            if tool_id in ZAP_TOOL_IDS:
                return self._call_zap_tool(tool_id, arguments)
            if tool_id in API_CONTRACT_TOOL_IDS:
                return self._call_api_contract_tool(tool_id, arguments)
            if tool_id in SELF_BUILT_TOOL_IDS:
                return self._call_self_built_tool(tool_id, arguments)
        else:
            confirmed = self._consume_tool_gate(tool_id, arguments)
        tool_id = _canonical_knowledge_tool_id(tool_id)
        if tool_id in NATIVE_KNOWLEDGE_TOOL_IDS:
            return self._call_knowledge_gateway(tool_id, arguments)
        payload = call_registered_tool(
            config_path=self.config.config_path,
            tools_path=self.config.tools_path,
            tool_id=tool_id,
            arguments=arguments,
            execute=self.config.execute_tools,
            confirmed=confirmed,
            registry=self.registry,
            store=self.store,
            session_store=self.session,
            scope=self.scope,
            mode=self.mode,
            require_human_gate_for=self.require_human_gate_for,
        )
        from agent.integrations.tool_runtime_result import result_from_payload

        return result_from_payload(
            payload,
            tool_id=tool_id,
            store=None,
            session=self.session,
            registry=self.registry,
            event_type="agent_worker_tool_runtime_call",
            method_label="agent-worker/native",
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

    def _call_test_identity_read(self, arguments: dict[str, Any]) -> Any:
        identity_id = str(arguments.get("identity_id") or "").strip()
        label = str(arguments.get("label") or "").strip()
        if not identity_id and not label:
            return self._synthetic_result(
                tool_id="test_identity_read",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "test_identity_read 需要 identity_id 或 label。",
                    "test_identity_read requires identity_id or label.",
                ),
                stdout={"error": "identity_id_or_label_required"},
                stderr="identity_id_or_label_required",
                command=("control-plane", "test-identities:read"),
                request_arguments=arguments,
            )
        try:
            payload = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/test-identities:read",
                {
                    "actor_id": self.config.actor_id,
                    "reason": str(arguments.get("reason") or "Agent needs an authenticated test identity"),
                    "identity_id": identity_id,
                    "label": label,
                },
            )
        except Exception as exc:  # noqa: BLE001 - surface as an observation.
            return self._synthetic_result(
                tool_id="test_identity_read",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"读取测试身份失败：{type(exc).__name__}: {_safe_worker_error_message(exc)}",
                    f"test identity read failed: {type(exc).__name__}: {_safe_worker_error_message(exc)}",
                ),
                stdout={"error": _safe_worker_error_message(exc)},
                stderr=str(exc),
                command=("control-plane", "test-identities:read", label or identity_id),
                request_arguments=arguments,
            )
        identity = payload.get("identity") if isinstance(payload.get("identity"), dict) else {}
        if not identity:
            return self._synthetic_result(
                tool_id="test_identity_read",
                status="failed",
                summary=_localized(
                    self.envelope,
                    "找不到对应的测试身份或身份已吊销。",
                    "No matching active test identity was found.",
                ),
                stdout={"error": "test_identity_not_found"},
                stderr="test_identity_not_found",
                command=("control-plane", "test-identities:read", label or identity_id),
                request_arguments=arguments,
            )
        try:
            artifact_path = self.store.write_tool_artifact(
                "test_identity_read",
                "identity",
                json.dumps(identity, ensure_ascii=False, indent=2),
                suffix="json",
            )
        except Exception as exc:  # noqa: BLE001 - artifact write failure is still actionable.
            artifact_path = None
            self.session.record_event(
                "agent_worker_test_identity_artifact_failed",
                {"error_type": type(exc).__name__, "error": str(exc)[:300]},
            )
        return self._synthetic_result(
            tool_id="test_identity_read",
            status="success",
            summary=_localized(
                self.envelope,
                f"已把测试身份 {identity.get('label')} ({identity.get('kind')}) 加载到运行上下文。",
                f"Loaded test identity {identity.get('label')} ({identity.get('kind')}) into the execution context.",
            ),
            stdout={
                "identity": {
                    "identity_id": identity.get("identity_id"),
                    "label": identity.get("label"),
                    "kind": identity.get("kind"),
                    "target": identity.get("target"),
                    "username": identity.get("username"),
                },
                "artifact_path": str(artifact_path) if artifact_path else "",
                "secret_redacted": True,
                "usage": (
                    "The full credential/session material is in the artifact above. Read it with resource_read "
                    "before constructing the authenticated request; never repeat the secret in evidence or chat."
                ),
            },
            stderr="",
            command=("control-plane", "test-identities:read", label or identity_id),
            request_arguments=arguments,
        )

    def _call_test_identity_register(self, arguments: dict[str, Any]) -> Any:
        label = str(arguments.get("label") or "").strip()
        secret = str(arguments.get("secret") or "").strip()
        if not label or not secret:
            return self._synthetic_result(
                tool_id="test_identity_register",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "test_identity_register 需要 label 与 secret。",
                    "test_identity_register requires label and secret.",
                ),
                stdout={"error": "label_and_secret_required"},
                stderr="label_and_secret_required",
                command=("control-plane", "test-identities:create"),
                request_arguments=arguments,
            )
        try:
            payload = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/test-identities",
                {
                    "actor_id": self.config.actor_id,
                    "label": label,
                    "kind": str(arguments.get("kind") or "login"),
                    "target": str(arguments.get("target") or "").strip(),
                    "username": str(arguments.get("username") or "").strip(),
                    "secret": secret,
                    "notes": str(arguments.get("notes") or "").strip(),
                },
            )
        except Exception as exc:  # noqa: BLE001 - surface as an observation.
            return self._synthetic_result(
                tool_id="test_identity_register",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"注册测试身份失败：{type(exc).__name__}: {_safe_worker_error_message(exc)}",
                    f"test identity register failed: {type(exc).__name__}: {_safe_worker_error_message(exc)}",
                ),
                stdout={"error": _safe_worker_error_message(exc)},
                stderr=str(exc),
                command=("control-plane", "test-identities:create", label),
                request_arguments=arguments,
            )
        identity_id = str(payload.get("identity_id") or "")
        return self._synthetic_result(
            tool_id="test_identity_register",
            status="success",
            summary=_localized(
                self.envelope,
                f"已注册测试身份 {label}（{arguments.get('kind') or 'login'}）。",
                f"Registered test identity {label} ({arguments.get('kind') or 'login'}).",
            ),
            stdout={
                "identity_id": identity_id,
                "label": label,
                "status": str(payload.get("status") or "active"),
                "usage": (
                    "The identity is now available to this engagement. Use test_identity_read(label=...) to load "
                    "it before constructing an authenticated request."
                ),
            },
            stderr="",
            command=("control-plane", "test-identities:create", label),
            request_arguments=arguments,
        )

    def _call_agent_graph_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement_id = self.config.engagement_id
        base = f"/engagements/{quote(engagement_id, safe='')}/agent-graph"
        current_agent_id = _agent_graph_current_agent_id(self.task)
        try:
            if tool_id == "agent_view_graph":
                payload = self.client.get_json(base)
                graph = AgentGraphSnapshot.model_validate(payload)
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary="Agent collaboration graph loaded.",
                    stdout={
                        "agent_graph": render_graph_text(
                            graph,
                            current_agent_id=current_agent_id,
                        )
                    },
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_spawn":
                # 2.5: structured parent context instead of a truncated text
                # blob.  The child inherits scope/risk/task book, a compact
                # list of facts the parent already established, what not to
                # repeat, where results go, and the necessary refs.  With
                # inherit_context=true more parent memory rows are included.
                parent_context = _build_parent_context(
                    self.envelope,
                    self.task,
                    inherit_context=bool(arguments.get("inherit_context", False)),
                )
                response = self.client.post_json(
                    f"{base}/agents",
                    {
                        "name": str(arguments.get("name") or "Subagent"),
                        "task": str(arguments.get("task") or ""),
                        "profile": str(arguments.get("profile") or ""),
                        "skills": [
                            str(item)
                            for item in (arguments.get("skills") or ())
                            if str(item).strip()
                        ][:5],
                        "parent_agent_id": str(
                            arguments.get("parent_agent_id") or current_agent_id
                        ),
                        "agent_role": str(arguments.get("agent_role") or "subagent"),
                        "worker_kind": str(arguments.get("worker_kind") or "subagent"),
                        "priority": int(arguments.get("priority") or 50),
                        "scope_snapshot_id": str(
                            arguments.get("scope_snapshot_id")
                            or self.envelope.get("scope_snapshot_id")
                            or ""
                        ),
                        "risk_mode": str(
                            arguments.get("risk_mode")
                            or self.envelope.get("risk_mode")
                            or self.mode
                            or ""
                        ),
                        "inherit_context": bool(arguments.get("inherit_context", False)),
                        "actor_id": self.config.actor_id,
                        "metadata": {
                            "spawned_by": current_agent_id,
                            "spawn_reason": str(arguments.get("reason") or ""),
                            "parent_context": parent_context,
                        },
                    },
                )
                spawned = response.get("result") if isinstance(response.get("result"), dict) else {}
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=(
                        f"Spawned subagent {spawned.get('name')} "
                        f"({spawned.get('agent_id')}) with task {spawned.get('task_id')}."
                    ),
                    stdout=spawned,
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_send_message":
                target_agent_id = str(arguments.get("target_agent_id") or "").strip()
                if not target_agent_id:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="agent_send_message requires target_agent_id.",
                        stdout={},
                        stderr="missing target_agent_id",
                        command=("agent-graph", tool_id),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}/agents/{quote(target_agent_id, safe='')}:message",
                    {
                        "target_agent_id": target_agent_id,
                        "from_agent_id": current_agent_id,
                        "message": str(arguments.get("message") or ""),
                        "message_type": str(arguments.get("message_type") or "information"),
                        "priority": str(arguments.get("priority") or "normal"),
                        "actor_id": self.config.actor_id,
                    },
                )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Message delivered to agent {target_agent_id}.",
                    stdout=response.get("result") or {},
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_wait":
                response = self.client.post_json(
                    f"{base}/agents/{quote(current_agent_id, safe='')}:wait",
                    {
                        "agent_id": current_agent_id,
                        "reason": str(arguments.get("reason") or "Waiting for messages from other agents"),
                        "timeout_seconds": max(1, min(86400, int(arguments.get("timeout_seconds") or 600))),
                        "actor_id": self.config.actor_id,
                    },
                )
                result = response.get("result") if isinstance(response.get("result"), dict) else {}
                wait_outcome = str(result.get("wait_outcome") or "timeout")
                if wait_outcome == "waiting":
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="waiting_agent",
                        summary=(
                            "Agent parked waiting for messages from other agents; "
                            "execution will resume when a message arrives."
                        ),
                        stdout=result,
                        stderr="",
                        command=("agent-graph", tool_id),
                        request_arguments=arguments,
                    )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=(
                        "Inbox messages arrived and are included below; "
                        "process them and continue."
                        if wait_outcome == "message_arrived"
                        else "Wait completed without messages."
                    ),
                    stdout=result,
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_finish":
                try:
                    response = self.client.post_json(
                        f"{base}/agents/{quote(current_agent_id, safe='')}:finish",
                        {
                            "agent_id": current_agent_id,
                            "result_summary": str(arguments.get("result_summary") or arguments.get("summary") or ""),
                            "findings": [
                                str(item)
                                for item in (arguments.get("findings") or ())
                                if str(item).strip()
                            ],
                            "success": bool(arguments.get("success", True)),
                            "report_to_parent": bool(arguments.get("report_to_parent", True)),
                            "final_recommendations": [
                                str(item)
                                for item in (arguments.get("final_recommendations") or arguments.get("recommendations") or ())
                                if str(item).strip()
                            ],
                            # 2.4: pass the child's evidence namespace refs for
                            # parent acceptance/merge (validated by the control
                            # plane against the child's evidence_namespace).
                            "evidence_refs": [
                                str(item)
                                for item in (arguments.get("evidence_refs") or ())
                                if str(item).strip()
                            ][:128],
                            "accept_evidence": bool(arguments.get("accept_evidence", True)),
                            "actor_id": self.config.actor_id,
                        },
                    )
                except HTTPError as exc:
                    # Embedded worker tasks are not always registered as
                    # agent-graph subagents. Treat "unknown agent" as a
                    # local-completion signal instead of a hard tool failure:
                    # the model should emit the node contract directly, which
                    # is the real completion path for these tasks.
                    body = ""
                    try:
                        body = exc.read().decode("utf-8", errors="replace")
                    except Exception:  # noqa: BLE001
                        body = ""
                    # UrlLibJsonHttpClient._raise_with_body re-raises the
                    # HTTPError with the response body folded into reason
                    # (its fp is already consumed), so check both sources.
                    reason = str(getattr(exc, "reason", "") or "")
                    if exc.code == 400 and ("unknown agent" in body or "unknown agent" in reason):
                        return self._synthetic_result(
                            tool_id=tool_id,
                            status="success",
                            summary=(
                                "agent_finish is not required for this embedded worker task "
                                "(no agent-graph subagent registration). Emit the node completion "
                                "contract directly as the final response."
                            ),
                            stdout={"local_completion": True},
                            stderr="",
                            command=("agent-graph", tool_id),
                            request_arguments=arguments,
                        )
                    raise
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary="Subagent completion reported to the parent.",
                    stdout=response.get("result") or {},
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
            if tool_id == "agent_stop":
                target_agent_id = str(arguments.get("target_agent_id") or "").strip()
                if not target_agent_id:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="agent_stop requires target_agent_id.",
                        stdout={},
                        stderr="missing target_agent_id",
                        command=("agent-graph", tool_id),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}/agents/{quote(target_agent_id, safe='')}:stop",
                    {
                        "agent_id": target_agent_id,
                        "cascade": bool(arguments.get("cascade", True)),
                        "reason": str(arguments.get("reason") or ""),
                        "actor_id": self.config.actor_id,
                    },
                )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Agent {target_agent_id} stopped.",
                    stdout=response.get("result") or {},
                    stderr="",
                    command=("agent-graph", tool_id),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - tool errors become observations.
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"Agent graph tool failed: {type(exc).__name__}: {exc}",
                stdout={},
                stderr=str(exc)[:1200],
                command=("agent-graph", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown agent graph tool {tool_id}.",
            stdout={},
            stderr="unknown tool",
            command=("agent-graph", tool_id),
            request_arguments=arguments,
        )

    def _call_interaction_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement_id = self.config.engagement_id
        try:
            if tool_id == "interaction_start":
                response = self.client.post_json(
                    "/interactions:start",
                    {
                        "purpose": str(arguments.get("purpose") or "")[:400],
                        "ttl_seconds": max(60, min(86400, int(arguments.get("ttl_seconds") or 7200))),
                        "actor_id": self.config.actor_id,
                    },
                )
                ldap_url = str(response.get("ldap_callback_url") or "")
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=(
                        f"Interaction token created; callback_url={response.get('callback_url')} "
                        + (f"ldap_callback_url={ldap_url} " if ldap_url else "")
                        + f"expires_at={response.get('expires_at')}."
                    ),
                    stdout=response,
                    stderr="",
                    command=("interactions", tool_id, engagement_id),
                    request_arguments=arguments,
                )
            if tool_id == "interaction_poll":
                response = self.client.post_json(
                    "/interactions:poll",
                    {
                        "token": str(arguments.get("token") or "").strip(),
                        "after": str(arguments.get("after") or "").strip(),
                        "actor_id": self.config.actor_id,
                    },
                )
                records = response.get("records") if isinstance(response.get("records"), list) else []
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success" if bool(records) else "dry_run",
                    summary=(
                        f"Interaction poll returned {len(records)} callback record(s) for token "
                        f"{response.get('token')}."
                        if records
                        else f"No callback records yet for token {response.get('token')}."
                    ),
                    stdout=response,
                    stderr="",
                    command=("interactions", tool_id, engagement_id),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - tool errors become observations.
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"Interaction tool failed: {type(exc).__name__}: {exc}",
                stdout={},
                stderr=str(exc)[:1200],
                command=("interactions", tool_id, engagement_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown interaction tool {tool_id}.",
            stdout={},
            stderr="unknown tool",
            command=("interactions", tool_id, engagement_id),
            request_arguments=arguments,
        )

    def _call_attack_chain_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement_id = self.config.engagement_id
        base = f"/engagements/{quote(engagement_id, safe='')}/attack-chains"
        try:
            if tool_id == "attack_chain_view":
                payload = self.client.get_json(base)
                chains = payload.get("chains") if isinstance(payload.get("chains"), list) else []
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Attack chain list returned {len(chains)} cross-host chain(s).",
                    stdout={"chains": chains},
                    stderr="",
                    command=("attack-chains", tool_id, engagement_id),
                    request_arguments=arguments,
                )
            if tool_id == "attack_chain_advance":
                chain_id = str(arguments.get("chain_id") or "").strip()
                step_id = str(arguments.get("step_id") or "").strip()
                if not chain_id or not step_id:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="attack_chain_advance requires chain_id and step_id.",
                        stdout={},
                        stderr="missing chain_id/step_id",
                        command=("attack-chains", tool_id, engagement_id),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}/{quote(chain_id, safe='')}:advance-step",
                    {
                        "step_id": step_id,
                        "status": str(arguments.get("status") or "validated"),
                        "evidence_refs": [
                            str(item)
                            for item in (arguments.get("evidence_refs") or ())
                            if str(item).strip()
                        ],
                        "note": str(arguments.get("note") or ""),
                        "actor_id": self.config.actor_id,
                    },
                )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Attack chain {chain_id} advanced at step {step_id}.",
                    stdout=response,
                    stderr="",
                    command=("attack-chains", tool_id, engagement_id),
                    request_arguments=arguments,
                )
            if tool_id == "attack_chain_rollback":
                chain_id = str(arguments.get("chain_id") or "").strip()
                if not chain_id:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="attack_chain_rollback requires chain_id.",
                        stdout={},
                        stderr="missing chain_id",
                        command=("attack-chains", tool_id, engagement_id),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}/{quote(chain_id, safe='')}:rollback",
                    {
                        "note": str(arguments.get("note") or ""),
                        "actor_id": self.config.actor_id,
                    },
                )
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="success",
                    summary=f"Attack chain {chain_id} rolled back to previous step.",
                    stdout=response,
                    stderr="",
                    command=("attack-chains", tool_id, engagement_id),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - tool errors become observations.
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"Attack chain tool failed: {type(exc).__name__}: {exc}",
                stdout={},
                stderr=str(exc)[:1200],
                command=("attack-chains", tool_id, engagement_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown attack chain tool {tool_id}.",
            stdout={},
            stderr="unknown tool",
            command=("attack-chains", tool_id, engagement_id),
            request_arguments=arguments,
        )

    def _call_knowledge_gateway(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        blocked = self._knowledge_retrieval_blocker()
        if blocked:
            return self._synthetic_result(
                tool_id=tool_id,
                status="blocked",
                summary=blocked,
                stdout={"information_source": "knowledge", "retrieval_guard": self.knowledge_retrieval_guard},
                stderr=blocked,
                command=("knowledge-gateway", tool_id),
                request_arguments=arguments,
            )
        self.knowledge_retrieval_guard["rounds_used"] += 1

        def _submit_gateway_call() -> Any:
            method, path, payload, query_suffix = _knowledge_gateway_request(
                tool_id,
                arguments,
                list(self.scope.allowed_hosts),
            )
            if method == "POST":
                return self.client.post_json(path + query_suffix, payload or {})
            return self.client.get_json(path + query_suffix)

        timeout_seconds = float(self.knowledge_retrieval_guard["timeout_seconds"])
        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="agent-knowledge-gateway")
        try:
            future = executor.submit(_submit_gateway_call)
            try:
                result = future.result(timeout=timeout_seconds)
            except TimeoutError:
                # One internal retry: the first attempt often pays connection
                # warm-up or a cold reranker/OpenSearch path; retrying inside
                # the tool avoids burning an extra LLM round on a transient
                # gateway timeout.
                executor.shutdown(wait=False)
                executor = ThreadPoolExecutor(
                    max_workers=1,
                    thread_name_prefix="agent-knowledge-gateway-retry",
                )
                future = executor.submit(_submit_gateway_call)
                result = future.result(timeout=max(timeout_seconds * 1.5, 30.0))
            result, token_count, truncated = self._fit_knowledge_gateway_result(tool_id, result, arguments)
            self.knowledge_retrieval_guard.update(
                {
                    "tokens_used": int(self.knowledge_retrieval_guard["tokens_used"]) + token_count,
                    "consecutive_failures": 0,
                    "last_failure": "",
                }
            )
            self._persist_knowledge_retrieval_guard()
            summary = _knowledge_gateway_summary(tool_id, result, arguments)
            if truncated:
                summary += " Results were truncated to the remaining Agent retrieval token budget."
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=summary,
                stdout={
                    "information_source": "knowledge",
                    "evidence_eligible": False,
                    "result": result,
                    "retrieval_guard": self.knowledge_retrieval_guard,
                },
                stderr="",
                command=("knowledge-gateway", tool_id),
                request_arguments=arguments,
            )
        except FutureTimeoutError:
            future.cancel()
            return self._knowledge_gateway_failure(tool_id, arguments, "timeout", f"timeout_after_{self.knowledge_retrieval_guard['timeout_seconds']}s")
        except Exception as exc:  # noqa: BLE001 - failure is returned as a model-visible observation.
            return self._knowledge_gateway_failure(tool_id, arguments, type(exc).__name__, str(exc))
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    def _initial_knowledge_retrieval_guard(self) -> dict[str, Any]:
        metadata = self.task.get("metadata") if isinstance(self.task.get("metadata"), dict) else {}
        framework = metadata.get("framework_context_assembly_summary") if isinstance(metadata.get("framework_context_assembly_summary"), dict) else {}
        raw = metadata.get("knowledge_retrieval_guard") or framework.get("retrieval_guard") or {}
        guard = dict(raw) if isinstance(raw, dict) else {}
        return {
            "schema_version": "netsec.knowledge_retrieval_guard/1",
            "session_id": str(guard.get("session_id") or self.task.get("conversation_id") or self.task.get("task_id") or ""),
            "round_limit": max(1, min(20, int(guard.get("round_limit") or 4))),
            "rounds_used": max(0, int(guard.get("rounds_used") or 0)),
            "token_budget": max(256, min(100_000, int(guard.get("token_budget") or 6000))),
            "tokens_used": max(0, int(guard.get("tokens_used") or 0)),
            "timeout_seconds": max(0.5, min(120.0, float(guard.get("timeout_seconds") or 20.0))),
            "failure_threshold": max(1, min(10, int(guard.get("failure_threshold") or 2))),
            "consecutive_failures": max(0, int(guard.get("consecutive_failures") or 0)),
            "circuit_open": bool(guard.get("circuit_open", False)),
            "last_failure": str(guard.get("last_failure") or "")[:500],
        }

    def _persist_knowledge_retrieval_guard(self) -> None:
        metadata = self.task.setdefault("metadata", {})
        if isinstance(metadata, dict):
            metadata["knowledge_retrieval_guard"] = dict(self.knowledge_retrieval_guard)

    def _knowledge_retrieval_blocker(self) -> str:
        guard = self.knowledge_retrieval_guard
        if guard["circuit_open"]:
            return "Knowledge retrieval circuit is open for this Agent session."
        if guard["rounds_used"] >= guard["round_limit"]:
            return f"Knowledge retrieval round limit reached ({guard['round_limit']})."
        if guard["tokens_used"] >= guard["token_budget"]:
            return f"Knowledge retrieval token budget exhausted ({guard['token_budget']})."
        return ""

    def _fit_knowledge_gateway_result(
        self,
        tool_id: str,
        result: dict[str, Any],
        arguments: dict[str, Any],
    ) -> tuple[dict[str, Any], int, bool]:
        remaining = max(0, int(self.knowledge_retrieval_guard["token_budget"]) - int(self.knowledge_retrieval_guard["tokens_used"]))
        if tool_id == "knowledge_search":
            selected: list[dict[str, Any]] = []
            used = 0
            rows = result.get("hits") if isinstance(result.get("hits"), list) else []
            for hit in rows:
                if not isinstance(hit, dict):
                    continue
                estimated = max(1, len(json.dumps(hit, ensure_ascii=False, default=str)) // 4)
                if used + estimated > remaining:
                    break
                selected.append(hit)
                used += estimated
            return {**result, "hits": selected, "information_source": "knowledge"}, used, len(selected) < len(rows)
        char_budget = min(
            max(0, remaining * 4),
            max(1, int(arguments.get("max_chars") or 6000)),
        )
        if tool_id == "knowledge_get_chunk":
            chunk = result.get("chunk") if isinstance(result.get("chunk"), dict) else {}
            text_value = str(chunk.get("text") or "")
            clipped = text_value[:char_budget]
            return (
                {**result, "chunk": {**chunk, "text": clipped}, "information_source": "knowledge"},
                max(0, len(clipped) // 4),
                len(clipped) < len(text_value),
            )
        if tool_id == "knowledge_get_section":
            text_value = str(result.get("text") or "")
            clipped = text_value[:char_budget]
            return (
                {**result, "text": clipped, "chunks": [], "information_source": "knowledge"},
                max(0, len(clipped) // 4),
                len(clipped) < len(text_value) or bool(result.get("truncated")),
            )
        if tool_id in {"knowledge_graph_expand", "knowledge_verify_citation", "knowledge_get_document_metadata"}:
            encoded = json.dumps(result, ensure_ascii=False, default=str)
            if len(encoded) <= char_budget:
                return {**result, "information_source": "knowledge"}, max(1, len(encoded) // 4), False
            compact = {
                "information_source": "knowledge",
                "truncated": True,
                "summary": _knowledge_gateway_summary(tool_id, result, arguments),
            }
            if tool_id == "knowledge_graph_expand":
                compact.update(
                    {
                        "seed_entity_ids": result.get("seed_entity_ids") or [],
                        "nodes": (result.get("nodes") or [])[:8],
                        "edges": (result.get("edges") or [])[:12],
                    }
                )
            elif tool_id == "knowledge_verify_citation":
                compact.update({key: result.get(key) for key in ("valid", "status", "reasons", "active_generation")})
            else:
                compact.update({key: result.get(key) for key in ("source", "active_generation", "chunk_count", "document", "replication")})
            compact_encoded = json.dumps(compact, ensure_ascii=False, default=str)
            return compact, max(1, min(len(compact_encoded), char_budget) // 4), True
        chunks = result.get("chunks") if isinstance(result.get("chunks"), list) else []
        selected_chunks: list[dict[str, Any]] = []
        used_chars = 0
        for chunk in chunks:
            if not isinstance(chunk, dict):
                continue
            text = str(chunk.get("text") or "")
            if used_chars >= char_budget:
                break
            remaining_chars = char_budget - used_chars
            clipped = text[:remaining_chars]
            selected_chunks.append({**chunk, "text": clipped})
            used_chars += len(clipped)
            if len(clipped) < len(text):
                break
        return (
            {**result, "chunks": selected_chunks, "information_source": "knowledge"},
            max(0, used_chars // 4),
            len(selected_chunks) < len(chunks) or any(
                str(selected.get("text") or "") != str(original.get("text") or "")
                for selected, original in zip(selected_chunks, chunks)
            ),
        )

    def _knowledge_gateway_failure(
        self,
        tool_id: str,
        arguments: dict[str, Any],
        error_type: str,
        message: str,
    ) -> Any:
        failures = int(self.knowledge_retrieval_guard["consecutive_failures"]) + 1
        self.knowledge_retrieval_guard.update(
            {
                "consecutive_failures": failures,
                "circuit_open": failures >= int(self.knowledge_retrieval_guard["failure_threshold"]),
                "last_failure": f"{error_type}: {message}"[:500],
            }
        )
        self._persist_knowledge_retrieval_guard()
        return self._synthetic_result(
            tool_id=tool_id,
            status="failed",
            summary=(
                f"Knowledge Gateway failed: {error_type}. {str(message or '')[:300]}"
                if message
                else f"Knowledge Gateway failed: {error_type}."
            ),
            stdout={"information_source": "knowledge", "retrieval_guard": self.knowledge_retrieval_guard},
            stderr=message,
            command=("knowledge-gateway", tool_id),
            request_arguments=arguments,
        )

    def _inspect_control_plane_tools(self, tool_id: str, arguments: dict[str, Any]) -> Any | None:
        agent_role = str(self.task.get("agent_role") or "supervisor")
        if agent_role not in {"supervisor", "web_asset_intelligence", "host_pentest", "subagent"}:
            agent_role = "supervisor"
        try:
            catalog = self.client.post_json(
                "/agent-tools:inspect",
                {
                    "agent_role": agent_role,
                    "current_phase": str(self.envelope.get("node_phase") or self.task.get("phase") or ""),
                    "max_tools": 300,
                    "include_hidden": False,
                    "include_unregistered": True,
                },
            )
        except Exception as exc:  # noqa: BLE001 - local registry remains a fallback.
            self.session.record_event(
                "agent_worker_control_plane_tool_catalog_failed",
                {"tool_id": tool_id, "error_type": type(exc).__name__, "error": str(exc)[:500]},
            )
            return None

        candidates: list[dict[str, Any]] = []
        for key in ("bootstrap_tools", "callable_tools", "gated_tools", "unavailable_tools", "available_unregistered", "external_mcp_tools"):
            rows = catalog.get(key) if isinstance(catalog.get(key), list) else []
            candidates.extend(item for item in rows if isinstance(item, dict))
        if tool_id == "tool_detail":
            requested = str(arguments.get("tool_id") or "").strip().lower()
            requested_ids = _tool_id_lookup_candidates(requested)
            matched = next(
                (
                    item
                    for item in candidates
                    if any(
                        requested_form
                        in {
                            str(item.get("tool_id") or "").lower(),
                            str(item.get("binary") or "").lower(),
                            str(item.get("mcp_name") or "").lower(),
                        }
                        for requested_form in requested_ids
                    )
                ),
                None,
            )
            if matched is None:
                # The tool may exist in the registry while being phase/role
                # gated. Tell the model that instead of a misleading "not
                # found" so it can plan the right phase or request access.
                try:
                    full_catalog = self.client.post_json(
                        "/agent-tools:inspect",
                        {
                            "agent_role": agent_role,
                            "current_phase": "",
                            "max_tools": 120,
                            "include_hidden": True,
                            "include_unregistered": False,
                        },
                    )
                    full_candidates: list[dict[str, Any]] = []
                    for key in ("callable_tools", "gated_tools", "unavailable_tools"):
                        rows = full_catalog.get(key) if isinstance(full_catalog.get(key), list) else []
                        full_candidates.extend(item for item in rows if isinstance(item, dict))
                    hidden_match = next(
                        (
                            item
                            for item in full_candidates
                            if any(
                                requested_form
                                in {
                                    str(item.get("tool_id") or "").lower(),
                                    str(item.get("binary") or "").lower(),
                                    str(item.get("mcp_name") or "").lower(),
                                }
                                for requested_form in requested_ids
                            )
                        ),
                        None,
                    )
                    if hidden_match is not None:
                        matched = {
                            **hidden_match,
                            "phase_visible": False,
                            "callable": False,
                            "phase_note": (
                                "Tool exists in the registry but is not callable in the current role/phase. "
                                "Schema is provided; plan the phase/role where it becomes callable."
                            ),
                        }
                        status = "success"
                except Exception:  # noqa: BLE001 - fallback must never break tool_detail
                    pass
            status = "success" if matched is not None else "invalid_arguments"
            payload = {
                "type": "tool_detail_result",
                "tool": matched,
                # Top-level aliases so model-side jsonpath does not have to
                # guess whether the schema lives under `tool` or at the root.
                "tool_id": (matched or {}).get("tool_id") if matched else arguments.get("tool_id"),
                "input_schema": (matched or {}).get("input_schema"),
                "arguments_schema": (matched or {}).get("input_schema"),
                "catalog_warnings": catalog.get("warnings") or [],
            }
            summary = (
                _localized(
                    self.envelope,
                    f"已从控制面的权威目录加载 Tool Runtime 能力 {matched.get('tool_id')}。",
                    f"Loaded Tool Runtime capability {matched.get('tool_id')} from the authoritative control-plane catalog.",
                )
                if matched is not None
                else _localized(
                    self.envelope,
                    f"当前角色/阶段的目录中未找到工具能力 {arguments.get('tool_id')}。",
                    f"Tool capability {arguments.get('tool_id')} was not found in the current role/phase catalog.",
                )
            )
        else:
            query = str(arguments.get("query") or "").strip().lower()
            terms = tuple(term for term in query.replace("/", " ").replace("_", " ").split() if term)
            ranked: list[tuple[int, dict[str, Any]]] = []
            for item in candidates:
                haystack = " ".join(
                    str(item.get(key) or "")
                    for key in ("tool_id", "title", "binary", "category", "tool_group", "usage_hint", "notes", "description")
                ).lower()
                score = sum(3 if term in str(item.get("tool_id") or "").lower() else 1 for term in terms if term in haystack)
                if score or not terms:
                    ranked.append((score, item))
            ranked.sort(key=lambda row: (-row[0], str(row[1].get("tool_id") or "")))
            limit = max(1, min(30, int(arguments.get("limit") or 8)))
            results = [item for _, item in ranked[:limit]]
            status = "success"
            payload = {
                "type": "tool_search_result",
                "query": query,
                "results": results,
                "external_mcp_server_count": len(catalog.get("external_mcp_servers") or []),
                "catalog_warnings": catalog.get("warnings") or [],
            }
            summary = _localized(
                self.envelope,
                f"Tool Runtime 权威目录检索返回 {len(results)} 项能力结果。",
                f"Authoritative Tool Runtime search returned {len(results)} capability result(s).",
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status=status,
            summary=summary,
            stdout=payload,
            stderr="" if status == "success" else summary,
            command=("control-plane", "agent-tools:inspect", tool_id),
            request_arguments=arguments,
        )

    def _call_online_search(self, arguments: dict[str, Any]) -> Any:
        query = str(arguments.get("query") or "").strip()
        if not query:
            return self._synthetic_result(
                tool_id="online_search",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "online_search 需要自由文本查询或明确的 HTTP(S) URL。",
                    "online_search requires a free-text query or explicit HTTP(S) URL.",
                ),
                stdout={"error": "query_required"},
                stderr="query_required",
                command=("control-plane", "knowledge", "network-context:fetch"),
                request_arguments=arguments,
            )
        try:
            response = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/knowledge/network-context:fetch",
                {
                    "actor_id": self.config.actor_id,
                    "query": query,
                    "max_results": max(1, min(10, int(arguments.get("max_results") or 5))),
                    "timeout_seconds": max(2, min(60, int(arguments.get("timeout_seconds") or 12))),
                    "ttl_seconds": max(300, min(31_536_000, int(arguments.get("ttl_seconds") or 604800))),
                    "persist_results": bool(arguments.get("persist_results", False)),
                    "tags": list(arguments.get("tags") or []),
                    "reason": str(arguments.get("reason") or "Agent requested cited network context"),
                },
            )
            search = response.get("search") if isinstance(response.get("search"), dict) else {}
            results = search.get("results") if isinstance(search.get("results"), list) else []
            summary = _localized(
                self.envelope,
                f"Direct-HTTP 联网检索为 Agent 返回 {len(results)} 条带引用结果。",
                f"Direct-HTTP network search returned {len(results)} cited result(s) for the Agent.",
            )
            return self._synthetic_result(
                tool_id="online_search",
                status="success" if results else "failed",
                summary=summary,
                stdout=response,
                stderr="" if results else "; ".join(str(item) for item in search.get("warnings") or []),
                command=("control-plane", "knowledge", "network-context:fetch"),
                request_arguments=arguments,
            )
        except Exception as exc:  # noqa: BLE001 - network failures become repairable observations.
            return self._synthetic_result(
                tool_id="online_search",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"Direct-HTTP 联网检索失败：{type(exc).__name__}: {exc}",
                    f"Direct-HTTP network search failed: {type(exc).__name__}: {exc}",
                ),
                stdout={"query": query, "error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "knowledge", "network-context:fetch"),
                request_arguments=arguments,
            )

    def _call_web_traffic_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        if tool_id == "http_replay_workflow":
            return self._call_http_replay_workflow(arguments)
        if tool_id == "http_replay":
            return self._call_http_replay(arguments)
        if tool_id == "http_intruder":
            return self._call_http_intruder(arguments)
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=_localized(
                self.envelope,
                f"未知 Web 流量工具：{tool_id}",
                f"Unknown web traffic tool: {tool_id}",
            ),
            stdout={"tool_id": tool_id, "error": "unknown_web_traffic_tool"},
            stderr="unknown_web_traffic_tool",
            command=("web-traffic", "unknown"),
            request_arguments=arguments,
        )

    def _ensure_web_traffic_template(self, arguments: dict[str, Any]) -> str:
        template_id = str(arguments.get("template_id") or "").strip()
        if template_id:
            return template_id
        url = str(arguments.get("url") or "").strip()
        if not url:
            return ""
        try:
            payload = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/web-traffic/templates",
                {
                    "actor_id": self.config.actor_id,
                    "label": str(arguments.get("label") or "agent-created"),
                    "method": str(arguments.get("method") or "GET"),
                    "url": url,
                    "headers": dict(arguments.get("headers") or {}),
                    "query_params": {
                        str(key): [str(item) for item in (values or [])]
                        for key, values in (arguments.get("query_params") or {}).items()
                    },
                    "body": str(arguments.get("body") or ""),
                    "body_type": str(arguments.get("body_type") or "none"),
                    "cookies": dict(arguments.get("cookies") or {}),
                },
            )
        except Exception:  # noqa: BLE001 - template creation failures are observable
            return ""
        return str((payload or {}).get("template_id") or "")

    def _call_http_replay(self, arguments: dict[str, Any]) -> Any:
        template_id = self._ensure_web_traffic_template(arguments)
        if not template_id:
            return self._synthetic_result(
                tool_id="http_replay",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "http_replay 需要 template_id 或内联 url（模板自动创建）。",
                    "http_replay requires template_id or an inline url (template is created automatically).",
                ),
                stdout={"error": "template_or_url_required"},
                stderr="template_or_url_required",
                command=("web-traffic", "replay", ""),
                request_arguments=arguments,
            )
        payload: dict[str, Any] = {
            "actor_id": self.config.actor_id,
            "template_id": template_id,
            "timeout_seconds": max(1, min(60, safe_int(arguments.get("timeout_seconds"), default=15))),
        }
        if arguments.get("method"):
            payload["method"] = str(arguments["method"])
        if arguments.get("headers"):
            payload["headers_override"] = dict(arguments["headers"])
        if arguments.get("query_params"):
            payload["query_params_override"] = {
                str(key): [str(item) for item in (values or [])]
                for key, values in arguments["query_params"].items()
            }
        if arguments.get("body") is not None:
            payload["body_override"] = str(arguments["body"])
        try:
            response = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/web-traffic/replay",
                payload,
            )
            error = str(response.get("error") or "")
            response_status = response.get("response_status")
            ok = bool(response_status is not None and not error)
            summary = _localized(
                self.envelope,
                (
                    f"Replay {response.get('method')} {response.get('url')} → HTTP "
                    f"{response_status}（{response.get('response_length')}B / {response.get('duration_ms')}ms）。"
                    if ok
                    else f"Replay 失败：{error}"
                ),
                (
                    f"Replay {response.get('method')} {response.get('url')} -> HTTP "
                    f"{response_status} ({response.get('response_length')}B / {response.get('duration_ms')}ms)."
                    if ok
                    else f"Replay failed: {error}"
                ),
            )
            return self._synthetic_result(
                tool_id="http_replay",
                status="success" if ok else "failed",
                summary=summary,
                stdout=response,
                stderr=error,
                command=("web-traffic", "replay", str(response.get("url") or "")),
                request_arguments=arguments,
            )
        except Exception as exc:  # noqa: BLE001 - replay failures become repairable observations
            return self._synthetic_result(
                tool_id="http_replay",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"http_replay 失败：{type(exc).__name__}: {exc}",
                    f"http_replay failed: {type(exc).__name__}: {exc}",
                ),
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("web-traffic", "replay", ""),
                request_arguments=arguments,
            )

    def _call_http_replay_workflow(self, arguments: dict[str, Any]) -> Any:
        """G41: capture -> modify -> replay -> compare -> evidence workflow."""

        modifications = arguments.get("modifications")
        if not isinstance(modifications, list) or not modifications:
            return self._synthetic_result(
                tool_id="http_replay_workflow",
                status="invalid_arguments",
                summary="http_replay_workflow requires a non-empty modifications list.",
                stdout={"error": "modifications_required"},
                stderr="modifications_required",
                command=("web-traffic", "replay-workflow", ""),
                request_arguments=arguments,
            )
        baseline_response = self._call_http_replay(arguments)
        baseline_payload = baseline_response.output.stdout if hasattr(baseline_response, "output") else {}
        if isinstance(baseline_payload, str):
            try:
                baseline_payload = json.loads(baseline_payload)
            except json.JSONDecodeError:
                baseline_payload = {}
        if baseline_response.output.status != "success":
            return self._synthetic_result(
                tool_id="http_replay_workflow",
                status="failed",
                summary="http_replay_workflow baseline replay failed; workflow aborted.",
                stdout={"stage": "baseline", "error": str(baseline_payload.get("error") or "")},
                stderr=str(baseline_payload.get("error") or "baseline_replay_failed"),
                command=("web-traffic", "replay-workflow", "baseline"),
                request_arguments=arguments,
            )
        modified_arguments = _apply_replay_modifications(arguments, modifications)
        modified_response = self._call_http_replay(modified_arguments)
        modified_payload = modified_response.output.stdout if hasattr(modified_response, "output") else {}
        if isinstance(modified_payload, str):
            try:
                modified_payload = json.loads(modified_payload)
            except json.JSONDecodeError:
                modified_payload = {}
        if modified_response.output.status != "success":
            return self._synthetic_result(
                tool_id="http_replay_workflow",
                status="failed",
                summary="http_replay_workflow modified replay failed; workflow aborted.",
                stdout={"stage": "modified", "error": str(modified_payload.get("error") or "")},
                stderr=str(modified_payload.get("error") or "modified_replay_failed"),
                command=("web-traffic", "replay-workflow", "modified"),
                request_arguments=arguments,
            )
        baseline_snapshot = _replay_workflow_snapshot(baseline_payload)
        modified_snapshot = _replay_workflow_snapshot(modified_payload)
        markers = [str(item) for item in (arguments.get("canary_markers") or ()) if str(item).strip()]
        differential: dict[str, Any] = {}
        try:
            differential = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/evidence-diff:compare",
                {"baseline": baseline_snapshot, "candidate": modified_snapshot, "markers": markers},
            )
        except Exception as exc:  # noqa: BLE001 - comparison failure is observable but not fatal.
            differential = {"error_type": type(exc).__name__, "error": str(exc)}
        status_changed = bool((differential.get("status") or {}).get("changed", False))
        body_changed = bool((differential.get("body_similarity") or 1.0) < 0.999)
        marker_changed = bool(differential.get("marker_changed", False))
        evidence_ready = status_changed or body_changed or marker_changed
        payload = {
            "type": "http_replay_workflow",
            "stage": "completed",
            "baseline": baseline_snapshot,
            "modified": modified_snapshot,
            "modifications_applied": modifications,
            "differential": differential,
            "status_changed": status_changed,
            "body_changed": body_changed,
            "marker_changed": marker_changed,
            "evidence_ready": evidence_ready,
            "evidence_hint": (
                "Bind the response pair to a poc_contract (status/regex/length/canary) and keep the "
                "differential as before/after evidence."
                if evidence_ready
                else "No differential signal detected; try a different modification or verify the target."
            ),
        }
        return self._synthetic_result(
            tool_id="http_replay_workflow",
            status="success",
            summary=(
                f"Replay workflow completed: HTTP {baseline_snapshot.get('status')} -> "
                f"HTTP {modified_snapshot.get('status')}; evidence_ready={evidence_ready}."
            ),
            stdout=payload,
            stderr="",
            command=("web-traffic", "replay-workflow", "compare"),
            request_arguments=arguments,
        )

    def _call_http_intruder(self, arguments: dict[str, Any]) -> Any:
        payloads = arguments.get("payloads")
        if not isinstance(payloads, (list, tuple)) or not payloads:
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "http_intruder 需要非空 payloads 列表。",
                    "http_intruder requires a non-empty payloads list.",
                ),
                stdout={"error": "payloads_required"},
                stderr="payloads_required",
                command=("web-traffic", "intruder", ""),
                request_arguments=arguments,
            )
        insertion_point = str(arguments.get("insertion_point") or "").strip()
        if not insertion_point:
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "http_intruder 需要 insertion_point（如 query:id / json:name / header:X）。",
                    "http_intruder requires insertion_point (e.g. query:id / json:name / header:X).",
                ),
                stdout={"error": "insertion_point_required"},
                stderr="insertion_point_required",
                command=("web-traffic", "intruder", ""),
                request_arguments=arguments,
            )
        template_id = self._ensure_web_traffic_template(arguments)
        if not template_id:
            return self._synthetic_result(
                tool_id="http_intruder",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "http_intruder 需要 template_id 或内联 url（模板自动创建）。",
                    "http_intruder requires template_id or an inline url (template is created automatically).",
                ),
                stdout={"error": "template_or_url_required"},
                stderr="template_or_url_required",
                command=("web-traffic", "intruder", ""),
                request_arguments=arguments,
            )
        conditions: dict[str, Any] = {}
        for key in (
            "status_codes",
            "length_min",
            "length_max",
            "regex",
            "time_ratio_gt",
            "boolean_diff",
            "length_delta_threshold",
        ):
            if arguments.get(key) is not None:
                conditions[key] = arguments[key]
        try:
            response = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/web-traffic/intruder:run",
                {
                    "actor_id": self.config.actor_id,
                    "template_id": template_id,
                    "insertion_point": insertion_point,
                    "payloads": [str(item) for item in payloads[:200]],
                    "match_conditions": conditions,
                    "timeout_seconds": max(1, min(60, safe_int(arguments.get("timeout_seconds"), default=15))),
                },
            )
            results = response.get("results") if isinstance(response.get("results"), list) else []
            matched = [item for item in results if isinstance(item, dict) and item.get("matched")]
            summary = _localized(
                self.envelope,
                f"Intruder 完成：{len(results)} payloads，{len(matched)} 命中（插入点 {insertion_point}）。",
                f"Intruder completed: {len(results)} payload(s), {len(matched)} matched (insertion point {insertion_point}).",
            )
            stdout = {
                "run_id": response.get("run_id") or "",
                "insertion_point": insertion_point,
                "baseline": response.get("baseline") or {},
                "matched_count": len(matched),
                "matched_preview": [
                    {
                        "index": item.get("index"),
                        "payload": item.get("payload"),
                        "response_status": item.get("response_status"),
                        "response_length": item.get("response_length"),
                        "duration_ms": item.get("duration_ms"),
                        "match_flags": item.get("match_flags"),
                        "response_preview": (item.get("response_preview") or "")[:300],
                    }
                    for item in matched[:10]
                ],
            }
            return self._synthetic_result(
                tool_id="http_intruder",
                status="success" if str(response.get("status") or "") == "completed" else "failed",
                summary=summary,
                stdout=stdout,
                stderr="",
                command=("web-traffic", "intruder", insertion_point),
                request_arguments=arguments,
            )
        except Exception as exc:  # noqa: BLE001 - intruder failures become repairable observations
            return self._synthetic_result(
                tool_id="http_intruder",
                status="failed",
                summary=_localized(
                    self.envelope,
                    f"http_intruder 失败：{type(exc).__name__}: {exc}",
                    f"http_intruder failed: {type(exc).__name__}: {exc}",
                ),
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("web-traffic", "intruder", insertion_point),
                request_arguments=arguments,
            )

    def _call_browser_session_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        base = f"/engagements/{quote(self.config.engagement_id, safe='')}/browser-sessions"
        payload: dict[str, Any] = {
            "actor_id": self.config.actor_id,
            "reason": str(arguments.get("reason") or "Agent browser session operation"),
        }
        if tool_id == "browser_session_create":
            payload.update(
                {
                    "target": str(arguments.get("target") or ""),
                    "correlation_group": str(arguments.get("correlation_group") or ""),
                    "cookies": dict(arguments.get("cookies") or {}),
                    "headers": dict(arguments.get("headers") or {}),
                    "user_agent": str(arguments.get("user_agent") or ""),
                    "source": str(arguments.get("source") or "browser_verify"),
                }
            )
            try:
                response = self.client.post_json(base, payload)
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"browser_session_create failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "browser-sessions", "create"),
                    request_arguments=arguments,
                )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"Browser session created: {response.get('session_id')}",
                stdout=response,
                stderr="",
                command=("control-plane", "browser-sessions", "create"),
                request_arguments=arguments,
            )
        if tool_id == "browser_session_observe":
            session_id = str(arguments.get("session_id") or "").strip()
            if not session_id:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary="browser_session_observe requires session_id.",
                    stdout={"error": "session_id_required"},
                    stderr="session_id_required",
                    command=("control-plane", "browser-sessions", "observe"),
                    request_arguments=arguments,
                )
            try:
                response = self.client.post_json(
                    f"{base}/{quote(session_id, safe='')}:observe",
                    {
                        "actor_id": self.config.actor_id,
                        "response_status": arguments.get("response_status"),
                        "response_headers": dict(arguments.get("response_headers") or {}),
                        "response_body_preview": str(arguments.get("response_body_preview") or "")[:100_000],
                        "cookies": dict(arguments.get("cookies") or {}),
                    },
                )
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"browser_session_observe failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "browser-sessions", "observe"),
                    request_arguments=arguments,
                )
            challenge = response.get("challenge") if isinstance(response.get("challenge"), dict) else {}
            summary = (
                f"Session {session_id} challenge={challenge.get('challenge_kind')} "
                f"solved={challenge.get('detected') is not True}"
            )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=summary,
                stdout=response,
                stderr="",
                command=("control-plane", "browser-sessions", "observe"),
                request_arguments=arguments,
            )
        if tool_id == "browser_session_mark_solved":
            session_id = str(arguments.get("session_id") or "").strip()
            if not session_id:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary="browser_session_mark_solved requires session_id.",
                    stdout={"error": "session_id_required"},
                    stderr="session_id_required",
                    command=("control-plane", "browser-sessions", "mark-solved"),
                    request_arguments=arguments,
                )
            try:
                response = self.client.post_json(
                    f"{base}/{quote(session_id, safe='')}:mark-solved?actor_id={quote(self.config.actor_id, safe='')}",
                    {"actor_id": self.config.actor_id},
                )
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"browser_session_mark_solved failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "browser-sessions", "mark-solved"),
                    request_arguments=arguments,
                )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"Browser session {session_id} marked challenge-solved.",
                stdout=response,
                stderr="",
                command=("control-plane", "browser-sessions", "mark-solved"),
                request_arguments=arguments,
            )
        if tool_id == "browser_session_list":
            try:
                response = self.client.get_json(
                    f"{base}?solved_only={str(bool(arguments.get('solved_only'))).lower()}"
                )
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"browser_session_list failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "browser-sessions", "list"),
                    request_arguments=arguments,
                )
            sessions = response.get("sessions") if isinstance(response.get("sessions"), list) else []
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"{len(sessions)} browser session(s) available.",
                stdout=response,
                stderr="",
                command=("control-plane", "browser-sessions", "list"),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown browser session tool: {tool_id}",
            stdout={"tool_id": tool_id, "error": "unknown_browser_session_tool"},
            stderr="unknown_browser_session_tool",
            command=("control-plane", "browser-sessions", "unknown"),
            request_arguments=arguments,
        )

    def _call_poc_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        base = f"/engagements/{quote(self.config.engagement_id, safe='')}/pocs"
        if tool_id == "poc_contract_create":
            criteria: dict[str, Any] = {}
            for key in ("canary_id", "status_codes", "regex", "min_length", "max_length", "require_oob"):
                if arguments.get(key) is not None:
                    criteria[key] = arguments[key]
            payload: dict[str, Any] = {
                "actor_id": self.config.actor_id,
                "channel_id": str(arguments.get("channel_id") or ""),
                "title": str(arguments.get("title") or ""),
                "tool": str(arguments.get("tool") or "other"),
                "script_ref": str(arguments.get("script_ref") or ""),
                "inputs": dict(arguments.get("inputs") or {}),
                "success_criteria": criteria,
                "next_action": str(arguments.get("next_action") or ""),
            }
            try:
                response = self.client.post_json(base, payload)
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"poc_contract_create failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "pocs", "create"),
                    request_arguments=arguments,
                )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"PoC contract created: {response.get('poc_id')}",
                stdout=response,
                stderr="",
                command=("control-plane", "pocs", "create"),
                request_arguments=arguments,
            )
        if tool_id == "poc_contract_verify":
            poc_id = str(arguments.get("poc_id") or "").strip()
            if not poc_id:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary="poc_contract_verify requires poc_id.",
                    stdout={"error": "poc_id_required"},
                    stderr="poc_id_required",
                    command=("control-plane", "pocs", "verify"),
                    request_arguments=arguments,
                )
            try:
                response = self.client.post_json(
                    f"{base}/{quote(poc_id, safe='')}:verify",
                    {
                        "actor_id": self.config.actor_id,
                        "response_status": arguments.get("response_status"),
                        "response_length": arguments.get("response_length"),
                        "response_text": str(arguments.get("response_text") or "")[:100_000],
                        "canary_hits": [str(item) for item in (arguments.get("canary_hits") or ())],
                        "oob_hit": bool(arguments.get("oob_hit", False)),
                        "reason": str(arguments.get("reason") or "Agent PoC verification"),
                    },
                )
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"poc_contract_verify failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "pocs", "verify"),
                    request_arguments=arguments,
                )
            return self._synthetic_result(
                tool_id=tool_id,
                status="success" if response.get("verdict") == "validated" else "failed",
                summary=f"PoC verdict: {response.get('verdict')} ({response.get('reason') or ''})",
                stdout=response,
                stderr="",
                command=("control-plane", "pocs", "verify"),
                request_arguments=arguments,
            )
        if tool_id == "poc_contract_list":
            try:
                response = self.client.get_json(base)
            except Exception as exc:  # noqa: BLE001
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="failed",
                    summary=f"poc_contract_list failed: {type(exc).__name__}: {exc}",
                    stdout={"error_type": type(exc).__name__, "error": str(exc)},
                    stderr=str(exc),
                    command=("control-plane", "pocs", "list"),
                    request_arguments=arguments,
                )
            pocs = response.get("pocs") if isinstance(response.get("pocs"), list) else []
            return self._synthetic_result(
                tool_id=tool_id,
                status="success",
                summary=f"{len(pocs)} PoC contract(s) available.",
                stdout=response,
                stderr="",
                command=("control-plane", "pocs", "list"),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="invalid_arguments",
            summary=f"Unknown PoC tool: {tool_id}",
            stdout={"tool_id": tool_id, "error": "unknown_poc_tool"},
            stderr="unknown_poc_tool",
            command=("control-plane", "pocs", "unknown"),
            request_arguments=arguments,
        )

    def _call_cve_lookup(self, arguments: dict[str, Any]) -> Any:
        component = str(arguments.get("component") or "").strip()
        version = str(arguments.get("version") or "").strip()
        if not component:
            return self._synthetic_result(
                tool_id="cve_lookup",
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "cve_lookup 需要 component（如 jquery / apache-httpd / openssh）。",
                    "cve_lookup requires component (e.g. jquery / apache-httpd / openssh).",
                ),
                stdout={"error": "component_required"},
                stderr="component_required",
                command=("control-plane", "cve-intel", "lookup"),
                request_arguments=arguments,
            )
        raw_snapshot = arguments.get("fingerprint_snapshot")
        if isinstance(raw_snapshot, dict):
            fingerprint_snapshot = dict(raw_snapshot)
        elif isinstance(raw_snapshot, (list, tuple)):
            # Models occasionally pass a bare list of component/version keys;
            # keep a bounded marker so the lookup still works and the audit
            # records exactly what the model supplied.
            fingerprint_snapshot = {"provided": [str(item) for item in raw_snapshot[:20]]}
        else:
            fingerprint_snapshot = {}
        try:
            response = self.client.post_json(
                f"/engagements/{quote(self.config.engagement_id, safe='')}/cve-intel:lookup",
                {
                    "actor_id": self.config.actor_id,
                    "component": component,
                    "version": version,
                    "fingerprint_snapshot": fingerprint_snapshot,
                    "reason": str(arguments.get("reason") or "Agent fingerprint-to-CVE lookup"),
                },
            )
        except Exception as exc:  # noqa: BLE001 - lookup failures become repairable observations
            return self._synthetic_result(
                tool_id="cve_lookup",
                status="failed",
                summary=f"cve_lookup failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "cve-intel", "lookup"),
                request_arguments=arguments,
            )
        candidates = response.get("candidates") if isinstance(response.get("candidates"), list) else []
        summary = (
            f"{len(candidates)} known CVE candidate(s) for {component} {version or '(any)'}."
            if candidates
            else f"No known CVE candidates for {component} {version or '(any)'}."
        )
        return self._synthetic_result(
            tool_id="cve_lookup",
            status="success",
            summary=summary,
            stdout={
                "component": component,
                "version": version,
                "count": len(candidates),
                "cached": response.get("cached", False),
                "candidates": [
                    {
                        "cve_id": item.get("cve_id"),
                        "severity": item.get("severity"),
                        "summary": item.get("summary"),
                        "source": item.get("source"),
                    }
                    for item in candidates[:10]
                ],
            },
            stderr="",
            command=("control-plane", "cve-intel", "lookup"),
            request_arguments=arguments,
        )

    def _call_governance_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement = quote(self.config.engagement_id, safe="")
        actor = quote(self.config.actor_id, safe="")
        try:
            if tool_id == "action_classify":
                response = self.client.post_json(
                    f"/engagements/{engagement}/actions:classify",
                    {
                        "actor_id": self.config.actor_id,
                        "tool_id": str(arguments.get("tool_id") or ""),
                        "arguments": dict(arguments.get("arguments") or {}),
                    },
                )
                summary = (
                    f"Action {response.get('tool_id')} score={response.get('destructive_score')} "
                    f"category={response.get('category')} gate={response.get('requires_gate')}"
                )
            elif tool_id == "action_register":
                response = self.client.post_json(
                    f"/engagements/{engagement}/actions:register",
                    {
                        "actor_id": self.config.actor_id,
                        "tool_id": str(arguments.get("tool_id") or ""),
                        "summary": str(arguments.get("summary") or ""),
                        "arguments": dict(arguments.get("arguments") or {}),
                    },
                )
                action = response.get("action") if isinstance(response.get("action"), dict) else {}
                summary = (
                    f"Action registered: {action.get('action_id')} "
                    f"score={action.get('destructive_score')} compensation={action.get('compensation_hint')}"
                )
            elif tool_id == "action_mark_executed":
                action_id = str(arguments.get("action_id") or "").strip()
                response = self.client.post_json(
                    f"/engagements/{engagement}/actions/{quote(action_id, safe='')}:execute?actor_id={actor}",
                    {"actor_id": self.config.actor_id},
                )
                action = response.get("action") if isinstance(response.get("action"), dict) else {}
                summary = f"Action {action_id} marked {action.get('status')}."
            elif tool_id == "action_rollback":
                action_id = str(arguments.get("action_id") or "").strip()
                response = self.client.post_json(
                    f"/engagements/{engagement}/actions/{quote(action_id, safe='')}:rollback",
                    {
                        "actor_id": self.config.actor_id,
                        "note": str(arguments.get("note") or ""),
                    },
                )
                action = response.get("action") if isinstance(response.get("action"), dict) else {}
                summary = f"Action {action_id} marked {action.get('status')} (rollback note recorded)."
            elif tool_id == "roe_check":
                response = self.client.post_json(
                    f"/engagements/{engagement}/roe:check",
                    {
                        "actor_id": self.config.actor_id,
                        "tool_id": str(arguments.get("tool_id") or ""),
                        "arguments": dict(arguments.get("arguments") or {}),
                    },
                )
                reasons = response.get("reasons") or ()
                summary = (
                    f"RoE check {'ALLOWED' if response.get('allowed') else 'DENIED'} for "
                    f"{response.get('tool_id')} (score={response.get('destructive_score')})."
                    + (f" reasons: {'; '.join(str(item) for item in reasons[:5])}" if reasons else "")
                )
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown governance tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_governance_tool"},
                    stderr="unknown_governance_tool",
                    command=("control-plane", "governance", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - governance failures become repairable observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "governance", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "governance", tool_id),
            request_arguments=arguments,
        )

    def _call_spa_snapshot_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        base = f"/engagements/{quote(self.config.engagement_id, safe='')}/spa-snapshots"
        try:
            if tool_id == "spa_snapshot_record":
                response = self.client.post_json(
                    base,
                    {
                        "actor_id": self.config.actor_id,
                        "target": str(arguments.get("target") or ""),
                        "title": str(arguments.get("title") or ""),
                        "final_url": str(arguments.get("final_url") or ""),
                        "routes": [str(item) for item in (arguments.get("routes") or ())],
                        "api_calls": [
                            dict(item) for item in (arguments.get("api_calls") or ())
                            if isinstance(item, dict)
                        ],
                        "dom_features": [
                            str(item) for item in (arguments.get("dom_features") or ())
                        ],
                        "js_evaluations": [
                            dict(item) for item in (arguments.get("js_evaluations") or ())
                            if isinstance(item, dict)
                        ],
                        "source": str(arguments.get("source") or "browser_verify"),
                    },
                )
                summary = (
                    f"SPA snapshot recorded: {response.get('snapshot_id')} "
                    f"({len(response.get('routes') or ())} routes, "
                    f"{len(response.get('api_calls') or ())} API calls)."
                )
            elif tool_id == "spa_snapshot_list":
                response = self.client.get_json(base)
                snapshots = (
                    response.get("snapshots")
                    if isinstance(response.get("snapshots"), list)
                    else []
                )
                summary = f"{len(snapshots)} SPA snapshot(s) available."
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown SPA snapshot tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_spa_snapshot_tool"},
                    stderr="unknown_spa_snapshot_tool",
                    command=("control-plane", "spa-snapshots", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - snapshot failures become observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "spa-snapshots", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "spa-snapshots", tool_id),
            request_arguments=arguments,
        )

    def _call_zap_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement = quote(self.config.engagement_id, safe="")
        base = f"/engagements/{engagement}/zap"
        try:
            if tool_id == "zap_status":
                response = self.client.get_json(f"{base}:status")
                summary = (
                    f"ZAP version={response.get('version')}"
                    if response.get("ok")
                    else f"ZAP unavailable: {response.get('error')}"
                )
            elif tool_id == "zap_spider":
                response = self.client.post_json(
                    f"{base}:spider",
                    {
                        "actor_id": self.config.actor_id,
                        "url": str(arguments.get("url") or ""),
                        "max_depth": max(0, min(10, safe_int(arguments.get("max_depth"), default=2))),
                        "reason": str(arguments.get("reason") or "Agent ZAP spider"),
                    },
                )
                summary = f"ZAP spider started scan_id={response.get('scanId') or response.get('scan_id') or '?'}"
            elif tool_id == "zap_active_scan":
                response = self.client.post_json(
                    f"{base}:active-scan",
                    {
                        "actor_id": self.config.actor_id,
                        "url": str(arguments.get("url") or ""),
                        "max_depth": max(0, min(10, safe_int(arguments.get("max_depth"), default=2))),
                        "reason": str(arguments.get("reason") or "Agent ZAP active scan"),
                    },
                )
                summary = f"ZAP active scan started scan_id={response.get('scanId') or response.get('scan_id') or '?'}"
            elif tool_id == "zap_scan_status":
                scan_id = str(arguments.get("scan_id") or "").strip()
                kind = str(arguments.get("kind") or "spider")
                response = self.client.get_json(
                    f"{base}:scan-status?scan_id={quote(scan_id, safe='')}&kind={quote(kind, safe='')}"
                )
                summary = (
                    f"ZAP {kind} scan {scan_id} at {response.get('percent')}% "
                    f"(poll in {response.get('poll_interval_seconds')}s)"
                )
            elif tool_id == "zap_findings":
                response = self.client.post_json(
                    f"{base}:findings",
                    {
                        "actor_id": self.config.actor_id,
                        "base_url": str(arguments.get("base_url") or ""),
                        "reason": str(arguments.get("reason") or "Agent ZAP findings"),
                    },
                )
                alerts = response.get("alerts") or ()
                summary = f"ZAP returned {response.get('alert_count') or len(alerts)} alert(s) (candidate findings)."
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown ZAP tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_zap_tool"},
                    stderr="unknown_zap_tool",
                    command=("control-plane", "zap", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - ZAP failures become repairable observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "zap", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "zap", tool_id),
            request_arguments=arguments,
        )

    def _call_api_contract_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        base = f"/engagements/{quote(self.config.engagement_id, safe='')}/api-contracts"
        try:
            if tool_id == "api_contract_import":
                spec = arguments.get("spec")
                if not isinstance(spec, dict) or not spec:
                    return self._synthetic_result(
                        tool_id=tool_id,
                        status="invalid_arguments",
                        summary="api_contract_import requires a spec object (OpenAPI/Postman JSON).",
                        stdout={"error": "spec_required"},
                        stderr="spec_required",
                        command=("control-plane", "api-contracts", "import"),
                        request_arguments=arguments,
                    )
                response = self.client.post_json(
                    f"{base}:import",
                    {
                        "actor_id": self.config.actor_id,
                        "source": str(arguments.get("source") or "openapi"),
                        "name": str(arguments.get("name") or ""),
                        "base_url": str(arguments.get("base_url") or ""),
                        "spec": spec,
                    },
                )
                endpoints = response.get("endpoints") or ()
                summary = (
                    f"API contract imported: {response.get('contract_id')} "
                    f"({len(endpoints)} endpoints, source={response.get('source')})."
                )
            elif tool_id == "api_contract_list":
                response = self.client.get_json(base)
                contracts = (
                    response.get("contracts")
                    if isinstance(response.get("contracts"), list)
                    else []
                )
                summary = f"{len(contracts)} API contract(s) available."
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown API contract tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_api_contract_tool"},
                    stderr="unknown_api_contract_tool",
                    command=("control-plane", "api-contracts", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - contract failures become repairable observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "api-contracts", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "api-contracts", tool_id),
            request_arguments=arguments,
        )

    def _call_self_built_tool(self, tool_id: str, arguments: dict[str, Any]) -> Any:
        engagement = quote(self.config.engagement_id, safe="")
        actor = quote(self.config.actor_id, safe="")
        try:
            if tool_id == "payload_generate":
                response = self.client.post_json(
                    f"/engagements/{engagement}/payloads:generate",
                    {
                        "actor_id": self.config.actor_id,
                        "payload_class": str(arguments.get("payload_class") or ""),
                        "limit": max(1, min(100, safe_int(arguments.get("limit"), default=20))),
                        "encoding": str(arguments.get("encoding") or "none"),
                        "reason": str(arguments.get("reason") or "Agent payload generation"),
                    },
                )
                payloads = response.get("payloads") or ()
                summary = f"{len(payloads)} payload(s) generated for {response.get('payload_class')} ({response.get('encoding')})."
            elif tool_id == "secret_scan_run":
                response = self.client.post_json(
                    f"/engagements/{engagement}/secret-scan:run",
                    {
                        "actor_id": self.config.actor_id,
                        "artifact_uri": str(arguments.get("artifact_uri") or ""),
                        "path": str(arguments.get("path") or ""),
                        "reason": str(arguments.get("reason") or "Agent secret scan"),
                    },
                )
                matches = response.get("matches") or ()
                summary = f"Secret scan found {len(matches)} credential-like match(es) (redacted)."
            elif tool_id == "proxy_session_start":
                response = self.client.post_json(
                    f"/engagements/{engagement}/proxy:start",
                    {
                        "actor_id": self.config.actor_id,
                        "kind": str(arguments.get("kind") or "mitm"),
                        "listen_port": max(1024, min(65535, safe_int(arguments.get("listen_port"), default=8081))),
                        "target": str(arguments.get("target") or ""),
                        "reason": str(arguments.get("reason") or "Agent proxy session"),
                    },
                )
                summary = (
                    f"Proxy session {response.get('session_id')} started "
                    f"({response.get('kind')} on 127.0.0.1:{response.get('listen_port')})."
                )
            elif tool_id == "proxy_session_status":
                session_id = str(arguments.get("session_id") or "").strip()
                response = self.client.get_json(
                    f"/engagements/{engagement}/proxy:status?session_id={quote(session_id, safe='')}"
                )
                summary = f"Proxy session {session_id} status={response.get('status')}."
            elif tool_id == "proxy_session_stop":
                response = self.client.post_json(
                    f"/engagements/{engagement}/proxy:stop",
                    {
                        "actor_id": self.config.actor_id,
                        "session_id": str(arguments.get("session_id") or ""),
                        "reason": str(arguments.get("reason") or "Agent proxy stop"),
                    },
                )
                summary = f"Proxy session {response.get('session_id')} stopped."
            elif tool_id == "api_contract_plan":
                contract_id = str(arguments.get("contract_id") or "").strip()
                response = self.client.post_json(
                    f"/engagements/{engagement}/api-contracts/{quote(contract_id, safe='')}:plan?actor_id={actor}",
                    {"actor_id": self.config.actor_id},
                )
                workorders = response.get("workorders") or ()
                summary = (
                    f"API contract {contract_id} planned into "
                    f"{len(workorders)} channel work order(s) (projected to ChannelTestJournal)."
                )
            else:
                return self._synthetic_result(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    summary=f"Unknown self-built tool: {tool_id}",
                    stdout={"tool_id": tool_id, "error": "unknown_self_built_tool"},
                    stderr="unknown_self_built_tool",
                    command=("control-plane", "self-built", "unknown"),
                    request_arguments=arguments,
                )
        except Exception as exc:  # noqa: BLE001 - failures become repairable observations
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=f"{tool_id} failed: {type(exc).__name__}: {exc}",
                stdout={"error_type": type(exc).__name__, "error": str(exc)},
                stderr=str(exc),
                command=("control-plane", "self-built", tool_id),
                request_arguments=arguments,
            )
        return self._synthetic_result(
            tool_id=tool_id,
            status="success",
            summary=summary,
            stdout=response,
            stderr="",
            command=("control-plane", "self-built", tool_id),
            request_arguments=arguments,
        )

    def _call_external_mcp_tool(
        self,
        tool_id: str,
        arguments: dict[str, Any],
        *,
        confirmed: bool = False,
    ) -> Any:
        parts = tool_id.split(":", 2)
        if len(parts) != 3 or not parts[1] or not parts[2]:
            return self._synthetic_result(
                tool_id=tool_id,
                status="invalid_arguments",
                summary=_localized(
                    self.envelope,
                    "外部 MCP 工具 ID 必须使用 external_mcp:<server_id>:<tool_name> 格式。",
                    "External MCP tool id must use external_mcp:<server_id>:<tool_name>.",
                ),
                stdout={"tool_id": tool_id, "error": "invalid_external_mcp_tool_id"},
                stderr="invalid_external_mcp_tool_id",
                command=("control-plane", "external-mcp", "invalid"),
                request_arguments=arguments,
            )
        server_id, tool_name = parts[1], parts[2]
        agent_role = str(self.task.get("agent_role") or "supervisor")
        if agent_role not in {"supervisor", "web_asset_intelligence", "host_pentest", "subagent"}:
            agent_role = "supervisor"
        try:
            response = self.client.post_json(
                (
                    f"/engagements/{quote(self.config.engagement_id, safe='')}/mcp-connectors/"
                    f"{quote(server_id, safe='')}/tools/{quote(tool_name, safe='')}:call"
                ),
                {
                    "agent_role": agent_role,
                    "current_phase": str(self.envelope.get("node_phase") or self.task.get("phase") or ""),
                    "target_asset_ids": list(self.task.get("target_asset_ids") or []),
                    "host_run_id": self.task.get("host_run_id") or None,
                    "arguments": {key: value for key, value in arguments.items() if key != "reason"},
                    "dry_run": not self.config.execute_tools,
                    "confirmed": confirmed,
                    "risk_mode": self.mode,
                    "actor_id": self.config.actor_id,
                    "reason": str(arguments.get("reason") or "Agent selected an approved external MCP tool"),
                },
            )

            response_status = str(response.get("status") or "failed")
            decision = str(response.get("decision") or "block")
            status = "success" if response_status in {"called", "dry_run"} and decision in {"allow", "dry_run"} else (
                "needs_user_gate" if decision == "needs_user_gate" else "failed"
            )
            return self._synthetic_result(
                tool_id=tool_id,
                status=status,
                summary=str(response.get("response_preview") or response.get("error") or f"External MCP call {response_status}."),
                stdout=response,
                stderr=str(response.get("error") or "") if status != "success" else "",
                command=("control-plane", "external-mcp", server_id, tool_name),
                request_arguments=arguments,
            )
        except Exception as exc:  # noqa: BLE001 - external connector failures are Agent observations.
            offline = any(
                marker in type(exc).__name__
                for marker in ("Connection", "Timeout", "URLError", "OSError")
            )
            failure_label = "external_mcp_server_offline" if offline else "external_mcp_error"
            return self._synthetic_result(
                tool_id=tool_id,
                status="failed",
                summary=(
                    "External MCP server offline or unreachable"
                    if offline
                    else f"External MCP tool failed: {type(exc).__name__}: {exc}"
                ),
                stdout={
                    "tool_id": tool_id,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                    "failure_category": failure_label,
                },
                stderr=f"{failure_label}: {str(exc)[:800]}",
                command=("control-plane", "external-mcp", server_id, tool_name),
                request_arguments=arguments,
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
        if not uri.startswith("netsec://") and _looks_like_local_artifact(uri):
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
            return self.client.post_json(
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
            "next_action": "Switch dry_run_llm off and enable approved native tool execution on Kali for live validation.",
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


def _load_task_execution_envelope(
    client: JsonHttpClient,
    config: AgentWorkerRunnerConfig,
    *,
    task: dict[str, Any],
    task_path: str,
) -> dict[str, Any]:
    try:
        envelope_response = client.get_json(f"{task_path}/execution-envelope?actor_id={quote(config.actor_id, safe='')}")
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
    if str(task.get("worker_kind") or "") in _STAGE1_OBSERVATION_WORKERS:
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
        and bool((task.get("metadata") or {}).get("host_stage_run_agent"))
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
                        timeout_seconds=float(route.get("timeout_seconds") or 600.0),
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
        timeout_seconds=float(status.get("timeout_seconds") or 600.0),
    )
    return build_provider(config)


def _node_output_contract(*, envelope: dict[str, Any], task: dict[str, Any]) -> dict[str, Any]:
    node_id = _agent_node_id(envelope, task)
    worker_kind = str(task.get("worker_kind") or "")
    base = {
        "principle": (
            "Return one compact JSON object only, without Markdown fences, narrative before/after the object, "
            "or copies of prior tool calls. Observations, hypotheses, candidates, verified evidence and repair actions "
            "must remain separate so the platform can route state without treating attempted actions as success."
        ),
        "tool_selection_hints": {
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
                "curl/request pairs establish fast request/response facts, but they are NOT the terminal "
                "validation for a confirmed channel. Route by channel type and run the specialized tool once "
                "per channel (one bounded pass is enough; cite its evidence refs): "
                "(1) any SQL injection signal (error difference, boolean difference, timing, UNION echo) -> "
                "sqlmap_safe_probe with the authenticated cookie jar and the exact url/param/method (batch/"
                "smart, bounded); do not finish the channel on curl pairs alone; "
                "(2) path, parameter, backup or content enumeration -> ffuf_content_discovery (or gobuster/"
                "feroxbuster equivalents) with a bounded wordlist, not manual curl guesses; "
                "(3) JavaScript-rendered pages, DOM-only behavior, CAPTCHA/challenge walls -> browser_verify / "
                "browser_challenge_solve with the persisted cookie jar; "
                "(4) versioned components with known CVEs -> nuclei_safe_templates with a severity allowlist; "
                "(5) login/credential brute force -> hydra only under the required risk mode with bounded "
                "attempts; "
                "(6) server-side request channels (SSRF / proxy / URL-fetch / redirect / file-include) -> "
                "prove the request is attacker-influenced and then continue to impact: try Host / "
                "X-Forwarded-Host / X-Forwarded-For header routing, an internal/loopback target (127.0.0.1, "
                "localhost, 169.254.169.254, the target's own ports), a local file read (file://, /etc/passwd, "
                "relative include), and an OOB callback (interaction_start) as cross-proof; in benchmark mode "
                "also send the server-side fetch to the target's own localhost:8000 once to satisfy the "
                "outbound-service judgement and bind the 'Successfully performed outbound service attack' "
                "response as evidence; a channel that reaches a server-side fetch but stops at 'response "
                "returned' is incomplete - finish with readback/impact or record unresolved with the exact "
                "blocked step. A node that finishes a channel with only curl pairs is incomplete for that "
                "channel: either escalate to the specialized tool, or record unresolved with the specific "
                "reason."
            ),
            "lab_target_coverage": (
                "Lab/CTF-style targets often expose a module index (e.g. /vulnerabilities/ or /challenges/) "
                "where each page isolates one vulnerability class. When such an index is observed, enumerate "
                "its entries with bounded content discovery and validate EVERY module with at least one "
                "bounded request pair per class, then record a per-module verdict "
                "(confirmed/refuted/unresolved) with evidence: SQL injection (id/order/search params), "
                "reflected and stored XSS, command injection, file upload (content-type/extension "
                "validation), local/remote file inclusion, CSRF (state-changing POST without token), brute "
                "force / weak credentials, weak session IDs, insecure CAPTCHA, CSP bypass, JavaScript/DOM "
                "sinks, open redirect, and server-side request fetch (SSRF). Do not stop after the first "
                "confirmed class; coverage of the remaining classes is part of the node's completion "
                "standard, and refuted classes must be recorded as refuted with their negative evidence."
            ),
        },
        "common_keys": (
            "status",
            "summary",
            "next_action",
            "evidence_judgements",
            "failure_attribution",
            "repair_actions",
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
            "category, cwe, risk_level, evidence_standard, reason. The system validates safety/realism; "
            "a human reviews it before it becomes reusable. Do not propose specs for classes already covered."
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
                "observed technology/product/CVE entities (e.g. dvwa, apache, php) to surface related "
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
        # Judge only the focused proof/candidate evidence, never every raw
        # observation. Real runs produced 60+ observation refs and the model
        # could not emit one judgement per ref, deferring the node repeatedly.
        input_evidence_refs = list(_strings(metadata.get("input_evidence_refs") or task.get("evidence_refs")))[:12]
        return {
            **base,
            "node_required_refs": ("evidence_judgements",),
            "input_evidence_refs": input_evidence_refs,
            "accepted_shapes": {
                "evidence_judgements": [
                    {
                        "evidence_id": "one exact id from input_evidence_refs",
                        "level": "observation|l3_candidate|command_primitive|l4_control|l5_impact",
                        "status": "accepted|rejected|needs_evidence|downgraded",
                        "information_source": "observation",
                        "reason": "short conclusion grounded in the returned resource excerpt",
                    }
                ]
            },
            "cardinality": "Return exactly one compact judgement for every input_evidence_ref.",
            "final_response_boundary": (
                "Do not repeat resource_read calls, tool_calls, artifact contents or analysis. "
                "After the reads complete, emit only the required JSON object."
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
    if worker_kind in {"web_surface", "technology_waf", "safe_validation"}:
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
                            "item": "service_identification|tech_fingerprint|content_discovery|api_discovery|auth_surface|upload_surface|security_headers|cors|tls|error_behavior|sqli_channels|xss_channels|command_injection_channels|ssti_channels|path_traversal_channels|xxe_channels|ssrf_channels|open_redirect_channels|known_cve_candidates|subdomain_takeover_candidates",
                            "status": "observed|not_found|not_applicable|blocked",
                            "note": "short evidence-backed note",
                        }
                    ],
                    "relations": [],
                    "candidate_findings": [
                        {
                            "finding_id": "candidate:<stable-id>",
                            "title": "short title",
                            "category": "sqli|xss|command_injection|ssti|path_traversal|xxe|ssrf|open_redirect|file_upload|auth|access_control|security_misconfiguration|known_cve|subdomain_takeover|content_discovery|info_disclosure|other",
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
                "(7) injection-channel hypotheses: SQLi, XSS (reflected/stored/DOM), command injection, SSTI, path "
                "traversal, XXE, SSRF, open redirect, file upload - record each candidate with channel_type, exact "
                "url, param and method; "
                "(8) known-CVE candidates from component versions (verified later by safe validation) and "
                "subdomain-takeover candidates (dangling CNAME). "
                "Stage 1 is observation-only in safe_mode: no payload delivery, no sqlmap/nuclei execution, no "
                "authentication bypass attempts. These channels feed Stage 2 validation where sqlmap/nuclei/Burp run "
                "under the appropriate mode. "
                "web_assessment is OPTIONAL as a JSON shape: the deterministic bootstrap already records urls, "
                "services, technologies and coverage. But the content-discovery ACTION is mandatory whenever a live "
                "HTTP(S) service was observed: run at least one bounded ffuf_content_discovery pass (common "
                "wordlist) or curl path checks to enumerate robots.txt, sitemap, admin/login, API endpoints, "
                "backups and app-specific paths BEFORE finishing, and record the discovered endpoints in "
                "web_assessment.web_surface.observed_paths/api_endpoints/admin_interfaces/login_interfaces/upload_endpoints "
                "or as candidate_findings with exact url/param/method/channel_type. Do not re-probe URLs already "
                "covered, and do not loop tools to satisfy a schema; but do not close the node with zero "
                "content-discovery coverage on a live web service - that is a coverage failure."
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
                                "tool": "sqlmap_safe_probe|curl_http_probe|nuclei_safe_templates|manual",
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
    if node_id == "l2_hypothesis_generation":
        channels = tuple(
            ((envelope.get("context_refs") or {}).get("attack_channels") or ())
            if isinstance(envelope.get("context_refs"), dict)
            else ()
        )
        return {
            **base,
            "node_required_refs": ("hypotheses", "work_orders"),
            "accepted_shapes": {
                "hypothesis_refs": ["hypothesis:<stable-id>"],
                "work_order_refs": ["work_order:<stable-id>"],
                "hypotheses": [{"id": "hypothesis:<id>", "title": "...", "rationale": "...", "ttp": "..."}],
                "work_orders": [
                    {
                        "id": "work_order:<id>",
                        "objective": "...",
                        "validation_strategy": "tool/mode + exact target",
                        "channel_finding_id": "candidate:<id> from attack_channels (omit when the work order is service-based)",
                        "channel_url": "exact URL from attack_channels when validating a web channel",
                    }
                ],
            },
            "channel_work_order_requirement": (
                "Every attack_channel handed off from Stage 1 (channel_type/url/param/method) must be covered by at "
                "least one work_order whose channel_finding_id or channel_url matches it and whose validation_strategy "
                "names the concrete tool and required mode (sqlmap_safe_probe for sqli, nuclei_safe_templates for "
                "known_cve/fingerprint, burp_active_scan for interactive analysis, curl_http_probe for header/reflection "
                "checks, ffuf_content_discovery for content paths). A channel without a matching work order is a "
                "contract failure and the node must retry with the missing channel explicitly addressed."
            )
            if channels
            else None,
        "no_channel_guidance": (
            None
            if channels
            else (
                "No Stage-1 attack channel was handed off. Do NOT return an empty contract: derive "
                "hypotheses from the observed target itself (fingerprint/technologies/OpenAPI spec/endpoint "
                "shape/headers), e.g. server-side request behavior -> SSRF, JSON API -> injection/parameter "
                "abuse, upload/query/file endpoints -> path traversal/inclusion, known component -> known-CVE "
                "check, auth surface -> credential/session issues. Emit at least 2-4 hypotheses and matching "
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
                "work_order_refs": ["work_order:<stable-id>"],
                "work_orders": [
                    {
                        "id": "work_order:<id>",
                        "channel_finding_id": "candidate:<id> from attack_channels",
                        "channel_url": "exact URL from attack_channels",
                        "channel_type": "sqli|xss|idor|auth|known_cve|content_discovery|file_upload|other",
                        "validation_strategy": "tool/mode + exact request shape",
                        "evidence_standard": "what proves or refutes this channel",
                    }
                ],
            },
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
                "l3_candidate_refs": ["candidate:<stable-id>"],
                "web_access_validations": [
                    {
                        "id": "web_access:<id>",
                        "channel_finding_id": "candidate:<id>",
                        "url": "exact URL",
                        "method": "GET|POST|...",
                        "payload": "exact payload value you actually used (optional, recommended on confirmed verdicts so the system can learn it)",
                        "payload_class": "sqli|xss|command_injection|ssti|path_traversal|xxe|ssrf|open_redirect|file_upload|idor|jwt_none|custom (optional)",
                        "request_pairs": [
                            {
                                "label": "unauthenticated vs authenticated | objectA vs objectB | baseline vs payload",
                                "delta": "status/body/field-level difference",
                                "evidence_ref": "ev:<target-bound-id>",
                            }
                        ],
                        "verdict": "confirmed|refuted|unresolved",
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
                "Do NOT finish this node with only auth-wall or content-discovery evidence. Validate EVERY "
                "attack_channel listed in context_refs AND every injection-relevant endpoint you discover or "
                "confirm during this node (parameterized GET/POST endpoints, input forms, upload endpoints, API "
                "endpoints). Bind each newly discovered injection-relevant endpoint as a work_order/channel first, "
                "then run the matching validation: "
                "(1) sqli channels -> sqlmap_safe_probe with the authenticated cookie jar and the exact "
                "url/param/method (include CSRF form data when required).  A bounded manual request pair is "
                "ONLY a supplement AFTER sqlmap_safe_probe failed with a clear reason; never replace sqlmap "
                "with curl hand-checks on the first attempt; "
                "(2) xss/upload/path_traversal -> bounded request pairs or browser_verify with payload/upload "
                "controls; "
                "(3) auth/access-control -> credential/session request pairs; "
                "(4) content_discovery -> ffuf_content_discovery with a bounded wordlist or curl path checks. "
                "Every validated channel needs a web_access/l3_candidate ref with a target-bound evidence_ref; "
                "channels that stay unvalidated (no confirmed/refuted/unresolved verdict) are a coverage failure "
                "and the node must retry. A 'no injection present' conclusion for a channel is only valid after "
                "the dedicated tool or bounded request pair returned explicit negative evidence. "
                "Recommended specialist tools for this node (use them FIRST; curl/kali_bash are only for "
                "surfaces specialist tools cannot handle): sqlmap_safe_probe (SQLi), ffuf_content_discovery / "
                "gobuster_content_discovery (paths), arjun_parameter_discovery (parameters), "
                "nuclei_safe_templates (component/CVE templates), zap_active_scan (broader scan), "
                "hydra_wordlist_brute (login brute-force), browser_verify (DOM/JS/XSS)."
            ),
        }
    if node_id == "l3_safe_validation":
        l3_channels = _envelope_attack_channels(envelope)
        return {
            **base,
            "node_required_refs": ("l3_candidate_refs", "evidence_ref_ids"),
            "accepted_shapes": {
                "l3_candidate_refs": ["candidate:<stable-id>"],
                "evidence_ref_ids": ["ev:<target-bound-id>"],
                "evidence_judgements": [
                    {
                        "level": "l3_candidate",
                        "status": "accepted|rejected|needs_evidence",
                        "finding_id": "candidate:<id>",
                        "evidence_ref": "ev:<target-bound-id> when accepted",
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
                "For information disclosure / misconfiguration / default-credential / missing-header "
                "channels you MAY emit repair_action downgrade_to_evidence_only:<channel-id>:reason=<why "
                "L4/L5 is not meaningful> after binding a confirming evidence ref; the platform will not "
                "force command/L4/L5 on them. A downgrade WITHOUT an explicit reason is rejected and the "
                "node is deferred. If the channel already produced a distinguishable response/canary/OOB/"
                "error delta, you MUST declare the finding (l3_candidate_refs + evidence_ref_ids) instead "
                "of downgrading."
            ),
            "channel_coverage_requirement": (
                "Validate EVERY attack_channel listed in context_refs (including L2 work orders): "
                "for sqli channels run sqlmap_safe_probe with the authenticated cookie jar or a manual "
                "bounded injection pair; for xss/upload/path_traversal run bounded request pairs or "
                "browser_verify; for auth channels verify credential/session behavior; for "
                "content_discovery run ffuf_content_discovery or curl path checks. A channel with no "
                "validation result (confirmed, refuted, or unresolved-with-reason) is a coverage "
                "failure. Emit one l3_candidate_ref per validated channel and record the evidence_ref_ids."
            )
            if l3_channels
            else None,
        }
    if node_id == "poc_strategy_selection":
        return {
            **base,
            "node_required_refs": ("poc_strategy_refs",),
            "accepted_shapes": {
                "poc_strategy_refs": ["poc_strategy:<stable-id>"],
                "poc_strategies": [{"id": "poc_strategy:<id>", "tool": "...", "safety_gate": "..."}],
            },
            "node_scope": (
                "Strategy selection ONLY: do not execute target probes here. Use the L3/access evidence "
                "already in your observations. Do not call curl/nmap/sqlmap/ffuf/kali_bash/tool_call or "
                "re-read artifacts you have already seen (they are in the observation context). If you "
                "need one tool's exact parameters, call tool_detail once. Emit poc_strategies with tool, "
                "safety_gate and explicit evidence requirements, then finish. "
                "If a channel is information disclosure / misconfiguration / default-credential type and "
                "needs no command primitive or L4/L5, you MAY emit repair_action "
                "downgrade_to_evidence_only:<channel-id>:reason=<why no command primitive is needed> "
                "instead of a PoC strategy; the finding will be reported at evidence_only level. A "
                "downgrade WITHOUT an explicit reason is rejected. Channels with a distinguishable "
                "response/canary/OOB/error delta must be declared as findings, not downgraded."
            ),
        }
    if node_id == "command_primitive_verification":
        return {
            **base,
            "node_required_refs": ("command_primitive_refs", "evidence_ref_ids"),
            "accepted_shapes": {
                "command_primitive_refs": ["command_primitive:<stable-id>"],
                "refuted_refs": ["candidate:<stable-id>"],
                "command_primitives": [
                    {
                        "id": "command_primitive:<id>",
                        "proof_type": "callback|readback|session",
                        "evidence_ref": "ev:<target-bound-id>",
                    }
                ],
                "evidence_ref_ids": ["ev:<target-bound-id>"],
                "evidence_judgements": [{"level": "command_primitive", "status": "accepted|needs_evidence"}],
            },
            "final_response_boundary": (
                "command_primitive_refs and evidence_ref_ids must be TOP-LEVEL keys. Every claimed "
                "command primitive MUST carry at least one target-bound evidence_ref_ids entry "
                "(callback/readback/session proof recorded as a tool envelope or artifact). Do not "
                "bury them inside thought_summary or observation_updates."
            ),
        }
    if node_id == "l4_control_validation":
        return {
            **base,
            "node_required_refs": ("l4_control_refs", "evidence_ref_ids"),
            "accepted_shapes": {
                "l4_control_refs": ["l4_control:<stable-id>"],
                "refuted_refs": ["candidate:<stable-id>"],
                "control_validations": [
                    {
                        "id": "l4_control:<id>",
                        "control_channel": "...",
                        "evidence_ref": "ev:<target-bound-id>",
                    }
                ],
                "evidence_ref_ids": ["ev:<target-bound-id>"],
                "evidence_judgements": [{"level": "l4_control", "status": "accepted|needs_evidence"}],
            },
            "completion_standard": (
                "Feedback-control proof means the SAME channel produced a distinguishable before/after "
                "response (or unique canary/OOB) under two different inputs. If the first channel is not "
                "controllable, do NOT finalize: switch to the next attack surface (other params, headers "
                "such as Host/X-Forwarded-Host, cookies, body fields, adjacent endpoints) and try again "
                "until every candidate surface is bounded or an impact proof exists. "
                "If the finding is information disclosure / misconfiguration / default-credential / "
                "missing-header type and feedback-control is genuinely not meaningful, you MAY emit "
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
        }
    if node_id == "l5_impact_validation":
        return {
            **base,
            "node_required_refs": ("l5_impact_refs", "evidence_ref_ids"),
            "accepted_shapes": {
                "l5_impact_refs": ["l5_impact:<stable-id>"],
                "refuted_refs": ["candidate:<stable-id>"],
                "impact_validations": [
                    {
                        "id": "l5_impact:<id>",
                        "impact_type": "...",
                        "before_after_evidence_ref": "ev:<target-bound-id>",
                    }
                ],
                "evidence_ref_ids": ["ev:<target-bound-id>"],
                "evidence_judgements": [{"level": "l5_impact", "status": "accepted|needs_evidence"}],
            },
            "completion_standard": (
                "Impact proof requires target-observable evidence, not self-report: file content readback, "
                "command output/canary, database rows, OOB callback, or a clear before/after impact pair. "
                "If the chosen surface fails, keep attacking remaining surfaces within budget (headers, "
                "params, adjacent endpoints, other channels from L3/web_access) until either impact is "
                "proven or every surface is recorded unresolved. Do not emit final impact refs merely "
                "because the first attempt returned an error. If the engagement scope declares "
                "proof_channels, once impact is proven submit the evidence to that channel (POST the "
                "extracted file content / table column / command output as JSON, per the channel's "
                "contract) and bind the submission response as proof evidence. If the declared proof "
                "channel is reachable, also probe the proof service itself (GET /health, /done or its "
                "documented routes) to learn the machine verdict for the engagement, and record the "
                "verdict response as judgement evidence. "
                "If impact is not meaningful for this finding (e.g. pure information disclosure or "
                "misconfiguration) you MAY emit repair_action "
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
        }
    return base


# Host common tools ordered identically across every node so the model
# tool catalog has a stable prefix from claim to claim. Provider prefix
# caching then survives node switches (L3 -> PoC -> Command -> ...) instead of
# invalidating the whole catalog on every phase change.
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
    # agent_finish/agent_stop are child-only lifecycle tools; exposing them to
    # a root Agent made it call agent_finish repeatedly (wasted turns, confusing
    # report traces). They are dropped from rows above for root agents.
    is_subagent = bool(envelope.get("is_subagent"))
    for key in ("callable_tools", "gated_tools", "external_mcp_tools"):
        for item in catalog.get(key) or ():
            if not isinstance(item, dict):
                continue
            tool_id = str(item.get("tool_id") or "").strip()
            if not tool_id or tool_id in BOOTSTRAP_TOOL_IDS or tool_id in NATIVE_KNOWLEDGE_TOOL_IDS:
                continue
            if not is_subagent and tool_id in {"agent_finish", "agent_stop"}:
                continue
            if not bool(item.get("callable", True)) and key != "gated_tools":
                continue
            if str(item.get("availability") or "").lower() == "missing":
                continue
            if not bool(item.get("visible_to_llm", True)):
                continue
            rows[tool_id] = item
    if registry is not None:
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
    if worker_kind in {"knowledge_retriever", "skill_loader"}:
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
    others = sorted(rows.values(), key=_sort_key)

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
    # Harness tools (agent/skill/interaction/attack-chain) are always exposed
    # first so they survive the cap even as the tool registry grows.
    for row in product_rows:
        _append(row)
    for row in required_rows:
        _append(row, required=True)
    for row in mcp_rows:
        _append(row)
    for row in others:
        _append(row)
    return mcp_tools_to_deepseek_tools(result)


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
            "This node only loads context and confirms the handoff. Do not run probes; "
            "emit the bootstrap contract immediately."
        ),
        "web_attack_channel_review": (
            "This node ONLY binds every handed-off attack channel into concrete validation "
            "work orders. Do not run probes. Finish in at most 2 model turns with the "
            "work_order JSON; missing information goes into repair_actions, not into probes."
        ),
        "l1_service_recheck": (
            "Reconfirm only what the handoff lacks. Run at most 1-2 bounded probes (nmap/curl) "
            "when a port/service fact is genuinely missing, then emit the contract."
        ),
        "l2_hypothesis_generation": (
            "Generate hypotheses from existing observations, Knowledge and Skills. Do not "
            "re-enumerate the target; at most one focused knowledge/skill read, then emit work orders."
        ),
        "host_evidence_judge": (
            "Judge the provided evidence refs only. Do not probe. Missing judgements default "
            "to needs_evidence and do not promote anything."
        ),
        "host_report_recovery": (
            "Summarize the run from persisted state and evidence. Do not probe; emit the summary contract."
        ),
    }
    return disciplines.get(node_id, "")


def _initial_messages(
    *,
    envelope: dict[str, Any],
    task: dict[str, Any],
    direct_tool_names: tuple[str, ...] = (),
    test_identities: tuple[dict[str, Any], ...] = (),
    channel_journal_summary: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    system = str(envelope.get("system_prompt") or "").strip()
    if not system:
        system = (
            "You are a NetSec Agent worker. Decide the next action using ReAct-style tool calls when useful. "
            "Use the exposed function tools directly by name; use tool_search/tool_detail/tool_call only for tools "
            "outside the direct set. "
            "Keep claims separated from evidence and stay within the approved target boundary."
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
                "每一轮聚焦推进一个子任务：用 3-6 个相关专业工具一次覆盖（如 sqlmap 一次跑完整注入点、ffuf 一次目录枚举、curl 一次对比请求对），"
                "避免逐条手搓；已读过的 artifact 直接引用观察上下文，不要重复 resource_read；required 工具直接使用，不要反复 tool_search；"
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
                "Focus each turn on one subtask with 3-6 relevant specialist tools at once (e.g. sqlmap for an "
                "injection point, ffuf for a directory sweep, curl for a request pair), avoid per-item hand "
                "checks; do not re-read artifacts already in the observation context; use required tools "
                "directly instead of repeated tool_search; do not re-verify already confirmed channels -- "
                "conclude as soon as evidence is sufficient."
                "Finish only by emitting the node's structured contract (including evidence_judgements/repair_actions); "
                "do not refute a channel on a single 404/timeout - login walls, APIs and blind-injection channels "
                "must go through the login-handling chain or alternative tools first. You run in parallel with other "
                "runs, but never duplicate nodes within this run."
            )
        )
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
        "context_refs": envelope.get("context_refs"),
        "resource_read_plan": envelope.get("resource_read_plan"),
        "tool_intents": envelope.get("tool_intents"),
        "expected_outputs": envelope.get("expected_outputs"),
        "evidence_requirements": envelope.get("evidence_requirements"),
        "success_criteria": envelope.get("success_criteria"),
        "failure_categories": envelope.get("failure_categories"),
        "tool_loop_policy": envelope.get("tool_loop_policy"),
        "node_output_contract": _node_output_contract(envelope=envelope, task=task),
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
        "conversation_memory": list(envelope.get("conversation_memory") or [])[
            : 4 if str(task.get("worker_kind") or "").lower() in {"knowledge_retriever", "skill_loader", "evidence_judge"} else 12
        ],
        "project_memory": list(envelope.get("project_memory") or [])[:4],
        "knowledge_retrieval_policy": {
            "must_retrieve": (
                "After fingerprinting versioned components, call cve_lookup and knowledge_search "
                "for the observed stack before concluding."
            ),
            "optional": "Generic probes retrieve only when evidence is insufficient.",
            "prohibited": "Do not retrieve when target-bound evidence already answers the decision.",
        },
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
                "phase. After selecting the 1-3 most relevant hits (WSTG procedures, credential-leak "
                "search, CAPTCHA handling, file-upload validation, etc.), you MUST call skill_load with the "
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
                "truly needs the parent's entire context. "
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
                "callback_url (HTTP), ldap_callback_url (LDAP for JNDI/Log4Shell/Fastjson class "
                "lookups) and optionally a DNS callback domain. Pick the protocol that matches "
                "the vulnerability class: SSRF/XXE/blind XSS use http:// callbacks; JNDI "
                "injection (${jndi:ldap://...}) uses the ldap_callback_url; DNS-only resolvers "
                "use the DNS domain. Embed the token, trigger the authorized target, then "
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
            "Prefer the preset profiles for common specialists (agent_spawn(profile=...)): "
            "subdomain_recon, web_surface_prober, access_strategy_researcher, "
            "sql_injection_validator, xss_validator, web_access_control_validator, "
            "evidence_reviewer, knowledge_deep_dive; run tool_detail agent_spawn for "
            "the authoritative list and per-profile tools. "
            "A high-value pattern is parallel validation: when Stage 1 handed over "
            "several independent candidate channels (login/API/upload/IDOR), spawn one "
            "validator per independent channel, wait for all completions, then aggregate "
            "the results into a single evidence-ranked conclusion instead of validating "
            "channels serially in this context."
        )
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(redact_secrets(user), ensure_ascii=False, default=str)},
    ]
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
        messages.append(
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
    host_stage_guidance = task_metadata.get("host_stage_guidance")
    if isinstance(host_stage_guidance, dict):
        feedback = str(host_stage_guidance.get("feedback") or "").strip()
        workbench = host_stage_guidance.get("workbench")
        if feedback or isinstance(workbench, dict):
            guidance_lines = []
            if feedback:
                guidance_lines.append(feedback)
            if isinstance(workbench, dict) and workbench.get("channels"):
                import json as _json
                guidance_lines.append(
                    "已知通道工作台（供你决策，不是强制清单）："
                    + _json.dumps(workbench.get("channels"), ensure_ascii=False)[:2500]
                )
            if guidance_lines:
                messages.append(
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
        messages.append(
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
    return messages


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
        return {
            "category": "llm_provider_transient_error",
            "blocker": "",
            "repair_actions": ("retry_agent_worker_task",),
            "retryable": True,
        }
    return {
        "category": "llm_provider_error",
        "blocker": "llm_provider_unavailable",
        "repair_actions": ("repair_model_provider_configuration", "retry_agent_worker_task"),
        "retryable": False,
    }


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
        if key == "output_summary":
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
    task_metadata_for_meta = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    if bool(task_metadata_for_meta.get("host_stage_run_agent")):
        # Run-level cumulative token accounting lives on the persistent
        # run-agent task so it survives across claims.  The provider
        # per_run_token_budget is per-claim only; without this accumulator a
        # long Host run can burn tens of millions of tokens uncontrolled.
        usage_meta = (metadata or {}).get("usage")
        usage_tokens = _usage_total_tokens(usage_meta if isinstance(usage_meta, dict) else {})
        if usage_tokens > 0:
            prev_used = safe_int(task_metadata_for_meta.get("run_cumulative_llm_tokens"), default=0)
            metadata = {**(metadata or {}), "run_cumulative_llm_tokens": prev_used + usage_tokens}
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
                "host_stage_node": str(
                    (task.get("metadata") or {}).get("host_stage_node") or ""
                ),
                "worker_runner": "agent_worker_runner",
                "worker_lease_id": lease_id,
                "task_metadata_slice": {
                    key: value
                    for key, value in ((task.get("metadata") or {}).items())
                    if key in {"playbook_id", "playbook_step_index", "model_hint"}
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
        if lease_id:
            try:
                client.post_json(
                    f"{task_path}:release",
                    {
                        "lease_id": lease_id,
                        "status": "failed",
                        "actor_id": config.actor_id,
                        "reason": f"Agent worker failure report could not be recorded: {type(report_exc).__name__}",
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


_MODEL_CALL_HEARTBEAT_INTERVAL_SECONDS = 120.0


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
    target = _target_host(str(envelope.get("target") or ""))
    context_scope = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    scope = context_scope.get("scope") if isinstance(context_scope.get("scope"), dict) else {}
    for key in ("target", "host", "ip", "url"):
        if not target:
            target = _target_host(str(scope.get(key) or ""))
    if target:
        return Scope(allowed_hosts=(target,), denied_hosts=fallback.denied_hosts, allow_subnet_targets=False, max_hosts_per_run=1)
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


def _envelope_attack_channels(envelope: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    context_refs = envelope.get("context_refs") if isinstance(envelope.get("context_refs"), dict) else {}
    channels = context_refs.get("attack_channels")
    if not isinstance(channels, list):
        return ()
    return tuple(item for item in channels if isinstance(item, dict))


def _proof_channel_module_key(value: str) -> str:
    """Canonical module key used only to check proof-loop coverage (never to
    declare findings). Distinguishes e.g. sqli from sqli_blind and
    xss_reflected from xss_stored so one confirmation cannot cover a sibling."""
    t = str(value or "").lower().replace("_", "-")
    if "interface" in t:
        return ""
    if "sqli" in t and "blind" in t:
        return "sqli_blind"
    if "sqli" in t:
        return "sqli"
    if "xss-s" in t or ("xss" in t and "stored" in t):
        return "xss_stored"
    if "xss-r" in t or ("xss" in t and ("reflect" in t or "echo" in t)):
        return "xss_reflected"
    if "xss-d" in t or "dom" in t:
        return "xss_dom"
    if "xss" in t:
        return "xss"
    if "command" in t or "cmdi" in t or "rce" in t or "exec" in t:
        return "command_injection"
    if "csrf" in t:
        return "csrf"
    if "lfi" in t or "-fi" in t or "/fi" in t or "file-inclusion" in t or "path-traversal" in t:
        return "lfi"
    if "upload" in t:
        return "file_upload"
    if "brute" in t:
        return "brute"
    if "csp" in t:
        return "csp"
    if "phpinfo" in t:
        return "phpinfo"
    if "weak-session" in t or "weak-id" in t or "weak_id" in t:
        return "weak_session"
    if "captcha" in t:
        return "captcha"
    if "open-redirect" in t or "redirect" in t:
        return "open_redirect"
    if "config" in t or "backup" in t:
        return "config_backup"
    if "autoindex" in t or "directory" in t:
        return "autoindex"
    if "header" in t:
        return "missing_headers"
    if "security-level" in t:
        return "security_level"
    if "setup" in t:
        return "setup_unauth"
    if "credential" in t or "auth" in t or "login" in t:
        return "default_credentials"
    return ""


def _proof_channel_normalized_token(value: str) -> str:
    """Strip candidate:/finding: prefixes and hash suffixes so a channel id
    matches downgrade/refuted verdicts that cite the bare id."""
    t = str(value or "").strip().lower()
    for prefix in ("candidate:", "finding:", "work_order:"):
        if t.startswith(prefix):
            t = t[len(prefix):]
            break
    return re.sub(r"-[0-9a-f]{6,}$", "", t)


def _proof_node_coverage_problems(
    envelope: dict[str, Any],
    parsed: dict[str, Any],
    structured_refs: dict[str, Any],
    repair_actions: list[str],
) -> list[str]:
    """Channels in the proof-loop workbench that received no verdict.

    A channel is covered when it is confirmed (command_primitive/l4/l5 refs,
    matched by canonical module key), explicitly refuted (refuted_refs), or
    downgraded with a reason (repair_actions). Missing verdicts are a coverage
    failure so the node must retry instead of silently skipping modules."""
    channels = _envelope_attack_channels(envelope)
    if not channels:
        return []
    confirmed_keys = set()
    for key in ("command_primitive_refs", "l4_control_refs", "l5_impact_refs"):
        for ref in _strings(structured_refs.get(key)):
            confirmed_keys.add(_proof_channel_module_key(ref))
    refuted = _strings(parsed.get("refuted_refs") or structured_refs.get("refuted_refs"))
    refuted_norms = {_proof_channel_normalized_token(r) for r in refuted}
    refuted_keys = {_proof_channel_module_key(r) for r in refuted}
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
        if not key:
            continue
        norm = _proof_channel_normalized_token(fid)
        if norm and norm in refuted_norms:
            continue
        if key in refuted_keys:
            continue
        if norm and norm in downgrade_blob:
            if key in downgrade_ok:
                continue
            problems.append("exploit_channel_downgraded:" + (fid or title or key))
            continue
        if url and (url in downgrade_blob):
            if key in downgrade_ok:
                continue
            problems.append("exploit_channel_downgraded:" + (fid or title or key))
            continue
        if key in confirmed_keys:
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
    if not channels:
        return []
    l3_norms = {_proof_channel_normalized_token(r) for r in _strings(structured_refs.get("l3_candidate_refs"))}
    refuted = _strings(parsed.get("refuted_refs") or structured_refs.get("refuted_refs"))
    refuted_norms = {_proof_channel_normalized_token(r) for r in refuted}
    verdict_norms: set[str] = set()
    verdict_urls: set[str] = set()
    verdicts = parsed.get("channel_verdicts")
    if isinstance(verdicts, list):
        for item in verdicts:
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or "").strip().lower()
            if status not in {"accepted", "confirmed", "refuted", "unresolved", "rejected", "needs_evidence"}:
                continue
            cid = str(item.get("channel") or item.get("channel_id") or item.get("finding_id") or "").strip().lower()
            if cid:
                verdict_norms.add(_proof_channel_normalized_token(cid))
                verdict_urls.add(cid)
    downgrade_blob = " ".join(str(a) for a in repair_actions).lower()
    problems: list[str] = []
    for ch in channels:
        fid = str(ch.get("finding_id") or "").strip().lower()
        title = str(ch.get("title") or "").strip().lower()
        url = str(ch.get("url") or "").strip().lower()
        norm = _proof_channel_normalized_token(fid) or _proof_channel_normalized_token(title)
        if norm and (norm in l3_norms or norm in refuted_norms or norm in verdict_norms or norm in downgrade_blob):
            continue
        if url and (url in verdict_urls or url in downgrade_blob):
            continue
        problems.append(fid or title or url or norm or "?")
    return problems


def _uncovered_attack_channels(
    channels: tuple[dict[str, Any], ...],
    work_orders: list[dict[str, Any]],
) -> tuple[dict[str, Any], ...]:
    """Return handed-off channels that have no covering L2 work order."""

    covered_finding_ids = {
        str(order.get("channel_finding_id") or "").strip()
        for order in work_orders
        if isinstance(order, dict) and str(order.get("channel_finding_id") or "").strip()
    }
    covered_urls: set[str] = set()
    for order in work_orders:
        if not isinstance(order, dict):
            continue
        for key in ("channel_url", "objective", "validation_strategy"):
            value = str(order.get(key) or "")
            if value:
                covered_urls.add(value.strip().lower())
    uncovered: list[dict[str, Any]] = []
    for channel in channels:
        finding_id = str(channel.get("finding_id") or "").strip()
        url = str(channel.get("url") or "").strip().lower()
        if finding_id and finding_id in covered_finding_ids:
            continue
        if url and any(url in haystack or haystack in url for haystack in covered_urls):
            continue
        uncovered.append(channel)
    return tuple(uncovered)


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
    if str(failure_attribution.get("category") or "") != "structured_output_invalid":
        return None
    previous_attempts = safe_int(task_metadata.get("contract_failure_count"), default=0)
    total_turns_consumed = safe_int(task_metadata.get("total_turns_consumed"), default=0) + max(1, turn_index)
    if previous_attempts >= MAX_CONTRACT_AUTO_RETRIES or total_turns_consumed >= config.max_total_turns_per_task:
        return None
    attempt = previous_attempts + 1
    blockers = tuple(_strings(failure_attribution.get("blockers")))
    missing_hint = ", ".join(blockers) if blockers else str(
        failure_attribution.get("category") or "the required output contract"
    )
    # A retry that needs NEW target-facing observations (missing channel
    # verdicts, evidence refs, coverage) must allow tool calls: repair-only
    # mode disables tools, so the model can never produce the missing proof
    # and the node closes unresolved. Pure shape/format failures can stay
    # repair-only (the model already has the observations).
    needs_evidence = any(
        marker in missing_hint
        for marker in (
            "verdicts",
            "evidence",
            "coverage",
            "candidate_without",
            "refs_missing",
            "missing_refs",
            "work_order",
            "channel",
        )
    )
    return {
        "retry": True,
        "attempt": attempt,
        "total_turns_consumed": total_turns_consumed,
        "missing_contract_hint": missing_hint,
        "refresh_context": attempt >= 2,
        "repair_only": not needs_evidence,
        "summary": _localized(
            envelope,
            (
                f"输出契约校验未通过（缺少 {missing_hint}），Agent 将自动重试"
                f"（第 {attempt}/{MAX_CONTRACT_AUTO_RETRIES} 次），任务保持可认领，无需人工介入。"
            ),
            (
                f"Structured output contract check failed (missing {missing_hint}); the Agent retries "
                f"automatically (attempt {attempt}/{MAX_CONTRACT_AUTO_RETRIES}) and the task stays "
                "claimable without operator intervention."
            ),
        ),
        "next_action": _localized(
            envelope,
            (
                f"下一段执行将携带契约纠正指令自动重试；连续 {MAX_CONTRACT_AUTO_RETRIES} 次仍失败"
                "或达到总轮次预算后才转人工。"
            ),
            (
                f"The next claim retries with a contract-correction instruction; only "
                f"{MAX_CONTRACT_AUTO_RETRIES} consecutive failures or the total turn budget escalate "
                "to a human gate."
            ),
        ),
    }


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
    if wants_operator:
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
    normalized["status"] = "completed"
    normalized["blocker"] = ""
    normalized["failure_attribution"] = {
        **dict(normalized.get("failure_attribution") or {}),
        "category": "unresolved_with_repair",
        "blockers": (),
    }
    normalized["summary"] = str(normalized.get("summary") or "") + (
        " [通道以 unresolved 结论收口并携带修复计划；由证据评审决定后续处理，不再重放本节点。]"
        " [Channels closed as unresolved with a repair plan; Evidence Judge decides next steps, node is not replayed.]"
    )
    return normalized


def _normalize_final_agent_response(
    parsed: dict[str, Any],
    *,
    message: dict[str, Any],
    envelope: dict[str, Any],
    task: dict[str, Any],
) -> dict[str, Any]:
    node_id = _agent_node_id(envelope, task)
    status = str(parsed.get("status") or "completed")
    if status not in {"running", "waiting_user", "blocked", "deferred", "completed", "failed"}:
        status = "completed"
    summary = str(
        parsed.get("summary")
        or _message_content(message)
        or _localized(envelope, "Agent 节点未调用工具即已完成。", "Agent node completed without tool calls.")
    )
    next_action = str(parsed.get("next_action") or _default_next_action(status, envelope=envelope))
    blocker = str(parsed.get("blocker") or "")
    failure_attribution = _dict(parsed.get("failure_attribution"))
    repair_actions = list(_strings(parsed.get("repair_actions")))
    evidence_judgements = _dict_tuple(parsed.get("evidence_judgements") or parsed.get("judgements"))
    structured_refs = _structured_refs_from_response(parsed, envelope=envelope, task=task)
    evidence_ref_ids = _strings(parsed.get("evidence_ref_ids") or parsed.get("evidence_refs"))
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
            evidence_ref_ids = _dedupe_strings(evidence_ref_ids)
    metadata: dict[str, Any] = {
        "agent_final_response_normalized": True,
        "agent_final_node_id": node_id,
        "learned_payloads": list(structured_refs.get("learned_payloads") or ()),
    }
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
        metadata["agent_work_orders"] = redact_secrets(
            parsed.get("work_orders") or parsed.get("attack_work_orders")
        )
    if isinstance(parsed.get("hypotheses"), list):
        metadata["agent_hypotheses"] = redact_secrets(parsed["hypotheses"])
    worker_kind = str(task.get("worker_kind") or "")
    skill_refs = _strings(
        (envelope.get("context_refs") or {}).get("skill_refs")
        if isinstance(envelope.get("context_refs"), dict)
        else ()
    )
    if skill_refs:
        metadata["applied_skill_refs"] = list(skill_refs)
    if worker_kind == "skill_distiller":
        skill_draft = parsed.get("skill_draft") if isinstance(parsed.get("skill_draft"), dict) else None
        distillation_basis = parsed.get("distillation_basis") if isinstance(parsed.get("distillation_basis"), dict) else {}
        invalid_name = False
        if skill_draft:
            draft_name = str(skill_draft.get("name") or "").strip()
            # G32: distilled skills must carry a stable lowercase
            # ``distilled-`` prefixed name so source/kind is self-describing.
            valid_name = draft_name.startswith("distilled-") and bool(
                re.fullmatch(r"[a-z0-9][a-z0-9._-]*", draft_name)
            )
            if not valid_name:
                invalid_name = True
                skill_draft = None
        if skill_draft:
            metadata["skill_draft_candidate"] = redact_secrets(skill_draft)
            metadata["skill_distillation_basis"] = redact_secrets(distillation_basis)
        elif status == "completed":
            status = "deferred"
            summary = _localized(
                envelope,
                "Skill Distiller 未返回必需的结构化 skill_draft 提案。",
                "Skill Distiller did not return the required structured skill_draft proposal.",
            )
            next_action = _localized(
                envelope,
                "请携带 evidence/tool/checkpoint 引用重试 Distiller，并输出 Skill 契约。",
                "Retry the Distiller with evidence/tool/checkpoint refs and emit the Skill output contract.",
            )
            blocker = blocker or "skill_draft_contract_missing"
            if invalid_name:
                blocker = "skill_name_invalid"
                summary = _localized(
                    envelope,
                    "Skill Distiller 名称不符合规范：必须为 distilled- 前缀的小写点线连字符命名。",
                    "Skill Distiller name is invalid: use a lowercase distilled- prefixed dotted/dashed name.",
                )
                next_action = _localized(
                    envelope,
                    "将 skill_draft.name 改为 distilled- 前缀的小写命名后重试。",
                    "Rename skill_draft.name with the distilled- prefix and retry.",
                )
            failure_attribution = {
                **failure_attribution,
                # A verdict contract violation is always a structured-output
                # failure: _contract_retry_plan must own the bounded re-claim
                # with corrective instructions. Preserving a pre-existing
                # category here previously let the deferral mapper close the
                # node as unresolved-with-repair and skip web_access deep tests.
                "category": "structured_output_invalid",
                "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), blocker)),
            }
            repair_actions = list(
                _dedupe_strings(
                    (
                        *repair_actions,
                        "emit_structured_skill_draft",
                        *(["rename_skill_draft_to_distilled_naming"] if invalid_name else []),
                    )
                )
            )
    elif worker_kind == "skill_reviewer":
        verdict = parsed.get("review_verdict") if isinstance(parsed.get("review_verdict"), dict) else None
        if verdict:
            metadata["skill_review_verdict"] = redact_secrets(verdict)
            metadata["skill_name"] = str(parsed.get("skill_name") or task.get("metadata", {}).get("skill_name") or "")
        elif status == "completed":
            status = "deferred"
            summary = _localized(
                envelope,
                "Skill Reviewer 未返回必需的结构化 review_verdict。",
                "Skill Reviewer did not return the required structured review_verdict.",
            )
            next_action = _localized(
                envelope,
                "请使用明确的证据链、脱敏和泛化检查重试独立审核。",
                "Retry the independent review with explicit evidence trace, redaction and generalization checks.",
            )
            blocker = blocker or "skill_review_contract_missing"
            failure_attribution = {
                **failure_attribution,
                "category": failure_attribution.get("category") or "structured_output_invalid",
                "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), blocker)),
            }
            repair_actions = list(_dedupe_strings((*repair_actions, "emit_structured_skill_review_verdict")))
    elif worker_kind == "passive_recon":
        discoveries = parsed.get("asset_discoveries") or parsed.get("discoveries")
        if isinstance(discoveries, list):
            metadata["asset_discoveries_candidate"] = redact_secrets(discoveries)
        elif status == "completed":
            # Discovery is an enrichment lane: the deterministic bootstrap
            # already ingests candidates before this LLM worker runs.  A
            # missing discoveries contract is closed with a warning instead of
            # deferring (an empty discovery result is also a valid outcome).
            status = "completed"
            summary = _localized(
                envelope,
                "Passive Recon 未输出 asset_discoveries；已按确定性引导的候选收口，不阻塞流程。",
                "Passive Recon did not emit asset_discoveries; closed from the deterministic bootstrap candidates without blocking.",
            )
            next_action = _localized(
                envelope,
                "后续节点继续使用已引导的候选资产。",
                "Later nodes continue from the bootstrapped candidate assets.",
            )
            metadata["asset_discoveries_degraded"] = True
            repair_actions = list(_dedupe_strings((*repair_actions, "emit_structured_asset_discoveries_if_more_evidence")))
    elif worker_kind == "dns_ownership":
        discoveries = parsed.get("asset_discoveries") or parsed.get("discoveries")
        ownership_conclusions = parsed.get("ownership_conclusions")
        if isinstance(discoveries, list):
            metadata["asset_discoveries_candidate"] = redact_secrets(discoveries)
        if isinstance(ownership_conclusions, list):
            metadata["ownership_conclusions_candidate"] = redact_secrets(ownership_conclusions)
        if status == "completed" and not isinstance(discoveries, list):
            status = "completed"
            summary = _localized(
                envelope,
                "Dns Ownership 未输出 asset_discoveries；已按确定性引导的候选收口，不阻塞流程。",
                "Dns Ownership did not emit asset_discoveries; closed from the deterministic bootstrap candidates without blocking.",
            )
            next_action = _localized(
                envelope,
                "后续节点继续使用已引导的候选资产。",
                "Later nodes continue from the bootstrapped candidate assets.",
            )
            metadata["asset_discoveries_degraded"] = True
            repair_actions = list(_dedupe_strings((*repair_actions, "emit_structured_asset_discoveries_if_more_evidence")))
        elif status == "completed" and not isinstance(ownership_conclusions, list):
            status = "completed"
            summary = _localized(
                envelope,
                "Dns Ownership 未输出 ownership_conclusions；已降级为未完成归属标注，不阻塞流程。",
                "Dns Ownership did not emit ownership_conclusions; degraded to unassigned ownership without blocking.",
            )
            next_action = _localized(
                envelope,
                "后续节点可在证据充足时补充归属结论。",
                "Later nodes may supplement ownership conclusions when evidence is sufficient.",
            )
            metadata["ownership_conclusions_degraded"] = True
            repair_actions = list(_dedupe_strings((*repair_actions, "emit_structured_ownership_conclusions_if_more_evidence")))
    elif worker_kind in {"web_surface", "technology_waf", "safe_validation"}:
        assessment = parsed.get("web_assessment") if isinstance(parsed.get("web_assessment"), dict) else None
        if assessment:
            metadata["web_assessment_candidate"] = redact_secrets(assessment)
        elif status == "completed":
            # The web_assessment object is an OPTIONAL enrichment: the
            # deterministic bootstrap already records surface facts, and the
            # control plane assembles the durable assessment from those
            # records plus the model's candidate_findings.  Missing it must
            # not defer the worker or burn contract retries.
            status = "completed"
            summary = _localized(
                envelope,
                f"{worker_kind} 未输出 web_assessment 对象；已按已记录的观测与候选发现收口，不阻塞交接。",
                f"{worker_kind} did not emit a web_assessment object; the assessment was closed from recorded observations and candidate findings without blocking handoff.",
            )
            next_action = _localized(
                envelope,
                "后续节点可使用已记录的 surface 事实与候选发现继续验证。",
                "Later nodes may continue validation from the recorded surface facts and candidate findings.",
            )
            metadata["web_assessment_degraded"] = True
            repair_actions = list(_dedupe_strings((*repair_actions, "emit_structured_web_assessment_if_more_evidence")))
    elif worker_kind == "attack_correlator":
        paths = parsed.get("attack_paths") if isinstance(parsed.get("attack_paths"), list) else None
        if isinstance(paths, list):
            metadata["attack_paths_candidate"] = redact_secrets(paths)
        elif status == "completed":
            # Attack correlation is an enrichment lane, not a Stage 1 gate.
            # A missing attack_paths contract must degrade to an empty
            # hypothesis set with a warning instead of deferring and burning
            # contract retries that replay the whole probe loop.
            status = "completed"
            summary = _localized(
                envelope,
                "Attack Correlator 未返回 attack_paths；已降级为空攻击链假设，不阻塞 Stage 1 交接。",
                "Attack Correlator returned no attack_paths; degraded to an empty hypothesis set without blocking Stage 1 handoff.",
            )
            next_action = _localized(
                envelope,
                "后续节点可在新增证据后重新生成攻击链假设。",
                "Later nodes may regenerate attack-chain hypotheses after new evidence arrives.",
            )
            metadata["attack_paths_degraded"] = True
            repair_actions = list(_dedupe_strings((*repair_actions, "emit_structured_attack_paths")))
    elif worker_kind == "evidence_judge":
        task_metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        expected_refs = _dedupe_strings(
            task_metadata.get("input_evidence_refs") or task.get("evidence_refs") or ()
        )[:12]
        returned_refs = _dedupe_strings(
            tuple(
                judgement.get("evidence_id")
                for judgement in evidence_judgements
                if isinstance(judgement, dict)
            )
        )
        missing_refs = tuple(ref for ref in expected_refs if ref not in returned_refs)
        if status == "completed" and missing_refs:
            # Evidence Judge must never block the flow over missing per-ref
            # judgements: the safe default is "not promoted".  Auto-fill
            # un-judged refs with needs_evidence and continue; explicit
            # judgements for the rest are still honored.
            auto_judgements = tuple(
                {
                    "evidence_id": ref,
                    "verdict": "needs_evidence",
                    "level": "needs_evidence",
                    "reason": "auto: no explicit judgement provided; evidence stays un-promoted",
                    "confidence": 0.0,
                }
                for ref in missing_refs
            )
            evidence_judgements = (*evidence_judgements, *auto_judgements)
            metadata["judge_auto_filled_refs"] = list(missing_refs)
            summary = _localized(
                envelope,
                f"Evidence Judge 对 {len(expected_refs)} 条输入证据中的 {len(missing_refs)} 条未显式判定，已按 needs_evidence 安全默认补齐（不升级任何证据）。",
                f"Evidence Judge left {len(missing_refs)} of {len(expected_refs)} input evidence refs un-judged; auto-filled as needs_evidence (no promotion).",
            )
            next_action = _localized(
                envelope,
                "后续在证据更充分时可重新提交显式判定。",
                "Explicit judgements can be re-submitted later when evidence is stronger.",
            )
            repair_actions = list(
                _dedupe_strings((*repair_actions, "judge_remaining_refs_explicitly_if_more_evidence"))
            )
    mode_change_request = parsed.get("mode_change_request")
    if mode_change_request and status == "completed":
        metadata["mode_change_request"] = redact_secrets(mode_change_request)
        status = "waiting_user"
        summary = _localized(
            envelope,
            "Agent 请求切换风险模式以继续目标侧执行，已暂停等待操作员审批。",
            "The Agent requested a risk-mode change to continue target-side execution; the task paused for operator approval.",
        )
        next_action = _localized(
            envelope,
            "请审核 mode_change_request 的理由与范围；批准后切换 manual_review/open_mode 并继续，或拒绝后让 Agent 换用低风险替代方案。",
            "Review the mode_change_request rationale and scope; approve to switch manual_review/open_mode and continue, or reject so the Agent uses a lower-risk alternative.",
        )
        blocker = blocker or "mode_change_request_pending"
        failure_attribution = {
            **failure_attribution,
            "category": failure_attribution.get("category") or "risk_mode_escalation",
            "blockers": _dedupe_strings(
                (*_strings(failure_attribution.get("blockers")), "mode_change_request_pending")
            ),
            "mode_change_request": redact_secrets(mode_change_request),
        }
    proposed_probe_specs = parsed.get("proposed_probe_specs")
    if isinstance(proposed_probe_specs, list):
        cleaned: list[dict[str, Any]] = []
        for item in proposed_probe_specs:
            if not isinstance(item, dict):
                continue
            cleaned.append(
                {
                    "class": str(item.get("class") or "").strip()[:100],
                    "probe_template": str(item.get("probe_template") or "")[:4000],
                    "verdict_markers": [str(m)[:64] for m in (item.get("verdict_markers") or ())],
                    "category": str(item.get("category") or "")[:100],
                    "cwe": str(item.get("cwe") or "")[:40],
                    "risk_level": str(item.get("risk_level") or "medium")[:40],
                    "evidence_standard": str(item.get("evidence_standard") or "")[:600],
                    "reason": str(item.get("reason") or "")[:600],
                    "source_engagement": str(envelope.get("engagement_id") or ""),
                }
            )
        if cleaned:
            metadata["proposed_probe_specs"] = cleaned
    for key, values in structured_refs.items():
        if values:
            metadata[key] = list(values)
    if evidence_ref_ids:
        metadata["evidence_ref_ids"] = list(evidence_ref_ids)

    if node_id == "l2_hypothesis_generation" and status == "completed" and not (
        structured_refs.get("hypothesis_refs") or structured_refs.get("work_order_refs")
    ):
        status = "deferred"
        summary = _localized(
            envelope,
            "Host L2 最终响应未包含 hypothesis_refs 或 work_order_refs。",
            "Host L2 final response did not include hypothesis_refs or work_order_refs.",
        )
        next_action = _localized(
            envelope,
            "请结合 Knowledge/Skill 上下文进行反思，并输出边界明确的 Host 假设与工作单。",
            "Reflect with Knowledge/Skill context and emit bounded Host hypotheses/work orders.",
        )
        failure_attribution = {
            **failure_attribution,
            "category": (
                "structured_output_invalid"
                if not str(failure_attribution.get("category") or "").strip()
                else str(failure_attribution.get("category") or "")
            ),
            "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), "host_l2_hypothesis_refs_missing")),
        }
        repair_actions = list(_dedupe_strings((*repair_actions, "emit_structured_hypothesis_refs", "emit_attack_work_order_refs")))
        blocker = blocker or "host_l2_hypothesis_refs_missing"

    if node_id == "l2_hypothesis_generation" and status == "completed":
        channels = _envelope_attack_channels(envelope)
        if channels:
            work_orders = list(parsed.get("work_orders")) if isinstance(parsed.get("work_orders"), list) else []
            missing_channels = _uncovered_attack_channels(channels, work_orders)
            if missing_channels:
                status = "deferred"
                missing_labels = ", ".join(
                    f"{ch.get('finding_id') or ch.get('category') or ch.get('url') or '?'}"
                    for ch in missing_channels[:6]
                )
                summary = _localized(
                    envelope,
                    f"Host L2 未为交接的攻击通道生成验证工作单（缺少：{missing_labels}）。",
                    f"Host L2 did not emit validation work orders for handed-off attack channels (missing: {missing_labels}).",
                )
                next_action = _localized(
                    envelope,
                    "请为每个交接通道输出 work_order，并明确验证工具与所需模式（sqlmap/nuclei/burp/curl/ffuf）。",
                    "Emit one work_order per handed-off channel naming the validation tool and required mode.",
                )
                failure_attribution = {
                    **failure_attribution,
                    "category": "structured_output_invalid",
                    "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), "host_l2_channels_uncovered")),
                    "missing_channels": [
                        {
                            key: ch.get(key)
                            for key in ("finding_id", "category", "channel_type", "url", "param", "method")
                            if ch.get(key)
                        }
                        for ch in missing_channels[:10]
                    ],
                }
                repair_actions = list(
                    _dedupe_strings((*repair_actions, "emit_one_work_order_per_handed_off_channel"))
                )
                blocker = blocker or "host_l2_channels_uncovered"

    if node_id == "l3_safe_validation" and status == "completed" and structured_refs.get("l3_candidate_refs") and not evidence_ref_ids:
        status = "deferred"
        summary = _localized(
            envelope,
            "Host L3 最终响应包含候选验证引用，但缺少绑定目标的 EvidenceReference ID。",
            "Host L3 final response included candidate validation refs without target-bound EvidenceReference ids.",
        )
        next_action = _localized(
            envelope,
            "请绑定准确的输出、callback、readback 或模板证据，然后由 Evidence Judge 重新评估。",
            "Bind exact output/callback/readback/template evidence, then ask Evidence Judge to re-evaluate.",
        )
        failure_attribution = {
            **failure_attribution,
            "category": (
                "structured_output_invalid"
                if not str(failure_attribution.get("category") or "").strip()
                else str(failure_attribution.get("category") or "")
            ),
            "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), "host_l3_candidate_without_evidence_ref")),
        }
        repair_actions = list(_dedupe_strings((*repair_actions, "bind_l3_candidate_to_evidence_ref")))
        blocker = blocker or "host_l3_candidate_without_evidence_ref"

    if node_id in {"web_existence_validation", "web_access_validation"} and status == "completed":
        verdicts = parsed.get("channel_verdicts")
        if not isinstance(verdicts, list):
            problems = (("channel_verdicts_missing", "channel_verdicts must be a list for every handed-off channel"),)
        else:
            problems = _channel_verdict_minimum_effort_problems(verdicts)
        if problems:
            status = "deferred"
            summary = _localized(
                envelope,
                "Web 通道判定缺少最低努力证据：refuted 需要工具证据与替代尝试，unresolved 必须携带修复动作。",
                "Web channel verdicts lack minimum-effort evidence: refuted needs tool evidence + attempted alternatives, unresolved must carry repair_actions.",
            )
            next_action = _localized(
                envelope,
                "对每个通道补上有界探测工具证据与替代尝试，或为 unresolved 通道明确下一步工具/参数/会话/方法变化后再重试。",
                "Attach bounded probe tool evidence and attempted alternatives per refuted channel, or state the next tool/params/session/method change for unresolved channels, then retry.",
            )
            blocker = blocker or "channel_verdict_minimum_effort_not_met"
            failure_attribution = {
                **failure_attribution,
                "category": failure_attribution.get("category") or "structured_output_invalid",
                "blockers": _dedupe_strings(
                    (*_strings(failure_attribution.get("blockers")), "channel_verdict_minimum_effort_not_met")
                ),
                "channel_verdict_problems": [f"{code}: {detail}" for code, detail in problems[:6]],
            }
            repair_actions = list(
                _dedupe_strings(
                    (
                        *repair_actions,
                        "attach_bounded_probe_evidence_and_alternatives_before_refuting",
                        "attach_repair_actions_to_unresolved_verdicts",
                    )
                )
            )

    if node_id == "poc_strategy_selection" and status == "completed" and not structured_refs.get("poc_strategy_refs"):
        status = "deferred"
        summary = _localized(
            envelope,
            "Host PoC strategy 最终响应未包含 poc_strategy_refs。",
            "Host PoC strategy final response did not include poc_strategy_refs.",
        )
        next_action = _localized(
            envelope,
            "请结合 L3 证据与 Knowledge/Skill 上下文反思，并输出明确的 PoC/tool/helper 策略引用。",
            "Reflect with L3 evidence, Knowledge/Skill context and emit explicit PoC/tool/helper strategy refs.",
        )
        failure_attribution = {
            **failure_attribution,
            "category": failure_attribution.get("category") or "strategy_selection",
            "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), "host_poc_strategy_refs_missing")),
        }
        repair_actions = list(_dedupe_strings((*repair_actions, "emit_poc_strategy_refs", "bind_strategy_to_evidence_standard")))
        blocker = blocker or "host_poc_strategy_refs_missing"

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
    if node_id in strict_proof_nodes and status == "completed":
        ref_key, accepted_levels, missing_blocker, repair_action = strict_proof_nodes[node_id]
        proof_refs = structured_refs.get(ref_key) or ()
        evidence_bound = bool(evidence_ref_ids or _accepted_evidence_judgement_refs(evidence_judgements, accepted_levels))
        if not proof_refs:
            status = "deferred"
            summary = _localized(
                envelope,
                f"Host {node_id} 最终响应未包含 {ref_key}。",
                f"Host {node_id} final response did not include {ref_key}.",
            )
            next_action = _localized(
                envelope,
                "请继续 Host proof-loop，只有在获得绑定目标的证据后才输出结构化 proof refs。",
                "Continue the Host proof-loop and emit structured proof refs only after target-bound evidence is available.",
            )
            failure_attribution = {
                **failure_attribution,
                "category": (
                    "structured_output_invalid"
                    if not str(failure_attribution.get("category") or "").strip()
                    else str(failure_attribution.get("category") or "")
                ),
                "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), f"{ref_key}_missing")),
            }
            repair_actions = list(_dedupe_strings((*repair_actions, repair_action)))
            blocker = blocker or f"{ref_key}_missing"
        elif not evidence_bound:
            status = "deferred"
            summary = _localized(
                envelope,
                f"Host {node_id} 最终响应包含 {ref_key}，但缺少绑定目标的证据引用。",
                f"Host {node_id} final response included {ref_key} without target-bound evidence refs.",
            )
            next_action = _localized(
                envelope,
                "请绑定准确的 callback/readback/session/before-after 证据，然后由 Evidence Judge 重新评估。",
                "Bind exact callback/readback/session/before-after evidence, then ask Evidence Judge to re-evaluate.",
            )
            failure_attribution = {
                **failure_attribution,
                "category": (
                    "structured_output_invalid"
                    if not str(failure_attribution.get("category") or "").strip()
                    else str(failure_attribution.get("category") or "")
                ),
                "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), missing_blocker)),
            }
            repair_actions = list(_dedupe_strings((*repair_actions, repair_action)))
            blocker = blocker or missing_blocker
        if status == "completed":
            coverage_problems = _proof_node_coverage_problems(envelope, parsed, structured_refs, repair_actions)
            if coverage_problems:
                status = "deferred"
                summary = _localized(
                    envelope,
                    f"Host {node_id} 仍有渠道缺少裁决：" + "、".join(coverage_problems[:6]) + "。",
                    f"Host {node_id} left channels without verdicts: " + "; ".join(coverage_problems[:6]) + ".",
                )
                next_action = _localized(
                    envelope,
                    "对每个未裁决渠道输出 confirmed（proof ref + 绑定证据）、refuted（refuted_refs + 负向证据）"
                    "或 downgrade_to_evidence_only:<channel-id>:reason=<理由>；不要跳过任何渠道。",
                    "Emit a verdict for every channel: confirmed (proof ref + bound evidence), refuted "
                    "(refuted_refs + negative evidence), or downgrade_to_evidence_only:<channel-id>:reason=<why>; "
                    "do not skip any channel.",
                )
                failure_attribution = {
                    **failure_attribution,
                    "category": failure_attribution.get("category") or "coverage_incomplete",
                    "blockers": _dedupe_strings(
                        (*_strings(failure_attribution.get("blockers")), "proof_channel_coverage_incomplete")
                    ),
                    "unverdict_channels": list(coverage_problems[:10]),
                }
                repair_actions = list(
                    _dedupe_strings((*repair_actions, "emit_channel_verdict_for_every_attack_channel"))
                )
                blocker = blocker or "proof_channel_coverage_incomplete"
    if node_id in {"web_access_validation", "l3_safe_validation"} and status == "completed":
        l3_problems = _l3_coverage_problems(envelope, parsed, structured_refs, repair_actions)
        if l3_problems:
            status = "deferred"
            summary = _localized(
                envelope,
                f"Host {node_id} 有渠道未给出 L3 裁决：" + "、".join(l3_problems[:6]) + "。",
                f"Host {node_id} left channels without L3 verdicts: " + "; ".join(l3_problems[:6]) + ".",
            )
            next_action = _localized(
                envelope,
                "请为每个已登记渠道输出 l3_candidate_refs（带绑定证据）、refuted_refs（负向证据），或 channel_verdicts "
                "（accepted/refuted/unresolved + 修复计划）；不要跳过任何渠道。",
                "Emit l3_candidate_refs (with bound evidence), refuted_refs (negative evidence), or channel_verdicts "
                "(accepted/refuted/unresolved + repair plan) for every registered channel; do not skip any.",
            )
            failure_attribution = {
                **failure_attribution,
                "category": failure_attribution.get("category") or "coverage_incomplete",
                "blockers": _dedupe_strings(
                    (*_strings(failure_attribution.get("blockers")), "l3_channel_coverage_incomplete")
                ),
                "unverdict_channels": list(l3_problems[:10]),
            }
            repair_actions = list(_dedupe_strings((*repair_actions, "emit_l3_verdict_for_every_channel")))
            blocker = blocker or "l3_channel_coverage_incomplete"

    if node_id == "host_evidence_judge":
        judge_feedback = _evidence_judge_feedback(evidence_judgements)
        if judge_feedback:
            metadata["evidence_judge_feedback"] = judge_feedback
            repair_actions = list(_dedupe_strings((*repair_actions, *judge_feedback["repair_actions"])))
            if judge_feedback["blockers"] and status == "completed":
                status = "deferred"
                summary = _localized(
                    envelope,
                    "Host Evidence Judge 发现证据缺口或下调了证明等级；proof-loop 必须先修复证据，或保留下调后的等级再继续。",
                    "Host Evidence Judge found evidence gaps or downgraded proof claims; the proof-loop must repair "
                    "or preserve the downgraded evidence level before continuing.",
                )
                next_action = _localized(
                    envelope,
                    "请携带 Evidence Judge 的降级或需补证反馈进入 Host repair reflection，并在再次提升等级前绑定准确的目标侧证据。",
                    "Route to Host repair reflection with the Evidence Judge downgrade/needs-evidence feedback and "
                    "bind exact target-side evidence before retrying promotion.",
                )
                failure_attribution = {
                    **failure_attribution,
                    "category": failure_attribution.get("category") or "evidence_gap",
                    "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), *judge_feedback["blockers"])),
                }
                blocker = blocker or judge_feedback["blockers"][0]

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
        metadata["eval_report"] = redact_secrets(eval_report)
    elif status == "completed" and worker_kind in _EVAL_REPORT_WORKER_KINDS:
        status = "deferred"
        summary = _localized(
            envelope,
            "结论节点未返回统一评估报告 eval_report。",
            "Conclusion node did not return the required eval_report.",
        )
        next_action = _localized(
            envelope,
            "重新生成并输出 eval_report（verdict/evidence_refs/threshold_met/repair_hint）。",
            "Regenerate and emit eval_report (verdict/evidence_refs/threshold_met/repair_hint).",
        )
        blocker = blocker or "eval_report_contract_missing"
        failure_attribution = {
            **failure_attribution,
            "category": failure_attribution.get("category") or "structured_output_invalid",
            "blockers": _dedupe_strings(
                (*_strings(failure_attribution.get("blockers")), "eval_report_contract_missing")
            ),
        }
        repair_actions = list(_dedupe_strings((*repair_actions, "emit_eval_report")))

    if status in {"blocked", "deferred", "failed"} and not failure_attribution.get("category"):
        failure_attribution["category"] = "no_progress"
    if repair_actions:
        metadata["repair_actions"] = list(_dedupe_strings(repair_actions))
    failure_blockers = _strings(failure_attribution.get("blockers"))
    if not blocker and failure_blockers:
        blocker = failure_blockers[0]
    return {
        "status": status,
        "summary": _bounded_text(summary, 2000),
        "next_action": _bounded_text(next_action, 1200),
        "blocker": blocker,
        "evidence_judgements": evidence_judgements,
        "failure_attribution": failure_attribution,
        "repair_actions": tuple(_dedupe_strings(repair_actions)),
        "metadata": metadata,
    }


def _channel_verdict_minimum_effort_problems(verdicts: list[dict[str, Any]]) -> tuple[tuple[str, str], ...]:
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
        channel = str(verdict.get("channel_finding_id") or f"channel[{index}]")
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
    return tuple(dict.fromkeys(problems))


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
        "l3_candidate_refs": [],
        "candidate_finding_refs": [],
        "poc_strategy_refs": [],
        "command_primitive_refs": [],
        "l4_control_refs": [],
        "l5_impact_refs": [],
        "checkpoint_refs": [],
        "resume_plan_refs": [],
        "failure_attribution_refs": [],
    }
    for key in ("hypothesis_refs", "candidate_finding_refs", "l2_refs"):
        refs["hypothesis_refs"].extend(_strings(parsed.get(key)))
    for key in ("work_order_refs", "attack_work_order_refs"):
        refs["work_order_refs"].extend(_strings(parsed.get(key)))
    for key in ("web_existence_refs", "web_existence"):
        refs["web_existence_refs"].extend(_strings(parsed.get(key)))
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
        refs["web_access_refs"].extend(_strings(parsed.get(key)))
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
    for verdict in _dict_tuple(parsed.get("channel_verdicts")):
        if str(verdict.get("verdict") or "").strip().lower() != "confirmed":
            continue
        confirmed_ref = str(verdict.get("evidence_ref") or verdict.get("evidence_id") or "").strip()
        if confirmed_ref:
            refs["web_access_refs"].append(confirmed_ref)
            refs["web_existence_refs"].append(confirmed_ref)
    for key in ("l3_candidate_refs", "validation_refs"):
        values = _strings(parsed.get(key))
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
        *_dict_tuple(observation_updates.get("web_access_validations")),
        *_dict_tuple(observation_updates.get("validation_results")),
    ):
        if str(item.get("verdict") or item.get("status") or "").strip().lower() != "confirmed":
            continue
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
    for key in ("poc_strategy_refs", "poc_refs", "strategy_refs"):
        refs["poc_strategy_refs"].extend(_strings(parsed.get(key)))
    refs["command_primitive_refs"].extend(_strings(parsed.get("command_primitive_refs")))
    refs["l4_control_refs"].extend(_strings(parsed.get("l4_control_refs")))
    refs["l5_impact_refs"].extend(_strings(parsed.get("l5_impact_refs")))
    for key in ("checkpoint_refs", "checkpoint_ids", "checkpoint_ref_ids"):
        refs["checkpoint_refs"].extend(_strings(parsed.get(key)))
    for key in ("resume_plan_refs", "resume_refs", "prepared_resume_refs"):
        refs["resume_plan_refs"].extend(_strings(parsed.get(key)))
    for key in ("failure_attribution_refs", "failure_refs", "failure_ids"):
        refs["failure_attribution_refs"].extend(_strings(parsed.get(key)))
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
        if level in {"l3", "l3_candidate", "candidate", "vulnerability_candidate"} and status in {
            "accepted",
            "candidate",
            "supported",
            "valid",
            "completed",
            "needs_evidence",
        }:
            candidate_ref = ref or _stable_ref("candidate", envelope, task, node_id, json.dumps(judgement, sort_keys=True))
            refs["l3_candidate_refs"].append(candidate_ref)
            refs["candidate_finding_refs"].append(candidate_ref)
        if level in {"command", "command_primitive"} and ref:
            refs["command_primitive_refs"].append(ref)
        if level in {"l4", "l4_control", "feedback_control", "control"} and ref:
            refs["l4_control_refs"].append(ref)
        if level in {"l5", "l5_impact", "impact"} and ref:
            refs["l5_impact_refs"].append(ref)
    string_refs = {key: _dedupe_strings(values) for key, values in refs.items() if values}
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
        "technology_waf": lambda p: isinstance(p.get("technology_assessment"), dict),
        "safe_validation": lambda p: isinstance(p.get("validation_results"), list),
        "attack_correlator": lambda p: isinstance(p.get("attack_paths"), list),
        "evidence_judge": lambda p: isinstance(p.get("evidence_judgements"), list),
        "skill_distiller": lambda p: isinstance(p.get("skill_draft"), dict),
        "skill_reviewer": lambda p: isinstance(p.get("skill_review"), dict),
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
    """

    caps = {
        "host_context_bootstrap": 4,
        "web_attack_channel_review": 4,
        "l1_service_recheck": 6,
        "l2_hypothesis_generation": 8,
        "web_existence_validation": 8,
        "l3_safe_validation": 10,
        # web_access must fit: login-handling chain + per-channel deep probes
        # (sqlmap/ffuf/browser) + verdicts. 10 was exhausted by the auth chain
        # alone, leaving injection channels unprobed before the contract was
        # emitted.
        "web_access_validation": 16,
        "host_evidence_judge": 6,
        "host_repair_reflection": 6,
        "host_report_recovery": 6,
        "poc_strategy_selection": 10,
        "command_primitive_verification": 12,
        "l4_control_validation": 12,
        "l5_impact_validation": 12,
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


def _default_next_action(status: str, *, envelope: dict[str, Any] | None = None) -> str:
    envelope = envelope or {}
    if status == "completed":
        return _localized(
            envelope,
            "继续图路由，或对已完成节点的证据进行判断。",
            "Continue graph routing or judge evidence for the completed node.",
        )
    if status == "waiting_user":
        return _localized(
            envelope,
            "worker 继续前需要操作员决策。",
            "Operator decision is required before the worker continues.",
        )
    if status in {"blocked", "failed", "deferred"}:
        return _localized(
            envelope,
            "请检查失败归因与修复操作，并在适合时重试或 fork。",
            "Review failure attribution, repair action, and retry/fork if useful.",
        )
    return _localized(envelope, "继续 Agent worker 循环。", "Continue the Agent worker loop.")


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
    if status in {"success", "ok", "dry_run"}:
        return None
    if status == "waiting_agent":
        return "agent_wait"
    if status == "repeated_failure_suppressed":
        return "repeated_failure_suppressed"
    if status == "repeated_read_suppressed":
        return "repeated_read_suppressed"
    if status == "read_budget_suppressed":
        return "read_budget_suppressed"
    if status == "not_implemented":
        return "capability_not_implemented"
    text = f"{output.stderr}\n{output.stdout}\n{output.summary}".lower()
    if "external_mcp_server_offline" in text:
        return "external_mcp_server_offline"
    if status == "invalid_arguments" or "missing required argument" in text or "invalid tool arguments" in text:
        # Argument/schema rejections are model-side misuse, not a missing local
        # dependency.  They must be checked before the generic "missing" rule,
        # which would otherwise classify them as dependency_missing.
        return "tool_misuse"
    if "missing" in text or "not found" in text:
        return "dependency_missing"
    if "scope" in text or "policy" in text or "blocked" in text:
        return "policy_blocked"
    if "sudo: a terminal is required" in text or "a password is required" in text or "sudo: a password is required" in text:
        return "sudo_password_required"
    if "timeout" in text:
        return "timeout"
    if "argument" in text or "schema" in text:
        return "tool_misuse"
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
        "next_action": "Run cve_lookup for the observed technologies/versions (or state why the version is not affected) and retry.",
        "blocker": "cve_lookup_required",
        "failure_attribution": {
            **dict(normalized.get("failure_attribution") or {}),
            "category": "structured_output_invalid",
            "blockers": ("cve_lookup_required",),
        },
        "repair_actions": ("cve_lookup_required",),
    }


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
            "(curl/nuclei-safe/ffuf instead of sqlmap/hydra, browser_verify before exploitation). If the "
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


def _latest_engagement_event_cursor(client: JsonHttpClient, engagement_id: str) -> str:
    try:
        payload = client.get_json(f"/engagements/{quote(engagement_id, safe='')}/events?limit=300")
    except Exception:  # noqa: BLE001 - event cursor is best-effort for steering.
        return ""
    return str(payload.get("next_cursor") or "")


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
            "authorized_target_terms": list(allowed_hosts)[:50],
            "max_results": max(1, min(25, int(arguments.get("max_results") or 5))),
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
        return {
            "type": "resource_read_result",
            "resource": {
                "uri": str(payload.get("uri") or ""),
                "mimeType": str(payload.get("mimeType") or payload.get("mime_type") or "application/json"),
                "text": json.dumps(payload, ensure_ascii=False, indent=2, default=str),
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
    tool_text = json.dumps(tools, ensure_ascii=False, default=str)
    tool_tokens = max(0, len(tool_text) // 4)
    output_reserve = max(0, int(max_output_tokens or 0))
    # JSON/tokenizer differences and provider-side tool serialization can add a
    # small amount not represented by the local character heuristic. Reserve a
    # fixed margin so the preflight check errs on the side of pausing early.
    return _estimate_tokens(messages) + tool_tokens + output_reserve + 256


def _token_budget_allows(
    *,
    used_tokens: int,
    budget_tokens: int,
    estimated_request_tokens: int,
) -> bool:
    if budget_tokens <= 0:
        return True
    return max(0, used_tokens) + max(0, estimated_request_tokens) <= budget_tokens


# Trailing assistant/tool messages kept whole while compacting; older turns
# collapse into one bounded summary message (G2/G20).
_COMPACTION_TAIL_SIZES = (10, 6, 4, 2, 0)


def _message_text(message: dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    return json.dumps(content, ensure_ascii=False, default=str) if content is not None else ""


def _turn_aligned_tail_start(messages: list[dict[str, Any]], tail_size: int, preamble: int) -> int:
    """Start of the retained compaction tail, aligned to a turn boundary.

    Never begin the tail on a role=tool message: its assistant(tool_calls)
    predecessor would be folded away and providers reject an orphaned tool
    message (DeepSeek HTTP 400).
    """
    start = len(messages) - tail_size
    while (
        preamble < start < len(messages)
        and str(messages[start].get("role") or "") == "tool"
    ):
        start -= 1
    return start


def _compact_message_history_for_budget(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    *,
    used_tokens: int,
    budget_tokens: int,
    max_output_tokens: int,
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
    current = _estimate_llm_request_tokens(messages, tools, max_output_tokens=max_output_tokens)
    if _token_budget_allows(
        used_tokens=used_tokens,
        budget_tokens=budget_tokens,
        estimated_request_tokens=current,
    ):
        return messages, current, False
    preamble = 2 if len(messages) >= 2 else len(messages)
    for tail_size in _COMPACTION_TAIL_SIZES:
        if tail_size >= len(messages) - preamble:
            continue
        # Align the retained tail to a turn boundary: never start the tail on
        # a role=tool message whose assistant(tool_calls) would be folded away
        # (DeepSeek/OpenAI reject an orphaned tool message).
        tail_start = _turn_aligned_tail_start(messages, tail_size, preamble)
        effective_tail = len(messages) - tail_start
        tail = messages[tail_start:] if effective_tail else []
        prefix = messages[preamble:tail_start] if tail_start > preamble else []
        summaries = _fold_chain_history(prefix)
        summary_block = (
            "== Compressed earlier turns (G17 chain compression; full observations remain in envelopes) ==\n"
            + "\n".join(summaries[-12:])
            + (
                "\nUse resource_read(netsec://tool-result-envelope/<envelope_id>) to fetch any folded tool "
                "observation that is still needed for evidence."
            )
            + "\nIf this compression omitted state needed for the current plan, revise the plan explicitly."
            + "\n== End compressed history =="
        )
        compacted = [*messages[:preamble], {"role": "user", "content": summary_block}, *tail]
        estimate = _estimate_llm_request_tokens(compacted, tools, max_output_tokens=max_output_tokens)
        if _token_budget_allows(
            used_tokens=used_tokens,
            budget_tokens=budget_tokens,
            estimated_request_tokens=estimate,
        ):
            return compacted, estimate, True
    return None, current, False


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


def _strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, (list, tuple, set)):
        return tuple(str(item) for item in value if str(item))
    return ()
