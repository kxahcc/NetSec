from __future__ import annotations

import json
import os
import re
import socket
import traceback
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError
from urllib.parse import quote

from agent.core.common import safe_int
from agent.core.config import apply_runtime_environment, load_app_config
from agent.core.models import LLMConfig, ToolOutput
from agent.core.prompt_guard import guard_tool_message
from agent.core.redaction import redact_secrets
from agent.core.run_state import ToolObservation
from agent.core.tool_call import (
    normalize_dynamic_tool_call_arguments,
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

from .agent_graph import AgentGraphSnapshot, render_graph_text
from .agent_interrupts import agent_task_interrupt_requested, clear_agent_task_interrupt
from .degradation import degradation_strategy_for
from .provider_capabilities import probe_provider_capabilities
from .worker_pool_runner import UrlLibJsonHttpClient
from .runner_helpers import *  # noqa: F403,F405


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


class _AgentWorkerStreamInterrupted(Exception):
    """Model streaming was aborted by daemon shutdown or operator pause."""

    def __init__(self, *, pause: bool = False, reason: str = "") -> None:
        self.pause = pause
        self.reason = reason or ("operator_pause" if pause else "worker_stop")
        super().__init__(f"Agent worker model stream interrupted ({self.reason})")


def _task_wall_clock_exceeded(*, config: AgentWorkerRunnerConfig, claim_started_at: float) -> bool:
    return time.monotonic() - claim_started_at > config.max_task_wall_clock_seconds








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


















































# Trailing assistant/tool messages kept whole while compacting; older turns
# collapse into one bounded summary message (G2/G20).




































