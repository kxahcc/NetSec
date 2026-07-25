from __future__ import annotations

import json
import os
import socket
import time
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlparse

from agent.core.config import apply_runtime_environment, load_app_config
from agent.core.models import LLMConfig, Scope, ToolOutput
from agent.core.redaction import redact_secrets
from agent.core.run_state import ToolObservation
from agent.core.tool_call import tool_call_arguments, tool_call_function_name
from agent.core.tool_registry import ToolRegistry
from agent.llm.base import LLMProvider, LLMResult, usage_from_result
from agent.llm.factory import build_provider
from agent.llm.fallback import FallbackLLMProvider, LLMRoute, llm_route_metadata
from agent.llm.recorded import RecordedReplayProvider
from agent.integrations.mcp import BOOTSTRAP_TOOL_IDS, call_registered_tool, native_tool_runtime_model_tools
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore
from netsec_v2_contracts import ToolResourceReadResponse

from .worker_pool_runner import UrlLibJsonHttpClient


class JsonHttpClient(Protocol):
    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        ...

    def get_json(self, path: str) -> dict[str, Any]:
        ...


@dataclass(frozen=True)
class AgentWorkerRunnerConfig:
    control_plane_url: str
    engagement_id: str
    actor_id: str = "agent_worker"
    runner_id: str = ""
    worker_id_prefix: str = "agent-worker"
    holder_id_prefix: str = "agent-worker"
    config_path: str = "configs/runtime.example.yaml"
    tools_path: str = "configs/tools.example.yaml"
    model_secret_path: str = "runtime/secrets/model-provider.env"
    max_tasks: int = 1
    max_turns_per_task: int = 4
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
    reason: str = "external agent worker run"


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

    http = client or UrlLibJsonHttpClient(config.control_plane_url)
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
                result = _run_claimed_task(http, config, runner_id=runner_id, task=task)
            except Exception as exc:  # noqa: BLE001 - external worker must report and continue/stop cleanly.
                failed_count += 1
                result = _report_task_failure(http, config, task=task, runner_id=runner_id, exc=exc)
            else:
                if result.status in {"completed", "deferred", "waiting_user"}:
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
        _post_runner_heartbeat(http, config, runner_id=runner_id, status="stopped", message=stop_reason)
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
) -> AgentWorkerTaskSummary:
    task_id = str(task.get("task_id") or "")
    if not task_id:
        raise ValueError("claimed task payload did not contain task_id")
    lease = task.get("lease") if isinstance(task.get("lease"), dict) else {}
    lease_id = str(lease.get("lease_id") or task.get("lease_id") or "")
    worker_id = str(lease.get("worker_id") or task.get("worker_kind") or runner_id)
    holder_id = str(lease.get("holder_id") or runner_id)
    engagement = quote(config.engagement_id, safe="")
    task_path = f"/engagements/{engagement}/agent-runtime/tasks/{quote(task_id, safe='')}"

    envelope = _load_task_execution_envelope(client, config, task=task, task_path=task_path)
    execution_id = str(envelope.get("execution_id") or "")
    runtime = _TaskToolRuntime(client=client, config=config, task=task, envelope=envelope)
    provider, provider_meta = _build_task_provider(client, config, task=task, envelope=envelope)
    messages = _initial_messages(envelope=envelope, task=task)
    tools = native_tool_runtime_model_tools() if config.dynamic_bootstrap_tools else []
    total_tool_calls = 0
    total_envelopes = 0
    final_status = "deferred"
    final_summary = ""
    final_next_action = ""
    final_blocker = ""
    last_turn_index = 0

    for turn_index in range(1, config.max_turns_per_task + 1):
        last_turn_index = turn_index
        _heartbeat_task(client, config, task_path, lease_id=lease_id, holder_id=holder_id, turn_index=turn_index)
        try:
            result = provider.chat(
                messages=messages,
                tools=tools,
                temperature=float(provider_meta.get("temperature") if provider_meta.get("temperature") is not None else 0.2),
                tool_choice="auto",
            )
        except Exception as exc:  # noqa: BLE001 - converted into a task-visible failure report.
            failure = _post_tool_loop_turn(
                client,
                config,
                task_path=task_path,
                task=task,
                lease_id=lease_id,
                worker_id=worker_id,
                holder_id=holder_id,
                execution_id=execution_id,
                turn_index=turn_index,
                llm_message={"role": "assistant", "content": f"LLM provider failed: {type(exc).__name__}: {exc}"},
                status="failed",
                summary="LLM provider failed before the Agent could complete this node.",
                next_action="Check role model provider configuration, API key, base URL and fallback chain, then retry the task.",
                failure_attribution={
                    "category": "llm_provider_error",
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:800],
                    "blockers": ("llm_provider_unavailable",),
                },
                repair_actions=("repair_model_provider_configuration", "retry_agent_worker_task"),
                update_task=True,
                release_lease=True,
                metadata={"provider": provider_meta, "runner_id": runner_id},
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
                summary=str(failure.get("status") or "LLM provider failed"),
                next_action="Repair model provider configuration and retry.",
                blocker="llm_provider_error",
                execution_id=execution_id,
                llm_provider=str(provider_meta.get("provider") or ""),
                llm_model=str(provider_meta.get("model") or ""),
                dry_run_llm=_effective_dry_run_llm(config),
                execute_tools=config.execute_tools,
            )

        tool_calls = tuple(getattr(result, "tool_calls", ()) or ())
        message = dict(getattr(result, "message", {}) or {})
        route_meta = llm_route_metadata(result)
        usage = usage_from_result(result)
        if not tool_calls:
            parsed = _parse_final_model_content(message)
            normalized = _normalize_final_agent_response(
                parsed,
                message=message,
                envelope=envelope,
                task=task,
            )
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
                },
            )
            break

        tool_records: list[dict[str, Any]] = []
        envelopes: list[dict[str, Any]] = []
        tool_messages: list[dict[str, Any]] = []
        for raw_call in tool_calls:
            call_record, envelope_payload, tool_message = runtime.execute_model_tool_call(raw_call)
            tool_records.append(call_record)
            if envelope_payload:
                envelopes.append(envelope_payload)
            tool_messages.append(tool_message)
        total_tool_calls += len(tool_records)
        total_envelopes += len(envelopes)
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
            summary=f"Agent executed {len(tool_records)} tool call(s) and retained compact observation envelopes.",
            next_action="Continue the LLM tool loop with compact observations.",
            update_task=False,
            release_lease=False,
            metadata={
                "provider": provider_meta,
                "route": route_meta,
                "usage": usage,
                "runner_id": runner_id,
                "dry_run_llm": _effective_dry_run_llm(config),
                "execute_tools": config.execute_tools,
            },
        )
        messages.append(message)
        messages.extend(tool_messages)
    else:
        final_status = "deferred"
        final_summary = "Agent worker reached the configured max_turns_per_task before the node produced a final response."
        final_next_action = "Review tool-loop turns, increase max_turns_per_task or create a focused retry branch."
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
            turn_index=config.max_turns_per_task,
            llm_message={"role": "assistant", "content": final_summary},
            status=final_status,
            summary=final_summary,
            next_action=final_next_action,
            failure_attribution={"category": "max_turns_reached", "blockers": ("max_turns_reached",)},
            repair_actions=("increase_turn_budget_or_retry_with_narrower_objective",),
            update_task=True,
            release_lease=True,
            metadata={"provider": provider_meta, "runner_id": runner_id},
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
    )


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

    def execute_model_tool_call(self, raw_call: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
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
                summary=f"Tool call arguments could not be decoded: {type(exc).__name__}: {exc}",
                stdout={"raw_tool_call": redact_secrets(raw_call), "error": str(exc)},
                stderr=str(exc),
                command=("tool-runtime", "invalid_tool_call", tool_id),
            )
        else:
            result = self._call_tool_runtime(tool_id, arguments)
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
            },
            failure_category=_failure_category_for_output(output),
            artifact_paths=list(output.artifact_paths),
            request_arguments=dict(output.request_arguments or arguments),
        )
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
        call_record = {
            "call_id": call_id,
            "tool_id": tool_id,
            "arguments": redact_secrets(arguments),
            "reason": str(arguments.get("reason") or ""),
            "status": "failed" if _tool_result_is_error(result) else "completed",
            "result_envelope_id": envelope.envelope_id,
        }
        tool_message = {
            "role": "tool",
            "tool_call_id": call_id,
            "name": tool_id,
            "content": json.dumps(
                {
                    "tool_id": tool_id,
                    "status": output.status,
                    "summary": output.summary,
                    "envelope_id": envelope.envelope_id,
                    "resource_hints": [
                        hint.model_dump(mode="json") if hasattr(hint, "model_dump") else hint
                        for hint in envelope.resource_hints[:4]
                    ],
                    "failure_class": envelope.failure_class,
                    "warnings": list(envelope.warnings),
                },
                ensure_ascii=False,
                default=str,
            ),
        }
        return call_record, envelope_payload, tool_message

    def _call_tool_runtime(self, tool_id: str, arguments: dict[str, Any]) -> Any:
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
        payload = call_registered_tool(
            config_path=self.config.config_path,
            tools_path=self.config.tools_path,
            tool_id=tool_id,
            arguments=arguments,
            execute=self.config.execute_tools,
            confirmed=False,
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

    def _read_control_plane_resource(self, arguments: dict[str, Any]) -> dict[str, Any] | None:
        uri = str(arguments.get("uri") or "").strip()
        if not uri:
            return None
        if not uri.startswith("netsec://") and _looks_like_local_artifact(uri):
            return None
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
    except Exception:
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
            "max_skill_recommendations": 6,
            "include_untrusted_knowledge": True,
            "include_expired_knowledge": False,
        },
    )
    prompt_brief = context.get("prompt_brief") if isinstance(context.get("prompt_brief"), dict) else {}
    tool_catalog = context.get("tool_catalog") if isinstance(context.get("tool_catalog"), dict) else {}
    context_plan = context.get("context_plan") if isinstance(context.get("context_plan"), dict) else {}
    callable_tools = tool_catalog.get("callable_tools") if isinstance(tool_catalog.get("callable_tools"), list) else []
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
        "risk_mode": _risk_mode_from_context(context),
        "autonomy_mode": _autonomy_mode_from_context(context),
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
            for item in callable_tools[:12]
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
        "selected_route": selected.get("selected_route") or "primary",
        "fallback_count": selected.get("fallback_count") or 0,
    }
    if config.recorded_llm_path:
        replay_path = Path(config.recorded_llm_path).expanduser()
        provider_meta.update(
            {
                "provider": "recorded_replay",
                "model": replay_path.stem,
                "configured": replay_path.exists(),
                "selected_route": "recorded_replay",
                "fallback_count": 0,
                "recorded_replay": True,
                "recorded_replay_path": str(replay_path),
                "recorded_replay_strict": config.recorded_llm_strict,
            }
        )
        return (
            RecordedReplayProvider.from_file(
                replay_path,
                context=_recorded_replay_context(envelope=envelope, task=task, role=role),
                strict=config.recorded_llm_strict,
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
            ]
        )
    return provider, provider_meta


def _effective_dry_run_llm(config: AgentWorkerRunnerConfig) -> bool:
    return bool(config.dry_run_llm and not config.recorded_llm_path)


def _provider_from_status(status: dict[str, Any]) -> LLMProvider:
    config = LLMConfig(
        provider=str(status.get("provider") or ""),
        backend=str(status.get("backend") or "auto"),
        base_url=str(status.get("base_url") or ""),
        api_path=str(status.get("api_path") or "/chat/completions"),
        model=str(status.get("model") or ""),
        auth_env=str(status.get("auth_env") or ""),
    )
    return build_provider(config)


def _node_output_contract(*, envelope: dict[str, Any], task: dict[str, Any]) -> dict[str, Any]:
    node_id = _agent_node_id(envelope, task)
    base = {
        "principle": (
            "Return compact JSON. Observations, hypotheses, candidates, verified evidence and repair actions "
            "must remain separate so the platform can route state without treating attempted actions as success."
        ),
        "common_keys": (
            "status",
            "summary",
            "next_action",
            "evidence_judgements",
            "failure_attribution",
            "repair_actions",
        ),
    }
    if node_id == "l2_hypothesis_generation":
        return {
            **base,
            "node_required_refs": ("hypothesis_refs", "work_order_refs"),
            "accepted_shapes": {
                "hypothesis_refs": ["hypothesis:<stable-id>"],
                "work_order_refs": ["work_order:<stable-id>"],
                "hypotheses": [{"id": "hypothesis:<id>", "title": "...", "rationale": "...", "ttp": "..."}],
                "work_orders": [{"id": "work_order:<id>", "objective": "...", "validation_strategy": "..."}],
            },
        }
    if node_id == "l3_safe_validation":
        return {
            **base,
            "node_required_refs": ("l3_candidate_refs or evidence_judgements",),
            "accepted_shapes": {
                "l3_candidate_refs": ["candidate:<stable-id>"],
                "evidence_judgements": [
                    {
                        "level": "l3_candidate",
                        "status": "accepted|rejected|needs_evidence",
                        "finding_id": "candidate:<id>",
                        "reason": "cite exact output/resource ref if available",
                    }
                ],
                "repair_actions": ["bind_l3_candidate_to_evidence_ref"],
            },
        }
    if node_id == "poc_strategy_selection":
        return {
            **base,
            "node_required_refs": ("poc_strategy_refs",),
            "accepted_shapes": {
                "poc_strategy_refs": ["poc_strategy:<stable-id>"],
                "poc_strategies": [{"id": "poc_strategy:<id>", "tool": "...", "safety_gate": "..."}],
            },
        }
    if node_id == "command_primitive_verification":
        return {
            **base,
            "node_required_refs": ("command_primitive_refs", "evidence_judgements"),
            "accepted_shapes": {
                "command_primitive_refs": ["command_primitive:<stable-id>"],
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
        }
    if node_id == "l4_control_validation":
        return {
            **base,
            "node_required_refs": ("l4_control_refs", "evidence_judgements"),
            "accepted_shapes": {
                "l4_control_refs": ["l4_control:<stable-id>"],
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
        }
    if node_id == "l5_impact_validation":
        return {
            **base,
            "node_required_refs": ("l5_impact_refs", "evidence_judgements"),
            "accepted_shapes": {
                "l5_impact_refs": ["l5_impact:<stable-id>"],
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
        }
    return base


def _initial_messages(*, envelope: dict[str, Any], task: dict[str, Any]) -> list[dict[str, Any]]:
    system = str(envelope.get("system_prompt") or "").strip()
    if not system:
        system = (
            "You are a NetSec Agent worker. Decide the next action using ReAct-style tool calls when useful. "
            "Use tool_search/tool_detail/resource_read/tool_call instead of inventing hidden tools. "
            "Keep claims separated from evidence and stay within the approved target boundary."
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
        "budget": envelope.get("budget"),
        "response_format": {
            "type": "json_object",
            "required_keys": contract_keys,
            "status_values": ["running", "waiting_user", "blocked", "deferred", "completed", "failed"],
        },
    }
    task_prompt = str(envelope.get("task_prompt") or "").strip()
    if task_prompt:
        user["task_prompt"] = task_prompt
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(redact_secrets(user), ensure_ascii=False, default=str)},
    ]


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
    return client.post_json(
        f"{task_path}/tool-loop:turn",
        {
            "actor_id": config.actor_id,
            "execution_id": execution_id,
            "turn_index": turn_index,
            "llm_message": redact_secrets(llm_message),
            "thought_summary": _thought_summary(llm_message),
            "chosen_action": _chosen_action(tool_calls, status=status),
            "tool_calls": [redact_secrets(item) for item in tool_calls],
            "tool_result_envelopes": [redact_secrets(item) for item in tool_result_envelopes],
            "evidence_refs": [],
            "evidence_judgements": list(evidence_judgements),
            "failure_attribution": failure_attribution or {},
            "repair_actions": list(repair_actions),
            "status": status,
            "summary": summary,
            "next_action": next_action,
            "update_task": update_task,
            "release_lease": release_lease,
            "lease_id": lease_id,
            "worker_id": worker_id,
            "holder_id": holder_id,
            "metadata": {
                "task_agent_role": task.get("agent_role"),
                "task_worker_kind": task.get("worker_kind"),
                "host_run_id": task.get("host_run_id"),
                "worker_runner": "agent_worker_runner",
                **(metadata or {}),
            },
        },
    )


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
    try:
        _post_tool_loop_turn(
            client,
            config,
            task_path=task_path,
            task=task,
            lease_id=lease_id,
            worker_id=worker_id,
            holder_id=holder_id,
            execution_id="",
            turn_index=1,
            llm_message={"role": "assistant", "content": f"Agent worker failed: {type(exc).__name__}: {exc}"},
            status="failed",
            summary="Agent worker failed before completing the claimed task.",
            next_action="Inspect worker logs/configuration, then retry or fork the task.",
            failure_attribution={"category": "agent_worker_runtime_error", "error_type": type(exc).__name__, "error": str(exc)[:1000]},
            repair_actions=("inspect_agent_worker_runner", "retry_claimed_task"),
            update_task=True,
            release_lease=True,
            metadata={"runner_id": runner_id},
        )
    except Exception:
        pass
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
        summary=f"Agent worker failed: {type(exc).__name__}: {exc}",
        next_action="Inspect worker logs/configuration, then retry or fork.",
        blocker="agent_worker_runtime_error",
        dry_run_llm=_effective_dry_run_llm(config),
        execute_tools=config.execute_tools,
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
    except Exception:
        return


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

    return build_tool_result_envelope(
        output,
        observation,
        engagement_id=str(task.get("engagement_id") or ""),
        run_id=str(task.get("host_run_id") or ""),
        agent_role=str(task.get("agent_role") or "host_pentest"),
        worker_kind=str(task.get("worker_kind") or "agent_worker"),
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
    summary = str(parsed.get("summary") or _message_content(message) or "Agent node completed without tool calls.")
    next_action = str(parsed.get("next_action") or _default_next_action(status))
    blocker = str(parsed.get("blocker") or "")
    failure_attribution = _dict(parsed.get("failure_attribution"))
    repair_actions = list(_strings(parsed.get("repair_actions")))
    evidence_judgements = _dict_tuple(parsed.get("evidence_judgements") or parsed.get("judgements"))
    structured_refs = _structured_refs_from_response(parsed, envelope=envelope, task=task)
    evidence_ref_ids = _strings(parsed.get("evidence_ref_ids") or parsed.get("evidence_refs"))
    metadata: dict[str, Any] = {
        "agent_final_response_normalized": True,
        "agent_final_node_id": node_id,
    }
    for key, values in structured_refs.items():
        if values:
            metadata[key] = list(values)
    if evidence_ref_ids:
        metadata["evidence_ref_ids"] = list(evidence_ref_ids)

    if node_id == "l2_hypothesis_generation" and status == "completed" and not (
        structured_refs.get("hypothesis_refs") or structured_refs.get("work_order_refs")
    ):
        status = "deferred"
        summary = "Host L2 final response did not include hypothesis_refs or work_order_refs."
        next_action = "Reflect with Knowledge/Skill context and emit bounded Host hypotheses/work orders."
        failure_attribution = {
            **failure_attribution,
            "category": failure_attribution.get("category") or "knowledge_skill",
            "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), "host_l2_hypothesis_refs_missing")),
        }
        repair_actions = list(_dedupe_strings((*repair_actions, "emit_structured_hypothesis_refs", "emit_attack_work_order_refs")))
        blocker = blocker or "host_l2_hypothesis_refs_missing"

    if node_id == "l3_safe_validation" and status == "completed" and structured_refs.get("l3_candidate_refs") and not evidence_ref_ids:
        status = "deferred"
        summary = "Host L3 final response included candidate validation refs without target-bound EvidenceReference ids."
        next_action = "Bind exact output/callback/readback/template evidence, then ask Evidence Judge to re-evaluate."
        failure_attribution = {
            **failure_attribution,
            "category": failure_attribution.get("category") or "evidence_gap",
            "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), "host_l3_candidate_without_evidence_ref")),
        }
        repair_actions = list(_dedupe_strings((*repair_actions, "bind_l3_candidate_to_evidence_ref")))
        blocker = blocker or "host_l3_candidate_without_evidence_ref"

    if node_id == "poc_strategy_selection" and status == "completed" and not structured_refs.get("poc_strategy_refs"):
        status = "deferred"
        summary = "Host PoC strategy final response did not include poc_strategy_refs."
        next_action = "Reflect with L3 evidence, Knowledge/Skill context and emit explicit PoC/tool/helper strategy refs."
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
            summary = f"Host {node_id} final response did not include {ref_key}."
            next_action = "Continue the Host proof-loop and emit structured proof refs only after target-bound evidence is available."
            failure_attribution = {
                **failure_attribution,
                "category": failure_attribution.get("category") or "evidence_gap",
                "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), f"{ref_key}_missing")),
            }
            repair_actions = list(_dedupe_strings((*repair_actions, repair_action)))
            blocker = blocker or f"{ref_key}_missing"
        elif not evidence_bound:
            status = "deferred"
            summary = f"Host {node_id} final response included {ref_key} without target-bound evidence refs."
            next_action = "Bind exact callback/readback/session/before-after evidence, then ask Evidence Judge to re-evaluate."
            failure_attribution = {
                **failure_attribution,
                "category": failure_attribution.get("category") or "evidence_gap",
                "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), missing_blocker)),
            }
            repair_actions = list(_dedupe_strings((*repair_actions, repair_action)))
            blocker = blocker or missing_blocker

    if node_id == "host_evidence_judge":
        judge_feedback = _evidence_judge_feedback(evidence_judgements)
        if judge_feedback:
            metadata["evidence_judge_feedback"] = judge_feedback
            repair_actions = list(_dedupe_strings((*repair_actions, *judge_feedback["repair_actions"])))
            if judge_feedback["blockers"] and status == "completed":
                status = "deferred"
                summary = (
                    "Host Evidence Judge found evidence gaps or downgraded proof claims; the proof-loop must repair "
                    "or preserve the downgraded evidence level before continuing."
                )
                next_action = (
                    "Route to Host repair reflection with the Evidence Judge downgrade/needs-evidence feedback and "
                    "bind exact target-side evidence before retrying promotion."
                )
                failure_attribution = {
                    **failure_attribution,
                    "category": failure_attribution.get("category") or "evidence_gap",
                    "blockers": _dedupe_strings((*_strings(failure_attribution.get("blockers")), *judge_feedback["blockers"])),
                }
                blocker = blocker or judge_feedback["blockers"][0]

    if status in {"blocked", "deferred", "failed"} and not failure_attribution.get("category"):
        failure_attribution["category"] = "no_progress"
    if repair_actions:
        metadata["repair_actions"] = list(_dedupe_strings(repair_actions))
    failure_blockers = _strings(failure_attribution.get("blockers"))
    if not blocker and failure_blockers:
        blocker = failure_blockers[0]
    return {
        "status": status,
        "summary": summary,
        "next_action": next_action,
        "blocker": blocker,
        "evidence_judgements": evidence_judgements,
        "failure_attribution": failure_attribution,
        "repair_actions": tuple(_dedupe_strings(repair_actions)),
        "metadata": metadata,
    }


def _structured_refs_from_response(
    parsed: dict[str, Any],
    *,
    envelope: dict[str, Any],
    task: dict[str, Any],
) -> dict[str, tuple[str, ...]]:
    node_id = _agent_node_id(envelope, task)
    refs: dict[str, list[str]] = {
        "hypothesis_refs": [],
        "work_order_refs": [],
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
    for key in ("l3_candidate_refs", "validation_refs"):
        values = _strings(parsed.get(key))
        refs["l3_candidate_refs"].extend(values)
        refs["candidate_finding_refs"].extend(values)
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
    return {key: _dedupe_strings(values) for key, values in refs.items() if values}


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
        ref = str(judgement.get("evidence_id") or judgement.get("ref") or judgement.get("finding_id") or "").strip()
        reason = str(judgement.get("reason") or judgement.get("summary") or "").strip()
        if not status:
            continue
        decisions.append(
            {
                "level": level,
                "status": status,
                "ref": ref,
                "reason": reason[:500],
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
        ref = str(judgement.get("evidence_id") or judgement.get("ref") or judgement.get("finding_id") or "").strip()
        if level in level_set and status in accepted_statuses and ref:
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
    return f"{prefix}:{digest}"


def _agent_node_id(envelope: dict[str, Any], task: dict[str, Any]) -> str:
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    return str(envelope.get("node_id") or metadata.get("host_stage_node") or task.get("phase") or task.get("worker_kind") or "").strip()


def _dedupe_strings(values: Any) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for value in _strings(values):
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return tuple(result)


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


def _default_next_action(status: str) -> str:
    if status == "completed":
        return "Continue graph routing or judge evidence for the completed node."
    if status == "waiting_user":
        return "Operator decision is required before the worker continues."
    if status in {"blocked", "failed", "deferred"}:
        return "Review failure attribution, repair action, and retry/fork if useful."
    return "Continue the Agent worker loop."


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
            facts.append({"type": "parsed_finding_preview", **{key: finding[key] for key in list(finding.keys())[:8]}})
    return facts


def _failure_category_for_output(output: ToolOutput) -> str | None:
    status = str(output.status or "").lower()
    if status in {"success", "ok", "dry_run"}:
        return None
    if status == "not_implemented":
        return "capability_not_implemented"
    text = f"{output.stderr}\n{output.stdout}\n{output.summary}".lower()
    if "missing" in text or "not found" in text:
        return "dependency_missing"
    if "scope" in text or "policy" in text or "blocked" in text:
        return "policy_blocked"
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
    return status not in {"success", "ok", "dry_run"}


def _resource_read_summary(resource: dict[str, Any]) -> str:
    try:
        validated = ToolResourceReadResponse.model_validate(resource)
        return (
            f"resource_read {validated.status}: {validated.uri}; "
            f"mode={validated.mode}; lines={validated.returned_line_start}-{validated.returned_line_end}; "
            f"truncated={validated.truncated}"
        )
    except Exception:
        return f"resource_read returned {resource.get('status') or 'unknown'} for {resource.get('uri') or ''}"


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
    for recommendation in context.get("skill_recommendations") or ():
        if not isinstance(recommendation, dict):
            continue
        skill = recommendation.get("skill") if isinstance(recommendation.get("skill"), dict) else recommendation
        value = str(skill.get("name") or skill.get("skill_id") or "").strip()
        if value:
            rows.append(value)
    return tuple(dict.fromkeys(rows))


def _budget_from_context(context: dict[str, Any]) -> dict[str, int | str | bool]:
    model_provider = context.get("model_provider") if isinstance(context.get("model_provider"), dict) else {}
    return {
        "max_tool_calls": _safe_int(model_provider.get("max_tool_calls"), default=0),
        "context_budget_tokens": _safe_int(model_provider.get("max_context_tokens"), default=0),
        "output_budget_tokens": _safe_int(model_provider.get("max_output_tokens"), default=0),
        "per_run_token_budget": _safe_int(model_provider.get("per_run_token_budget"), default=0),
        "selected_route": str(model_provider.get("selected_route") or ""),
        "raw_artifact_policy": "deferred_resource_read",
    }


def _recorded_replay_context(*, envelope: dict[str, Any], task: dict[str, Any], role: str) -> dict[str, Any]:
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    target = envelope.get("target")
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
        "risk_mode": str(envelope.get("risk_mode") or ""),
        "autonomy_mode": str(envelope.get("autonomy_mode") or ""),
    }


def _safe_int(value: Any, *, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _stable_execution_id(engagement_id: str, task_id: str, fingerprint: str) -> str:
    import hashlib

    encoded = json.dumps([engagement_id, task_id, fingerprint], ensure_ascii=False, sort_keys=True).encode("utf-8")
    return f"agent-worker-exec-{hashlib.sha256(encoded).hexdigest()[:16]}"


def _synthetic_finding(*, tool_id: str, status: str, summary: str, payload: Any) -> dict[str, Any]:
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
        os.environ.setdefault(key, _unquote_dotenv(value.strip()))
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


def _estimate_tokens(messages: list[dict[str, Any]]) -> int:
    text = json.dumps(messages, ensure_ascii=False, default=str)
    return max(1, len(text) // 4)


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
