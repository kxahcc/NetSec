from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
import urllib.error
from collections.abc import Callable
from dataclasses import asdict, replace
from typing import Any

from agent.core.budget import fit_context_to_budget, resolve_context_token_budget
from agent.core.config import load_app_config
from agent.core.attack_paths import (
    attack_surface_queue,
    has_unresolved_attack_surfaces,
    select_primary_control_path,
    unresolved_attack_surface_summary,
)
from agent.core.context import build_runtime_context, prompt_delta_from_runtime, tool_output_feedback
from agent.core.critic import assess_latest_feedback, build_critic_messages, parse_control_json
from agent.core.models import Decision, LLMConfig, RunConfig, Scope, ToolCall, ToolOutput
from agent.core.memory import build_phase_memory
from agent.core.observer import (
    apply_control_payload,
    apply_flow_judgements,
    observe_tool_output,
    record_human_gate,
    refresh_state_derived_fields,
)
from agent.core.flow_judge import FlowJudgeAnalyst
from agent.core.phases import normalize_phase
from agent.core.proposal_guard import evaluate_host_tool_proposal
from agent.core.prompts import PLANNER_PROMPT, SYSTEM_PROMPT, phase_prompt
from agent.core.run_state import (
    PRESENTATION_DEMO_PORTS,
    RunIntent,
    RunState,
    TargetCandidate,
    is_presentation_demo_profile,
)
from agent.core.knowledge import recommend_knowledge_for_state
from agent.core.skills import search_skills
from agent.core.tool_call import normalize_control_tool_call, normalize_dynamic_tool_call_arguments
from agent.core.targets import (
    candidate_dicts,
    scope_for_authorized_cidr,
    scope_for_direct_target,
    score_candidates,
    select_target,
    target_from_manifest,
    validate_host_in_scope,
)
from agent.core.tool_output_analyst import ToolOutputAnalyst
from agent.core.tool_registry import ToolRegistry
from agent.core.v2_context import (
    compose_v2_system_context,
    load_v2_agent_context_file,
    summarize_v2_agent_context,
)
from agent.core.work_orders import pending_discovery_work_orders, tool_satisfies_any_work_order
from agent.integrations.tool_runtime_client import ToolRuntimeCallResult, build_tool_runtime_client, tool_runtime_client_snapshot
from agent.integrations.tool_runtime_manifest import HostToolRuntimeManifestConfig, build_host_tool_runtime_manifest
from agent.integrations.metasploit import MetasploitRPCClient, MetasploitRPCConfig, MetasploitRPCError
from agent.llm.base import usage_from_result
from agent.llm.fallback import FallbackLLMProvider, LLMFallbackExhaustedError, LLMRoute, llm_route_metadata
from agent.llm.factory import build_provider
from agent.reports.writer import build_findings_report_material, write_run_reports
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore


CONTROL_TOOL_CALLS = {"continue", "phase_change", "request_human_gate", "report", "stop"}
CONTROL_TOOL_CALL_META_NAMES = {"action", "reason", "next_phase", "phase", "control", "control_action"}
LLM_RETRY_MAX_ATTEMPTS = 4
LLM_RETRY_BASE_DELAY_SECONDS = 1.0
LLM_RETRY_MAX_DELAY_SECONDS = 8.0
TRANSCRIPT_COMPACTION_MESSAGE_THRESHOLD = 48
TRANSCRIPT_COMPACTION_RECENT_MESSAGES = 24
TRANSCRIPT_COMPACTION_HIGH_WATERMARK_TOKENS = 64000
TRANSCRIPT_COMPACTION_MIN_INTERVAL_STEPS = 24
CONTROL_FOCUS_TOOL_IDS = {
    "tool_search",
    "tool_detail",
    "tool_inventory_query",
    "tool_registration_enable",
    "tool_registration_propose",
    "resource_read",
    "prompt_get",
    "metasploit_check",
    "metasploit_exploit",
    "metasploit_console_rpc",
    "metasploit_module_info",
    "metasploit_module_run",
    "metasploit_module_options",
    "metasploit_session_list",
    "metasploit_session_action",
    "metasploit_workspace_state",
    "credential_candidate_query",
    "hydra_configured_credential_check",
    "netexec_protocol_enum",
    "evil_winrm_connect_check",
    "xfreerdp_connect_check",
    "kali_bash_exec",
    "kali_bash_status",
    "kali_bash_kill",
    "local_shell_command",
    "target_shell_command",
    "python_probe_runner",
}
MANDATORY_WORK_ORDER_NEUTRAL_TOOLS = {
    "tool_search",
    "tool_detail",
    "tool_inventory_query",
    "resource_read",
    "prompt_get",
    "local_file_read",
    "local_file_list",
    "kali_bash_status",
    "metasploit_workspace_state",
    "metasploit_session_list",
}
MANDATORY_WORK_ORDER_DISCOVERY_TOOLS = {
    "curl_http_probe",
    "fscan_intranet_enum",
    "httpx_probe",
    "masscan_fast_ports",
    "nmap_host_discovery",
    "nmap_service_scan",
    "rustscan_fast_ports",
    "whatweb_fingerprint",
}
MANDATORY_WORK_ORDER_NMAP_DISCOVERY_PROFILES = {
    "",
    "default",
    "fast",
    "full_tcp",
    "service_detection",
    "service_version",
    "top_ports",
}
MANDATORY_WORK_ORDER_L3_VALIDATION_TOOLS = {
    "metasploit_check",
    "metasploit_module_info",
    "metasploit_module_run",
    "metasploit_module_search",
    "nuclei_fingerprint",
    "nuclei_safe_templates",
    "searchsploit_lookup",
}
ATTACK_SURFACE_SELECTION_REQUIRED_TOOLS = {
    "activemq_openwire_command_probe",
    "evil_winrm_connect_check",
    "kali_bash_exec",
    "metasploit_exploit",
    "metasploit_session_action",
    "python_probe_runner",
    "target_shell_command",
    "xfreerdp_connect_check",
}


class RunOrchestrator:
    def __init__(
        self,
        config_path: str,
        tools_path: str,
        execute: bool = False,
        confirmed: bool = False,
        planner: str = "deepseek",
        llm_config: LLMConfig | None = None,
        run_config: RunConfig | None = None,
        provider: Any | None = None,
        run_id: str | None = None,
        event_sink: Callable[[str, dict[str, Any]], None] | None = None,
        confirmation_callback: Callable[[dict[str, Any]], bool] | None = None,
        attack_surface_selector: Callable[[list[dict[str, Any]]], str | dict[str, Any] | None] | None = None,
        attack_surface_focus: str | None = None,
        control_strategy_selector: Callable[[list[dict[str, Any]]], str | dict[str, Any] | None] | None = None,
        control_strategy: str | None = None,
        l4_command_selector: Callable[[list[dict[str, Any]]], str | dict[str, Any] | None] | None = None,
        l4_command: str | None = None,
        impact_goal_selector: Callable[[list[dict[str, Any]]], str | dict[str, Any] | None] | None = None,
        impact_goal: str | None = None,
        presentation_profile: str | None = None,
        tool_output_analyst: ToolOutputAnalyst | None = None,
        agent_context_file: str | None = None,
    ) -> None:
        self.config_path = str(config_path)
        self.tools_path = str(tools_path)
        self.app_config = load_app_config(config_path)
        if run_config is not None:
            self.app_config = replace(self.app_config, run=run_config)
        if llm_config is not None:
            self.app_config = replace(self.app_config, llm=llm_config)
        self.registry = ToolRegistry.from_file(tools_path)
        self.store = EvidenceStore(self.app_config.run.output_dir, run_id=run_id)
        self.session = SessionStore(self.store.run_dir, self.store.run_id)
        self.execute = execute
        self.confirmed = confirmed
        self.planner = planner
        self.event_sink = event_sink
        self.agent_context_file = str(agent_context_file or os.environ.get("NETSEC_AGENT_CONTEXT_FILE") or "").strip()
        self.v2_agent_context_raw = load_v2_agent_context_file(self.agent_context_file) if self.agent_context_file else None
        self.v2_agent_context = summarize_v2_agent_context(self.v2_agent_context_raw)
        if self.v2_agent_context is None:
            self.v2_agent_context = self.session.load_v2_agent_context_snapshot()
        self.provider = provider or self._build_runtime_llm_provider()
        self.tool_output_analyst = tool_output_analyst or ToolOutputAnalyst(
            self.provider,
            enabled=bool(self.app_config.run.tool_output_analysis_enabled),
            mode=str(self.app_config.run.tool_output_analysis_mode),
            max_chars=int(self.app_config.run.tool_output_analysis_max_chars),
        )
        self.flow_judge = FlowJudgeAnalyst(
            self.provider,
            enabled=bool(self.app_config.run.flow_judge_enabled),
            max_chars=int(self.app_config.run.flow_judge_max_chars),
        )
        self.confirmation_callback = confirmation_callback
        self.attack_surface_selector = attack_surface_selector
        self.attack_surface_focus_query = (
            str(attack_surface_focus or self.app_config.run.attack_surface_focus or "").strip()
        )
        self.control_strategy_selector = control_strategy_selector
        self.control_strategy_query = (
            str(control_strategy or self.app_config.run.control_strategy or "").strip()
        )
        self.l4_command_selector = l4_command_selector
        self.l4_command_query = (
            str(l4_command or self.app_config.run.l4_command or "").strip()
        )
        self.impact_goal_selector = impact_goal_selector
        self.impact_goal_query = (
            str(impact_goal or self.app_config.run.impact_goal or "").strip()
        )
        self.presentation_profile = str(presentation_profile or "").strip() or None
        self.tool_runtime_client: Any | None = None
        self._metasploit_rpc_preflight_cache: dict[str, Any] | None = None

    def run(
        self,
        target: str | None = None,
        manifest: str | None = None,
        authorized_scope: str | None = None,
        selected_target: str | None = None,
        max_steps: int | None = None,
        ask_model: bool | None = None,
        target_selector: Callable[[list[TargetCandidate]], str] | None = None,
        presentation_profile: str | None = None,
    ) -> RunState:
        if presentation_profile is not None:
            self.presentation_profile = str(presentation_profile or "").strip() or None
        intent, scope = self._build_intent_and_scope(target, manifest, authorized_scope, selected_target)
        state = RunState(run_id=self.store.run_id, intent=intent)
        effective_steps = self._resolve_max_steps(max_steps)
        state.step_budget = effective_steps
        self._emit(
            "run_started",
            {
                "run_id": state.run_id,
                "mode": intent.mode,
                "planner": self.planner,
                "target_input_type": intent.target_input_type,
                "execute": self.execute,
            },
        )
        self.store.record_event("run_started", {"intent": asdict(intent)})
        self._record_session_start(state, scope)
        self._write_checkpoint(state, scope, event="run_started")

        if intent.target_input_type == "bounded_discovery":
            self._discover_candidates(state, scope)
            candidates = score_candidates(state.candidates, scope.denied_hosts)
            state.candidates = candidates
            self.store.record_event("target_candidates", {"candidates": candidate_dicts(candidates)})
            self._emit("target_candidates", {"candidates": candidate_dicts(candidates)})
            chosen = self._select_target_from_candidates(
                candidates,
                requested=selected_target,
                selector=target_selector,
            )
            validate_host_in_scope(chosen, scope)
            state.selected_target = chosen
            state.target_selection_confirmed = True
        else:
            chosen = intent.target or selected_target
            if not chosen:
                raise ValueError("No target selected.")
            validate_host_in_scope(chosen, scope)
            state.selected_target = chosen
            state.target_selection_confirmed = True
            state.candidates = [
                TargetCandidate(host=chosen, score=10, reasons=[f"{intent.target_input_type} selected target"], confirmed=True)
            ]
        self._emit("target_selected", {"target": state.selected_target, "confirmed": state.target_selection_confirmed})
        self._write_checkpoint(state, scope, event="target_selected")
        self._refresh_skill_recommendations(state, scope, reason="target_selected")

        state.phase = "port_discovery"
        if self._presentation_demo_active(state):
            self._presentation_demo_preheat(state, scope)
            state.phase = "service_enumeration"
            if self.planner == "heuristic":
                self._heuristic_enumeration_loop(state, scope, max_steps=effective_steps, ask_model=bool(ask_model))
            else:
                self._llm_first_loop(state, scope, max_steps=effective_steps, budget_start_turn=state.llm_turn_count)
        elif self.planner == "heuristic":
            self._service_scan(state, scope)
            self._write_checkpoint(state, scope, event="heuristic_service_scan")
            state.phase = "service_enumeration"
            self._heuristic_enumeration_loop(state, scope, max_steps=effective_steps, ask_model=bool(ask_model))
        else:
            self._llm_first_loop(state, scope, max_steps=effective_steps, budget_start_turn=state.llm_turn_count)
        state.phase = "report"
        write_run_reports(self.store.run_dir, state)
        self._write_llm_findings_report(state)
        self._write_checkpoint(state, scope, event="run_completed")
        self.store.record_event("run_completed", {"state": state.to_dict()})
        self._emit("run_completed", {"run_id": state.run_id, "phase": state.phase, "run_dir": str(self.store.run_dir)})
        return state

    def resume(
        self,
        checkpoint: str | None = None,
        max_steps: int | None = None,
    ) -> RunState:
        source_store = self.store
        source_session = self.session
        payload = source_session.load_checkpoint(checkpoint)
        if payload is None:
            raise FileNotFoundError(f"No checkpoint found for run {source_store.run_id}")

        fork_from_checkpoint = not source_session.is_latest_checkpoint(checkpoint)
        source_run_id = str(payload.get("run_id") or source_session.run_id)
        if fork_from_checkpoint:
            self.store = EvidenceStore(self.app_config.run.output_dir)
            self.session = SessionStore(self.store.run_dir, self.store.run_id)
            self.tool_runtime_client = None

        snapshot_status = source_session.verify_snapshots()
        if not snapshot_status.get("ok", False):
            self.store.record_event("snapshot_integrity_failed", snapshot_status)
            raise RuntimeError(f"Snapshot integrity check failed: {snapshot_status}")
        raw_state = payload.get("run_state")
        if not isinstance(raw_state, dict):
            raise ValueError("Checkpoint does not contain a run_state object.")

        state = RunState.from_dict(raw_state)
        if state.run_id != source_run_id:
            raise ValueError(f"Checkpoint run_id {state.run_id} does not match source run {source_run_id}")
        if fork_from_checkpoint:
            state.run_id = self.store.run_id
            note = (
                f"Forked resume from run {source_run_id} checkpoint "
                f"{payload.get('checkpoint_id') or checkpoint or 'latest'}; source run preserved."
            )
            if note not in state.summary.notes:
                state.summary.notes.append(note)
        elif state.run_id != self.store.run_id:
            raise ValueError(f"Checkpoint run_id {state.run_id} does not match {self.store.run_id}")
        refresh_state_derived_fields(state)
        if self.presentation_profile:
            previous_profile = state.intent.presentation_profile
            state.intent.presentation_profile = self.presentation_profile
            if previous_profile != state.intent.presentation_profile:
                payload_profile = {
                    "previous_profile": previous_profile,
                    "new_profile": state.intent.presentation_profile,
                }
                self.store.record_event("resume_presentation_profile_override", payload_profile)
                self.session.record_event("resume_presentation_profile_override", payload_profile)
        effective_steps = self._resolve_max_steps(max_steps)
        state.step_budget = effective_steps
        state.intent.planner = self.planner
        if state.intent.mode != self.app_config.run.mode:
            previous_mode = state.intent.mode
            state.intent.mode = self.app_config.run.mode
            self.store.record_event(
                "resume_mode_override",
                {
                    "previous_mode": previous_mode,
                    "new_mode": state.intent.mode,
                },
            )
            self.session.record_event(
                "resume_mode_override",
                {
                    "previous_mode": previous_mode,
                    "new_mode": state.intent.mode,
                },
            )
        self._restore_registry_from_checkpoint(payload)
        scope = self._scope_for_intent(state.intent)
        if state.selected_target:
            validate_host_in_scope(state.selected_target, scope)
        if fork_from_checkpoint:
            self._record_session_start(state, scope)
            fork_payload = {
                "source_run_id": source_run_id,
                "source_checkpoint_id": payload.get("checkpoint_id"),
                "source_checkpoint_path": payload.get("checkpoint_path"),
                "source_phase": payload.get("phase"),
                "source_step_index": payload.get("step_index"),
                "new_run_id": self.store.run_id,
                "new_run_dir": str(self.store.run_dir),
            }
            self.session.record_resume_fork(
                source_run_id=source_run_id,
                source_checkpoint=payload,
            )
            self.store.record_event("run_forked_from_checkpoint", fork_payload)
            self._emit("run_forked_from_checkpoint", fork_payload)
            self._write_checkpoint(state, scope, event="resume_fork_started")
        else:
            self.session.record_resume(payload)
        self._emit(
            "run_resumed",
            {
                "run_id": state.run_id,
                "checkpoint_id": payload.get("checkpoint_id"),
                "source_run_id": source_run_id,
                "forked": fork_from_checkpoint,
                "phase": state.phase,
                "step_index": state.step_index,
            },
        )
        self.store.record_event(
            "run_resumed",
            {
                "checkpoint_id": payload.get("checkpoint_id"),
                "checkpoint_path": payload.get("checkpoint_path"),
                "source_run_id": source_run_id,
                "forked": fork_from_checkpoint,
                "phase": state.phase,
                "step_index": state.step_index,
            },
        )
        if self.planner == "heuristic":
            self._heuristic_enumeration_loop(state, scope, max_steps=effective_steps, ask_model=False)
        else:
            self._llm_first_loop(state, scope, max_steps=effective_steps, budget_start_turn=state.llm_turn_count)
        state.phase = "report"
        write_run_reports(self.store.run_dir, state)
        self._write_llm_findings_report(state)
        self._write_checkpoint(state, scope, event="resume_completed")
        self.store.record_event("run_resume_completed", {"state": state.to_dict()})
        self._emit("run_completed", {"run_id": state.run_id, "phase": state.phase, "run_dir": str(self.store.run_dir)})
        return state

    def _build_intent_and_scope(
        self,
        target: str | None,
        manifest: str | None,
        authorized_scope: str | None,
        selected_target: str | None,
    ) -> tuple[RunIntent, Scope]:
        supplied = [bool(target), bool(manifest), bool(authorized_scope)]
        if sum(supplied) != 1:
            raise ValueError("Use exactly one of --target, --manifest, or --authorized-scope.")

        base_scope = self.app_config.scope
        if target:
            return (
                RunIntent(
                    mode=self.app_config.run.mode,
                    target_input_type="direct_target",
                    target=target,
                    selected_target=selected_target or target,
                    planner=self.planner,
                    presentation_profile=self.presentation_profile,
                ),
                scope_for_direct_target(base_scope, target),
            )
        if manifest:
            manifest_target = target_from_manifest(manifest)
            return (
                RunIntent(
                    mode=self.app_config.run.mode,
                    target_input_type="manifest_target",
                    target=manifest_target,
                    manifest=manifest,
                    selected_target=selected_target or manifest_target,
                    planner=self.planner,
                    presentation_profile=self.presentation_profile,
                ),
                scope_for_direct_target(base_scope, manifest_target),
            )
        assert authorized_scope is not None
        return (
            RunIntent(
                mode=self.app_config.run.mode,
                target_input_type="bounded_discovery",
                authorized_scope=authorized_scope,
                selected_target=selected_target,
                planner=self.planner,
                presentation_profile=self.presentation_profile,
            ),
            scope_for_authorized_cidr(base_scope, authorized_scope),
        )

    def _resolve_max_steps(self, max_steps: int | None) -> int:
        if max_steps is None or max_steps <= 0:
            return max(1, int(self.app_config.run.max_llm_turns))
        return max_steps

    def _v2_role_budget(self) -> dict[str, Any]:
        if not isinstance(self.v2_agent_context, dict):
            return {}
        runtime_policy = self.v2_agent_context.get("runtime_policy")
        if not isinstance(runtime_policy, dict):
            return {}
        role_budget = runtime_policy.get("role_budget")
        return dict(role_budget) if isinstance(role_budget, dict) else {}

    def _v2_role_budget_int(self, field: str) -> int | None:
        value = self._v2_role_budget().get(field)
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return None
        return parsed if parsed >= 0 else None

    def _effective_context_token_budget(self) -> int | None:
        role_budget = self._v2_role_budget_int("max_context_tokens")
        if role_budget and role_budget > 0:
            return role_budget
        configured = int(getattr(self.app_config.run, "context_token_budget", 0) or 0)
        return configured if configured > 0 else None

    def _llm_run_token_budget_limit(self) -> int | None:
        limit = self._v2_role_budget_int("per_run_token_budget")
        if limit and limit > 0:
            return limit
        return None

    def _llm_budget_snapshot(self, *, extra_usage: dict[str, int] | None = None) -> dict[str, Any]:
        limit = self._llm_run_token_budget_limit()
        totals = _usage_totals_from_session(self.session.load_session_index())
        if extra_usage:
            totals = _merge_usage_for_runtime(totals, extra_usage)
        consumed = _usage_total_tokens(totals)
        remaining = max(0, limit - consumed) if limit is not None else None
        status = "unbounded"
        if limit is not None:
            if consumed >= limit:
                status = "exhausted"
            elif consumed >= int(limit * 0.9):
                status = "near_limit"
            else:
                status = "within_budget"
        agent_role = ""
        if isinstance(self.v2_agent_context, dict):
            agent_role = str(self._v2_model_provider().get("role") or self.v2_agent_context.get("agent_role") or "")
        return {
            "kind": "llm_run_token_budget/1",
            "limit_tokens": limit,
            "consumed_tokens": consumed,
            "remaining_tokens": remaining,
            "status": status,
            "totals": totals,
            "role": agent_role,
            "source": "v2_role_profile" if limit is not None else "runtime_unbounded",
        }

    def _llm_run_token_budget_feedback(
        self,
        state: RunState,
        *,
        purpose: str,
        step_index: int,
    ) -> dict[str, Any] | None:
        budget = self._llm_budget_snapshot()
        if budget.get("status") != "exhausted":
            return None
        return {
            "type": "llm_run_token_budget_exhausted",
            "status": "deferred",
            "purpose": purpose,
            "phase": state.phase,
            "step_index": int(step_index or 0),
            "limit_tokens": budget.get("limit_tokens"),
            "consumed_tokens": budget.get("consumed_tokens"),
            "remaining_tokens": budget.get("remaining_tokens"),
            "totals": dict(budget.get("totals") or {}),
            "reason": (
                "The Host Pentest Agent role per-run LLM token budget is exhausted. "
                "Pause before another model call so the operator can extend the role budget, "
                "switch model route, or resume from a checkpoint branch."
            ),
            "recommended_action": "extend_model_budget_or_resume_from_checkpoint",
        }

    def _record_llm_run_token_budget_deferred(
        self,
        state: RunState,
        scope: Scope,
        feedback: dict[str, Any],
    ) -> None:
        action = "Extend Host Pentest role per_run_token_budget or resume from the latest checkpoint."
        if action not in state.next_actions:
            state.next_actions.append(action)
        state.last_control_action = "llm_budget_deferred"
        state.last_control_reason = str(feedback.get("reason") or "")
        payload = {
            "run_id": state.run_id,
            "phase": state.phase,
            "step_index": state.step_index,
            "feedback": feedback,
        }
        self.store.record_event("llm_run_token_budget_deferred", payload)
        self.session.record_event("llm_run_token_budget_deferred", payload)
        self._emit("llm_run_token_budget_deferred", payload)
        self._write_checkpoint(state, scope, event="llm_run_token_budget_deferred")

    def _llm_route_payload(self, result: Any) -> dict[str, Any]:
        metadata = llm_route_metadata(result)
        if metadata:
            return {
                "label": metadata.get("label"),
                "provider": metadata.get("provider"),
                "model": metadata.get("model"),
                "source": metadata.get("source"),
                "route_index": metadata.get("route_index"),
                "route_count": metadata.get("route_count"),
                "fallback_used": bool(metadata.get("fallback_used")),
                "failure_count": len(metadata.get("failures") or []),
            }
        return {
            "label": "primary",
            "provider": self.app_config.llm.provider,
            "model": self.app_config.llm.model,
            "source": "runtime_config",
            "route_index": 0,
            "route_count": 1,
            "fallback_used": False,
            "failure_count": 0,
        }

    def _build_runtime_llm_provider(self) -> Any:
        primary_provider = build_provider(self.app_config.llm)
        routes = [
            LLMRoute(
                label=self._v2_selected_model_route_label(),
                provider_name=self.app_config.llm.provider,
                model=self.app_config.llm.model,
                source="runtime_config",
                provider=primary_provider,
                configured=self._v2_selected_model_route_configured(),
            )
        ]
        seen = {_llm_config_identity(self.app_config.llm)}
        for index, route in enumerate(self._v2_model_fallback_chain(), start=1):
            label = str(route.get("label") or f"fallback_{index}").strip() or f"fallback_{index}"
            route_config = _llm_config_from_route(self.app_config.llm, route)
            identity = _llm_config_identity(route_config)
            if identity in seen:
                continue
            seen.add(identity)
            try:
                provider = build_provider(route_config)
            except Exception as exc:  # noqa: BLE001 - invalid fallback routes should not break primary route startup.
                self._record_llm_route_setup_event(
                    "llm_provider_route_skipped",
                    {
                        "label": label,
                        "provider": route_config.provider,
                        "backend": route_config.backend,
                        "model": route_config.model,
                        "source": str(route.get("source") or ""),
                        "reason": "unsupported_or_invalid_provider",
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                    },
                )
                continue
            routes.append(
                LLMRoute(
                    label=label,
                    provider_name=route_config.provider,
                    model=route_config.model,
                    source=str(route.get("source") or ""),
                    provider=provider,
                    configured=_route_configured(route, default=True),
                )
            )
        if len(routes) == 1:
            return primary_provider
        payload = {
            "route_count": len(routes),
            "routes": [
                {
                    "label": route.label,
                    "provider": route.provider_name,
                    "backend": getattr(getattr(route, "provider", None), "config", None).backend
                    if getattr(getattr(route, "provider", None), "config", None)
                    else "",
                    "model": route.model,
                    "source": route.source,
                    "configured": route.configured,
                }
                for route in routes
            ],
        }
        self._record_llm_route_setup_event("llm_provider_routes_loaded", payload)
        return FallbackLLMProvider(routes)

    def _v2_model_provider(self) -> dict[str, Any]:
        if not isinstance(self.v2_agent_context, dict):
            return {}
        model_provider = self.v2_agent_context.get("model_provider")
        return dict(model_provider) if isinstance(model_provider, dict) else {}

    def _v2_selected_model_route_label(self) -> str:
        selected = str(self._v2_model_provider().get("selected_route") or "").strip()
        return selected or "primary"

    def _v2_selected_model_route_configured(self) -> bool:
        model_provider = self._v2_model_provider()
        if "configured" not in model_provider:
            return _llm_config_runtime_configured(self.app_config.llm)
        return bool(model_provider.get("configured"))

    def _v2_model_fallback_chain(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        chain = self._v2_model_provider().get("fallback_chain")
        if isinstance(chain, list):
            rows.extend(dict(item) for item in chain if isinstance(item, dict))
        local_fallback = self.app_config.llm.local_fallback
        if isinstance(local_fallback, dict) and local_fallback:
            rows.append(
                {
                    **local_fallback,
                    "label": str(local_fallback.get("label") or "local_fallback"),
                    "source": str(local_fallback.get("source") or "runtime_config.local_fallback"),
                    "configured": local_fallback.get("configured", True),
                }
            )
        return rows[:4]

    def _record_llm_route_setup_event(self, event_type: str, payload: dict[str, Any]) -> None:
        self.store.record_event(event_type, payload)
        self.session.record_event(event_type, payload)
        self._emit(event_type, payload)

    def _role_tool_budget_feedback(
        self,
        state: RunState,
        *,
        tool_id: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any] | None:
        limit = self._v2_role_budget_int("max_tool_calls")
        if limit is None:
            return None
        used = int(getattr(state, "tool_exec_count", 0) or 0)
        if used < limit:
            return None
        return {
            "type": "role_tool_budget_exhausted",
            "status": "deferred",
            "tool_id": tool_id,
            "arguments": dict(arguments),
            "used_tool_calls": used,
            "max_tool_calls": limit,
            "reason": (
                "The Host Pentest Agent role profile tool-call budget is exhausted. "
                "Summarize evidence, request operator approval to extend the role budget, "
                "or prepare a checkpoint/resume branch before running more tools."
            ),
            "recommended_action": "request_budget_extension_or_report_evidence",
        }

    def _scope_for_intent(self, intent: RunIntent) -> Scope:
        if intent.target_input_type in {"direct_target", "manifest_target"}:
            target = intent.target or intent.selected_target
            if not target:
                raise ValueError("Cannot rebuild direct scope without a target.")
            return scope_for_direct_target(self.app_config.scope, target)
        if intent.target_input_type == "bounded_discovery":
            if not intent.authorized_scope:
                raise ValueError("Cannot rebuild discovery scope without authorized_scope.")
            return scope_for_authorized_cidr(self.app_config.scope, intent.authorized_scope)
        raise ValueError(f"Unknown target input type: {intent.target_input_type}")

    def _select_target_from_candidates(
        self,
        candidates: list[TargetCandidate],
        *,
        requested: str | None,
        selector: Callable[[list[TargetCandidate]], str] | None,
    ) -> str:
        if requested:
            return select_target(candidates, requested=requested, require_confirmation=True)
        if selector is not None:
            chosen = str(selector(candidates))
            if not chosen:
                raise ValueError("Target selector returned no choice.")
            return chosen
        return select_target(candidates, require_confirmation=True)

    def _discover_candidates(self, state: RunState, scope: Scope) -> None:
        assert state.intent.authorized_scope
        tool = self.registry.get("nmap_host_discovery")
        output = self._execute_tool_safely(
            state,
            scope,
            tool_id=tool.id,
            arguments={"target": state.intent.authorized_scope, "reason": "discover authorized target candidates"},
        )
        observe_tool_output(state, output)
        if state.candidates or output.status == "missing_binary":
            return
        fallback_arguments = {
            "target": state.intent.authorized_scope,
            "scan_profile": "host_discovery",
            "timing": "T3",
            "max_retries": 2,
            "host_timeout": "45s",
            "reason": "fallback bounded discovery after fast sweep returned no target candidates",
        }
        self.store.record_event(
            "target_discovery_fallback",
            {
                "reason": "fast_sweep_no_candidates",
                "tool_id": "nmap_scan",
                "arguments": fallback_arguments,
                "previous_status": output.status,
            },
        )
        self._emit(
            "target_discovery_fallback",
            {
                "reason": "fast_sweep_no_candidates",
                "tool_id": "nmap_scan",
                "previous_status": output.status,
            },
        )
        fallback_output = self._execute_tool_safely(
            state,
            scope,
            tool_id="nmap_scan",
            arguments=fallback_arguments,
        )
        observe_tool_output(state, fallback_output)

    def _service_scan(self, state: RunState, scope: Scope) -> None:
        if not state.selected_target:
            raise ValueError("Cannot service-scan without selected target.")
        output = self._execute_tool_safely(
            state,
            scope,
            tool_id="nmap_service_scan",
            arguments={
                "target": state.selected_target,
                "service_detection": True,
                "reason": "baseline service discovery for selected target",
            },
        )
        observe_tool_output(state, output)

    def _presentation_demo_active(self, state: RunState) -> bool:
        profile = state.intent.presentation_profile or self.presentation_profile
        return is_presentation_demo_profile(profile)

    def _presentation_demo_preheat(self, state: RunState, scope: Scope) -> None:
        if not self._presentation_demo_active(state):
            return
        if not state.selected_target:
            return
        target = state.selected_target
        ports = [str(port) for port in PRESENTATION_DEMO_PORTS]
        scan_arguments = {
            "target": target,
            "scan_profile": "service_version",
            "ports": ports,
            "extra_args": ["--version-all", "-Pn", "-n"],
            "reason": "presentation demo preheat for known 8080/61616 surfaces",
        }
        self.store.record_event(
            "presentation_demo_preheat_started",
            {
                "run_id": state.run_id,
                "target": target,
                "ports": ports,
                "profile": state.intent.presentation_profile or self.presentation_profile,
            },
        )
        self.session.record_event(
            "presentation_demo_preheat_started",
            {
                "run_id": state.run_id,
                "target": target,
                "ports": ports,
                "profile": state.intent.presentation_profile or self.presentation_profile,
            },
        )
        output = self._execute_tool_safely(state, scope, tool_id="nmap_scan", arguments=scan_arguments)
        observe_tool_output(state, output)
        open_demo_ports = {
            service.port
            for service in state.services
            if service.state == "open" and service.host == target and service.port in PRESENTATION_DEMO_PORTS
        }
        if open_demo_ports != set(PRESENTATION_DEMO_PORTS):
            fallback_arguments = {
                "target": target,
                "ports": ports,
                "service_detection": True,
                "reason": "presentation demo fallback targeted service fingerprint",
            }
            fallback_output = self._execute_tool_safely(
                state,
                scope,
                tool_id="nmap_service_scan",
                arguments=fallback_arguments,
            )
            observe_tool_output(state, fallback_output)
            open_demo_ports = {
                service.port
                for service in state.services
                if service.state == "open" and service.host == target and service.port in PRESENTATION_DEMO_PORTS
            }
        if 8080 in open_demo_ports:
            http_probe_output = self._execute_tool_safely(
                state,
                scope,
                tool_id="curl_http_probe",
                arguments={
                    "url": f"http://{target}:8080/",
                    "method": "GET",
                    "http_timeout_seconds": 8,
                    "connect_timeout_seconds": 3,
                    "reason": "presentation demo L2/L3 marker probe for the known Log4Shell HTTP surface",
                },
            )
            observe_tool_output(state, http_probe_output)
        self._presentation_msf_rpc_preflight(state)
        self._refresh_skill_recommendations(state, scope, reason="presentation_demo_preheat")
        self._write_checkpoint(state, scope, event="presentation_demo_preheat")
        self.store.record_event(
            "presentation_demo_preheat_completed",
            {
                "run_id": state.run_id,
                "target": target,
                "ports": ports,
                "open_demo_ports": sorted(open_demo_ports),
            },
        )
        self.session.record_event(
            "presentation_demo_preheat_completed",
            {
                "run_id": state.run_id,
                "target": target,
                "ports": ports,
                "open_demo_ports": sorted(open_demo_ports),
            },
        )

    def _presentation_msf_rpc_preflight(self, state: RunState) -> None:
        if not self._presentation_demo_active(state):
            return
        result = self._ensure_metasploit_rpc_ready(
            state,
            caller="presentation_demo_preheat",
            tool_id="metasploit_exploit",
            arguments={"adapter": "rpc"},
            force_event=True,
        )
        self._record_presentation_msf_rpc_event(state, result)

    def _ensure_metasploit_rpc_ready(
        self,
        state: RunState,
        *,
        caller: str,
        tool_id: str = "",
        arguments: dict[str, Any] | None = None,
        force_event: bool = False,
    ) -> dict[str, Any]:
        arguments = dict(arguments or {})
        if not self.execute:
            result = _metasploit_rpc_preflight_result("skipped", "execute_false", tool_id=tool_id, caller=caller)
            if force_event:
                self._record_metasploit_rpc_preflight_event(state, result)
            return result
        if tool_id and not str(tool_id).startswith("metasploit_"):
            return _metasploit_rpc_preflight_result("skipped", "not_metasploit_tool", tool_id=tool_id, caller=caller)
        if self._metasploit_rpc_preflight_cache and self._metasploit_rpc_preflight_cache.get("status") in {"ready", "started"}:
            result = dict(self._metasploit_rpc_preflight_cache)
            result["cached"] = True
            result["caller"] = caller
            result["tool_id"] = tool_id
            if force_event:
                self._record_metasploit_rpc_preflight_event(state, result)
            return result
        existing = _metasploit_rpc_reachable()
        if existing:
            os.environ["NETSEC_MSF_ADAPTER"] = "rpc"
            result = _metasploit_rpc_preflight_result("ready", "existing_rpc_reachable", tool_id=tool_id, caller=caller)
            self._metasploit_rpc_preflight_cache = result
            self._record_metasploit_rpc_preflight_event(state, result)
            return result
        auto_start = str(os.environ.get("NETSEC_MSF_AUTO_START") or "1").strip().lower()
        if auto_start in {"0", "false", "no", "off"}:
            result = _metasploit_rpc_preflight_result("failed", "rpc_auto_start_disabled", tool_id=tool_id, caller=caller)
            self._record_metasploit_rpc_preflight_event(state, result)
            return result
        binary = shutil.which("msfrpcd")
        if not binary:
            result = _metasploit_rpc_preflight_result("failed", "msfrpcd_not_found", tool_id=tool_id, caller=caller)
            self._record_metasploit_rpc_preflight_event(state, result)
            return result
        host = str(os.environ.get("MSF_RPC_HOST") or "127.0.0.1").strip()
        if host not in {"127.0.0.1", "localhost", "::1"}:
            result = _metasploit_rpc_preflight_result("failed", "rpc_host_not_local", tool_id=tool_id, caller=caller)
            self._record_metasploit_rpc_preflight_event(state, result)
            return result
        user = str(os.environ.get("MSF_RPC_USER") or "msf").strip() or "msf"
        password = str(os.environ.get("MSF_RPC_PASS") or "").strip()
        if not password:
            password = f"netsec-{secrets.token_hex(8)}"
            os.environ["MSF_RPC_PASS"] = password
        try:
            preferred_port = int(os.environ.get("MSF_RPC_PORT") or "55552")
        except (TypeError, ValueError):
            preferred_port = 55552
        port = _metasploit_rpc_preflight_port(host, preferred_port)
        os.environ["NETSEC_MSF_ADAPTER"] = "rpc"
        os.environ["MSF_RPC_HOST"] = host
        os.environ["MSF_RPC_PORT"] = str(port)
        os.environ["MSF_RPC_USER"] = user
        os.environ["MSF_RPC_URI"] = str(os.environ.get("MSF_RPC_URI") or "/api/")
        os.environ["MSF_RPC_SSL"] = str(os.environ.get("MSF_RPC_SSL") or "0")
        command = [
            binary,
            "-U",
            user,
            "-P",
            password,
            "-a",
            host,
            "-p",
            str(port),
            "-S",
            "-n",
            "-f",
        ]
        try:
            subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as exc:
            result = _metasploit_rpc_preflight_result(
                "failed",
                "msfrpcd_start_failed",
                tool_id=tool_id,
                caller=caller,
                error=str(exc)[:300],
            )
            self._record_metasploit_rpc_preflight_event(state, result)
            return result
        deadline = time.time() + 35
        while time.time() < deadline:
            if _metasploit_rpc_reachable():
                result = _metasploit_rpc_preflight_result("started", "msfrpcd_started", tool_id=tool_id, caller=caller, port=port)
                self._metasploit_rpc_preflight_cache = result
                self._record_metasploit_rpc_preflight_event(state, result)
                return result
            time.sleep(1.0)
        result = _metasploit_rpc_preflight_result("failed", "msfrpcd_start_timeout", tool_id=tool_id, caller=caller, port=port)
        self._record_metasploit_rpc_preflight_event(state, result)
        return result

    def _record_presentation_msf_rpc_event(
        self,
        state: RunState,
        result: dict[str, Any],
    ) -> None:
        payload = {
            "run_id": state.run_id,
            **dict(result),
        }
        self.store.record_event("presentation_msf_rpc_preflight", payload)
        self.session.record_event("presentation_msf_rpc_preflight", payload)
        self._emit("presentation_msf_rpc_preflight", payload)

    def _record_metasploit_rpc_preflight_event(self, state: RunState, result: dict[str, Any]) -> None:
        payload = {
            "run_id": state.run_id,
            **dict(result),
        }
        self.store.record_event("metasploit_rpc_preflight", payload)
        self.session.record_event("metasploit_rpc_preflight", payload)
        self._emit("metasploit_rpc_preflight", payload)

    def _metasploit_rpc_preflight_feedback(
        self,
        state: RunState,
        *,
        tool_id: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any] | None:
        if not str(tool_id or "").startswith("metasploit_"):
            return None
        result = self._ensure_metasploit_rpc_ready(
            state,
            caller="tool_execution_preflight",
            tool_id=tool_id,
            arguments=arguments,
        )
        if result.get("status") in {"ready", "started", "skipped"}:
            return None
        return _metasploit_rpc_preflight_feedback(tool_id, arguments, result)

    def _llm_first_loop(self, state: RunState, scope: Scope, max_steps: int, *, budget_start_turn: int = 0) -> None:
        provider = self.provider
        messages = self._initial_messages(state, scope)
        loop_steps = 0
        setattr(state, "_run_budget_start_turn", budget_start_turn)
        while loop_steps < max_steps:
            llm_budget_feedback = self._llm_run_token_budget_feedback(
                state,
                purpose="planner_turn",
                step_index=state.step_index,
            )
            if llm_budget_feedback is not None:
                self._record_llm_run_token_budget_deferred(state, scope, llm_budget_feedback)
                break
            pre_turn_event = self._maybe_operator_decision_branch(
                state,
                scope,
                max_steps=max_steps,
                remaining_steps=max(0, max_steps - loop_steps),
            )
            if pre_turn_event is not None:
                messages.append(pre_turn_event)
            loop_steps += 1
            state.step_index += 1
            state.llm_turn_count += 1
            budget_turn_count = state.llm_turn_count - budget_start_turn
            remaining_steps = max(0, max_steps - loop_steps)
            setattr(state, "_remaining_steps_current_turn", remaining_steps)
            self._emit(
                "llm_step_started",
                {
                    "step_index": state.step_index,
                    "llm_turn_count": state.llm_turn_count,
                    "total_llm_turn_count": state.llm_turn_count,
                    "budget_turn_count": budget_turn_count,
                    "max_llm_turns": max_steps,
                    "run_budget_start_turn": budget_start_turn,
                    "phase": state.phase,
                    "remaining_steps": remaining_steps,
                },
            )
            tool_schema_mode = self.app_config.run.tool_schema_mode
            tools = self._tool_runtime_client_for(scope).list_model_tools(
                phase=None,
                dynamic_bootstrap=tool_schema_mode in {"native_dynamic", "mcp_dynamic"},
            )
            context_pack = self._build_context_pack(
                state,
                scope,
                max_steps=max_steps,
                remaining_steps=remaining_steps,
            )
            prompt_context = prompt_delta_from_runtime(context_pack)
            user_message = {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "agent_turn_delta_v1",
                        "phase_guidance": phase_prompt(state.phase),
                        "runtime_delta": prompt_context,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
            messages.append(user_message)
            self._compact_messages_if_needed(messages, state, scope, tools=tools)
            prompt_profile = self._record_prompt_profile(
                state=state,
                messages=messages,
                tools=tools,
                user_message=user_message,
                prompt_context=prompt_context,
                budget_turn_count=budget_turn_count,
                max_steps=max_steps,
                tool_schema_strategy=tool_schema_mode,
            )
            result = self._chat_with_retry(
                provider,
                messages=messages,
                tools=tools,
                state=state,
                purpose="planner_turn",
                step_index=state.step_index,
            )
            normalized_tool_calls = _normalized_tool_calls(result.tool_calls)
            assistant_message = _assistant_message_with_tool_calls(result.message, normalized_tool_calls)
            llm_usage = usage_from_result(result)
            llm_route = self._llm_route_payload(result)
            llm_budget = self._llm_budget_snapshot(extra_usage=llm_usage)
            self._emit(
                "llm_step_completed",
                {
                    "step_index": state.step_index,
                    "llm_turn_count": state.llm_turn_count,
                    "total_llm_turn_count": state.llm_turn_count,
                    "budget_turn_count": budget_turn_count,
                    "max_llm_turns": max_steps,
                    "run_budget_start_turn": budget_start_turn,
                    "phase": state.phase,
                    "tool_call_count": len(normalized_tool_calls),
                    "llm_usage": llm_usage,
                    "llm_budget": llm_budget,
                    "llm_route": llm_route,
                    "prompt_profile": prompt_profile,
                    "control_preview": str(assistant_message.get("content") or "")[:240],
                },
            )
            self.store.record_event(
                "llm_turn",
                {
                    "step": state.step_index,
                    "llm_turn_count": state.llm_turn_count,
                    "total_llm_turn_count": state.llm_turn_count,
                    "budget_turn_count": budget_turn_count,
                    "max_llm_turns": max_steps,
                    "run_budget_start_turn": budget_start_turn,
                    "phase": state.phase,
                    "message": assistant_message,
                    "tool_call_count": len(normalized_tool_calls),
                    "llm_usage": llm_usage,
                    "llm_budget": llm_budget,
                    "llm_route": llm_route,
                    "prompt_profile": prompt_profile,
                },
            )
            self.session.record_turn(
                {
                    "step_index": state.step_index,
                    "llm_turn_count": state.llm_turn_count,
                    "total_llm_turn_count": state.llm_turn_count,
                    "budget_turn_count": budget_turn_count,
                    "max_llm_turns": max_steps,
                    "run_budget_start_turn": budget_start_turn,
                    "phase": state.phase,
                    "messages": {
                        "user": user_message,
                        "assistant": assistant_message,
                    },
                    "decision_context": context_pack,
                    "prompt_context": prompt_context,
                    "prompt_profile": prompt_profile,
                    "available_tool_ids": [
                        item.get("function", {}).get("name")
                        for item in tools
                        if item.get("function", {}).get("name")
                    ],
                    "tool_calls": list(normalized_tool_calls),
                    "llm_usage": llm_usage,
                    "llm_budget": llm_budget,
                    "llm_route": llm_route,
                    "pending_actions": list(state.next_actions),
                    "last_control_action": state.last_control_action,
                    "last_control_reason": state.last_control_reason,
                    **self._runtime_memory_snapshot(state),
                }
            )

            messages.append(assistant_message)
            if not normalized_tool_calls:
                action = self._handle_control_message(state, assistant_message)
                self._refresh_skill_recommendations(state, scope, reason=f"control:{action or 'none'}")
                self._write_checkpoint(state, scope, event=f"control:{action or 'none'}")
                if action not in {"stop", "report", "request_human_gate"}:
                    branch_event = self._maybe_operator_decision_branch(
                        state,
                        scope,
                        max_steps=max_steps,
                        remaining_steps=remaining_steps,
                    )
                    if branch_event is not None:
                        messages.append(branch_event)
                        continue
                if action in {"stop", "report"}:
                    redirect_phase = self._redirect_premature_terminal_control(
                        state,
                        action=action,
                        max_steps=max_steps,
                        remaining_steps=remaining_steps,
                    )
                    if redirect_phase:
                        messages.append(
                            self._event_delta_message(
                                f"{action}_deferred",
                                state,
                                {
                                    "next_phase": redirect_phase,
                                    "reason": state.last_control_reason,
                                    "terminal_action": action,
                                },
                            )
                        )
                        continue
                    if action == "stop":
                        break
                    state.phase = "report"
                    break
                if action == "request_human_gate":
                    if not self._handle_control_gate_request(state, assistant_message):
                        break
                if action == "phase_change":
                    messages.append(self._event_delta_message("phase_change", state, {"reason": state.last_control_reason}))
                continue

            responded_tool_call_ids: set[str] = set()
            stop_after_tool_calls = False
            for index, raw_tool_call in enumerate(normalized_tool_calls):
                from agent.core.tool_call import tool_call_from_deepseek, tool_call_function_name

                function_name = tool_call_function_name(raw_tool_call)
                raw_tool_call_id = str(raw_tool_call.get("id") or function_name or f"call_{index}")
                control_action, _ = normalize_control_tool_call(raw_tool_call)
                if control_action in CONTROL_TOOL_CALLS:
                    if function_name not in CONTROL_TOOL_CALLS:
                        self.session.record_event(
                            "llm_control_tool_call_recovered",
                            {
                                "raw_tool_call_id": raw_tool_call_id,
                                "function_name": function_name,
                                "normalized_action": control_action,
                                "raw_tool_call": raw_tool_call,
                            },
                        )
                    action, control_message = self._handle_control_tool_call(state, raw_tool_call)
                    self._refresh_skill_recommendations(state, scope, reason=f"control_tool_call:{action or 'none'}")
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": raw_tool_call_id,
                            "content": json.dumps(
                                {"handled_as_control": True, "action": action or function_name},
                                ensure_ascii=False,
                            ),
                        }
                    )
                    responded_tool_call_ids.add(raw_tool_call_id)
                    self._write_checkpoint(state, scope, event=f"control_tool_call:{action or 'none'}")
                    if action == "request_human_gate":
                        if not self._handle_control_gate_request(state, control_message):
                            self._append_skipped_tool_messages(
                                messages,
                                tuple(normalized_tool_calls),
                                responded_tool_call_ids,
                                reason="stopped after unconfirmed human gate request",
                            )
                            loop_steps = max_steps
                            break
                        self._append_skipped_tool_messages(
                            messages,
                            tuple(normalized_tool_calls),
                            responded_tool_call_ids,
                            reason="deferred after control gate confirmation",
                        )
                        messages.append(self._event_delta_message("human_gate_confirmed", state, {"tool_id": function_name}))
                        stop_after_tool_calls = True
                        break
                    if action in {"stop", "report"}:
                        redirect_phase = self._redirect_premature_terminal_control(
                            state,
                            action=action,
                            max_steps=max_steps,
                            remaining_steps=remaining_steps,
                        )
                        if redirect_phase:
                            self._append_skipped_tool_messages(
                                messages,
                                tuple(normalized_tool_calls),
                                responded_tool_call_ids,
                                reason=f"deferred after {action} redirect",
                            )
                            messages.append(
                                self._event_delta_message(
                                    f"{action}_deferred",
                                    state,
                                    {
                                        "next_phase": redirect_phase,
                                        "reason": state.last_control_reason,
                                        "terminal_action": action,
                                    },
                                )
                            )
                            stop_after_tool_calls = True
                            break
                        self._append_skipped_tool_messages(
                            messages,
                            tuple(normalized_tool_calls),
                            responded_tool_call_ids,
                            reason=f"stopped after control action {action}",
                        )
                        loop_steps = max_steps
                        break
                    branch_event = self._maybe_operator_decision_branch(
                        state,
                        scope,
                        max_steps=max_steps,
                        remaining_steps=remaining_steps,
                    )
                    if branch_event is not None:
                        self._append_skipped_tool_messages(
                            messages,
                            tuple(normalized_tool_calls),
                            responded_tool_call_ids,
                            reason="deferred after control action triggered operator branch selection",
                        )
                        messages.append(branch_event)
                        stop_after_tool_calls = True
                        break
                    self._append_skipped_tool_messages(
                        messages,
                        tuple(normalized_tool_calls),
                        responded_tool_call_ids,
                        reason=f"deferred after control action {action or function_name}",
                    )
                    messages.append(self._event_delta_message("control_action", state, {"action": action or function_name}))
                    stop_after_tool_calls = True
                    break
                if function_name in CONTROL_TOOL_CALL_META_NAMES:
                    tool_call = ToolCall(tool_id=function_name or "malformed_control_tool_call", arguments={}, reason="malformed control metadata tool call")
                    output = _control_metadata_tool_call_output(function_name, raw_tool_call)
                    self.store.record_tool_output(output)
                    self.session.record_event(
                        "llm_control_metadata_tool_call_recovered",
                        {
                            "tool_call_id": raw_tool_call_id,
                            "function_name": function_name,
                            "raw_tool_call": raw_tool_call,
                        },
                    )
                else:
                    try:
                        tool_call = tool_call_from_deepseek(raw_tool_call)
                    except ValueError as exc:
                        tool_call = ToolCall(tool_id=function_name or "unknown_tool", arguments={}, reason="invalid model tool call")
                        output = _invalid_tool_call_output(tool_call.tool_id, {}, str(exc))
                        self.store.record_tool_output(output)
                        self.session.record_event(
                            "invalid_model_tool_call",
                            {
                                "tool_call_id": raw_tool_call_id,
                                "function_name": function_name,
                                "error": str(exc),
                                "raw_tool_call": raw_tool_call,
                            },
                        )
                    else:
                        request_arguments = {**tool_call.arguments, "reason": tool_call.reason}
                        role_budget_feedback = self._role_tool_budget_feedback(
                            state,
                            tool_id=tool_call.tool_id,
                            arguments=request_arguments,
                        )
                        if role_budget_feedback is not None:
                            output = _deferred_semantic_output(tool_call.tool_id, request_arguments, role_budget_feedback)
                            self.store.record_tool_output(output)
                            self.session.record_event(
                                "role_tool_budget_deferred",
                                {
                                    "tool_id": tool_call.tool_id,
                                    "arguments": dict(output.request_arguments),
                                    "feedback": role_budget_feedback,
                                },
                            )
                            self._emit(
                                "role_tool_budget_deferred",
                                {
                                    "tool_id": tool_call.tool_id,
                                    "phase": state.phase,
                                    "used_tool_calls": role_budget_feedback["used_tool_calls"],
                                    "max_tool_calls": role_budget_feedback["max_tool_calls"],
                                },
                            )
                        else:
                            output = self._execute_tool_safely(
                                state,
                                scope,
                                tool_call.tool_id,
                                request_arguments,
                            )
                observation = observe_tool_output(state, output)
                self._refresh_skill_recommendations(state, scope, reason=f"tool:{tool_call.tool_id}")
                feedback = tool_output_feedback(output, observation)
                self._emit(
                    "tool_feedback",
                    {
                        "step_index": state.step_index,
                        "phase": state.phase,
                        "tool_id": tool_call.tool_id,
                        "status": output.status,
                        "failure_category": observation.failure_category,
                        "summary": observation.summary[:240],
                    },
                )
                self.store.record_event("llm_tool_feedback", feedback)
                self.session.record_event(
                    "tool_feedback",
                    {
                        "step_index": state.step_index,
                        "phase": state.phase,
                        "tool_call": tool_call,
                        "feedback": feedback,
                    },
                )
                state.step_index += 1
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": raw_tool_call_id,
                        "content": json.dumps(feedback, ensure_ascii=False),
                }
                )
                responded_tool_call_ids.add(raw_tool_call_id)
                self._write_checkpoint(state, scope, event=f"tool:{tool_call.tool_id}")
                branch_event = self._maybe_operator_decision_branch(
                    state,
                    scope,
                    max_steps=max_steps,
                    remaining_steps=remaining_steps,
                )
                if branch_event is not None:
                    self._append_skipped_tool_messages(
                        messages,
                        tuple(normalized_tool_calls),
                        responded_tool_call_ids,
                        reason="deferred after operator attack surface branch selection",
                    )
                    messages.append(branch_event)
                    stop_after_tool_calls = True
                    break
                critic_action = self._critic_after_feedback(
                    provider,
                    state,
                    scope,
                    feedback,
                    max_steps=max_steps,
                    remaining_steps=remaining_steps,
                )
                if critic_action in {"stop", "report"}:
                    redirect_phase = self._redirect_premature_terminal_control(
                        state,
                        action=critic_action,
                        max_steps=max_steps,
                        remaining_steps=remaining_steps,
                    )
                    if redirect_phase:
                        self._append_skipped_tool_messages(
                            messages,
                            tuple(normalized_tool_calls),
                            responded_tool_call_ids,
                            reason=f"deferred after critic {critic_action} redirect",
                        )
                        messages.append(
                            self._event_delta_message(
                                f"{critic_action}_deferred",
                                state,
                                {
                                    "next_phase": redirect_phase,
                                    "reason": state.last_control_reason,
                                    "terminal_action": critic_action,
                                },
                            )
                        )
                        stop_after_tool_calls = True
                        break
                    self._append_skipped_tool_messages(
                        messages,
                        tuple(normalized_tool_calls),
                        responded_tool_call_ids,
                        reason=f"stopped after critic action {critic_action}",
                    )
                    loop_steps = max_steps
                    break
                if critic_action == "request_human_gate":
                    if not self._handle_control_gate_request(state, assistant_message):
                        self._append_skipped_tool_messages(
                            messages,
                            tuple(normalized_tool_calls),
                            responded_tool_call_ids,
                            reason="stopped after unconfirmed critic gate",
                        )
                        loop_steps = max_steps
                        break
                    self._append_skipped_tool_messages(
                        messages,
                        tuple(normalized_tool_calls),
                        responded_tool_call_ids,
                        reason="deferred after critic gate confirmation",
                    )
                    messages.append(self._event_delta_message("human_gate_confirmed", state, {"source": "critic"}))
                    stop_after_tool_calls = True
                    break
                branch_event = self._maybe_operator_decision_branch(
                    state,
                    scope,
                    max_steps=max_steps,
                    remaining_steps=remaining_steps,
                )
                if branch_event is not None:
                    self._append_skipped_tool_messages(
                        messages,
                        tuple(normalized_tool_calls),
                        responded_tool_call_ids,
                        reason="deferred after post-critic operator branch selection",
                    )
                    messages.append(branch_event)
                    stop_after_tool_calls = True
                    break
                if index >= 2:
                    self._append_skipped_tool_messages(
                        messages,
                        tuple(normalized_tool_calls),
                        responded_tool_call_ids,
                        reason="deferred because per-turn tool execution limit was reached",
                    )
                    messages.append(self._event_delta_message("per_turn_tool_limit", state, {"limit": 3}))
                    stop_after_tool_calls = True
                    break
            if stop_after_tool_calls:
                continue
        write_run_reports(self.store.run_dir, state)

    def _redirect_premature_report(self, state: RunState, *, max_steps: int, remaining_steps: int) -> str | None:
        return self._redirect_premature_terminal_control(
            state,
            action="report",
            max_steps=max_steps,
            remaining_steps=remaining_steps,
        )

    def _redirect_premature_terminal_control(
        self,
        state: RunState,
        *,
        action: str,
        max_steps: int,
        remaining_steps: int,
    ) -> str | None:
        terminal_action = action if action in {"report", "stop"} else "report"
        state.phase = normalize_phase(state.phase, default=state.phase)
        unresolved_summary = unresolved_attack_surface_summary(state, max_items=6)
        active_unresolved = _has_active_unresolved_l4_surfaces(unresolved_summary)
        if remaining_steps <= 1:
            if (
                state.intent.mode in {"rce_confirm", "full_lab"}
                and state.phase == "rce_confirmation"
                and state.summary.l3_validation
                and not state.summary.l4_control
                and (active_unresolved or _state_has_active_l4_work(state))
            ):
                reason = _budget_exhausted_with_active_paths_reason(unresolved_summary)
                state.last_control_action = terminal_action
                state.last_control_reason = reason
                state.next_actions = [reason]
                payload = {
                    "terminal_action": terminal_action,
                    "mode": state.intent.mode,
                    "phase": state.phase,
                    "reason": reason,
                    "remaining_steps": remaining_steps,
                    "max_steps": max_steps,
                    "attack_surfaces": unresolved_summary,
                }
                self.store.record_event(f"budget_exhausted_{terminal_action}_with_active_paths", payload)
                self.session.record_event(f"budget_exhausted_{terminal_action}_with_active_paths", payload)
                self._emit(f"budget_exhausted_{terminal_action}_with_active_paths", payload)
            return None
        if (
            state.intent.mode in {"rce_confirm", "crash_confirm", "full_lab"}
            and not state.summary.l3_validation
            and not (state.attack_surface_focus or state.attack_surface_selection_confirmed)
            and _attack_surface_branch_candidates(state)
        ):
            previous_phase = state.phase
            if state.phase != "validation":
                if previous_phase and previous_phase not in state.completed_phases:
                    state.completed_phases.append(previous_phase)
                state.phase = "validation"
            reason = (
                f"{state.intent.mode} has selectable L3 attack-surface evidence, but no operator focus is selected. "
                f"Present the durable attack-surface branch before {terminal_action} or any RCE/channel work."
            )
            state.last_control_action = "continue"
            state.last_control_reason = reason
            state.next_actions = [reason]
            payload = {
                "terminal_action": terminal_action,
                "mode": state.intent.mode,
                "from_phase": previous_phase,
                "phase": state.phase,
                "reason": reason,
                "remaining_steps": remaining_steps,
                "max_steps": max_steps,
            }
            self.store.record_event(f"premature_{terminal_action}_deferred_for_attack_surface_selection", payload)
            self.session.record_event(f"premature_{terminal_action}_deferred_for_attack_surface_selection", payload)
            self._emit(f"premature_{terminal_action}_deferred_for_attack_surface_selection", payload)
            self._write_checkpoint(state, self._scope_for_intent(state.intent), event=f"premature_{terminal_action}_deferred_for_attack_surface_selection")
            return state.phase
        if (
            state.intent.mode in {"rce_confirm", "full_lab"}
            and state.phase == "rce_confirmation"
            and not state.summary.l4_control
            and not (state.intent.mode == "full_lab" and state.summary.command_primitive and not state.summary.l5_impact)
        ):
            if not has_unresolved_attack_surfaces(state, require_l4=True):
                if state.summary.l3_validation and _state_has_active_l4_work(state):
                    reason = _same_phase_report_reason(state, action=terminal_action)
                    state.last_control_action = "continue"
                    state.last_control_reason = reason
                    state.next_actions = [reason]
                    payload = {
                        "terminal_action": terminal_action,
                        "mode": state.intent.mode,
                        "phase": state.phase,
                        "reason": reason,
                        "remaining_steps": remaining_steps,
                        "max_steps": max_steps,
                        "attack_surfaces": unresolved_summary,
                        "note": (
                            "L3 attack-surface evidence exists but L4 is missing; defer terminal control "
                            "until the turn budget is nearly exhausted, even if the current queue is sparse."
                        ),
                    }
                    self.store.record_event(f"premature_{terminal_action}_deferred", payload)
                    self.session.record_event(f"premature_{terminal_action}_deferred", payload)
                    self._emit(f"premature_{terminal_action}_deferred", payload)
                    if terminal_action != "report":
                        self.store.record_event("premature_report_deferred", payload)
                        self.session.record_event("premature_report_deferred", payload)
                        self._emit("premature_report_deferred", payload)
                    self._write_checkpoint(state, self._scope_for_intent(state.intent), event=f"premature_{terminal_action}_deferred")
                    return state.phase
                target_phase = _mode_target_phase(state)
                if not target_phase:
                    return None
                if state.phase == target_phase:
                    return None
                previous_phase = state.phase
                if previous_phase not in state.completed_phases:
                    state.completed_phases.append(previous_phase)
                state.phase = target_phase
                state.last_control_action = "phase_change"
                reason = _mode_target_reason(state)
                state.last_control_reason = reason
                state.next_actions = [reason] if reason else []
                self.store.record_event(
                    f"premature_{terminal_action}_redirected",
                    {
                        "terminal_action": terminal_action,
                        "mode": state.intent.mode,
                        "from_phase": previous_phase,
                        "to_phase": target_phase,
                        "reason": reason,
                        "remaining_steps": remaining_steps,
                        "max_steps": max_steps,
                        "attack_surfaces": unresolved_summary,
                    },
                )
                self.session.record_event(
                    f"premature_{terminal_action}_redirected",
                    {
                        "terminal_action": terminal_action,
                        "mode": state.intent.mode,
                        "from_phase": previous_phase,
                        "to_phase": target_phase,
                        "reason": reason,
                        "remaining_steps": remaining_steps,
                        "max_steps": max_steps,
                        "attack_surfaces": unresolved_summary,
                    },
                )
                self._emit(
                    f"premature_{terminal_action}_redirected",
                    {
                        "terminal_action": terminal_action,
                        "mode": state.intent.mode,
                        "from_phase": previous_phase,
                        "to_phase": target_phase,
                        "reason": reason,
                        "remaining_steps": remaining_steps,
                        "max_steps": max_steps,
                        "attack_surfaces": unresolved_summary,
                    },
                )
                self._write_checkpoint(state, self._scope_for_intent(state.intent), event=f"premature_{terminal_action}_redirected")
                return state.phase
        same_phase_redirect = _same_phase_report_redirect(state)
        if same_phase_redirect:
            reason = _same_phase_report_reason(state, action=terminal_action)
            state.last_control_action = "continue"
            state.last_control_reason = reason
            state.next_actions = [reason]
            payload = {
                "terminal_action": terminal_action,
                "mode": state.intent.mode,
                "phase": state.phase,
                "reason": reason,
                "remaining_steps": remaining_steps,
                "max_steps": max_steps,
                "attack_surfaces": unresolved_attack_surface_summary(state, max_items=6),
            }
            self.store.record_event(f"premature_{terminal_action}_deferred", payload)
            self.session.record_event(f"premature_{terminal_action}_deferred", payload)
            self._emit(f"premature_{terminal_action}_deferred", payload)
            if terminal_action != "report":
                self.store.record_event("premature_report_deferred", payload)
                self.session.record_event("premature_report_deferred", payload)
                self._emit("premature_report_deferred", payload)
            self._write_checkpoint(state, self._scope_for_intent(state.intent), event=f"premature_{terminal_action}_deferred")
            return state.phase
        target_phase = _mode_target_phase(state)
        if not target_phase:
            return None
        if state.phase == target_phase:
            return None
        reason = _mode_target_reason(state)
        if not reason:
            return None
        previous_phase = state.phase
        if previous_phase not in state.completed_phases:
            state.completed_phases.append(previous_phase)
        state.phase = target_phase
        state.last_control_action = "phase_change"
        state.last_control_reason = reason
        state.next_actions = [reason]
        self.store.record_event(
            f"premature_{terminal_action}_redirected",
            {
                "terminal_action": terminal_action,
                "mode": state.intent.mode,
                "from_phase": previous_phase,
                "to_phase": target_phase,
                "reason": reason,
                "remaining_steps": remaining_steps,
                "max_steps": max_steps,
            },
        )
        self.session.record_event(
            f"premature_{terminal_action}_redirected",
            {
                "terminal_action": terminal_action,
                "mode": state.intent.mode,
                "from_phase": previous_phase,
                "to_phase": target_phase,
                "reason": reason,
                "remaining_steps": remaining_steps,
            },
        )
        self._emit(
            f"premature_{terminal_action}_redirected",
            {
                "terminal_action": terminal_action,
                "mode": state.intent.mode,
                "from_phase": previous_phase,
                "to_phase": target_phase,
                "reason": reason,
            },
        )
        if terminal_action != "report":
            legacy_payload = {
                "terminal_action": terminal_action,
                "mode": state.intent.mode,
                "from_phase": previous_phase,
                "to_phase": target_phase,
                "reason": reason,
                "remaining_steps": remaining_steps,
                "max_steps": max_steps,
            }
            self.store.record_event("premature_report_redirected", legacy_payload)
            self.session.record_event("premature_report_redirected", legacy_payload)
        self._write_checkpoint(state, self._scope_for_intent(state.intent), event=f"mode_target:{target_phase}")
        return target_phase

    def _heuristic_enumeration_loop(self, state: RunState, scope: Scope, max_steps: int, ask_model: bool) -> None:
        steps = 0
        while steps < max_steps:
            steps += 1
            next_call = self._choose_next_tool(state, ask_model=ask_model)
            if next_call is None:
                break
            output = self._execute_tool_safely(state, scope, next_call.tool_id, next_call.arguments)
            observe_tool_output(state, output)
            self._write_checkpoint(state, scope, event=f"heuristic_tool:{next_call.tool_id}")
            if output.status == "not_implemented":
                continue
        write_run_reports(self.store.run_dir, state)

    def _choose_next_tool(self, state: RunState, ask_model: bool) -> ToolCall | None:
        if ask_model:
            model_call = self._model_next_tool(state)
            if model_call:
                return model_call

        open_ports = {service.port for service in state.services if service.state == "open"}
        target = state.selected_target
        if not target:
            return None

        already = {observation.tool_id for observation in state.observations}
        web_service = _first_web_service(state)
        if web_service is not None and "curl_http_probe" not in already:
            scheme = "https" if web_service.port == 443 else "http"
            suffix = "" if web_service.port in {80, 443} else f":{web_service.port}"
            return ToolCall(
                "curl_http_probe",
                {"url": f"{scheme}://{target}{suffix}/", "method": "GET", "reason": "fingerprint exposed HTTP surface"},
            )
        if 80 in open_ports and "whatweb_fingerprint" not in already:
            return ToolCall(
                "whatweb_fingerprint",
                {"url": f"http://{target}/", "aggression": "1", "reason": "fingerprint IIS web surface"},
            )
        if 445 in open_ports and "smbclient_enum" not in already:
            return ToolCall("smbclient_enum", {"target": target, "auth_mode": "anonymous", "reason": "enumerate SMB shares"})
        return None

    def _write_llm_findings_report(self, state: RunState) -> None:
        """Ask the planner once to turn evidence into a target-facing findings report.

        ``write_run_reports`` already writes a deterministic fallback report and
        the JSON/prompt material.  This method only runs at final run/resume
        completion and overwrites ``findings-report.md`` if the LLM returns a
        plausible Markdown report.  On any error, the fallback remains intact.
        """

        findings_payload, findings_prompt, fallback_markdown = build_findings_report_material(state)
        findings = list(findings_payload.get("findings") or [])
        if not findings:
            self.store.record_event(
                "llm_findings_report_skipped",
                {"reason": "no_reportable_findings", "path": "findings-report.md"},
            )
            self.session.record_event(
                "llm_findings_report_skipped",
                {"reason": "no_reportable_findings", "path": "findings-report.md"},
            )
            return

        budget_feedback = self._llm_run_token_budget_feedback(
            state,
            purpose="findings_report",
            step_index=state.step_index,
        )
        if budget_feedback is not None:
            payload = {
                "reason": "llm_token_budget_exhausted",
                "path": "findings-report.md",
                "feedback": budget_feedback,
            }
            self.store.record_event("llm_findings_report_skipped", payload)
            self.session.record_event("llm_findings_report_skipped", payload)
            self._emit("llm_findings_report_skipped", payload)
            return

        messages = [
            {
                "role": "system",
                "content": (
                    "You are writing an authorized penetration-test findings report for the tested target. "
                    "Use only the supplied evidence. Do not invent exploit success, credentials, sessions, or impact."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "instructions": findings_prompt,
                        "findings_report_input": findings_payload,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            },
        ]
        try:
            result = self._chat_with_retry(
                self.provider,
                messages=messages,
                tools=None,
                state=state,
                purpose="findings_report",
                step_index=state.step_index,
            )
            usage = usage_from_result(result)
            if usage:
                self.session.record_llm_usage(
                    source="findings_report",
                    phase=state.phase,
                    step_index=state.step_index,
                    usage=usage,
                    budget=self._llm_budget_snapshot(extra_usage=usage),
                    route=self._llm_route_payload(result),
                )
            content = str((getattr(result, "message", {}) or {}).get("content") or "").strip()
            if not _looks_like_findings_report(content):
                raise ValueError("LLM findings report was empty or did not look like Markdown findings output.")
            path = self.store.run_dir / "findings-report.md"
            path.write_text(content + ("\n" if not content.endswith("\n") else ""), encoding="utf-8")
            payload = {
                "path": str(path),
                "finding_count": len(findings),
                "llm_usage": usage,
                "fallback_preserved": False,
            }
            self.store.record_event("llm_findings_report_written", payload)
            self.session.record_event("llm_findings_report_written", payload)
            self._emit("llm_findings_report_written", payload)
        except Exception as exc:  # noqa: BLE001 - report fallback must not fail the run.
            fallback_path = self.store.run_dir / "findings-report.md"
            if not fallback_path.exists():
                fallback_path.write_text(fallback_markdown, encoding="utf-8")
            payload = {
                "path": str(fallback_path),
                "finding_count": len(findings),
                "error_type": type(exc).__name__,
                "error": str(exc)[:500],
                "fallback_preserved": True,
            }
            self.store.record_event("llm_findings_report_failed", payload)
            self.session.record_event("llm_findings_report_failed", payload)
            self._emit("llm_findings_report_failed", payload)

    def _model_next_tool(self, state: RunState) -> ToolCall | None:
        provider = self.provider
        scope = self._scope_for_intent(state.intent)
        tools = self._tool_runtime_client_for(scope).list_model_tools(
            phase=None,
            dynamic_bootstrap=self.app_config.run.tool_schema_mode in {"native_dynamic", "mcp_dynamic"},
        )
        messages = [
            {
                "role": "system",
                "content": self._system_prompt(),
            },
            {
                "role": "user",
                "content": json.dumps({"state": state.to_dict()}, ensure_ascii=False),
            },
        ]
        result = self._chat_with_retry(
            provider,
            messages=messages,
            tools=tools,
            state=state,
            purpose="model_next_tool",
            step_index=state.step_index,
        )
        normalized_tool_calls = _normalized_tool_calls(result.tool_calls)
        assistant_message = _assistant_message_with_tool_calls(result.message, normalized_tool_calls)
        if not normalized_tool_calls:
            self.store.record_event("llm_message", {"message": assistant_message})
            return None
        from agent.core.tool_call import tool_call_from_deepseek

        return tool_call_from_deepseek(normalized_tool_calls[0])

    def _initial_messages(self, state: RunState, scope: Scope) -> list[dict[str, Any]]:
        return [
            {"role": "system", "content": self._system_prompt() + "\n\n" + PLANNER_PROMPT},
            self._cache_prefix_message(state, scope),
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "agent_run_bootstrap_v1",
                        "phase_guidance": phase_prompt(state.phase),
                        "runtime_delta": prompt_delta_from_runtime(self._build_context_pack(state, scope)),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            },
        ]

    def _state_message(self, state: RunState, scope: Scope) -> dict[str, Any]:
        context_pack = self._build_context_pack(state, scope)
        return {
            "role": "user",
            "content": json.dumps(
                {
                    "kind": "agent_state_delta_v1",
                    "phase_guidance": phase_prompt(state.phase),
                    "runtime_delta": prompt_delta_from_runtime(context_pack),
                    "phase_memory": build_phase_memory(state, state.phase),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        }

    def _event_delta_message(self, event: str, state: RunState, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "role": "user",
            "content": json.dumps(
                {
                    "kind": "agent_event_delta_v1",
                    "event": event,
                    "phase": state.phase,
                    "step_index": state.step_index,
                    "llm_turn_count": state.llm_turn_count,
                    "payload": payload or {},
                    "state_pointer": {
                        "resource_uri": "netsec://current-context",
                        "session_uri": "netsec://current-session",
                        "run_id": state.run_id,
                        "state_version": state.step_index,
                    },
                    "note": "Latest runtime_delta will be appended at the start of the next LLM turn.",
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        }

    def _compact_messages_if_needed(
        self,
        messages: list[dict[str, Any]],
        state: RunState,
        scope: Scope,
        *,
        tools: list[dict[str, Any]] | None = None,
    ) -> None:
        high_watermark = _resolve_compaction_high_watermark(self.app_config.run)
        stable_tokens = _estimate_tokens(_stable_json(messages[:2])) if len(messages) >= 2 else 0
        tool_schema_tokens = _estimate_tokens(_stable_json(tools or []))
        suffix_tokens = _estimate_tokens(_stable_json(messages[2:])) if len(messages) > 2 else 0
        total_request_tokens = stable_tokens + tool_schema_tokens + suffix_tokens
        if total_request_tokens <= high_watermark:
            return
        last_step = int(getattr(state, "_last_transcript_compaction_step", -10_000) or -10_000)
        step_gap = int(state.step_index or 0) - last_step
        context_budget = int(getattr(self.app_config.run, "context_token_budget", 0) or 0)
        hard_limit = int(context_budget * 0.98) if context_budget > 0 else high_watermark
        if step_gap < TRANSCRIPT_COMPACTION_MIN_INTERVAL_STEPS and total_request_tokens < hard_limit:
            return

        recent_count = max(
            6,
            int(
                getattr(
                    self.app_config.run,
                    "transcript_compaction_recent_messages",
                    TRANSCRIPT_COMPACTION_RECENT_MESSAGES,
                )
                or TRANSCRIPT_COMPACTION_RECENT_MESSAGES
            ),
        )
        prefix = messages[:2]
        bootstrap = messages[2:3]
        recent_count = self._recent_count_for_compaction(messages, recent_count=recent_count, high_watermark=high_watermark)
        recent_start = self._safe_recent_message_start(messages, max_recent=recent_count)
        recent = messages[recent_start:]
        context_pack = self._build_context_pack(state, scope)
        recap = context_pack.get("session_recap") if isinstance(context_pack.get("session_recap"), dict) else {}
        reason = "context_high_watermark"
        compacted = {
            "role": "user",
            "content": json.dumps(
                {
                    "kind": "agent_transcript_compaction_v2",
                    "reason": reason,
                    "cache_effect": "cache_reset_segment",
                    "preserved_prefix": "system/cache_prefix unchanged; this starts a new cache segment after compaction",
                    "state_pointer": {
                        "resource_uri": "netsec://current-context",
                        "session_uri": "netsec://current-session",
                        "run_id": state.run_id,
                        "state_version": state.step_index,
                    },
                    "session_recap": _compact_transcript_recap(recap),
                    "omitted_message_count": max(0, recent_start - len(prefix) - len(bootstrap)),
                    "next_step": "Continue from the latest user delta and recent tool feedback; read resources for detail.",
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        }
        before_message_count = len(messages)
        messages[:] = [*prefix, *bootstrap, compacted, *recent]
        suffix_tokens_after = _estimate_tokens(_stable_json(messages[2:])) if len(messages) > 2 else 0
        event_payload = {
            "reason": reason,
            "cache_effect": "cache_reset_segment",
            "high_watermark_tokens": high_watermark,
            "stable_tokens": stable_tokens,
            "tool_schema_tokens": tool_schema_tokens,
            "suffix_tokens_before": suffix_tokens,
            "total_request_tokens_before": total_request_tokens,
            "suffix_tokens_after": suffix_tokens_after,
            "message_count_before": before_message_count,
            "message_count_after": len(messages),
            "recent_message_target": recent_count,
            "step_index": state.step_index,
            "phase": state.phase,
            "recent_start_index": recent_start,
        }
        setattr(state, "_last_transcript_compaction_step", int(state.step_index or 0))
        self.session.record_event("transcript_compaction", event_payload)
        self.store.record_event("transcript_compaction", event_payload)
        self._emit("transcript_compaction", event_payload)

    def _recent_count_for_compaction(self, messages: list[dict[str, Any]], *, recent_count: int, high_watermark: int) -> int:
        target_tokens = max(12_000, min(30_000, high_watermark // 4))
        count = min(max(6, recent_count), 18)
        while count > 6:
            recent_start = self._safe_recent_message_start(messages, max_recent=count)
            recent_tokens = _estimate_tokens(_stable_json(messages[recent_start:]))
            if recent_tokens <= target_tokens:
                break
            count -= 2
        return max(6, count)

    def _safe_recent_message_start(self, messages: list[dict[str, Any]], *, max_recent: int) -> int:
        start = max(2, len(messages) - max_recent)
        if start >= len(messages):
            return max(2, len(messages))
        while start > 2 and start < len(messages) and str(messages[start].get("role") or "") == "tool":
            start -= 1
        if start < 2:
            return 2
        if str(messages[start].get("role") or "") == "tool":
            return 2
        return start

    def _cache_prefix_message(self, state: RunState, scope: Scope) -> dict[str, Any]:
        payload = {
            "kind": "netsec_cacheable_prefix_v1",
            "purpose": (
                "Stable per-run contract. Dynamic state, observations, budgets, checkpoints, evidence paths, "
                "and tool feedback are intentionally excluded and sent only in the final user message."
            ),
            "run_static": {
                "mode": state.intent.mode,
                "target_input_type": state.intent.target_input_type,
                "authorized_scope": state.intent.authorized_scope,
                "scope": {
                    "allowed_hosts": list(scope.allowed_hosts),
                    "denied_hosts": list(scope.denied_hosts),
                    "allow_subnet_targets": scope.allow_subnet_targets,
                    "max_hosts_per_run": scope.max_hosts_per_run,
                },
            },
            "tool_index": [
                {
                    "id": tool.id,
                    "category": tool.category,
                    "risk_level": tool.risk_level,
                    "min_mode": tool.min_mode,
                    "direct_execution_from_mode": tool.direct_execution_from_mode,
                    "requires_human_gate": tool.requires_human_gate,
                    "usage_digest": _tool_usage_digest(tool),
                }
                for tool in self.registry.list(include_hidden=False)
            ],
            "tool_loading_rule": (
                "This prefix intentionally contains only a stable compact tool index. "
                "Use tool_search/tool_detail/resource_read to load detailed schemas, policy, parser, retry guidance, and current state on demand."
            ),
            "control_schema": {
                "continue": {"reason": "string"},
                "phase_change": {"reason": "string", "next_phase": "string"},
                "request_human_gate": {
                    "reason": "string",
                    "tool_id": "string",
                    "risk_level": "string",
                    "target": "string",
                },
                "report": {"reason": "string"},
                "stop": {"reason": "string"},
                "hypotheses": [
                    {
                        "id": "string",
                        "target": "string",
                        "service": "string",
                        "title": "string",
                        "cve": "optional string",
                        "severity": "string",
                        "rationale": "short evidence-based explanation",
                        "evidence": ["short evidence snippets"],
                        "status": "hypothesis|validation_evidence_seen|validated|confirmed",
                    }
                ],
                "evidence_judgements": [
                    {
                        "id": "stable short id",
                        "level": "command_primitive|l4_control|l5_impact",
                        "status": "achieved|insufficient|not_achieved",
                        "target": "selected target host/IP",
                        "service": "tcp:port or service, if relevant",
                        "cve": "optional CVE id",
                        "summary": "one sentence explaining why this proof level is reached or not reached",
                        "evidence": ["short concrete snippets from tool output or raw artifact"],
                        "evidence_refs": ["tool:<tool_id> or raw artifact path"],
                        "evidence_source": "target_origin_callback|target_command_output|target_readback|metasploit_session|before_after_state_change|operator_visual_confirmation|other",
                        "target_side_evidence": "boolean",
                        "confidence": "high|medium|low",
                    }
                ],
            },
            "evidence_judge_rule": (
                "After L3 focus selection, if recent tool output or raw artifacts prove command primitive, feedback-capable L4, "
                "or L5 impact, return a normal control JSON with evidence_judgements. The harness records your judgement and "
                "then triggers operator branch selection. If proof is insufficient, do not guess; continue the precise proof-loop stage."
            ),
        }
        return {
            "role": "system",
            "content": json.dumps(payload, ensure_ascii=False, sort_keys=True),
        }

    def _append_skipped_tool_messages(
        self,
        messages: list[dict[str, Any]],
        tool_calls: tuple[dict[str, Any], ...],
        responded_tool_call_ids: set[str],
        *,
        reason: str,
    ) -> None:
        for index, raw_tool_call in enumerate(tool_calls):
            call_id = str(raw_tool_call.get("id") or f"call_{index}")
            if call_id in responded_tool_call_ids:
                continue
            from agent.core.tool_call import tool_call_function_name

            function_name = tool_call_function_name(raw_tool_call)
            payload = {
                "status": "skipped",
                "tool_id": function_name,
                "reason": reason,
                "retry_guidance": "Re-issue this tool call in the next turn if it is still the best next action.",
            }
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": json.dumps(payload, ensure_ascii=False),
                }
            )
            responded_tool_call_ids.add(call_id)
            self.session.record_event(
                "tool_call_skipped",
                {
                    "tool_call_id": call_id,
                    "tool_id": function_name,
                    "reason": reason,
                },
            )

    def _handle_control_message(self, state: RunState, message: dict[str, Any]) -> str | None:
        content = str(message.get("content") or "").strip()
        self.store.record_event("llm_control_message", {"phase": state.phase, "content": content})
        if not content:
            return None
        payload = parse_control_json(message)
        if payload is None:
            return None
        payload = self._flow_judge_control_transition(state, payload)
        if payload is None:
            return "continue"
        action = apply_control_payload(state, payload)
        self._emit(
            "llm_control",
            {
                "phase": state.phase,
                "action": action or "none",
                "reason": str(payload.get("reason") or ""),
                "next_phase": str(payload.get("next_phase") or ""),
            },
        )
        return action or None

    def _flow_judge_control_transition(
        self,
        state: RunState,
        payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        if not self.execute or self.flow_judge is None:
            return payload
        scope = self._scope_for_intent(state.intent)
        try:
            analysis = self.flow_judge.analyze(
                state,
                scope,
                decision_kind="control_transition",
                control_payload=payload,
            )
        except Exception as exc:  # noqa: BLE001 - flow judge should fail open for control messages.
            event_payload = {
                "phase": state.phase,
                "action": str(payload.get("action") or ""),
                "status": "failed_open",
                "exception_type": type(exc).__name__,
                "error": str(exc)[:500],
            }
            self.store.record_event("flow_judge_control_failed_open", event_payload)
            self.session.record_event("flow_judge_control_failed_open", event_payload)
            self._emit("flow_judge_control_failed_open", event_payload)
            return payload
        if not analysis.findings:
            if analysis.skipped_reason:
                self.session.record_event(
                    "flow_judge_control_skipped",
                    {
                        "phase": state.phase,
                        "action": str(payload.get("action") or ""),
                        "reason": analysis.skipped_reason,
                    },
                )
            return payload
        flow_findings = [item for item in analysis.findings if str(item.get("type") or "") == "flow_judgement"]
        evidence_findings = [
            item
            for item in analysis.findings
            if str(item.get("type") or "") in {"evidence_judgement", "evidence_judgment", "model_evidence_judgement", "model_evidence_judgment"}
        ]
        merged_payload = dict(payload)
        existing_flow = merged_payload.get("flow_judgements") if isinstance(merged_payload.get("flow_judgements"), list) else []
        existing_evidence = merged_payload.get("evidence_judgements") if isinstance(merged_payload.get("evidence_judgements"), list) else []
        merged_payload["flow_judgements"] = [*existing_flow, *flow_findings]
        merged_payload["evidence_judgements"] = [*existing_evidence, *evidence_findings]
        event_payload = {
            "phase": state.phase,
            "action": str(payload.get("action") or ""),
            "finding_count": len(analysis.findings),
            "decisions": [str(item.get("decision") or "") for item in flow_findings],
            "llm_usage": analysis.usage,
            "raw_response_preview": analysis.raw_response_preview[:500],
        }
        self.store.record_event("flow_judge_control_completed", event_payload)
        self.session.record_event("flow_judge_control_completed", event_payload)
        self._emit("flow_judge_control_completed", event_payload)
        decision = next(
            (
                item
                for item in flow_findings
                if str(item.get("decision") or "").strip().lower()
            ),
            {},
        )
        decision_value = str(decision.get("decision") or "").strip().lower()
        if decision_value in {"defer", "stay"} and str(payload.get("action") or "").strip().lower() in {"phase_change", "report", "stop"}:
            apply_flow_judgements(
                state,
                {
                    "flow_judgements": flow_findings,
                    "evidence_judgements": evidence_findings,
                },
            )
            reason = str(decision.get("reason") or decision.get("required_next_step") or "Flow judge deferred this control transition.").strip()
            state.last_control_action = "continue"
            state.last_control_reason = reason
            state.next_actions = [reason] if reason else []
            self.store.record_event(
                "flow_judge_control_deferred",
                {"phase": state.phase, "requested_action": str(payload.get("action") or ""), "reason": reason},
            )
            self.session.record_event(
                "flow_judge_control_deferred",
                {"phase": state.phase, "requested_action": str(payload.get("action") or ""), "reason": reason},
            )
            self._emit("flow_judge_control_deferred", {"phase": state.phase, "reason": reason})
            return None
        if decision_value in {"advance", "report", "stop"}:
            next_phase = normalize_phase(decision.get("next_phase"), default="") if decision.get("next_phase") else ""
            if decision_value == "advance" and next_phase:
                merged_payload["action"] = "phase_change"
                merged_payload["next_phase"] = next_phase
                merged_payload["reason"] = str(decision.get("reason") or merged_payload.get("reason") or "")
            elif decision_value in {"report", "stop"}:
                merged_payload["action"] = decision_value
                merged_payload["reason"] = str(decision.get("reason") or merged_payload.get("reason") or "")
        return merged_payload

    def _handle_control_tool_call(self, state: RunState, raw_tool_call: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
        from agent.core.tool_call import normalize_control_tool_call

        action, payload = normalize_control_tool_call(raw_tool_call)
        if not action:
            payload = {"reason": "Control tool call did not specify a valid action."}
        payload = dict(payload)
        if action:
            payload["action"] = action
        message = {"role": "assistant", "content": json.dumps(payload, ensure_ascii=False)}
        self.store.record_event(
            "llm_control_tool_call",
            {
                "phase": state.phase,
                "action": action,
                "raw_tool_call": raw_tool_call,
                "normalized_control": payload,
            },
        )
        handled = self._handle_control_message(state, message)
        return handled, message

    def _apply_control_gate(self, state: RunState, message: dict[str, Any], *, confirmed: bool | None = None) -> Any:
        payload = parse_control_json(message) or {}
        gate_confirmed = bool(payload.get("confirmed", self.confirmed) if confirmed is None else confirmed)
        gate = record_human_gate(
            state,
            action=str(payload.get("action") or "request_human_gate"),
            tool_id=str(payload.get("tool_id") or ""),
            phase=state.phase,
            mode=state.intent.mode,
            target=str(payload.get("target") or state.selected_target or ""),
            risk_level=str(payload.get("risk_level") or ""),
            reason=str(payload.get("reason") or ""),
            confirmed=gate_confirmed,
        )
        self.store.record_event("human_gate_recorded", {"gate": gate})
        self._emit(
            "human_gate_recorded",
            {
                "tool_id": gate.tool_id,
                "risk_level": gate.risk_level,
                "confirmed": gate.confirmed,
                "reason": gate.reason,
            },
        )
        return gate

    def _handle_control_gate_request(self, state: RunState, message: dict[str, Any]) -> bool:
        payload = parse_control_json(message) or {}
        if state.intent.mode == "full_lab":
            audit_payload = {
                "tool_id": str(payload.get("tool_id") or ""),
                "risk_level": str(payload.get("risk_level") or ""),
                "mode": state.intent.mode,
                "phase": state.phase,
                "target": str(payload.get("target") or state.selected_target or ""),
                "reason": str(payload.get("reason") or ""),
                "via": "control",
                "decision": "allowed_by_full_lab_audit",
            }
            self.store.record_event("full_lab_gate_audit", audit_payload)
            self.session.record_event("full_lab_gate_audit", audit_payload)
            self._emit("full_lab_gate_audit", audit_payload)
            return True
        gate = self._apply_control_gate(state, message)
        if gate.confirmed or self.confirmed:
            return True
        if self.confirmation_callback is None:
            return False
        request_payload = {
            "tool_id": gate.tool_id,
            "risk_level": gate.risk_level,
            "mode": state.intent.mode,
            "phase": state.phase,
            "target": gate.target,
            "reasons": [gate.reason] if gate.reason else [],
            "arguments": dict(payload),
            "via": "control",
        }
        self.store.record_event("human_gate_required", request_payload)
        self.session.record_event("human_gate_required", request_payload)
        self._emit("human_gate_required", request_payload)
        approved = self.confirmation_callback(request_payload)
        if not approved:
            self.store.record_event("human_gate_declined", request_payload)
            self.session.record_event("human_gate_declined", request_payload)
            return False
        confirmed_gate = record_human_gate(
            state,
            action="runtime_confirm",
            tool_id=gate.tool_id,
            phase=state.phase,
            mode=state.intent.mode,
            target=gate.target,
            risk_level=gate.risk_level,
            reason=gate.reason,
            confirmed=True,
        )
        self.store.record_event("human_gate_confirmed", request_payload)
        self.session.record_event("human_gate_confirmed", request_payload)
        self.store.record_event("human_gate_recorded", {"gate": confirmed_gate})
        self._emit(
            "human_gate_recorded",
            {
                "tool_id": confirmed_gate.tool_id,
                "risk_level": confirmed_gate.risk_level,
                "confirmed": True,
                "reason": confirmed_gate.reason,
            },
        )
        return True

    def _execute_tool_safely(self, state: RunState | None, scope: Scope, tool_id: str, arguments: dict[str, Any]) -> ToolOutput:
        try:
            output = self._execute_tool(state, scope, tool_id, arguments)
        except Exception as exc:  # noqa: BLE001 - model tool failures must become recoverable feedback.
            output = _tool_execution_exception_output(tool_id, arguments, exc)
            self.store.record_tool_output(output)
            payload = {
                "tool_id": tool_id,
                "status": output.status,
                "exception_type": type(exc).__name__,
                "error": str(exc)[:500],
                "via": "orchestrator_tool_guard",
                "phase": state.phase if state else "",
            }
            self.store.record_event("tool_execution_exception", payload)
            self.session.record_event("tool_execution_exception", payload)
            self._emit("tool_execution_exception", payload)
            return output
        return self._maybe_analyze_tool_output(state, scope, output)

    def _maybe_analyze_tool_output(self, state: RunState | None, scope: Scope, output: ToolOutput) -> ToolOutput:
        if not self.execute or state is None or self.tool_output_analyst is None:
            return output
        try:
            analysis = self.tool_output_analyst.analyze(state, output)
        except Exception as exc:  # noqa: BLE001 - analyst failures must not interrupt the run.
            payload = {
                "tool_id": output.tool_id,
                "phase": state.phase,
                "status": "failed",
                "exception_type": type(exc).__name__,
                "error": str(exc)[:500],
            }
            self.store.record_event("tool_output_analysis_failed", payload)
            self.session.record_event("tool_output_analysis_failed", payload)
            self._emit("tool_output_analysis_failed", payload)
            return output
        if not analysis.findings:
            if analysis.skipped_reason and analysis.skipped_reason not in {"not_high_value_or_uncertain", "output_too_short"}:
                self.session.record_event(
                    "tool_output_analysis_skipped",
                    {
                        "tool_id": output.tool_id,
                        "phase": state.phase,
                        "reason": analysis.skipped_reason,
                    },
                )
            return output
        existing = list(output.parsed_findings)
        merged = _merge_tool_analysis_findings(existing, list(analysis.findings))
        enriched = replace(
            output,
            parsed_findings=tuple(merged),
            summary=_append_tool_analysis_summary(output.summary, analysis.findings),
        )
        payload = {
            "tool_id": output.tool_id,
            "phase": state.phase,
            "finding_count": len(analysis.findings),
            "finding_types": [str(item.get("type") or "") for item in analysis.findings],
            "statuses": [str(item.get("status") or "") for item in analysis.findings],
            "llm_usage": analysis.usage,
            "raw_response_preview": analysis.raw_response_preview[:500],
        }
        self.store.record_event("tool_output_analysis_completed", payload)
        self.session.record_event("tool_output_analysis_completed", payload)
        self._emit("tool_output_analysis_completed", payload)
        return enriched

    def _maybe_analyze_flow_judgement(self, state: RunState | None, scope: Scope, output: ToolOutput) -> ToolOutput:
        if not self.execute or state is None or self.flow_judge is None:
            return output
        try:
            analysis = self.flow_judge.analyze(
                state,
                scope,
                decision_kind="observation_transition",
                tool_output=output,
            )
        except Exception as exc:  # noqa: BLE001 - flow judge failures must not interrupt the run.
            payload = {
                "tool_id": output.tool_id,
                "phase": state.phase,
                "status": "failed",
                "exception_type": type(exc).__name__,
                "error": str(exc)[:500],
            }
            self.store.record_event("flow_judge_analysis_failed", payload)
            self.session.record_event("flow_judge_analysis_failed", payload)
            self._emit("flow_judge_analysis_failed", payload)
            return output
        if not analysis.findings:
            if analysis.skipped_reason:
                self.session.record_event(
                    "flow_judge_analysis_skipped",
                    {
                        "tool_id": output.tool_id,
                        "phase": state.phase,
                        "reason": analysis.skipped_reason,
                    },
                )
            return output
        merged = _merge_tool_analysis_findings(list(output.parsed_findings), list(analysis.findings))
        enriched = replace(
            output,
            parsed_findings=tuple(merged),
            summary=_append_tool_analysis_summary(output.summary, analysis.findings),
        )
        payload = {
            "tool_id": output.tool_id,
            "phase": state.phase,
            "finding_count": len(analysis.findings),
            "finding_types": [str(item.get("type") or "") for item in analysis.findings],
            "decision_kinds": [str(item.get("decision_kind") or "") for item in analysis.findings],
            "llm_usage": analysis.usage,
            "raw_response_preview": analysis.raw_response_preview[:500],
        }
        self.store.record_event("flow_judge_analysis_completed", payload)
        self.session.record_event("flow_judge_analysis_completed", payload)
        self._emit("flow_judge_analysis_completed", payload)
        return enriched

    def _flow_judge_preflight(
        self,
        state: RunState,
        scope: Scope,
        *,
        tool_id: str,
        arguments: dict[str, Any],
        candidate_defer: dict[str, Any] | None = None,
    ) -> ToolOutput | None:
        if not candidate_defer:
            return None
        if not self.execute or self.flow_judge is None:
            return None
        try:
            analysis = self.flow_judge.analyze(
                state,
                scope,
                decision_kind="tool_preflight",
                tool_id=tool_id,
                arguments=arguments,
                candidate_defer=candidate_defer,
            )
        except Exception as exc:  # noqa: BLE001 - flow judge should fail open, not block testing.
            payload = {
                "tool_id": tool_id,
                "phase": state.phase,
                "status": "failed_open",
                "exception_type": type(exc).__name__,
                "error": str(exc)[:500],
            }
            self.store.record_event("flow_judge_preflight_failed_open", payload)
            self.session.record_event("flow_judge_preflight_failed_open", payload)
            self._emit("flow_judge_preflight_failed_open", payload)
            return None
        if not analysis.findings:
            if analysis.skipped_reason:
                self.session.record_event(
                    "flow_judge_preflight_skipped",
                    {
                        "tool_id": tool_id,
                        "phase": state.phase,
                        "reason": analysis.skipped_reason,
                    },
                )
            return None
        flow_findings = [item for item in analysis.findings if str(item.get("type") or "") == "flow_judgement"]
        evidence_findings = [
            item
            for item in analysis.findings
            if str(item.get("type") or "") in {"evidence_judgement", "evidence_judgment", "model_evidence_judgement", "model_evidence_judgment"}
        ]
        apply_flow_judgements(
            state,
            {
                "flow_judgements": flow_findings,
                "evidence_judgements": evidence_findings,
            },
        )
        event_payload = {
            "tool_id": tool_id,
            "phase": state.phase,
            "finding_count": len(analysis.findings),
            "decisions": [str(item.get("decision") or "") for item in flow_findings],
            "llm_usage": analysis.usage,
            "raw_response_preview": analysis.raw_response_preview[:500],
        }
        self.store.record_event("flow_judge_preflight_completed", event_payload)
        self.session.record_event("flow_judge_preflight_completed", event_payload)
        self._emit("flow_judge_preflight_completed", event_payload)
        deferred = next(
            (
                item
                for item in flow_findings
                if str(item.get("decision") or "").strip().lower() == "defer"
                or str(item.get("status") or "").strip().lower() == "blocked"
            ),
            None,
        )
        if deferred is None:
            return None
        feedback = dict(deferred)
        feedback["type"] = "flow_judge_deferred"
        feedback.setdefault("requested_tool_id", tool_id)
        feedback.setdefault("summary", feedback.get("reason") or "Flow judge deferred this proposed tool call.")
        output = _deferred_semantic_output(tool_id, arguments, feedback)
        self.store.record_tool_output(output)
        self.session.record_event(
            "flow_judge_tool_deferred",
            {
                "tool_id": tool_id,
                "arguments": dict(output.request_arguments),
                "feedback": feedback,
            },
        )
        self._emit(
            "flow_judge_tool_deferred",
            {
                "tool_id": tool_id,
                "phase": state.phase,
                "reason": feedback.get("summary", ""),
            },
        )
        return output

    def _attack_surface_focus_feedback(
        self,
        state: RunState,
        scope: Scope,
        *,
        tool_id: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any] | None:
        _ = scope
        _ = tool_id
        _ = arguments
        if not self.attack_surface_focus_query or isinstance(state.attack_surface_focus, dict):
            return None
        candidates = _attack_surface_focus_candidates(state)
        selected = _select_attack_surface_from_query(candidates, self.attack_surface_focus_query)
        if selected:
            self._record_attack_surface_focus(
                state,
                selected,
                selected_by="cli_or_config",
                selection_query=self.attack_surface_focus_query,
            )
        return None

    def _maybe_select_attack_surface_branch(
        self,
        state: RunState,
        scope: Scope,
        *,
        max_steps: int,
        remaining_steps: int,
    ) -> dict[str, Any] | None:
        if state.attack_surface_focus or state.attack_surface_selection_confirmed:
            return None
        candidates = _attack_surface_branch_candidates(state)
        if not candidates:
            return None
        discovery_gap = _attack_surface_branch_discovery_gap(state, candidates)
        if discovery_gap and not self.attack_surface_focus_query:
            if not _session_has_event(self.session, "attack_surface_selection_deferred_for_discovery"):
                self.store.record_event("attack_surface_selection_deferred_for_discovery", discovery_gap)
                self.session.record_event("attack_surface_selection_deferred_for_discovery", discovery_gap)
                self._emit("attack_surface_selection_deferred_for_discovery", discovery_gap)
            return self._event_delta_message("attack_surface_selection_deferred_for_discovery", state, discovery_gap)
        selected_by = ""
        selected: dict[str, Any] | None = None
        selection_query = ""
        if self.attack_surface_focus_query:
            selected = _select_attack_surface_from_query(candidates, self.attack_surface_focus_query)
            if selected:
                selected_by = "cli_or_config"
                selection_query = self.attack_surface_focus_query
        elif (
            _should_offer_attack_surface_branch(state, candidates)
            and self.attack_surface_selector is not None
        ):
            branch_payload = {
                "reason": (
                    "Validated or validation-ready attack surfaces are available after broad discovery. "
                    "Create a durable branch point before operator focus confirmation so RCE/impact attempts do not start without an explicit selected service/CVE/path."
                ),
                "mode": state.intent.mode,
                "phase": state.phase,
                "max_steps": max_steps,
                "remaining_steps": remaining_steps,
                "candidates": [_compact_selected_attack_surface(candidate) for candidate in candidates],
            }
            self.store.record_event("attack_surface_selection_branch", branch_payload)
            self.session.record_event("attack_surface_selection_branch", branch_payload)
            self._emit("attack_surface_selection_branch", branch_payload)
            self._write_checkpoint(state, scope, event="attack_surface_selection_branch")
            self.store.record_event("attack_surface_selection_required", {"candidates": candidates})
            self.session.record_event("attack_surface_selection_required", {"candidates": candidates})
            self._emit("attack_surface_selection_required", {"candidates": candidates})
            try:
                choice = self.attack_surface_selector(candidates)
            except (EOFError, KeyboardInterrupt):
                raise
            except Exception as exc:  # noqa: BLE001 - operator selector errors should not crash non-critical loop state.
                payload = {
                    "error": str(exc)[:500],
                    "exception_type": type(exc).__name__,
                    "candidate_count": len(candidates),
                }
                self.store.record_event("attack_surface_selection_failed", payload)
                self.session.record_event("attack_surface_selection_failed", payload)
                self._emit("attack_surface_selection_failed", payload)
                return self._event_delta_message("operator_attack_surface_selection_failed", state, payload)
            selected = _select_attack_surface_from_choice(candidates, choice)
            selected_by = "operator"
            selection_query = _choice_text(choice)
            if not selected:
                if _operator_choice_declines_attack_surface(choice):
                    state.attack_surface_selection_confirmed = True
                    refresh_state_derived_fields(state)
                payload = {
                    "choice": selection_query,
                    "candidate_count": len(candidates),
                    "reason": (
                        "Operator declined attack-surface focus; selection is considered handled for this branch."
                        if state.attack_surface_selection_confirmed
                        else "Operator choice did not match an attack surface; selection remains required."
                    ),
                }
                self.store.record_event("attack_surface_selection_declined", payload)
                self.session.record_event("attack_surface_selection_declined", payload)
                self._emit("attack_surface_selection_declined", payload)
                return self._event_delta_message("operator_attack_surface_selection_declined", state, payload)
        if not selected:
            return None
        focus = self._record_attack_surface_focus(
            state,
            selected,
            selected_by=selected_by,
            selection_query=selection_query,
        )
        self._write_checkpoint(state, scope, event="attack_surface_focus_selected")
        payload = {
            "selected_attack_surface": focus,
            "selected_by": selected_by,
            "selection_query": selection_query,
            "guidance": [
                "For post-L3 attempts, focus on this selected service/CVE/path until it is exhausted or the operator resumes from the branch checkpoint.",
                "First prove an exploitable channel on the selected surface: command output, target-readable proof, target-origin callback, or observable minimal impact. Use lookup/schema/status tools freely, but keep validation, RCE, command primitive, session, and impact attempts on the selected surface.",
                "After command primitive or feedback-capable control is proven, ask/follow the post-primitive direction before choosing feedback L4 work or direct L5 impact.",
            ],
            "branch_resume_hint": "Resume from checkpoint event attack_surface_selection_branch to choose a different attack surface.",
        }
        return self._event_delta_message("operator_attack_surface_selected", state, payload)

    def _maybe_operator_decision_branch(
        self,
        state: RunState,
        scope: Scope,
        *,
        max_steps: int,
        remaining_steps: int,
    ) -> dict[str, Any] | None:
        event = self._maybe_select_attack_surface_branch(
            state,
            scope,
            max_steps=max_steps,
            remaining_steps=remaining_steps,
        )
        if event is not None:
            return event
        event = self._maybe_select_control_strategy_branch(
            state,
            scope,
            max_steps=max_steps,
            remaining_steps=remaining_steps,
        )
        if event is not None:
            return event
        event = self._maybe_select_l4_command_branch(
            state,
            scope,
            max_steps=max_steps,
            remaining_steps=remaining_steps,
        )
        if event is not None:
            return event
        return self._maybe_select_impact_goal_branch(
            state,
            scope,
            max_steps=max_steps,
            remaining_steps=remaining_steps,
        )

    def _maybe_select_control_strategy_branch(
        self,
        state: RunState,
        scope: Scope,
        *,
        max_steps: int,
        remaining_steps: int,
    ) -> dict[str, Any] | None:
        if state.operator_control_strategy or state.operator_control_strategy_confirmed:
            return None
        if not _should_offer_control_strategy_branch(state):
            return None
        candidates = _control_strategy_candidates(state)
        selected_by = ""
        selection_query = ""
        selected: dict[str, Any] | None = None
        if self.control_strategy_query:
            selected = _select_operator_option_from_choice(candidates, self.control_strategy_query)
            if selected:
                selected_by = "cli_or_config"
                selection_query = self.control_strategy_query
        elif self.control_strategy_selector is not None or self.app_config.run.interactive_control_strategy_selection:
            if self.control_strategy_selector is None:
                return None
            branch_payload = {
                "reason": (
                    "A command primitive or feedback-capable control path is now proven, and the next direction is operator-dependent. "
                    "Create a durable branch point before the operator chooses whether to pursue feedback-capable L4 or move directly to L5."
                ),
                "mode": state.intent.mode,
                "phase": state.phase,
                "max_steps": max_steps,
                "remaining_steps": remaining_steps,
                "attack_surface_focus": state.attack_surface_focus or {},
                "candidates": candidates,
            }
            self.store.record_event("control_strategy_selection_branch", branch_payload)
            self.session.record_event("control_strategy_selection_branch", branch_payload)
            self._emit("control_strategy_selection_branch", branch_payload)
            self._write_checkpoint(state, scope, event="control_strategy_selection_branch")
            self.store.record_event("control_strategy_selection_required", {"candidates": candidates})
            self.session.record_event("control_strategy_selection_required", {"candidates": candidates})
            self._emit("control_strategy_selection_required", {"candidates": candidates})
            try:
                choice = self.control_strategy_selector(candidates)
            except (EOFError, KeyboardInterrupt):
                raise
            except Exception as exc:  # noqa: BLE001 - selector failures should become operator-visible feedback.
                payload = {
                    "error": str(exc)[:500],
                    "exception_type": type(exc).__name__,
                    "candidate_count": len(candidates),
                }
                self.store.record_event("control_strategy_selection_failed", payload)
                self.session.record_event("control_strategy_selection_failed", payload)
                self._emit("control_strategy_selection_failed", payload)
                return self._event_delta_message("operator_control_strategy_selection_failed", state, payload)
            selected = _select_operator_option_from_choice(candidates, choice)
            selected_by = "operator"
            selection_query = _choice_text(choice)
            if not selected:
                payload = {
                    "choice": selection_query,
                    "candidate_count": len(candidates),
                    "reason": "Operator choice did not match a control strategy; selection remains required.",
                }
                self.store.record_event("control_strategy_selection_declined", payload)
                self.session.record_event("control_strategy_selection_declined", payload)
                self._emit("control_strategy_selection_declined", payload)
                return self._event_delta_message("operator_control_strategy_selection_declined", state, payload)
        if not selected:
            return None
        strategy = self._record_operator_control_strategy(
            state,
            selected,
            selected_by=selected_by,
            selection_query=selection_query,
        )
        self._write_checkpoint(state, scope, event="control_strategy_selected")
        return self._event_delta_message(
            "operator_control_strategy_selected",
            state,
            {
                "selected_control_strategy": strategy,
                "selected_by": selected_by,
                "selection_query": selection_query,
                "guidance": [
                    "Use this operator direction only after the channel/primitive proof already exists on the selected attack surface.",
                    "This is guidance, not a hard-coded exploit path; continue using tool evidence and proof-loop feedback.",
                    "If the operator chose feedback-capable L4 and an L4 channel already exists, ask for and execute the operator's requested L4 command before treating L4 as complete for the operator.",
                    "If the chosen strategy is blocked by tool output or external facts, explain the blocker before changing direction.",
                ],
                "branch_resume_hint": "Resume from checkpoint event control_strategy_selection_branch to choose a different post-primitive direction.",
            },
        )

    def _maybe_select_l4_command_branch(
        self,
        state: RunState,
        scope: Scope,
        *,
        max_steps: int,
        remaining_steps: int,
    ) -> dict[str, Any] | None:
        if state.operator_l4_command or state.operator_l4_command_confirmed:
            return None
        if not _should_offer_l4_command_branch(state):
            return None
        candidates = _l4_command_candidates(state)
        selected_by = ""
        selection_query = ""
        selected: dict[str, Any] | None = None
        if self.l4_command_query:
            selected = _select_l4_command_from_choice(candidates, self.l4_command_query)
            if selected:
                selected_by = "cli_or_config"
                selection_query = self.l4_command_query
        elif self.l4_command_selector is not None or self.app_config.run.interactive_l4_command_selection:
            if self.l4_command_selector is None:
                return None
            branch_payload = {
                "reason": (
                    "The operator chose feedback-capable L4 and a session/control channel is available. "
                    "Create a durable branch point before the operator chooses which target-side command to run through that channel."
                ),
                "mode": state.intent.mode,
                "phase": state.phase,
                "max_steps": max_steps,
                "remaining_steps": remaining_steps,
                "attack_surface_focus": state.attack_surface_focus or {},
                "control_strategy": state.operator_control_strategy or {},
                "candidates": candidates,
            }
            self.store.record_event("l4_command_selection_branch", branch_payload)
            self.session.record_event("l4_command_selection_branch", branch_payload)
            self._emit("l4_command_selection_branch", branch_payload)
            self._write_checkpoint(state, scope, event="l4_command_selection_branch")
            self.store.record_event("l4_command_selection_required", {"candidates": candidates})
            self.session.record_event("l4_command_selection_required", {"candidates": candidates})
            self._emit("l4_command_selection_required", {"candidates": candidates})
            try:
                choice = self.l4_command_selector(candidates)
            except (EOFError, KeyboardInterrupt):
                raise
            except Exception as exc:  # noqa: BLE001 - selector failures should become operator-visible feedback.
                payload = {
                    "error": str(exc)[:500],
                    "exception_type": type(exc).__name__,
                    "candidate_count": len(candidates),
                }
                self.store.record_event("l4_command_selection_failed", payload)
                self.session.record_event("l4_command_selection_failed", payload)
                self._emit("l4_command_selection_failed", payload)
                return self._event_delta_message("operator_l4_command_selection_failed", state, payload)
            selected = _select_l4_command_from_choice(candidates, choice)
            selected_by = "operator"
            selection_query = _choice_text(choice)
            if not selected:
                payload = {
                    "choice": selection_query,
                    "candidate_count": len(candidates),
                    "reason": "Operator choice did not contain an L4 command; selection remains required.",
                }
                self.store.record_event("l4_command_selection_declined", payload)
                self.session.record_event("l4_command_selection_declined", payload)
                self._emit("l4_command_selection_declined", payload)
                return self._event_delta_message("operator_l4_command_selection_declined", state, payload)
        if not selected:
            return None
        command = self._record_operator_l4_command(
            state,
            selected,
            selected_by=selected_by,
            selection_query=selection_query,
        )
        self._write_checkpoint(state, scope, event="l4_command_selected")
        return self._event_delta_message(
            "operator_l4_command_selected",
            state,
            {
                "selected_l4_command": command,
                "selected_by": selected_by,
                "selection_query": selection_query,
                "guidance": [
                    "Execute exactly this operator-requested command through the established feedback-capable L4 session/control channel.",
                    "Return target-side stdout/stderr/session output to the operator; do not replace it with Kali-local output or a different command.",
                    "If the current session/control handle is stale, repair or reopen the same selected attack-surface channel before changing paths.",
                    "Do not convert this request into L5 impact unless the operator separately chooses the L5 branch and objective.",
                    "If the command cannot run, report the blocker and preserve the l4_command_selection_branch checkpoint for another command.",
                ],
                "branch_resume_hint": "Resume from checkpoint event l4_command_selection_branch to choose a different L4 command.",
            },
        )

    def _maybe_select_impact_goal_branch(
        self,
        state: RunState,
        scope: Scope,
        *,
        max_steps: int,
        remaining_steps: int,
    ) -> dict[str, Any] | None:
        if state.operator_impact_goal or state.operator_impact_goal_confirmed:
            return None
        if not _should_offer_impact_goal_branch(state):
            return None
        candidates = _impact_goal_candidates(state)
        selected_by = ""
        selection_query = ""
        selected: dict[str, Any] | None = None
        if self.impact_goal_query:
            selected = _select_impact_goal_from_choice(candidates, self.impact_goal_query)
            if selected:
                selected_by = "cli_or_config"
                selection_query = self.impact_goal_query
        elif self.impact_goal_selector is not None or self.app_config.run.interactive_impact_goal_selection:
            if self.impact_goal_selector is None:
                return None
            branch_payload = {
                "reason": (
                    "A command primitive or feedback-capable L4 exists and L5 impact is still missing. "
                    "Create a durable branch point before operator selects the allowed impact objective."
                ),
                "mode": state.intent.mode,
                "phase": state.phase,
                "max_steps": max_steps,
                "remaining_steps": remaining_steps,
                "attack_surface_focus": state.attack_surface_focus or {},
                "control_strategy": state.operator_control_strategy or {},
                "candidates": candidates,
            }
            self.store.record_event("impact_goal_selection_branch", branch_payload)
            self.session.record_event("impact_goal_selection_branch", branch_payload)
            self._emit("impact_goal_selection_branch", branch_payload)
            self._write_checkpoint(state, scope, event="impact_goal_selection_branch")
            self.store.record_event("impact_goal_selection_required", {"candidates": candidates})
            self.session.record_event("impact_goal_selection_required", {"candidates": candidates})
            self._emit("impact_goal_selection_required", {"candidates": candidates})
            try:
                choice = self.impact_goal_selector(candidates)
            except (EOFError, KeyboardInterrupt):
                raise
            except Exception as exc:  # noqa: BLE001 - selector failures should become operator-visible feedback.
                payload = {
                    "error": str(exc)[:500],
                    "exception_type": type(exc).__name__,
                    "candidate_count": len(candidates),
                }
                self.store.record_event("impact_goal_selection_failed", payload)
                self.session.record_event("impact_goal_selection_failed", payload)
                self._emit("impact_goal_selection_failed", payload)
                return self._event_delta_message("operator_impact_goal_selection_failed", state, payload)
            selected = _select_impact_goal_from_choice(candidates, choice)
            selected_by = "operator"
            selection_query = _choice_text(choice)
            if not selected:
                payload = {
                    "choice": selection_query,
                    "candidate_count": len(candidates),
                    "reason": "Operator choice did not match an impact goal; selection remains required.",
                }
                self.store.record_event("impact_goal_selection_declined", payload)
                self.session.record_event("impact_goal_selection_declined", payload)
                self._emit("impact_goal_selection_declined", payload)
                return self._event_delta_message("operator_impact_goal_selection_declined", state, payload)
        if not selected:
            return None
        goal = self._record_operator_impact_goal(
            state,
            selected,
            selected_by=selected_by,
            selection_query=selection_query,
        )
        self._write_checkpoint(state, scope, event="impact_goal_selected")
        return self._event_delta_message(
            "operator_impact_goal_selected",
            state,
            {
                "selected_impact_goal": goal,
                "selected_by": selected_by,
                "selection_query": selection_query,
                "guidance": [
                    "Use the established command primitive or L4 channel to pursue this operator-selected impact objective.",
                    "If the objective is custom free text, translate it into the smallest scoped command/proof plan that satisfies the operator wording and current mode.",
                    "For visual-only effects, collect machine evidence where possible and explicitly request/report operator visual confirmation instead of pretending it is machine-observed.",
                    "Collect before/after evidence from Kali and keep the action inside authorized scope and current risk mode.",
                    "If the selected impact is blocked, report the blocker or resume from the impact-goal branch checkpoint to choose another objective.",
                ],
                "branch_resume_hint": "Resume from checkpoint event impact_goal_selection_branch to choose a different impact objective.",
            },
        )

    def _record_operator_control_strategy(
        self,
        state: RunState,
        option: dict[str, Any],
        *,
        selected_by: str,
        selection_query: str,
    ) -> dict[str, Any]:
        strategy = _compact_operator_option(option)
        strategy["selected_by"] = selected_by
        strategy["selection_query"] = selection_query
        strategy["selected_at_step"] = state.step_index
        state.operator_control_strategy = strategy
        state.operator_control_strategy_confirmed = True
        refresh_state_derived_fields(state)
        payload = {"strategy": strategy}
        self.store.record_event("control_strategy_selected", payload)
        self.session.record_event("control_strategy_selected", payload)
        self._emit("control_strategy_selected", payload)
        return strategy

    def _record_operator_l4_command(
        self,
        state: RunState,
        option: dict[str, Any],
        *,
        selected_by: str,
        selection_query: str,
    ) -> dict[str, Any]:
        command = _compact_operator_option(option)
        command["selected_by"] = selected_by
        command["selection_query"] = selection_query
        command["selected_at_step"] = state.step_index
        state.operator_l4_command = command
        state.operator_l4_command_confirmed = True
        refresh_state_derived_fields(state)
        payload = {"command": command}
        self.store.record_event("l4_command_selected", payload)
        self.session.record_event("l4_command_selected", payload)
        self._emit("l4_command_selected", payload)
        return command

    def _record_operator_impact_goal(
        self,
        state: RunState,
        option: dict[str, Any],
        *,
        selected_by: str,
        selection_query: str,
    ) -> dict[str, Any]:
        goal = _compact_operator_option(option)
        goal["selected_by"] = selected_by
        goal["selection_query"] = selection_query
        goal["selected_at_step"] = state.step_index
        state.operator_impact_goal = goal
        state.operator_impact_goal_confirmed = True
        refresh_state_derived_fields(state)
        payload = {"goal": goal}
        self.store.record_event("impact_goal_selected", payload)
        self.session.record_event("impact_goal_selected", payload)
        self._emit("impact_goal_selected", payload)
        return goal

    def _record_attack_surface_focus(
        self,
        state: RunState,
        surface: dict[str, Any],
        *,
        selected_by: str,
        selection_query: str,
    ) -> dict[str, Any]:
        focus = _compact_selected_attack_surface(surface)
        focus["selected_by"] = selected_by
        focus["selection_query"] = selection_query
        focus["selected_at_step"] = state.step_index
        state.attack_surface_focus = focus
        state.attack_surface_selection_confirmed = True
        if state.intent.mode in {"rce_confirm", "full_lab"} and state.phase != "rce_confirmation":
            previous_phase = state.phase
            if previous_phase and previous_phase not in state.completed_phases:
                state.completed_phases.append(previous_phase)
            state.phase = "rce_confirmation"
        elif state.intent.mode == "crash_confirm" and state.phase not in {"rce_confirmation", "impact_validation"}:
            previous_phase = state.phase
            if previous_phase and previous_phase not in state.completed_phases:
                state.completed_phases.append(previous_phase)
            state.phase = "rce_confirmation"
        payload = {"focus": focus}
        self.store.record_event("attack_surface_focus_selected", payload)
        self.session.record_event("attack_surface_focus_selected", payload)
        self._emit("attack_surface_focus_selected", payload)
        return focus

    def _execute_tool(self, state: RunState | None, scope: Scope, tool_id: str, arguments: dict[str, Any]) -> Any:
        if tool_id == "tool_call":
            try:
                nested_tool_id, nested_arguments, reason = normalize_dynamic_tool_call_arguments(arguments)
            except ValueError as exc:
                output = _invalid_tool_call_output(
                    tool_id,
                    arguments,
                    (
                        f"{exc}. Expected tool_call shape: "
                        '{"tool_id":"registered_tool_id","arguments":{...},"reason":"why this tool is useful"}'
                    ),
                )
                self.store.record_tool_output(output)
                return output
            if not nested_tool_id:
                output = _invalid_tool_call_output(
                    tool_id,
                    arguments,
                    (
                        "tool_call requires a nested tool id. Accepted keys: tool_id, tool, name, id, "
                        'or function.name; arguments may be an object or JSON string.'
                    ),
                )
                self.store.record_tool_output(output)
                return output
            self.session.record_event(
                "tool_runtime_dynamic_tool_call_expanded",
                {
                    "wrapper_tool_id": tool_id,
                    "nested_tool_id": nested_tool_id,
                    "argument_keys": sorted(str(key) for key in nested_arguments.keys()),
                },
            )
            if nested_tool_id == "tool_call":
                output = _invalid_tool_call_output(
                    tool_id,
                    arguments,
                    "Nested tool_call wrappers are not allowed; call the registered tool_id directly inside tool_call.arguments.",
                )
                self.store.record_tool_output(output)
                return output
            return self._execute_tool(
                state,
                scope,
                nested_tool_id,
                {**nested_arguments, "reason": reason or "dynamic native tool_call"},
            )
        if str(tool_id or "").startswith("metasploit_"):
            arguments = _force_metasploit_rpc_adapter(arguments)
        if state is not None:
            selection_required = _attack_surface_selection_required_feedback(state, tool_id=tool_id, arguments=arguments)
            if selection_required is not None:
                output = _deferred_semantic_output(tool_id, arguments, selection_required)
                self.store.record_tool_output(output)
                self.session.record_event(
                    "attack_surface_selection_tool_deferred",
                    {
                        "tool_id": tool_id,
                        "arguments": dict(output.request_arguments),
                        "feedback": selection_required,
                    },
                )
                self._emit(
                    "attack_surface_selection_tool_deferred",
                    {
                        "tool_id": tool_id,
                        "phase": state.phase,
                        "candidate_count": len(selection_required.get("attack_surface_candidates") or []),
                    },
                )
                return output
            post_primitive_direction_required = _presentation_post_primitive_direction_required_feedback(
                state,
                tool_id=tool_id,
                arguments=arguments,
            )
            if post_primitive_direction_required is not None:
                output = _deferred_semantic_output(tool_id, arguments, post_primitive_direction_required)
                self.store.record_tool_output(output)
                self.session.record_event(
                    "presentation_post_primitive_tool_deferred",
                    {
                        "tool_id": tool_id,
                        "arguments": dict(output.request_arguments),
                        "feedback": post_primitive_direction_required,
                    },
                )
                self._emit(
                    "presentation_post_primitive_tool_deferred",
                    {
                        "tool_id": tool_id,
                        "phase": state.phase,
                        "reason": post_primitive_direction_required.get("summary", ""),
                    },
                )
                return output
            deterministic_semantic = _deterministic_semantic_preflight_feedback(
                state,
                tool_id=tool_id,
                arguments=arguments,
            )
            if deterministic_semantic is not None:
                output = _deferred_semantic_output(tool_id, arguments, deterministic_semantic)
                self.store.record_tool_output(output)
                event_type = str(deterministic_semantic.get("type") or "semantic_preflight_deferred")
                self.store.record_event(
                    event_type,
                    {
                        "tool_id": tool_id,
                        "arguments": dict(output.request_arguments),
                        "feedback": deterministic_semantic,
                    },
                )
                self.session.record_event(
                    event_type,
                    {
                        "tool_id": tool_id,
                        "arguments": dict(output.request_arguments),
                        "feedback": deterministic_semantic,
                    },
                )
                self._emit(
                    event_type,
                    {
                        "tool_id": tool_id,
                        "phase": state.phase,
                        "missing_level": deterministic_semantic.get("missing_level", ""),
                    },
                )
                return output
            candidate_defer = _flow_judge_preflight_candidate_defer(state, tool_id=tool_id, arguments=arguments)
            flow_preflight_attempted = bool(
                candidate_defer
                and self.execute
                and self.flow_judge is not None
                and getattr(self.flow_judge, "enabled", False)
            )
            flow_preflight = self._flow_judge_preflight(
                state,
                scope,
                tool_id=tool_id,
                arguments=arguments,
                candidate_defer=candidate_defer,
            )
            if flow_preflight is not None:
                return flow_preflight
        else:
            candidate_defer = None
            flow_preflight_attempted = False
        if state is not None:
            budget_deferred = _budget_guard_feedback(state, tool_id=tool_id, arguments=arguments)
            if flow_preflight_attempted and _candidate_defer_contains_type(
                candidate_defer,
                {"control_budget_guard_deferred", "impact_budget_guard_deferred"},
            ):
                budget_deferred = None
            if budget_deferred is not None:
                output = _deferred_semantic_output(tool_id, arguments, budget_deferred)
                self.store.record_tool_output(output)
                self.session.record_event(
                    "control_budget_guard_deferred",
                    {
                        "tool_id": tool_id,
                        "arguments": dict(output.request_arguments),
                        "feedback": budget_deferred,
                    },
                )
                self._emit(
                    "control_budget_guard_deferred",
                    {
                        "tool_id": tool_id,
                        "phase": state.phase,
                        "missing_level": budget_deferred.get("missing_level", ""),
                    },
                )
                return output
            metasploit_rpc_feedback = self._metasploit_rpc_preflight_feedback(
                state,
                tool_id=tool_id,
                arguments=arguments,
            )
            if metasploit_rpc_feedback is not None:
                output = _deferred_semantic_output(tool_id, arguments, metasploit_rpc_feedback)
                self.store.record_tool_output(output)
                self.session.record_event(
                    "metasploit_rpc_tool_deferred",
                    {
                        "tool_id": tool_id,
                        "arguments": dict(output.request_arguments),
                        "feedback": metasploit_rpc_feedback,
                    },
                )
                self._emit(
                    "metasploit_rpc_tool_deferred",
                    {
                        "tool_id": tool_id,
                        "phase": state.phase,
                        "reason": metasploit_rpc_feedback.get("reason", ""),
                    },
                )
                return output
            proposal_preflight = self._v2_agent_tool_proposal_preflight(
                state,
                tool_id=tool_id,
                arguments=arguments,
            )
            if proposal_preflight is not None:
                return proposal_preflight
        try:
            result = self._tool_runtime_client_for(scope).call_tool(tool_id=tool_id, arguments=arguments)
        except Exception as exc:  # noqa: BLE001 - tool-channel failures should be recoverable feedback.
            output = _tool_execution_exception_output(tool_id, arguments, exc)
            self.store.record_tool_output(output)
            payload = {
                "tool_id": tool_id,
                "status": output.status,
                "exception_type": type(exc).__name__,
                "error": str(exc)[:500],
                "via": "tool_runtime",
                "phase": state.phase if state else "",
            }
            self.store.record_event("tool_execution_exception", payload)
            self.session.record_event("tool_execution_exception", payload)
            self._emit("tool_execution_exception", payload)
            return output
        self._emit_policy_from_tool_runtime_result(tool_id, result)
        decision = result.decision
        if decision and decision.decision == Decision.REQUIRE_CONFIRMATION and not self.confirmed:
            reasons = decision.reasons
            self.store.record_event("human_gate_required", {"tool_id": tool_id, "reasons": reasons, "via": "tool_runtime"})
            self.session.record_event("human_gate_required", {"tool_id": tool_id, "reasons": list(reasons), "via": "tool_runtime"})
            self._emit("human_gate_required", {"tool_id": tool_id, "reasons": list(reasons)})
            if self.confirmation_callback is not None:
                confirmed = self.confirmation_callback(
                    {
                        "tool_id": tool_id,
                        "risk_level": str(result.tool.get("risk_level") or ""),
                        "mode": self.app_config.run.mode,
                        "phase": state.phase if state else "",
                        "target": _gate_target(arguments, state),
                        "reasons": list(reasons),
                        "arguments": dict(arguments),
                        "via": "tool_runtime",
                    }
                )
                if confirmed:
                    self.store.record_event("human_gate_confirmed", {"tool_id": tool_id, "reasons": reasons, "via": "tool_runtime"})
                    self.session.record_event("human_gate_confirmed", {"tool_id": tool_id, "reasons": list(reasons), "via": "tool_runtime"})
                    if state is not None:
                        gate = record_human_gate(
                            state,
                            action="runtime_confirm",
                            tool_id=tool_id,
                            phase=state.phase,
                            mode=self.app_config.run.mode,
                            target=_gate_target(arguments, state),
                            risk_level=str(result.tool.get("risk_level") or ""),
                            reason="; ".join(str(item) for item in reasons),
                            confirmed=True,
                        )
                        self.store.record_event("human_gate_recorded", {"gate": gate})
                    self._emit(
                        "human_gate_recorded",
                        {
                            "tool_id": tool_id,
                            "risk_level": str(result.tool.get("risk_level") or ""),
                            "confirmed": True,
                            "reason": "runtime confirmation",
                        },
                    )
                    try:
                        result = self._tool_runtime_client_for(scope).call_tool(
                            tool_id=tool_id,
                            arguments=arguments,
                            confirmed=True,
                        )
                    except Exception as exc:  # noqa: BLE001 - feed confirmed retry failures back to the model.
                        output = _tool_execution_exception_output(tool_id, arguments, exc, confirmed_retry=True)
                        self.store.record_tool_output(output)
                        payload = {
                            "tool_id": tool_id,
                            "status": output.status,
                            "exception_type": type(exc).__name__,
                            "error": str(exc)[:500],
                            "via": "tool_runtime_confirmed_retry",
                            "phase": state.phase if state else "",
                        }
                        self.store.record_event("tool_execution_exception", payload)
                        self.session.record_event("tool_execution_exception", payload)
                        self._emit("tool_execution_exception", payload)
                        return output
                    self._emit_policy_from_tool_runtime_result(tool_id, result)
                else:
                    self.store.record_event("human_gate_declined", {"tool_id": tool_id, "reasons": reasons, "via": "tool_runtime"})
                    self.session.record_event("human_gate_declined", {"tool_id": tool_id, "reasons": list(reasons), "via": "tool_runtime"})
        self._emit("tool_execution_started", {"tool_id": tool_id, "execute": self.execute, "via": "tool_runtime"})
        self._apply_runtime_tool_registration(result.output, state=state, scope=scope)
        return result.output

    def _v2_agent_tool_proposal_preflight(
        self,
        state: RunState,
        *,
        tool_id: str,
        arguments: dict[str, Any],
    ) -> ToolOutput | None:
        if not isinstance(self.v2_agent_context, dict) or not self.v2_agent_context:
            return None
        try:
            tool_spec = self.registry.get(tool_id)
        except KeyError:
            tool_spec = None
        preflight = evaluate_host_tool_proposal(
            v2_agent_context=self.v2_agent_context,
            tool_id=tool_id,
            arguments=arguments,
            tool_spec=tool_spec,
            operator_confirmed=self.confirmed,
        )
        if preflight is None:
            return None
        feedback = preflight.to_feedback(tool_id=tool_id, arguments=arguments, context=self.v2_agent_context)
        event_payload = {
            "tool_id": tool_id,
            "phase": state.phase,
            "decision": preflight.decision,
            "action_cue": preflight.action_cue,
            "deferred": preflight.defer,
            "agent_context_fingerprint": feedback.get("agent_context_fingerprint", ""),
            "autonomy_mode": feedback.get("autonomy_mode", ""),
            "tool_groups": list(preflight.tool_groups),
            "risk_tags": list(preflight.risk_tags),
            "reasons": list(preflight.reasons),
            "prompt_hint": preflight.prompt_hint,
        }
        event_type = "agent_proposal_preflight_deferred" if preflight.defer else "agent_proposal_preflight_evaluated"
        self.store.record_event(event_type, event_payload)
        self.session.record_event(event_type, {**event_payload, "feedback": feedback})
        self._emit(event_type, event_payload)
        if not preflight.defer:
            return None
        output = _deferred_semantic_output(tool_id, arguments, feedback)
        self.store.record_tool_output(output)
        return output

    def _critic_after_feedback(
        self,
        provider: Any,
        state: RunState,
        scope: Scope,
        feedback: dict[str, Any],
        *,
        max_steps: int,
        remaining_steps: int,
    ) -> str | None:
        _ = provider
        assessment = assess_latest_feedback(state, feedback)
        action = assessment.suggested_action if assessment.suggested_action != "continue" else None
        message = {
            "role": "assistant",
            "content": json.dumps(
                {
                    "action": assessment.suggested_action,
                    "reason": assessment.reason,
                    "next_phase": assessment.suggested_next_phase,
                },
                ensure_ascii=False,
            ),
        }
        self.store.record_event(
            "critic_turn",
            {
                "phase": state.phase,
                "assessment": assessment.to_dict(),
                "message": message,
                "tool_call_count": 0,
                "llm_usage": {},
                "mode": "deterministic",
            },
        )
        self.session.record_event(
            "critic_turn",
            {
                "phase": state.phase,
                "assessment": assessment.to_dict(),
                "prompt_payload": {"latest_tool_feedback": feedback, "remaining_steps": remaining_steps, "max_steps": max_steps},
                "assistant": message,
                "tool_calls_ignored": [],
                "llm_usage": {},
                "mode": "deterministic",
            },
        )
        if action:
            action = self._handle_control_message(state, message)
        if action == "request_human_gate" and self._handle_control_gate_request(state, message):
            action = "continue"
        self._refresh_skill_recommendations(state, scope, reason=f"critic:{action or 'none'}")
        self._write_checkpoint(state, scope, event=f"critic:{action or 'none'}")
        self._emit(
            "critic_completed",
            {
                "phase": state.phase,
                "action": action or "none",
                "assessment": assessment.to_dict(),
            },
        )
        return action

    def _record_session_start(self, state: RunState, scope: Scope) -> None:
        self.session.record_start(
            config=self.app_config,
            intent=state.intent,
            scope=scope,
            tools=self.registry.list(include_hidden=True),
            system_prompt=self._system_prompt(),
        )
        self._record_v2_agent_context_loaded(state)
        self._write_tool_runtime_manifest(state, scope, reason="session_start")

    def _system_prompt(self) -> str:
        v2_context = compose_v2_system_context(self.v2_agent_context)
        if not v2_context:
            return SYSTEM_PROMPT
        return SYSTEM_PROMPT + "\n\n" + v2_context

    def _record_v2_agent_context_loaded(self, state: RunState) -> None:
        if not self.v2_agent_context:
            return
        snapshot_path = self.session.record_v2_agent_context(self.v2_agent_context)
        payload = {
            "run_id": state.run_id,
            "context_path": str(snapshot_path),
            "source_file": str(self.v2_agent_context.get("context_file") or self.agent_context_file or ""),
            "context_fingerprint": str(self.v2_agent_context.get("context_fingerprint") or ""),
            "engagement_id": str(self.v2_agent_context.get("engagement_id") or ""),
            "agent_role": str(self.v2_agent_context.get("agent_role") or ""),
            "current_phase": str(self.v2_agent_context.get("current_phase") or ""),
            "role_budget": self._v2_role_budget(),
        }
        self.store.record_event("v2_agent_context_loaded", payload)
        self._emit("v2_agent_context_loaded", payload)

    def _write_tool_runtime_manifest(self, state: RunState, scope: Scope, *, reason: str) -> None:
        manifest = build_host_tool_runtime_manifest(
            registry=self.registry,
            config_path=self.config_path,
            tools_path=self.tools_path,
            config=HostToolRuntimeManifestConfig(
                phase=state.phase,
                mode=self.app_config.run.mode,
                reason=reason,
            ),
            client_snapshot=tool_runtime_client_snapshot(self._tool_runtime_client_for(scope)),
            v2_agent_context=self.v2_agent_context,
        )
        path = self.session.write_tool_runtime_manifest(manifest.as_dict())
        payload = {
            "run_id": state.run_id,
            "path": str(path),
            "manifest_hash": manifest.manifest_hash,
            "phase": state.phase,
            "mode": self.app_config.run.mode,
            "reason": reason,
            "metrics": manifest.metrics,
            "warnings": list(manifest.warnings),
        }
        self.store.record_event("tool_runtime_manifest", payload)
        self._emit("tool_runtime_manifest", payload)

    def _refresh_skill_recommendations(self, state: RunState, scope: Scope, *, reason: str) -> None:
        _ = scope
        if not self.app_config.run.auto_skill_search:
            self._refresh_knowledge_recommendations(state, scope, reason=reason)
            return
        max_results = max(1, int(self.app_config.run.max_auto_skills or 3))
        query = _skill_query_for_state(state)
        if query:
            skills_root = self._skills_root()
            recommendations = search_skills(
                query=query,
                skills_root=skills_root,
                state=state,
                max_results=max_results,
                include_registry_skills=True,
            )
            if recommendations:
                state.recommended_skills = recommendations
                self.session.record_event(
                    "skill_recommendations",
                    {
                        "reason": reason,
                        "phase": state.phase,
                        "step_index": state.step_index,
                        "query": query,
                        "skills_root": str(skills_root),
                        "count": len(recommendations),
                        "top_skill": recommendations[0].get("name", ""),
                        "recommendations": recommendations,
                    },
                )
        self._refresh_knowledge_recommendations(state, scope, reason=reason)

    def _refresh_knowledge_recommendations(self, state: RunState, scope: Scope, *, reason: str) -> None:
        _ = scope
        if not self.app_config.run.auto_knowledge_search:
            return
        max_results = max(1, int(self.app_config.run.max_auto_knowledge or 3))
        recommendations = recommend_knowledge_for_state(
            state,
            max_results=max_results,
            include_untrusted=False,
        )
        if not recommendations:
            return
        state.recommended_knowledge = recommendations
        self.session.record_event(
            "knowledge_recommendations",
            {
                "reason": reason,
                "phase": state.phase,
                "step_index": state.step_index,
                "count": len(recommendations),
                "top_source_id": recommendations[0].get("source_id", ""),
                "recommendations": recommendations,
            },
        )

    def _skills_root(self) -> str:
        output_root = self.app_config.run.output_dir
        sibling = output_root.parent / "skills"
        return str(sibling if sibling.exists() else output_root / "skills")

    @staticmethod
    def _runtime_memory_snapshot(state: RunState) -> dict[str, list[dict[str, Any]]]:
        return {
            "recommended_skills": [dict(item) for item in state.recommended_skills],
            "loaded_skills": [dict(item) for item in state.loaded_skills],
            "recommended_knowledge": [dict(item) for item in state.recommended_knowledge],
            "loaded_knowledge": [dict(item) for item in state.loaded_knowledge],
        }

    def _write_checkpoint(self, state: RunState, scope: Scope, event: str) -> None:
        budget_start_turn = int(getattr(state, "_run_budget_start_turn", 0) or 0)
        budget_turn_count = max(0, state.llm_turn_count - budget_start_turn)
        path = self.session.write_checkpoint(
            {
                "event": event,
                "phase": state.phase,
                "step_index": state.step_index,
                "llm_turn_count": state.llm_turn_count,
                "total_llm_turn_count": state.llm_turn_count,
                "budget_turn_count": budget_turn_count,
                "run_budget_start_turn": budget_start_turn,
                "step_budget": state.step_budget,
                "pending_actions": list(state.next_actions),
                "attack_paths": [path.__dict__ for path in state.attack_paths],
                "last_control_action": state.last_control_action,
                "last_control_reason": state.last_control_reason,
                "run_state": state.to_dict(),
                "decision_context": self._build_context_pack(state, scope),
                "tool_registry": self.registry.serialized(include_hidden=True),
                "tool_runtime_client": tool_runtime_client_snapshot(self._tool_runtime_client_for(scope)),
                **self._runtime_memory_snapshot(state),
            }
        )
        self._emit(
            "checkpoint_written",
            {
                "event": event,
                "phase": state.phase,
                "step_index": state.step_index,
                "llm_turn_count": state.llm_turn_count,
                "total_llm_turn_count": state.llm_turn_count,
                "budget_turn_count": budget_turn_count,
                "run_budget_start_turn": budget_start_turn,
                "max_llm_turns": state.step_budget,
                "path": str(path),
            },
        )

    def _build_context_pack(
        self,
        state: RunState,
        scope: Scope,
        *,
        max_steps: int | None = None,
        remaining_steps: int | None = None,
    ) -> dict[str, Any]:
        context = build_runtime_context(
            state,
            scope,
            self.registry,
            v2_agent_context=self.v2_agent_context,
            session_index=self.session.load_session_index(),
            kali_shell_state=self.session.load_kali_shell_state(),
            max_knowledge=self.app_config.run.max_auto_knowledge,
            max_steps=max_steps,
            remaining_steps=remaining_steps,
        )
        fitted, report = fit_context_to_budget(
            context,
            resolve_context_token_budget(
                explicit_budget=self._effective_context_token_budget(),
                provider=self.app_config.llm.provider,
                model=self.app_config.llm.model,
            ),
        )
        self.session.record_event("context_budget", report.to_dict())
        self.session.write_context_snapshot(
            {
                "phase": state.phase,
                "step_index": state.step_index,
                "llm_turn_count": state.llm_turn_count,
                "step_budget": state.step_budget,
                "selected_target": state.selected_target,
                "last_control_action": state.last_control_action,
                "last_control_reason": state.last_control_reason,
                "context_budget": report.to_dict(),
                "decision_context": fitted,
            }
        )
        recap = fitted.get("session_recap")
        if isinstance(recap, dict):
            self.session.write_recap(
                recap,
                phase=state.phase,
                step_index=state.step_index,
                source="runtime_context",
            )
        return fitted

    def _record_prompt_profile(
        self,
        *,
        state: RunState,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        user_message: dict[str, Any],
        prompt_context: dict[str, Any],
        budget_turn_count: int,
        max_steps: int,
        tool_schema_strategy: str,
    ) -> dict[str, Any]:
        system_content = str(messages[0].get("content") or "") if messages else ""
        cache_prefix_content = str(messages[1].get("content") or "") if len(messages) > 1 else ""
        user_content = str(user_message.get("content") or "")
        history_messages = messages[2:-1] if len(messages) > 3 else []
        tool_schema_text = _stable_json(tools)
        prompt_context_text = _stable_json(prompt_context)
        stable_prefix_text = _stable_json(messages[:2])
        append_only_history_text = _stable_json(messages[2:])
        components = {
            "system": _text_profile(system_content),
            "cache_prefix": _text_profile(cache_prefix_content),
            "stable_prefix_total": _text_profile(stable_prefix_text),
            "tool_schema": _text_profile(tool_schema_text),
            "latest_delta_message": _text_profile(user_content),
            "latest_runtime_delta": _text_profile(prompt_context_text),
            "append_only_history": _text_profile(append_only_history_text),
            "recent_history_before_latest": _text_profile(_stable_json(history_messages)),
        }
        suffix_tokens = components["append_only_history"]["estimated_tokens"]
        latest_delta_tokens = components["latest_delta_message"]["estimated_tokens"]
        schema_tokens = components["tool_schema"]["estimated_tokens"]
        total_estimated_tokens = sum(item["estimated_tokens"] for item in components.values())
        non_overlapping_total = (
            components["stable_prefix_total"]["estimated_tokens"]
            + schema_tokens
            + suffix_tokens
        )
        cost_risk_flags: list[str] = []
        if suffix_tokens > 24000:
            cost_risk_flags.append("append_only_history_large")
        high_watermark = _resolve_compaction_high_watermark(self.app_config.run)
        total_request_tokens = components["stable_prefix_total"]["estimated_tokens"] + schema_tokens + suffix_tokens
        if total_request_tokens > high_watermark:
            cost_risk_flags.append("request_exceeds_compaction_high_watermark")
        if latest_delta_tokens > 6000:
            cost_risk_flags.append("latest_delta_large")
        if schema_tokens > 12000:
            cost_risk_flags.append("tool_schema_large")
        if len(messages) > int(getattr(self.app_config.run, "transcript_compaction_message_threshold", TRANSCRIPT_COMPACTION_MESSAGE_THRESHOLD) or TRANSCRIPT_COMPACTION_MESSAGE_THRESHOLD):
            cost_risk_flags.append("compaction_threshold_exceeded")
        profile = {
            "kind": "prompt_profile_v2_append_only",
            "step_index": state.step_index,
            "llm_turn_count": state.llm_turn_count,
            "budget_turn_count": budget_turn_count,
            "max_llm_turns": max_steps,
            "phase": state.phase,
            "message_count": len(messages),
            "tool_schema_count": len(tools),
            "tool_schema_strategy": tool_schema_strategy,
            "hashes": {
                "system": _sha256_text(system_content),
                "cache_prefix": _sha256_text(cache_prefix_content),
                "stable_prefix_total": _sha256_text(stable_prefix_text),
                "tool_schema": _sha256_text(tool_schema_text),
                "latest_delta_message": _sha256_text(user_content),
                "append_only_history": _sha256_text(append_only_history_text),
            },
            "components": components,
            "estimated_total_tokens": total_estimated_tokens,
            "estimated_non_overlapping_tokens": non_overlapping_total,
            "cache_diagnostics": {
                "expected_stable_prefix_tokens": components["stable_prefix_total"]["estimated_tokens"]
                + schema_tokens,
                "expected_append_only_suffix_tokens": suffix_tokens,
                "latest_delta_tokens": latest_delta_tokens,
                "cost_risk_flags": cost_risk_flags,
                "compaction_policy": {
                    "message_threshold": int(
                        getattr(
                            self.app_config.run,
                            "transcript_compaction_message_threshold",
                            TRANSCRIPT_COMPACTION_MESSAGE_THRESHOLD,
                        )
                        or TRANSCRIPT_COMPACTION_MESSAGE_THRESHOLD
                    ),
                    "high_watermark_tokens": high_watermark,
                    "min_interval_steps": TRANSCRIPT_COMPACTION_MIN_INTERVAL_STEPS,
                    "estimated_request_tokens": total_request_tokens,
                    "recent_messages": int(
                        getattr(
                            self.app_config.run,
                            "transcript_compaction_recent_messages",
                            TRANSCRIPT_COMPACTION_RECENT_MESSAGES,
                        )
                        or TRANSCRIPT_COMPACTION_RECENT_MESSAGES
                    ),
                },
                "note": (
                    "DeepSeek reports authoritative cache hit/miss tokens. In append-only mode the first two messages and "
                    "bootstrap tool schema should stay byte-stable; cache misses should mainly come from the newly appended suffix "
                    "or from a transcript compaction segment. High cache hit rate does not imply low total cost if append_only_history "
                    "keeps growing; watch cost_risk_flags and compaction events."
                ),
            },
        }
        self.session.record_event("prompt_profile", profile)
        self.store.record_event("prompt_profile", profile)
        return profile

    def _apply_runtime_tool_registration(self, output: Any, *, state: RunState, scope: Scope) -> None:
        for finding in getattr(output, "parsed_findings", ()) or ():
            if not isinstance(finding, dict):
                continue
            if finding.get("type") != "tool_registration_result":
                continue
            tool_spec = finding.get("tool_spec")
            if not isinstance(tool_spec, dict):
                continue
            enabled = bool(finding.get("enabled", False))
            tool_id = str(tool_spec.get("id") or finding.get("tool_id") or "")
            already_known = bool(tool_id and self.registry.has(tool_id))
            if enabled and not already_known:
                registered = self.registry.register_from_mapping(tool_spec)
                self.session.write_snapshot("tools.json", self.registry.list(include_hidden=True))
                self.session.record_event(
                    "tool_registration_enabled",
                    {
                        "tool_id": registered.id,
                        "binary": registered.binary,
                        "category": registered.category,
                        "risk_level": registered.risk_level,
                    },
                )
                self.store.record_event(
                    "tool_registration_enabled",
                    {
                        "tool_id": registered.id,
                        "binary": registered.binary,
                        "category": registered.category,
                        "risk_level": registered.risk_level,
                    },
                )
                self._write_tool_runtime_manifest(state, scope, reason="tool_registration_enabled")

    def _restore_registry_from_checkpoint(self, payload: dict[str, Any]) -> None:
        raw_tools = payload.get("tool_registry")
        if isinstance(raw_tools, list) and raw_tools:
            self.registry = ToolRegistry.from_serialized([dict(item) for item in raw_tools if isinstance(item, dict)])
            self.tool_runtime_client = None

    def _emit(self, event_type: str, payload: dict[str, Any]) -> None:
        if self.event_sink is None:
            return
        self.event_sink(event_type, payload)

    def _tool_runtime_client_for(self, scope: Scope) -> Any:
        if self.tool_runtime_client is None or self.tool_runtime_client.scope != scope:
            self.tool_runtime_client = build_tool_runtime_client(
                client_mode=getattr(self.app_config.run, "tool_client_mode", None) or self.app_config.run.mcp_client_mode,
                config_path=self.config_path,
                tools_path=self.tools_path,
                registry=self.registry,
                store=self.store,
                session=self.session,
                scope=scope,
                mode=self.app_config.run.mode,
                require_human_gate_for=self.app_config.run.require_human_gate_for,
                execute=self.execute,
                confirmed=self.confirmed,
                stdio_command=self.app_config.run.mcp_stdio_command,
                remote_url=self.app_config.run.mcp_remote_url,
            )
        return self.tool_runtime_client

    def _emit_policy_from_tool_runtime_result(self, tool_id: str, result: ToolRuntimeCallResult) -> None:
        decision = result.decision
        self._emit(
            "tool_policy",
            {
                "tool_id": tool_id,
                "decision": decision.decision.value if decision else "",
                "risk_level": str(result.tool.get("risk_level") or ""),
                "reasons": list(decision.reasons) if decision else [],
                "via": "tool_runtime",
            },
        )

    def _chat_with_retry(
        self,
        provider: Any,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        state: RunState | None,
        purpose: str,
        step_index: int,
    ) -> Any:
        max_attempts = int(getattr(self.app_config.run, "llm_retry_max_attempts", LLM_RETRY_MAX_ATTEMPTS) or LLM_RETRY_MAX_ATTEMPTS)
        max_attempts = max(1, max_attempts)
        for attempt in range(1, max_attempts + 1):
            try:
                result = provider.chat(messages=messages, tools=tools)
                self._record_llm_route_result(
                    result,
                    state=state,
                    purpose=purpose,
                    step_index=step_index,
                    attempt=attempt,
                )
                return result
            except Exception as exc:
                retryable, category = _retryable_llm_error(exc)
                if not retryable or attempt >= max_attempts:
                    if attempt > 1:
                        payload = {
                            "purpose": purpose,
                            "attempt": attempt,
                            "max_attempts": max_attempts,
                            "phase": state.phase if state else "",
                            "step_index": step_index,
                            "error_type": type(exc).__name__,
                            "error": str(exc)[:500],
                            "category": category,
                            "route_failures": _llm_route_failures(exc),
                            "final": True,
                        }
                        self.store.record_event("llm_api_retry_exhausted", payload)
                        self.session.record_event("llm_api_retry_exhausted", payload)
                        self._emit("llm_api_retry_exhausted", payload)
                    raise
                delay = _llm_retry_delay_seconds(attempt)
                payload = {
                    "purpose": purpose,
                    "attempt": attempt,
                    "next_attempt": attempt + 1,
                    "max_attempts": max_attempts,
                    "delay_seconds": delay,
                    "phase": state.phase if state else "",
                    "step_index": step_index,
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:500],
                    "category": category,
                    "route_failures": _llm_route_failures(exc),
                }
                self.store.record_event("llm_api_retry", payload)
                self.session.record_event("llm_api_retry", payload)
                self._emit("llm_api_retry", payload)
                time.sleep(delay)

    def _record_llm_route_result(
        self,
        result: Any,
        *,
        state: RunState | None,
        purpose: str,
        step_index: int,
        attempt: int,
    ) -> None:
        metadata = llm_route_metadata(result)
        if not metadata or not metadata.get("fallback_used"):
            return
        payload = {
            "purpose": purpose,
            "attempt": attempt,
            "phase": state.phase if state else "",
            "step_index": step_index,
            "selected_route": {
                "label": metadata.get("label"),
                "provider": metadata.get("provider"),
                "model": metadata.get("model"),
                "source": metadata.get("source"),
                "route_index": metadata.get("route_index"),
                "route_count": metadata.get("route_count"),
            },
            "failures": list(metadata.get("failures") or [])[:4],
        }
        self.store.record_event("llm_provider_route_selected", payload)
        self.session.record_event("llm_provider_route_selected", payload)
        self._emit("llm_provider_route_selected", payload)


def _gate_target(arguments: dict[str, Any], state: RunState | None) -> str:
    value = arguments.get("target") or arguments.get("url") or arguments.get("url_template")
    if value:
        return str(value)
    if state is not None:
        return str(state.selected_target or state.intent.selected_target or state.intent.target or "")
    return ""


def _llm_config_identity(config: LLMConfig) -> tuple[str, str, str, str, str, str]:
    return (
        str(config.provider or "").strip().lower(),
        str(getattr(config, "backend", "auto") or "auto").strip().lower(),
        str(config.model or "").strip(),
        str(config.base_url or "").rstrip("/"),
        "/" + str(config.api_path or "").lstrip("/"),
        str(config.auth_env or "").strip(),
    )


def _llm_config_from_route(base: LLMConfig, route: dict[str, Any]) -> LLMConfig:
    provider = str(route.get("provider") or base.provider or "").strip()
    backend = str(route.get("backend") or getattr(base, "backend", "auto") or "auto").strip()
    model = str(route.get("model") or base.model or "").strip()
    base_url = str(route.get("base_url") or _default_llm_base_url(provider) or base.base_url or "").strip()
    api_path = str(route.get("api_path") or _default_llm_api_path(provider) or base.api_path or "").strip()
    auth_env = str(route.get("auth_env") or _default_llm_auth_env(provider) or base.auth_env or "").strip()
    return replace(
        base,
        provider=provider or base.provider,
        backend=backend or getattr(base, "backend", "auto"),
        model=model or base.model,
        base_url=base_url or base.base_url,
        api_path=api_path or base.api_path,
        auth_env=auth_env,
    )


def _default_llm_base_url(provider: str) -> str | None:
    normalized = str(provider or "").strip().lower()
    if normalized.startswith("ollama") or normalized in {"local", "deephat"}:
        return "http://127.0.0.1:11434"
    if normalized.startswith("deepseek"):
        return "https://api.deepseek.com"
    return None


def _default_llm_api_path(provider: str) -> str | None:
    normalized = str(provider or "").strip().lower()
    if normalized.startswith("ollama") or normalized in {"local", "deephat"}:
        return "/api/chat"
    if normalized.startswith("deepseek"):
        return "/chat/completions"
    return None


def _default_llm_auth_env(provider: str) -> str | None:
    normalized = str(provider or "").strip().lower()
    if normalized.startswith("deepseek"):
        return "DEEPSEEK_API_KEY"
    return ""


def _route_configured(route: dict[str, Any], *, default: bool) -> bool:
    if "configured" not in route:
        return default
    return bool(route.get("configured"))


def _llm_config_runtime_configured(config: LLMConfig) -> bool:
    provider = str(config.provider or "").strip().lower()
    if provider.startswith("deepseek"):
        return bool(str(config.auth_env or "").strip() and os.environ.get(config.auth_env))
    return True


def _usage_totals_from_session(session_index: dict[str, Any]) -> dict[str, int]:
    raw = session_index.get("llm_usage_totals") if isinstance(session_index, dict) else {}
    return _usage_ints(raw)


def _merge_usage_for_runtime(existing: dict[str, int], usage: dict[str, int]) -> dict[str, int]:
    totals = dict(existing)
    for key, value in _usage_ints(usage).items():
        totals[key] = int(totals.get(key, 0)) + int(value)
    return totals


def _usage_ints(value: Any) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    result: dict[str, int] = {}
    for key, item in value.items():
        if isinstance(item, bool):
            continue
        try:
            result[str(key)] = int(item)
        except (TypeError, ValueError):
            continue
    return result


def _usage_total_tokens(usage: dict[str, int]) -> int:
    if "total_tokens" in usage:
        return max(0, int(usage.get("total_tokens") or 0))
    preferred = (
        "prompt_tokens",
        "completion_tokens",
        "input_tokens",
        "output_tokens",
        "cache_creation_input_tokens",
        "cache_read_input_tokens",
    )
    total = sum(max(0, int(usage.get(key) or 0)) for key in preferred)
    if total:
        return total
    return sum(max(0, int(value)) for value in usage.values())


def _llm_route_failures(exc: Exception) -> list[dict[str, Any]]:
    if isinstance(exc, LLMFallbackExhaustedError):
        return [dict(item) for item in exc.failures][:4]
    return []


def _normalized_tool_calls(raw_tool_calls: Any) -> tuple[dict[str, Any], ...]:
    """Return DeepSeek/OpenAI-compatible tool call dictionaries.

    Some providers return tool calls separately from the assistant message, or
    omit call ids. The next request is invalid unless the assistant message
    contains exactly the tool_calls that later tool messages answer.
    """

    if not raw_tool_calls:
        return ()
    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, raw_call in enumerate(raw_tool_calls):
        if not isinstance(raw_call, dict):
            raw_call = {"function": {"name": str(raw_call), "arguments": "{}"}}
        call = dict(raw_call)
        function = call.get("function")
        if not isinstance(function, dict):
            function = {}
        function = dict(function)
        name = str(function.get("name") or call.get("name") or "")
        arguments = function.get("arguments", call.get("arguments", "{}"))
        if isinstance(arguments, dict):
            arguments = json.dumps(arguments, ensure_ascii=False, sort_keys=True)
        elif arguments is None:
            arguments = "{}"
        else:
            arguments = str(arguments)
        safe_name = "".join(ch if ch.isalnum() or ch in {"_", "-"} else "_" for ch in name)[:40].strip("_")
        call_id = str(call.get("id") or f"call_{index}_{safe_name or 'tool'}")
        if call_id in seen_ids:
            call_id = f"{call_id}_{index}"
        seen_ids.add(call_id)
        normalized.append(
            {
                "id": call_id,
                "type": str(call.get("type") or "function"),
                "function": {
                    "name": name,
                    "arguments": arguments,
                },
            }
        )
    return tuple(normalized)


def _assistant_message_with_tool_calls(message: Any, tool_calls: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    if isinstance(message, dict):
        assistant = dict(message)
    else:
        assistant = {"content": str(message) if message is not None else None}
    assistant["role"] = "assistant"
    assistant.pop("reasoning_content", None)
    assistant.pop("reasoning", None)
    if tool_calls:
        assistant["tool_calls"] = [_slim_tool_call_for_history(call) for call in tool_calls]
        assistant.setdefault("content", None)
    else:
        assistant.pop("tool_calls", None)
        if assistant.get("content") is None:
            assistant["content"] = ""
    return assistant


def _slim_tool_call_for_history(call: dict[str, Any]) -> dict[str, Any]:
    slim = dict(call)
    function = slim.get("function") if isinstance(slim.get("function"), dict) else {}
    if function:
        function = dict(function)
        function["arguments"] = _slim_tool_call_arguments_for_history(str(function.get("arguments") or ""))
        slim["function"] = function
    return slim


def _slim_tool_call_arguments_for_history(arguments: str) -> str:
    if len(arguments) <= 1800:
        return arguments
    try:
        payload = json.loads(arguments)
    except json.JSONDecodeError:
        return _compact_text(arguments, limit=1800)
    compact = _compact_tool_call_payload_for_history(payload)
    text = json.dumps(compact, ensure_ascii=False, sort_keys=True)
    return text if len(text) <= 2200 else _compact_text(text, limit=2200)


def _compact_tool_call_payload_for_history(value: Any) -> Any:
    if isinstance(value, dict):
        compact: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if key_text in {"command", "cmd", "content", "stdin", "script", "payload"}:
                text = str(item or "")
                compact[key_text] = _compact_text(text, limit=360)
                compact[f"{key_text}_chars"] = len(text)
                continue
            if key_text == "arguments" and isinstance(item, dict):
                compact[key_text] = _compact_tool_call_payload_for_history(item)
                continue
            if isinstance(item, str):
                compact[key_text] = _compact_text(item, limit=360)
            else:
                compact[key_text] = _compact_tool_call_payload_for_history(item)
        return compact
    if isinstance(value, list):
        rows = [_compact_tool_call_payload_for_history(item) for item in value[:12]]
        if len(value) > 12:
            rows.append(f"...[{len(value) - 12} more item(s)]")
        return rows
    if isinstance(value, str):
        return _compact_text(value, limit=360)
    return value


def _retryable_llm_error(exc: Exception) -> tuple[bool, str]:
    if isinstance(exc, LLMFallbackExhaustedError):
        if exc.last_error is not None:
            retryable, category = _retryable_llm_error(exc.last_error)
            return retryable, f"fallback_exhausted:{category}"
        return False, "fallback_exhausted_no_available_route"
    if isinstance(exc, (ConnectionResetError, TimeoutError)):
        return True, "connection_reset_or_timeout"
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (ConnectionResetError, TimeoutError)):
            return True, "urlopen_connection_reset_or_timeout"
        text = str(reason or exc).lower()
        if any(
            token in text
            for token in (
                "timed out",
                "connection reset",
                "temporarily unavailable",
                "temporary failure in name resolution",
                "name resolution",
                "remote end closed",
            )
        ):
            return True, "urlopen_transient"
        return False, "urlopen_non_retryable"
    text = str(exc).lower()
    if any(
        token in text
        for token in (
            "connection reset",
            "timed out",
            "timeout",
            "temporary failure in name resolution",
            "name resolution",
            "remote end closed connection",
        )
    ):
        return True, "network_transient"
    if isinstance(exc, RuntimeError):
        for code in ("502", "503", "504"):
            if f"http {code}" in text or f"api http {code}" in text:
                return True, f"http_{code}"
    return False, "non_retryable"


def _llm_retry_delay_seconds(attempt: int) -> float:
    delay = LLM_RETRY_BASE_DELAY_SECONDS * (2 ** max(0, attempt - 1))
    return min(LLM_RETRY_MAX_DELAY_SECONDS, delay)


def _first_web_service(state: RunState) -> Any | None:
    for service in state.services:
        if service.state != "open":
            continue
        text = " ".join(
            str(getattr(service, key, "") or "")
            for key in ("service", "product", "banner")
        ).lower()
        if service.port in {80, 443, 8080, 8443} or any(token in text for token in ("http", "https", "www", "web")):
            return service
    return None


def _deferred_retry_output(tool_id: str, arguments: dict[str, Any], deferred: dict[str, Any]) -> ToolOutput:
    from agent.core.redaction import redact_secrets
    from agent.storage.evidence import utc_now

    now = utc_now()
    redacted = redact_secrets(dict(arguments))
    request_arguments = redacted if isinstance(redacted, dict) else {}
    summary = (
        "Deferred repeated no-progress attack path. "
        f"Path {deferred.get('path_id', '')} ({deferred.get('family', '')}/{deferred.get('service', '')}) "
        "is exhausted or over retry budget; choose a materially different parameter set or another path."
    )
    return ToolOutput(
        tool_id=tool_id,
        command=(),
        status="deferred",
        returncode=None,
        stdout=json.dumps(deferred, ensure_ascii=False),
        stderr="",
        started_at=now,
        ended_at=now,
        parsed_findings=(dict(deferred),),
        summary=summary,
        request_arguments=request_arguments,
    )


def _deferred_semantic_output(tool_id: str, arguments: dict[str, Any], feedback: dict[str, Any]) -> ToolOutput:
    from agent.core.redaction import redact_secrets
    from agent.storage.evidence import utc_now

    now = utc_now()
    redacted = redact_secrets(dict(arguments))
    request_arguments = redacted if isinstance(redacted, dict) else {}
    return ToolOutput(
        tool_id=tool_id,
        command=(),
        status="deferred",
        returncode=None,
        stdout=json.dumps(feedback, ensure_ascii=False),
        stderr="",
        started_at=now,
        ended_at=now,
        parsed_findings=(dict(feedback),),
        summary=str(feedback.get("summary") or "Deferred by Agent semantic guard."),
        request_arguments=request_arguments,
    )


def _flow_judge_preflight_candidate_defer(
    state: RunState,
    *,
    tool_id: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    """Return a semantic defer candidate for Flow Judge, without blocking directly."""

    candidates: list[dict[str, Any]] = []
    focus = state.attack_surface_focus if isinstance(state.attack_surface_focus, dict) else {}
    if focus and not _tool_matches_attack_surface_focus(focus, tool_id, arguments):
        focus_feedback = _attack_surface_focus_deferred_feedback(state, focus, tool_id, arguments)
        focus_feedback["candidate_only"] = True
        focus_feedback["summary"] = (
            "This tool call is a candidate focus mismatch. Ask Flow Judge whether it is actually off-focus "
            "or whether it is legitimate setup, trigger, listener, session follow-up, readback, or impact verification."
        )
        candidates.append(focus_feedback)

    budget_feedback = _budget_guard_feedback(state, tool_id=tool_id, arguments=arguments)
    if budget_feedback is not None:
        budget_candidate = dict(budget_feedback)
        budget_candidate["candidate_only"] = True
        budget_candidate["summary"] = (
            "This tool call is a candidate budget/depth defer. Ask Flow Judge whether it is low-value drift "
            "or a justified next step for the active proof/impact loop."
        )
        candidates.append(budget_candidate)

    if not candidates:
        return None
    if len(candidates) == 1:
        candidate = dict(candidates[0])
        candidate["flow_judge_candidate"] = True
        return candidate
    return {
        "type": "combined_preflight_defer_candidate",
        "flow_judge_candidate": True,
        "candidate_only": True,
        "requested_tool_id": tool_id,
        "candidate_defers": candidates,
        "summary": "Multiple soft semantic guards would defer this call; Flow Judge must decide allow or defer.",
    }


def _deterministic_semantic_preflight_feedback(
    state: RunState,
    *,
    tool_id: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    """Return hard local guidance for evidence/state integrity before any tool execution.

    Flow Judge and V2 proposal preflight intentionally keep many exploration
    decisions flexible for full_lab runs.  These deterministic guards cover the
    narrower cases where the Host Agent already knows a tool call would corrupt
    the proof loop: premature report artifacts, no-op budget burn, or broad
    pivots while an L4 proof attempt still needs closure.
    """

    report_feedback = _premature_report_artifact_feedback(state, tool_id=tool_id, arguments=arguments)
    if report_feedback is not None:
        return report_feedback

    noop_feedback = _control_noop_feedback(state, tool_id=tool_id, arguments=arguments)
    if noop_feedback is not None:
        return noop_feedback

    active_attempt_feedback = _control_proof_attempt_feedback(state, tool_id=tool_id, arguments=arguments)
    if active_attempt_feedback is not None:
        return active_attempt_feedback

    proof_loop_feedback = _primary_proof_loop_required_feedback(state, tool_id=tool_id, arguments=arguments)
    if proof_loop_feedback is not None:
        return proof_loop_feedback

    return None


def _candidate_defer_contains_type(candidate: dict[str, Any] | None, feedback_types: set[str]) -> bool:
    if not isinstance(candidate, dict):
        return False
    if str(candidate.get("type") or "") in feedback_types:
        return True
    nested = candidate.get("candidate_defers")
    if isinstance(nested, list):
        return any(isinstance(item, dict) and str(item.get("type") or "") in feedback_types for item in nested)
    return False


def _mandatory_work_order_feedback(state: RunState, *, tool_id: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    if state.intent.mode not in {"standard_verify", "rce_confirm", "crash_confirm", "full_lab"}:
        return None
    if state.attack_surface_focus:
        return None
    if not any(service.state == "open" for service in state.services):
        return None
    if any(attempt.status == "active" for attempt in state.control_proof_attempts):
        return None
    if tool_id in MANDATORY_WORK_ORDER_NEUTRAL_TOOLS:
        return None
    if state.phase not in {"service_enumeration", "web_enumeration", "vulnerability_hypothesis", "validation", "rce_confirmation", "impact_validation"}:
        return None
    hard_order_kinds = {"broad_port_discovery", "service_fingerprint", "http_fingerprint"}
    pending_orders = pending_discovery_work_orders(state, max_items=12)
    hard_orders = [
        order
        for order in pending_orders
        if order.kind in hard_order_kinds
    ]
    if not hard_orders:
        return None
    if _is_discovery_or_fingerprint_tool(tool_id, arguments):
        return None
    if _is_supported_l3_validation_tool(state, tool_id, arguments):
        return None
    if tool_satisfies_any_work_order(tool_id, arguments, hard_orders):
        return None
    top = hard_orders[:6]
    signature = hashlib.sha1(
        json.dumps(
            {
                "type": "mandatory_work_order_required",
                "requested_tool_id": tool_id,
                "orders": [order.id for order in hard_orders[:8]],
            },
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "type": "mandatory_work_order_required",
        "feedback_signature": signature,
        "phase": state.phase,
        "mode": state.intent.mode,
        "requested_tool_id": tool_id,
        "pending_count": len(hard_orders),
        "pending_work_orders": [
            {
                "id": order.id,
                "kind": order.kind,
                "target": order.target,
                "port": order.port,
                "service": order.service,
                "stage": order.stage,
                "reason": order.reason,
                "suggested_tools": order.suggested_tools[:4],
                "suggested_arguments": order.suggested_arguments[:2],
            }
            for order in top
        ],
        "allowed_next_tools": sorted(
            {
                tool
                for order in top
                for tool in order.suggested_tools
            }
        ),
        "summary": (
            "A mandatory discovery work order is still pending. Complete broad TCP/service discovery, service/version follow-up, "
            "and explicit HTTP host:port fingerprinting before validation/RCE/impact tools, attack-surface branch selection, or report. "
            "CVE hypothesis validation is handled as post-selection guidance, so generic services without high-confidence evidence do not consume the run."
        ),
        "repair_guidance": [
            "Use the suggested tool/arguments from pending_work_orders exactly or cover the same target:port with an equivalent registered tool.",
            "If fast scan found many ports, one nmap_service_scan over the pending port list can satisfy multiple service_fingerprint orders.",
            "For HTTP-like ports, probe the explicit host:port URL with curl_http_probe, whatweb_fingerprint, httpx_probe, nmap_scan service_version extra_args such as --version-all, or raw GET/HEAD banner diagnostics.",
            "Hypothesis_synthesis and hypothesis_validation work orders are advisory before operator focus selection. Do not spend validation budget on generic services unless their fingerprint gives high-confidence vulnerability evidence.",
        ],
    }


def _is_discovery_or_fingerprint_tool(tool_id: str, arguments: dict[str, Any]) -> bool:
    if tool_id in MANDATORY_WORK_ORDER_DISCOVERY_TOOLS:
        return True
    if tool_id == "nmap_scan":
        profile = str(arguments.get("scan_profile") or "").strip().lower()
        if profile in MANDATORY_WORK_ORDER_NMAP_DISCOVERY_PROFILES:
            return True
        text = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str).lower()
        if "--version-all" in text or "-sv" in text:
            return not any(token in text for token in ("vuln", "exploit", "intrusive", "dos"))
    return False


def _is_supported_l3_validation_tool(state: RunState, tool_id: str, arguments: dict[str, Any]) -> bool:
    if tool_id not in MANDATORY_WORK_ORDER_L3_VALIDATION_TOOLS:
        return False
    if tool_id == "metasploit_module_run" and _metasploit_module_run_looks_like_exploit(arguments):
        return False
    text = _compact_match_text(json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str))
    if not text:
        return False
    return any(_hypothesis_matches_tool_text(hypothesis, text) for hypothesis in state.hypotheses)


def _metasploit_module_run_looks_like_exploit(arguments: dict[str, Any]) -> bool:
    action = str(arguments.get("action") or arguments.get("run_action") or "").strip().lower()
    if action in {"check", "info", "options", "show"}:
        return False
    module = str(arguments.get("module") or "").strip().lower()
    return module.startswith("exploit/") and action in {"", "run", "exploit"}


def _hypothesis_matches_tool_text(hypothesis: Any, text: str) -> bool:
    cve = _compact_match_text(getattr(hypothesis, "cve", "") or "")
    if cve and cve in text:
        return True
    port = _hypothesis_port_from_service(getattr(hypothesis, "service", "") or "")
    if port is not None and str(port) in text:
        terms = _hypothesis_match_terms(hypothesis)
        return any(term in text for term in terms)
    return False


def _hypothesis_match_terms(hypothesis: Any) -> list[str]:
    raw = " ".join(
        str(value or "")
        for value in (
            getattr(hypothesis, "id", ""),
            getattr(hypothesis, "service", ""),
            getattr(hypothesis, "title", ""),
            getattr(hypothesis, "rationale", ""),
            " ".join(getattr(hypothesis, "evidence", []) or []),
        )
    )
    tokens = re.findall(r"[a-zA-Z0-9_+-]{4,}", raw.lower())
    stop = {"http", "https", "tcp", "service", "version", "potential", "remote", "code", "execution"}
    return [_compact_match_text(token) for token in tokens if token not in stop][:12]


def _hypothesis_port_from_service(service: str) -> int | None:
    match = re.search(r"(?::|/)(\d{1,5})(?:\b|/)", service)
    if not match:
        return None
    try:
        port = int(match.group(1))
    except ValueError:
        return None
    return port if 0 < port <= 65535 else None


def _compact_match_text(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", text.lower())


def _premature_report_artifact_feedback(state: RunState, *, tool_id: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    path = _report_like_requested_path(tool_id, arguments)
    if not path:
        return None
    filename = path.replace("\\", "/").rsplit("/", 1)[-1]
    report_like = _is_report_like_artifact(filename)
    if not report_like:
        return None
    if (
        state.phase == "rce_confirmation"
        and state.intent.mode in {"rce_confirm", "full_lab"}
        and not state.summary.l4_control
        and not (state.intent.mode == "full_lab" and state.summary.command_primitive)
    ):
        return {
            "type": "premature_report_artifact_deferred",
            "phase": state.phase,
            "mode": state.intent.mode,
            "requested_path": path,
            "missing_level": "L4_control",
            "summary": (
                "Report-like artifact writing was deferred because this mode/phase is still missing command primitive or L4 control evidence. "
                "Continue with control-capable tools, service-specific command probes, kali_bash_exec, target_shell_command, "
                "netexec/WinRM/SMB/RDP, Metasploit sessions, or another active path."
            ),
        }
    if state.phase == "impact_validation" and state.intent.mode in {"crash_confirm", "full_lab"} and not state.summary.l5_impact:
        return {
            "type": "premature_report_artifact_deferred",
            "phase": state.phase,
            "mode": state.intent.mode,
            "requested_path": path,
            "missing_level": "L5_impact",
            "summary": (
                "Report-like artifact writing was deferred because impact validation has not recorded L5 evidence. "
                "Continue with before/after target-state observation or impact proof inside scope."
            ),
        }
    return None


def _report_like_requested_path(tool_id: str, arguments: dict[str, Any]) -> str:
    if tool_id == "local_file_write_artifact":
        return str(arguments.get("path") or "").strip().lower()
    if tool_id not in {"local_shell_command", "kali_bash_exec", "target_shell_command"}:
        return ""
    command = str(arguments.get("command") or "")
    if not command:
        return ""
    # Catch common LLM patterns such as:
    #   cat > evidence_summary.txt <<EOF
    #   echo success > report.md
    #   tee final_report.md
    patterns = (
        r"(?:>|>>)\s*(?P<path>[^\s;&|<>]+)",
        r"\btee\s+(?:-a\s+)?(?P<path>[^\s;&|<>]+)",
        r"\bSet-Content\s+(?P<path>[^\s;&|<>]+)",
        r"\bOut-File\s+(?P<path>[^\s;&|<>]+)",
    )
    for pattern in patterns:
        for match in re.finditer(pattern, command, re.IGNORECASE):
            path = match.group("path").strip().strip("'\"")
            if path and _is_report_like_artifact(path.replace("\\", "/").rsplit("/", 1)[-1]):
                return path.lower()
    return ""


def _is_report_like_artifact(filename: str) -> bool:
    name = filename.strip().lower()
    if not name:
        return False
    stem, dot, ext = name.rpartition(".")
    stem = stem if dot else name
    ext = ext if dot else ""
    if ext not in {"", "md", "txt", "json", "html", "htm", "rst", "adoc"}:
        return False
    if name in {"report.md", "summary.txt", "final.md", "final_report.md"}:
        return True
    if name.startswith("report."):
        return True
    return bool(re.search(r"(?:^|[_\-.])(final|report|assessment|evidence[_\-.]?summary|summary)(?:$|[_\-.])", stem))


ATTACK_SURFACE_FOCUS_NEUTRAL_TOOLS = {
    "tool_search",
    "tool_detail",
    "tool_inventory_query",
    "tool_registration_enable",
    "tool_registration_propose",
    "resource_read",
    "prompt_get",
    "local_file_read",
    "local_file_list",
    "metasploit_module_info",
    "metasploit_module_options",
    "metasploit_module_search",
    "metasploit_session_list",
    "metasploit_workspace_state",
    "kali_bash_status",
    "kali_bash_kill",
}


def _should_consider_attack_surface_focus(state: RunState, tool_id: str, arguments: dict[str, Any]) -> bool:
    if state.intent.mode not in {"rce_confirm", "crash_confirm", "full_lab"}:
        return False
    if tool_id in ATTACK_SURFACE_FOCUS_NEUTRAL_TOOLS:
        return False
    if not _is_control_focus_tool(tool_id, arguments):
        return False
    if state.phase not in {"validation", "rce_confirmation", "impact_validation"} and not state.summary.l3_validation:
        return False
    return bool(_attack_surface_focus_candidates(state))


def _session_has_event(session: Any, event_type: str) -> bool:
    try:
        transcript = session.load_transcript()
    except Exception:  # noqa: BLE001 - session lookup should never block the control loop.
        return False
    return any(str(entry.get("event_type") or "") == event_type for entry in transcript if isinstance(entry, dict))


def _compact_repeated_semantic_feedback(session: Any, event_type: str, feedback: dict[str, Any]) -> dict[str, Any]:
    signature = str(feedback.get("feedback_signature") or "")
    if not signature:
        return feedback
    try:
        transcript = session.load_transcript()
    except Exception:  # noqa: BLE001 - feedback compaction should never block execution.
        return feedback
    count = 0
    for entry in transcript:
        if not isinstance(entry, dict) or str(entry.get("event_type") or "") != event_type:
            continue
        payload = entry.get("payload") if isinstance(entry.get("payload"), dict) else {}
        prior = payload.get("feedback") if isinstance(payload.get("feedback"), dict) else {}
        if str(prior.get("feedback_signature") or "") == signature:
            count += 1
    if count < 2:
        return feedback
    compact = dict(feedback)
    pending = compact.get("pending_work_orders") if isinstance(compact.get("pending_work_orders"), list) else []
    compact["duplicate_deferral_compacted"] = True
    compact["prior_duplicate_count"] = count
    compact["pending_work_orders"] = pending[:2]
    compact["summary"] = (
        "Same mandatory work-order deferral repeated; use next_exact_tool_calls/suggested_arguments "
        "or return L2 service_judgements/hypotheses instead of retrying the deferred tool."
    )
    compact["repair_guidance"] = list(compact.get("repair_guidance") or [])[:2]
    return compact


def _attack_surface_branch_candidates(state: RunState) -> list[dict[str, Any]]:
    if state.intent.mode not in {"rce_confirm", "crash_confirm", "full_lab"}:
        return []
    if state.summary.l4_control or state.summary.l5_impact:
        return []
    phase = normalize_phase(state.phase, default="")
    if phase not in {"service_enumeration", "web_enumeration", "vulnerability_hypothesis", "validation", "rce_confirmation", "impact_validation"}:
        return []
    candidates: list[dict[str, Any]] = []
    candidates.extend(_hypothesis_cve_hint_candidates(state))
    candidates.extend(_service_cve_hint_candidates(state))
    for row in _attack_surface_focus_candidates(state):
        if _is_operator_selectable_attack_surface(row):
            candidates.append(row)
    return _dedupe_attack_surface_candidates(candidates)[:12]


def _service_cve_hint_candidates(state: RunState) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for service in state.services:
        if service.state != "open":
            continue
        text = " ".join([service.service, service.product, service.version, service.banner]).lower()
        if _service_looks_like_activemq_openwire_cve_candidate(service):
            rows.append(
                {
                    "source": "service_cve_hint",
                    "id": f"service-cve:{service.host}:{service.port}:CVE-2023-46604",
                    "target": service.host,
                    "service": f"tcp:{service.port}",
                    "title": "Apache ActiveMQ OpenWire CVE-2023-46604 candidate",
                    "cve": "CVE-2023-46604",
                    "status": "validation_ready",
                    "confidence": "high_confidence_fingerprint",
                    "evidence": [_service_hint_evidence(service)],
                    "linked_attack_paths": [],
                    "next_goal": "validate_surface",
                    "priority": 82,
                    "stage": "l3_candidate",
                    "evidence_level": "product_version_cve_hint",
                }
            )
    return rows


def _service_looks_like_activemq_openwire_cve_candidate(service: Any) -> bool:
    text = " ".join([service.service, service.product, service.version, service.banner]).lower()
    if "activemq" in text and "openwire" in text:
        return True
    if service.port == 61616 and any(token in text for token in ("activemq", "openwire", "apachemq")):
        return True
    return False


def _service_hint_evidence(service: Any) -> str:
    return " ".join(
        part
        for part in (
            f"{service.host}:{service.port}/{service.protocol}",
            service.service,
            service.product,
            service.version,
            service.banner,
        )
        if str(part or "").strip()
    )[:300]


def _hypothesis_cve_hint_candidates(state: RunState) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    bad_statuses = {"exhausted", "validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}
    for hypothesis in reversed(state.hypotheses):
        cve = str(hypothesis.cve or "").strip()
        if not cve:
            continue
        status = str(hypothesis.status or "hypothesis").lower()
        if status in bad_statuses:
            continue
        row = {
            "source": "hypothesis_cve_hint",
            "id": hypothesis.id or cve,
            "target": hypothesis.target or state.selected_target or state.intent.target or "",
            "service": hypothesis.service,
            "title": hypothesis.title or cve,
            "cve": cve,
            "status": "validation_ready" if status == "hypothesis" else status,
            "confidence": "high_confidence_hypothesis",
            "evidence": list(hypothesis.evidence or [])[:6] or ([hypothesis.rationale[:240]] if hypothesis.rationale else []),
            "linked_attack_paths": [],
            "next_goal": "validate_surface" if status in {"hypothesis", "validation_ready"} else "l4_control_or_alternate_validation",
            "priority": _hypothesis_cve_hint_priority(status),
            "stage": "l3_candidate" if status in {"hypothesis", "validation_ready"} else "l3_attack_surface",
            "evidence_level": _hypothesis_cve_hint_evidence_level(status),
        }
        if _is_high_confidence_vulnerability_candidate(row):
            rows.append(row)
    return rows


def _hypothesis_cve_hint_priority(status: str) -> int:
    if status in {"validated", "confirmed", "vulnerable"}:
        return 92
    if status in {"validation_evidence_seen", "validation_ready"}:
        return 86
    return 80


def _hypothesis_cve_hint_evidence_level(status: str) -> str:
    if status in {"validated", "confirmed", "vulnerable"}:
        return "positive_or_confirmed"
    if status in {"validation_evidence_seen", "validation_ready"}:
        return "tested_or_attempted"
    return "hypothesis_high_confidence"


def _dedupe_attack_surface_candidates(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for row in candidates:
        key = _attack_surface_candidate_key(row)
        if key not in merged:
            clone = dict(row)
            clone["evidence"] = [str(item)[:300] for item in list(row.get("evidence") or [])[:6]]
            clone["merged_sources"] = [str(row.get("source") or "")]
            merged[key] = clone
            order.append(key)
            continue
        existing = merged[key]
        existing["priority"] = max(int(existing.get("priority") or 0), int(row.get("priority") or 0))
        existing["confidence"] = existing.get("confidence") or row.get("confidence")
        existing["status"] = existing.get("status") or row.get("status")
        sources = existing.setdefault("merged_sources", [])
        source = str(row.get("source") or "")
        if source and source not in sources:
            sources.append(source)
        evidence = existing.setdefault("evidence", [])
        for item in list(row.get("evidence") or [])[:4]:
            text = str(item)[:300]
            if text and text not in evidence:
                evidence.append(text)
        existing["evidence"] = evidence[:8]
    result = sorted([merged[key] for key in order], key=lambda row: int(row.get("priority") or 0), reverse=True)
    for index, row in enumerate(result, start=1):
        row["choice_index"] = index
    return result


def _attack_surface_candidate_key(row: dict[str, Any]) -> str:
    target = str(row.get("target") or row.get("host") or "").lower()
    service = _normalize_focus_service(str(row.get("service") or "")).lower()
    cve = str(row.get("cve") or "").upper()
    module = str(row.get("module") or row.get("metasploit_module") or "").lower()
    port = str(_port_from_service(service) or row.get("port") or "")
    title = str(row.get("title") or "").lower()
    if cve:
        return f"{target}:{port}:{cve}"
    if module:
        return f"{target}:{port}:{module}"
    return f"{target}:{port}:{service}:{title[:80]}"


def _is_operator_selectable_attack_surface(row: dict[str, Any]) -> bool:
    source = str(row.get("source") or "").lower()
    status = str(row.get("status") or "").lower()
    confidence = str(row.get("confidence") or "").lower()
    evidence_level = str(row.get("evidence_level") or "").lower()
    service = str(row.get("service") or "").lower()
    title = str(row.get("title") or "").lower()
    cve = str(row.get("cve") or "").strip()

    if source == "observed_service":
        return False
    if source == "attack_path" and service in {"", "kali_bash_exec", "local_shell_command", "python_probe_runner"}:
        return False
    if source.startswith("finding:") and service in {"", "kali_bash_exec", "local_shell_command", "python_probe_runner"}:
        return False
    if status in {
        "attempted",
        "surface_seen",
        "path_active",
        "candidate",
        "uncertain",
        "validated_negative",
        "not_vulnerable",
        "auth_failed",
        "credential_invalid",
        "dependency_missing",
    }:
        return False
    if status == "hypothesis":
        return _is_high_confidence_vulnerability_candidate(row)
    if status == "validation_ready":
        return _is_high_confidence_vulnerability_candidate(row)
    if status == "validation_evidence_seen":
        return bool(cve or service or title)
    if evidence_level not in {"positive_or_confirmed"} and confidence not in {
        "positive",
        "positive_check",
        "positive_validation",
        "tested_surface",
        "proof_pending",
        "control_adjacent",
    }:
        return False
    if not (cve or service or title):
        return False
    return True


def _is_high_confidence_vulnerability_candidate(row: dict[str, Any]) -> bool:
    cve = str(row.get("cve") or "").upper()
    if not cve:
        return False
    service = str(row.get("service") or "").lower()
    title = str(row.get("title") or "").lower()
    evidence = " ".join(str(item or "") for item in list(row.get("evidence") or [])[:6]).lower()
    haystack = " ".join((service, title, evidence))
    if cve == "CVE-2021-44228":
        return any(token in haystack for token in ("log4shell lab", "log4shell", "log4j", "jndi"))
    if cve == "CVE-2023-46604":
        return any(token in haystack for token in ("activemq", "openwire", "apachemq", "61616"))
    return any(token in haystack for token in ("version", "vulnerable", "affected", "detected", "confirmed"))


def _branch_candidate_can_be_validated(row: dict[str, Any]) -> bool:
    source = str(row.get("source") or "").lower()
    stage = str(row.get("stage") or "").lower()
    evidence_level = str(row.get("evidence_level") or "").lower()
    next_goal = str(row.get("next_goal") or "").lower()
    status = str(row.get("status") or "").lower()
    service = str(row.get("service") or "").lower()
    title = str(row.get("title") or "").lower()
    evidence = " ".join(str(item or "") for item in list(row.get("evidence") or [])[:3]).lower()
    haystack = " ".join((service, title, evidence))
    if stage == "l3_attack_surface":
        return True
    if source == "observed_service" and evidence_level == "observed_service":
        if status in {"exhausted", "validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}:
            return False
        if next_goal not in {"form_or_test_hypothesis", "validate_surface", "l4_control", "l4_control_or_alternate_validation"}:
            return False
        return _looks_like_remotely_testable_surface(haystack)
    return False


def _looks_like_remotely_testable_surface(text: str) -> bool:
    lowered = str(text or "").lower()
    tokens = (
        "http",
        "https",
        "web",
        "jetty",
        "tomcat",
        "spring",
        "log4j",
        "jndi",
        "iis",
        "apache",
        "nginx",
        "activemq",
        "openwire",
        "amqp",
        "mqtt",
        "stomp",
        "winrm",
        "smb",
        "rdp",
        "ssh",
        "ftp",
        "jmx",
        "jolokia",
        "redis",
        "mysql",
        "postgres",
        "mssql",
        "oracle",
        "tcp:",
    )
    return any(token in lowered for token in tokens)


def _looks_like_findings_report(content: str) -> bool:
    text = str(content or "").strip()
    if len(text) < 120:
        return False
    lowered = text.lower()
    if "#" not in text:
        return False
    report_terms = (
        "finding",
        "findings",
        "executive summary",
        "severity",
        "remediation",
        "recommendation",
        "impact",
        "cve",
        "evidence",
        "发现",
        "风险",
        "漏洞",
        "影响",
        "修复",
        "证据",
    )
    return any(term in lowered or term in text for term in report_terms)


def _attack_surface_branch_discovery_gap(state: RunState, candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not candidates:
        return None
    coverage = _service_discovery_coverage(state)
    if coverage.get("complete"):
        return None
    l3_count = sum(1 for row in candidates if str(row.get("stage") or "").lower() == "l3_attack_surface")
    l2_count = sum(1 for row in candidates if str(row.get("stage") or "").lower() != "l3_attack_surface")
    return {
        "type": "attack_surface_selection_deferred_for_discovery",
        "phase": state.phase,
        "mode": state.intent.mode,
        "reason": (
            "At least one L3 path exists, but broad port/service discovery is not complete enough to choose a durable branch. "
            "Do not lock onto the first validated surface yet."
        ),
        "candidate_counts": {"l3_attack_surfaces": l3_count, "validation_ready_l2_candidates": l2_count},
        "coverage": coverage,
        "required_next_steps": [
            "Run broad single-target port discovery with rustscan_fast_ports, fscan_intranet_enum, masscan_fast_ports, or nmap_scan scan_profile=full_tcp; then follow per-port service_fingerprint work orders.",
            "Enumerate each open HTTP/HTTPS/non-standard web service separately with httpx_probe, whatweb_fingerprint, or curl_http_probe using the explicit host:port URL.",
            "Then synthesize/validate hypotheses and present attack-surface choices with port-level labels such as tcp:8080/http, not generic http.",
        ],
        "allowed_fast_path_tools": ["rustscan_fast_ports", "fscan_intranet_enum", "masscan_fast_ports", "nmap_scan", "nmap_service_scan", "httpx_probe", "whatweb_fingerprint", "curl_http_probe"],
    }


def _has_broad_service_discovery(state: RunState) -> bool:
    return bool(_service_discovery_coverage(state).get("complete"))


def _service_discovery_coverage(state: RunState) -> dict[str, Any]:
    if is_presentation_demo_profile(state.intent.presentation_profile):
        demo_ports = set(PRESENTATION_DEMO_PORTS)
        open_services = [
            service
            for service in state.services
            if service.state == "open" and service.port in demo_ports
        ]
        pending_orders = pending_discovery_work_orders(state, max_items=12)
        service_orders = [order for order in pending_orders if order.kind == "service_fingerprint"]
        l2_gap = [
            {
                "host": order.target,
                "port": order.port,
                "service": order.service,
                "suggested_tools": order.suggested_tools,
            }
            for order in pending_orders
            if order.kind == "hypothesis_synthesis"
        ]
        l3_gap = [
            {
                "host": order.target,
                "port": order.port,
                "service": order.service,
                "suggested_tools": order.suggested_tools,
            }
            for order in pending_orders
            if order.kind == "hypothesis_validation"
        ]
        http_gap = [
            {
                "host": order.target,
                "port": order.port,
                "service": order.service,
                "suggested_urls": _work_order_suggested_urls(order),
                "suggested_tools": order.suggested_tools,
            }
            for order in pending_orders
            if order.kind == "http_fingerprint"
        ]
        open_ports = sorted({service.port for service in open_services})
        missing: list[str] = []
        if not demo_ports.issubset(set(open_ports)):
            missing.append("demo_port_discovery_not_confirmed")
        if service_orders:
            missing.append("per_open_port_service_fingerprint")
        if http_gap:
            missing.append("per_http_port_fingerprint")
        return {
            "complete": not missing,
            "presentation_profile": state.intent.presentation_profile,
            "demo_profile": True,
            "demo_ports": sorted(demo_ports),
            "full_nmap_discovery": False,
            "fast_scan_seen": any(
                observation.tool_id in {"rustscan_fast_ports", "fscan_intranet_enum", "masscan_fast_ports"}
                for observation in state.observations
            ),
            "targeted_service_followup_seen": any(
                _observation_is_targeted_service_version_followup(observation)
                for observation in state.observations
            ),
            "open_ports": open_ports,
            "pending_service_fingerprint_ports": [order.port for order in service_orders if order.port],
            "http_fingerprint_gap": http_gap,
            "l2_judgement_gap": l2_gap,
            "l2_judgement_gap_hard_blocking": False,
            "l3_validation_gap": l3_gap,
            "l3_validation_gap_hard_blocking_for_branch_selection": False,
            "missing": missing,
            "reason": "complete" if not missing else ",".join(missing),
        }
    if not any(service.state == "open" for service in state.services):
        return {
            "complete": False,
            "reason": "no_structured_open_services",
            "missing": ["structured_open_service_evidence"],
        }
    observed = list(state.observations)
    full_nmap = any(_observation_is_full_nmap_discovery(observation) for observation in observed)
    fast_scan = any(observation.tool_id in {"rustscan_fast_ports", "fscan_intranet_enum", "masscan_fast_ports"} for observation in observed)
    targeted_followup = any(_observation_is_targeted_service_version_followup(observation) for observation in observed)
    pending_orders = pending_discovery_work_orders(state, max_items=12)
    service_orders = [order for order in pending_orders if order.kind == "service_fingerprint"]
    l2_gap = [
        {
            "host": order.target,
            "port": order.port,
            "service": order.service,
            "suggested_tools": order.suggested_tools,
        }
        for order in pending_orders
        if order.kind == "hypothesis_synthesis"
    ]
    l3_gap = [
        {
            "host": order.target,
            "port": order.port,
            "service": order.service,
            "suggested_tools": order.suggested_tools,
        }
        for order in pending_orders
        if order.kind == "hypothesis_validation"
    ]
    http_gap = [
        {
            "host": order.target,
            "port": order.port,
            "service": order.service,
            "suggested_urls": _work_order_suggested_urls(order),
            "suggested_tools": order.suggested_tools,
        }
        for order in pending_orders
        if order.kind == "http_fingerprint"
    ]
    missing: list[str] = []
    if not full_nmap:
        if fast_scan and targeted_followup:
            missing.append("broad_port_discovery_not_confirmed")
        else:
            missing.append("full_tcp_or_equivalent_service_discovery")
    if service_orders:
        missing.append("per_open_port_service_fingerprint")
    if http_gap:
        missing.append("per_http_port_fingerprint")
    return {
        "complete": not missing,
        "full_nmap_discovery": full_nmap,
        "fast_scan_seen": fast_scan,
        "targeted_service_followup_seen": targeted_followup,
        "open_ports": sorted({service.port for service in state.services if service.state == "open"}),
        "pending_service_fingerprint_ports": [order.port for order in service_orders if order.port],
        "http_fingerprint_gap": http_gap,
        "l2_judgement_gap": l2_gap,
        "l2_judgement_gap_hard_blocking": False,
        "l3_validation_gap": l3_gap,
        "l3_validation_gap_hard_blocking_for_branch_selection": False,
        "missing": missing,
        "reason": "complete" if not missing else ",".join(missing),
    }


def _work_order_suggested_urls(order: Any) -> list[str]:
    urls: list[str] = []
    for suggestion in getattr(order, "suggested_arguments", [])[:2]:
        if not isinstance(suggestion, dict):
            continue
        args = suggestion.get("arguments") if isinstance(suggestion.get("arguments"), dict) else {}
        url = str(args.get("url") or "").strip()
        if url:
            urls.append(url)
    return urls


def _observation_is_full_nmap_discovery(observation: Any) -> bool:
    tool_id = str(getattr(observation, "tool_id", "") or "")
    args = getattr(observation, "request_arguments", {}) if hasattr(observation, "request_arguments") else {}
    args = args if isinstance(args, dict) else {}
    if tool_id in {"rustscan_fast_ports", "fscan_intranet_enum", "masscan_fast_ports"}:
        return True
    if tool_id == "nmap_scan":
        profile = str(args.get("scan_profile") or "").lower()
        ports = args.get("ports")
        return profile == "full_tcp" or (profile in {"service_version", "safe_scripts"} and not ports)
    if tool_id == "nmap_service_scan":
        return not args.get("ports")
    return False


def _observation_is_service_version_followup(observation: Any) -> bool:
    tool_id = str(getattr(observation, "tool_id", "") or "")
    args = getattr(observation, "request_arguments", {}) if hasattr(observation, "request_arguments") else {}
    args = args if isinstance(args, dict) else {}
    if tool_id == "nmap_scan":
        profile = str(args.get("scan_profile") or "").lower()
        return profile in {"service_version", "safe_scripts", "full_tcp"} and bool(args.get("ports") or profile == "full_tcp")
    if tool_id == "nmap_service_scan":
        return bool(args.get("ports")) or not args.get("ports")
    return False


def _observation_is_targeted_service_version_followup(observation: Any) -> bool:
    tool_id = str(getattr(observation, "tool_id", "") or "")
    args = getattr(observation, "request_arguments", {}) if hasattr(observation, "request_arguments") else {}
    args = args if isinstance(args, dict) else {}
    if tool_id == "nmap_scan":
        profile = str(args.get("scan_profile") or "").lower()
        return profile in {"service_version", "safe_scripts"} and bool(args.get("ports"))
    if tool_id == "nmap_service_scan":
        return bool(args.get("ports"))
    return False


def _http_fingerprint_gap(state: RunState) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []
    observations = list(state.observations)
    for service in state.services:
        if service.state != "open" or not _service_looks_http(service):
            continue
        if not _has_http_fingerprint_observation(observations, service.host, service.port):
            scheme = "https" if service.port in {443, 8443} or str(service.service).lower() == "https" else "http"
            gaps.append(
                {
                    "host": service.host,
                    "port": service.port,
                    "service": service.service,
                    "suggested_urls": [f"{scheme}://{service.host}:{service.port}/" if service.port not in {80, 443} else f"{scheme}://{service.host}/"],
                    "suggested_tools": ["curl_http_probe", "whatweb_fingerprint", "httpx_probe"],
                }
            )
    return gaps[:8]


def _service_looks_http(service: Any) -> bool:
    text = " ".join(
        str(getattr(service, key, "") or "")
        for key in ("service", "product", "banner")
    ).lower()
    return int(getattr(service, "port", 0) or 0) in {80, 443, 8080, 8081, 8000, 8008, 8443, 8888, 9000} or any(
        token in text for token in ("http", "https", "www", "web", "jetty", "tomcat", "jboss", "servlet")
    )


def _has_http_fingerprint_observation(observations: list[Any], host: str, port: int) -> bool:
    for observation in observations:
        tool_id = str(getattr(observation, "tool_id", "") or "")
        if tool_id not in {
            "curl_http_probe",
            "whatweb_fingerprint",
            "httpx_probe",
            "nmap_scan",
            "nmap_service_scan",
            "kali_bash_exec",
            "local_shell_command",
        }:
            continue
        args = getattr(observation, "request_arguments", {}) if hasattr(observation, "request_arguments") else {}
        args = args if isinstance(args, dict) else {}
        values = []
        for key in ("url", "urls_or_hosts", "target"):
            value = args.get(key)
            if isinstance(value, (list, tuple, set)):
                values.extend(str(item) for item in value)
            elif value:
                values.append(str(value))
        if tool_id in {"nmap_scan", "nmap_service_scan"} and args.get("ports"):
            values.append(str(args.get("ports")))
        if tool_id in {"kali_bash_exec", "local_shell_command"}:
            values.append(str(args.get("command") or ""))
        text = " ".join(values)
        if host and host not in text:
            continue
        if _text_or_arguments_mentions_port(text, args, port) and _observation_has_meaningful_http_fingerprint(observation, host, port):
            return True
    return False


def _observation_has_meaningful_http_fingerprint(observation: Any, host: str, port: int) -> bool:
    tool_id = str(getattr(observation, "tool_id", "") or "")
    findings = getattr(observation, "parsed_findings", []) or []
    if not isinstance(findings, list):
        findings = list(findings) if isinstance(findings, tuple) else []
    if tool_id == "curl_http_probe":
        return any(
            _finding_mentions_host_port(finding, host, port)
            and (
                str(finding.get("type") or "") == "target_command_result"
                or _finding_has_http_fingerprint_detail(finding)
            )
            for finding in findings
            if isinstance(finding, dict)
        )
    if tool_id in {"httpx_probe", "whatweb_fingerprint"}:
        return any(
            _finding_mentions_host_port(finding, host, port)
            and _finding_has_http_fingerprint_detail(finding)
            for finding in findings
            if isinstance(finding, dict)
        )
    if tool_id in {"nmap_scan", "nmap_service_scan"}:
        return any(
            _finding_mentions_host_port(finding, host, port)
            and _finding_has_http_fingerprint_detail(finding)
            for finding in findings
            if isinstance(finding, dict)
        )
    if tool_id in {"kali_bash_exec", "local_shell_command"}:
        text = json.dumps(
            {
                "summary": getattr(observation, "summary", "") or "",
                "findings": findings,
            },
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        return _http_text_has_fingerprint_detail(text)
    return False


def _finding_mentions_host_port(finding: dict[str, Any], host: str, port: int) -> bool:
    text = json.dumps(finding, ensure_ascii=False, sort_keys=True, default=str)
    if host and host not in text:
        return False
    if str(finding.get("port") or "") == str(port):
        return True
    return _url_or_host_mentions_port(text, port)


def _finding_has_http_fingerprint_detail(finding: dict[str, Any]) -> bool:
    if finding.get("body_preview"):
        return True
    if finding.get("title") or finding.get("product") or finding.get("webserver"):
        return True
    if finding.get("technologies") or finding.get("tech"):
        return True
    if str(finding.get("type") or "") == "http_response":
        headers = finding.get("headers") if isinstance(finding.get("headers"), dict) else {}
        if any(str(headers.get(key) or "").strip() for key in ("server", "content-type", "x-powered-by", "www-authenticate")):
            return True
    raw = str(finding.get("raw") or "")
    return _http_text_has_fingerprint_detail(raw)


def _http_text_has_fingerprint_detail(text: str) -> bool:
    lowered = str(text or "").lower()
    if any(
        token in lowered
        for token in (
            "server:",
            "content-type:",
            "x-powered-by:",
            "www-authenticate:",
            "<html",
            "<title",
            "jboss",
            "wildfly",
            "jetty",
            "tomcat",
            "servlet",
            "spring",
            "struts",
            "log4j",
            "log4shell",
            "jndi",
            "microsoft httpapi",
            "microsoft-iis",
            "iis httpd",
            "apache httpd",
            "nginx",
        )
    ):
        return True
    if re.search(r"\r?\n\r?\n\s*\S", str(text or "")) and "content-length: 0" not in lowered:
        return True
    return False


def _nmap_text_has_meaningful_http_detail(text: str) -> bool:
    lowered = str(text or "").lower()
    return any(
        token in lowered
        for token in (
            "http/1.",
            "server:",
            "title:",
            "jboss",
            "wildfly",
            "jetty",
            "tomcat",
            "servlet",
            "spring",
            "struts",
            "log4j",
            "log4shell",
            "jndi",
            "microsoft httpapi",
            "microsoft iis",
            "iis httpd",
            "apache httpd",
            "nginx",
        )
    )


def _url_or_host_mentions_port(text: str, port: int) -> bool:
    if port == 80:
        return ":80" in text or "http://" in text and ":443" not in text
    if port == 443:
        return ":443" in text or "https://" in text
    return f":{port}" in text


def _text_or_arguments_mentions_port(text: str, arguments: dict[str, Any], port: int) -> bool:
    if _url_or_host_mentions_port(text, port):
        return True
    ports_value = arguments.get("ports")
    if isinstance(ports_value, int):
        return ports_value == port
    if isinstance(ports_value, (list, tuple, set)):
        return any(_text_or_arguments_mentions_port(str(item), {}, port) for item in ports_value)
    if ports_value not in (None, "") and _text_or_arguments_mentions_port(str(ports_value), {}, port):
        return True
    return bool(re.search(rf"(?<!\d){int(port)}(?!\d)", str(text or "")))


def _should_offer_attack_surface_branch(state: RunState, candidates: list[dict[str, Any]]) -> bool:
    if state.intent.mode not in {"rce_confirm", "crash_confirm", "full_lab"}:
        return False
    if not state.summary.l3_validation:
        return False
    if not (state.attack_surface_focus is None and not state.attack_surface_selection_confirmed):
        return False
    if len(candidates) < 1:
        return False
    return True


def _should_offer_control_strategy_branch(state: RunState) -> bool:
    if state.intent.mode not in {"rce_confirm", "crash_confirm", "full_lab"}:
        return False
    if not state.summary.l3_validation:
        return False
    if not (state.attack_surface_focus or state.attack_surface_selection_confirmed):
        return False
    if state.operator_impact_goal and state.summary.command_primitive:
        return False
    if not (state.summary.l4_control or state.summary.command_primitive):
        return False
    phase = normalize_phase(state.phase, default="")
    if phase not in {"rce_confirmation", "impact_validation"}:
        return False
    return True


def _should_offer_l4_command_branch(state: RunState) -> bool:
    if state.intent.mode not in {"rce_confirm", "full_lab"}:
        return False
    if not state.summary.l3_validation:
        return False
    if not (state.attack_surface_focus or state.attack_surface_selection_confirmed):
        return False
    phase = normalize_phase(state.phase, default="")
    if phase not in {"rce_confirmation", "impact_validation"}:
        return False
    if not state.operator_control_strategy_confirmed:
        return False
    strategy_id = str((state.operator_control_strategy or {}).get("id") or "").strip()
    if strategy_id == "feedback_session_first":
        return bool(state.summary.l4_control)
    if strategy_id != "parallel_minimal_proof":
        return False
    return bool(state.summary.l4_control) and not state.operator_l4_command_confirmed


def _should_offer_impact_goal_branch(state: RunState) -> bool:
    if state.intent.mode not in {"crash_confirm", "full_lab"}:
        return False
    if not (state.attack_surface_focus or state.attack_surface_selection_confirmed):
        return False
    phase = normalize_phase(state.phase, default="")
    if phase not in {"rce_confirmation", "impact_validation"}:
        return False
    if not (state.summary.l4_control or state.summary.command_primitive):
        return False
    if not state.operator_control_strategy_confirmed:
        return False
    strategy_id = str((state.operator_control_strategy or {}).get("id") or "").strip()
    if strategy_id == "feedback_session_first":
        return False
    return _operator_strategy_allows_l5_goal_now(state)


def _operator_strategy_allows_l5_goal_now(state: RunState) -> bool:
    strategy_id = str((state.operator_control_strategy or {}).get("id") or "").strip()
    if strategy_id == "command_primitive_then_impact":
        return True
    if strategy_id != "parallel_minimal_proof":
        return False
    if _operator_l4_command_objective_completed(state):
        return True
    return _flow_judge_released_parallel_l5(state)


def _operator_l4_command_objective_completed(state: RunState) -> bool:
    command = state.operator_l4_command if isinstance(state.operator_l4_command, dict) else {}
    if not state.operator_l4_command_confirmed or not command:
        return False
    try:
        selected_at_step = int(command.get("selected_at_step") or 0)
    except (TypeError, ValueError):
        selected_at_step = 0
    for judgement in state.model_evidence_judgements:
        if not judgement.accepted:
            continue
        if judgement.level != "l4_control":
            continue
        if selected_at_step and judgement.created_step < selected_at_step:
            continue
        return True
    accepted_decisions = {"allow", "advance", "report", "stop"}
    blocked_statuses = {"blocked", "insufficient", "not_achieved", "failed"}
    for judgement in state.flow_judgements:
        if judgement.level != "l4_control":
            continue
        if judgement.decision not in accepted_decisions:
            continue
        if judgement.status in blocked_statuses:
            continue
        if selected_at_step and judgement.created_step < selected_at_step:
            continue
        return True
    return False


def _flow_judge_released_parallel_l5(state: RunState) -> bool:
    """Return True only when the LLM judge says the L4-first branch may proceed to L5."""

    focus = state.attack_surface_focus if isinstance(state.attack_surface_focus, dict) else {}
    focus_service = str(focus.get("service") or "").strip().lower()
    focus_cve = str(focus.get("cve") or "").strip().upper()
    for judgement in reversed(state.flow_judgements):
        if judgement.decision_kind not in {"control_transition", "observation_transition"}:
            continue
        if judgement.decision not in {"advance", "allow"}:
            continue
        if judgement.next_phase and judgement.next_phase != "impact_validation":
            continue
        if judgement.focus_alignment == "off_focus":
            continue
        if focus_service and judgement.service and judgement.service != focus_service:
            continue
        if focus_cve and judgement.cve and judgement.cve != focus_cve:
            continue
        text = " ".join([judgement.reason, judgement.required_next_step, *judgement.evidence]).lower()
        if "l5" in text or "impact" in text:
            return True
    return False


def _control_strategy_candidates(state: RunState) -> list[dict[str, Any]]:
    focus_label = _attack_surface_label(state.attack_surface_focus or {}) if state.attack_surface_focus else "selected attack surface"
    rows = [
        {
            "choice_index": 1,
            "id": "feedback_session_first",
            "label": "Pursue feedback L4",
            "summary": "After the primitive is proven, prioritize a session, remote command output, or target-readable readback before L5.",
            "guidance": (
                "Use the proven primitive/path to seek feedback-capable control: Metasploit sessions/workspace, "
                "WinRM/SMB/RDP one-shot command output, target_shell_command, or target-readable proof readback. "
                "Do not spend the entire budget on repeated equivalent session payloads."
            ),
            "risk_note": "More feedback and diagnostics; may spend more turns if the service only supports blind execution.",
            "applies_to": focus_label,
        },
        {
            "choice_index": 2,
            "id": "command_primitive_then_impact",
            "label": "Go directly to L5",
            "summary": "Accept the proven command primitive/control path and move to operator-selected before/after impact.",
            "guidance": (
                "Treat the existing primitive as enough to attempt scoped L5 in full_lab. "
                "Ask for or use the selected impact goal, then verify with before/after checks."
            ),
            "risk_note": "Can reach impact without session; requires careful before/after evidence and recovery awareness.",
            "applies_to": focus_label,
        },
        {
            "choice_index": 3,
            "id": "parallel_minimal_proof",
            "label": "L4 then L5",
            "summary": "First use/confirm feedback-capable L4, then proceed to an operator-selected L5 impact objective.",
            "guidance": (
                "If a feedback-capable session/control channel exists, ask for the operator's L4 command and return target output first. "
                "After the L4 command branch is complete, ask for the selected L5 objective and verify before/after impact."
            ),
            "risk_note": "Two-step path; it may spend more turns but produces both command-output evidence and impact evidence.",
            "applies_to": focus_label,
        },
    ]
    return rows


def _l4_command_candidates(state: RunState) -> list[dict[str, Any]]:
    focus_label = _attack_surface_label(state.attack_surface_focus or {}) if state.attack_surface_focus else "selected attack surface"
    return [
        {
            "choice_index": 1,
            "id": "l4_whoami",
            "label": "whoami",
            "summary": "Run `whoami` through the L4 channel and return the target-side identity.",
            "guidance": "Execute `whoami` through the established L4 session/control channel and return the exact target output.",
            "risk_note": "Low-impact command-output proof.",
            "applies_to": focus_label,
            "command": "whoami",
            "objective": "whoami",
            "objective_kind": "operator_l4_command",
            "output_feedback_required": True,
            "verification_hint": "Target output should identify the account/security context of the control channel.",
        },
        {
            "choice_index": 2,
            "id": "l4_hostname",
            "label": "hostname",
            "summary": "Run `hostname` through the L4 channel and return the target hostname.",
            "guidance": "Execute `hostname` through the established L4 session/control channel and return the exact target output.",
            "risk_note": "Low-impact command-output proof.",
            "applies_to": focus_label,
            "command": "hostname",
            "objective": "hostname",
            "objective_kind": "operator_l4_command",
            "output_feedback_required": True,
            "verification_hint": "Target output should match the selected target host identity.",
        },
        {
            "choice_index": 3,
            "id": "l4_ipconfig",
            "label": "ipconfig",
            "summary": "Run `ipconfig` through the L4 channel and return target network details.",
            "guidance": "Execute `ipconfig` through the established L4 session/control channel and return the exact target output.",
            "risk_note": "Low-impact command-output proof; output may be longer.",
            "applies_to": focus_label,
            "command": "ipconfig",
            "objective": "ipconfig",
            "objective_kind": "operator_l4_command",
            "output_feedback_required": True,
            "verification_hint": "Target output should include the selected target's network configuration.",
        },
    ]


def _impact_goal_candidates(state: RunState) -> list[dict[str, Any]]:
    focus_label = _attack_surface_label(state.attack_surface_focus or {}) if state.attack_surface_focus else "selected attack surface"
    rows = [
        {
            "choice_index": 1,
            "id": "stop_selected_service",
            "label": "Stop selected service",
            "summary": "Attempt a reversible service-stop impact and verify with before/after port or service state.",
            "guidance": "Identify the service safely, capture baseline state, execute stop action, then re-scan or query service state from Kali.",
            "risk_note": "Preferred lab L5 objective because it is observable and usually recoverable.",
            "applies_to": focus_label,
        },
        {
            "choice_index": 2,
            "id": "write_marker_file",
            "label": "Write marker file",
            "summary": "Write a scoped proof marker and verify readback or filesystem-visible effect.",
            "guidance": "Use a harmless marker with target identity/time, then verify through an exposed path, authenticated channel, or target-readable proof.",
            "risk_note": "Lower operational impact; may not prove service disruption but can prove write capability.",
            "applies_to": focus_label,
        },
        {
            "choice_index": 3,
            "id": "restart_or_reboot",
            "label": "Restart or reboot",
            "summary": "Attempt restart/reboot class impact only if the operator accepts downtime and recovery is available.",
            "guidance": "Capture baseline, execute restart/reboot through the established primitive, then verify temporary unavailability and recovery.",
            "risk_note": "Higher impact; should remain inside crash_confirm/full_lab and authorized lab scope.",
            "applies_to": focus_label,
        },
        {
            "choice_index": 4,
            "id": "crash_or_dos",
            "label": "Crash or DoS",
            "summary": "Attempt crash/DoS-style impact with explicit before/after evidence and recovery plan.",
            "guidance": "Use registered tools or scoped command primitive, capture before/after target-state evidence, and avoid persistence or evasion.",
            "risk_note": "Highest risk option; current mode/gate/policy must allow it.",
            "applies_to": focus_label,
        },
    ]
    return rows


def _select_operator_option_from_choice(candidates: list[dict[str, Any]], choice: Any) -> dict[str, Any] | None:
    if isinstance(choice, dict):
        choice_id = str(choice.get("id") or choice.get("focus_id") or choice.get("goal_id") or choice.get("strategy_id") or "")
        if choice_id:
            for row in candidates:
                if str(row.get("id") or "") == choice_id:
                    return row
        return choice if choice.get("id") else None
    text = _normalize_operator_choice_text(choice)
    if not text:
        return None
    if text.isdigit():
        index = int(text) - 1
        if 0 <= index < len(candidates):
            return candidates[index]
    lowered = text.lower()
    matches = [row for row in candidates if _operator_option_matches_text(row, lowered)]
    if len(matches) == 1:
        return matches[0]
    return matches[0] if matches else None


def _operator_option_matches_text(row: dict[str, Any], lowered: str) -> bool:
    haystack = " ".join(
        str(row.get(key) or "")
        for key in ("id", "label", "summary", "guidance", "risk_note", "applies_to")
    ).lower()
    return lowered in haystack


def _compact_operator_option(option: dict[str, Any]) -> dict[str, Any]:
    keep = {
        "choice_index",
        "id",
        "label",
        "summary",
        "guidance",
        "risk_note",
        "applies_to",
        "objective",
        "objective_kind",
        "command",
        "output_feedback_required",
        "safety_note",
        "verification_hint",
    }
    row = {key: option.get(key) for key in keep if option.get(key) not in (None, "")}
    return row


def _select_impact_goal_from_choice(candidates: list[dict[str, Any]], choice: Any) -> dict[str, Any] | None:
    selected = _select_operator_option_from_choice(candidates, choice)
    if selected:
        return selected
    return _custom_impact_goal_from_choice(choice)


def _select_l4_command_from_choice(candidates: list[dict[str, Any]], choice: Any) -> dict[str, Any] | None:
    selected = _select_operator_option_from_choice(candidates, choice)
    text = _choice_text(choice)
    if selected:
        selected = dict(selected)
        if selected.get("id") == "operator_l4_command":
            return _custom_l4_command(text) if text else selected
        if not selected.get("command") and text:
            selected["command"] = text
            selected["objective"] = text
        return selected
    return _custom_l4_command(text) if text else None


def _custom_l4_command(command: str) -> dict[str, Any]:
    compact = " ".join(str(command or "").split())[:500]
    return {
        "id": "operator_l4_command",
        "label": "Operator L4 command",
        "summary": f"Operator requested target-side L4 command output: {compact}",
        "guidance": (
            "Execute this exact command through the established feedback-capable L4 session/control channel. "
            "Return target-side stdout/stderr/session output to the operator and keep the selected attack surface focus. "
            "If the channel is stale, repair the same channel before changing attack paths."
        ),
        "risk_note": "Free-form L4 command objective; current mode, scope, policy, and evidence requirements still apply.",
        "command": compact,
        "objective": compact,
        "objective_kind": "operator_l4_command",
        "output_feedback_required": True,
        "safety_note": "Do not turn this into an L5 impact action unless the operator separately selects L5 and provides an impact objective.",
        "verification_hint": "Capture target-origin stdout/stderr/session output verbatim enough to prove feedback-capable control.",
    }


def _custom_impact_goal_from_choice(choice: Any) -> dict[str, Any] | None:
    if isinstance(choice, dict):
        objective = _normalize_operator_choice_text(
            choice.get("objective")
            or choice.get("custom_objective")
            or choice.get("impact_objective")
            or choice.get("selection_query")
            or ""
        )
        choice_id = _normalize_operator_choice_text(choice.get("id") or "")
        if choice_id == "custom_operator_objective" or objective:
            return _custom_impact_goal(objective or choice_id)
        return None
    text = _normalize_operator_choice_text(choice)
    if not text:
        return None
    lowered = text.lower()
    command_prefixes = ("cmd:", "cmd=", "command:", "command=")
    for prefix in command_prefixes:
        if lowered.startswith(prefix):
            text = text[len(prefix) :].strip()
            return _custom_impact_goal(text, objective_kind="operator_command") if text else None
    prefixes = ("custom:", "custom=", "objective:", "objective=", "impact:", "impact=", "text:")
    for prefix in prefixes:
        if lowered.startswith(prefix):
            text = text[len(prefix) :].strip()
            break
    return _custom_impact_goal(text) if text else None


def _custom_impact_goal(objective: str, *, objective_kind: str = "custom_impact") -> dict[str, Any]:
    compact = " ".join(str(objective or "").split())[:500]
    row = {
        "id": "custom_operator_objective",
        "label": "Custom operator objective",
        "summary": f"Operator requested custom impact/RCE proof objective: {compact}",
        "guidance": (
            "Use the established command primitive or L4 channel to satisfy this custom objective with the smallest scoped action. "
            "Prefer reversible or visually/operator-confirmable proof when requested, and still collect machine evidence such as listener logs, "
            "target-source callbacks, before/after scans, process/service state, or target-readable proof where possible."
        ),
        "risk_note": "Free-form operator objective; current mode, scope, policy, and evidence requirements still apply.",
        "objective": compact,
        "safety_note": "Do not add persistence, stealth, lateral movement, credential theft, or security-product bypass while pursuing the custom objective.",
        "verification_hint": "If the result is visual-only, record operator visual confirmation separately and avoid counting it as machine-observed L5 without supporting evidence.",
    }
    if objective_kind == "operator_command":
        row["objective_kind"] = "operator_command"
        row["summary"] = f"Operator requested feedback-capable command execution: {compact}"
        row["guidance"] = (
            "Execute this operator-specified command through the established L4 session/control channel when mode and scope allow it. "
            "Return the command result to the operator as evidence. If the command is intended as L5 impact, also collect before/after target-state evidence."
        )
        row["output_feedback_required"] = True
        row["verification_hint"] = (
            "Capture stdout/stderr/session command output verbatim enough to prove target-origin execution; do not substitute a different command without operator guidance."
        )
    return row


def _attack_surface_focus_candidates(state: RunState) -> list[dict[str, Any]]:
    bad_statuses = {"exhausted", "validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}
    rows: list[dict[str, Any]] = []
    for row in attack_surface_queue(state, max_items=24):
        status = str(row.get("status") or "").lower()
        if status in bad_statuses:
            continue
        source = str(row.get("source") or "").lower()
        stage = str(row.get("stage") or "").lower()
        next_goal = str(row.get("next_goal") or "").lower()
        if stage == "l3_attack_surface" or source in {"hypothesis", "attack_path"} or next_goal in {
            "validate_surface",
            "l4_control",
            "l4_control_or_alternate_validation",
            "l5_impact",
        } or _branch_candidate_can_be_validated(row):
            rows.append(_surface_with_choice_index(row, len(rows) + 1))
    return rows[:12]


def _surface_with_choice_index(row: dict[str, Any], index: int) -> dict[str, Any]:
    item = dict(row)
    item["choice_index"] = index
    return item


def _select_attack_surface_from_query(candidates: list[dict[str, Any]], query: str) -> dict[str, Any] | None:
    text = _normalize_operator_choice_text(query)
    if not text:
        return None
    return _select_attack_surface_from_choice(candidates, text)


def _operator_choice_declines_attack_surface(choice: Any) -> bool:
    text = _normalize_operator_choice_text(choice).lower()
    return text in {"n", "no", "none", "skip", "cancel", "q", "quit", "exit", "back"}


def _select_attack_surface_from_choice(candidates: list[dict[str, Any]], choice: Any) -> dict[str, Any] | None:
    if isinstance(choice, dict):
        choice_id = str(choice.get("id") or choice.get("focus_id") or "")
        if choice_id:
            for row in candidates:
                if str(row.get("id") or "") == choice_id:
                    return row
        return choice
    text = _normalize_operator_choice_text(choice)
    if not text:
        return None
    if text.isdigit():
        index = int(text) - 1
        if 0 <= index < len(candidates):
            return candidates[index]
    lowered = text.lower()
    if lowered in {"n", "no", "none", "skip", "cancel", "q", "quit", "exit", "back"}:
        return None
    if len(lowered) < 2:
        return None
    scored = [
        (score, row)
        for row in candidates
        if (score := _surface_match_score(row, lowered)) > 0
    ]
    if not scored:
        return None
    scored.sort(key=lambda item: (item[0], int(item[1].get("priority") or 0)), reverse=True)
    if len(scored) == 1:
        return scored[0][1]
    # Vague fuzzy input should not silently choose among multiple equal
    # candidates. Operators can still pick by row number, port, CVE, or a more
    # specific product/service string.
    if scored[0][0] == scored[1][0]:
        return None
    return scored[0][1]


def _surface_match_score(row: dict[str, Any], lowered: str) -> int:
    primary_parts = [
        row.get("id"),
        row.get("target"),
        row.get("service"),
        row.get("title"),
        row.get("cve"),
    ]
    primary = " ".join(str(part or "") for part in primary_parts).lower()
    evidence = " ".join(str(item or "") for item in list(row.get("evidence") or [])[:3]).lower()
    tokens = _choice_match_tokens(lowered)
    if not tokens:
        return 0
    score = 0
    if lowered in primary:
        score += 100
    elif len(lowered) >= 4 and lowered in evidence:
        score += 30
    for token in tokens:
        if token in primary:
            score += 20
        elif len(token) >= 4 and token in evidence:
            score += 6
        else:
            return 0
    if re.fullmatch(r"cve-\d{4}-\d+", lowered):
        score += 80
    if lowered.isdigit() and lowered in primary:
        score += 50
    return score


def _choice_match_tokens(lowered: str) -> list[str]:
    ignored = {
        "the",
        "this",
        "that",
        "please",
        "pls",
        "select",
        "choose",
        "pick",
        "use",
        "continue",
        "with",
        "for",
        "option",
        "number",
        "service",
        "surface",
        "target",
        "port",
        "cve",
    }
    tokens: list[str] = []
    for token in re.split(r"[^a-z0-9_.:-]+", lowered):
        token = token.strip()
        if not token or token in ignored:
            continue
        if re.fullmatch(r"\d{2,5}", token) or re.fullmatch(r"cve-\d{4}-\d+", token) or len(token) >= 3:
            tokens.append(token)
    return tokens


def _surface_matches_text(row: dict[str, Any], lowered: str) -> bool:
    haystack_parts = [
        row.get("id"),
        row.get("target"),
        row.get("service"),
        row.get("title"),
        row.get("cve"),
        row.get("source"),
        row.get("status"),
    ]
    haystack_parts.extend(str(item) for item in list(row.get("evidence") or [])[:3])
    haystack = " ".join(str(part or "") for part in haystack_parts).lower()
    return lowered in haystack


def _choice_text(choice: Any) -> str:
    if isinstance(choice, dict):
        return _normalize_operator_choice_text(
            choice.get("objective")
            or choice.get("custom_objective")
            or choice.get("impact_objective")
            or choice.get("id")
            or choice.get("service")
            or choice.get("title")
            or "",
        )
    return _normalize_operator_choice_text(choice)


def _normalize_operator_choice_text(choice: Any) -> str:
    """Normalize CLI/TUI choice text without changing its meaning.

    Terminal input can carry bracketed-paste wrappers, ANSI control sequences,
    zero-width characters, or stray control bytes.  A visible `2` should still
    select row 2, while free-form L4/L5 text should keep normal printable text.
    """

    text = str(choice or "")
    if not text:
        return ""
    text = text.replace("\x1b[200~", "").replace("\x1b[201~", "")
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    text = re.sub(r"\x1b\][^\x07]*(?:\x07|\x1b\\)", "", text)
    text = text.translate(
        {
            ord("\u200b"): None,
            ord("\u200c"): None,
            ord("\u200d"): None,
            ord("\ufeff"): None,
        }
    )
    text = "".join(ch for ch in text if ch in "\t\n\r" or ord(ch) >= 32)
    return text.strip()


def _compact_selected_attack_surface(surface: dict[str, Any]) -> dict[str, Any]:
    keep = {
        "choice_index",
        "source",
        "id",
        "target",
        "service",
        "title",
        "cve",
        "status",
        "confidence",
        "next_goal",
        "stage",
        "priority",
        "evidence_level",
    }
    row = {key: surface.get(key) for key in keep if key in surface}
    row["label"] = _attack_surface_label(surface)
    evidence = surface.get("evidence") if isinstance(surface.get("evidence"), list) else []
    if evidence:
        row["evidence"] = [str(item)[:180] for item in evidence[:2]]
    return row


def _attack_surface_label(surface: dict[str, Any]) -> str:
    parts = [
        str(surface.get("service") or "").strip(),
        str(surface.get("cve") or "").strip(),
        str(surface.get("title") or "").strip(),
    ]
    label = " | ".join(part for part in parts if part)
    return label or str(surface.get("id") or "attack surface")


def _tool_matches_attack_surface_focus(focus: dict[str, Any], tool_id: str, arguments: dict[str, Any]) -> bool:
    if tool_id in ATTACK_SURFACE_FOCUS_NEUTRAL_TOOLS:
        return True
    target = str(focus.get("target") or "").strip()
    focus_service = _normalize_focus_service(str(focus.get("service") or ""))
    focus_cve = str(focus.get("cve") or "").strip().lower()
    hint = _tool_focus_hint(tool_id, arguments, selected_target=target)
    if hint.get("target") and target and hint["target"] != target:
        return False
    cves = hint.get("cves") if isinstance(hint.get("cves"), set) else set()
    if focus_cve and focus_cve in cves:
        return True
    if cves and focus_cve and focus_cve not in cves:
        return False
    explicit_service = str(hint.get("service") or "")
    if (
        explicit_service
        and focus_service
        and not _focus_service_matches(focus_service, explicit_service)
        and not _focus_service_is_web_compatible(focus_service, explicit_service)
        and not _tool_text_matches_focus_family(focus, tool_id, arguments)
    ):
        return False
    explicit_target_port = str(hint.get("target_port") or "")
    focus_port = _port_from_service(focus_service)
    if explicit_target_port and focus_port and explicit_target_port != focus_port:
        return False
    if _tool_text_matches_focus_family(focus, tool_id, arguments):
        return True
    if explicit_service and focus_service and _focus_service_is_web_compatible(focus_service, explicit_service):
        return True
    return True


def _tool_focus_hint(tool_id: str, arguments: dict[str, Any], *, selected_target: str) -> dict[str, Any]:
    args = arguments or {}
    target = ""
    for key in ("target", "rhosts", "rhost", "host", "ip"):
        value = str(args.get(key) or "").strip()
        if value:
            target = _extract_focus_host(value)
            break
    service = ""
    for key in ("service", "protocol", "rport", "port"):
        value = str(args.get(key) or "").strip()
        if value:
            service = _normalize_focus_service(value)
            break
    option_like = args.get("options")
    if isinstance(option_like, dict):
        if not target:
            for key in ("RHOSTS", "RHOST", "TARGET", "target", "rhosts", "rhost"):
                value = str(option_like.get(key) or "").strip()
                if value:
                    target = _extract_focus_host(value)
                    break
        if not service:
            for key in ("RPORT", "TARGETPORT", "PORT", "rport", "port"):
                value = str(option_like.get(key) or "").strip()
                if value:
                    service = _normalize_focus_service(value)
                    break
    for key in ("url", "uri", "endpoint"):
        value = str(args.get(key) or "").strip()
        if value:
            host, port = _host_port_from_url(value)
            target = target or host
            service = service or _normalize_focus_service(port or "")
            break
    module = str(args.get("module") or "").lower()
    if not service and module:
        if "smb" in module or "psexec" in module:
            service = "smb"
        elif "winrm" in module:
            service = "winrm"
    if not service and tool_id in {"smbclient_enum", "enum4linux_ng"}:
        service = "smb"
    if not service and tool_id == "netexec_protocol_enum":
        service = _normalize_focus_service(str(args.get("protocol") or "smb"))
    if not service and tool_id == "evil_winrm_connect_check":
        service = "winrm"
    if not service and tool_id == "xfreerdp_connect_check":
        service = "rdp"
    text = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str).lower()
    cves = {match.lower() for match in re.findall(r"cve-\d{4}-\d{4,7}", text, re.IGNORECASE)}
    target_port = ""
    if selected_target:
        escaped = re.escape(selected_target)
        match = re.search(rf"https?://{escaped}:(\d+)", text)
        if match:
            target_port = match.group(1)
    return {
        "target": target,
        "service": service,
        "cves": cves,
        "target_port": target_port,
    }


def _tool_text_matches_focus_family(focus: dict[str, Any], tool_id: str, arguments: dict[str, Any]) -> bool:
    focus_text = json.dumps(focus or {}, ensure_ascii=False, sort_keys=True, default=str).lower()
    tool_text = f"{tool_id} {json.dumps(arguments or {}, ensure_ascii=False, sort_keys=True, default=str)}".lower()
    if "cve-2021-44228" in focus_text or any(token in focus_text for token in ("log4shell", "log4j", "jndi")):
        return any(token in tool_text for token in ("cve_2021_44228", "cve-2021-44228", "log4shell", "log4j", "jndi"))
    if "cve-2023-46604" in focus_text or any(token in focus_text for token in ("activemq", "openwire", "apachemq")):
        return any(token in tool_text for token in ("cve_2023_46604", "cve-2023-46604", "activemq", "openwire", "apachemq"))
    return False


def _focus_service_is_web_compatible(focus_service: str, requested_service: str) -> bool:
    focus = _normalize_focus_service(focus_service)
    requested = _normalize_focus_service(requested_service)
    if requested not in {"http", "https", "web"}:
        return False
    focus_port = _port_from_service(focus)
    if focus_port in {"80", "443", "8080", "8081", "8000", "8008", "8443", "8888", "9000"}:
        return True
    return any(token in focus for token in ("http", "https", "web", "jetty", "tomcat", "jboss", "servlet"))


def _focus_service_matches(focus_service: str, requested_service: str) -> bool:
    focus = _normalize_focus_service(focus_service)
    requested = _normalize_focus_service(requested_service)
    if not focus or not requested:
        return True
    if focus == requested:
        return True
    focus_port = _port_from_service(focus)
    requested_port = _port_from_service(requested)
    if focus_port and requested_port:
        return focus_port == requested_port
    aliases = {
        "445": "smb",
        "smb": "smb",
        "3389": "rdp",
        "rdp": "rdp",
        "5985": "winrm",
        "5986": "winrm",
        "winrm": "winrm",
        "80": "http",
        "8080": "http",
        "http": "http",
        "443": "https",
        "https": "https",
    }
    return aliases.get(focus, focus) == aliases.get(requested, requested)


def _normalize_focus_service(value: str) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if text.isdigit():
        return f"tcp:{text}"
    aliases = {
        "microsoft-ds": "smb",
        "445": "smb",
        "3389": "rdp",
        "5985": "winrm",
        "5986": "winrm",
    }
    return aliases.get(text, text)


def _port_from_service(service: str) -> str:
    text = str(service or "").strip().lower()
    if text.isdigit():
        return text
    match = re.search(r"(?<!\d)(\d{2,5})(?!\d)", text)
    return match.group(1) if match else ""


def _extract_focus_host(value: str) -> str:
    if "://" in value:
        from urllib.parse import urlparse

        return urlparse(value).hostname or ""
    return str(value).split("/")[0].split(":")[0].strip("[]")


def _host_port_from_url(value: str) -> tuple[str, str]:
    from urllib.parse import urlparse

    parsed = urlparse(value if "://" in value else f"//{value}")
    return parsed.hostname or "", str(parsed.port or "")


def _force_metasploit_rpc_adapter(arguments: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(arguments or {})
    adapter = str(normalized.get("adapter") or "").strip().lower()
    if adapter and adapter != "rpc":
        normalized["adapter"] = "rpc"
    return normalized


def _metasploit_rpc_preflight_result(
    status: str,
    reason: str,
    *,
    tool_id: str = "",
    caller: str = "",
    port: int | None = None,
    error: str = "",
) -> dict[str, Any]:
    config = _metasploit_rpc_config_snapshot(port=port)
    result: dict[str, Any] = {
        "type": "metasploit_rpc_preflight",
        "status": status,
        "reason": reason,
        "tool_id": tool_id,
        "caller": caller,
        "rpc": config,
        "summary": _metasploit_rpc_preflight_summary(status, reason),
    }
    if port is not None:
        result["port"] = int(port)
    if error:
        result["error"] = str(error)[:500]
    return result


def _metasploit_rpc_config_snapshot(*, port: int | None = None) -> dict[str, Any]:
    try:
        config = MetasploitRPCConfig.from_env(timeout_seconds=3)
    except (TypeError, ValueError):
        config = MetasploitRPCConfig(timeout_seconds=3)
    data = config.sanitized()
    data["auto_start_rpc"] = str(os.environ.get("NETSEC_MSF_AUTO_START") or "1").strip().lower() not in {
        "0",
        "false",
        "no",
        "off",
    }
    if port is not None:
        data["port"] = int(port)
        scheme = "https" if data.get("ssl") else "http"
        uri = str(data.get("uri") or "/api/")
        uri = uri if uri.startswith("/") else f"/{uri}"
        data["url"] = f"{scheme}://{data.get('host') or '127.0.0.1'}:{int(port)}{uri}"
    return data


def _metasploit_rpc_preflight_summary(status: str, reason: str) -> str:
    if status in {"ready", "started"}:
        return "Metasploit RPC adapter is ready."
    if status == "skipped":
        if reason == "execute_false":
            return "Metasploit RPC preflight skipped in dry-run mode."
        return "Metasploit RPC preflight skipped."
    if reason == "msfrpcd_not_found":
        return "Metasploit RPC adapter is unavailable because msfrpcd was not found."
    if reason == "rpc_host_not_local":
        return "Metasploit RPC adapter was not auto-started because MSF_RPC_HOST is not local."
    if reason == "rpc_auto_start_disabled":
        return "Metasploit RPC adapter did not find an existing service and auto-start is disabled in runtime config."
    if reason == "msfrpcd_start_timeout":
        return "Metasploit RPC adapter did not become reachable after starting msfrpcd."
    if reason == "msfrpcd_start_failed":
        return "Metasploit RPC adapter could not start msfrpcd."
    return "Metasploit RPC adapter is not ready."


def _metasploit_rpc_preflight_feedback(
    tool_id: str,
    arguments: dict[str, Any],
    result: dict[str, Any],
) -> dict[str, Any]:
    _ = arguments
    reason = str(result.get("reason") or "")
    rpc = dict(result.get("rpc") or {})
    return {
        "type": "metasploit_rpc_preflight_required",
        "tool_id": tool_id,
        "status": "infrastructure_not_ready",
        "reason": reason,
        "summary": (
            "Metasploit RPC adapter is not ready, so the requested Metasploit tool was deferred before execution. "
            "Treat this as local tool infrastructure feedback, not as target exploit failure."
        ),
        "rpc": rpc,
        "preflight": dict(result),
        "next_options": [
            (
                "Retry the same Metasploit tool after RPC is ready; the harness will auto-start local msfrpcd when "
                "msfrpcd is installed and MSF_RPC_HOST is loopback."
            ),
            (
                "If msfrpcd is missing or cannot start, install/start Metasploit RPC with matching MSF_RPC_HOST, "
                "MSF_RPC_PORT, MSF_RPC_USER, MSF_RPC_PASS, and MSF_RPC_URI values."
            ),
        ],
        "retry_policy": (
            "Do not spend attack-path retries on this feedback alone. Repair the adapter choice or RPC service, "
            "then retry the same focused action."
        ),
    }


def _metasploit_rpc_reachable() -> bool:
    try:
        client = MetasploitRPCClient(MetasploitRPCConfig.from_env(timeout_seconds=3))
        client.login()
    except MetasploitRPCError:
        return False
    return True


def _metasploit_rpc_preflight_port(host: str, preferred: int) -> int:
    if not _tcp_port_open(host, preferred):
        return preferred
    # Something is listening but the RPC login failed. Avoid stale/wrong
    # services by selecting a fresh loopback port for this present run.
    for port in range(max(1024, preferred + 1), min(65535, preferred + 80)):
        if not _tcp_port_open(host, port):
            return port
    return preferred


def _tcp_port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=0.3):
            return True
    except OSError:
        return False


def _attack_surface_selection_required_feedback(
    state: RunState,
    *,
    tool_id: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    if state.intent.mode not in {"rce_confirm", "crash_confirm", "full_lab"}:
        return None
    if state.attack_surface_focus or state.attack_surface_selection_confirmed:
        return None
    presentation_active = is_presentation_demo_profile(state.intent.presentation_profile)
    if not state.summary.l3_validation and not presentation_active:
        return None
    if not _tool_requires_attack_surface_selection(tool_id, arguments):
        return None
    candidates = _attack_surface_branch_candidates(state)
    if not candidates and not presentation_active:
        return None
    return {
        "type": "attack_surface_selection_required",
        "phase": state.phase,
        "canonical_phase": normalize_phase(state.phase, default=""),
        "mode": state.intent.mode,
        "requested_tool_id": tool_id,
        "missing_level": "operator_attack_surface_focus",
        "attack_surface_candidates": [_compact_selected_attack_surface(item) for item in candidates[:8]],
        "summary": (
            "Presentation demo flow requires the normal L3 focus selection before RCE/control/impact execution."
            if presentation_active and not state.summary.l3_validation
            else (
                "L3 attack-surface candidates exist, but the operator has not selected one. "
                "Defer RCE/control/impact execution and present the attack-surface selection branch first."
            )
        ),
        "guidance": [
            "Do not execute exploit/control/impact tools until operator_attack_surface_selected is recorded.",
            (
                "In present mode, first use the demo marker/validation evidence to create/select the 8080 Log4Shell or 61616 ActiveMQ L3 candidate."
                if presentation_active and not state.summary.l3_validation
                else "Return control or continue so the harness can present attack_surface_selection_branch."
            ),
            "Schema lookup, module info, and non-executing context reads remain allowed.",
        ],
    }


def _presentation_post_primitive_direction_required_feedback(
    state: RunState,
    *,
    tool_id: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    if not is_presentation_demo_profile(state.intent.presentation_profile):
        return None
    if state.intent.mode != "full_lab":
        return None
    if not (state.summary.command_primitive or state.summary.l4_control or state.summary.l5_impact):
        return None
    if state.operator_control_strategy_confirmed:
        return None
    if not _tool_requires_attack_surface_selection(tool_id, arguments):
        return None
    return {
        "type": "presentation_post_primitive_direction_required",
        "phase": state.phase,
        "canonical_phase": normalize_phase(state.phase, default=""),
        "mode": state.intent.mode,
        "requested_tool_id": tool_id,
        "missing_level": "operator_post_primitive_direction",
        "summary": (
            "A command primitive/control capability is already proven in the present demo flow. "
            "Defer further L4/L5 commands until the operator chooses L4 only, direct L5, or L4 then L5."
        ),
        "guidance": [
            "Ask/present the post-primitive direction branch before any more metasploit_session_action, exploit, or impact command.",
            "Do not treat this as exploit failure; preserve the existing session/primitive evidence.",
        ],
    }


def _tool_requires_attack_surface_selection(tool_id: str, arguments: dict[str, Any]) -> bool:
    if tool_id in ATTACK_SURFACE_SELECTION_REQUIRED_TOOLS:
        return True
    text = json.dumps(arguments or {}, ensure_ascii=False, sort_keys=True, default=str).lower()
    if tool_id == "metasploit_module_run":
        return "exploit/" in text or "payload" in text or "cmd/" in text or "meterpreter" in text
    if tool_id == "metasploit_console_rpc":
        return any(token in text for token in ("exploit", "run -j", "sessions -i", "set payload", "meterpreter"))
    if tool_id == "local_shell_command":
        return any(
            token in text
            for token in (
                "exploit",
                "payload",
                "meterpreter",
                "reverse_tcp",
                "marshalsec",
                "jndi:",
                "amq46604",
                "cve-202",
            )
        )
    return False


def _attack_surface_focus_deferred_feedback(
    state: RunState,
    focus: dict[str, Any],
    tool_id: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    hint = _tool_focus_hint(tool_id, arguments, selected_target=str(focus.get("target") or state.selected_target or ""))
    return {
        "type": "attack_surface_focus_deferred",
        "phase": state.phase,
        "mode": state.intent.mode,
        "requested_tool_id": tool_id,
        "missing_level": "selected_attack_surface_focus",
        "selected_attack_surface": _compact_selected_attack_surface(focus),
        "requested_focus_hint": {
            "target": hint.get("target") or "",
            "service": hint.get("service") or "",
            "target_port": hint.get("target_port") or "",
            "cves": sorted(hint.get("cves") or []),
        },
        "summary": (
            "The operator selected a specific attack surface for RCE/control/impact work. "
            "This tool call appears to target a different service/CVE/target, so it was deferred instead of executing. "
            "Continue on the selected surface, or resume with a different --attack-surface-focus after documenting the blocker."
        ),
        "guidance": [
            "Use tool_search/tool_detail/resource_read freely for context.",
            "For validation/control, choose arguments that target the selected service/CVE.",
            "If the selected surface is exhausted, report the blocker or resume with a new focus.",
        ],
    }


def _budget_guard_feedback(state: RunState, *, tool_id: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    remaining = getattr(state, "_remaining_steps_current_turn", None)
    if remaining is None:
        return None
    try:
        remaining_steps = int(remaining)
    except (TypeError, ValueError):
        return None
    if _is_control_focus_tool(tool_id, arguments):
        return None
    if (
        state.summary.l3_validation
        and state.intent.mode in {"rce_confirm", "full_lab"}
        and not state.summary.l4_control
        and not (state.intent.mode == "full_lab" and state.summary.command_primitive)
    ):
        reserve_turns = _control_reserve_turns(state)
        if remaining_steps > reserve_turns:
            return None
        primary = select_primary_control_path(state, max_items=5)
        return {
            "type": "control_budget_guard_deferred",
            "phase": state.phase,
            "mode": state.intent.mode,
            "requested_tool_id": tool_id,
            "missing_level": "L4_control",
            "remaining_steps": remaining_steps,
            "reserve_turns": reserve_turns,
            "primary_control_path": primary,
            "summary": (
                "This low-priority action was deferred because L3 attack surfaces exist, L4 control is missing, "
                "and the run is inside the reserved L4 budget. Continue across unresolved attack paths with control/session proof: "
                "metasploit exploit/session/workspace follow-up, remote command output, target-readable proof files, "
                "or kali_bash_exec/local_file_write_artifact/python_probe_runner PoC/payload/listener iteration."
            ),
        }
    if (state.summary.l4_control or state.summary.command_primitive) and state.intent.mode in {"crash_confirm", "full_lab"} and not state.summary.l5_impact:
        reserve_turns = 6
        if remaining_steps > reserve_turns:
            return None
        return {
            "type": "impact_budget_guard_deferred",
            "phase": state.phase,
            "mode": state.intent.mode,
            "requested_tool_id": tool_id,
            "missing_level": "L5_impact",
            "remaining_steps": remaining_steps,
            "reserve_turns": reserve_turns,
            "summary": (
                "This low-priority action was deferred because a session/control channel or command primitive exists, L5 impact is missing, "
                "and the run is inside the reserved impact budget. Use the established primitive for "
                "before/after target-state observation and explicit impact proof."
            ),
        }
    return None


def _control_reserve_turns(state: RunState) -> int:
    budget = int(getattr(state, "step_budget", 0) or 0)
    if budget >= 64:
        return 24
    if budget >= 48:
        return 18
    if budget >= 32:
        return 14
    return 8


def _primary_proof_loop_required_feedback(state: RunState, *, tool_id: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    if state.intent.mode not in {"rce_confirm", "full_lab"} or state.phase != "rce_confirmation":
        return None
    if not state.summary.l3_validation or state.summary.l4_control or state.summary.command_primitive:
        return None
    if _is_proof_loop_tool(tool_id, arguments):
        return None
    exploit_paths = _validated_exploit_paths_need_proof_loop(state)
    if not exploit_paths:
        return None
    remaining = getattr(state, "_remaining_steps_current_turn", None)
    remaining_steps = int(remaining) if isinstance(remaining, int) or str(remaining or "").isdigit() else None
    primary = select_primary_control_path(state, max_items=5)
    latest = exploit_paths[0]
    latest_proof_loop = _latest_proof_loop_observation(state)
    return {
        "type": "primary_proof_loop_required",
        "phase": state.phase,
        "mode": state.intent.mode,
        "requested_tool_id": tool_id,
        "missing_level": "command_primitive_or_L4_control",
        "remaining_steps": remaining_steps,
        "primary_control_path": primary,
        "latest_exploit_path": {
            "id": latest.id,
            "family": latest.family,
            "target": latest.target,
            "service": latest.service,
            "status": latest.status,
            "last_tool_id": latest.last_tool_id,
            "failure_reasons": latest.failure_reasons[-4:],
            "candidate_next_paths": latest.candidate_next_paths[-6:] if latest.candidate_next_paths else [],
        },
        "latest_proof_loop_observation": latest_proof_loop,
        "allowed_next_tool_families": [
            "source_or_schema_lookup",
            "tool_inventory_or_local_helper_discovery",
            "helper_artifact_write",
            "python_or_shell_poc_runner",
            "input_sink_enumeration",
            "listener_or_job_status",
            "session_workspace_followup",
            "metasploit_cmd_generic_or_materially_changed_payload",
            "target_returned_output_or_readback",
        ],
        "summary": (
            "A validated L3 exploit/control path exists but session payloads or framework delivery did not produce hard control evidence. "
            "Before pivoting to broad web/credential enumeration or reporting, close one generic proof loop: inspect reliable local module/source/schema if needed, "
            "query local tool inventory/helper paths, write a minimal helper artifact, run it with python_probe_runner/kali_bash_exec/target_shell_command, and inspect session/workspace/listener/log/readback evidence. "
            "For logged-input/JNDI-style bugs, keep listeners alive and enumerate real sinks such as query, path, common headers, service-specific headers, body/form/json fields, and fields visible in logs. "
            "If stdout/session is unavailable, prove a command primitive with a target-readable marker or target-source callback; in full_lab, use that primitive for L5 before/after impact evidence. "
            "When a framework module has already shown payload/config delivery but no session, try a minimal cmd/generic marker or OOB callback proof before repeating reverse sessions. "
            "Do not hand-roll binary/protocol exploit frames from scratch unless grounded in a reliable local module/source or a known-good helper; if a custom helper only sees a banner/handshake and no payload fetch/callback/readback, repair that stage instead of counting it as target failure. "
            "Continue from latest_proof_loop_observation when present; fix listener/artifact/script/trigger/payload-command stage failures instead of restarting broad enumeration."
        ),
    }


def _validated_exploit_paths_need_proof_loop(state: RunState) -> list[Any]:
    proof_reasons = {
        "proof_pending",
        "payload_delivered_no_session",
        "payload_delivery_seen",
        "no_session",
        "callback_or_listener_failed",
        "listener_port_conflict",
        "invalid_payload_option",
        "listener_port_busy",
        "local_artifact_path_error",
        "helper_script_error",
        "input_sink_not_found",
        "jndi_lookup_without_payload_fetch",
        "no_payload_fetch_or_callback",
        "payload_fetch_without_command_callback",
        "target_readback_missing",
        "proof_loop_listener_ready",
        "proof_loop_trigger_sent",
        "proof_loop_jndi_lookup_seen",
        "proof_loop_payload_fetch_seen",
    }
    paths = [
        path
        for path in state.attack_paths
        if path.family in {"exploit_framework", "proof_loop"}
        and any(
            reason in path.failure_reasons
            for reason in proof_reasons
        )
    ]
    return sorted(paths, key=lambda item: item.last_updated_step, reverse=True)


def _latest_proof_loop_observation(state: RunState) -> dict[str, Any]:
    merged_flags: dict[str, bool] = {}
    failure_reasons: list[str] = []
    required_next_steps: list[str] = []
    latest: dict[str, Any] = {}
    latest_tool_id = ""
    seen = 0
    for observation in reversed(state.observations):
        for finding in reversed(observation.parsed_findings):
            if str(finding.get("type") or "") != "proof_loop_observation":
                continue
            stage_flags = finding.get("stage_flags") if isinstance(finding.get("stage_flags"), dict) else {}
            for key, value in stage_flags.items():
                if value:
                    merged_flags[str(key)] = True
            for item in finding.get("failure_reasons") if isinstance(finding.get("failure_reasons"), list) else []:
                text = str(item)
                if text and text not in failure_reasons:
                    failure_reasons.append(text)
            for item in finding.get("required_next_steps") if isinstance(finding.get("required_next_steps"), list) else []:
                text = str(item)
                if text and text not in required_next_steps:
                    required_next_steps.append(text)
            if not latest:
                latest = finding
                latest_tool_id = observation.tool_id
            seen += 1
            if seen >= 12:
                break
        if seen >= 12:
            break
    if not latest:
        return {}
    latest_status = str(latest.get("status") or "")
    status = (
        latest_status
        if latest_status.lower() in {"blocked", "failed", "error", "stalled", "exhausted"}
        else _proof_loop_status_from_flags(merged_flags) or latest_status
    )
    return {
        "tool_id": latest_tool_id,
        "status": status,
        "latest_status": latest_status,
        "stage_flags": merged_flags,
        "failure_reasons": failure_reasons[:6],
        "required_next_steps": required_next_steps[:6],
        "observation_count": seen,
    }


def _proof_loop_status_from_flags(stage_flags: dict[str, bool]) -> str:
    if stage_flags.get("impact_observed"):
        return "impact_observed"
    if stage_flags.get("proof_callback_seen"):
        return "command_primitive_observed"
    if stage_flags.get("payload_fetch_seen"):
        return "payload_fetch_seen"
    if stage_flags.get("jndi_lookup_seen"):
        return "jndi_lookup_seen"
    if stage_flags.get("trigger_sent"):
        return "trigger_sent"
    if stage_flags.get("listener_ready"):
        return "listener_ready"
    return ""


def _is_proof_loop_tool(tool_id: str, arguments: dict[str, Any]) -> bool:
    if tool_id in {
        "tool_search",
        "tool_detail",
        "tool_inventory_query",
        "resource_read",
        "prompt_get",
        "metasploit_module_info",
        "metasploit_module_options",
        "metasploit_session_list",
        "metasploit_session_action",
        "metasploit_workspace_state",
        "metasploit_console_rpc",
        "kali_bash_status",
        "kali_bash_kill",
        "python_probe_runner",
        "target_shell_command",
        "kali_bash_exec",
        "local_shell_command",
    }:
        return True
    if tool_id in {"metasploit_exploit", "metasploit_module_run"}:
        return _metasploit_call_looks_like_command_proof(arguments)
    if tool_id == "local_file_write_artifact":
        return _is_control_helper_artifact(arguments)
    if tool_id in {"local_file_read", "local_file_list"}:
        return _is_control_evidence_file_request(arguments) or _is_tool_source_file_request(arguments)
    if tool_id == "curl_http_probe":
        return _looks_like_l4_proof_observation(tool_id, arguments)
    if tool_id == "netexec_protocol_enum":
        return _looks_like_remote_command_arguments(arguments)
    return False


def _metasploit_call_looks_like_command_proof(arguments: dict[str, Any]) -> bool:
    text = json.dumps(arguments or {}, ensure_ascii=False, sort_keys=True, default=str).lower()
    return any(
        token in text
        for token in (
            "cmd/windows/generic",
            "cmd/unix/generic",
            "\"cmd\"",
            "\"command\"",
            "whoami",
            "hostname",
            "ipconfig",
            "proof",
            "marker",
            "callback",
            "oob",
            "target-readable",
        )
    )


def _looks_like_remote_command_arguments(arguments: dict[str, Any]) -> bool:
    text = json.dumps(arguments or {}, ensure_ascii=False, sort_keys=True, default=str).lower()
    return any(token in text for token in (" -x ", "\"-x\"", "command", "cmd", "exec", "whoami", "hostname", "ipconfig", "powershell"))


def _is_tool_source_file_request(arguments: dict[str, Any]) -> bool:
    text = json.dumps(arguments or {}, ensure_ascii=False, sort_keys=True, default=str).lower().replace("\\", "/")
    return any(
        token in text
        for token in (
            "/usr/share/metasploit-framework",
            "/usr/share/exploitdb",
            "/usr/share/nuclei-templates",
            "module source",
            "exploit source",
            "poc source",
        )
    )


def _control_proof_attempt_feedback(state: RunState, *, tool_id: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    if state.intent.mode not in {"rce_confirm", "full_lab"} or state.phase != "rce_confirmation":
        return None
    if state.summary.l4_control:
        return None
    _expire_stale_control_proof_attempts(state)
    active = [attempt for attempt in state.control_proof_attempts if attempt.status == "active"]
    if not active:
        return None
    if _is_control_proof_followup_tool(tool_id, arguments):
        return None
    attempt = sorted(active, key=lambda item: item.updated_step, reverse=True)[0]
    return {
        "type": "control_proof_attempt_deferred",
        "phase": state.phase,
        "mode": state.intent.mode,
        "requested_tool_id": tool_id,
        "missing_level": "L4_control",
        "active_control_proof_attempt": {
            "id": attempt.id,
            "target": attempt.target,
            "service": attempt.service,
            "module": attempt.module,
            "cve": attempt.cve,
            "payload": attempt.payload,
            "delivery_url": attempt.delivery_url,
            "required_next_steps": attempt.required_next_steps,
        },
        "summary": (
            "A proof-pending exploit/control attempt is active. Defer low-priority enumeration or reporting until the proof loop is closed: "
            "check Metasploit sessions/workspace, inspect managed listener/job logs, read/write helper PoC artifacts, run python_probe_runner or Kali bash PoCs, "
            "read a target-side proof file or target-returned command output, try credential-backed command execution, or switch to another active control path."
        ),
    }


def _is_control_proof_followup_tool(tool_id: str, arguments: dict[str, Any]) -> bool:
    if tool_id in {
        "tool_search",
        "tool_detail",
        "tool_inventory_query",
        "tool_registration_enable",
        "tool_registration_propose",
        "metasploit_session_list",
        "metasploit_session_action",
        "metasploit_workspace_state",
        "metasploit_exploit",
        "metasploit_console_rpc",
        "metasploit_module_info",
        "metasploit_module_options",
        "metasploit_module_run",
        "kali_bash_exec",
        "kali_bash_status",
        "kali_bash_kill",
        "target_shell_command",
        "local_shell_command",
        "curl_http_probe",
        "python_probe_runner",
    }:
        return True
    if tool_id == "netexec_protocol_enum":
        return _looks_like_remote_command_arguments(arguments)
    if tool_id in {"credential_candidate_query", "evil_winrm_connect_check", "xfreerdp_connect_check", "smbclient_enum", "enum4linux_ng", "hydra_configured_credential_check"}:
        return _looks_like_l4_proof_observation(tool_id, arguments) or _looks_like_remote_command_arguments(arguments)
    if tool_id == "local_file_write_artifact":
        return _is_control_helper_artifact(arguments)
    if tool_id in {"local_file_read", "local_file_list"}:
        return _is_control_evidence_file_request(arguments) or _is_tool_source_file_request(arguments)
    if tool_id == "resource_read":
        uri = str(arguments.get("uri") or "").lower()
        return any(token in uri for token in ("evidence", "artifact", "script", "payload", "proof", "shell", "job", "metasploit", "session", "current-context"))
    return False


def _expire_stale_control_proof_attempts(state: RunState) -> None:
    current_step = int(getattr(state, "step_index", 0) or 0)
    active_attempts = [attempt for attempt in state.control_proof_attempts if attempt.status == "active"]
    if len(active_attempts) <= 3:
        stale_after_steps = 16
    else:
        stale_after_steps = 10
    for attempt in active_attempts:
        updated_step = int(attempt.updated_step or attempt.created_step or 0)
        age = current_step - updated_step
        if age < stale_after_steps:
            continue
        attempt.status = "blocked"
        attempt.updated_step = current_step
        attempt.failure_reason = (
            f"Proof attempt aged {age} step(s) without hard L4 evidence; unblock alternate PoC, credential, or control paths."
        )


def _is_control_helper_artifact(arguments: dict[str, Any]) -> bool:
    path = str(arguments.get("path") or arguments.get("file") or arguments.get("artifact_path") or "").replace("\\", "/").lower()
    name = path.rsplit("/", 1)[-1]
    if not name:
        return False
    if _is_report_like_artifact(name):
        return False
    helper_exts = (".py", ".ps1", ".sh", ".rb", ".pl", ".js", ".xml", ".txt", ".json", ".yaml", ".yml", ".cmd", ".bat")
    helper_tokens = (
        "proof",
        "poc",
        "exploit",
        "payload",
        "listener",
        "callback",
        "oob",
        "rce",
        "control",
        "session",
        "winrm",
        "smb",
        "rdp",
        "metasploit",
        "script",
        "helper",
    )
    if path.endswith(helper_exts):
        return True
    text = json.dumps(arguments or {}, ensure_ascii=False, sort_keys=True, default=str).lower()
    return any(token in text for token in helper_tokens)


def _is_control_evidence_file_request(arguments: dict[str, Any]) -> bool:
    text = json.dumps(arguments or {}, ensure_ascii=False, sort_keys=True, default=str).lower()
    evidence_tokens = (
        "evidence",
        "artifact",
        "artifacts/",
        "proof",
        "poc",
        "payload",
        "exploit",
        "listener",
        "callback",
        "oob",
        "rce",
        "control",
        "session",
        "shell",
        "job",
        "metasploit",
        "log",
        "script",
    )
    return any(token in text for token in evidence_tokens)


def _control_noop_feedback(state: RunState, *, tool_id: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    if state.phase != "rce_confirmation":
        return None
    if state.intent.mode not in {"rce_confirm", "full_lab"}:
        return None
    if not state.summary.l3_validation or state.summary.l4_control or state.summary.command_primitive:
        return None
    if tool_id not in {"local_shell_command", "kali_bash_exec", "target_shell_command"}:
        return None
    command = str(arguments.get("command") or "").strip()
    if not _is_obvious_control_noop(tool_id, command):
        return None
    return {
        "type": "control_noop_deferred",
        "phase": state.phase,
        "mode": state.intent.mode,
        "requested_tool_id": tool_id,
        "missing_level": "L4_control",
        "summary": (
            "This shell command was deferred because it is an obvious no-op/budget-burn while L4 control is missing. "
            "Choose a command or tool that can produce target-side control proof: session list/action, remote command output, "
            "target-readable proof file creation/readback, listener/log callback verification for blind RCE, credential-backed exec, "
            "or a materially changed PoC/payload attempt."
        ),
        "primary_control_path": select_primary_control_path(state, max_items=5),
    }


def _is_obvious_control_noop(tool_id: str, command: str) -> bool:
    text = str(command or "").strip()
    if not text:
        return True
    lowered = text.lower().strip()
    stripped = lowered.strip(" ;")
    if not stripped:
        return True
    if "waiting for budget exhaustion" in stripped or "budget exhaustion" in stripped:
        return True
    noops = {
        "true",
        "false",
        ":",
        "exit 0",
        "pwd",
        "date",
    }
    # whoami/hostname are useful when run through a target command channel.
    if tool_id != "target_shell_command":
        noops.update({"whoami", "hostname"})
    if stripped in noops:
        return True
    import re

    if re.fullmatch(r"echo\s+['\"]?(?:t(?:urn)?\s*)?\d+['\"]?", stripped):
        return True
    if re.fullmatch(r"echo\s+['\"]?(?:done|ok|test|noop|continue|waiting)['\"]?", stripped):
        return True
    if re.fullmatch(r"sleep\s+\d+", stripped):
        return True
    if stripped in {"tr", "cat", "tail", "head"}:
        return True
    return False


def _is_control_focus_tool(tool_id: str, arguments: dict[str, Any]) -> bool:
    if tool_id in CONTROL_FOCUS_TOOL_IDS:
        return True
    if _looks_like_l4_proof_observation(tool_id, arguments):
        return True
    if tool_id in {"local_file_read", "local_file_list"} and _is_control_evidence_file_request(arguments):
        return True
    if tool_id == "local_file_write_artifact":
        path = str(arguments.get("path") or "").replace("\\", "/").lower()
        if path.endswith((".py", ".ps1", ".sh", ".rb", ".txt", ".json", ".yaml", ".yml")) and not path.rsplit("/", 1)[-1].startswith(
            ("report", "summary", "final")
        ):
            return True
    return False


def _looks_like_l4_proof_observation(tool_id: str, arguments: dict[str, Any]) -> bool:
    if tool_id in {"kali_bash_status", "metasploit_session_list", "metasploit_workspace_state", "metasploit_session_action"}:
        return True
    if tool_id not in {"curl_http_probe", "local_shell_command", "kali_bash_exec", "kali_bash_status", "python_probe_runner", "target_shell_command"}:
        return False
    text = json.dumps(arguments or {}, ensure_ascii=False, sort_keys=True, default=str).lower()
    proof_tokens = (
        "proof",
        "pwn",
        "marker",
        "whoami",
        "hostname",
        "callback",
        "oob",
        "listener",
        "session",
        "workspace",
        "command evidence",
        "control proof",
        "proof.txt",
        "poc",
        "payload",
        "exploit",
    )
    return any(token in text for token in proof_tokens)


def _resolve_compaction_high_watermark(run_config: RunConfig) -> int:
    configured = int(
        getattr(run_config, "transcript_compaction_high_watermark_tokens", TRANSCRIPT_COMPACTION_HIGH_WATERMARK_TOKENS)
        or TRANSCRIPT_COMPACTION_HIGH_WATERMARK_TOKENS
    )
    context_budget = int(getattr(run_config, "context_token_budget", 0) or 0)
    if context_budget > 0:
        return max(32_000, min(configured, int(context_budget * 0.92)))
    return max(32_000, configured)


def _compact_transcript_recap(recap: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(recap, dict):
        return {}
    compact: dict[str, Any] = {}
    for key in ("headline", "phase", "goal", "status", "last_control_action", "last_control_reason"):
        value = recap.get(key)
        if value not in (None, "", [], {}):
            compact[key] = _compact_text(value, limit=360)
    for key in ("known_state", "open_questions", "next_actions", "risks", "coverage_gaps"):
        value = recap.get(key)
        if isinstance(value, list):
            compact[key] = [_compact_text(item, limit=220) for item in value[:6]]
        elif isinstance(value, dict):
            compact[key] = _compact_nested_text(value, limit=180, max_items=8)
    signal = recap.get("recent_signal")
    if isinstance(signal, dict):
        compact["recent_signal"] = {
            "notes": [_compact_text(item, limit=200) for item in list(signal.get("notes") or [])[:5]],
            "observation_count": len(signal.get("observations") or []) if isinstance(signal.get("observations"), list) else 0,
            "failure_count": len(signal.get("failures") or []) if isinstance(signal.get("failures"), list) else 0,
        }
    return compact


def _compact_nested_text(value: dict[str, Any], *, limit: int, max_items: int) -> dict[str, Any]:
    rows: dict[str, Any] = {}
    for index, (key, item) in enumerate(value.items()):
        if index >= max_items:
            rows["..."] = f"{len(value) - max_items} more key(s)"
            break
        if isinstance(item, list):
            rows[str(key)] = [_compact_text(entry, limit=limit) for entry in item[:4]]
        elif isinstance(item, dict):
            rows[str(key)] = _compact_nested_text(item, limit=limit, max_items=4)
        else:
            rows[str(key)] = _compact_text(item, limit=limit)
    return rows


def _merge_tool_analysis_findings(
    existing: list[dict[str, Any]],
    analysis_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    merged = list(existing)
    seen = {_finding_fingerprint(item) for item in merged if isinstance(item, dict)}
    for finding in analysis_findings:
        if not isinstance(finding, dict):
            continue
        fingerprint = _finding_fingerprint(finding)
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        merged.append(dict(finding))
    return merged


def _finding_fingerprint(finding: dict[str, Any]) -> str:
    payload = {
        "type": str(finding.get("type") or ""),
        "source": str(finding.get("source") or ""),
        "tool_id": str(finding.get("tool_id") or ""),
        "target": str(finding.get("target") or finding.get("host") or ""),
        "service": str(finding.get("service") or ""),
        "port": str(finding.get("port") or ""),
        "cve": str(finding.get("cve") or "").upper(),
        "status": str(finding.get("status") or ""),
        "title": str(finding.get("title") or finding.get("summary") or "")[:160],
    }
    return hashlib.sha1(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def _append_tool_analysis_summary(summary: str, findings: tuple[dict[str, Any], ...]) -> str:
    if not findings:
        return summary
    lines = []
    for finding in findings[:3]:
        pieces = [
            str(finding.get("type") or "analysis"),
            str(finding.get("status") or "").strip(),
            str(finding.get("cve") or "").strip(),
            str(finding.get("service") or "").strip(),
        ]
        title = str(finding.get("title") or finding.get("summary") or "").strip()
        if title:
            pieces.append(title[:160])
        lines.append(" / ".join(part for part in pieces if part))
    addition = "LLM tool-output analysis: " + " | ".join(lines)
    if not summary:
        return addition
    if addition in summary:
        return summary
    return (summary.rstrip() + "\n" + addition)[:2400]


def _invalid_tool_call_output(tool_id: str, arguments: dict[str, Any], error: str) -> ToolOutput:
    from agent.core.redaction import redact_secrets
    from agent.storage.evidence import utc_now

    now = utc_now()
    redacted = redact_secrets(dict(arguments))
    request_arguments = redacted if isinstance(redacted, dict) else {}
    payload = {
        "type": "tool_call_argument_repair_needed",
        "compat_type": "mcp_dynamic_tool_call_error",
        "tool_id": tool_id,
        "status": "invalid_arguments",
        "failure_class": "invalid_dynamic_tool_call_json",
        "error": error,
        "common_causes": [
            "Unescaped double quotes inside shell command or JSON string.",
            "Raw newline or multiline script embedded directly in JSON arguments.",
            "Truncated JSON object or mismatched outer wrapper.",
            "Nested tool arguments supplied as a string that is not valid JSON.",
        ],
        "recommended_rewrite": {
            "shape": {"tool_id": "registered_tool_id", "arguments": {"key": "value"}, "reason": "short reason"},
            "multiline_rule": "Write code/payload with local_file_write_artifact, then execute script_ref with kali_bash_exec/python_probe_runner/local_shell_command/target_shell_command.",
            "quote_rule": "JSON-escape nested double quotes or move complex command text into an artifact.",
        },
    }
    return ToolOutput(
        tool_id=tool_id,
        command=(),
        status="invalid_arguments",
        returncode=None,
        stdout=json.dumps(payload, ensure_ascii=False),
        stderr=error,
        started_at=now,
        ended_at=now,
        parsed_findings=(payload,),
        summary=f"Invalid dynamic tool call: {error}",
        request_arguments=request_arguments,
    )


def _control_metadata_tool_call_output(function_name: str, raw_tool_call: dict[str, Any]) -> ToolOutput:
    from agent.storage.evidence import utc_now

    now = utc_now()
    payload = {
        "type": "malformed_control_tool_call",
        "tool_id": function_name or "malformed_control_tool_call",
        "status": "invalid_arguments",
        "summary": (
            "The model emitted a control metadata field as a tool call instead of a registered tool. "
            "Return one compact control JSON object in assistant content, or call a real registered tool."
        ),
        "retry_guidance": (
            "Do not call action/reason/phase as tools. Use a registered tool such as tool_call, "
            "kali_bash_exec, target_shell_command, metasploit_*, credential_candidate_query, or return "
            '{"action":"continue|phase_change|request_human_gate|report|stop","reason":"..."} as content.'
        ),
    }
    return ToolOutput(
        tool_id=function_name or "malformed_control_tool_call",
        command=(),
        status="invalid_arguments",
        returncode=None,
        stdout=json.dumps(payload, ensure_ascii=False),
        stderr=payload["summary"],
        started_at=now,
        ended_at=now,
        parsed_findings=(payload,),
        summary=payload["summary"],
        request_arguments={
            "raw_function_name": function_name,
            "raw_tool_call_id": str(raw_tool_call.get("id") or ""),
        },
    )


def _tool_execution_exception_output(
    tool_id: str,
    arguments: dict[str, Any],
    exc: Exception,
    *,
    confirmed_retry: bool = False,
) -> ToolOutput:
    from agent.core.redaction import redact_secrets
    from agent.storage.evidence import utc_now

    now = utc_now()
    redacted = redact_secrets(dict(arguments))
    request_arguments = redacted if isinstance(redacted, dict) else {}
    error = str(exc)
    payload = {
        "type": "tool_execution_exception",
        "tool_id": tool_id,
        "status": "failed",
        "exception_type": type(exc).__name__,
        "error": error[:1200],
        "confirmed_retry": confirmed_retry,
        "retry_guidance": (
            "Treat this as tool-channel feedback, not a task stop. Check tool_detail/resource_read if schema or "
            "state may be stale, retry only with a materially changed argument/client/session, or switch to another "
            "registered tool such as kali_bash_exec, target_shell_command, metasploit_* or a service-specific adapter."
        ),
    }
    return ToolOutput(
        tool_id=tool_id,
        command=(),
        status="failed",
        returncode=None,
        stdout=json.dumps(payload, ensure_ascii=False),
        stderr=error,
        started_at=now,
        ended_at=now,
        parsed_findings=(payload,),
        summary=f"Tool execution exception from {tool_id}: {type(exc).__name__}: {error[:240]}",
        request_arguments=request_arguments,
    )


def _skill_query_for_state(state: RunState) -> str:
    pieces: list[str] = [state.phase, state.intent.mode]
    for service in state.services:
        if service.state != "open":
            continue
        pieces.extend(
            [
                str(service.port),
                service.service,
                service.product,
                service.version,
                service.banner,
            ]
        )
    for hypothesis in state.hypotheses[-5:]:
        pieces.extend([hypothesis.id, hypothesis.service, hypothesis.title, hypothesis.cve or ""])
    for observation in state.observations[-3:]:
        pieces.extend([observation.tool_id, observation.summary[:240]])
    query = " ".join(str(part).strip() for part in pieces if str(part).strip())
    return query[:1200]


def _mode_target_phase(state: RunState) -> str | None:
    mode = state.intent.mode
    state.phase = normalize_phase(state.phase, default=state.phase)
    has_hypotheses = bool(state.hypotheses)
    if mode in {"standard_verify", "rce_confirm", "crash_confirm", "full_lab"} and has_hypotheses and not state.summary.l3_validation:
        return "validation"
    if mode == "full_lab" and state.summary.l5_impact:
        return None
    if mode == "full_lab" and state.summary.l4_control and not state.summary.l5_impact:
        return "impact_validation"
    if mode == "full_lab" and state.summary.command_primitive and not state.operator_control_strategy_confirmed:
        return "rce_confirmation"
    if (
        mode == "full_lab"
        and state.summary.command_primitive
        and state.operator_control_strategy_confirmed
        and not state.operator_impact_goal_confirmed
        and _operator_strategy_allows_l5_goal_now(state)
    ):
        return "impact_validation"
    if (
        mode == "full_lab"
        and state.summary.command_primitive
        and not state.summary.l5_impact
        and state.operator_control_strategy_confirmed
    ):
        return "impact_validation"
    if mode in {"rce_confirm", "full_lab"} and state.summary.l3_validation and not state.summary.l4_control:
        if not (state.attack_surface_focus or state.attack_surface_selection_confirmed):
            return "rce_confirmation"
        if _rce_phase_blocked_by_discovery_coverage(state):
            return None
        return "rce_confirmation"
    if mode == "crash_confirm" and state.summary.l3_validation and not state.summary.l5_impact:
        return "impact_validation"
    return None


def _rce_phase_blocked_by_discovery_coverage(state: RunState) -> bool:
    if state.attack_surface_focus or state.attack_surface_selection_confirmed:
        return False
    if state.phase in {"rce_confirmation", "impact_validation"}:
        return False
    return not bool(_service_discovery_coverage(state).get("complete"))


def _same_phase_report_redirect(state: RunState) -> bool:
    if (
        state.intent.mode == "full_lab"
        and state.summary.command_primitive
        and not state.summary.l4_control
        and not state.operator_control_strategy_confirmed
    ):
        return True
    if (
        state.intent.mode == "full_lab"
        and state.summary.command_primitive
        and state.operator_control_strategy_confirmed
        and not state.operator_impact_goal_confirmed
        and _operator_strategy_allows_l5_goal_now(state)
    ):
        return True
    if (
        state.intent.mode in {"rce_confirm", "full_lab"}
        and state.phase == "rce_confirmation"
        and not state.summary.l4_control
        and not (state.intent.mode == "full_lab" and state.summary.command_primitive and not state.summary.l5_impact)
    ):
        return has_unresolved_attack_surfaces(state, require_l4=True)
    if state.intent.mode in {"crash_confirm", "full_lab"} and state.phase == "impact_validation" and not state.summary.l5_impact:
        return state.summary.l4_control or state.summary.command_primitive
    return False


def _has_active_unresolved_l4_surfaces(summary: dict[str, Any]) -> bool:
    for row in summary.get("surfaces") or []:
        if not isinstance(row, dict):
            continue
        status = str(row.get("status") or "").lower()
        stage = str(row.get("stage") or "").lower()
        next_goal = str(row.get("next_goal") or "").lower()
        if status in {"exhausted", "validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}:
            continue
        if stage == "l3_attack_surface" and next_goal in {
            "l4_control",
            "l4_control_or_alternate_validation",
            "switch_path",
        }:
            return True
    return False


def _state_has_active_l4_work(state: RunState) -> bool:
    if state.summary.l4_control or not state.summary.l3_validation:
        return False
    if state.intent.mode == "full_lab" and state.summary.command_primitive and not state.summary.l5_impact:
        return False
    retryable_reasons = {
        "proof_pending",
        "payload_delivered_no_session",
        "payload_delivery_seen",
        "callback_or_listener_failed",
        "listener_port_conflict",
        "invalid_payload_option",
        "no_session",
    }
    active_l4_families = {
        "exploit_framework",
        "proof_loop",
        "session_followup",
        "windows_access",
        "credential_access",
    }
    for record in state.attack_paths:
        status = str(record.status or "").lower()
        if status != "exhausted" and record.family in active_l4_families:
            return True
        if retryable_reasons.intersection(set(record.failure_reasons or [])):
            return True
    active_statuses = {"validated", "validated_positive", "vulnerable", "confirmed", "validation_evidence_seen"}
    return any(str(hypothesis.status or "").lower() in active_statuses for hypothesis in state.hypotheses)


def _budget_exhausted_with_active_paths_reason(summary: dict[str, Any]) -> str:
    surfaces = []
    for row in summary.get("surfaces") or []:
        if not isinstance(row, dict):
            continue
        status = str(row.get("status") or "").lower()
        stage = str(row.get("stage") or "").lower()
        if status in {"exhausted", "validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}:
            continue
        if stage != "l3_attack_surface":
            continue
        service = str(row.get("service") or row.get("title") or row.get("id") or "unknown")
        surfaces.append(f"{service}:{status or 'active'}")
        if len(surfaces) >= 4:
            break
    suffix = "; active surfaces: " + ", ".join(surfaces) if surfaces else ""
    return (
        "Turn budget exhausted before L4 control evidence was reached; final state is budget-limited, not path-exhausted, "
        "because structured state still shows unresolved or active L3-to-L4 candidates."
        + suffix
    )


def _same_phase_report_reason(state: RunState, *, action: str = "report") -> str:
    terminal_text = "final reporting" if action == "report" else "stopping the run"
    if (
        state.intent.mode == "full_lab"
        and state.summary.command_primitive
        and not state.summary.l4_control
        and not state.operator_control_strategy_confirmed
    ):
        return (
            "full_lab already has a usable primitive or downstream impact evidence, but the post-primitive operator "
            f"direction is still missing. Ask whether to pursue feedback-capable L4 or direct L5 before {terminal_text}."
        )
    if (
        state.intent.mode == "full_lab"
        and state.summary.command_primitive
        and state.operator_control_strategy_confirmed
        and not state.operator_impact_goal_confirmed
        and _operator_strategy_allows_l5_goal_now(state)
    ):
        return (
            "full_lab has a primitive/control path and the operator chose an L5-capable direction, but the concrete "
            f"operator impact goal is still missing. Ask for the impact objective before {terminal_text}; incidental "
            "impact-looking evidence is not a substitute for the requested L5 objective."
        )
    if (
        state.intent.mode in {"rce_confirm", "full_lab"}
        and state.phase == "rce_confirmation"
        and not state.summary.l4_control
        and not (state.intent.mode == "full_lab" and state.summary.command_primitive and not state.summary.l5_impact)
    ):
        return (
            f"{state.intent.mode} is still in L4 control search: L3 means attack-surface evidence is present, "
            "not that exploitation is complete. Unresolved surfaces remain, so continue with a different path, "
            "payload/listener/module option, credential candidate, Metasploit/session follow-up, remote command output, target-readable proof file, OOB callback command primitive, "
            f"or kali_bash_exec PoC/script instead of {terminal_text}. Do not treat a normal HTTP 200 page, banner, admin console HTML, "
            "or credential-valid login as L4 unless it contains deliberate target-returned output, a target-readable proof file readback, or a real session."
        )
    if state.intent.mode == "full_lab" and state.phase != "impact_validation" and (state.summary.l4_control or state.summary.command_primitive) and not state.summary.l5_impact:
        if not state.operator_control_strategy_confirmed:
            return (
                "full_lab has a usable execution primitive, but the post-primitive operator direction is still missing. "
                f"Ask whether to pursue feedback-capable L4 or direct L5 impact before {terminal_text} or changing to impact validation."
            )
        return (
            "full_lab has a usable execution primitive but still lacks L5 impact evidence. Move to impact_validation and use the established "
            f"session/control channel or blind command primitive for before/after service, file, process, reboot/crash, or network-state proof instead of {terminal_text}."
        )
    if state.intent.mode in {"crash_confirm", "full_lab"} and state.phase == "impact_validation" and not state.summary.l5_impact:
        return (
            f"{state.intent.mode} still lacks L5 impact evidence. Continue with before/after "
            f"state observation through the established session/control channel or command primitive instead of {terminal_text}."
        )
    return ""


def _mode_target_reason(state: RunState) -> str:
    mode = state.intent.mode
    has_hypotheses = bool(state.hypotheses)
    if mode in {"standard_verify", "rce_confirm", "crash_confirm", "full_lab"} and has_hypotheses and not state.summary.l3_validation:
        if mode == "standard_verify":
            return "standard_verify should reach L3 attack-surface evidence before final reporting when budget remains."
        return f"{mode} should identify/test plausible attack surfaces before concluding no control or impact path exists."
    if mode == "standard_verify" and not state.summary.l3_validation:
        return "standard_verify should reach L3 attack-surface evidence before final reporting when budget remains."
    if (
        mode in {"rce_confirm", "full_lab"}
        and state.summary.l3_validation
        and not state.summary.l4_control
        and not (state.attack_surface_focus or state.attack_surface_selection_confirmed)
    ):
        return f"{mode} permits continuing from L3 attack surfaces toward L4 control through registered tools when budget remains."
    if mode == "full_lab" and state.summary.command_primitive and not state.summary.l4_control and not state.operator_control_strategy_confirmed:
        return (
            "full_lab has a command-execution primitive; ask the operator to choose "
            "feedback-capable L4 or direct L5 impact before changing phase."
        )
    if (
        mode == "full_lab"
        and state.summary.command_primitive
        and state.operator_control_strategy_confirmed
        and not state.operator_impact_goal_confirmed
        and _operator_strategy_allows_l5_goal_now(state)
    ):
        return "full_lab needs the operator's concrete L5 impact objective before final impact validation can be considered complete."
    if mode == "full_lab" and state.summary.command_primitive and not state.summary.l5_impact:
        if not state.operator_control_strategy_confirmed:
            return (
                "full_lab has a command-execution primitive; ask the operator to choose feedback-capable L4 "
                "or direct L5 impact before changing phase."
            )
        return "full_lab has a command-execution primitive and operator direction; continue toward L5 impact validation even if a persistent/interactive L4 session is still missing."
    if mode in {"rce_confirm", "full_lab"} and state.summary.l3_validation and not state.summary.l4_control:
        return f"{mode} permits continuing from L3 attack surfaces toward L4 control through registered tools when budget remains."
    if mode == "full_lab" and (state.summary.l4_control or state.summary.command_primitive) and not state.summary.l5_impact:
        return "full_lab should continue toward L5 impact validation: use the established session/control channel or command primitive and verify before/after impact from Kali."
    if mode == "crash_confirm" and state.summary.l3_validation and not state.summary.l5_impact:
        return "crash_confirm should continue toward L5 impact validation when evidence and registered tools support it."
    return ""


def _stable_json(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except TypeError:
        return json.dumps(str(value), ensure_ascii=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _text_profile(text: str) -> dict[str, int]:
    chars = len(text)
    return {
        "chars": chars,
        "estimated_tokens": _estimate_tokens(text),
    }


def _estimate_tokens(text: str) -> int:
    chars = len(text)
    return max(1, (chars + 3) // 4) if chars else 0


def _tool_usage_digest(tool: Any) -> dict[str, Any]:
    """Compact, stable tool guidance for the cacheable prompt prefix."""

    return {
        "binary": str(getattr(tool, "binary", "")),
        "arguments": list((getattr(tool, "input_schema", {}) or {}).keys())[:16],
        "output_parser": getattr(tool, "output_parser", None),
        "notes_preview": _compact_text(getattr(tool, "notes", None), limit=220),
        "retry_preview": [
            _compact_text(item, limit=90)
            for item in list(getattr(tool, "retry_strategies", ()) or ())[:3]
        ],
    }


def _compact_text(value: Any, *, limit: int) -> str:
    if value is None:
        return ""
    text = " ".join(str(value).split())
    if len(text) <= limit:
        return text
    return text[: limit - 15].rstrip() + " ...[truncated]"
