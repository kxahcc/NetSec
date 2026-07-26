from __future__ import annotations

import json
from typing import Any

from agent.core.context import build_runtime_context
from agent.core.models import Scope
from agent.core.run_state import RunState


def render_run_overview(state: RunState) -> str:
    open_services = [service for service in state.services if service.state == "open"]
    open_ports = ", ".join(f"{service.port}/{service.service}" for service in open_services) or "none"
    hypotheses = ", ".join(
        f"{hyp.id}{f'({hyp.cve})' if hyp.cve else ''}:{hyp.status}" for hyp in state.hypotheses
    ) or "none"
    gates = len(state.gates)
    lines = [
        f"Run: {state.run_id}",
        f"Mode: {state.intent.mode} | Planner: {state.intent.planner} | Phase: {state.phase}",
        f"Target: {state.selected_target or 'unselected'} | Confirmed: {state.target_selection_confirmed}",
        f"LLM turns total: {state.llm_turn_count} | Current budget: {state.step_budget or 'unbounded'} | Events: {state.step_index} | Tool execs: {state.tool_exec_count}",
        f"Open services: {open_ports}",
        f"Hypotheses: {hypotheses}",
        f"Human gates: {gates}",
        f"Last control: {state.last_control_action or 'none'}",
    ]
    if state.next_actions:
        lines.append("Next actions:")
        lines.extend(f"  - {action}" for action in state.next_actions[:5])
    if state.phase_memory:
        lines.append("Phase memory:")
        for phase, memory in list(state.phase_memory.items())[-3:]:
            lines.append(f"  [{phase}] {memory}")
    return "\n".join(lines) + "\n"


def render_run_dashboard(
    state: RunState,
    *,
    session_index: dict[str, Any] | None = None,
    checkpoint_count: int | None = None,
    snapshot_ok: bool | None = None,
    replay_summary: dict[str, Any] | None = None,
) -> str:
    flow = replay_summary.get("flow") if isinstance(replay_summary, dict) and isinstance(replay_summary.get("flow"), dict) else {}
    context_budget = replay_summary.get("context_budget") if isinstance(replay_summary, dict) and isinstance(replay_summary.get("context_budget"), dict) else {}
    latest_turn = replay_summary.get("latest_turn") if isinstance(replay_summary, dict) and isinstance(replay_summary.get("latest_turn"), dict) else None
    latest_checkpoint = replay_summary.get("latest_checkpoint") if isinstance(replay_summary, dict) and isinstance(replay_summary.get("latest_checkpoint"), dict) else None
    replay = replay_summary if isinstance(replay_summary, dict) else {}
    latest_context_snapshot = replay.get("context_snapshot", {}).get("latest") if isinstance(replay.get("context_snapshot"), dict) else None
    latest_gate = replay_summary.get("latest_human_gate") if isinstance(replay_summary, dict) and isinstance(replay_summary.get("latest_human_gate"), dict) else None
    latest_feedback = replay_summary.get("latest_tool_feedback") if isinstance(replay_summary, dict) and isinstance(replay_summary.get("latest_tool_feedback"), dict) else None
    lines = [
        "NetSec Agent Run Status",
        "=" * 23,
        f"Run: {state.run_id}",
        f"Mode: {state.intent.mode}",
        f"Planner: {state.intent.planner}",
        f"Provider: {session_index.get('llm_provider') if session_index else 'unknown'}",
        f"Model: {session_index.get('llm_model') if session_index else 'unknown'}",
        f"Endpoint: {(session_index.get('llm_base_url') if session_index else '')}{(session_index.get('llm_api_path') if session_index else '')}",
        f"Phase: {state.phase}",
        f"Target: {state.selected_target or 'unselected'}",
        f"Target confirmed: {state.target_selection_confirmed}",
        f"LLM turns total: {state.llm_turn_count}",
        f"Current run/resume budget: {state.step_budget or 'unbounded'}",
        f"Event index: {state.step_index}",
        f"Tool executions: {state.tool_exec_count}",
        f"Resume ready: {session_index.get('resume_ready', False) if session_index else False}",
        "",
        "Success levels:",
        f"  L1 discovery: {state.summary.l1_discovery}",
        f"  L2 hypothesis: {state.summary.l2_hypothesis}",
        f"  L3 attack surface: {state.summary.l3_validation}",
        f"  command primitive: {state.summary.command_primitive}",
        f"  L4 control: {state.summary.l4_control}",
        f"  L5 impact: {state.summary.l5_impact}",
        "",
        "Services:",
    ]
    open_services = [service for service in state.services if service.state == "open"]
    if not open_services:
        lines.append("  none")
    for service in open_services:
        product = " ".join(part for part in (service.product, service.version) if part).strip()
        lines.append(f"  - {service.host}:{service.port}/{service.protocol} {service.service} {product}".rstrip())

    lines.append("")
    lines.append("Hypotheses:")
    if not state.hypotheses:
        lines.append("  none")
    for hypothesis in state.hypotheses:
        cve = f" ({hypothesis.cve})" if hypothesis.cve else ""
        lines.append(f"  - {hypothesis.id}{cve}: {hypothesis.status} [{hypothesis.severity}]")

    lines.append("")
    lines.append("Session:")
    if session_index:
        lines.append(f"  turns: {session_index.get('turn_count', 0)}")
        lines.append(f"  checkpoints: {checkpoint_count if checkpoint_count is not None else session_index.get('checkpoint_count', 0)}")
        lines.append(f"  resume ready: {session_index.get('resume_ready', False)}")
        lines.append(f"  latest checkpoint: {session_index.get('latest_checkpoint') or 'none'}")
        if session_index.get("metadata_snapshot"):
            lines.append(f"  metadata snapshot: {session_index.get('metadata_snapshot')}")
    else:
        lines.append("  no session index")
    if snapshot_ok is not None:
        lines.append(f"  snapshot integrity: {snapshot_ok}")
    if flow:
        lines.append(f"  latest control: {flow.get('last_control_action') or 'none'}")
        if flow.get("latest_checkpoint"):
            lines.append(f"  latest checkpoint: {flow.get('latest_checkpoint')}")
    if context_budget.get("latest"):
        latest_budget = context_budget.get("latest")
        lines.append("")
        lines.append("Latest Context Budget:")
        lines.append(
            f"  {latest_budget.get('strategy', 'budget')}: {latest_budget.get('estimated_tokens_before', '?')} -> {latest_budget.get('estimated_tokens_after', '?')} / {latest_budget.get('token_budget', '?')}"
        )
    if latest_turn:
        lines.append("")
        lines.append("Latest Turn:")
        lines.append(f"  step {latest_turn.get('step_index', '?')} [{latest_turn.get('phase') or 'unknown'}] {latest_turn.get('summary') or ''}")
    if latest_checkpoint:
        lines.append("")
        lines.append("Latest Checkpoint:")
        lines.append(f"  {latest_checkpoint.get('checkpoint_id') or 'checkpoint'} [{latest_checkpoint.get('phase') or 'unknown'}]")
    if latest_context_snapshot:
        lines.append("")
        lines.append("Latest Context Snapshot:")
        lines.append(
            f"  phase={latest_context_snapshot.get('phase') or 'unknown'} "
            f"step={latest_context_snapshot.get('step_index', '?')} "
            f"turn={latest_context_snapshot.get('llm_turn_count', '?')}"
        )
    if latest_gate:
        lines.append("")
        lines.append("Latest Gate:")
        lines.append(f"  {latest_gate.get('tool_id') or latest_gate.get('action') or 'gate'} confirmed={latest_gate.get('confirmed', False)} risk={latest_gate.get('risk_level') or 'unknown'}")
    if latest_feedback:
        lines.append("")
        lines.append("Latest Tool Feedback:")
        lines.append(
            f"  {latest_feedback.get('tool_id') or 'tool'} status={latest_feedback.get('status') or 'unknown'} failure={latest_feedback.get('failure_category') or 'none'}"
        )
        if latest_feedback.get("summary"):
            lines.append(f"  {latest_feedback.get('summary')}")

    skills_summary = replay_summary.get("skills") if isinstance(replay_summary, dict) and isinstance(replay_summary.get("skills"), dict) else {}
    latest_skill_recommendation = skills_summary.get("latest_recommendation") if isinstance(skills_summary.get("latest_recommendation"), dict) else None
    if latest_skill_recommendation:
        lines.append("")
        lines.append("Latest Skill Recommendation:")
        lines.append(
            f"  top={latest_skill_recommendation.get('top_skill') or 'none'} "
            f"count={latest_skill_recommendation.get('count', 0)} "
            f"reason={latest_skill_recommendation.get('reason') or 'runtime'}"
        )

    if state.gates:
        lines.append("")
        lines.append("Human gates:")
        for gate in state.gates[-5:]:
            lines.append(f"  - {gate.tool_id or gate.action}: confirmed={gate.confirmed} risk={gate.risk_level}")

    if state.loaded_skills:
        lines.append("")
        lines.append("Loaded skills:")
        for skill in state.loaded_skills[-6:]:
            lines.append(
                f"  - {skill.get('name', 'unknown')} source={skill.get('source_run_id', '')} score={skill.get('score', 0)}"
            )

    if state.recommended_skills:
        lines.append("")
        lines.append("Recommended skills:")
        for skill in state.recommended_skills[-6:]:
            lines.append(
                f"  - {skill.get('name', 'unknown')} score={skill.get('score', 0)} source={skill.get('source_run_id', '')}"
            )
            preview = str(skill.get("guidance_preview") or "").strip()
            if preview:
                lines.append(f"    {preview[:180]}")

    if state.next_actions:
        lines.append("")
        lines.append("Next actions:")
        lines.extend(f"  - {action}" for action in state.next_actions[:6])

    if state.last_control_action or state.last_control_reason:
        lines.append("")
        lines.append(f"Last control: {state.last_control_action or 'none'}")
        if state.last_control_reason:
            lines.append(f"Reason: {state.last_control_reason}")

    return "\n".join(lines) + "\n"


def render_decision_context_json(
    state: RunState,
    scope: Scope,
    registry: Any,
    max_steps: int | None = None,
    *,
    session_index: dict[str, Any] | None = None,
    kali_shell_state: dict[str, Any] | None = None,
) -> str:
    remaining_steps = None
    if max_steps is not None:
        remaining_steps = max(0, max_steps - state.llm_turn_count)
    context = build_runtime_context(
        state,
        scope,
        registry,
        session_index=session_index,
        kali_shell_state=kali_shell_state,
        max_steps=max_steps,
        remaining_steps=remaining_steps,
    )
    return json.dumps(context, ensure_ascii=False, indent=2)


def render_session_recap(recap: dict[str, Any] | None) -> str:
    if not recap:
        return "No session recap available.\n"
    lines = [
        "NetSec Agent Session Recap",
        "=" * 27,
        f"Run: {recap.get('run_id') or 'unknown'}",
        f"Phase: {recap.get('phase') or 'unknown'} | Step: {recap.get('step_index', 0)} | Source: {recap.get('source') or 'unknown'}",
        f"Created: {recap.get('created_at') or 'unknown'}",
    ]
    inner = recap.get("recap") if isinstance(recap.get("recap"), dict) else {}
    headline = str(inner.get("headline") or "")
    goal = str(inner.get("goal") or "")
    session = inner.get("session") if isinstance(inner.get("session"), dict) else {}
    known_state = inner.get("known_state") if isinstance(inner.get("known_state"), dict) else {}
    recent_signal = inner.get("recent_signal") if isinstance(inner.get("recent_signal"), dict) else {}
    if headline:
        lines.append(f"Headline: {headline}")
    if goal:
        lines.append(f"Goal: {goal}")
    if session:
        lines.append(
            f"Session: turns={session.get('turn_count', 0)} checkpoints={session.get('checkpoint_count', 0)} "
            f"resume_ready={session.get('resume_ready', False)}"
        )
    if known_state:
        lines.append("Known state:")
        if known_state.get("selected_target"):
            lines.append(f"  target: {known_state.get('selected_target')}")
        if known_state.get("open_services"):
            lines.append(f"  open_services: {len(known_state.get('open_services') or [])}")
        if known_state.get("hypotheses"):
            lines.append(f"  hypotheses: {len(known_state.get('hypotheses') or [])}")
    if recent_signal:
        notes = recent_signal.get("notes") if isinstance(recent_signal.get("notes"), list) else []
        if notes:
            lines.append("Recent notes:")
            lines.extend(f"  - {str(item)}" for item in notes[:5])
        observations = recent_signal.get("observations") if isinstance(recent_signal.get("observations"), list) else []
        if observations:
            lines.append(f"Recent observations: {len(observations)}")
    return "\n".join(lines) + "\n"


def render_session_replay(summary: dict[str, Any]) -> str:
    run_id = str(summary.get("run_id") or "unknown")
    transcript = summary.get("transcript") if isinstance(summary.get("transcript"), dict) else {}
    flow = summary.get("flow") if isinstance(summary.get("flow"), dict) else {}
    tool_usage = summary.get("tool_usage") if isinstance(summary.get("tool_usage"), dict) else {}
    context_budget = summary.get("context_budget") if isinstance(summary.get("context_budget"), dict) else {}

    lines = [
        "NetSec Agent Session Replay",
        "=" * 27,
        f"Run: {run_id}",
        f"Replay version: {summary.get('replay_version', 1)}",
        f"Events: {transcript.get('event_count', 0)} | Turns: {flow.get('turn_count', 0)} | Checkpoints: {flow.get('checkpoint_count', 0)} | Gates: {flow.get('human_gate_count', 0)} | Resumes: {flow.get('resume_count', 0)}",
        f"Target: {flow.get('selected_target') or 'unselected'} | Latest phase: {flow.get('latest_phase') or 'unknown'} | Latest step: {flow.get('latest_step_index', 0)}",
        f"Last control: {flow.get('last_control_action') or 'none'}",
    ]

    phase_sequence = summary.get("phase_sequence") if isinstance(summary.get("phase_sequence"), list) else flow.get("phase_sequence", [])
    if phase_sequence:
        lines.append(f"Phase sequence: {' -> '.join(str(item) for item in phase_sequence)}")

    lines.append("")
    lines.append("Tool Usage")
    lines.append("----------")
    lines.extend(_render_counter_rows("Planned", tool_usage.get("planned")))
    lines.extend(_render_counter_rows("Executed", tool_usage.get("executed")))

    latest_budget = context_budget.get("latest")
    if latest_budget:
        lines.append("")
        lines.append("Runtime Context")
        lines.append("--------------")
        lines.append(
            f"- {latest_budget.get('strategy', 'budget')}: {latest_budget.get('estimated_tokens_before', '?')} -> {latest_budget.get('estimated_tokens_after', '?')} / {latest_budget.get('token_budget', '?')}"
        )
        trims = latest_budget.get("trims_applied") or []
        if trims:
            lines.append(f"- Trims: {', '.join(str(item) for item in trims)}")
        layers = latest_budget.get("compression_layers") if isinstance(latest_budget.get("compression_layers"), list) else []
        if layers:
            lines.append("- Layers:")
            for layer in layers:
                if not isinstance(layer, dict):
                    continue
                lines.append(
                    f"  - {layer.get('layer') or 'layer'}: {layer.get('estimated_tokens_before', '?')} -> {layer.get('estimated_tokens_after', '?')} "
                    f"applied={layer.get('applied', False)}"
                )
                actions = layer.get("actions") if isinstance(layer.get("actions"), list) else []
                if actions:
                    lines.append(f"    actions: {', '.join(str(item) for item in actions)}")

    context_snapshot = summary.get("context_snapshot") if isinstance(summary.get("context_snapshot"), dict) else {}
    latest_snapshot = context_snapshot.get("latest") if isinstance(context_snapshot.get("latest"), dict) else None
    if latest_snapshot:
        lines.append("")
        lines.append("Latest Context Snapshot")
        lines.append("----------------------")
        lines.append(
            f"- phase={latest_snapshot.get('phase') or 'unknown'} step={latest_snapshot.get('step_index', '?')} "
            f"turn={latest_snapshot.get('llm_turn_count', '?')}"
        )
        if latest_snapshot.get("context_path"):
            lines.append(f"- path: {latest_snapshot.get('context_path')}")

    runtime_recap = summary.get("runtime_recap") if isinstance(summary.get("runtime_recap"), dict) else {}
    latest_recap = runtime_recap.get("latest") if isinstance(runtime_recap.get("latest"), dict) else None
    if latest_recap:
        lines.append("")
        lines.append("Session Recap")
        lines.append("-------------")
        lines.append(
            f"- {latest_recap.get('phase') or 'unknown'} / step {latest_recap.get('step_index', 0)} "
            f"source={latest_recap.get('source') or 'unknown'}"
        )
        recap = latest_recap.get("recap") if isinstance(latest_recap.get("recap"), dict) else {}
        if recap.get("headline"):
            lines.append(f"- Headline: {recap.get('headline')}")

    skills = summary.get("skills") if isinstance(summary.get("skills"), dict) else {}
    latest_skill = skills.get("latest_recommendation") if isinstance(skills.get("latest_recommendation"), dict) else None
    if latest_skill:
        lines.append("")
        lines.append("Skills")
        lines.append("------")
        lines.append(
            f"- latest recommendation: {latest_skill.get('top_skill') or 'none'} "
            f"count={latest_skill.get('count', 0)} reason={latest_skill.get('reason') or 'runtime'}"
        )

    metasploit = summary.get("metasploit") if isinstance(summary.get("metasploit"), dict) else {}
    latest_metasploit = metasploit.get("latest") if isinstance(metasploit.get("latest"), dict) else None
    if latest_metasploit:
        lines.append("")
        lines.append("Metasploit")
        lines.append("-----------")
        lines.append(
            f"- kind={latest_metasploit.get('kind') or 'unknown'} "
            f"workspace={latest_metasploit.get('workspace') or 'unknown'} "
            f"status={latest_metasploit.get('status') or 'unknown'}"
        )
        state = latest_metasploit.get("state") if isinstance(latest_metasploit.get("state"), dict) else {}
        sessions = state.get("sessions") if isinstance(state.get("sessions"), dict) else {}
        if sessions:
            visible_sessions = [key for key in sessions if key != "error"]
            if visible_sessions:
                lines.append(f"- sessions: {', '.join(str(item) for item in visible_sessions[:8])}")
            elif sessions.get("error"):
                lines.append(f"- session.list error: {sessions.get('error')}")

    recent_turns = summary.get("recent_turns") if isinstance(summary.get("recent_turns"), list) else []
    lines.append("")
    lines.append("Recent Turns")
    lines.append("------------")
    if not recent_turns:
        lines.append("  none")
    for turn in recent_turns:
        if not isinstance(turn, dict):
            continue
        lines.append(
            f"- step {turn.get('step_index', '?')} [{turn.get('phase') or 'unknown'}] {turn.get('summary') or 'no summary'}"
        )
        message = turn.get("messages") if isinstance(turn.get("messages"), dict) else {}
        assistant = message.get("assistant") if isinstance(message.get("assistant"), dict) else {}
        user = message.get("user") if isinstance(message.get("user"), dict) else {}
        if user.get("phase_guidance"):
            lines.append(f"  user: {user.get('phase_guidance')}")
        if assistant.get("kind") == "tool_calls":
            calls = assistant.get("tool_calls") if isinstance(assistant.get("tool_calls"), list) else []
            for call in calls:
                if not isinstance(call, dict):
                    continue
                reason = call.get("reason") or ""
                args = call.get("arguments") if isinstance(call.get("arguments"), dict) else {}
                arg_bits = ", ".join(
                    f"{key}={value}"
                    for key, value in args.items()
                    if key != "reason" and value not in ("", None, [], {})
                )
                detail = call.get("tool_id") or "tool"
                if reason:
                    detail += f" reason={reason}"
                if arg_bits:
                    detail += f" args[{arg_bits}]"
                lines.append(f"  tool: {detail}")
        elif assistant.get("kind") == "control":
            parts = [assistant.get("action") or "control"]
            if assistant.get("reason"):
                parts.append(f"reason={assistant.get('reason')}")
            if assistant.get("next_phase"):
                parts.append(f"next_phase={assistant.get('next_phase')}")
            lines.append(f"  assistant: {' | '.join(parts)}")
        elif assistant.get("content_preview"):
            lines.append(f"  assistant: {assistant.get('content_preview')}")

        attachments = turn.get("attachments") if isinstance(turn.get("attachments"), dict) else {}
        attachment_bits = []
        for key in ("tool_feedback", "checkpoints", "human_gates", "critic_turns", "control_messages", "llm_turns", "llm_messages"):
            items = attachments.get(key) if isinstance(attachments.get(key), list) else []
            if items:
                attachment_bits.append(f"{key}={len(items)}")
        if attachment_bits:
            lines.append(f"  attachments: {', '.join(attachment_bits)}")

    recent_checkpoints = summary.get("recent_checkpoints") if isinstance(summary.get("recent_checkpoints"), list) else []
    if recent_checkpoints:
        lines.append("")
        lines.append("Recent Checkpoints")
        lines.append("------------------")
        for checkpoint in recent_checkpoints:
            if not isinstance(checkpoint, dict):
                continue
            lines.append(
                f"- {checkpoint.get('checkpoint_id') or 'checkpoint'} [{checkpoint.get('phase') or 'unknown'} / step {checkpoint.get('step_index', '?')}]"
            )

    recent_gates = summary.get("recent_human_gates") if isinstance(summary.get("recent_human_gates"), list) else []
    if recent_gates:
        lines.append("")
        lines.append("Human Gates")
        lines.append("-----------")
        for gate in recent_gates:
            if not isinstance(gate, dict):
                continue
            lines.append(
                f"- {gate.get('tool_id') or gate.get('action') or 'gate'} confirmed={gate.get('confirmed', False)} risk={gate.get('risk_level') or 'unknown'}"
            )

    recent_events = summary.get("recent_events") if isinstance(summary.get("recent_events"), list) else []
    if recent_events:
        lines.append("")
        lines.append("Recent Events")
        lines.append("-------------")
        for event in recent_events[-10:]:
            if not isinstance(event, dict):
                continue
            timestamp = str(event.get("timestamp") or "")
            lines.append(
                f"- {timestamp} {event.get('event_type') or 'event'} {event.get('summary') or ''}".rstrip()
            )

    return "\n".join(lines) + "\n"


def render_session_trace(summary: dict[str, Any]) -> str:
    run_id = str(summary.get("run_id") or "unknown")
    session_index = summary.get("session_index") if isinstance(summary.get("session_index"), dict) else {}
    flow = summary.get("flow") if isinstance(summary.get("flow"), dict) else {}
    tool_usage = summary.get("tool_usage") if isinstance(summary.get("tool_usage"), dict) else {}
    context_budget = summary.get("context_budget") if isinstance(summary.get("context_budget"), dict) else {}
    runtime_recap = summary.get("runtime_recap") if isinstance(summary.get("runtime_recap"), dict) else {}
    metasploit = summary.get("metasploit") if isinstance(summary.get("metasploit"), dict) else {}
    recent_turns = summary.get("recent_turns") if isinstance(summary.get("recent_turns"), list) else []
    recent_checkpoints = summary.get("recent_checkpoints") if isinstance(summary.get("recent_checkpoints"), list) else []
    recent_gates = summary.get("recent_human_gates") if isinstance(summary.get("recent_human_gates"), list) else []
    recent_tool_feedback = summary.get("recent_tool_feedback") if isinstance(summary.get("recent_tool_feedback"), list) else []
    recent_events = summary.get("recent_events") if isinstance(summary.get("recent_events"), list) else []
    latest_turn = summary.get("latest_turn") if isinstance(summary.get("latest_turn"), dict) else None
    latest_checkpoint = summary.get("latest_checkpoint") if isinstance(summary.get("latest_checkpoint"), dict) else None
    latest_gate = summary.get("latest_human_gate") if isinstance(summary.get("latest_human_gate"), dict) else None
    latest_feedback = summary.get("latest_tool_feedback") if isinstance(summary.get("latest_tool_feedback"), dict) else None
    latest_control = summary.get("latest_control") if isinstance(summary.get("latest_control"), dict) else None

    lines = [
        "NetSec Agent Session Trace",
        "=" * 25,
        f"Run: {run_id}",
        f"Phase: {flow.get('latest_phase') or session_index.get('latest_phase') or 'unknown'}",
        f"Target: {flow.get('selected_target') or session_index.get('selected_target') or 'unselected'}",
        f"Turns: {flow.get('turn_count', 0)} | Checkpoints: {flow.get('checkpoint_count', 0)} | Gates: {flow.get('human_gate_count', 0)} | Resumes: {flow.get('resume_count', 0)}",
        f"Last control: {flow.get('last_control_action') or session_index.get('last_control_action') or 'none'}",
        f"Resume ready: {flow.get('resume_ready', session_index.get('resume_ready', False))}",
    ]
    if latest_turn:
        lines.append(f"Latest turn: step {latest_turn.get('step_index', '?')} [{latest_turn.get('phase') or 'unknown'}] {latest_turn.get('summary') or ''}".rstrip())
    if latest_control:
        lines.append(f"Latest control: {latest_control.get('action') or 'unknown'} -> {latest_control.get('summary') or ''}")
    if latest_checkpoint:
        lines.append(f"Latest checkpoint: {latest_checkpoint.get('checkpoint_id') or 'checkpoint'} [{latest_checkpoint.get('phase') or 'unknown'}]")
    if latest_gate:
        lines.append(f"Latest gate: {latest_gate.get('tool_id') or latest_gate.get('action') or 'gate'} confirmed={latest_gate.get('confirmed', False)}")
    if latest_feedback:
        lines.append(f"Latest feedback: {latest_feedback.get('tool_id') or 'tool'} status={latest_feedback.get('status') or 'unknown'} failure={latest_feedback.get('failure_category') or 'none'}")

    latest_budget = context_budget.get("latest")
    if latest_budget:
        lines.append("")
        lines.append("Context Budget")
        lines.append("--------------")
        lines.append(
            f"- {latest_budget.get('strategy', 'budget')}: {latest_budget.get('estimated_tokens_before', '?')} -> {latest_budget.get('estimated_tokens_after', '?')} / {latest_budget.get('token_budget', '?')}"
        )
        trims = latest_budget.get("trims_applied") or []
        if trims:
            lines.append(f"- Trims: {', '.join(str(item) for item in trims)}")

    if tool_usage.get("planned") or tool_usage.get("executed"):
        lines.append("")
        lines.append("Tool Usage")
        lines.append("----------")
        lines.extend(_render_counter_rows("Planned", tool_usage.get("planned")))
        lines.extend(_render_counter_rows("Executed", tool_usage.get("executed")))

    lines.append("")
    lines.append("Recent Turns")
    lines.append("------------")
    if not recent_turns:
        lines.append("  none")
    for turn in recent_turns[-8:]:
        if not isinstance(turn, dict):
            continue
        lines.append(
            f"- step {turn.get('step_index', '?')} [{turn.get('phase') or 'unknown'}] {turn.get('summary') or 'no summary'}"
        )
        assistant = turn.get("messages", {}).get("assistant", {}) if isinstance(turn.get("messages"), dict) else {}
        if isinstance(assistant, dict) and assistant.get("kind") == "tool_calls":
            calls = assistant.get("tool_calls") if isinstance(assistant.get("tool_calls"), list) else []
            tool_ids = [str(call.get("tool_id") or "") for call in calls if isinstance(call, dict)]
            if tool_ids:
                lines.append(f"  tool calls: {', '.join(tool_ids)}")
        elif isinstance(assistant, dict) and assistant.get("kind") == "control":
            parts = [str(assistant.get("action") or "control")]
            if assistant.get("reason"):
                parts.append(f"reason={assistant.get('reason')}")
            if assistant.get("next_phase"):
                parts.append(f"next_phase={assistant.get('next_phase')}")
            lines.append(f"  control: {' | '.join(parts)}")

        attachments = turn.get("attachments") if isinstance(turn.get("attachments"), dict) else {}
        attachment_bits = []
        for key in ("tool_feedback", "checkpoints", "human_gates", "critic_turns", "control_messages"):
            items = attachments.get(key) if isinstance(attachments.get(key), list) else []
            if items:
                attachment_bits.append(f"{key}={len(items)}")
        if attachment_bits:
            lines.append(f"  attachments: {', '.join(attachment_bits)}")

    lines.append("")
    lines.append("Recent Checkpoints")
    lines.append("------------------")
    if not recent_checkpoints:
        lines.append("  none")
    for checkpoint in recent_checkpoints[-5:]:
        if not isinstance(checkpoint, dict):
            continue
        lines.append(
            f"- {checkpoint.get('checkpoint_id') or 'checkpoint'} [{checkpoint.get('phase') or 'unknown'} / step {checkpoint.get('step_index', '?')}]"
        )

    if recent_gates:
        lines.append("")
        lines.append("Human Gates")
        lines.append("-----------")
        for gate in recent_gates[-5:]:
            if not isinstance(gate, dict):
                continue
            lines.append(
                f"- {gate.get('tool_id') or gate.get('action') or 'gate'} confirmed={gate.get('confirmed', False)} risk={gate.get('risk_level') or 'unknown'}"
            )

    if recent_events:
        lines.append("")
        lines.append("Recent Events")
        lines.append("-------------")
        for event in recent_events[-8:]:
            if not isinstance(event, dict):
                continue
            lines.append(
                f"- {event.get('timestamp') or ''} {event.get('event_type') or 'event'} {event.get('summary') or ''}".rstrip()
            )

    if recent_tool_feedback:
        lines.append("")
        lines.append("Recent Tool Feedback")
        lines.append("--------------------")
        for feedback in recent_tool_feedback[-5:]:
            if not isinstance(feedback, dict):
                continue
            lines.append(
                f"- {feedback.get('step_index', '?')} [{feedback.get('phase') or 'unknown'}] {feedback.get('tool_id') or 'tool'} "
                f"status={feedback.get('status') or 'unknown'} failure={feedback.get('failure_category') or 'none'}"
            )
            summary_text = str(feedback.get("summary") or "").strip()
            if summary_text:
                lines.append(f"  {summary_text}")

    if latest_turn:
        lines.append("")
        lines.append("Latest Turn Detail")
        lines.append("------------------")
        lines.append(f"- Step: {latest_turn.get('step_index', '?')} | Phase: {latest_turn.get('phase') or 'unknown'}")
        lines.append(f"- Guidance: {latest_turn.get('phase_guidance') or 'none'}")
        assistant = latest_turn.get("messages", {}).get("assistant", {}) if isinstance(latest_turn.get("messages"), dict) else {}
        user = latest_turn.get("messages", {}).get("user", {}) if isinstance(latest_turn.get("messages"), dict) else {}
        if isinstance(user, dict) and user.get("phase_guidance"):
            lines.append(f"- User prompt hint: {user.get('phase_guidance')}")
        if isinstance(assistant, dict) and assistant.get("kind") == "tool_calls":
            calls = assistant.get("tool_calls") if isinstance(assistant.get("tool_calls"), list) else []
            tool_ids = [str(call.get("tool_id") or "") for call in calls if isinstance(call, dict)]
            if tool_ids:
                lines.append(f"- Tool calls: {', '.join(tool_ids)}")
        elif isinstance(assistant, dict) and assistant.get("kind") == "control":
            lines.append(f"- Control action: {assistant.get('action') or 'unknown'}")
            if assistant.get("reason"):
                lines.append(f"- Control reason: {assistant.get('reason')}")

    runtime_summary = runtime_recap.get("latest") if isinstance(runtime_recap.get("latest"), dict) else None
    if runtime_summary:
        lines.append("")
        lines.append("Runtime Recap")
        lines.append("-------------")
        inner = runtime_summary.get("recap") if isinstance(runtime_summary.get("recap"), dict) else {}
        headline = str(inner.get("headline") or "")
        goal = str(inner.get("goal") or "")
        if headline:
            lines.append(f"- Headline: {headline}")
        if goal:
            lines.append(f"- Goal: {goal}")

    latest_msf = metasploit.get("latest") if isinstance(metasploit.get("latest"), dict) else None
    if latest_msf:
        lines.append("")
        lines.append("Metasploit")
        lines.append("-----------")
        lines.append(
            f"- kind={latest_msf.get('kind') or 'unknown'} workspace={latest_msf.get('workspace') or 'unknown'} status={latest_msf.get('status') or 'unknown'}"
        )
        if latest_msf.get("module"):
            lines.append(f"- module={latest_msf.get('module')}")
        if latest_msf.get("session_id"):
            lines.append(f"- session_id={latest_msf.get('session_id')}")

    return "\n".join(lines) + "\n"


def _render_counter_rows(label: str, rows: Any) -> list[str]:
    if not isinstance(rows, list) or not rows:
        return [f"- {label}: none"]
    lines = [f"- {label}:"]
    for row in rows[:10]:
        if not isinstance(row, dict):
            continue
        lines.append(f"  - {row.get('item') or 'unknown'} x{row.get('count', 0)}")
    return lines
