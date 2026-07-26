from __future__ import annotations

from dataclasses import asdict
from typing import Any

from agent.core.memory import build_memory_strategy, build_phase_memory
from agent.core.prompt_slimming import compact_findings_for_prompt
from agent.core.prompts import phase_prompt
from agent.core.run_state import RunState, ToolObservation


def build_session_recap(
    state: RunState,
    session_index: dict[str, Any] | None = None,
    *,
    recent_observations: list[ToolObservation] | None = None,
    recent_failures: list[ToolObservation] | None = None,
    max_items: int = 5,
) -> dict[str, Any]:
    """Build the compact carry-forward memory block that the model sees every turn."""

    session_index = session_index or {}
    recent_observations = recent_observations or _tail_observations(state.observations, max_items=max_items)
    recent_failures = recent_failures or _tail_failures(state.observations, max_items=max_items)
    session_block = {
        "turn_count": int(session_index.get("turn_count", 0) or 0),
        "checkpoint_count": int(session_index.get("checkpoint_count", 0) or 0),
        "resume_ready": bool(session_index.get("resume_ready", False)),
        "latest_checkpoint": str(session_index.get("latest_checkpoint") or ""),
        "latest_checkpoint_at": str(session_index.get("latest_checkpoint_at") or ""),
        "latest_phase": str(session_index.get("latest_phase") or state.phase or ""),
        "latest_step_index": int(session_index.get("latest_step_index", state.step_index) or state.step_index or 0),
        "pending_actions": list(session_index.get("pending_actions", state.next_actions)),
        "last_control_action": str(session_index.get("last_control_action") or state.last_control_action or ""),
        "last_control_reason": str(session_index.get("last_control_reason") or state.last_control_reason or ""),
    }

    recap = {
        "kind": "structured_session_recap_v1",
        "headline": _headline(state, session_block),
        "goal": _goal(state),
        "session": session_block,
        "known_state": {
            "selected_target": state.selected_target or state.intent.selected_target or state.intent.target or "",
            "target_selection_confirmed": state.target_selection_confirmed,
            "open_services": [_service_row(service) for service in state.services if service.state == "open"][:max_items],
            "candidates": [_candidate_row(candidate) for candidate in state.candidates[:max_items]],
            "hypotheses": [_hypothesis_row(hypothesis) for hypothesis in state.hypotheses[:max_items]],
            "recommended_skills": [_skill_row(skill) for skill in state.recommended_skills[:max_items]],
            "gates": [_gate_row(gate) for gate in state.gates[-max_items:]],
        },
        "recent_signal": {
            "notes": list(state.summary.notes[-max_items:]),
            "phase_memory": build_phase_memory(state, state.phase, max_items=max_items),
            "observations": [_observation_row(observation) for observation in recent_observations[:max_items]],
            "failures": [_observation_row(observation) for observation in recent_failures[:max_items]],
        },
        "open_questions": _open_questions(state),
        "next_steps": list(state.next_actions[:max_items]),
        "memory_strategy": build_memory_strategy(),
        "phase_hint": phase_prompt(state.phase),
        "source": {
            "run_id": state.run_id,
            "phase": state.phase,
            "step_index": state.step_index,
            "tool_exec_count": state.tool_exec_count,
        },
    }
    return recap


def _goal(state: RunState) -> str:
    if state.intent.target_input_type == "bounded_discovery":
        return (
            "Discover authorized target candidates, require target selection, then continue "
            "authorized LLM-guided security testing."
        )
    return (
        "Perform authorized LLM-guided security testing of the selected IP-network target, "
        "starting with discovery/enumeration and stopping before gated high-risk actions."
    )


def _headline(state: RunState, session_block: dict[str, Any]) -> str:
    target = state.selected_target or state.intent.selected_target or state.intent.target or "unselected"
    phase = state.phase or "initialized"
    checkpoints = session_block.get("checkpoint_count", 0)
    turns = session_block.get("turn_count", 0)
    return f"{state.intent.mode} | {phase} | target={target} | turns={turns} | checkpoints={checkpoints}"


def _open_questions(state: RunState) -> list[str]:
    questions: list[str] = []
    open_services = [service for service in state.services if service.state == "open"]
    if not open_services:
        questions.append("No confirmed open services yet; keep service discovery focused.")
    if any(_is_web_service(service) for service in open_services):
        questions.append("HTTP surfaces are present; keep low-risk web fingerprinting active.")
    if any(service.port == 445 for service in open_services):
        questions.append("SMB is exposed; enumerate share and auth state before escalating.")
    if state.hypotheses and not state.summary.l3_validation:
        questions.append("A model-generated hypothesis remains unvalidated; keep the next checks low-risk and evidence-driven.")
    if state.recommended_skills and not state.loaded_skills:
        questions.append("Skill recommendations exist but none were loaded yet; consider loading the top-rated one if it fits the current phase.")
    if state.summary.l3_validation and not state.summary.l4_control:
        questions.append("Validation evidence exists; respect the high-risk gate before RCE or crash actions.")
    if state.gates and not state.gates[-1].confirmed:
        questions.append("A human gate is pending; do not proceed past the configured boundary without approval.")
    return questions[:5]


def _is_web_service(service: Any) -> bool:
    text = " ".join(
        str(getattr(service, key, "") or "")
        for key in ("service", "product", "banner")
    ).lower()
    return any(token in text for token in ("http", "https", "www", "web"))


def _service_row(service: Any) -> dict[str, Any]:
    return {
        "host": str(getattr(service, "host", "")),
        "port": int(getattr(service, "port", 0) or 0),
        "service": str(getattr(service, "service", "")),
        "product": str(getattr(service, "product", "")),
        "version": str(getattr(service, "version", "")),
        "banner": str(getattr(service, "banner", ""))[:160],
    }


def _candidate_row(candidate: Any) -> dict[str, Any]:
    return {
        "host": str(getattr(candidate, "host", "")),
        "score": int(getattr(candidate, "score", 0) or 0),
        "open_ports": list(getattr(candidate, "open_ports", []) or [])[:8],
        "services": list(getattr(candidate, "services", []) or [])[:8],
        "confirmed": bool(getattr(candidate, "confirmed", False)),
    }


def _hypothesis_row(hypothesis: Any) -> dict[str, Any]:
    return {
        "id": str(getattr(hypothesis, "id", "")),
        "service": str(getattr(hypothesis, "service", "")),
        "severity": str(getattr(hypothesis, "severity", "")),
        "status": str(getattr(hypothesis, "status", "")),
        "cve": str(getattr(hypothesis, "cve", "") or ""),
        "evidence": [str(item)[:120] for item in list(getattr(hypothesis, "evidence", []) or [])[:3]],
    }


def _gate_row(gate: Any) -> dict[str, Any]:
    return {
        "action": str(getattr(gate, "action", "")),
        "tool_id": str(getattr(gate, "tool_id", "")),
        "phase": str(getattr(gate, "phase", "")),
        "risk_level": str(getattr(gate, "risk_level", "")),
        "confirmed": bool(getattr(gate, "confirmed", False)),
        "reason": str(getattr(gate, "reason", ""))[:120],
    }


def _skill_row(skill: Any) -> dict[str, Any]:
    return {
        "name": str(skill.get("name", "")) if isinstance(skill, dict) else str(getattr(skill, "name", "")),
        "score": int(skill.get("score", 0) or 0) if isinstance(skill, dict) else int(getattr(skill, "score", 0) or 0),
        "source_run_id": str(skill.get("source_run_id", "")) if isinstance(skill, dict) else str(getattr(skill, "source_run_id", "")),
        "mode": str(skill.get("mode", "")) if isinstance(skill, dict) else str(getattr(skill, "mode", "")),
        "summary": str(skill.get("summary", ""))[:180] if isinstance(skill, dict) else "",
        "guidance_preview": str(skill.get("guidance_preview", ""))[:220] if isinstance(skill, dict) else "",
        "recommendation_reasons": list(skill.get("recommendation_reasons", []) or [])[:6] if isinstance(skill, dict) else [],
    }


def _observation_row(observation: ToolObservation) -> dict[str, Any]:
    summary = observation.summary.strip()
    if len(summary) > 220:
        summary = summary[:220] + "\n...[truncated]"
    return {
        "tool_id": observation.tool_id,
        "status": observation.status,
        "failure_category": observation.failure_category,
        "summary": summary,
        "parsed_findings": compact_findings_for_prompt(
            [asdict(item) if hasattr(item, "__dataclass_fields__") else item for item in observation.parsed_findings],
            limit=5,
        ),
        "artifact_paths": list(observation.artifact_paths[:5]),
    }


def _tail_observations(items: list[ToolObservation], *, max_items: int) -> list[ToolObservation]:
    if max_items <= 0:
        return []
    return list(items[-max_items:])


def _tail_failures(items: list[ToolObservation], *, max_items: int) -> list[ToolObservation]:
    failures = [item for item in items if item.failure_category]
    if max_items <= 0:
        return []
    return list(failures[-max_items:])
