from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from typing import Any

from agent.core.attack_paths import attack_surface_queue, compact_attack_paths, select_primary_control_path
from agent.core.models import Scope, ToolOutput
from agent.core.phases import normalize_phase
from agent.core.prompts import FLOW_JUDGE_PROMPT, phase_prompt
from agent.core.redaction import redact_secrets
from agent.core.run_state import RunState, ToolObservation
from agent.core.work_orders import service_lifecycle_ledger, work_order_rows
from agent.llm.base import usage_from_result


@dataclass(frozen=True)
class FlowJudgeAnalysis:
    findings: tuple[dict[str, Any], ...] = ()
    usage: dict[str, int] = field(default_factory=dict)
    skipped_reason: str = ""
    raw_response_preview: str = ""


class FlowJudgeAnalyst:
    """LLM subagent for focus alignment and workflow progression decisions."""

    def __init__(
        self,
        provider: Any,
        *,
        enabled: bool = True,
        max_chars: int = 5000,
    ) -> None:
        self.provider = provider
        self.enabled = enabled
        self.max_chars = max(1600, int(max_chars or 5000))
        self._cache: dict[str, FlowJudgeAnalysis] = {}

    def should_analyze(
        self,
        state: RunState | None,
        *,
        decision_kind: str,
        control_payload: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        if not self.enabled:
            return False, "disabled"
        if state is None:
            return False, "no_state"
        kind = str(decision_kind or "").strip().lower()
        if kind == "tool_preflight":
            payload = control_payload if isinstance(control_payload, dict) else {}
            candidate = payload.get("candidate_defer") if isinstance(payload.get("candidate_defer"), dict) else {}
            if candidate:
                return True, "candidate_semantic_defer"
            return False, "no_preflight_candidate_defer"
        if kind == "control_transition":
            payload = control_payload if isinstance(control_payload, dict) else {}
            action = str(payload.get("action") or "").strip().lower()
            if any(key in payload for key in ("evidence_judgements", "evidence_judgments", "model_evidence_judgements", "model_evidence_judgments", "success_level_judgements", "success_level_judgments")):
                return True, "evidence_judgement_control"
            if action == "continue":
                return False, "plain_continue"
            if action == "phase_change":
                next_phase = normalize_phase(payload.get("next_phase"), default="") if payload.get("next_phase") else ""
                current_phase = normalize_phase(state.phase if state else "", default=str(state.phase if state else ""))
                if next_phase and current_phase and next_phase == current_phase:
                    return False, "redundant_same_phase_change"
            if action in {"phase_change", "report", "stop", "request_human_gate"}:
                return True, "control_action"
            return False, "plain_continue"
        if kind == "observation_transition":
            if state.phase in {"validation", "rce_confirmation", "impact_validation"}:
                return True, "sensitive_observation"
            return False, "low_value_observation"
        return False, "unknown_decision_kind"

    def analyze(
        self,
        state: RunState | None,
        scope: Scope,
        *,
        decision_kind: str,
        tool_id: str | None = None,
        arguments: dict[str, Any] | None = None,
        control_payload: dict[str, Any] | None = None,
        candidate_defer: dict[str, Any] | None = None,
        tool_output: ToolOutput | None = None,
        observation: ToolObservation | None = None,
    ) -> FlowJudgeAnalysis:
        effective_control_payload = control_payload
        if decision_kind == "tool_preflight" and candidate_defer:
            effective_control_payload = {"candidate_defer": candidate_defer}
        should_run, reason = self.should_analyze(
            state,
            decision_kind=decision_kind,
            control_payload=effective_control_payload,
        )
        if not should_run:
            return FlowJudgeAnalysis(skipped_reason=reason)
        packet = _flow_judge_packet(
            state,
            scope,
            decision_kind=decision_kind,
            tool_id=tool_id,
            arguments=arguments,
            control_payload=effective_control_payload,
            candidate_defer=candidate_defer,
            tool_output=tool_output,
            observation=observation,
            max_chars=self.max_chars,
        )
        cache_key = _packet_hash(packet)
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached
        messages = [
            {"role": "system", "content": FLOW_JUDGE_PROMPT},
            {"role": "user", "content": json.dumps(packet, ensure_ascii=False, sort_keys=True)},
        ]
        result = self.provider.chat(messages=messages, tools=None, temperature=0.0, tool_choice="none")
        content = str((getattr(result, "message", {}) or {}).get("content") or "")
        payload = _json_object_from_text(content)
        findings = _normalize_flow_findings(payload, state=state, request=packet)
        analysis = FlowJudgeAnalysis(
            findings=tuple(findings),
            usage=usage_from_result(result),
            raw_response_preview=content[:1000],
        )
        self._cache[cache_key] = analysis
        if len(self._cache) > 64:
            self._cache.pop(next(iter(self._cache)))
        return analysis


def _flow_judge_packet(
    state: RunState | None,
    scope: Scope,
    *,
    decision_kind: str,
    tool_id: str | None,
    arguments: dict[str, Any] | None,
    control_payload: dict[str, Any] | None,
    candidate_defer: dict[str, Any] | None,
    tool_output: ToolOutput | None,
    observation: ToolObservation | None,
    max_chars: int,
) -> dict[str, Any]:
    selected_target = _selected_target(state)
    focus = state.attack_surface_focus if state and isinstance(state.attack_surface_focus, dict) else {}
    return {
        "task": "Judge whether the proposed action aligns with the active focus and whether workflow state should advance.",
        "decision_kind": decision_kind,
        "rules": [
            "Use only supplied state, request, observations, and artifacts.",
            "Do not block policy/scope-safe experimentation merely because a hardcoded parser would not recognize it.",
            "Prefer allow when the action is plausibly setup, trigger, observation, session follow-up, readback, or impact verification for the focus.",
            "If evidence supports command_primitive, l4_control, or l5_impact, emit evidence_judgements so the harness can advance.",
            "If evidence is insufficient, say what exact evidence is missing instead of claiming success.",
        ],
        "scope": {
            "allowed_hosts": list(scope.allowed_hosts),
            "denied_hosts": list(scope.denied_hosts),
            "allow_subnet_targets": scope.allow_subnet_targets,
            "max_hosts_per_run": scope.max_hosts_per_run,
        },
        "flow_state": _compact_state(state),
        "transition_conditions": _transition_conditions(state),
        "request": {
            "tool_call": {
                "tool_id": tool_id or "",
                "arguments": _compact_value(redact_secrets(dict(arguments or {})), limit=1600),
            }
            if tool_id
            else {},
            "control_payload": _compact_value(control_payload or {}, limit=1600),
            "candidate_defer": _compact_value(candidate_defer or {}, limit=1800),
            "latest_tool_output": _compact_tool_output(tool_output, max_chars=max_chars),
            "latest_observation": _compact_observation(observation),
        },
        "active_focus": _compact_value(focus, limit=1400),
        "selected_target": selected_target,
        "attack_surface_queue": _compact_value(attack_surface_queue(state, max_items=6) if state else [], limit=2600),
        "work_orders": _compact_value(work_order_rows(state, max_items=6) if state else [], limit=2200),
        "service_lifecycle_ledger": _compact_value(service_lifecycle_ledger(state, max_items=6) if state else [], limit=2200),
        "primary_control_path": _compact_value(select_primary_control_path(state, max_items=4) if state else {}, limit=2200),
        "attack_paths": _compact_value(compact_attack_paths(state, max_items=6) if state else [], limit=2200),
        "recent_observations": _compact_value([_compact_observation(item) for item in (state.observations[-4:] if state else [])], limit=2600),
        "recent_flow_judgements": _compact_value([asdict(item) for item in (state.flow_judgements[-6:] if state else [])], limit=2200),
        "response_contract": {
            "flow_decisions": ["allow", "defer", "advance", "stay", "report", "stop"],
            "focus_alignment": ["on_focus", "off_focus", "supporting_context", "unclear"],
            "success_levels": ["command_primitive", "l4_control", "l5_impact"],
        },
    }


def _compact_state(state: RunState | None) -> dict[str, Any]:
    if state is None:
        return {}
    return {
        "run_id": state.run_id,
        "mode": state.intent.mode,
        "phase": state.phase,
        "phase_guidance": phase_prompt(state.phase),
        "selected_target": _selected_target(state),
        "attack_surface_focus": state.attack_surface_focus or {},
        "attack_surface_selection_confirmed": state.attack_surface_selection_confirmed,
        "operator_control_strategy": state.operator_control_strategy or {},
        "operator_control_strategy_confirmed": state.operator_control_strategy_confirmed,
        "operator_l4_command": state.operator_l4_command or {},
        "operator_l4_command_confirmed": state.operator_l4_command_confirmed,
        "operator_impact_goal": state.operator_impact_goal or {},
        "operator_impact_goal_confirmed": state.operator_impact_goal_confirmed,
        "success_levels": asdict(state.summary),
        "last_control_action": state.last_control_action,
        "last_control_reason": state.last_control_reason[:500],
        "next_actions": list(state.next_actions[-6:]),
        "services": [
            {
                "host": item.host,
                "port": item.port,
                "protocol": item.protocol,
                "state": item.state,
                "service": item.service,
                "product": item.product,
                "version": item.version,
                "banner": item.banner[:180],
            }
            for item in state.services[-10:]
        ],
        "hypotheses": [
            {
                "id": item.id,
                "target": item.target,
                "service": item.service,
                "cve": item.cve,
                "title": item.title,
                "status": item.status,
                "evidence": list(item.evidence[-3:]),
            }
            for item in state.hypotheses[-8:]
        ],
        "model_evidence_judgements": [
            {
                "level": item.level,
                "status": item.status,
                "target": item.target,
                "service": item.service,
                "cve": item.cve,
                "summary": item.summary,
                "evidence": list(item.evidence[-3:]),
                "accepted": item.accepted,
                "rejection_reason": item.rejection_reason,
            }
            for item in state.model_evidence_judgements[-8:]
        ],
    }


def _transition_conditions(state: RunState | None) -> dict[str, Any]:
    if state is None:
        return {}
    return {
        "workflow_order": [
            "L3 attack-surface focus selection",
            "command primitive/channel confirmation",
            "operator post-primitive direction",
            "selected L4 command and/or selected L5 impact objective according to the operator direction",
            "report",
        ],
        "current_phase": state.phase,
        "command_primitive_condition": "target executed at least one command or produced hard target-side proof for the selected path",
        "l4_condition": "feedback-capable control such as a session, target command output, or target-readable proof readback",
        "l5_condition": "operator-selected observable target impact with before/after, state-change, or operator visual evidence",
        "post_primitive_direction_semantics": (
            "feedback_session_first means L4 command only; command_primitive_then_impact means direct L5; "
            "parallel_minimal_proof means L4 command first when a feedback-capable L4 channel exists, then L5 impact objective. "
            "If no L4 channel is available after the bounded L4-first attempt, a FlowJudge advance judgement toward impact_validation can release the branch to L5."
        ),
        "post_primitive_branch_required": bool(
            state.intent.mode == "open_mode"
            and state.summary.command_primitive
            and not state.operator_control_strategy_confirmed
        ),
        "impact_goal_required": bool(
            state.intent.mode == "open_mode"
            and state.summary.command_primitive
            and state.operator_control_strategy_confirmed
            and not state.operator_impact_goal_confirmed
            and (
                str((state.operator_control_strategy or {}).get("id") or "") == "command_primitive_then_impact"
                or (
                    str((state.operator_control_strategy or {}).get("id") or "") == "parallel_minimal_proof"
                    and (
                        _parallel_l4_command_objective_completed(state)
                        or _parallel_l5_release_ready(state)
                    )
                )
            )
        ),
    }


def _parallel_l4_command_objective_completed(state: RunState) -> bool:
    command = state.operator_l4_command if isinstance(state.operator_l4_command, dict) else {}
    if not state.operator_l4_command_confirmed or not command:
        return False
    try:
        selected_at_step = int(command.get("selected_at_step") or 0)
    except (TypeError, ValueError):
        selected_at_step = 0
    for judgement in state.model_evidence_judgements:
        if not judgement.accepted or judgement.level != "l4_control":
            continue
        if selected_at_step and judgement.created_step < selected_at_step:
            continue
        return True
    accepted_decisions = {"allow", "advance", "report", "stop"}
    blocked_statuses = {"blocked", "insufficient", "not_achieved", "failed"}
    for judgement in state.flow_judgements:
        if judgement.level != "l4_control":
            continue
        if judgement.decision not in accepted_decisions or judgement.status in blocked_statuses:
            continue
        if selected_at_step and judgement.created_step < selected_at_step:
            continue
        return True
    return False


def _parallel_l5_release_ready(state: RunState) -> bool:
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


def _compact_tool_output(output: ToolOutput | None, *, max_chars: int) -> dict[str, Any]:
    if output is None:
        return {}
    return {
        "tool_id": output.tool_id,
        "status": output.status,
        "returncode": output.returncode,
        "summary": output.summary[:800],
        "artifact_paths": list(output.artifact_paths[-6:]),
        "request_arguments": _compact_value(output.request_arguments, limit=1200),
        "parsed_findings": _compact_value(list(output.parsed_findings), limit=2200),
        "stdout_excerpt": _middle_truncated(output.stdout, max_chars=max_chars // 2),
        "stderr_excerpt": _middle_truncated(output.stderr, max_chars=max_chars // 4),
    }


def _compact_observation(observation: ToolObservation | None) -> dict[str, Any]:
    if observation is None:
        return {}
    packet = observation.observation_packet if isinstance(observation.observation_packet, dict) else {}
    return {
        "tool_id": observation.tool_id,
        "status": observation.status,
        "returncode": observation.returncode,
        "summary": observation.summary[:600],
        "failure_category": observation.failure_category,
        "artifact_paths": list(observation.artifact_paths[-6:]),
        "request_arguments": _compact_value(observation.request_arguments, limit=1000),
        "parsed_findings": _compact_value(observation.parsed_findings, limit=1800),
        "observation_packet": _compact_value(packet, limit=1800),
    }


def _normalize_flow_findings(
    payload: dict[str, Any] | None,
    *,
    state: RunState | None,
    request: dict[str, Any],
) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    rows: list[dict[str, Any]] = []
    raw_flow = payload.get("flow_judgements") or payload.get("flow_judgments") or payload.get("judgements") or payload.get("judgments")
    if isinstance(raw_flow, dict):
        raw_flow = [raw_flow]
    if isinstance(raw_flow, list):
        rows.extend(item for item in raw_flow if isinstance(item, dict))
    elif payload.get("decision"):
        rows.append(payload)

    normalized: list[dict[str, Any]] = []
    default_target = _selected_target(state)
    decision_kind = str(request.get("decision_kind") or "").strip()
    for index, row in enumerate(rows[:8], start=1):
        finding = _compact_value(row, limit=2400)
        if not isinstance(finding, dict):
            continue
        finding["type"] = "flow_judgement"
        finding["source"] = "flow_judge"
        finding.setdefault("id", f"flow:{decision_kind}:{state.step_index if state else 0}:{index}")
        finding.setdefault("decision_kind", decision_kind)
        finding.setdefault("target", default_target)
        finding.setdefault("phase", state.phase if state else "")
        finding["decision"] = str(finding.get("decision") or finding.get("action") or "stay").strip().lower()
        finding["status"] = str(finding.get("status") or ("supported" if finding["decision"] in {"allow", "advance", "report", "stop"} else "insufficient")).strip().lower()
        finding["focus_alignment"] = str(finding.get("focus_alignment") or "unclear").strip().lower()
        finding["reason"] = str(finding.get("reason") or finding.get("summary") or "")[:600]
        finding["required_next_step"] = str(finding.get("required_next_step") or finding.get("next_step") or "")[:500]
        finding["confidence"] = str(finding.get("confidence") or "medium")[:40]
        finding["evidence"] = _string_list(finding.get("evidence"), limit=6, item_limit=500)
        finding["evidence_refs"] = _string_list(finding.get("evidence_refs"), limit=8, item_limit=500)
        normalized.append(finding)

    raw_evidence = payload.get("evidence_judgements") or payload.get("evidence_judgments")
    if isinstance(raw_evidence, dict):
        raw_evidence = [raw_evidence]
    if isinstance(raw_evidence, list):
        for index, row in enumerate([item for item in raw_evidence if isinstance(item, dict)][:8], start=1):
            finding = _compact_value(row, limit=2200)
            if not isinstance(finding, dict):
                continue
            finding["type"] = "evidence_judgement"
            finding["source"] = "flow_judge"
            finding.setdefault("id", f"flow-evidence:{decision_kind}:{state.step_index if state else 0}:{index}")
            finding.setdefault("target", default_target)
            finding["evidence"] = _string_list(finding.get("evidence"), limit=6, item_limit=500)
            finding["evidence_refs"] = _string_list(finding.get("evidence_refs"), limit=8, item_limit=500)
            normalized.append(finding)
    return normalized[:12]


def _json_object_from_text(text: str) -> dict[str, Any] | None:
    stripped = str(text or "").strip()
    if not stripped:
        return None
    if stripped.startswith("```"):
        stripped = stripped.strip("`")
        if stripped.lower().startswith("json"):
            stripped = stripped[4:].strip()
    try:
        payload = json.loads(stripped)
        return payload if isinstance(payload, dict) else None
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start >= 0 and end > start:
            try:
                payload = json.loads(stripped[start : end + 1])
                return payload if isinstance(payload, dict) else None
            except json.JSONDecodeError:
                return None
    return None


def _packet_hash(packet: dict[str, Any]) -> str:
    return hashlib.sha1(json.dumps(packet, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _selected_target(state: RunState | None) -> str:
    if state is None:
        return ""
    return str(state.selected_target or state.intent.selected_target or state.intent.target or "").strip()


def _compact_value(value: Any, *, limit: int) -> Any:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    if len(text) <= limit:
        return value
    return {
        "truncated": True,
        "chars": len(text),
        "preview": text[: max(80, limit - 160)],
        "tail": text[-80:],
    }


def _middle_truncated(text: str, *, max_chars: int) -> str:
    value = str(text or "")
    if len(value) <= max_chars:
        return value
    head = max_chars // 2
    tail = max_chars - head
    return value[:head] + f"\n...[truncated {len(value) - max_chars} chars]...\n" + value[-tail:]


def _string_list(value: Any, *, limit: int, item_limit: int) -> list[str]:
    if isinstance(value, str):
        rows = [value]
    elif isinstance(value, list):
        rows = [str(item) for item in value]
    elif value:
        rows = [str(value)]
    else:
        rows = []
    return [item.strip()[:item_limit] for item in rows[:limit] if item.strip()]
