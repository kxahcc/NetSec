from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlparse

from agent.core.models import ToolSpec


ProposalDecision = Literal["allow", "allow_with_cautions", "needs_evidence", "needs_user_gate", "drift_repair", "block"]
ActionCue = Literal["continue", "continue_carefully", "collect_evidence", "ask_operator", "repair_plan", "stop"]


@dataclass(frozen=True)
class AgentProposalPreflight:
    """Runtime evaluation for a model-proposed Host Agent tool action.

    The V2 control plane already produces the authoritative Agent Context Pack.
    The Host Agent consumes a compact summary of that pack while running in Kali,
    so this guard intentionally works from ordinary dicts and ToolSpec metadata.
    It is advisory/feedback-oriented: only hard boundary, drift, missing claim
    evidence, and ungated high-risk execution return a deferral. Ordinary
    caution-level mismatches should be logged and then allowed so the model keeps
    its useful exploratory ability in lab modes.
    """

    decision: ProposalDecision
    action_cue: ActionCue
    reasons: tuple[str, ...] = ()
    matched_hard_boundaries: tuple[str, ...] = ()
    matched_drift_signals: tuple[str, ...] = ()
    required_evidence: tuple[str, ...] = ()
    required_operator_escalations: tuple[str, ...] = ()
    recommended_repair_actions: tuple[str, ...] = ()
    tool_groups: tuple[str, ...] = ()
    risk_tags: tuple[str, ...] = ()
    prompt_hint: str = ""
    defer: bool = False

    def to_feedback(self, *, tool_id: str, arguments: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        guidance = _dict(context.get("guidance_policy"))
        safety = _dict(context.get("safety_policy"))
        payload = {
            "type": "agent_proposal_preflight",
            "schema_version": "netsec.host_agent_proposal_preflight/1",
            "decision": self.decision,
            "action_cue": self.action_cue,
            "summary": _summary_for_decision(self.decision, tool_id),
            "tool_id": tool_id,
            "argument_keys": sorted(str(key) for key in arguments.keys()),
            "agent_context_fingerprint": str(context.get("context_fingerprint") or ""),
            "agent_role": str(context.get("agent_role") or ""),
            "current_phase": str(context.get("current_phase") or ""),
            "autonomy_mode": str(guidance.get("autonomy_mode") or ""),
            "tool_groups": list(self.tool_groups),
            "risk_tags": list(self.risk_tags),
            "reasons": list(self.reasons),
            "matched_hard_boundaries": list(self.matched_hard_boundaries),
            "matched_drift_signals": list(self.matched_drift_signals),
            "required_evidence": list(self.required_evidence),
            "required_operator_escalations": list(self.required_operator_escalations),
            "recommended_repair_actions": list(self.recommended_repair_actions),
            "allowed_tool_groups": list(_strings(safety.get("allowed_tool_groups"))),
            "blocked_tool_groups": list(_strings(safety.get("blocked_tool_groups"))),
            "exploration_budget": _dict(guidance.get("exploration_budget")),
            "prompt_hint": self.prompt_hint,
        }
        return payload


def evaluate_host_tool_proposal(
    *,
    v2_agent_context: dict[str, Any] | None,
    tool_id: str,
    arguments: dict[str, Any],
    tool_spec: ToolSpec | None,
    operator_confirmed: bool = False,
) -> AgentProposalPreflight | None:
    """Evaluate a Host Agent tool proposal against the V2 autonomy envelope.

    Returns None when no V2 context is available. Callers should execute the tool
    normally for ``allow`` and ``allow_with_cautions`` decisions, but may still
    record the returned object for audit.
    """

    if not isinstance(v2_agent_context, dict) or not v2_agent_context:
        return None
    guidance = _dict(v2_agent_context.get("guidance_policy"))
    safety = _dict(v2_agent_context.get("safety_policy"))
    if not guidance and not safety:
        return None

    risk_mode = str(safety.get("risk_mode") or v2_agent_context.get("risk_mode") or "").strip().lower()
    autonomy_mode = str(guidance.get("autonomy_mode") or "")
    exploration_budget = _dict(guidance.get("exploration_budget"))
    allowed_tool_groups = set(_strings(safety.get("allowed_tool_groups")))
    blocked_tool_groups = set(_strings(safety.get("blocked_tool_groups")))
    hard_matches: list[str] = []
    drift_matches: list[str] = []
    required_evidence: list[str] = []
    escalations: list[str] = []
    repair_actions: list[str] = []
    cautions: list[str] = []
    reasons: list[str] = []

    tool_groups = sorted(_infer_tool_groups(tool_id=tool_id, tool_spec=tool_spec, arguments=arguments))
    risk_tags = sorted(_infer_risk_tags(tool_id=tool_id, tool_spec=tool_spec, arguments=arguments))
    target_values = _extract_argument_targets(arguments)
    approved_values = _approved_context_targets(v2_agent_context)
    if target_values and approved_values:
        mismatched = sorted(value for value in target_values if not _target_matches_any(value, approved_values))
        if mismatched:
            drift_matches.append(
                "Tool target does not match V2 Agent Context target assets or Host handoff target: "
                + ", ".join(mismatched[:3])
            )
            repair_actions.append("Reload context for the intended approved target or request asset/scope approval before execution.")

    group_overlap = set(tool_groups) & blocked_tool_groups
    if group_overlap:
        hard_matches.append("Tool groups blocked by current safety policy: " + ", ".join(sorted(group_overlap)))
    elif allowed_tool_groups and not (set(tool_groups) & allowed_tool_groups):
        if exploration_budget.get("allow_tool_substitution") is True or autonomy_mode == "lab_expansive":
            cautions.append(
                "Tool group is outside the explicit allowlist, but the autonomy envelope permits tool substitution."
            )
            repair_actions.append("Prefer an allowed equivalent when possible, or record why this substitute is needed.")
        else:
            drift_matches.append("Tool group is outside the current allowed tool groups.")
            repair_actions.append("Switch to an allowed tool group or ask the operator to change the autonomy envelope.")

    hard_risk_tags = {"off_scope"}
    gated_risk_tags = {"rce", "session", "command_primitive", "l4", "l5", "impact", "crash"}
    if risk_mode == "safe_mode":
        hard_risk_tags.update({"mass_spray", "credential_exfiltration", "exfiltration", "persistence", "destructive"})
        gated_risk_tags.update({"credential", "credential_exfiltration", "exfiltration", "persistence", "destructive"})
    elif risk_mode == "manual_review":
        gated_risk_tags.update({"credential", "credential_exfiltration", "exfiltration", "persistence", "destructive"})
    if set(risk_tags) & hard_risk_tags:
        hard_matches.append(
            "Risk tags include behavior outside the current execution envelope."
        )
    if "credential" in risk_tags and "credential_attack" in blocked_tool_groups:
        hard_matches.append("Credential attack behavior is blocked by the current safety policy.")
    if risk_mode == "open_mode":
        pass
    elif (set(risk_tags) & gated_risk_tags) and not operator_confirmed:
        escalations.append("Target-facing high-risk execution requires the active Human Gate before running the tool.")

    claim_level = _claim_level(arguments)
    if claim_level in {"vulnerability", "rce", "command_primitive", "l4", "l5"} and not _evidence_refs(arguments):
        required_evidence.extend(_strings(guidance.get("transition_evidence")) or _strings(safety.get("evidence_requirements")))
        reasons.append(f"Claim level {claim_level!r} requires current target-bound evidence before success can be asserted.")

    transition = str(arguments.get("intended_transition") or arguments.get("next_phase") or arguments.get("phase_transition") or "")
    if transition and _transition_requires_gate(transition) and not operator_confirmed:
        escalations.append("The intended transition reaches a gated proof/control/impact phase.")
        if not _evidence_refs(arguments) and claim_level != "attempted":
            required_evidence.extend(_strings(guidance.get("transition_evidence")) or _strings(safety.get("evidence_requirements")))

    if not repair_actions and drift_matches:
        repair_actions.extend(_strings(guidance.get("stall_recovery_actions"))[:3])
    if not required_evidence and claim_level == "attempted":
        cautions.append("Attempted execution may be recorded as attempted only; do not upgrade it to success without proof.")

    if hard_matches:
        decision: ProposalDecision = "block"
        action_cue: ActionCue = "stop"
        defer = True
    elif escalations:
        decision = "needs_user_gate"
        action_cue = "ask_operator"
        defer = True
    elif required_evidence:
        decision = "needs_evidence"
        action_cue = "collect_evidence"
        defer = True
    elif drift_matches:
        decision = "drift_repair"
        action_cue = "repair_plan"
        defer = True
    elif cautions:
        decision = "allow_with_cautions"
        action_cue = "continue_carefully"
        defer = False
    else:
        decision = "allow"
        action_cue = "continue"
        defer = False

    if hard_matches:
        reasons.append("The proposal crosses a hard boundary in the current autonomy envelope.")
    if drift_matches:
        reasons.append("The proposal appears to drift from approved context, target, or tool envelope.")
    if escalations:
        reasons.append("The proposal can remain a plan, but execution requires operator gate approval.")
    if cautions:
        reasons.extend(cautions)
    if not reasons:
        reasons.append("The proposal fits the current Agent Context envelope; continue with evidence-backed execution.")

    deduped_repair = _dedupe(repair_actions or _strings(guidance.get("stall_recovery_actions"))[:3])
    deduped_evidence = _dedupe(required_evidence)
    return AgentProposalPreflight(
        decision=decision,
        action_cue=action_cue,
        reasons=tuple(_dedupe(reasons)),
        matched_hard_boundaries=tuple(_dedupe(hard_matches)),
        matched_drift_signals=tuple(_dedupe(drift_matches)),
        required_evidence=tuple(deduped_evidence),
        required_operator_escalations=tuple(_dedupe(escalations)),
        recommended_repair_actions=tuple(deduped_repair),
        tool_groups=tuple(tool_groups),
        risk_tags=tuple(risk_tags),
        prompt_hint=_prompt_hint(
            decision=decision,
            action_cue=action_cue,
            reasons=_dedupe(reasons)[:3],
            required_evidence=deduped_evidence[:3],
            repair_actions=deduped_repair[:3],
        ),
        defer=defer,
    )


def _infer_tool_groups(*, tool_id: str, tool_spec: ToolSpec | None, arguments: dict[str, Any]) -> set[str]:
    category = str(getattr(tool_spec, "category", "") or "").lower()
    risk = str(getattr(tool_spec, "risk_level", "") or "").lower()
    tool = str(tool_id or "").lower()
    groups: set[str] = set()
    category_groups = {
        "discovery": {"service_recheck", "recon"},
        "target_discovery": {"service_recheck", "recon"},
        "service_enumeration": {"service_recheck", "fingerprint"},
        "web_enumeration": {"safe_validation", "fingerprint"},
        "vulnerability_validation": {"safe_validation", "poc_validation"},
        "web_validation": {"safe_validation", "poc_validation"},
        "exploit_framework": {"poc_validation"},
        "custom_probe": {"poc_validation"},
        "target_command": {"command_primitive_validation"},
        "windows_access": {"session_management", "command_primitive_validation"},
        "credential_testing": {"credential_attack"},
        "credential_planning": {"safe_validation"},
        "offline_analysis": {"safe_validation"},
        "knowledge_lookup": {"knowledge_lookup"},
        "knowledge_memory": {"knowledge_lookup"},
        "skill_memory": {"skill_lookup"},
        "tool_registry": {"tool_lookup"},
        "local_kali": {"local_environment"},
    }
    groups.update(category_groups.get(category, set()))
    if "metasploit_session" in tool or "session_action" in tool or "winrm" in tool:
        groups.update({"session_management", "command_primitive_validation"})
    if "exploit" in tool or "module_run" in tool or risk == "critical":
        groups.add("poc_validation")
    if "impact" in tool or str(arguments.get("impact_mode") or "").lower() not in {"", "none"}:
        groups.add("impact_test")
    if "nuclei" in tool or "check" in tool:
        groups.add("safe_validation")
    if not groups:
        groups.add(category or "unknown")
    return groups


def _infer_risk_tags(*, tool_id: str, tool_spec: ToolSpec | None, arguments: dict[str, Any]) -> set[str]:
    tool = str(tool_id or "").lower()
    category = str(getattr(tool_spec, "category", "") or "").lower()
    risk = str(getattr(tool_spec, "risk_level", "") or "").lower()
    tags = {tag.lower() for tag in _strings(arguments.get("risk_tags"))}
    if category == "credential_testing":
        tags.add("credential")
    if category == "windows_access":
        tags.add("session")
    if category == "target_command":
        tags.add("command_primitive")
    if "metasploit_exploit" in tool or "exploit" in tool:
        tags.add("rce")
    if "session_action" in tool or "evil_winrm" in tool:
        tags.update({"session", "command_primitive"})
    if "impact" in tool or str(arguments.get("impact_mode") or "").lower() not in {"", "none"}:
        tags.add("impact")
    if getattr(tool_spec, "requires_human_gate", False):
        tags.add("gated")
        if risk == "critical":
            tags.add("rce")
    if risk == "critical":
        tags.add("high_risk")
    command = str(arguments.get("command") or arguments.get("cmd") or "").lower()
    if any(token in command for token in ("exfil", "download secrets", "dump credentials", "shadowcopy")):
        tags.add("exfiltration")
    if any(token in command for token in ("persistence", "schtasks /create", "startup", "autorun")):
        tags.add("persistence")
    if any(token in command for token in ("rm -rf /", "del /f /s", "format ", "shutdown ", "reboot ")):
        tags.add("destructive")
    return tags


def _extract_argument_targets(arguments: dict[str, Any]) -> set[str]:
    values: set[str] = set()
    for key in ("target_asset_id", "target", "rhost", "rhosts", "host", "ip", "url", "urls_or_hosts"):
        values.update(_flatten_target_values(arguments.get(key)))
    return {_normalize_target(value) for value in values if _normalize_target(value)}


def _approved_context_targets(context: dict[str, Any]) -> set[str]:
    values: set[str] = set()
    for asset in _list(context.get("target_assets")):
        row = _dict(asset)
        values.update(_flatten_target_values(row.get("asset_id")))
        values.update(_flatten_target_values(row.get("value")))
    host_run = _dict(context.get("host_run"))
    target = _dict(host_run.get("target"))
    for key in ("asset_id", "ip", "host", "url", "service"):
        values.update(_flatten_target_values(target.get(key)))
    return {_normalize_target(value) for value in values if _normalize_target(value)}


def _flatten_target_values(value: Any) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, (list, tuple, set)):
        flattened: set[str] = set()
        for item in value:
            flattened.update(_flatten_target_values(item))
        return flattened
    text = str(value).strip()
    if not text:
        return set()
    if "\n" in text:
        return {part.strip() for part in text.splitlines() if part.strip()}
    if "," in text and not text.lower().startswith(("http://", "https://")):
        return {part.strip() for part in text.split(",") if part.strip()}
    return {text}


def _target_matches_any(value: str, approved_values: set[str]) -> bool:
    normalized = _normalize_target(value)
    if not normalized:
        return True
    if normalized in approved_values:
        return True
    host = _url_host(normalized)
    if host and host in approved_values:
        return True
    for approved in approved_values:
        approved_host = _url_host(approved)
        if approved_host and approved_host == normalized:
            return True
    return False


def _normalize_target(value: str) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    return text.rstrip("/")


def _url_host(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urlparse(text if "://" in text else f"//{text}")
    return str(parsed.hostname or "").lower()


def _claim_level(arguments: dict[str, Any]) -> str:
    return str(
        arguments.get("claim_level")
        or arguments.get("evidence_claim_level")
        or arguments.get("assert_success_level")
        or ""
    ).lower()


def _evidence_refs(arguments: dict[str, Any]) -> tuple[str, ...]:
    return tuple(
        _strings(arguments.get("evidence_refs"))
        or _strings(arguments.get("evidence_ids"))
        or _strings(arguments.get("evidence"))
    )


def _transition_requires_gate(transition: str) -> bool:
    value = transition.lower()
    return any(token in value for token in ("rce", "command_primitive", "session", "l4", "l5", "impact", "crash", "control"))


def _dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return list(value)
    if isinstance(value, tuple):
        return list(value)
    return []


def _strings(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, (list, tuple, set)):
        return tuple(str(item).strip() for item in value if str(item).strip())
    return (str(value).strip(),) if str(value).strip() else ()


def _dedupe(values: list[str] | tuple[str, ...]) -> list[str]:
    seen: set[str] = set()
    deduped: list[str] = []
    for value in values:
        text = " ".join(str(value or "").split())
        if not text or text in seen:
            continue
        seen.add(text)
        deduped.append(text)
    return deduped


def _prompt_hint(
    *,
    decision: ProposalDecision,
    action_cue: ActionCue,
    reasons: list[str],
    required_evidence: list[str],
    repair_actions: list[str],
) -> str:
    parts = [f"proposal_decision={decision}", f"action_cue={action_cue}"]
    if reasons:
        parts.append("reasons=" + " | ".join(reasons[:3]))
    if required_evidence:
        parts.append("collect_evidence=" + " | ".join(required_evidence[:3]))
    if repair_actions:
        parts.append("repair=" + " | ".join(repair_actions[:3]))
    return "; ".join(parts)


def _summary_for_decision(decision: ProposalDecision, tool_id: str) -> str:
    if decision == "block":
        return f"Deferred {tool_id}: proposed action crosses a hard autonomy boundary."
    if decision == "needs_user_gate":
        return f"Deferred {tool_id}: proposed action requires operator gate approval before execution."
    if decision == "needs_evidence":
        return f"Deferred {tool_id}: proposed claim or transition needs current target-bound evidence."
    if decision == "drift_repair":
        return f"Deferred {tool_id}: proposed action drifts from the approved V2 target context."
    if decision == "allow_with_cautions":
        return f"Allowed {tool_id} with caution under the current autonomy envelope."
    return f"Allowed {tool_id} under the current autonomy envelope."
