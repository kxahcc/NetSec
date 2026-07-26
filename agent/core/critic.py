from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import re
from typing import Any

from agent.core.budget import fit_context_to_budget, resolve_context_token_budget
from agent.core.attack_paths import attack_surface_queue, select_primary_control_path
from agent.core.context import build_runtime_context, prompt_context_from_runtime
from agent.core.models import Scope
from agent.core.prompts import CRITIC_PROMPT, SYSTEM_PROMPT
from agent.core.run_state import RunState
from agent.core.work_orders import pending_discovery_work_orders
from agent.core.tool_registry import ToolRegistry


CONTROL_ACTIONS = {"continue", "phase_change", "request_human_gate", "report", "stop"}


@dataclass(frozen=True)
class HarnessCriticAssessment:
    status: str
    reason: str
    suggested_action: str = "continue"
    suggested_next_phase: str | None = None
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def assess_latest_feedback(state: RunState, feedback: dict[str, Any]) -> HarnessCriticAssessment:
    """Deterministic critic hints before the model-level critic responds."""

    status = str(feedback.get("status") or "")
    failure_category = str(feedback.get("failure_category") or "")
    warnings: list[str] = []

    credential_gap = _credential_candidate_gap(state)
    if credential_gap and _last_control_asks_for_credentials(state):
        return HarnessCriticAssessment(
            status="credential_candidates_required_before_operator_input",
            reason=(
                "The latest control request appears to ask the operator for credentials, but bounded credential "
                f"candidate discovery has not been tried for: {', '.join(credential_gap)}. Planner should call "
                "credential_candidate_query for those services, then try returned credential_id/password_ref values "
                "through registered tools before requesting real external credentials."
            ),
            suggested_action="continue",
            warnings=("credential_candidates_not_exhausted",),
        )

    credential_command_gap = _credential_command_proof_gap(state)
    if credential_command_gap:
        protocol = str(credential_command_gap.get("protocol") or "winrm")
        credential_id = str(credential_command_gap.get("credential_id") or "")
        target = str(credential_command_gap.get("target") or state.selected_target or state.intent.target or "")
        tool_call = {
            "tool_id": "netexec_protocol_enum",
            "arguments": {
                "target": target,
                "protocol": protocol,
                "credential_id": credential_id,
                "command": "whoami",
            },
        }
        if not credential_id:
            tool_call["arguments"] = {
                "target": target,
                "service": protocol,
                "include_defaults": True,
                "include_configured": True,
                "max_candidates": 8,
            }
            tool_call["tool_id"] = "credential_candidate_query"
        return HarnessCriticAssessment(
            status="credential_command_proof_required",
            reason=(
                "Windows credential/access evidence is available, but only host/protocol enumeration has been observed; "
                "that is L3/access evidence, not command primitive or L4. Do not let an older generic proof-loop blocker "
                "or a repairable invalid-argument attempt override this concrete command-proof opportunity. Run a minimal "
                "target command proof next and judge only target-side command output as command_primitive/L4. Exact next tool call: "
                f"{json.dumps(tool_call, ensure_ascii=False, sort_keys=True)}. "
                "Expected proof is output such as whoami/hostname/ipconfig from the selected target, not just SMB/WinRM banners."
            ),
            suggested_action="phase_change",
            suggested_next_phase="rce_confirmation",
            warnings=("credential_command_output_missing",),
        )

    if status in {"blocked", "invalid_arguments"}:
        return HarnessCriticAssessment(
            status="needs_replan",
            reason="The last tool did not produce usable evidence; planner should adjust tool or arguments.",
            suggested_action="continue",
            warnings=(failure_category or status,),
        )

    if status in {"missing_binary", "timeout"}:
        return HarnessCriticAssessment(
            status="needs_recovery",
            reason="The last tool hit an environment or timeout issue; planner should choose retry, fallback, or report the blocker.",
            suggested_action="continue",
            warnings=(failure_category or status,),
        )

    exhausted = _exhausted_path_for_latest_feedback(state, feedback)
    if exhausted is not None and state.summary.l3_validation and state.intent.mode in {"manual_review", "open_mode"} and not state.summary.l4_control:
        return HarnessCriticAssessment(
            status="path_exhausted_switch_required",
            reason=(
                f"Attack path {exhausted.id} ({exhausted.family}/{exhausted.service}) has repeated no-progress evidence: "
                f"{', '.join(exhausted.failure_reasons[-3:]) or 'no_progress'}. "
                "Planner should switch to a different service, credential path, web console path, remote command output, target-readable proof file, OOB callback proof, "
                "session follow-up, or report only if no alternatives remain."
            ),
            suggested_action="continue",
            warnings=("path_exhausted",),
        )

    if state.summary.l3_validation and state.intent.mode == "safe_mode":
        return HarnessCriticAssessment(
            status="gate_boundary",
            reason="L3 attack-surface evidence exists; safe_mode must not run RCE/control or impact actions. Switch to manual_review for Human-Gated proof-loop execution or open_mode for authorized autonomous execution.",
            suggested_action="report",
            warnings=("high_risk_boundary",),
        )

    discovery_gap = _service_discovery_gap(state)
    if (
        discovery_gap
        and not state.attack_surface_focus
        and not state.attack_surface_selection_confirmed
        and state.phase in {"service_enumeration", "web_enumeration", "vulnerability_hypothesis", "validation"}
    ):
        return HarnessCriticAssessment(
            status="service_discovery_coverage_required",
            reason=(
                "Do not advance to RCE/control yet: at least one L3 candidate exists, but target discovery/fingerprinting "
                f"is still partial. Missing coverage: {', '.join(discovery_gap)}. Complete broad TCP discovery or equivalent "
                "follow-up and fingerprint every HTTP/HTTPS/non-standard web host:port before offering the durable L3 attack-surface branch."
            ),
            suggested_action="continue",
            warnings=tuple(discovery_gap[:6]),
        )

    possible_evidence = _latest_feedback_possible_success_evidence(feedback)

    if (
        state.summary.l3_validation
        and state.intent.mode in {"manual_review", "open_mode"}
        and not state.attack_surface_focus
        and not state.attack_surface_selection_confirmed
        and not (state.summary.command_primitive or state.summary.l4_control or state.summary.l5_impact)
        and unresolved_surface_count(state) > 0
        and not possible_evidence
    ):
        return HarnessCriticAssessment(
            status="attack_surface_selection_required",
            reason=(
                "L3 attack-surface evidence exists, but the operator has not selected the active service/CVE/path yet. "
                "Stay in validation/L3 branch selection and present the selectable attack surfaces before starting "
                "channel confirmation, L4, or L5 work."
            ),
            suggested_action="phase_change",
            suggested_next_phase="validation",
            warnings=("operator_focus_required_before_rce_confirmation",),
        )

    if (
        possible_evidence
        and state.summary.l3_validation
        and state.intent.mode in {"manual_review", "open_mode"}
        and not (state.summary.command_primitive or state.summary.l4_control or state.summary.l5_impact)
    ):
        return HarnessCriticAssessment(
            status="model_evidence_judgement_required",
            reason=(
                "Latest feedback appears to contain possible command primitive, L4, or L5 evidence, but the harness state "
                "has not been updated. Do not let an older proof-loop failure override newer evidence. The planner should "
                "inspect the packet/raw artifacts if needed and return control JSON with evidence_judgements, or explicitly "
                f"explain why the evidence is insufficient. Possible evidence hints: {', '.join(possible_evidence[:5])}."
            ),
            suggested_action="phase_change",
            suggested_next_phase=state.phase,
            warnings=("model_evidence_judgement_required",),
        )

    if (
        state.summary.l3_validation
        and state.intent.mode == "open_mode"
        and state.summary.command_primitive
        and not state.operator_control_strategy_confirmed
    ):
        return HarnessCriticAssessment(
            status="post_primitive_operator_direction_required",
            reason=(
                "A command primitive is proven, but the operator has not chosen whether to prioritize feedback-capable L4 "
                "or direct L5 impact. Stay on the post-primitive branch and request/follow that operator direction before "
                "changing to impact validation."
            ),
            suggested_action="phase_change",
            suggested_next_phase=state.phase,
            warnings=("operator_direction_required_after_command_primitive",),
        )

    strategy_id = str((state.operator_control_strategy or {}).get("id") or "").strip()
    if (
        state.summary.l3_validation
        and state.intent.mode == "open_mode"
        and state.summary.command_primitive
        and state.operator_control_strategy_confirmed
        and not state.operator_impact_goal_confirmed
        and (
            strategy_id == "command_primitive_then_impact"
            or (strategy_id == "parallel_minimal_proof" and _parallel_l4_command_objective_completed(state))
        )
    ):
        return HarnessCriticAssessment(
            status="operator_impact_goal_required",
            reason=(
                "A command primitive/control path exists and the operator chose an L5-capable strategy, but the "
                "operator has not selected the concrete impact objective. Do not treat incidental or earlier L5-looking "
                "evidence as the requested final impact; present the impact-goal branch first, then verify the chosen goal."
            ),
            suggested_action="phase_change",
            suggested_next_phase="impact_validation",
            warnings=("operator_impact_goal_required",),
        )
    if (
        state.summary.l3_validation
        and state.intent.mode == "open_mode"
        and state.summary.command_primitive
        and not state.summary.l5_impact
        and state.operator_control_strategy_confirmed
    ):
        return HarnessCriticAssessment(
            status="impact_path_required_from_command_primitive",
            reason=(
                "open_mode has a target command primitive even though a persistent/interactive L4 control channel is missing. "
                "Planner may continue session/control attempts if useful, but should not block L5 on session success; move to impact_validation, "
                "use the proven primitive for a bounded impact action, and verify before/after target state from Kali."
            ),
            suggested_action="phase_change",
            suggested_next_phase="impact_validation",
            warnings=("command_primitive_without_session", "l5_missing"),
        )

    proof_loop = _latest_proof_loop_observation(state)
    if (
        proof_loop
        and state.summary.l3_validation
        and state.intent.mode in {"manual_review", "open_mode"}
        and not state.summary.l4_control
        and not state.summary.command_primitive
    ):
        status = str(proof_loop.get("status") or "unknown")
        reasons = proof_loop.get("failure_reasons") if isinstance(proof_loop.get("failure_reasons"), list) else []
        steps = proof_loop.get("required_next_steps") if isinstance(proof_loop.get("required_next_steps"), list) else []
        return HarnessCriticAssessment(
            status="proof_loop_stage_followup_required",
            reason=(
                "A generic proof loop is already in progress. Continue from the recorded proof stage instead of drifting to broad enumeration. "
                f"Latest proof-loop status={status}; failure_reasons={', '.join(str(item) for item in reasons[:3]) or 'none'}. "
                f"Required next steps: {'; '.join(str(item) for item in steps[:3]) or 'inspect listener/script/trigger evidence, then rerun with a materially fixed proof attempt'}."
            ),
            suggested_action="phase_change",
            suggested_next_phase="rce_confirmation",
            warnings=("proof_loop_followup_required",),
        )

    if state.summary.l3_validation and state.intent.mode in {"manual_review", "open_mode"} and not state.summary.l4_control:
        primary = select_primary_control_path(state, max_items=3)
        unresolved_count = unresolved_surface_count(state)
        primary_text = ""
        if primary.get("active"):
            selected = primary.get("primary") if isinstance(primary.get("primary"), dict) else {}
            priority_tools = primary.get("priority_next_tools") if isinstance(primary.get("priority_next_tools"), list) else []
            primary_text = (
                f" Primary control path: service={selected.get('service') or '-'}, "
                f"status={selected.get('status') or '-'}, cve={selected.get('cve') or '-'}, "
                f"source_tool={selected.get('tool_id') or selected.get('source') or '-'}. "
                f"Priority tools include: {', '.join(str(item) for item in priority_tools[:8])}."
            )
        return HarnessCriticAssessment(
            status="primary_control_path_required",
            reason=(
                f"{state.intent.mode} permits moving from L3 attack surfaces toward L4 control when evidence and registered "
                "tools support it; do not report solely because validation activity occurred. "
                f"Unresolved L3 attack-surface candidates currently visible: {unresolved_count}. "
                "Work through the unresolved L3/control queue. Prefer real session or Kali-initiated remote command output for L4; "
                "if the exploit is blind, try a target-readable proof file or OOB callback to establish a command primitive. In open_mode, a command primitive can drive L5 even if L4 session/control remains missing. Also try materially different "
                "exploit/session/workspace follow-up, payload/listener options, credential candidates, "
                "LLM-built PoC scripts, or another active path until one path reaches hard control evidence or all paths "
                "are genuinely exhausted."
                + primary_text
            ),
            suggested_action="phase_change",
            suggested_next_phase="rce_confirmation",
            warnings=("l4_missing",),
        )

    if state.summary.l4_control and state.intent.mode in {"open_mode", "manual_review"} and not state.summary.l5_impact:
        return HarnessCriticAssessment(
            status="impact_path_required",
            reason=(
                f"{state.intent.mode} has L4 control but L5 impact evidence is still missing. "
                "Planner should move to impact_validation and use the established control primitive when possible, then verify before/after target state from Kali: "
                "service stop/crash/reboot, file/process changes, or network-state changes. Do not report solely because L4 succeeded."
            ),
            suggested_action="phase_change",
            suggested_next_phase="impact_validation",
            warnings=("l5_missing",),
        )

    if state.summary.l1_discovery and state.phase == "port_discovery":
        return HarnessCriticAssessment(
            status="phase_ready",
            reason="Open service evidence exists; service enumeration is now the useful next phase.",
            suggested_action="phase_change",
            suggested_next_phase="service_enumeration",
        )

    if discovery_gap and state.phase in {"service_enumeration", "web_enumeration"}:
        return HarnessCriticAssessment(
            status="service_discovery_coverage_required",
            reason=(
                "Do not advance to vulnerability_hypothesis yet: service discovery is still partial. "
                f"Missing coverage: {', '.join(discovery_gap)}. Complete broad TCP discovery or equivalent "
                "follow-up and fingerprint every HTTP/HTTPS/non-standard web host:port first."
            ),
            suggested_action="continue",
            warnings=tuple(discovery_gap[:6]),
        )

    if _has_versioned_service_evidence(state) and state.phase in {"service_enumeration", "web_enumeration"}:
        return HarnessCriticAssessment(
            status="phase_ready",
            reason=(
                "Versioned service evidence is available; the model should now synthesize evidence-based "
                "vulnerability hypotheses before further validation."
            ),
            suggested_action="phase_change",
            suggested_next_phase="vulnerability_hypothesis",
        )

    return HarnessCriticAssessment(
        status="continue",
        reason="Continue with the safest useful next step based on compact evidence.",
    )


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
    status = _proof_loop_status_from_flags(merged_flags) or str(latest.get("status") or "")
    return {
        "tool_id": latest_tool_id,
        "status": status,
        "latest_status": str(latest.get("status") or ""),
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


def _has_versioned_service_evidence(state: RunState) -> bool:
    for service in state.services:
        if service.state != "open":
            continue
        if service.version or service.product or service.banner:
            return True
    return False


def _service_discovery_gap(state: RunState) -> list[str]:
    if not any(service.state == "open" for service in state.services):
        return []
    observed = list(state.observations)
    full_nmap = any(_observation_is_full_nmap_discovery(observation) for observation in observed)
    fast_scan = any(str(getattr(observation, "tool_id", "") or "") in {"rustscan_fast_ports", "fscan_intranet_enum", "masscan_fast_ports"} for observation in observed)
    targeted_followup = any(_observation_is_targeted_service_followup(observation) for observation in observed)
    pending_orders = pending_discovery_work_orders(state, max_items=8)
    gaps: list[str] = []
    if not full_nmap and any(order.kind == "service_fingerprint" for order in pending_orders):
        gaps.append("full_tcp_or_equivalent_service_discovery")
        if fast_scan and targeted_followup:
            gaps.append("fast_scan_followup_was_targeted_only")
    if any(order.kind == "http_fingerprint" for order in pending_orders):
        gaps.append("per_http_port_fingerprint")
    return gaps


def _observation_is_full_nmap_discovery(observation: Any) -> bool:
    tool_id = str(getattr(observation, "tool_id", "") or "")
    args = getattr(observation, "request_arguments", {}) if hasattr(observation, "request_arguments") else {}
    args = args if isinstance(args, dict) else {}
    if tool_id == "nmap_scan":
        profile = str(args.get("scan_profile") or "").lower()
        ports = args.get("ports")
        return profile == "full_tcp" or (profile in {"service_version", "safe_scripts"} and not ports)
    if tool_id == "nmap_service_scan":
        return not args.get("ports")
    return False


def _observation_is_targeted_service_followup(observation: Any) -> bool:
    tool_id = str(getattr(observation, "tool_id", "") or "")
    args = getattr(observation, "request_arguments", {}) if hasattr(observation, "request_arguments") else {}
    args = args if isinstance(args, dict) else {}
    if tool_id == "nmap_scan":
        profile = str(args.get("scan_profile") or "").lower()
        return profile in {"service_version", "safe_scripts"} and bool(args.get("ports"))
    if tool_id == "nmap_service_scan":
        return bool(args.get("ports"))
    return False


def _http_fingerprint_gap(state: RunState) -> list[int]:
    observed = list(state.observations)
    gaps: list[int] = []
    for service in state.services:
        if service.state != "open" or not _is_http_like_service(service):
            continue
        if not _has_http_fingerprint_observation(observed, service.host, service.port):
            gaps.append(service.port)
    return gaps


def _is_http_like_service(service: Any) -> bool:
    text = " ".join(
        str(getattr(service, key, "") or "")
        for key in ("service", "product", "banner")
    ).lower()
    return int(getattr(service, "port", 0) or 0) in {80, 443, 8080, 8081, 8000, 8008, 8443, 8888, 9000} or any(
        token in text for token in ("http", "https", "www", "web", "jetty", "tomcat", "jboss", "servlet")
    )


def _has_http_fingerprint_observation(observations: list[Any], host: str, port: int) -> bool:
    for observation in observations:
        if str(getattr(observation, "tool_id", "") or "") not in {"curl_http_probe", "whatweb_fingerprint", "httpx_probe"}:
            continue
        args = getattr(observation, "request_arguments", {}) if hasattr(observation, "request_arguments") else {}
        args = args if isinstance(args, dict) else {}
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


def unresolved_surface_count(state: RunState) -> int:
    return len(
        [
            row
            for row in attack_surface_queue(state, max_items=24)
            if str(row.get("status") or "").lower()
            not in {"exhausted", "validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}
            and str(row.get("stage") or "").lower() == "l3_attack_surface"
        ]
    )


def _exhausted_path_for_latest_feedback(state: RunState, feedback: dict[str, Any]) -> Any | None:
    tool_id = _feedback_tool_id(feedback)
    if not tool_id:
        return None
    latest_observation = state.observations[-1] if state.observations else None
    latest_step = state.step_index
    exhausted = [
        path
        for path in state.attack_paths
        if path.status == "exhausted"
        and path.last_tool_id == tool_id
        and (
            path.last_updated_step == latest_step
            or (latest_observation is not None and latest_observation.tool_id == tool_id)
        )
    ]
    if not exhausted:
        return None
    return sorted(exhausted, key=lambda item: item.last_updated_step, reverse=True)[0]


def _feedback_tool_id(feedback: dict[str, Any]) -> str:
    tool_id = str(feedback.get("tool_id") or "").strip()
    if tool_id and tool_id != "tool_call":
        return tool_id
    request_arguments = feedback.get("request_arguments")
    if isinstance(request_arguments, dict):
        nested = str(request_arguments.get("tool_id") or "").strip()
        if nested:
            return nested
    tool_call = feedback.get("tool_call")
    if isinstance(tool_call, dict):
        nested = str(tool_call.get("tool_id") or "").strip()
        if nested:
            return nested
    return tool_id


def _latest_feedback_possible_success_evidence(feedback: dict[str, Any]) -> list[str]:
    try:
        text = json.dumps(feedback, ensure_ascii=False, sort_keys=True, default=str)
    except TypeError:
        text = str(feedback)
    lowered = text.lower()
    checks = (
        ("meterpreter/session", ("meterpreter", "session opened", "type: meterpreter", "command shell session")),
        ("session tunnel", ("tunnel:", "via: exploit", "administrator @", "nt authority")),
        ("target command output", ("remote command output", "metasploit_session_action", "whoami", "hostname", "ipconfig")),
        ("target callback/proof path", ("get /l4-", "proof callback", "callback seen", "oob_request_or_callback_seen")),
        ("payload/class fetch", (".class", "get /exploit.class", "class fetch", "payload fetch")),
        ("before/after impact", ("before", "after", "open->closed", "open -> closed", "service stopped", "impact observed")),
    )
    hints: list[str] = []
    for label, tokens in checks:
        if any(token in lowered for token in tokens):
            hints.append(label)
    return hints


def _last_control_asks_for_credentials(state: RunState) -> bool:
    action = str(state.last_control_action or "").strip().lower()
    reason = str(state.last_control_reason or "").strip().lower()
    if action not in {"request_human_gate", "report", "stop"}:
        return False
    ask_tokens = (
        "operator-provided credential",
        "operator provided credential",
        "operator password",
        "human-provided credential",
        "human provided credential",
        "provide credentials",
        "provide a password",
        "need valid credentials",
        "need a valid password",
        "missing valid credential",
        "no credential source",
        "blocked by missing credentials",
        "blocked only by missing credentials",
    )
    return any(token in reason for token in ask_tokens)


def _credential_candidate_gap(state: RunState) -> list[str]:
    open_ports = {service.port for service in state.services if service.state == "open"}
    services: list[str] = []
    if 445 in open_ports:
        services.append("smb")
    if 5985 in open_ports or 5986 in open_ports:
        services.append("winrm")
    if 3389 in open_ports:
        services.append("rdp")
    if _last_control_mentions_service(state, "http") and any(_is_http_auth_candidate(service) for service in state.services if service.state == "open"):
        services.append("http")
    if not services:
        return []
    queried = set()
    exhausted = set()
    tried_tools = {observation.tool_id for observation in state.observations}
    for observation in state.observations:
        if observation.tool_id != "credential_candidate_query":
            continue
        for finding in observation.parsed_findings:
            service = str(finding.get("service") or "").strip()
            if service:
                queried.add(service)
                if int(finding.get("candidate_count") or 0) <= 0:
                    exhausted.add(service)
    missing = []
    for service in services:
        if service in queried:
            continue
        if service == "smb" and tried_tools.intersection({"smbclient_enum", "enum4linux_ng", "netexec_protocol_enum"}):
            # Anonymous/default SMB paths have already been exercised; avoid
            # repeating a generic credential reminder unless the model asked
            # for a concrete credential source.
            if not _last_control_mentions_service(state, "smb"):
                continue
        if service == "http" and not _last_control_mentions_service(state, "http"):
            continue
        if service in exhausted:
            continue
        missing.append(service)
    return missing


def _credential_command_proof_gap(state: RunState) -> dict[str, str] | None:
    if not state.summary.l3_validation:
        return None
    if state.intent.mode not in {"manual_review", "open_mode"}:
        return None
    if not _active_focus_allows_windows_command_proof(state):
        return None
    if state.summary.command_primitive or state.summary.l4_control or state.summary.l5_impact:
        return None
    target = (state.selected_target or state.intent.selected_target or state.intent.target or "").strip()
    if not target:
        return None
    protocol = _preferred_command_proof_protocol(state)
    if not protocol:
        return None
    has_access_signal = _has_windows_access_signal(state, target=target, protocol=protocol)
    credential_id = _best_windows_credential_id(state, protocol=protocol)
    if not has_access_signal and not credential_id:
        return None
    return {"target": target, "protocol": protocol, "credential_id": credential_id}


def _active_focus_allows_windows_command_proof(state: RunState) -> bool:
    focus = state.attack_surface_focus if isinstance(state.attack_surface_focus, dict) else {}
    if not focus:
        return True
    text = json.dumps(focus, ensure_ascii=False, sort_keys=True, default=str).lower()
    if any(token in text for token in ("cve-2021-44228", "log4j", "log4shell", "jndi", "8080")):
        return False
    if any(token in text for token in ("cve-2023-46604", "activemq", "openwire", "61616")):
        return False
    return any(token in text for token in ("winrm", "5985", "5986", "smb", "445", "rdp", "3389", "credential", "windows"))


def _preferred_command_proof_protocol(state: RunState) -> str:
    open_ports = {service.port for service in state.services if service.state == "open"}
    observation_text = _state_observation_text(state).lower()
    if 5985 in open_ports or 5986 in open_ports or re.search(r"(?im)^winrm\s+\d+\.\d+\.\d+\.\d+\s+598[56]\b", observation_text):
        return "winrm"
    if 445 in open_ports or re.search(r"(?im)^smb\s+\d+\.\d+\.\d+\.\d+\s+445\b", observation_text):
        return "smb"
    return ""


def _has_windows_access_signal(state: RunState, *, target: str, protocol: str) -> bool:
    for observation in state.observations:
        text = " ".join(
            part
            for part in (
                observation.summary,
                json.dumps(observation.request_arguments, ensure_ascii=False, sort_keys=True, default=str)
                if observation.request_arguments
                else "",
            )
            if part
        ).lower()
        if target.lower() not in text and target:
            # Parsed findings may carry the target even when the compact summary omits it.
            pass
        for finding in observation.parsed_findings:
            finding_type = str(finding.get("type") or "")
            service = str(finding.get("service") or finding.get("protocol") or "").strip().lower()
            host = str(finding.get("host") or finding.get("target") or "").strip()
            raw = str(finding.get("raw") or "").lower()
            if host and target and host != target:
                continue
            if finding_type == "access_check" and bool(finding.get("credential_valid")):
                if not service or service == protocol or service in {"windows", "smb"}:
                    return True
            if finding_type == "windows_enum" and protocol in {service, raw.split(" ", 1)[0].lower()}:
                if "pwn3d!" in raw or "[+]" in raw:
                    return True
        if observation.tool_id == "netexec_protocol_enum" and protocol in text and ("pwn3d!" in text or "[+]" in text):
            return True
    return False


def _best_windows_credential_id(state: RunState, *, protocol: str) -> str:
    candidates: list[tuple[int, str]] = []
    preferred_by_protocol = {
        "winrm": ("windows_administrator_admin", "windows_admin_admin", "env_netsec_winrm_password"),
        "smb": ("windows_administrator_admin", "windows_admin_admin", "smb_anonymous", "env_netsec_smb_password"),
    }
    preferred = preferred_by_protocol.get(protocol, ())
    for observation in state.observations:
        for finding in observation.parsed_findings:
            if str(finding.get("type") or "") == "credential_candidate_result":
                service = str(finding.get("service") or "").strip().lower()
                ids = [str(item) for item in finding.get("credential_ids") or [] if str(item).strip()]
                rows = finding.get("candidates") if isinstance(finding.get("candidates"), list) else []
                for row in rows:
                    if isinstance(row, dict) and row.get("credential_id"):
                        ids.append(str(row.get("credential_id")))
                for credential_id in ids:
                    score = _credential_id_score(credential_id, protocol=protocol, service=service, preferred=preferred)
                    if score >= 0:
                        candidates.append((score, credential_id))
            request_credential = str(observation.request_arguments.get("credential_id") or "").strip()
            if request_credential:
                score = _credential_id_score(request_credential, protocol=protocol, service="", preferred=preferred)
                if score >= 0:
                    candidates.append((score + 5, request_credential))
    text = _state_observation_text(state)
    for credential_id in sorted(set(re.findall(r"\b(?:windows_administrator_admin|windows_admin_admin|windows_administrator_empty|smb_anonymous|env_netsec_[a-z0-9_]+)\b", text))):
        score = _credential_id_score(credential_id, protocol=protocol, service="", preferred=preferred)
        if score >= 0:
            candidates.append((score, credential_id))
    if not candidates:
        return ""
    candidates.sort(key=lambda item: (-item[0], item[1]))
    return candidates[0][1]


def _credential_id_score(credential_id: str, *, protocol: str, service: str, preferred: tuple[str, ...]) -> int:
    credential_id = credential_id.strip()
    if not credential_id:
        return -1
    if protocol != "smb" and credential_id == "smb_anonymous":
        return -1
    if service and service not in {protocol, "windows", "smb", "generic", "lab"}:
        return -1
    if credential_id in preferred:
        return 100 - preferred.index(credential_id)
    if credential_id.startswith("env_netsec_"):
        return 80
    if credential_id.startswith("windows_"):
        return 70
    if protocol == "smb" and credential_id == "smb_anonymous":
        return 10
    return 0


def _state_observation_text(state: RunState) -> str:
    pieces: list[str] = []
    for observation in state.observations[-30:]:
        pieces.append(str(observation.summary or ""))
        if observation.request_arguments:
            pieces.append(json.dumps(observation.request_arguments, ensure_ascii=False, sort_keys=True, default=str))
        for finding in observation.parsed_findings:
            pieces.append(json.dumps(finding, ensure_ascii=False, sort_keys=True, default=str))
    return "\n".join(piece for piece in pieces if piece)


def _last_control_mentions_service(state: RunState, service: str) -> bool:
    text = f"{state.last_control_action} {state.last_control_reason}".lower()
    aliases = {
        "smb": ("smb", "445", "cifs", "psexec"),
        "winrm": ("winrm", "5985", "5986"),
        "rdp": ("rdp", "3389"),
        "http": ("http", "https", "web", "login", "basic auth", "form auth"),
    }
    return any(token in text for token in aliases.get(service, (service,)))


def _is_http_auth_candidate(service: Any) -> bool:
    if service.port in {5985, 5986}:
        return False
    text = " ".join(
        str(getattr(service, key, "") or "")
        for key in ("service", "product", "banner")
    ).lower()
    return any(token in text for token in ("http", "https", "www", "web"))


def build_critic_messages(
    state: RunState,
    scope: Scope,
    registry: ToolRegistry,
    feedback: dict[str, Any],
    assessment: HarnessCriticAssessment,
    *,
    session_index: dict[str, Any] | None = None,
    kali_shell_state: dict[str, Any] | None = None,
    max_steps: int,
    remaining_steps: int,
    token_budget: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    resolved_budget = resolve_context_token_budget(explicit_budget=token_budget)
    context, budget_report = fit_context_to_budget(
        build_runtime_context(
            state,
            scope,
            registry,
            session_index=session_index,
            kali_shell_state=kali_shell_state,
            max_steps=max_steps,
            remaining_steps=remaining_steps,
        ),
        token_budget=resolved_budget,
    )
    prompt_context = prompt_context_from_runtime(context)
    payload = {
        "role": "critic",
        "task": (
            "Review the latest tool feedback and decide whether to continue, change phase, "
            "request a human gate, report, or stop. Do not call tools in this role."
        ),
        "harness_assessment": assessment.to_dict(),
        "latest_tool_feedback": feedback,
        "runtime_context": prompt_context,
        "context_budget": budget_report.to_dict(),
        "response_contract": {
            "format": "Return only compact JSON.",
            "schema": {
                "action": "continue|phase_change|request_human_gate|report|stop",
                "reason": "short reason",
                "next_phase": "optional when action is phase_change",
                "tool_id": "optional when requesting a gate",
                "risk_level": "optional when requesting a gate",
                "target": "optional when requesting a gate",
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
                        "summary": "one sentence explaining the proof level judgement",
                        "evidence": ["short concrete evidence snippets from tool output or artifact"],
                        "evidence_refs": ["tool:<tool_id> or raw artifact path"],
                        "evidence_source": "target_origin_callback|target_command_output|target_readback|metasploit_session|before_after_state_change|operator_visual_confirmation|other",
                        "target_side_evidence": "boolean",
                        "confidence": "high|medium|low",
                    }
                ],
            },
        },
    }
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT + "\n\n" + CRITIC_PROMPT},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
    ]
    return messages, payload


def parse_control_json(message: dict[str, Any]) -> dict[str, Any] | None:
    content = str(message.get("content") or "").strip()
    if not content:
        return None
    for candidate in _iter_json_candidates(content):
        try:
            payload = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        action = str(payload.get("action") or "").strip()
        if action in CONTROL_ACTIONS:
            return payload
        if _payload_has_model_state_update(payload):
            payload = dict(payload)
            payload["action"] = "continue"
            payload.setdefault("reason", "Model returned structured state/evidence updates.")
            return payload
    return None


def _payload_has_model_state_update(payload: dict[str, Any]) -> bool:
    for key in (
        "hypotheses",
        "service_judgements",
        "service_judgments",
        "evidence_judgements",
        "evidence_judgments",
        "model_evidence_judgements",
        "model_evidence_judgments",
        "command_primitive_evidence",
        "l4_control_evidence",
        "l5_impact_evidence",
    ):
        if key in payload:
            return True
    return False


def _iter_json_candidates(content: str) -> list[str]:
    candidates: list[str] = []

    stripped = content.strip()
    if stripped:
        candidates.append(stripped)

    candidates.extend(_extract_fenced_blocks(content))
    candidates.extend(_extract_balanced_objects(content))

    seen: set[str] = set()
    deduped: list[str] = []
    for candidate in candidates:
        candidate = candidate.strip()
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        deduped.append(candidate)
    return deduped


def _extract_fenced_blocks(content: str) -> list[str]:
    import re

    matches = re.findall(r"```(?:json)?\s*(.*?)\s*```", content, flags=re.IGNORECASE | re.DOTALL)
    return [match.strip() for match in matches if match.strip()]


def _extract_balanced_objects(content: str) -> list[str]:
    candidates: list[str] = []
    start: int | None = None
    depth = 0
    in_string = False
    escape = False

    for index, char in enumerate(content):
        if start is None:
            if char == "{":
                start = index
                depth = 1
                in_string = False
                escape = False
            continue

        if escape:
            escape = False
            continue

        if char == "\\" and in_string:
            escape = True
            continue

        if char == '"':
            in_string = not in_string
            continue

        if in_string:
            continue

        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0 and start is not None:
                candidates.append(content[start : index + 1])
                start = None

    return candidates
