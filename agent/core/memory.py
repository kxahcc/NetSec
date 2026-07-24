from __future__ import annotations

from dataclasses import asdict
from hashlib import sha1
import json
from typing import Any

from agent.core.run_state import RunState, ToolObservation
from agent.core.phases import normalize_phase
from agent.core.tool_registry import ToolRegistry


PHASE_TOOL_HINTS: dict[str, set[str]] = {
    "target_confirmation": {"nmap_host_discovery", "nmap_scan", "nmap_ping_sweep", "arp_scan_discovery", "fping_sweep"},
    "port_discovery": {"nmap_host_discovery", "nmap_service_scan", "nmap_scan", "nmap_ping_sweep", "rustscan_fast_ports", "fscan_intranet_enum", "masscan_fast_ports"},
    "service_enumeration": {
        "nmap_service_scan",
        "nmap_scan",
        "curl_http_probe",
        "whatweb_fingerprint",
        "httpx_probe",
        "smbclient_enum",
        "enum4linux_ng",
        "netexec_protocol_enum",
    },
    "web_enumeration": {"curl_http_probe", "whatweb_fingerprint", "httpx_probe", "nikto_web_scan", "ffuf_content_discovery", "gobuster_content_discovery"},
    "vulnerability_hypothesis": {"searchsploit_lookup", "nuclei_safe_templates", "metasploit_module_search", "metasploit_module_options", "metasploit_workspace_state", "skill_search", "skill_load", "knowledge_search", "knowledge_load"},
    "validation": {"nuclei_safe_templates", "metasploit_check", "metasploit_module_run", "metasploit_console_rpc", "python_probe_runner", "kali_bash_exec", "target_shell_command", "knowledge_search", "knowledge_load"},
    "rce_confirmation": {"metasploit_exploit", "metasploit_session_list", "metasploit_session_action", "metasploit_workspace_state", "python_probe_runner", "kali_bash_exec", "target_shell_command", "netexec_protocol_enum", "evil_winrm_connect_check"},
    "impact_validation": {"metasploit_exploit", "metasploit_session_list", "metasploit_session_action", "metasploit_workspace_state", "python_probe_runner", "kali_bash_exec", "target_shell_command"},
}

FAILURE_WEIGHTS: dict[str, int] = {
    "target_feedback": 18,
    "timeout": 14,
    "arguments": 12,
    "permission": 10,
    "environment": 8,
    "tool_failure": 6,
}

IMPORTANT_TOOL_BONUS = {
    "nmap_scan": 10,
    "nmap_ping_sweep": 8,
    "nmap_service_scan": 10,
    "curl_http_probe": 8,
    "whatweb_fingerprint": 8,
    "searchsploit_lookup": 8,
    "nuclei_safe_templates": 12,
    "metasploit_check": 12,
    "metasploit_module_run": 12,
    "metasploit_workspace_state": 16,
    "metasploit_session_list": 18,
    "metasploit_session_action": 18,
    "metasploit_module_options": 8,
    "metasploit_exploit": 16,
    "knowledge_search": 10,
    "knowledge_load": 8,
    "kali_bash_exec": 14,
    "target_shell_command": 14,
    "netexec_protocol_enum": 12,
}


def select_salient_observations(
    state: RunState,
    registry: ToolRegistry,
    phase: str,
    max_items: int = 5,
) -> list[ToolObservation]:
    scored: list[tuple[int, int, str, ToolObservation]] = []
    phase = normalize_phase(phase, default=phase)
    phase_hints = PHASE_TOOL_HINTS.get(phase, set())
    seen_signatures: set[str] = set()

    for index, observation in enumerate(state.observations):
        signature = observation_signature(observation)
        if signature in seen_signatures:
            continue
        seen_signatures.add(signature)
        score = _score_observation(state, registry, phase, observation, index, phase_hints)
        scored.append((score, index, signature, observation))

    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    selected = [observation for _, _, _, observation in scored[:max_items]]

    latest = state.observations[-1] if state.observations else None
    if latest and latest not in selected:
        selected.insert(0, latest)

    deduped: list[ToolObservation] = []
    seen: set[str] = set()
    for observation in selected:
        signature = observation_signature(observation)
        if signature in seen:
            continue
        seen.add(signature)
        deduped.append(observation)
        if len(deduped) >= max_items:
            break
    return deduped


def select_failure_observations(
    state: RunState,
    registry: ToolRegistry,
    phase: str,
    max_items: int = 5,
) -> list[ToolObservation]:
    failures = [observation for observation in state.observations if observation.failure_category]
    if not failures:
        return []
    phase = normalize_phase(phase, default=phase)
    phase_hints = PHASE_TOOL_HINTS.get(phase, set())
    scored: list[tuple[int, int, str, ToolObservation]] = []
    for index, observation in enumerate(failures):
        score = _score_observation(state, registry, phase, observation, index, phase_hints)
        score += 10
        scored.append((score, index, observation_signature(observation), observation))
    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    selected = [observation for _, _, _, observation in scored[:max_items]]
    deduped: list[ToolObservation] = []
    seen: set[str] = set()
    for observation in selected:
        signature = observation_signature(observation)
        if signature in seen:
            continue
        seen.add(signature)
        deduped.append(observation)
    return deduped


def build_memory_strategy() -> dict[str, Any]:
    return {
        "kind": "salience_ranked_window",
        "recency_bias": "high",
        "phase_bias": "medium",
        "failure_bias": "high",
        "dedupe": True,
        "compression": "custom_stdlib_heuristics",
        "notes": [
            "Keep the latest observation unconditionally.",
            "Rank older observations by phase relevance, failure category, and signal density.",
            "Drop duplicate signatures and low-value noise.",
        ],
    }


def observation_signature(observation: ToolObservation) -> str:
    payload = {
        "tool_id": observation.tool_id,
        "status": observation.status,
        "failure_category": observation.failure_category,
        "summary": observation.summary[:240],
        "findings": list(observation.parsed_findings[:8]),
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return sha1(raw.encode("utf-8")).hexdigest()[:16]


def _score_observation(
    state: RunState,
    registry: ToolRegistry,
    phase: str,
    observation: ToolObservation,
    index: int,
    phase_hints: set[str],
) -> int:
    score = 10 + min(index, 5)
    if observation.status in {"blocked", "invalid_arguments", "missing_binary", "timeout"}:
        score += 6
    if observation.parsed_findings:
        score += 10 + min(len(observation.parsed_findings), 10)
    if observation.failure_category:
        score += FAILURE_WEIGHTS.get(observation.failure_category, 4)
    if observation.tool_id in phase_hints:
        score += 12
    if observation.tool_id in IMPORTANT_TOOL_BONUS:
        score += IMPORTANT_TOOL_BONUS[observation.tool_id]

    visible_tools = {tool.id for tool in registry.list(include_hidden=False)}
    if observation.tool_id in visible_tools:
        score += 2

    text = _observation_text(observation)
    if state.selected_target and state.selected_target in text:
        score += 4
    for hypothesis in state.hypotheses[-5:]:
        if hypothesis.cve and hypothesis.cve in text:
            score += 8
        if hypothesis.service and hypothesis.service.lower() in text.lower():
            score += 4
    if phase in {"validation", "rce_confirmation", "impact_validation"} and observation.tool_id in {
        "searchsploit_lookup",
        "nuclei_safe_templates",
        "metasploit_check",
        "metasploit_module_run",
        "metasploit_exploit",
        "metasploit_session_list",
        "metasploit_session_action",
        "metasploit_workspace_state",
        "knowledge_search",
        "knowledge_load",
        "kali_bash_exec",
        "target_shell_command",
        "netexec_protocol_enum",
    }:
        score += 6
    if phase == "web_enumeration" and observation.tool_id in {"curl_http_probe", "whatweb_fingerprint", "httpx_probe", "ffuf_content_discovery", "gobuster_content_discovery"}:
        score += 6
    return score


def _observation_text(observation: ToolObservation) -> str:
    pieces = [observation.tool_id, observation.status, observation.failure_category or "", observation.summary]
    for finding in observation.parsed_findings[:5]:
        pieces.append(json.dumps(finding, sort_keys=True, ensure_ascii=False, default=str))
    return " ".join(pieces)


def phase_memory_lines(state: RunState, phase: str, max_items: int = 5) -> list[str]:
    phase = normalize_phase(phase, default=phase)
    lines = [f"phase={phase}", f"target={state.selected_target or 'unselected'}"]
    open_services = [service for service in state.services if service.state == "open"]
    lines.append(f"open_services={len(open_services)}")
    if open_services:
        service_bits = []
        for service in open_services[-max_items:]:
            bit = f"{service.port}/{service.protocol}:{service.service}"
            if service.version:
                bit += f" {service.version}"
            service_bits.append(bit)
        lines.append("services=" + ", ".join(service_bits))
    if state.hypotheses:
        hypothesis_bits = []
        for hypothesis in state.hypotheses[-max_items:]:
            bit = hypothesis.id
            if hypothesis.cve:
                bit += f"({hypothesis.cve})"
            bit += f":{hypothesis.status}"
            hypothesis_bits.append(bit)
        lines.append("hypotheses=" + ", ".join(hypothesis_bits))
    if state.next_actions:
        lines.append("next_actions=" + " | ".join(state.next_actions[-max_items:]))
    if state.gates:
        gate = state.gates[-1]
        lines.append(f"last_gate={gate.tool_id}:{gate.confirmed}:{gate.reason[:120]}")
    if state.observations:
        observation = state.observations[-1]
        lines.append(
            "last_observation="
            f"{observation.tool_id}:{observation.status}:{observation.failure_category or 'ok'}"
        )
    return lines


def build_phase_memory(state: RunState, phase: str, max_items: int = 5) -> str:
    return "\n".join(phase_memory_lines(state, phase, max_items=max_items))[:1200]
