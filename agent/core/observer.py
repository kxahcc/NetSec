from __future__ import annotations

from datetime import datetime, timezone
from dataclasses import asdict
import re
from typing import Any

from agent.core.attack_paths import _normalize_service_hint, update_attack_paths
from agent.core.memory import build_phase_memory
from agent.core.models import ToolOutput
from agent.core.observation_packet import build_observation_packet
from agent.core.phases import normalize_phase
from agent.core.prompt_slimming import compact_observation_for_prompt
from agent.core.tool_result_envelope import (
    build_tool_result_envelope,
    compact_tool_result_envelope,
    refresh_observation_envelope_lifecycle,
)
from agent.core.run_state import (
    ControlProofAttempt,
    HumanGateRecord,
    FlowJudgement,
    ModelEvidenceJudgement,
    RunState,
    ServiceJudgement,
    ServiceFinding,
    TargetCandidate,
    ToolObservation,
    VulnerabilityHypothesis,
)
from agent.core.work_orders import refresh_work_orders


def observe_tool_output(state: RunState, output: ToolOutput) -> ToolObservation:
    observation = ToolObservation(
        tool_id=output.tool_id,
        status=output.status,
        command=list(output.command),
        returncode=output.returncode,
        summary=output.summary,
        parsed_findings=[dict(item) for item in output.parsed_findings],
        failure_category=_failure_category(output),
        artifact_paths=list(output.artifact_paths),
        request_arguments=dict(output.request_arguments),
    )
    observation.observation_packet = build_observation_packet(output, observation)
    observation.tool_result_envelope = build_tool_result_envelope(
        output,
        observation,
        run_id=state.run_id,
        agent_role="host_pentest",
        worker_kind="host_tool_runtime",
    ).model_dump(mode="json")
    observation.observation_packet["tool_result_envelope"] = compact_tool_result_envelope(
        observation.tool_result_envelope
    )
    prompt_observation = compact_observation_for_prompt(observation)
    state.observations.append(prompt_observation)
    refresh_observation_envelope_lifecycle(state.observations)
    state.tool_exec_count += 1

    for finding in output.parsed_findings:
        _apply_finding(state, dict(finding), output.tool_id)

    update_attack_paths(state, output, observation)
    refresh_work_orders(state)
    _refresh_summary(state)
    _refresh_next_actions(state)
    _refresh_phase_memory(state)
    return prompt_observation


def refresh_state_derived_fields(state: RunState) -> None:
    """Recompute derived state after loading or mutating a checkpoint."""

    refresh_work_orders(state)
    _refresh_summary(state)
    _refresh_next_actions(state)
    _refresh_phase_memory(state)


def apply_control_payload(state: RunState, payload: dict[str, Any]) -> str:
    action = str(payload.get("action") or "").strip()
    next_phase = normalize_phase(payload.get("next_phase"), default="")
    reason = str(payload.get("reason") or "").strip()

    if reason:
        state.next_actions = [reason]
        state.last_control_reason = reason
    state.last_control_action = action

    if action == "phase_change" and next_phase:
        if state.phase not in state.completed_phases:
            state.completed_phases.append(state.phase)
        state.phase = next_phase

    _merge_model_hypotheses(state, payload.get("hypotheses"))
    _merge_model_service_judgements(state, payload.get("service_judgements"))
    _merge_flow_judgements(state, _extract_flow_judgement_payloads(payload))
    _merge_model_evidence_judgements(state, _extract_model_evidence_judgement_payloads(payload), source="model_control_payload")
    refresh_work_orders(state)
    _refresh_summary(state)
    if not reason:
        _refresh_next_actions(state)
    _refresh_phase_memory(state)
    return action


def apply_flow_judgements(state: RunState, payload: dict[str, Any]) -> None:
    _merge_flow_judgements(state, _extract_flow_judgement_payloads(payload))
    _merge_model_evidence_judgements(state, _extract_model_evidence_judgement_payloads(payload), source="flow_judge")
    refresh_work_orders(state)
    _refresh_summary(state)
    _refresh_next_actions(state)
    _refresh_phase_memory(state)


def _apply_finding(state: RunState, finding: dict[str, Any], source_tool: str) -> None:
    finding_type = finding.get("type")
    if finding_type == "target_candidate":
        _merge_candidate(state, TargetCandidate(**_strip_type(finding)))
        return
    if finding_type == "service":
        _merge_service(state, ServiceFinding(**_strip_type(finding)))
        return
    if finding_type in {"http_response", "web_fingerprint", "httpx_probe", "content_discovery", "web_scan_finding"}:
        _apply_web_hint(state, finding, source_tool)
        return
    if finding_type == "windows_enum":
        _apply_windows_enum_hint(state, finding, source_tool)
        return
    if finding_type in {"exploitdb_result", "nuclei_result"}:
        _apply_validation_hint(state, finding)
        return
    if finding_type == "vulnerability_hypothesis":
        _apply_vulnerability_hypothesis(state, finding)
        return
    if finding_type == "service_l2_judgement":
        _apply_service_l2_judgement(state, finding, source_tool)
        return
    if finding_type == "validation_result":
        _apply_validation_result(state, finding)
        return
    if finding_type == "skill_search_result":
        _apply_skill_search_hint(state, finding, source_tool)
        return
    if finding_type == "skill_load_result":
        _apply_skill_load_hint(state, finding)
        return
    if finding_type == "knowledge_search_result":
        _apply_knowledge_search_hint(state, finding, source_tool)
        return
    if finding_type == "knowledge_load_result":
        _apply_knowledge_load_hint(state, finding)
        return
    if finding_type == "credential_candidate_result":
        _apply_credential_candidate_hint(state, finding)
        return
    if finding_type == "metasploit_search_result":
        _apply_metasploit_search_hint(state, finding)
        return
    if finding_type == "metasploit_module_info":
        _apply_metasploit_module_info(state, finding)
        return
    if finding_type == "metasploit_check_result":
        _apply_metasploit_check_result(state, finding)
        return
    if finding_type == "metasploit_session":
        _apply_metasploit_session(state, finding)
        return
    if finding_type == "metasploit_payload_delivery":
        _apply_metasploit_payload_delivery(state, finding)
        return
    if finding_type == "metasploit_command_proof_pending":
        _apply_metasploit_command_proof_pending(state, finding)
        return
    if finding_type == "access_check":
        _apply_access_check(state, finding)
        return
    if finding_type == "target_command_result":
        _apply_target_command_result(state, finding)
        return
    if finding_type == "kali_bash_result":
        _apply_kali_bash_result(state, finding)
        return
    if finding_type == "kali_bash_unmanaged_background_hint":
        _apply_kali_bash_unmanaged_background_hint(state, finding)
        return
    if finding_type == "kali_bash_listener_state":
        _apply_kali_bash_listener_state(state, finding)
        return
    if finding_type == "proof_loop_observation":
        _apply_proof_loop_observation(state, finding)
        return
    if finding_type == "llm_structured_extraction_candidate":
        _apply_llm_structured_extraction_candidate(state, finding, source_tool)
        return
    if finding_type == "tool_dependency_missing":
        _apply_tool_dependency_missing(state, finding)
        return
    if finding_type == "tool_exec_failure_feedback":
        _apply_tool_exec_failure_feedback(state, finding)
        return
    if finding_type == "llm_tool_output_analysis":
        _apply_llm_tool_output_analysis(state, finding)
        return
    if finding_type in {"flow_judgement", "flow_judgment", "flow_state_judgement", "flow_state_judgment"}:
        _apply_flow_judgement(state, finding)
        return
    if finding_type in {"evidence_judgement", "evidence_judgment", "model_evidence_judgement", "model_evidence_judgment"}:
        _apply_model_evidence_judgement(state, finding, source_tool)
        return


def _merge_candidate(state: RunState, candidate: TargetCandidate) -> None:
    for existing in state.candidates:
        if existing.host == candidate.host:
            existing.score = max(existing.score, candidate.score)
            existing.reasons = sorted(set(existing.reasons + candidate.reasons))
            existing.open_ports = sorted(set(existing.open_ports + candidate.open_ports))
            existing.services = sorted(set(existing.services + candidate.services))
            existing.confirmed = existing.confirmed or candidate.confirmed
            return
    state.candidates.append(candidate)


def has_l2_candidate_evidence(state: RunState) -> bool:
    if state.hypotheses or state.service_judgements:
        return True
    return False


def _merge_service(state: RunState, service: ServiceFinding) -> None:
    for index, existing in enumerate(state.services):
        if existing.host == service.host and existing.port == service.port and existing.protocol == service.protocol:
            state.services[index] = _prefer_service(existing, service)
            break
    else:
        state.services.append(service)

    if service.state == "open":
        _merge_candidate(
            state,
            TargetCandidate(
                host=service.host,
                open_ports=[service.port],
                services=[service.service],
                score=_service_score(service),
                reasons=[f"{service.port}/{service.protocol} {service.service}"],
                confirmed=state.selected_target == service.host,
            ),
        )

def _apply_web_hint(state: RunState, finding: dict[str, Any], source_tool: str) -> None:
    target = state.selected_target or state.intent.selected_target or state.intent.target or ""
    if finding.get("type") in {"content_discovery", "web_scan_finding"} and target:
        signal = str(finding.get("url") or finding.get("path") or finding.get("raw") or "").strip()
        if signal:
            state.summary.notes.append(f"{source_tool} web signal: {signal[:120]}")


def _apply_windows_enum_hint(state: RunState, finding: dict[str, Any], source_tool: str) -> None:
    target = state.selected_target or state.intent.selected_target or state.intent.target or str(finding.get("host") or "")
    if not target:
        return
    raw = " ".join(str(value) for value in finding.values())
    services: list[str] = []
    if "smb" in raw.lower() or source_tool in {"enum4linux_ng", "netexec_protocol_enum"}:
        services.append("smb")
    _merge_candidate(
        state,
        TargetCandidate(
            host=target,
            services=services,
            score=8 + (6 if services else 0),
            reasons=[f"{source_tool} Windows enumeration signal"],
            confirmed=state.selected_target == target,
        ),
    )


def _apply_validation_hint(state: RunState, finding: dict[str, Any]) -> None:
    text = " ".join(str(value) for value in finding.values())
    cve = str(finding.get("cve") or _find_cve(text) or "").strip().upper() or None
    severity = str(finding.get("severity") or "").strip().lower()
    positive = cve and severity in {"medium", "high", "critical"}
    matched = False
    for hypothesis in state.hypotheses:
        if _finding_matches_hypothesis(finding, hypothesis, text=text, cve=cve):
            hypothesis.status = "validated" if positive else "validation_evidence_seen"
            hypothesis.evidence.append(text[:300])
            matched = True
    if matched and positive:
        state.summary.l3_validation = True
        state.summary.notes.append(f"L3 attack-surface evidence seen from {finding.get('type', 'tool')}: {text[:160]}")


def _apply_validation_result(state: RunState, finding: dict[str, Any]) -> None:
    if _validation_result_conflicts_with_selected_focus(state, finding):
        note = (
            "Ignored validation result that conflicts with operator-selected attack-surface focus: "
            f"{finding.get('service') or ''} {finding.get('cve') or ''}".strip()
        )
        if note not in state.summary.notes:
            state.summary.notes.append(note)
        return
    service = str(finding.get("service") or "").strip().lower()
    status = str(finding.get("status") or "attempted").strip().lower()
    text = str(finding.get("summary") or finding.get("raw") or " ".join(str(value) for value in finding.values()))
    cve = str(finding.get("cve") or _find_cve(text) or "").strip().upper() or None
    positive = status in {"validated_positive", "confirmed", "vulnerable"}
    evidence_status = "validated" if positive else status or "attempted"

    if positive:
        state.summary.l3_validation = True
    matched = False
    for hypothesis in state.hypotheses:
        if _validation_matches_hypothesis(finding, hypothesis, text=text, service=service):
            if positive or hypothesis.status == "hypothesis":
                hypothesis.status = evidence_status
            if text:
                hypothesis.evidence.append(text[:300])
            matched = True

    if not matched and service and (state.selected_target or state.intent.selected_target or state.intent.target):
        target = state.selected_target or state.intent.selected_target or state.intent.target or ""
        _merge_hypothesis(
            state,
            VulnerabilityHypothesis(
                id=cve or f"{service}-validation-{len(state.hypotheses) + 1}",
                target=target,
                service=service,
                title=str(finding.get("title") or f"{service} attack-surface evidence"),
                cve=cve,
                severity=str(finding.get("severity") or "unknown"),
                rationale=text[:300],
                evidence=[text[:300]] if text else [],
                status=evidence_status,
            ),
        )

    note = f"L3 attack-surface validation activity recorded for {service or 'unknown'}: {status}"
    if note not in state.summary.notes:
        state.summary.notes.append(note)


def _apply_vulnerability_hypothesis(state: RunState, finding: dict[str, Any]) -> None:
    target = str(
        finding.get("target")
        or finding.get("host")
        or state.selected_target
        or state.intent.selected_target
        or state.intent.target
        or ""
    ).strip()
    service = str(finding.get("service") or "").strip().lower()
    cve = str(finding.get("cve") or _find_cve(" ".join(str(value) for value in finding.values())) or "").strip().upper() or None
    title = str(finding.get("title") or cve or "LLM-assisted vulnerability hypothesis").strip()
    rationale = str(finding.get("rationale") or finding.get("summary") or "").strip()
    evidence_items = finding.get("evidence") if isinstance(finding.get("evidence"), list) else []
    evidence = [str(item)[:300] for item in evidence_items if str(item).strip()]
    if not evidence and rationale:
        evidence = [rationale[:300]]
    if not target or not service:
        return
    hypothesis = VulnerabilityHypothesis(
        id=str(finding.get("id") or cve or title),
        target=target,
        service=service,
        title=title,
        cve=cve,
        severity=str(finding.get("severity") or "unknown"),
        rationale=rationale[:500],
        evidence=evidence,
        status=str(finding.get("status") or "hypothesis"),
    )
    _merge_hypothesis(state, hypothesis)
    note = f"LLM-assisted hypothesis recorded for {service}: {cve or title}"
    if note not in state.summary.notes:
        state.summary.notes.append(note)
    next_goal = str(finding.get("recommended_next_goal") or "").strip()
    if next_goal and next_goal not in state.next_actions:
        state.next_actions.append(next_goal)


def _apply_service_l2_judgement(state: RunState, finding: dict[str, Any], source_tool: str) -> None:
    target = str(
        finding.get("target")
        or finding.get("host")
        or state.selected_target
        or state.intent.selected_target
        or state.intent.target
        or ""
    ).strip()
    service = str(finding.get("service") or "").strip().lower()
    try:
        port = int(finding.get("port")) if finding.get("port") not in (None, "") else None
    except (TypeError, ValueError):
        port = None
    if not target:
        return
    evidence_items = finding.get("evidence") if isinstance(finding.get("evidence"), list) else []
    evidence = [str(item)[:300] for item in evidence_items if str(item).strip()]
    judgement = ServiceJudgement(
        id=str(finding.get("id") or f"l2:{target}:{port or service or 'service'}"),
        target=target,
        port=port,
        protocol=str(finding.get("protocol") or "tcp"),
        service=service,
        status=str(finding.get("status") or "judged"),
        rationale=str(finding.get("rationale") or finding.get("summary") or "")[:500],
        evidence=evidence,
        recommended_next_goal=str(finding.get("recommended_next_goal") or "")[:300],
        source=str(finding.get("source") or source_tool),
    )
    _merge_service_judgement(state, judgement)
    note = f"L2 service judgement recorded for {service or port or target}: {judgement.status}"
    if note not in state.summary.notes:
        state.summary.notes.append(note)
    if judgement.recommended_next_goal and judgement.recommended_next_goal not in state.next_actions:
        state.next_actions.append(judgement.recommended_next_goal)


def _apply_tool_dependency_missing(state: RunState, finding: dict[str, Any]) -> None:
    binary = str(finding.get("binary") or finding.get("command") or "").strip()
    suffix = f": {binary}" if binary else ""
    note = f"Local tool dependency missing{suffix}; this is not target validation or L3 evidence."
    if note not in state.summary.notes:
        state.summary.notes.append(note)
    action = "Install the missing local tool, choose a registered alternative, or use a different proof method before treating the target path as validated."
    if action not in state.next_actions:
        state.next_actions.append(action)


def _apply_tool_exec_failure_feedback(state: RunState, finding: dict[str, Any]) -> None:
    failure_class = str(finding.get("failure_class") or "").strip()
    tool_id = str(finding.get("tool_id") or "").strip()
    note = f"Tool execution repair needed for {tool_id or 'tool'}: {failure_class or 'tool_failure'}."
    if note not in state.summary.notes:
        state.summary.notes.append(note)
    guidance = finding.get("repair_guidance") if isinstance(finding.get("repair_guidance"), list) else []
    if guidance:
        action = str(guidance[0])
    else:
        action = "Repair the failed tool/script/command using stderr/stdout previews and artifact paths before switching attack surfaces."
    if action not in state.next_actions:
        state.next_actions.append(action)


def _apply_llm_tool_output_analysis(state: RunState, finding: dict[str, Any]) -> None:
    status = str(finding.get("status") or "").strip()
    summary = str(finding.get("summary") or "").strip()
    source_tool = str(finding.get("tool_id") or "tool").strip()
    note = f"LLM tool-output analyst recorded {status or 'evidence'} for {source_tool}"
    if summary:
        note = f"{note}: {summary[:180]}"
    if note not in state.summary.notes:
        state.summary.notes.append(note)
    next_goal = str(finding.get("recommended_next_goal") or "").strip()
    if next_goal and next_goal not in state.next_actions:
        state.next_actions.append(next_goal)


def _apply_skill_search_hint(state: RunState, finding: dict[str, Any], source_tool: str) -> None:
    count = int(finding.get("count") or 0)
    if count:
        state.summary.notes.append(f"{source_tool} found {count} reusable skill candidate(s)")
    results = finding.get("results") if isinstance(finding.get("results"), list) else []
    if results:
        recommendations: list[dict[str, Any]] = []
        for item in results[:8]:
            if not isinstance(item, dict):
                continue
            recommendations.append(
                {
                    "name": str(item.get("name") or ""),
                    "score": int(item.get("score") or 0),
                    "mode": str(item.get("mode") or ""),
                    "source_run_id": str(item.get("source_run_id") or ""),
                    "summary": str(item.get("summary") or ""),
                    "guidance_preview": str(item.get("guidance_preview") or ""),
                }
            )
        if recommendations:
            state.recommended_skills = recommendations


def _apply_skill_load_hint(state: RunState, finding: dict[str, Any]) -> None:
    if not finding.get("loaded"):
        return
    skill = finding.get("skill") if isinstance(finding.get("skill"), dict) else {}
    name = str(skill.get("name") or finding.get("name") or "").strip()
    if not name:
        return
    record = {
        "name": name,
        "source_run_id": str(skill.get("source_run_id") or finding.get("source_run_id") or ""),
        "mode": str(skill.get("mode") or ""),
        "score": int(skill.get("score") or 0),
        "path": str(skill.get("path") or ""),
        "loaded_by": "skill_load",
    }
    for existing in state.loaded_skills:
        if existing.get("name") == name:
            existing.update(record)
            break
    else:
        state.loaded_skills.append(record)
    state.recommended_skills = [item for item in state.recommended_skills if item.get("name") != name]
    state.summary.notes.append(f"Loaded skill memory: {name}")


def _apply_knowledge_search_hint(state: RunState, finding: dict[str, Any], source_tool: str) -> None:
    count = int(finding.get("count") or 0)
    if count:
        state.summary.notes.append(f"{source_tool} found {count} reusable knowledge hit(s)")
    results = finding.get("results") if isinstance(finding.get("results"), list) else []
    if results:
        recommendations: list[dict[str, Any]] = []
        for item in results[:8]:
            if not isinstance(item, dict):
                continue
            recommendations.append(
                {
                    "source_id": str(item.get("source_id") or ""),
                    "title": str(item.get("title") or ""),
                    "score": int(item.get("score") or 0),
                    "source_kind": str(item.get("source_kind") or ""),
                    "trust_level": str(item.get("trust_level") or ""),
                    "ttl_state": str(item.get("ttl_state") or ""),
                    "summary": str(item.get("summary") or ""),
                    "chunk_preview": str(item.get("chunk_preview") or ""),
                    "citation": dict(item.get("citation") or {}) if isinstance(item.get("citation"), dict) else {},
                    "reasons": list(item.get("reasons") or []),
                }
            )
        if recommendations:
            state.recommended_knowledge = recommendations


def _apply_knowledge_load_hint(state: RunState, finding: dict[str, Any]) -> None:
    if not finding.get("loaded"):
        return
    knowledge = finding.get("knowledge") if isinstance(finding.get("knowledge"), dict) else {}
    source = knowledge.get("source") if isinstance(knowledge.get("source"), dict) else {}
    source_id = str(source.get("source_id") or finding.get("source_id") or "").strip()
    if not source_id:
        return
    record = {
        "source_id": source_id,
        "title": str(source.get("title") or finding.get("title") or ""),
        "source_kind": str(source.get("source_type") or finding.get("trust_level") or ""),
        "trust_level": str(source.get("trust_level") or finding.get("trust_level") or ""),
        "version": str(source.get("version") or ""),
        "path": str(source.get("path") or ""),
        "loaded_by": "knowledge_load",
    }
    for existing in state.loaded_knowledge:
        if existing.get("source_id") == source_id:
            existing.update(record)
            break
    else:
        state.loaded_knowledge.append(record)
    state.recommended_knowledge = [item for item in state.recommended_knowledge if item.get("source_id") != source_id]
    state.summary.notes.append(f"Loaded knowledge memory: {source_id}")


def _apply_credential_candidate_hint(state: RunState, finding: dict[str, Any]) -> None:
    count = int(finding.get("candidate_count") or 0)
    service = str(finding.get("service") or "unknown").strip()
    if count:
        state.summary.notes.append(
            f"Credential candidate budget available for {service}: {count} bounded candidate(s)"
        )
        state.next_actions.append(
            "Use bounded anonymous/default/configured credential candidates through registered tools before asking the operator for real credentials."
        )
    else:
        state.summary.notes.append(f"No configured credential candidates available for {service}")


def _apply_llm_structured_extraction_candidate(state: RunState, finding: dict[str, Any], source_tool: str) -> None:
    preview = str(finding.get("summary_preview") or "").strip()
    line_count = int(finding.get("raw_line_count") or 0)
    source = str(finding.get("source") or source_tool).strip() or source_tool
    if preview:
        state.summary.notes.append(
            f"{source} produced {line_count} non-structured line(s) that may need model extraction: {preview[:160]}"
        )
    state.next_actions.append(
        "If generic tool output contains relevant evidence, inspect the artifact and convert it into explicit structured hypotheses, validation, control, or impact evidence before relying on it."
    )


def _apply_metasploit_search_hint(state: RunState, finding: dict[str, Any]) -> None:
    text = " ".join(str(value) for value in finding.values())
    cve = _find_cve(text)
    module = str(finding.get("module") or "").strip()
    if module or cve:
        state.summary.notes.append(
            "Metasploit search evidence: " + ", ".join(part for part in (module, cve) if part)
        )


def _apply_metasploit_module_info(state: RunState, finding: dict[str, Any]) -> None:
    text = " ".join(str(value) for value in finding.values())
    cve = str(finding.get("cve") or _find_cve(text) or "").strip() or None
    module = str(finding.get("module") or finding.get("name") or "").strip()
    if module or cve:
        state.summary.notes.append(
            "Metasploit module evidence: " + ", ".join(part for part in (module, cve) if part)
        )


def _apply_metasploit_check_result(state: RunState, finding: dict[str, Any]) -> None:
    text = " ".join(str(value) for value in finding.values())
    status = str(finding.get("status") or "").strip()
    cve = str(finding.get("cve") or _find_cve(text) or "").strip() or None
    evidence_status = "validated" if status == "vulnerable" else "validation_evidence_seen"
    if status in {"vulnerable", "not_vulnerable", "uncertain"}:
        state.summary.l3_validation = True
    matched = False
    for hypothesis in state.hypotheses:
        if _finding_matches_hypothesis(finding, hypothesis, text=text, cve=cve):
            if status == "vulnerable" or hypothesis.status == "hypothesis":
                hypothesis.status = evidence_status
            hypothesis.evidence.append(text[:300])
            matched = True
    if not matched and cve:
        target = state.selected_target or state.intent.selected_target or state.intent.target or ""
        _merge_hypothesis(
            state,
            VulnerabilityHypothesis(
                id=cve,
                target=target,
                service=str(finding.get("service") or "unknown"),
                title=f"Metasploit check evidence for {cve}",
                cve=cve,
                severity="unknown",
                rationale=text[:300],
                evidence=[text[:300]],
                status=evidence_status,
            ),
        )
        state.summary.l3_validation = True


def _apply_metasploit_session(state: RunState, finding: dict[str, Any]) -> None:
    if _finding_conflicts_with_selected_focus(state, finding):
        observed_target = _observed_target_label(finding)
        selected = _selected_target(state)
        state.summary.notes.append(
            "Ignored out-of-focus Metasploit control evidence"
            f"{f' for selected target {selected}' if selected else ''}"
            f"{f'; observed target {observed_target}' if observed_target else ''}."
        )
        return
    if _is_positive_metasploit_session_status(str(finding.get("status") or "")):
        state.summary.command_primitive = True
        state.summary.l4_control = True
        _complete_control_proof_attempts(state, finding, status="proved")
        session_type = str(finding.get("session_type") or "session").strip()
        status = str(finding.get("status") or "opened").strip()
        state.summary.notes.append(f"Metasploit control evidence: {session_type} session {status}")
    elif str(finding.get("status") or "").strip() == "no_session":
        _record_control_proof_failure(state, finding, reason="metasploit exploit completed without opening a session")
        state.summary.notes.append(
            "Metasploit exploit triggered without a session; prefer a real session or Kali-initiated remote command output next, then a target-readable proof file, and use OOB callback proof only for blind RCE."
        )
    if bool(finding.get("local_handler_lifecycle")):
        state.summary.notes.append("Metasploit local handler lifecycle observed; do not treat it as target control or impact evidence.")
    if bool(finding.get("impact_observed")):
        state.summary.l5_impact = True


def _apply_metasploit_payload_delivery(state: RunState, finding: dict[str, Any]) -> None:
    state.summary.l3_validation = True
    service = str(finding.get("service") or finding.get("module") or "exploit path").strip()
    url = str(finding.get("delivery_url") or "").strip()
    suffix = f" via {url[:120]}" if url else ""
    note = (
        f"Metasploit payload/config delivery observed for {service}{suffix}; "
        "this is proof-pending, not L4. Verify target command output, target-readable proof file, target-source callback, or a session next."
    )
    if note not in state.summary.notes:
        state.summary.notes.append(note)
    action = (
        "Observed exploit payload/config delivery without hard control evidence. Keep this proven primitive and next verify a small command proof, "
        "target-readable proof file, target-source callback, or opened session before switching to broad enumeration."
    )
    if action not in state.next_actions:
        state.next_actions.append(action)
    _upsert_control_proof_attempt(
        state,
        finding,
        source_tool_id="metasploit",
        required_next_steps=[
            "Check for an opened session or workspace/session state from the same exploit attempt.",
            "If no session exists, verify a target-readable proof file or target-returned command output.",
            "If direct output/proof-file is unavailable, inspect a managed listener/log for a target-source callback.",
        ],
    )


def _apply_metasploit_command_proof_pending(state: RunState, finding: dict[str, Any]) -> None:
    state.summary.l3_validation = True
    command = str(finding.get("command") or "").strip()
    suffix = f": {command[:120]}" if command else ""
    state.summary.notes.append(
        "Metasploit generic command payload was delivered but still needs target-side proof verification"
        f"{suffix}"
    )
    action = (
        "Verify the generic command payload result now: read a target-side proof file, check target-returned command output, "
        "inspect callback/listener logs, or list sessions before trying another unrelated path."
    )
    if action not in state.next_actions:
        state.next_actions.append(action)
    _upsert_control_proof_attempt(
        state,
        finding,
        source_tool_id="metasploit",
        required_next_steps=[
            "Verify the delivered command result with target-readable proof file, target-returned output, or callback log.",
            "List sessions/workspace state before retrying another similar payload.",
        ],
    )


def _upsert_control_proof_attempt(
    state: RunState,
    finding: dict[str, Any],
    *,
    source_tool_id: str,
    required_next_steps: list[str],
) -> None:
    target = str(finding.get("target") or finding.get("host") or state.selected_target or state.intent.target or "").strip()
    service = str(finding.get("service") or "").strip()
    module = str(finding.get("module") or "").strip()
    cve = str(finding.get("cve") or "").strip()
    payload = str(finding.get("payload") or "").strip()
    delivery_url = str(finding.get("delivery_url") or "").strip()
    command = str(finding.get("command") or "").strip()
    attempt_id = _control_proof_attempt_id(target=target, service=service, module=module, cve=cve, payload=payload)
    evidence = str(finding.get("raw") or finding.get("summary") or finding)[:500]
    blocked_low_priority = [
        "searchsploit_lookup",
        "nikto_web_scan",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "feroxbuster_content_discovery",
        "local_file_write_artifact:report_like",
        "resource_read:nonproof",
    ]
    for existing in state.control_proof_attempts:
        if existing.id == attempt_id and existing.status == "active":
            existing.updated_step = state.step_index
            existing.delivery_url = delivery_url or existing.delivery_url
            existing.command = command or existing.command
            existing.payload = payload or existing.payload
            existing.evidence = sorted(set(existing.evidence + ([evidence] if evidence else [])))
            existing.required_next_steps = required_next_steps
            existing.blocked_low_priority_tools = blocked_low_priority
            return
    state.control_proof_attempts.append(
        ControlProofAttempt(
            id=attempt_id,
            target=target,
            service=service,
            module=module,
            cve=cve,
            status="active",
            source_tool_id=source_tool_id,
            payload=payload,
            delivery_url=delivery_url,
            command=command,
            evidence=[evidence] if evidence else [],
            required_next_steps=required_next_steps,
            blocked_low_priority_tools=blocked_low_priority,
            created_step=state.step_index,
            updated_step=state.step_index,
        )
    )


def _complete_control_proof_attempts(state: RunState, finding: dict[str, Any], *, status: str) -> None:
    target = str(finding.get("target") or finding.get("host") or state.selected_target or state.intent.target or "").strip()
    service = str(finding.get("service") or "").strip()
    evidence = str(finding.get("raw") or finding.get("summary") or finding)[:500]
    for attempt in _matching_control_proof_attempts(state, target=target, service=service, finding=finding):
        attempt.status = status
        attempt.updated_step = state.step_index
        if evidence and evidence not in attempt.evidence:
            attempt.evidence.append(evidence)


def _record_control_proof_failure(state: RunState, finding: dict[str, Any], *, reason: str | None = None) -> None:
    reason_text = (reason or _finding_failure_reason(finding)).strip()
    if not reason_text:
        return
    target = str(finding.get("target") or finding.get("host") or state.selected_target or state.intent.target or "").strip()
    service = str(finding.get("service") or "").strip()
    evidence = str(finding.get("raw") or finding.get("summary") or finding)[:500]
    for attempt in _matching_control_proof_attempts(state, target=target, service=service, finding=finding):
        attempt.updated_step = state.step_index
        attempt.failure_reason = reason_text
        if evidence and evidence not in attempt.evidence:
            attempt.evidence.append(evidence)
        negative_count = sum(1 for item in attempt.evidence if _evidence_looks_negative(item))
        if negative_count >= 3:
            attempt.status = "blocked"
            attempt.failure_reason = f"{reason_text}; repeated negative proof evidence ({negative_count})"


def _matching_control_proof_attempts(
    state: RunState,
    *,
    target: str,
    service: str,
    finding: dict[str, Any] | None = None,
) -> list[ControlProofAttempt]:
    active = [attempt for attempt in state.control_proof_attempts if attempt.status == "active"]
    if target:
        active = [attempt for attempt in active if not attempt.target or attempt.target == target]
    exact = [
        attempt
        for attempt in active
        if not service or not attempt.service or attempt.service == service
    ]
    if exact:
        return exact
    # Control proof can legitimately cross service boundaries, for example an exploit
    # on one service writing a proof file that is read back over HTTP on the same host.
    if finding and _finding_can_complete_cross_service_proof(finding):
        return active[:1]
    return []


def _finding_can_complete_cross_service_proof(finding: dict[str, Any]) -> bool:
    finding_type = str(finding.get("type") or "")
    if finding_type == "proof_loop_observation":
        stage_flags = finding.get("stage_flags") if isinstance(finding.get("stage_flags"), dict) else {}
        return bool(stage_flags.get("proof_callback_seen") or stage_flags.get("impact_observed"))
    if bool(finding.get("impact_observed")):
        return True
    evidence = finding.get("command_evidence") if isinstance(finding.get("command_evidence"), dict) else {}
    marker = str(evidence.get("execution_marker") or "").strip()
    if marker in {"http_request_seen", "oob_request_or_callback_seen", "http_proof_response_seen"}:
        return True
    source = str(finding.get("source") or "").lower()
    raw = str(finding.get("raw") or finding.get("summary") or "").lower()
    if source in {"kali_bash", "python_probe_runner", "activemq_openwire_command_probe"}:
        return any(token in raw for token in ("/l4-", "callback", "proof file", "target_readback", "before", "after"))
    return False


def _finding_failure_reason(finding: dict[str, Any]) -> str:
    status = str(finding.get("status") or "").strip().lower()
    raw = str(finding.get("raw") or finding.get("summary") or finding).lower()
    if status in {"auth_failed", "access_denied", "anonymous_denied", "credential_invalid"}:
        return f"access path failed: {status}"
    if status in {"timeout", "listener_exited"}:
        return f"proof follow-up failed: {status}"
    if "no access from client" in raw or "status\":403" in raw or "status:403" in raw or "403 forbidden" in raw:
        return "proof follow-up blocked by target access control"
    if any(token in raw for token in ("authentication failed", "logon failure", "access denied", "login failed")):
        return "credential/control attempt failed"
    if any(token in raw for token in ("timed out", "timeout", "connection refused", "connection reset")):
        return "proof follow-up network failure"
    return ""


def _evidence_looks_negative(text: str) -> bool:
    lowered = str(text or "").lower()
    negative_tokens = (
        "no session",
        "access denied",
        "no access from client",
        "status\":403",
        "403 forbidden",
        "authentication failed",
        "logon failure",
        "login failed",
        "timeout",
        "timed out",
        "connection refused",
        "connection reset",
        "listener_exited",
    )
    return any(token in lowered for token in negative_tokens)


def _control_proof_attempt_id(*, target: str, service: str, module: str, cve: str, payload: str) -> str:
    import hashlib

    material = "|".join(part.strip().lower() for part in (target, service, module, cve, payload) if part)
    digest = hashlib.sha1(material.encode("utf-8")).hexdigest()[:10]
    return f"control-proof:{digest}"


def _apply_access_check(state: RunState, finding: dict[str, Any]) -> None:
    service = str(finding.get("service") or "unknown").strip()
    status = str(finding.get("status") or "unknown").strip()
    if _finding_conflicts_with_selected_focus(state, finding):
        state.summary.notes.append(
            f"Out-of-focus access evidence seen for {service}: {status}; not counted for the selected attack surface."
        )
        return
    if bool(finding.get("validation_attempted")) or status in {
        "auth_failed",
        "access_denied",
        "anonymous_denied",
        "credential_invalid",
    }:
        state.summary.notes.append(f"Access-path attempt recorded for {service}: {status}; not L3 unless credentials/control succeed.")
    if bool(finding.get("credential_valid")):
        state.summary.l3_validation = True
        state.summary.notes.append(f"Credential/access evidence seen for {service}: {status}")
    if bool(finding.get("control_evidence")):
        state.summary.l4_control = True
        state.summary.notes.append(f"L4 control/access evidence seen via {service}: {status}")
        if status == "authenticated":
            state.summary.notes.append(
                f"{service} authentication succeeded; use a command-execution proof before assuming target control."
            )
    else:
        _record_control_proof_failure(state, finding)


def _apply_target_command_result(state: RunState, finding: dict[str, Any]) -> None:
    service = str(finding.get("service") or "unknown").strip()
    status = str(finding.get("status") or "unknown").strip()
    feedback_command_output = _finding_implies_feedback_command_output(state, finding)
    if bool(finding.get("credential_valid")):
        state.summary.l3_validation = True
        state.summary.notes.append(f"Target credential/command evidence seen for {service}: {status}")
    if (bool(finding.get("control_evidence")) or feedback_command_output) and _finding_has_target_command_primitive(state, finding):
        state.summary.command_primitive = True
        primitive_detail = _target_command_primitive_detail(finding)
        suffix = f": {primitive_detail}" if primitive_detail else ""
        state.summary.notes.append(f"Target command primitive evidence via {service}{suffix}")
    if (bool(finding.get("control_evidence")) or feedback_command_output) and _finding_has_target_side_control_evidence(state, finding):
        state.summary.l4_control = True
        _complete_control_proof_attempts(state, finding, status="proved")
        evidence = finding.get("command_evidence") if isinstance(finding.get("command_evidence"), dict) else {}
        detail = ", ".join(f"{key}={value}" for key, value in evidence.items() if key != "execution_marker")
        suffix = f": {detail}" if detail else ""
        state.summary.notes.append(f"L4 feedback-capable command evidence via {service}{suffix}")
        state.summary.notes.append(
            f"{service} already produced target command evidence; prioritize before/after observations and impact proof instead of more session hunting."
        )
        if not bool(finding.get("impact_observed")):
            state.summary.notes.append(f"L4 proof only; L5 impact not yet observed for {service}")
    elif bool(finding.get("control_evidence")) or feedback_command_output:
        evidence = finding.get("command_evidence") if isinstance(finding.get("command_evidence"), dict) else {}
        source_ip = str(evidence.get("source_ip") or "").strip()
        request_host = _finding_request_host(finding)
        target = _selected_target(state)
        if source_ip and target and source_ip != target:
            state.summary.notes.append(
                f"Ignored non-target control proof for {service}: source_ip={source_ip} selected_target={target}"
            )
        elif request_host and target and request_host != target:
            state.summary.notes.append(
                f"Ignored non-target HTTP proof for {service}: host={request_host} selected_target={target}"
            )
        else:
            state.summary.notes.append(
                f"Ignored ambiguous control proof for {service}; target-side command evidence is required for L4"
            )
            _record_control_proof_failure(state, finding, reason="ambiguous control proof did not bind to the selected target")
    else:
        _record_control_proof_failure(state, finding)
    if bool(finding.get("impact_observed")):
        state.summary.impact_without_session = not state.summary.l4_control
        state.summary.l5_impact = True
        _complete_control_proof_attempts(state, finding, status="impact_observed")
        change_summary = _target_state_change_summary(finding)
        suffix = f": {change_summary}" if change_summary else ""
        state.summary.notes.append(f"L5 target impact evidence observed via {service}: {status}{suffix}")
    elif _target_command_observed_service_regression(state, finding):
        state.summary.impact_without_session = not state.summary.l4_control
        state.summary.l5_impact = True
        state.summary.notes.append(f"L5 target impact evidence observed via {service}: previously open service changed state")


def _apply_kali_bash_result(state: RunState, finding: dict[str, Any]) -> None:
    status = str(finding.get("status") or "").strip()
    session_id = str(finding.get("session_id") or "").strip()
    job_id = str(finding.get("job_id") or "").strip()
    if job_id:
        state.summary.notes.append(f"Kali bash background job recorded: {job_id}")
    elif status:
        state.summary.notes.append(f"Kali bash command completed in session {session_id or 'default'}: {status}")


def _apply_kali_bash_unmanaged_background_hint(state: RunState, finding: dict[str, Any]) -> None:
    reason = str(finding.get("reason") or "").strip()
    state.summary.notes.append(reason or "Kali bash listener is not tracked as a background job.")
    if reason and reason not in state.next_actions:
        state.next_actions.insert(0, reason)


def _apply_kali_bash_listener_state(state: RunState, finding: dict[str, Any]) -> None:
    reason = str(finding.get("reason") or "").strip()
    status = str(finding.get("status") or "").strip()
    if reason:
        state.summary.notes.append(reason)
    if status == "listener_exited":
        _record_control_proof_failure(state, finding, reason="managed listener exited before proof could be observed")
    if status == "listener_exited" and reason and reason not in state.next_actions:
        state.next_actions.insert(0, reason)


def _apply_proof_loop_observation(state: RunState, finding: dict[str, Any]) -> None:
    status = str(finding.get("status") or "").strip()
    failure_reasons = [str(item) for item in finding.get("failure_reasons") or [] if str(item).strip()]
    required_next_steps = [str(item) for item in finding.get("required_next_steps") or [] if str(item).strip()]
    stage_flags = finding.get("stage_flags") if isinstance(finding.get("stage_flags"), dict) else {}
    if status:
        state.summary.notes.append(f"Proof loop observation: {status}")
    if stage_flags.get("proof_callback_seen"):
        state.summary.command_primitive = True
        _complete_control_proof_attempts(state, finding, status="proved")
    if stage_flags.get("impact_observed"):
        state.summary.command_primitive = True
        state.summary.l5_impact = True
        state.summary.impact_without_session = not state.summary.l4_control
        _complete_control_proof_attempts(state, finding, status="impact_observed")
    if failure_reasons or required_next_steps:
        reason = "; ".join(failure_reasons) if failure_reasons else "proof loop needs follow-up"
        _record_control_proof_failure(state, finding, reason=reason)
        for action in required_next_steps:
            if action and action not in state.next_actions:
                state.next_actions.insert(0, action)
        for attempt in [attempt for attempt in state.control_proof_attempts if attempt.status == "active"]:
            for action in required_next_steps:
                if action and action not in attempt.required_next_steps:
                    attempt.required_next_steps.insert(0, action)
            if failure_reasons:
                attempt.failure_reason = reason
                attempt.updated_step = state.step_index


def _prefer_service(existing: ServiceFinding, new: ServiceFinding) -> ServiceFinding:
    if new.state == "open" and existing.state != "open":
        return new
    if len(new.banner) > len(existing.banner):
        return new
    if new.product and not existing.product:
        return new
    return existing


def _merge_hypothesis(state: RunState, hypothesis: VulnerabilityHypothesis) -> None:
    for existing in state.hypotheses:
        if existing.id == hypothesis.id and existing.target == hypothesis.target:
            existing.evidence = sorted(set(existing.evidence + hypothesis.evidence))
            if existing.status == "hypothesis":
                existing.status = hypothesis.status
            return
    state.hypotheses.append(hypothesis)


def _merge_service_judgement(state: RunState, judgement: ServiceJudgement) -> None:
    for existing in state.service_judgements:
        same_target = existing.target == judgement.target
        same_port = existing.port == judgement.port if judgement.port is not None else False
        same_service = bool(judgement.service and existing.service == judgement.service)
        if same_target and (same_port or same_service or existing.id == judgement.id):
            existing.status = judgement.status or existing.status
            existing.rationale = judgement.rationale or existing.rationale
            existing.evidence = sorted(set(existing.evidence + judgement.evidence))
            existing.recommended_next_goal = judgement.recommended_next_goal or existing.recommended_next_goal
            existing.source = judgement.source or existing.source
            return
    state.service_judgements.append(judgement)


def _finding_matches_hypothesis(
    finding: dict[str, Any],
    hypothesis: VulnerabilityHypothesis,
    *,
    text: str,
    cve: str | None,
) -> bool:
    if cve and hypothesis.cve and cve == hypothesis.cve.upper():
        return True
    if cve and hypothesis.id.upper() == cve:
        return True
    lowered = text.lower()
    if hypothesis.cve and hypothesis.cve.lower() in lowered:
        return True
    service = hypothesis.service.lower().strip()
    finding_service = str(finding.get("service") or "").lower().strip()
    finding_port = str(finding.get("port") or "").strip()
    hypothesis_port = _service_port(hypothesis.service)
    if service in {"http", "https", "tcp", "unknown"} and not hypothesis.cve:
        if finding_port and hypothesis_port and finding_port == hypothesis_port:
            return True
        if finding_service and finding_service == service and not finding.get("cve") and not finding.get("module"):
            return True
        return False
    if hypothesis_port and finding_port and hypothesis_port != finding_port:
        return False
    if service and service in lowered:
        signal_keys = ("template_id", "module", "name", "title", "raw", "description")
        return any(service in str(finding.get(key, "")).lower() for key in signal_keys)
    title_words = [word for word in hypothesis.title.lower().split() if len(word) >= 5]
    if title_words and any(word in lowered for word in title_words[:4]):
        return True
    return False


def _validation_matches_hypothesis(
    finding: dict[str, Any],
    hypothesis: VulnerabilityHypothesis,
    *,
    text: str,
    service: str,
) -> bool:
    cve = str(finding.get("cve") or _find_cve(text) or "").strip().upper()
    if cve:
        return _finding_matches_hypothesis(finding, hypothesis, text=text, cve=cve)
    if service and service == hypothesis.service.lower().strip():
        return True
    host = str(finding.get("target") or finding.get("host") or "").strip()
    if host and hypothesis.target and host == hypothesis.target:
        if service and (service in hypothesis.title.lower() or service in hypothesis.rationale.lower()):
            return True
    return _finding_matches_hypothesis(finding, hypothesis, text=text, cve=None)


def _service_port(service: str) -> str:
    import re

    match = re.search(r"\b(\d{1,5})\b", str(service or ""))
    return match.group(1) if match else ""


def _mark_service_hypothesis_validation(state: RunState, service: str, evidence: str) -> None:
    service = service.lower().strip()
    for hypothesis in state.hypotheses:
        if service and service == hypothesis.service.lower().strip():
            if hypothesis.status == "hypothesis":
                hypothesis.status = "validation_evidence_seen"
            hypothesis.evidence.append(evidence[:300])


def _ensure_service_candidate_hypothesis(state: RunState) -> None:
    if state.hypotheses:
        return
    default_target = state.selected_target or state.intent.selected_target or state.intent.target or ""
    if not default_target:
        return
    for service in state.services:
        if service.state != "open":
            continue
        service_name = _normalize_service_hint(service.service or service.product or str(service.port))
        if not service_name:
            continue
        _merge_hypothesis(
            state,
            VulnerabilityHypothesis(
                id=f"{service_name}-service-{service.port}",
                target=default_target,
                service=service_name,
                title=f"Observed {service_name} service on {service.port}/{service.protocol}",
                severity="unknown",
                rationale="Observed open service evidence warrants explicit hypothesis synthesis.",
                evidence=[f"{service.host} {service.port}/{service.protocol} {service.service}".strip()],
                status="hypothesis",
            ),
        )
        break


def _merge_model_hypotheses(state: RunState, raw_hypotheses: Any) -> None:
    if not isinstance(raw_hypotheses, list):
        return

    default_target = state.selected_target or state.intent.selected_target or state.intent.target or ""
    for index, item in enumerate(raw_hypotheses, start=1):
        if not isinstance(item, dict):
            continue
        target = str(item.get("target") or default_target or "").strip()
        if not target:
            continue
        evidence_items = item.get("evidence")
        evidence: list[str] = []
        if isinstance(evidence_items, list):
            evidence = [str(value)[:300] for value in evidence_items if str(value).strip()]
        elif evidence_items:
            evidence = [str(evidence_items)[:300]]
        hypothesis = VulnerabilityHypothesis(
            id=str(item.get("id") or item.get("cve") or item.get("title") or f"model-hypothesis-{index}"),
            target=target,
            service=str(item.get("service") or ""),
            title=str(item.get("title") or "LLM-generated hypothesis"),
            cve=str(item.get("cve") or "").strip() or None,
            severity=str(item.get("severity") or "unknown"),
            rationale=str(item.get("rationale") or ""),
            evidence=evidence,
            status=str(item.get("status") or "hypothesis"),
        )
        _merge_hypothesis(state, hypothesis)


def _merge_model_service_judgements(state: RunState, raw_judgements: Any) -> None:
    if not isinstance(raw_judgements, list):
        return

    default_target = state.selected_target or state.intent.selected_target or state.intent.target or ""
    for index, item in enumerate(raw_judgements, start=1):
        if not isinstance(item, dict):
            continue
        target = str(item.get("target") or item.get("host") or default_target or "").strip()
        if not target:
            continue
        try:
            port = int(item.get("port")) if item.get("port") not in (None, "") else None
        except (TypeError, ValueError):
            port = None
        evidence_items = item.get("evidence")
        evidence: list[str] = []
        if isinstance(evidence_items, list):
            evidence = [str(value)[:300] for value in evidence_items if str(value).strip()]
        elif evidence_items:
            evidence = [str(evidence_items)[:300]]
        judgement = ServiceJudgement(
            id=str(item.get("id") or f"model-l2-judgement-{index}"),
            target=target,
            port=port,
            protocol=str(item.get("protocol") or "tcp"),
            service=str(item.get("service") or "").lower(),
            status=str(item.get("status") or "judged"),
            rationale=str(item.get("rationale") or item.get("summary") or "")[:500],
            evidence=evidence,
            recommended_next_goal=str(item.get("recommended_next_goal") or "")[:300],
            source="model_control_payload",
        )
        _merge_service_judgement(state, judgement)


def _extract_model_evidence_judgement_payloads(payload: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for key in (
        "evidence_judgements",
        "evidence_judgments",
        "model_evidence_judgements",
        "model_evidence_judgments",
        "success_level_judgements",
        "success_level_judgments",
    ):
        value = payload.get(key)
        if isinstance(value, list):
            rows.extend(item for item in value if isinstance(item, dict))
        elif isinstance(value, dict):
            rows.append(value)

    keyed_levels = {
        "command_primitive_evidence": "command_primitive",
        "l4_control_evidence": "l4_control",
        "l5_impact_evidence": "l5_impact",
    }
    for key, level in keyed_levels.items():
        value = payload.get(key)
        if isinstance(value, dict):
            item = dict(value)
            item.setdefault("level", level)
            rows.append(item)
        elif isinstance(value, list):
            for entry in value:
                if not isinstance(entry, dict):
                    continue
                item = dict(entry)
                item.setdefault("level", level)
            rows.append(item)
    return rows


def _extract_flow_judgement_payloads(payload: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for key in (
        "flow_judgements",
        "flow_judgments",
        "flow_state_judgements",
        "flow_state_judgments",
    ):
        value = payload.get(key)
        if isinstance(value, list):
            rows.extend(item for item in value if isinstance(item, dict))
        elif isinstance(value, dict):
            rows.append(value)
    if str(payload.get("type") or "") in {"flow_judgement", "flow_judgment", "flow_state_judgement", "flow_state_judgment"}:
        rows.append(payload)
    return rows


def _merge_flow_judgements(state: RunState, raw_judgements: Any) -> None:
    if isinstance(raw_judgements, dict):
        rows = [raw_judgements]
    elif isinstance(raw_judgements, list):
        rows = [item for item in raw_judgements if isinstance(item, dict)]
    else:
        return
    for item in rows:
        _apply_flow_judgement(state, item)


def _apply_flow_judgement(state: RunState, finding: dict[str, Any]) -> None:
    decision_kind = str(finding.get("decision_kind") or finding.get("kind") or "").strip().lower()
    decision = str(finding.get("decision") or finding.get("action") or "").strip().lower()
    status = str(finding.get("status") or "").strip().lower()
    level = _normalize_model_evidence_level(str(finding.get("level") or finding.get("success_level") or ""))
    target = str(
        finding.get("target")
        or finding.get("host")
        or state.selected_target
        or state.intent.selected_target
        or state.intent.target
        or ""
    ).strip()
    judgement = FlowJudgement(
        id=str(finding.get("id") or f"flow:{decision_kind or 'unknown'}:{len(state.flow_judgements) + 1}"),
        decision_kind=decision_kind,
        decision=decision or "stay",
        status=status or ("supported" if decision in {"allow", "advance", "report", "stop"} else "insufficient"),
        phase=str(finding.get("phase") or state.phase or ""),
        next_phase=normalize_phase(finding.get("next_phase"), default="") if finding.get("next_phase") else "",
        target=target,
        service=str(finding.get("service") or "").strip().lower(),
        cve=str(finding.get("cve") or "").strip().upper(),
        focus_alignment=str(finding.get("focus_alignment") or "").strip().lower(),
        reason=str(finding.get("reason") or finding.get("summary") or "").strip()[:600],
        required_next_step=str(finding.get("required_next_step") or finding.get("next_step") or "").strip()[:500],
        level=level,
        evidence=_string_list(finding.get("evidence"), limit=6, item_limit=500),
        evidence_refs=_evidence_ref_list(finding),
        confidence=str(finding.get("confidence") or "medium")[:40],
        source=str(finding.get("source") or "flow_judge"),
        created_step=state.step_index,
    )
    _merge_flow_judgement(state, judgement)
    note = f"Flow judge {judgement.decision_kind or 'decision'}: {judgement.decision or 'stay'}"
    if judgement.reason:
        note = f"{note} - {judgement.reason[:180]}"
    if note not in state.summary.notes:
        state.summary.notes.append(note)
    if judgement.required_next_step and judgement.required_next_step not in state.next_actions:
        state.next_actions.append(judgement.required_next_step)
    if judgement.decision in {"advance", "allow", "report", "stop"} and level:
        if level == "command_primitive":
            state.summary.command_primitive = True
        elif level == "l4_control":
            state.summary.command_primitive = True
            state.summary.l4_control = True
        elif level == "l5_impact":
            state.summary.command_primitive = True
            state.summary.l5_impact = True
            state.summary.impact_without_session = not state.summary.l4_control


def _merge_flow_judgement(state: RunState, judgement: FlowJudgement) -> None:
    for index, existing in enumerate(state.flow_judgements):
        if existing.id == judgement.id:
            merged = FlowJudgement(
                id=existing.id,
                decision_kind=judgement.decision_kind or existing.decision_kind,
                decision=judgement.decision or existing.decision,
                status=judgement.status or existing.status,
                phase=judgement.phase or existing.phase,
                next_phase=judgement.next_phase or existing.next_phase,
                target=judgement.target or existing.target,
                service=judgement.service or existing.service,
                cve=judgement.cve or existing.cve,
                focus_alignment=judgement.focus_alignment or existing.focus_alignment,
                reason=judgement.reason or existing.reason,
                required_next_step=judgement.required_next_step or existing.required_next_step,
                level=judgement.level or existing.level,
                evidence=sorted(set(existing.evidence + judgement.evidence)),
                evidence_refs=sorted(set(existing.evidence_refs + judgement.evidence_refs)),
                confidence=judgement.confidence or existing.confidence,
                source=judgement.source or existing.source,
                created_step=judgement.created_step or existing.created_step,
            )
            state.flow_judgements[index] = merged
            return
    state.flow_judgements.append(judgement)


def _maybe_apply_control_reason_l5_judgement(state: RunState, *, action: str, reason: str) -> bool:
    if state.summary.l5_impact:
        return False
    if state.intent.mode not in {"open_mode", "manual_review"}:
        return False
    if not reason or not _control_reason_claims_l5_success(reason):
        return False
    if not (state.summary.command_primitive or state.summary.l4_control):
        return False
    if not (state.operator_impact_goal_confirmed or _feedback_l4_satisfies_open_mode_impact(state, l4_control=state.summary.l4_control)):
        return False
    if action not in {"report", "continue", "phase_change", "stop"}:
        return False

    focus = state.attack_surface_focus if isinstance(state.attack_surface_focus, dict) else {}
    evidence = [reason[:500]]
    goal = state.operator_impact_goal if isinstance(state.operator_impact_goal, dict) else {}
    objective = str(goal.get("objective") or goal.get("label") or goal.get("id") or "").strip()
    if objective:
        evidence.append(f"operator impact goal: {objective}"[:500])
    finding = {
        "id": f"model-control-l5:{state.step_index}",
        "level": "l5_impact",
        "status": "achieved",
        "target": str(focus.get("target") or _selected_target(state)),
        "service": str(focus.get("service") or ""),
        "cve": str(focus.get("cve") or ""),
        "summary": reason[:500],
        "evidence": evidence,
        "evidence_source": "model_control_reason",
        "target_side_evidence": True,
        "confidence": "medium",
        "source": "model_control_payload",
    }
    _apply_model_evidence_judgement(state, finding, "model_control_payload")
    return _has_accepted_model_evidence(state, "l5_impact")


def _control_reason_claims_l5_success(reason: str) -> bool:
    text = str(reason or "").strip().lower()
    if not text:
        return False
    negative_tokens = (
        "not achieved",
        "not complete",
        "not completed",
        "insufficient",
        "still lacks",
        "lacks l5",
        "l5 missing",
        "impact missing",
        "no l5",
        "no impact",
        "failed",
        "blocked",
        "cannot confirm",
    )
    if any(token in text for token in negative_tokens):
        return False
    subject_tokens = ("l5", "impact", "objective", "all objectives", "operator objective")
    success_tokens = (
        "achieved",
        "accepted",
        "complete",
        "completed",
        "fulfilled",
        "satisfied",
        "all objectives are met",
        "objective complete",
        "impact observed",
        "observed impact",
        "successfully",
    )
    return any(token in text for token in subject_tokens) and any(token in text for token in success_tokens)


def _merge_model_evidence_judgements(
    state: RunState,
    raw_judgements: Any,
    *,
    source: str,
) -> None:
    if isinstance(raw_judgements, dict):
        rows = [raw_judgements]
    elif isinstance(raw_judgements, list):
        rows = [item for item in raw_judgements if isinstance(item, dict)]
    else:
        return
    for item in rows:
        _apply_model_evidence_judgement(state, item, source)


def _apply_model_evidence_judgement(state: RunState, finding: dict[str, Any], source_tool: str) -> None:
    level = _normalize_model_evidence_level(str(finding.get("level") or finding.get("evidence_level") or ""))
    target = str(
        finding.get("target")
        or finding.get("host")
        or state.selected_target
        or state.intent.selected_target
        or state.intent.target
        or ""
    ).strip()
    service = str(finding.get("service") or "").strip().lower()
    cve = str(finding.get("cve") or "").strip().upper()
    status = _normalize_model_evidence_status(finding)
    evidence = _string_list(finding.get("evidence"), limit=8, item_limit=500)
    evidence_refs = _evidence_ref_list(finding)
    summary = str(finding.get("summary") or finding.get("rationale") or "").strip()[:500]
    evidence_source = str(
        finding.get("evidence_source")
        or finding.get("source_type")
        or finding.get("evidence_type")
        or finding.get("channel")
        or ""
    ).strip().lower()
    target_side_evidence = _model_judgement_has_target_side_evidence(
        finding,
        evidence_source=evidence_source,
        evidence=evidence,
        evidence_refs=evidence_refs,
    )

    accepted, rejection_reason = _validate_model_evidence_judgement(
        state,
        level=level,
        status=status,
        target=target,
        service=service,
        cve=cve,
        evidence=evidence,
        evidence_refs=evidence_refs,
        summary=summary,
        evidence_source=evidence_source,
        target_side_evidence=target_side_evidence,
    )
    judgement = ModelEvidenceJudgement(
        id=str(finding.get("id") or f"model-evidence:{level or 'unknown'}:{len(state.model_evidence_judgements) + 1}"),
        level=level or str(finding.get("level") or "unknown"),
        status=status,
        target=target,
        service=service,
        cve=cve,
        summary=summary,
        evidence=evidence,
        evidence_refs=evidence_refs,
        evidence_source=evidence_source,
        target_side_evidence=target_side_evidence,
        confidence=str(finding.get("confidence") or "medium")[:40],
        source=str(finding.get("source") or source_tool or "model"),
        accepted=accepted,
        rejection_reason=rejection_reason,
        created_step=state.step_index,
    )
    _merge_model_evidence_judgement(state, judgement)
    if not accepted:
        note = f"Model evidence judgement rejected for {judgement.level}: {rejection_reason}"
        if note not in state.summary.notes:
            state.summary.notes.append(note)
        if rejection_reason and rejection_reason not in state.next_actions:
            state.next_actions.append(rejection_reason)
        return

    if judgement.level == "command_primitive":
        state.summary.command_primitive = True
        _complete_control_proof_attempts(state, finding, status="proved")
    elif judgement.level == "l4_control":
        state.summary.command_primitive = True
        state.summary.l4_control = True
        _complete_control_proof_attempts(state, finding, status="proved")
    elif judgement.level == "l5_impact":
        state.summary.command_primitive = True
        state.summary.l5_impact = True
        state.summary.impact_without_session = not state.summary.l4_control
        _complete_control_proof_attempts(state, finding, status="impact_observed")
    note = f"Model evidence judgement accepted: {judgement.level} via {judgement.evidence_source or judgement.source}"
    if note not in state.summary.notes:
        state.summary.notes.append(note)


def _merge_model_evidence_judgement(state: RunState, judgement: ModelEvidenceJudgement) -> None:
    for index, existing in enumerate(state.model_evidence_judgements):
        if existing.id == judgement.id:
            merged = ModelEvidenceJudgement(
                id=existing.id,
                level=judgement.level or existing.level,
                status=judgement.status or existing.status,
                target=judgement.target or existing.target,
                service=judgement.service or existing.service,
                cve=judgement.cve or existing.cve,
                summary=judgement.summary or existing.summary,
                evidence=sorted(set(existing.evidence + judgement.evidence)),
                evidence_refs=sorted(set(existing.evidence_refs + judgement.evidence_refs)),
                evidence_source=judgement.evidence_source or existing.evidence_source,
                target_side_evidence=existing.target_side_evidence or judgement.target_side_evidence,
                confidence=judgement.confidence or existing.confidence,
                source=judgement.source or existing.source,
                accepted=existing.accepted or judgement.accepted,
                rejection_reason=judgement.rejection_reason or existing.rejection_reason,
                created_step=judgement.created_step or existing.created_step,
            )
            state.model_evidence_judgements[index] = merged
            return
    state.model_evidence_judgements.append(judgement)


def _normalize_model_evidence_level(level: str) -> str:
    text = str(level or "").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "primitive": "command_primitive",
        "command": "command_primitive",
        "command_execution": "command_primitive",
        "command_exec": "command_primitive",
        "rce_primitive": "command_primitive",
        "l4": "l4_control",
        "control": "l4_control",
        "session": "l4_control",
        "feedback_control": "l4_control",
        "l5": "l5_impact",
        "impact": "l5_impact",
    }
    return aliases.get(text, text)


def _normalize_model_evidence_status(finding: dict[str, Any]) -> str:
    raw_status = str(finding.get("status") or "").strip().lower().replace("-", "_").replace(" ", "_")
    if bool(finding.get("achieved")) and raw_status not in {"not_achieved", "failed", "false"}:
        return "achieved"
    aliases = {
        "true": "achieved",
        "yes": "achieved",
        "success": "achieved",
        "successful": "achieved",
        "confirmed": "achieved",
        "observed": "achieved",
        "proven": "achieved",
        "validated": "achieved",
        "supported": "achieved",
        "false": "not_achieved",
        "no": "not_achieved",
        "failed": "not_achieved",
        "insufficient": "insufficient",
        "unknown": "insufficient",
        "uncertain": "insufficient",
    }
    return aliases.get(raw_status, raw_status or "achieved")


def _validate_model_evidence_judgement(
    state: RunState,
    *,
    level: str,
    status: str,
    target: str,
    service: str,
    cve: str,
    evidence: list[str],
    evidence_refs: list[str],
    summary: str,
    evidence_source: str,
    target_side_evidence: bool,
) -> tuple[bool, str]:
    if level not in {"command_primitive", "l4_control", "l5_impact"}:
        return False, "Return level as command_primitive, l4_control, or l5_impact."
    if status not in {"achieved", "confirmed", "observed", "proven", "validated", "supported"}:
        return False, "Evidence judgement did not claim an achieved proof level; continue testing or explain insufficiency."
    selected = _selected_target(state)
    if selected and target and not _model_evidence_target_matches(selected, target):
        return False, f"Evidence target {target} does not match selected target {selected}."
    if _model_evidence_conflicts_with_selected_focus(state, service=service, cve=cve, evidence=evidence, summary=summary):
        return False, "Evidence conflicts with the operator-selected attack surface; keep it as backlog/drift context, not current channel proof."
    if not evidence and not evidence_refs and not summary:
        return False, "Evidence judgement needs concise evidence text or artifact/tool references."
    if _model_evidence_is_jndi_lookup_only(level, evidence=evidence, summary=summary):
        return False, "JNDI/LDAP lookup alone is not command primitive/L4/L5; cite class fetch, callback, command output, session, or impact evidence."
    if _model_evidence_is_payload_fetch_only(level, evidence=evidence, summary=summary, evidence_source=evidence_source):
        return False, "Class/payload fetch alone is proof-loop payload_fetch evidence, not command primitive/L4/L5; cite command callback, target output, session, readback, impact, or operator visual confirmation."
    if level in {"command_primitive", "l4_control", "l5_impact"} and _model_evidence_is_local_only(
        evidence_source=evidence_source,
        target_side_evidence=target_side_evidence,
        evidence=evidence,
        summary=summary,
    ):
        return False, "Kali-local output or report artifacts cannot prove target command/control/impact; cite target-side output, callback, readback, session, or before/after state."
    return True, ""


def _model_evidence_target_matches(selected: str, target: str) -> bool:
    selected = selected.strip().lower()
    target = target.strip().lower()
    if not selected or not target:
        return True
    if selected == target:
        return True
    return selected in target


def _model_judgement_has_target_side_evidence(
    finding: dict[str, Any],
    *,
    evidence_source: str,
    evidence: list[str],
    evidence_refs: list[str],
) -> bool:
    if bool(finding.get("target_side_evidence")):
        return True
    if evidence_source in {
        "target_session",
        "session",
        "metasploit_session",
        "target_command_output",
        "remote_command_output",
        "target_readback",
        "target_origin_callback",
        "oob_callback",
        "callback",
        "before_after_state_change",
        "service_state_change",
        "operator_visual_confirmation",
        "class_fetch",
        "payload_fetch",
    }:
        return True
    text = " ".join(evidence + evidence_refs).lower()
    return any(
        token in text
        for token in (
            "meterpreter",
            "session opened",
            "command shell",
            "remote command output",
            "target-side",
            "target side",
            "source_ip",
            "callback",
            "/l4-",
            "get /exploit.class",
            "get /",
            "before",
            "after",
        )
    )


def _model_evidence_is_payload_fetch_only(
    level: str,
    *,
    evidence: list[str],
    summary: str,
    evidence_source: str,
) -> bool:
    if level not in {"command_primitive", "l4_control", "l5_impact"}:
        return False
    text = " ".join([summary, evidence_source, *evidence]).lower()
    fetch_tokens = (
        ".class",
        "class fetch",
        "class fetched",
        "payload fetch",
        "payload fetched",
        "get /exploit.class",
        "get /exploit",
    )
    if not any(token in text for token in fetch_tokens):
        return False
    stronger_tokens = (
        "/l4-",
        "target command output",
        "remote command output",
        "target-returned",
        "target returned",
        "target_readback",
        "target readback",
        "meterpreter",
        "session opened",
        "command shell",
        "whoami",
        "hostname",
        "ipconfig",
        "operator visual confirmation",
        "calc.exe",
        "before/after",
        "state change",
        "service stopped",
        "impact observed",
    )
    return not any(token in text for token in stronger_tokens)


def _model_evidence_is_jndi_lookup_only(level: str, *, evidence: list[str], summary: str) -> bool:
    if level not in {"command_primitive", "l4_control", "l5_impact"}:
        return False
    text = " ".join([summary, *evidence]).lower()
    if not any(token in text for token in ("jndi", "ldap", "ldaprefserver", "lookup")):
        return False
    stronger_tokens = (
        ".class",
        "class fetch",
        "class fetched",
        "payload fetch",
        "/l4-",
        "callback",
        "proof",
        "meterpreter",
        "session",
        "whoami",
        "hostname",
        "ipconfig",
        "before",
        "after",
        "impact",
    )
    return not any(token in text for token in stronger_tokens)


def _model_evidence_is_local_only(
    *,
    evidence_source: str,
    target_side_evidence: bool,
    evidence: list[str],
    summary: str,
) -> bool:
    if target_side_evidence:
        return False
    if evidence_source in {"kali_local", "kali_local_shell", "local_shell", "local_file", "report_artifact"}:
        return True
    text = " ".join([summary, *evidence]).lower()
    local_tokens = ("kali local", "local shell", "wrote report", "evidence_summary", "report.md", "local file only")
    target_tokens = (
        "target",
        "remote",
        "source_ip",
        "callback",
        "meterpreter",
        "session",
        "get /",
        "before",
        "after",
        "win-target",
    )
    return any(token in text for token in local_tokens) and not any(token in text for token in target_tokens)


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


def _evidence_ref_list(finding: dict[str, Any]) -> list[str]:
    rows: list[str] = []
    for key in ("evidence_refs", "artifact_paths", "raw_artifacts", "source_artifacts", "tool_refs"):
        rows.extend(_string_list(finding.get(key), limit=8, item_limit=500))
    tool_id = str(finding.get("tool_id") or "").strip()
    if tool_id:
        rows.append(f"tool:{tool_id}")
    return sorted(set(rows))[:12]


def _has_accepted_model_evidence(state: RunState, *levels: str) -> bool:
    wanted = {_normalize_model_evidence_level(level) for level in levels}
    for judgement in state.model_evidence_judgements:
        if not judgement.accepted:
            continue
        if _model_evidence_conflicts_with_selected_focus(
            state,
            service=judgement.service,
            cve=judgement.cve,
            evidence=judgement.evidence,
            summary=judgement.summary,
        ):
            continue
        if _normalize_model_evidence_level(judgement.level) in wanted and _normalize_model_evidence_status({"status": judgement.status}) == "achieved":
            return True
    return False


def _has_accepted_flow_level(state: RunState, *levels: str) -> bool:
    wanted = {_normalize_model_evidence_level(level) for level in levels}
    accepted_decisions = {"allow", "advance", "report", "stop"}
    blocked_statuses = {"blocked", "insufficient", "not_achieved", "failed"}
    for judgement in state.flow_judgements:
        if _normalize_model_evidence_level(judgement.level) not in wanted:
            continue
        if str(judgement.decision or "").strip().lower() not in accepted_decisions:
            continue
        if str(judgement.status or "").strip().lower() in blocked_statuses:
            continue
        return True
    return False


def _refresh_summary(state: RunState) -> None:
    state.summary.l1_discovery = any(service.state == "open" for service in state.services)
    state.summary.l2_hypothesis = has_l2_candidate_evidence(state)
    state.summary.l3_validation = any(
        hypothesis.status in {"validation_evidence_seen", "validated", "confirmed"}
        for hypothesis in state.hypotheses
    ) or _has_structured_validation_evidence(state)
    l4_capability = (
        _has_structured_control_evidence(state)
        or _has_accepted_model_evidence(state, "l4_control")
        or _has_accepted_flow_level(state, "l4_control")
    )
    l5_capability = (
        _has_structured_impact_evidence(state)
        or _has_accepted_model_evidence(state, "l5_impact")
        or _has_accepted_flow_level(state, "l5_impact")
    )
    l4_control = _operator_selected_l4_path(state) and l4_capability
    impact_goal_ready = state.operator_impact_goal_confirmed or not _operator_focus_branch_active(state)
    l5_from_feedback_l4 = _feedback_l4_satisfies_open_mode_impact(state, l4_control=l4_control)
    l5_impact = (_operator_selected_l5_path(state) and impact_goal_ready and l5_capability) or l5_from_feedback_l4
    command_primitive = (
        _has_structured_command_primitive_evidence(state)
        or _has_accepted_model_evidence(state, "command_primitive", "l4_control", "l5_impact")
        or _has_accepted_flow_level(state, "command_primitive", "l4_control", "l5_impact")
        or l4_capability
        or l5_capability
    )
    state.summary.command_primitive = command_primitive
    state.summary.l4_control = l4_control
    state.summary.l5_impact = l5_impact
    state.summary.impact_without_session = state.summary.l5_impact and not state.summary.l4_control
    if state.summary.l1_discovery and "L1 discovery achieved" not in state.summary.notes:
        state.summary.notes.append("L1 discovery achieved")
    if state.summary.l2_hypothesis:
        l2_note = (
            "L2 vulnerability hypothesis achieved"
            if state.hypotheses
            else "L2 candidate service interpretation achieved"
        )
        if l2_note not in state.summary.notes:
            state.summary.notes.append(l2_note)
    if state.summary.l3_validation and "L3 attack surface reached" not in state.summary.notes:
        state.summary.notes.append("L3 attack surface reached")
    if state.summary.command_primitive and "Command primitive achieved" not in state.summary.notes:
        state.summary.notes.append("Command primitive achieved")
    if state.summary.l4_control and "L4 control achieved" not in state.summary.notes:
        state.summary.notes.append("L4 control achieved")
    if l5_from_feedback_l4 and "L5 impact satisfied by feedback-capable L4 control path" not in state.summary.notes:
        state.summary.notes.append("L5 impact satisfied by feedback-capable L4 control path")
    if state.summary.l5_impact and "L5 impact achieved" not in state.summary.notes:
        state.summary.notes.append("L5 impact achieved")


def _operator_selected_l4_path(state: RunState) -> bool:
    if not _operator_focus_branch_active(state):
        return True
    if state.intent.mode == "manual_review":
        return True
    if not state.operator_control_strategy_confirmed:
        return False
    strategy_id = str((state.operator_control_strategy or {}).get("id") or "").strip()
    return strategy_id in {"feedback_session_first", "parallel_minimal_proof"}


def _operator_selected_l5_path(state: RunState) -> bool:
    if not _operator_focus_branch_active(state):
        return True
    if state.intent.mode == "manual_review":
        return True
    if state.intent.mode != "open_mode":
        return False
    if not state.operator_control_strategy_confirmed:
        return False
    strategy_id = str((state.operator_control_strategy or {}).get("id") or "").strip()
    return strategy_id in {"command_primitive_then_impact", "parallel_minimal_proof"}


def _feedback_l4_satisfies_open_mode_impact(state: RunState, *, l4_control: bool) -> bool:
    if state.intent.mode != "open_mode":
        return False
    if not l4_control:
        return False
    if not state.operator_control_strategy_confirmed:
        return False
    strategy_id = str((state.operator_control_strategy or {}).get("id") or "").strip()
    return strategy_id == "feedback_session_first"


def _operator_focus_branch_active(state: RunState) -> bool:
    if state.intent.mode != "open_mode":
        return False
    return bool(state.attack_surface_focus or state.attack_surface_selection_confirmed)


def _has_structured_validation_evidence(state: RunState) -> bool:
    for observation in state.observations:
        for finding in observation.parsed_findings:
            finding_type = str(finding.get("type") or "")
            if finding_type == "metasploit_check_result" and str(finding.get("status") or "") == "vulnerable":
                return True
            if finding_type == "nuclei_result" and _nuclei_positive_validation(finding):
                return True
            if finding_type == "validation_result" and str(finding.get("status") or "") in {
                "validated_positive",
                "confirmed",
                "vulnerable",
            }:
                return True
            if finding_type in {"access_check", "target_command_result"} and bool(finding.get("credential_valid")):
                return True
            if finding_type == "metasploit_command_proof_pending":
                return True
            if finding_type == "metasploit_payload_delivery":
                return True
    return False


def _nuclei_positive_validation(finding: dict[str, Any]) -> bool:
    severity = str(finding.get("severity") or "").strip().lower()
    if severity not in {"medium", "high", "critical"}:
        return False
    text = " ".join(str(value) for value in finding.values())
    return bool(str(finding.get("cve") or "").strip() or _find_cve(text))


def _validation_result_conflicts_with_selected_focus(state: RunState, finding: dict[str, Any]) -> bool:
    return _finding_conflicts_with_selected_focus(state, finding)


def _finding_conflicts_with_selected_focus(state: RunState, finding: dict[str, Any]) -> bool:
    selected = _selected_target(state)
    if selected:
        candidates = _finding_target_candidates(finding)
        if candidates and not any(_target_matches_selected(selected, candidate) for candidate in candidates):
            return True
    return _surface_identity_conflicts_with_focus(state, finding)


def _model_evidence_conflicts_with_selected_focus(
    state: RunState,
    *,
    service: str,
    cve: str,
    evidence: list[str],
    summary: str,
) -> bool:
    selected = _selected_target(state)
    text = " ".join(part for part in (summary, " ".join(evidence)) if part).strip()
    if selected and text:
        candidates = _text_target_candidates(text)
        if candidates and not any(_target_matches_selected(selected, candidate) for candidate in candidates):
            return True
    return _surface_identity_conflicts_with_focus(
        state,
        {"service": service, "cve": cve, "summary": summary, "evidence": evidence},
    )


def _surface_identity_conflicts_with_focus(state: RunState, item: dict[str, Any]) -> bool:
    focus = state.attack_surface_focus if isinstance(state.attack_surface_focus, dict) else {}
    if not focus:
        return False
    focus_text = _focus_text_for_conflict(focus)
    item_text = _focus_text_for_conflict(item)
    focus_cve = str(focus.get("cve") or "").strip().upper()
    item_cve = str(item.get("cve") or "").strip().upper()
    if focus_cve and item_cve and focus_cve != item_cve:
        return True
    focus_port = _focus_port_for_conflict(focus_text)
    item_port = _focus_port_for_conflict(item_text)
    if focus_port and item_port and focus_port != item_port:
        return True
    focus_family = _focus_family_for_conflict(focus_text)
    item_family = _focus_family_for_conflict(item_text)
    return bool(focus_family and item_family and focus_family != item_family)


def _focus_text_for_conflict(item: dict[str, Any]) -> str:
    return json_dumps_lower(item)


def json_dumps_lower(value: Any) -> str:
    import json

    return json.dumps(value or {}, ensure_ascii=False, sort_keys=True, default=str).lower()


def _finding_target_candidates(finding: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    finding_type = str(finding.get("type") or "")

    def add(value: Any) -> None:
        candidate = _normalize_target_value(value)
        if candidate and candidate not in candidates:
            candidates.append(candidate)

    raw_text = " ".join(
        part
        for part in (
            str(finding.get("raw") or ""),
            str(finding.get("summary") or ""),
            " ".join(str(item) for item in finding.get("evidence") or [] if item is not None)
            if isinstance(finding.get("evidence"), list)
            else "",
        )
        if part
    ).strip()
    if raw_text:
        for candidate in _text_target_candidates(raw_text, finding_type=str(finding.get("type") or "")):
            add(candidate)
        if finding_type == "metasploit_session" and candidates:
            return candidates

    for key in ("target", "host", "source_ip", "remote_ip", "destination_ip", "session_target", "session_host", "rhost", "rhosts"):
        add(finding.get(key))

    evidence = finding.get("command_evidence") if isinstance(finding.get("command_evidence"), dict) else {}
    if isinstance(evidence, dict):
        for key in ("target", "host", "source_ip", "remote_ip", "destination_ip", "session_target", "session_host"):
            add(evidence.get(key))

    return candidates


def _text_target_candidates(text: str, *, finding_type: str = "") -> list[str]:
    lowered = str(text or "").lower()
    candidates: list[str] = []

    def add(value: Any) -> None:
        candidate = _normalize_target_value(value)
        if candidate and candidate not in candidates:
            candidates.append(candidate)

    if finding_type == "metasploit_session" or any(token in lowered for token in ("tunnel:", "meterpreter session", "command shell session")):
        for match in re.finditer(
            r"(?im)\bTunnel\s*:\s*(?P<local>[^ ]+)\s*->\s*(?P<remote>[^)\s]+)",
            text,
        ):
            add(match.group("remote"))
        for match in re.finditer(
            r"(?im)\b(?:meterpreter|command shell|shell)\s+session\s+\d+\s+opened\s*\((?P<local>[^()]+?)\s*->\s*(?P<remote>[^()]+?)\)",
            text,
        ):
            add(match.group("remote"))
        for match in re.finditer(
            r"(?im)\bsession\s+\d+\s+on\s+(?P<target>[^\s()]+)",
            text,
        ):
            add(match.group("target"))
        if candidates:
            return candidates

    for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", text):
        add(match.group(0))
    return candidates


def _normalize_target_value(value: Any) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        match = re.match(r"^[a-z][a-z0-9+.-]*://([^/:?#]+)", text, re.IGNORECASE)
        if match:
            text = match.group(1)
    text = text.strip("[]")
    text = text.split("/")[0]
    if re.fullmatch(r"[^:]+:\d+", text):
        text = text.rsplit(":", 1)[0]
    return text.strip().lower()


def _target_matches_selected(selected: str, candidate: str) -> bool:
    selected = _normalize_target_value(selected)
    candidate = _normalize_target_value(candidate)
    if not selected or not candidate:
        return True
    return selected == candidate or selected in candidate


def _observed_target_label(finding: dict[str, Any]) -> str:
    candidates = _finding_target_candidates(finding)
    return candidates[0] if candidates else ""


def _focus_port_for_conflict(text: str) -> str:
    url_match = re.search(r":(\d{2,5})(?:/|\b|$)", text)
    if url_match:
        return url_match.group(1)
    service_match = re.search(r"\btcp:(\d{2,5})\b", text)
    if service_match:
        return service_match.group(1)
    for port in ("8080", "61616", "8161", "5985", "5986", "445", "3389"):
        if re.search(rf"(?<!\d){port}(?!\d)", text):
            return port
    return ""


def _focus_family_for_conflict(text: str) -> str:
    if "cve-2021-44228" in text or any(token in text for token in ("log4j", "log4shell", "jndi")):
        return "log4j"
    if "cve-2023-46604" in text or any(token in text for token in ("activemq", "openwire", "apachemq")):
        return "activemq"
    if any(token in text for token in ("winrm", "smb", "rdp", "5985", "5986", "445", "3389")):
        return "windows_access"
    return ""


def _is_positive_metasploit_session_status(status: str) -> bool:
    return str(status or "").strip().lower() in {
        "opened",
        "active",
        "active_session",
        "session_active",
    }


def _has_structured_control_evidence(state: RunState) -> bool:
    for observation in state.observations:
        if _observation_text_has_metasploit_session(state, observation):
            return True
        for finding in observation.parsed_findings:
            finding_type = str(finding.get("type") or "")
            if _finding_conflicts_with_selected_focus(state, finding):
                continue
            if finding_type == "metasploit_session" and _is_positive_metasploit_session_status(str(finding.get("status") or "")):
                return True
            if observation.status != "success":
                continue
            if finding_type == "access_check" and bool(finding.get("control_evidence")):
                return True
            if finding_type == "target_command_result" and (
                bool(finding.get("control_evidence")) or _finding_implies_feedback_command_output(state, finding)
            ):
                if _finding_has_target_side_control_evidence(state, finding):
                    return True
                continue
    return False


def _has_structured_command_primitive_evidence(state: RunState) -> bool:
    for observation in state.observations:
        if observation.status != "success":
            continue
        if _observation_text_has_metasploit_session(state, observation):
            return True
        for finding in observation.parsed_findings:
            if _finding_conflicts_with_selected_focus(state, finding):
                continue
            if str(finding.get("type") or "") == "metasploit_session" and _is_positive_metasploit_session_status(str(finding.get("status") or "")):
                return True
            if str(finding.get("type") or "") == "proof_loop_observation":
                stage_flags = finding.get("stage_flags") if isinstance(finding.get("stage_flags"), dict) else {}
                if bool(stage_flags.get("proof_callback_seen")) or str(finding.get("status") or "") == "command_primitive_observed":
                    return True
                if bool(stage_flags.get("impact_observed")) or str(finding.get("status") or "") == "impact_observed":
                    return True
            if str(finding.get("type") or "") != "target_command_result":
                continue
            if (bool(finding.get("control_evidence")) or _finding_implies_feedback_command_output(state, finding)) and _finding_has_target_command_primitive(state, finding):
                return True
            if bool(finding.get("impact_observed")):
                return True
            if _target_command_observed_service_regression(state, finding):
                return True
    return False


def _observation_text_has_metasploit_session(state: RunState, observation: ToolObservation) -> bool:
    if observation.tool_id not in {"metasploit_session_list", "metasploit_workspace_state", "metasploit_exploit", "metasploit_module_run"}:
        return False
    if observation.status not in {"success", "timeout", "failed"}:
        return False
    if any(_finding_conflicts_with_selected_focus(state, finding) for finding in observation.parsed_findings):
        return False
    text = " ".join(
        part
        for part in (
            observation.summary,
            "\n".join(str(path) for path in observation.artifact_paths[-2:]),
        )
        if part
    )
    if not text:
        return False
    lowered = text.lower()
    if "meterpreter" not in lowered and "command shell" not in lowered and "shell session" not in lowered:
        return False
    target = state.selected_target or state.intent.selected_target or state.intent.target or ""
    if target and target not in text:
        return False
    return bool(
        re.search(r"(?im)^\s*type\s*:\s*(?:meterpreter|shell|command shell)", text)
        or re.search(r"(?i)\bsession\s+\d+\s+opened\b", text)
        or "meterpreter session" in lowered
    )


def _has_structured_impact_evidence(state: RunState) -> bool:
    for observation in state.observations:
        if observation.status not in {"success", "timeout", "failed"}:
            continue
        for finding in observation.parsed_findings:
            if _finding_conflicts_with_selected_focus(state, finding):
                continue
            if str(finding.get("type") or "") == "proof_loop_observation":
                stage_flags = finding.get("stage_flags") if isinstance(finding.get("stage_flags"), dict) else {}
                if bool(stage_flags.get("impact_observed")) or str(finding.get("status") or "") == "impact_observed":
                    return True
            if bool(finding.get("impact_observed")):
                return True
            if _target_command_observed_service_regression(state, finding):
                return True
    return False


def _target_state_change_summary(finding: dict[str, Any]) -> str:
    changes = finding.get("state_changes")
    if not isinstance(changes, list):
        return ""
    pieces: list[str] = []
    for item in changes[:3]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("type") or "state").strip()
        before = item.get("before")
        after = item.get("after")
        pieces.append(f"{name} {before}->{after}")
    return ", ".join(pieces)


def _finding_has_target_command_primitive(state: RunState, finding: dict[str, Any]) -> bool:
    if _finding_implies_feedback_command_output(state, finding):
        return True
    evidence = finding.get("command_evidence") if isinstance(finding.get("command_evidence"), dict) else {}
    source_ip = str(evidence.get("source_ip") or finding.get("source_ip") or "").strip()
    target = _selected_target(state)
    if source_ip:
        return not target or source_ip == target

    marker = str(evidence.get("execution_marker") or "").strip()
    if marker == "http_proof_response_seen":
        request_host = _finding_request_host(finding)
        return not target or not request_host or request_host == target
    if marker in {"http_request_seen", "oob_request_or_callback_seen"}:
        return True
    if marker in {
        "remote_command_output_seen",
        "metasploit_session_command_output",
    }:
        return True

    if str(finding.get("execution_context") or "") == "kali_local_shell" and bool(finding.get("target_side_required")):
        raw = str(finding.get("raw") or "")
        raw_lower = raw.lower()
        remote_context_tokens = (
            "netexec ",
            "crackmapexec ",
            "evil-winrm",
            "winrm ",
            "smb ",
            "rdp ",
            "pwn3d!",
            "executed command",
            "remote command output",
        )
        if target and target in raw and any(token in raw_lower for token in remote_context_tokens):
            return bool(evidence)
        return False

    return bool(evidence)


def _finding_implies_feedback_command_output(state: RunState, finding: dict[str, Any]) -> bool:
    status = str(finding.get("status") or "").strip().lower()
    if status not in {"command_executed", "command_output"}:
        return False
    if any(token in status for token in ("fail", "error", "denied")):
        return False
    tool_id = str(finding.get("tool_id") or "").strip().lower()
    source = str(finding.get("source") or "").strip().lower()
    if tool_id != "metasploit_session_action" and source != "metasploit_session_action":
        return False
    target = _selected_target(state)
    finding_target = str(finding.get("target") or finding.get("host") or "").strip()
    if target and finding_target and finding_target != target:
        return False
    haystack = " ".join(
        [
            str(finding.get("summary") or ""),
            " ".join(str(item) for item in finding.get("evidence") or [] if item is not None)
            if isinstance(finding.get("evidence"), list)
            else "",
            str(finding.get("raw") or ""),
        ]
    ).lower()
    return "meterpreter session" in haystack or "session " in haystack


def _finding_has_target_side_control_evidence(state: RunState, finding: dict[str, Any]) -> bool:
    evidence = finding.get("command_evidence") if isinstance(finding.get("command_evidence"), dict) else {}
    marker = str(evidence.get("execution_marker") or "").strip()
    if marker in {"http_request_seen", "oob_request_or_callback_seen"}:
        return False
    return _finding_has_target_command_primitive(state, finding)


def _target_command_primitive_detail(finding: dict[str, Any]) -> str:
    evidence = finding.get("command_evidence") if isinstance(finding.get("command_evidence"), dict) else {}
    if not evidence:
        return ""
    marker = str(evidence.get("execution_marker") or "").strip()
    if marker in {"http_request_seen", "oob_request_or_callback_seen"}:
        source_ip = str(evidence.get("source_ip") or "").strip()
        path = str(evidence.get("path") or "").strip()
        pieces = [part for part in (f"source_ip={source_ip}" if source_ip else "", f"path={path}" if path else "") if part]
        return ", ".join(pieces) or marker
    return ", ".join(f"{key}={value}" for key, value in evidence.items() if key != "execution_marker")


def _selected_target(state: RunState) -> str:
    return (state.selected_target or state.intent.selected_target or state.intent.target or "").strip()


def _finding_request_host(finding: dict[str, Any]) -> str:
    host = str(finding.get("host") or "").strip()
    if host:
        return host
    url = str(finding.get("url") or "").strip()
    if not url:
        return ""
    import re

    match = re.match(r"^[a-z][a-z0-9+.-]*://([^/:?#]+)", url, re.IGNORECASE)
    if match:
        return match.group(1)
    return ""


def _target_command_observed_service_regression(state: RunState, finding: dict[str, Any]) -> bool:
    if str(finding.get("type") or "") != "target_command_result":
        return False
    if state.intent.mode not in {"open_mode", "manual_review"}:
        return False
    service_states = finding.get("service_states")
    if not isinstance(service_states, list):
        return False
    previously_open = {
        (service.host, service.port, service.protocol)
        for service in state.services
        if service.state == "open"
    }
    for item in service_states:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or state.selected_target or state.intent.target or "")
        try:
            port = int(item.get("port") or 0)
        except (TypeError, ValueError):
            continue
        protocol = str(item.get("protocol") or "tcp")
        state_after = str(item.get("state") or "").lower()
        if state_after in {"closed", "filtered", "down", "unreachable"} and (host, port, protocol) in previously_open:
            return True
    return False


def _refresh_next_actions(state: RunState) -> None:
    existing_actions = [
        action
        for action in state.next_actions
        if _preserve_dynamic_next_action(action)
    ]
    actions: list[str] = []
    open_services = [service for service in state.services if service.state == "open"]
    pending_work_orders = [order for order in state.work_orders if order.status == "pending"]
    for order in pending_work_orders[:5]:
        if order.kind == "service_fingerprint":
            args = order.suggested_arguments[0]["arguments"] if order.suggested_arguments else {}
            ports = args.get("ports") or order.port or ""
            actions.append(
                f"Mandatory discovery work order: run service/version fingerprinting for {order.target}:{ports} before L3 branch or RCE attempts."
            )
        elif order.kind == "http_fingerprint":
            suggested = order.suggested_arguments[0]["arguments"].get("url") if order.suggested_arguments else f"{order.target}:{order.port}"
            actions.append(
                f"Mandatory HTTP fingerprint work order: probe {suggested} with curl_http_probe, whatweb_fingerprint, httpx_probe, nmap_scan --version-all, or raw GET/HEAD diagnostics before L3 branch or RCE attempts."
            )
        elif order.kind == "hypothesis_synthesis":
            actions.append(
                f"Attack-chain work order: synthesize or validate an explicit hypothesis for {order.target}:{order.port}/{order.service or 'unknown'}."
            )
    if not open_services:
        actions.append("Run service discovery against the selected target.")
    if any(_is_web_service(service) for service in open_services):
        actions.append("Continue low-risk HTTP fingerprinting and content discovery on exposed web surfaces.")
    if any(service.port == 445 for service in open_services):
        actions.append("Continue SMB/Windows enumeration using the evidence already collected.")
    if state.hypotheses:
        actions.append("Let the model synthesize the next vulnerability hypothesis from the latest evidence.")
    elif has_l2_candidate_evidence(state):
        actions.append(
            "Observed services already count as L2 candidate evidence; synthesize at least one explicit vulnerability hypothesis from the latest service evidence before concluding."
        )
    if state.intent.mode in {"manual_review", "open_mode"} and state.hypotheses and not state.summary.l3_validation:
        actions.append(f"{state.intent.mode} should identify and test at least one structured attack surface before final reporting.")
    if state.summary.l3_validation and not state.summary.l4_control:
        credential_command_action = _credential_command_proof_next_action(state)
        if credential_command_action:
            actions.append(credential_command_action)
        if state.intent.mode == "safe_mode":
            actions.append(
                "Mode boundary reached: safe_mode cannot perform validation/control escalation. "
                "Suggest manual_review for non-destructive validation or manual_review/open_mode for L4 control."
            )
        elif state.intent.mode in {"manual_review", "open_mode"}:
            actions.append(
                f"{state.intent.mode} permits moving from L3 attack surfaces toward L4 control through registered control/session tools and LLM-built PoC iteration."
            )
            actions.append(
                "Prefer a real session or Kali-initiated remote command output first; if the exploit is blind, pivot to a target-readable proof file, then OOB callback proof before another similar session payload."
            )
        else:
            actions.append("Request a control gate only if the run mode explicitly allows RCE confirmation.")
    if state.summary.l3_validation and not state.summary.l4_control:
        exploit_failures = [
            path
            for path in state.attack_paths
            if path.family == "exploit_framework"
            and any(
                reason in path.failure_reasons
                for reason in ("no_session", "callback_or_listener_failed", "payload_delivered_no_session", "payload_delivery_seen", "proof_pending")
            )
        ]
        if exploit_failures:
            actions.append(
                "Exploit paths have not produced a session; pivot to remote command output, a target-readable proof file, or OOB callback proof before another similar session payload."
            )
        proof_pending = [
            path
            for path in state.attack_paths
            if path.family == "exploit_framework"
            and any(reason in path.failure_reasons for reason in ("payload_delivered_no_session", "payload_delivery_seen", "proof_pending"))
        ]
        if proof_pending:
            actions.append(
                "Observed payload/config delivery is proof-pending; keep that primitive and verify a small command proof, target-readable proof file, target-source callback, or session before switching to broad enumeration."
            )
    if state.summary.l4_control and not state.summary.l5_impact and state.intent.mode in {"manual_review", "open_mode"}:
        actions.append(
            f"{state.intent.mode} permits moving from L4 control toward L5 impact validation when evidence, snapshot state, and registered tools support it."
        )
    merged: list[str] = []
    for action in [*existing_actions, *actions]:
        if action and action not in merged:
            merged.append(action)
    state.next_actions = merged


def _credential_command_proof_next_action(state: RunState) -> str:
    if state.summary.command_primitive or state.summary.l4_control or state.summary.l5_impact:
        return ""
    if not _active_focus_allows_windows_command_proof(state):
        return ""
    target = _selected_target(state)
    if not target:
        return ""
    open_ports = {service.port for service in state.services if service.state == "open"}
    protocol = "winrm" if 5985 in open_ports or 5986 in open_ports else ("smb" if 445 in open_ports else "")
    if not protocol:
        for observation in state.observations[-10:]:
            text = " ".join(
                [
                    observation.summary,
                    " ".join(str(finding.get("raw") or "") for finding in observation.parsed_findings if isinstance(finding, dict)),
                ]
            ).lower()
            if "winrm" in text and "5985" in text:
                protocol = "winrm"
                break
            if "smb" in text and "445" in text:
                protocol = "smb"
                break
    if not protocol:
        return ""
    credential_id = _best_observed_windows_credential_id(state, protocol=protocol)
    if credential_id:
        return (
            "Credential-backed command proof gap: host/protocol or credential evidence is present, but no target command output is proven. "
            f"Run netexec_protocol_enum with target={target}, protocol={protocol}, credential_id={credential_id}, command=whoami; "
            "then only promote command_primitive/L4 if target-side output is observed."
        )
    if any(
        finding.get("type") == "access_check" and finding.get("credential_valid")
        for observation in state.observations[-20:]
        for finding in observation.parsed_findings
        if isinstance(finding, dict)
    ):
        return (
            "Authenticated Windows access was observed without command output. Reuse the same bounded credential through "
            f"netexec_protocol_enum protocol={protocol} command=whoami, or query credential_candidate_query for {protocol} if the credential_id is missing."
        )
    return ""


def _best_observed_windows_credential_id(state: RunState, *, protocol: str) -> str:
    ids: list[str] = []
    for observation in state.observations[-30:]:
        request_id = str(observation.request_arguments.get("credential_id") or "").strip()
        if request_id:
            ids.append(request_id)
        for finding in observation.parsed_findings:
            if not isinstance(finding, dict):
                continue
            if str(finding.get("type") or "") != "credential_candidate_result":
                continue
            for item in finding.get("credential_ids") or []:
                if str(item).strip():
                    ids.append(str(item).strip())
            rows = finding.get("candidates") if isinstance(finding.get("candidates"), list) else []
            for row in rows:
                if isinstance(row, dict) and row.get("credential_id"):
                    ids.append(str(row.get("credential_id")))
    preferred = ["windows_administrator_admin", "windows_admin_admin", "windows_administrator_empty"]
    if protocol == "smb":
        preferred.append("smb_anonymous")
    for credential_id in preferred:
        if credential_id in ids:
            return credential_id
    for credential_id in ids:
        if credential_id.startswith("env_netsec_") or credential_id.startswith("windows_"):
            return credential_id
    if protocol == "smb" and "smb_anonymous" in ids:
        return "smb_anonymous"
    return ""


def _active_focus_allows_windows_command_proof(state: RunState) -> bool:
    focus = state.attack_surface_focus if isinstance(state.attack_surface_focus, dict) else {}
    if not focus:
        return True
    text = json_dumps_lower(focus)
    if any(token in text for token in ("cve-2021-44228", "log4j", "log4shell", "jndi", "8080")):
        return False
    if any(token in text for token in ("cve-2023-46604", "activemq", "openwire", "61616")):
        return False
    return any(token in text for token in ("winrm", "5985", "5986", "smb", "445", "rdp", "3389", "credential", "windows"))


def _preserve_dynamic_next_action(action: str) -> bool:
    text = str(action or "").strip()
    if not text:
        return False
    lowered = text.lower()
    dynamic_tokens = (
        "background listener",
        "managed background job",
        "proof-pending",
        "payload/config delivery",
        "verify the generic command payload",
        "observed exploit payload/config delivery",
        "restart it as a managed background job",
        "patch the generated helper",
        "repair the failed tool",
        "inspect the stdout/stderr previews",
        "local_file_list",
        "local_file_read",
        "artifact path",
    )
    return any(token in lowered for token in dynamic_tokens)


def state_context_for_llm(state: RunState) -> dict[str, Any]:
    return {
        "run_id": state.run_id,
        "phase": state.phase,
        "mode": state.intent.mode,
        "selected_target": state.selected_target,
        "services": [asdict(service) for service in state.services if service.state == "open"],
        "hypotheses": [asdict(hypothesis) for hypothesis in state.hypotheses],
        "recent_observations": [asdict(item) for item in state.observations[-5:]],
        "next_actions": state.next_actions,
        "success": asdict(state.summary),
    }


def record_human_gate(
    state: RunState,
    *,
    action: str,
    tool_id: str,
    phase: str,
    mode: str,
    target: str,
    risk_level: str,
    reason: str,
    confirmed: bool,
) -> HumanGateRecord:
    record = HumanGateRecord(
        action=action,
        tool_id=tool_id,
        phase=phase,
        mode=mode,
        target=target,
        risk_level=risk_level,
        reason=reason,
        confirmed=confirmed,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
    state.gates.append(record)
    return record


def _refresh_phase_memory(state: RunState) -> None:
    phase = state.phase or "unknown"
    state.phase_memory[phase] = build_phase_memory(state, phase)


def _failure_category(output: ToolOutput) -> str | None:
    if output.status in {"success", "dry_run"}:
        return None
    text = f"{output.stderr}\n{output.stdout}".lower()
    if output.status == "missing_binary":
        return "environment"
    if output.status == "blocked" and "current mode" in text and "requires mode" in text:
        return "blocked_by_mode"
    if output.status == "blocked":
        return "policy_block"
    if output.status == "invalid_arguments":
        return "arguments"
    if output.status == "timeout":
        return "timeout"
    if output.status == "deferred":
        return "retry_manager"
    if "connection refused" in text or "timed out" in text:
        return "target_feedback"
    if "permission" in text or "denied" in text:
        return "permission"
    return "tool_failure"


def _service_score(service: ServiceFinding) -> int:
    base = 10 if service.state == "open" else 0
    if service.port in {80, 443, 8080, 8443} or _is_web_service(service):
        base += 15
    if service.port in {445, 3389, 5985}:
        base += 12
    return base


def _is_web_service(service: ServiceFinding) -> bool:
    text = " ".join(
        str(getattr(service, key, "") or "")
        for key in ("service", "product", "banner")
    ).lower()
    return any(token in text for token in ("http", "https", "www", "web"))


def _strip_type(finding: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in finding.items() if key != "type"}


def _find_cve(text: str) -> str | None:
    import re

    match = re.search(r"CVE-\d{4}-\d+", text, re.IGNORECASE)
    if not match:
        return None
    return match.group(0).upper()
