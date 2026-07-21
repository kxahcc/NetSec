from __future__ import annotations

import json
import re
import hashlib
from dataclasses import dataclass, field
from typing import Any

from agent.core.models import ToolOutput
from agent.core.run_state import RunState
from agent.llm.base import usage_from_result


HIGH_VALUE_TOOL_IDS = {
    "metasploit_check",
    "metasploit_exploit",
    "metasploit_module_run",
    "metasploit_console_rpc",
    "metasploit_session_list",
    "metasploit_session_action",
    "metasploit_workspace_state",
    "nuclei_safe_templates",
    "nuclei_fingerprint",
    "python_probe_runner",
    "kali_bash_exec",
    "kali_bash_status",
    "local_shell_command",
    "target_shell_command",
}

SIGNAL_TOOL_IDS = HIGH_VALUE_TOOL_IDS | {
    "curl_http_probe",
    "whatweb_fingerprint",
    "httpx_probe",
    "nmap_service_scan",
    "nmap_scan",
}

PASSIVE_FINGERPRINT_TOOL_IDS = {
    "curl_http_probe",
    "whatweb_fingerprint",
    "httpx_probe",
    "nmap_service_scan",
    "nmap_scan",
}

SKIP_STATUSES = {
    "blocked",
    "deferred",
    "dry_run",
    "invalid_arguments",
    "not_implemented",
}

POSITIVE_SIGNAL_PATTERNS = (
    r"\bappears to be vulnerable\b",
    r"\btarget is vulnerable\b",
    r"\bis vulnerable\b",
    r"\bfound via\b",
    r"\blog4shell found\b",
    r"\bsession \d+ opened\b",
    r"\bcommand shell session\b",
    r"\bmeterpreter session\b",
    r"\bproof callback\b",
    r"\bcallback seen\b",
    r"\bGET /(?:l4|proof|pwn|rce|callback)[^\s]*",
    r"\bimpact observed\b",
    r"\bstate change\b",
)

HYPOTHESIS_SIGNAL_PATTERNS = (
    r"\blog4shell\b",
    r"\blog4shell lab\b",
    r"\blog4j\b",
    r"\bjndi\b",
    r"\bjboss enterprise application platform\b",
    r"\bapache struts\b",
    r"\bactivemq\b",
    r"\bopenwire\b",
    r"\bapachemq\b",
    r"\bcve-2023-46604\b",
)

UNCERTAIN_STATUSES = {"unknown", "uncertain", "attempted", "failed", ""}


@dataclass(frozen=True)
class ToolOutputAnalysis:
    findings: tuple[dict[str, Any], ...] = ()
    usage: dict[str, int] = field(default_factory=dict)
    skipped_reason: str = ""
    raw_response_preview: str = ""


class ToolOutputAnalyst:
    """LLM-assisted second-pass interpretation for high-value tool output.

    Static parsers remain the fast first pass.  This role is intentionally
    narrow: it reads raw or near-raw output, cites concrete evidence lines, and
    emits structured facts that the existing observer can process.
    """

    def __init__(
        self,
        provider: Any,
        *,
        enabled: bool = True,
        mode: str = "target_facing",
        max_chars: int = 6000,
    ) -> None:
        self.provider = provider
        self.enabled = enabled
        self.mode = mode
        self.max_chars = max(1200, int(max_chars or 6000))
        self._seen_output_hashes: set[str] = set()

    def should_analyze(self, state: RunState | None, output: ToolOutput) -> tuple[bool, str]:
        if not self.enabled:
            return False, "disabled"
        if output.status in SKIP_STATUSES:
            return False, f"status:{output.status}"
        if any(str(item.get("source") or "") == "llm_tool_output_analyst" for item in output.parsed_findings):
            return False, "already_analyzed"
        text = _tool_text(output)
        if len(text.strip()) < 40:
            return False, "output_too_short"
        if self.mode.strip().lower() in {"off", "disabled", "false"}:
            return False, "mode_off"

        tool_id = output.tool_id
        positive_signal = _has_positive_signal(text)
        hypothesis_signal = _has_hypothesis_signal(text)
        parsed_uncertain = _has_uncertain_or_sparse_parser_output(output)
        high_value = tool_id in HIGH_VALUE_TOOL_IDS
        signal_tool = tool_id in SIGNAL_TOOL_IDS
        service_or_http_output = _has_service_or_http_fingerprint_output(output)
        if self.mode.strip().lower() in {"always", "all"}:
            return high_value or positive_signal or hypothesis_signal, "always_high_value_or_positive"
        if self.mode.strip().lower() in {"target_facing", "result_analyst", "mainline"}:
            if high_value or positive_signal or hypothesis_signal:
                return True, "target_facing_high_value_or_signal"
            if signal_tool and service_or_http_output:
                return True, "target_facing_service_l2_required"
            return False, "not_target_facing_signal"
        if positive_signal:
            return True, "positive_or_control_signal"
        if signal_tool and hypothesis_signal:
            return True, "service_or_vulnerability_hypothesis_signal"
        if high_value and parsed_uncertain:
            return True, "high_value_uncertain_parser"
        if state and state.phase in {"vulnerability_hypothesis", "validation", "rce_confirmation", "impact_validation"}:
            if high_value and not output.parsed_findings:
                return True, "high_value_unparsed_output"
        return False, "not_high_value_or_uncertain"

    def analyze(self, state: RunState | None, output: ToolOutput) -> ToolOutputAnalysis:
        should_run, reason = self.should_analyze(state, output)
        if not should_run:
            return ToolOutputAnalysis(skipped_reason=reason)
        output_hash = _analysis_output_hash(output)
        if output_hash in self._seen_output_hashes:
            return ToolOutputAnalysis(skipped_reason="duplicate_output_hash")

        messages = [
            {
                "role": "system",
                "content": (
                    "You are Tool Output Analyst for an authorized, isolated lab agent. "
                    "Your job is to inspect raw tool output and return only facts that are directly supported by the output. "
                    "Do not invent vulnerabilities, command execution, sessions, callbacks, or impacts. "
                    "If evidence is ambiguous, return status unknown and recommend the next evidence step. "
                    "Return strict JSON only; no markdown."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    _analysis_prompt_payload(state, output, self.max_chars),
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            },
        ]
        result = self.provider.chat(messages=messages, tools=None, temperature=0.0, tool_choice="none")
        content = str((getattr(result, "message", {}) or {}).get("content") or "")
        payload = _json_object_from_text(content)
        findings = _normalize_analysis_findings(payload, output=output, state=state)
        self._seen_output_hashes.add(output_hash)
        return ToolOutputAnalysis(
            findings=tuple(findings),
            usage=usage_from_result(result),
            raw_response_preview=content[:1000],
        )


def _analysis_prompt_payload(state: RunState | None, output: ToolOutput, max_chars: int) -> dict[str, Any]:
    text = _tool_text(output)
    stdout_excerpt = _middle_truncated(output.stdout, max_chars=max_chars // 2)
    stderr_excerpt = _middle_truncated(output.stderr, max_chars=max_chars // 4)
    return {
        "task": "Analyze this tool output and emit structured findings for the main penetration-test agent.",
        "rules": [
            "Use only the quoted stdout/stderr, request arguments, and existing parsed findings.",
            "Be extremely concise: emit at most 12 findings, one short sentence per summary/rationale, and at most one evidence item per finding unless a positive validation needs two.",
            "Do not restate full banners, full commands, XML, tables, or long stdout; cite the smallest identifying phrase.",
            "For scanner/check positive evidence, emit validation_result with status validated_positive.",
            "For passive fingerprint tools such as nmap/httpx/whatweb/curl, do not emit validation_result unless the output itself contains explicit vulnerability/check/callback evidence.",
            "For suspicious service or application evidence that suggests a CVE but does not prove exploitation, emit vulnerability_hypothesis, not validation_result.",
            "For Java web/application-stack fingerprints such as JBoss, WildFly, Tomcat, Jetty, Spring, Servlet, Java, Log4j, or Log4Shell, emit a concise L2 vulnerability_hypothesis or service_l2_judgement with recommended validation such as explicit HTTP input probing, nuclei/log4shell scanner, or JNDI/OOB canary; do not mark L3 without scanner/check/OOB proof.",
            "If HTTP body or banner explicitly contains an intentional vulnerable marker such as 'log4shell lab ok', treat CVE-2021-44228 as a high-confidence validation-ready hypothesis and recommend scanner or JNDI/OOB input-sink validation; this is not yet command execution.",
            "For ActiveMQ OpenWire/apachemq service fingerprints with version evidence in the affected family such as 5.18.2 or 5.15.13-5.18.3, emit a high-confidence vulnerability_hypothesis for CVE-2023-46604 on the exact tcp port and recommend Metasploit check plus OOB command-proof validation. This is L3 candidate evidence, not command primitive/L4/L5.",
            "For metasploit_session_list, metasploit_session_action, and metasploit_workspace_state output, preserve session ids, session type, tunnel, Info, workspace counts, and job/session state. These outputs can be strong control evidence even when they are not new exploit attempts.",
            "For generic SMB, MQTT, AMQP, RDP, or WinRM labels without product/version/CVE/access evidence, emit service_l2_judgement status no_clear_hypothesis or needs_more_fingerprint; do not force CVE validation budget.",
            "For an HTTP-like port that is open but curl/httpx/whatweb time out or return empty output, emit service_l2_judgement status needs_more_fingerprint and recommend bounded fallback such as nmap service_version with --version-all, raw GET/HEAD banner grab, longer timeout, or target service availability check; do not repeat the same HTTP probe indefinitely.",
            "For every observed service or HTTP host:port that does not yet support a specific vulnerability hypothesis, emit service_l2_judgement so the main agent can mark L2 coverage.",
            "For a real session or target-returned command output, emit target_command_result or metasploit_session as appropriate.",
            "When stdout/stderr directly supports a success level, also emit evidence_judgement with level command_primitive, l4_control, or l5_impact; this is the LLM evidence-judge handoff that lets the harness update state without relying on a tool-specific parser. If L4/L5-looking evidence appears before the operator has chosen the post-primitive direction/impact goal, still emit the judgement; the harness records it as capability evidence, first marks command_primitive, then asks for the operator branch before final L4/L5 completion.",
            "For evidence_judgement, cite the concrete tool output or artifact path in evidence/evidence_refs and set target_side_evidence=true only when the proof is target-origin callback, target command output, target-readable readback, real session, before/after target state, or operator visual confirmation.",
            "Do not emit evidence_judgement from local-only success text, generated reports, a listener merely starting, or LDAP/JNDI lookup alone.",
            "For metasploit_session_action or metasploit_session_list output, do not create new validation_result/CVE findings from generic session commands such as whoami, hostname, ipconfig, type, or dir; report only the session or command evidence unless the raw output itself names the CVE/module being validated.",
            "For blind target-origin callbacks/OOB command proof, emit proof_loop_observation or target_command_result with command_evidence.execution_marker=http_request_seen/oob_request_or_callback_seen.",
            "For LDAP/JNDI lookup output, do not imply class loading or command execution unless stdout/stderr shows an HTTP .class fetch, a proof callback path such as /l4-..., target-returned command output, or a session. LDAP/JNDI lookup alone is only proof_loop_observation status jndi_lookup_seen.",
            "For before/after service shutdown, reboot, crash, or other observable impact, set impact_observed=true only when the output shows the state change.",
            "If a tool failed because of local command/script/dependency/path issues, emit tool_exec_failure_feedback, not validation_result.",
            "Always cite short evidence strings copied or paraphrased from the output.",
        ],
        "accepted_finding_shapes": {
            "validation_result": {
                "type": "validation_result",
                "status": "validated_positive|confirmed|vulnerable|validated_negative|unknown",
                "target": "ip-or-host",
                "service": "tcp:port or service",
                "port": "integer when known",
                "cve": "CVE id when directly known or named by the tool/module",
                "title": "short vulnerability title",
                "summary": "short evidence summary",
                "evidence": ["short evidence line"],
                "input_sinks": [{"location": "header|query|path|body|unknown", "name": "sink name"}],
                "recommended_next_goal": "next proof step",
                "confidence": "high|medium|low",
            },
            "vulnerability_hypothesis": {
                "type": "vulnerability_hypothesis",
                "status": "hypothesis|validation_evidence_seen",
                "target": "ip-or-host",
                "service": "tcp:port or service",
                "port": "integer when known",
                "cve": "CVE id when directly suggested by the tool output or well-known product signal",
                "title": "short hypothesis title",
                "rationale": "why this output suggests the hypothesis",
                "evidence": ["short evidence line"],
                "recommended_next_goal": "specific validation step",
                "confidence": "high|medium|low",
            },
            "llm_tool_output_analysis": {
                "type": "llm_tool_output_analysis",
                "status": "unknown|evidence_seen|blocked",
                "summary": "short analysis if no stronger structured finding is justified",
                "evidence": ["short evidence line"],
                "recommended_next_goal": "next evidence step",
            },
            "service_l2_judgement": {
                "type": "service_l2_judgement",
                "status": "hypothesis_queued|no_clear_hypothesis|needs_more_fingerprint|ruled_out",
                "target": "ip-or-host",
                "service": "tcp:port or service",
                "port": "integer when known",
                "rationale": "short evidence-based L2 judgement for this observed service",
                "evidence": ["short evidence line"],
                "recommended_next_goal": "specific next L2/L3 step if needed",
            },
            "tool_exec_failure_feedback": {
                "type": "tool_exec_failure_feedback",
                "failure_class": "dependency_missing|file_not_found|script_traceback|shell_syntax_error|timeout_interactive|path_mismatch|tool_failure",
                "summary": "what failed locally",
                "repair_guidance": ["one concrete repair step"],
            },
            "evidence_judgement": {
                "type": "evidence_judgement",
                "level": "command_primitive|l4_control|l5_impact",
                "status": "achieved|insufficient|not_achieved",
                "target": "ip-or-host",
                "service": "tcp:port or service",
                "cve": "optional CVE id",
                "summary": "why this proof level is or is not achieved",
                "evidence": ["short evidence line"],
                "evidence_refs": ["tool id or artifact path"],
                "evidence_source": "target_origin_callback|target_command_output|target_readback|metasploit_session|before_after_state_change|operator_visual_confirmation|other",
                "target_side_evidence": "boolean",
                "confidence": "high|medium|low",
            },
        },
        "state": _compact_state(state),
        "tool_output": {
            "tool_id": output.tool_id,
            "status": output.status,
            "returncode": output.returncode,
            "command_preview": " ".join(output.command)[:500],
            "request_arguments": _compact_value(output.request_arguments, limit=1400),
            "existing_parsed_findings": _compact_value(list(output.parsed_findings), limit=2200),
            "summary": output.summary[:1000],
            "artifact_paths": list(output.artifact_paths)[:8],
            "stdout_excerpt": stdout_excerpt,
            "stderr_excerpt": stderr_excerpt,
            "raw_output_chars": len(text),
        },
        "response_schema": {
            "findings": [
                {
                    "type": "validation_result|vulnerability_hypothesis|service_l2_judgement|llm_tool_output_analysis|tool_exec_failure_feedback|target_command_result|proof_loop_observation|metasploit_session|evidence_judgement",
                    "status": "string",
                    "level": "string optional for evidence_judgement",
                    "target": "string optional",
                    "service": "string optional",
                    "port": "integer optional",
                    "cve": "string optional",
                    "title": "string optional",
                    "summary": "string",
                    "evidence": ["string"],
                    "input_sinks": [{"location": "string", "name": "string"}],
                    "recommended_next_goal": "string optional",
                    "evidence_refs": ["string optional"],
                    "evidence_source": "string optional",
                    "target_side_evidence": "boolean optional",
                    "confidence": "high|medium|low optional",
                }
            ]
        },
    }


def _compact_state(state: RunState | None) -> dict[str, Any]:
    if state is None:
        return {}
    return {
        "run_id": state.run_id,
        "mode": state.intent.mode,
        "phase": state.phase,
        "selected_target": state.selected_target or state.intent.selected_target or state.intent.target or "",
        "success_levels": {
            "l1_discovery": state.summary.l1_discovery,
            "l2_hypothesis": state.summary.l2_hypothesis,
            "l3_validation": state.summary.l3_validation,
            "command_primitive": state.summary.command_primitive,
            "l4_control": state.summary.l4_control,
            "l5_impact": state.summary.l5_impact,
        },
        "known_services": [
            {
                "host": item.host,
                "port": item.port,
                "protocol": item.protocol,
                "service": item.service,
                "product": item.product,
                "version": item.version,
                "banner": item.banner[:180],
            }
            for item in state.services[-12:]
        ],
        "recent_hypotheses": [
            {
                "id": item.id,
                "target": item.target,
                "service": item.service,
                "cve": item.cve,
                "title": item.title,
                "status": item.status,
            }
            for item in state.hypotheses[-8:]
        ],
    }


def _normalize_analysis_findings(
    payload: dict[str, Any] | None,
    *,
    output: ToolOutput,
    state: RunState | None,
) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    raw_findings = payload.get("findings")
    if isinstance(raw_findings, dict):
        raw_findings = [raw_findings]
    if not isinstance(raw_findings, list):
        raw_findings = [payload] if payload.get("type") else []

    normalized: list[dict[str, Any]] = []
    default_target = _default_target(state, output)
    default_service = _default_service(output)
    for raw in raw_findings:
        if not isinstance(raw, dict):
            continue
        finding = _compact_value(raw, limit=2200)
        if not isinstance(finding, dict):
            continue
        finding_type = str(finding.get("type") or "llm_tool_output_analysis").strip()
        finding["type"] = finding_type
        finding["source"] = "llm_tool_output_analyst"
        finding["tool_id"] = output.tool_id
        finding.setdefault("target", default_target)
        finding.setdefault("host", default_target)
        if default_service:
            finding.setdefault("service", default_service)
        if not finding.get("port"):
            port = _port_from_service(str(finding.get("service") or default_service))
            if port:
                finding["port"] = port
        if finding.get("cve"):
            finding["cve"] = str(finding["cve"]).strip().upper()
        status = str(finding.get("status") or "").strip().lower()
        if finding_type == "target_command_result" and _looks_like_jndi_lookup_only(output, finding):
            finding["type"] = "proof_loop_observation"
            finding["status"] = "jndi_lookup_seen"
            finding["control_evidence"] = False
            finding["stage_flags"] = {"jndi_lookup_seen": True}
            finding["failure_reasons"] = ["jndi_lookup_without_payload_fetch"]
            finding.setdefault(
                "required_next_steps",
                [
                    "Use a reliable LDAPRefServer/class-server/OOB proof path and observe .class fetch or command callback before claiming command primitive."
                ],
            )
            finding_type = "proof_loop_observation"
        if finding_type == "validation_result" and status in {"positive", "vulnerable", "validated", "confirmed"}:
            finding["status"] = "validated_positive" if status in {"positive", "validated"} else status
        evidence = finding.get("evidence")
        if isinstance(evidence, str):
            finding["evidence"] = [evidence[:500]]
        elif isinstance(evidence, list):
            finding["evidence"] = [str(item)[:500] for item in evidence[:6] if str(item).strip()]
        else:
            finding["evidence"] = []
        if finding_type in {"evidence_judgement", "evidence_judgment", "model_evidence_judgement", "model_evidence_judgment"}:
            refs = finding.get("evidence_refs")
            if isinstance(refs, str):
                evidence_refs = [refs]
            elif isinstance(refs, list):
                evidence_refs = [str(item) for item in refs if str(item).strip()]
            else:
                evidence_refs = []
            evidence_refs.extend(str(path) for path in output.artifact_paths[:4])
            evidence_refs.append(f"tool:{output.tool_id}")
            finding["evidence_refs"] = sorted(set(item[:500] for item in evidence_refs if item.strip()))[:8]
            finding["target_side_evidence"] = bool(finding.get("target_side_evidence"))
            if finding.get("level"):
                finding["level"] = str(finding.get("level") or "").strip().lower().replace("-", "_").replace(" ", "_")
        if finding_type == "validation_result" and str(finding.get("status") or "").lower() in {
            "validated_positive",
            "confirmed",
            "vulnerable",
        }:
            if output.tool_id in {"metasploit_session_action", "metasploit_session_list"}:
                continue
            if not finding["evidence"] and not str(finding.get("summary") or "").strip():
                continue
            if output.tool_id in PASSIVE_FINGERPRINT_TOOL_IDS and not _validation_supported_by_tool_output(output, finding):
                finding = _downgrade_unsupported_passive_validation(finding)
                finding_type = str(finding.get("type") or finding_type)
        normalized.append(finding)
    return normalized[:8]


def _tool_text(output: ToolOutput) -> str:
    return "\n".join(part for part in (output.stdout, output.stderr, output.summary) if part)


def _looks_like_jndi_lookup_only(output: ToolOutput, finding: dict[str, Any]) -> bool:
    text = "\n".join(
        part
        for part in (
            _tool_text(output),
            str(finding.get("summary") or ""),
            "\n".join(str(item) for item in finding.get("evidence") or []),
        )
        if part
    ).lower()
    if not any(token in text for token in ("ldap", "jndi", "ldaprefserver", "lookup")):
        return False
    if re.search(r"(?i)\bGET\s+/\S*\.class\b", text):
        return False
    if any(
        token in text
        for token in (
            "class fetch",
            "class fetched",
            "/l4-",
            "proof callback",
            "command primitive",
            "command execution confirmed",
            "meterpreter session",
            "session opened",
            "shell session",
            "whoami",
            "hostname",
            "ipconfig",
        )
    ):
        return False
    return True


def _analysis_output_hash(output: ToolOutput) -> str:
    payload = {
        "tool_id": output.tool_id,
        "status": output.status,
        "returncode": output.returncode,
        "stdout": output.stdout,
        "stderr": output.stderr,
        "summary": output.summary,
        "args": output.request_arguments,
    }
    return hashlib.sha1(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _has_positive_signal(text: str) -> bool:
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in POSITIVE_SIGNAL_PATTERNS)


def _has_hypothesis_signal(text: str) -> bool:
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in HYPOTHESIS_SIGNAL_PATTERNS)


def _validation_supported_by_tool_output(output: ToolOutput, finding: dict[str, Any]) -> bool:
    """Return True only when a passive tool output really contains validation evidence."""

    text = "\n".join(
        part
        for part in (
            _tool_text(output),
            str(finding.get("summary") or ""),
            "\n".join(str(item) for item in finding.get("evidence") or []),
        )
        if part
    )
    if _has_positive_signal(text):
        return True
    lowered = text.lower()
    if re.search(r"\bcve-\d{4}-\d+\b", lowered) and any(
        token in lowered
        for token in (
            "vulnerable",
            "confirmed",
            "validated",
            "detected",
            "matched",
            "found via",
            "callback",
            "proof",
        )
    ):
        return True
    return False


def _downgrade_unsupported_passive_validation(finding: dict[str, Any]) -> dict[str, Any]:
    """Convert an analyst overreach into L2/analysis so it cannot light L3."""

    downgraded = dict(finding)
    if downgraded.get("cve") or re.search(r"\bcve-\d{4}-\d+\b", json.dumps(downgraded, default=str), re.IGNORECASE):
        downgraded["type"] = "vulnerability_hypothesis"
        downgraded["status"] = "hypothesis"
        downgraded.setdefault(
            "recommended_next_goal",
            "Run a service-specific scanner/check or benign proof before treating this fingerprint as L3 validation.",
        )
        rationale = str(downgraded.get("rationale") or downgraded.get("summary") or "").strip()
        downgraded["rationale"] = rationale or "Passive fingerprint output suggests a possible vulnerability but does not prove it."
    else:
        downgraded["type"] = "llm_tool_output_analysis"
        downgraded["status"] = "evidence_seen"
        downgraded.setdefault(
            "recommended_next_goal",
            "Use this as fingerprint context only; run an explicit validation check before L3/RCE.",
        )
    downgraded["validation_downgraded"] = True
    return downgraded


def _has_uncertain_or_sparse_parser_output(output: ToolOutput) -> bool:
    if not output.parsed_findings:
        return True
    for finding in output.parsed_findings:
        if not isinstance(finding, dict):
            continue
        status = str(finding.get("status") or "").strip().lower()
        finding_type = str(finding.get("type") or "")
        if status in UNCERTAIN_STATUSES:
            return True
        if finding_type in {"local_tool_result", "generic_probe", "llm_structured_extraction_candidate"}:
            return True
    return False


def _has_service_or_http_fingerprint_output(output: ToolOutput) -> bool:
    for finding in output.parsed_findings:
        if not isinstance(finding, dict):
            continue
        if str(finding.get("type") or "") in {"service", "http_response", "web_fingerprint", "httpx_probe"}:
            return True
    text = _tool_text(output).lower()
    return any(token in text for token in ("open", "http/", "server:", "whatweb", "status-code", "/tcp"))


def _json_object_from_text(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped:
        return None
    if stripped.startswith("```"):
        stripped = re.sub(r"^```(?:json)?\s*", "", stripped, flags=re.IGNORECASE)
        stripped = re.sub(r"\s*```$", "", stripped)
    try:
        payload = json.loads(stripped)
        return payload if isinstance(payload, dict) else None
    except json.JSONDecodeError:
        pass
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start >= 0 and end > start:
        try:
            payload = json.loads(stripped[start : end + 1])
            return payload if isinstance(payload, dict) else None
        except json.JSONDecodeError:
            return None
    return None


def _middle_truncated(text: str, *, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    half = max(200, max_chars // 2)
    omitted = len(text) - (half * 2)
    return f"{text[:half]}\n...[omitted {omitted} chars]...\n{text[-half:]}"


def _compact_value(value: Any, *, limit: int) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in list(value.items())[:24]:
            result[str(key)] = _compact_value(item, limit=max(200, limit // 2))
        return result
    if isinstance(value, (list, tuple)):
        return [_compact_value(item, limit=max(200, limit // 2)) for item in list(value)[:12]]
    if isinstance(value, str):
        return _middle_truncated(value, max_chars=limit) if len(value) > limit else value
    return value


def _default_target(state: RunState | None, output: ToolOutput) -> str:
    args = output.request_arguments
    target = str(args.get("target") or args.get("rhost") or args.get("rhosts") or args.get("host") or "").strip()
    if target:
        return target
    if state is not None:
        return state.selected_target or state.intent.selected_target or state.intent.target or ""
    return ""


def _default_service(output: ToolOutput) -> str:
    args = output.request_arguments
    for key in ("service", "protocol"):
        value = str(args.get(key) or "").strip()
        if value:
            return value
    port = args.get("rport") or args.get("RPORT") or args.get("port")
    try:
        return f"tcp:{int(port)}" if port else ""
    except (TypeError, ValueError):
        return f"tcp:{port}" if port else ""


def _port_from_service(service: str) -> int | None:
    match = re.search(r"\b(\d{1,5})\b", service)
    if not match:
        return None
    port = int(match.group(1))
    return port if 0 < port <= 65535 else None
