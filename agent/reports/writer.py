from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from agent.core.run_state import RunState


def build_findings_report_material(state: RunState) -> tuple[dict[str, Any], str, str]:
    """Return the evidence packet, LLM prompt, and fallback markdown report."""

    payload = _findings_report_input(state)
    return payload, _findings_report_prompt(payload), _findings_markdown_report(payload)


def write_run_reports(run_dir: Path, state: RunState, extra: dict[str, Any] | None = None) -> tuple[Path, Path]:
    payload = state.to_dict()
    llm_usage_totals = _load_llm_usage_totals(run_dir)
    llm_usage_snapshot = _load_llm_usage_snapshot(run_dir)
    if llm_usage_totals:
        payload["llm_usage_totals"] = llm_usage_totals
    if llm_usage_snapshot:
        payload["llm_usage_snapshot"] = llm_usage_snapshot
    if extra:
        payload["extra"] = extra
    json_path = run_dir / "run-state.json"
    md_path = run_dir / "report.md"
    findings_input_path = run_dir / "findings-report-input.json"
    findings_prompt_path = run_dir / "findings-report-prompt.md"
    findings_md_path = run_dir / "findings-report.md"
    findings_input, findings_prompt, findings_markdown = build_findings_report_material(state)
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(
        _markdown_report(state, llm_usage_totals=llm_usage_totals, llm_usage_snapshot=llm_usage_snapshot),
        encoding="utf-8",
    )
    findings_input_path.write_text(json.dumps(findings_input, ensure_ascii=False, indent=2), encoding="utf-8")
    findings_prompt_path.write_text(findings_prompt, encoding="utf-8")
    findings_md_path.write_text(findings_markdown, encoding="utf-8")
    return json_path, md_path


def _markdown_report(
    state: RunState,
    *,
    llm_usage_totals: dict[str, int] | None = None,
    llm_usage_snapshot: dict[str, Any] | None = None,
) -> str:
    lines = [
        f"# NetSec Agent Run {state.run_id}",
        "",
        "## Summary",
        "",
        f"- Mode: `{state.intent.mode}`",
        f"- Target input: `{state.intent.target_input_type}`",
        f"- Selected target: `{state.selected_target or 'unselected'}`",
        f"- Attack surface focus: `{_focus_label(state.attack_surface_focus)}`",
        f"- Phase: `{state.phase}`",
        f"- Total LLM turns: `{state.llm_turn_count}`",
        f"- Current run/resume turn budget: `{state.step_budget or 'unbounded'}`",
        f"- Tool executions: `{state.tool_exec_count}`",
        "",
        "## Success Levels",
        "",
        f"- L1 Discovery: `{state.summary.l1_discovery}`",
        f"- L2 Hypothesis: `{state.summary.l2_hypothesis}`",
        f"- L3 Attack Surface: `{state.summary.l3_validation}`",
        f"- Command Primitive: `{state.summary.command_primitive}`",
        f"- L4 Control: `{state.summary.l4_control}`",
        f"- L5 Impact: `{state.summary.l5_impact}`",
        f"- Post-primitive direction: `{_decision_label(state.operator_control_strategy)}`",
        f"- L4 command objective: `{_decision_label(state.operator_l4_command)}`",
        f"- Impact goal: `{_decision_label(state.operator_impact_goal)}`",
        "",
        "## Outcome Assessment",
        "",
        *_outcome_assessment(state),
        "",
        "## LLM Usage",
        "",
        *_llm_usage_lines(llm_usage_totals or {}),
        *_llm_usage_route_lines(llm_usage_snapshot or {}),
        "",
        "## Services",
        "",
    ]
    if state.services:
        lines.append("| Host | Port | State | Service | Product | Version |")
        lines.append("| --- | ---: | --- | --- | --- | --- |")
        for service in state.services:
            if service.state != "open":
                continue
            lines.append(
                f"| {service.host} | {service.port}/{service.protocol} | {service.state} | "
                f"{service.service} | {service.product} | {service.version} |"
            )
    else:
        lines.append("No services recorded.")
    lines.extend(["", "## Attack Work Orders", ""])
    if state.work_orders:
        lines.append("| Kind | Target | Port | Stage | Status | Reason | Suggested Tools |")
        lines.append("| --- | --- | ---: | --- | --- | --- | --- |")
        for order in state.work_orders[:20]:
            lines.append(
                f"| {order.kind} | {order.target} | {order.port or '-'} | {order.stage} | "
                f"{order.status} | {order.reason} | {_join_short(order.suggested_tools[:4])} |"
            )
    else:
        lines.append("No attack-chain work orders recorded.")
    lines.extend(["", "## Hypotheses", ""])
    if state.hypotheses:
        for hypothesis in state.hypotheses:
            lines.extend(
                [
                    f"### {hypothesis.id}",
                    "",
                    f"- Target: `{hypothesis.target}`",
                    f"- Service: `{hypothesis.service}`",
                    f"- Severity: `{hypothesis.severity}`",
                    f"- Status: `{hypothesis.status}`",
                    f"- Rationale: {hypothesis.rationale}",
                    "",
                ]
            )
    else:
        lines.append("No hypotheses recorded.")
    lines.extend(["", "## Loaded Skills", ""])
    if state.loaded_skills:
        for skill in state.loaded_skills:
            lines.append(f"- `{skill.get('name', 'unknown')}` source=`{skill.get('source_run_id', '')}` score=`{skill.get('score', 0)}`")
    else:
        lines.append("No skills explicitly loaded.")
    lines.extend(["", "## Recommended Skills", ""])
    if state.recommended_skills:
        for skill in state.recommended_skills:
            lines.append(f"- `{skill.get('name', 'unknown')}` source=`{skill.get('source_run_id', '')}` score=`{skill.get('score', 0)}`")
    else:
        lines.append("No skill recommendations recorded.")
    lines.extend(["", "## Attack Surface Focus", ""])
    if state.attack_surface_focus:
        focus = state.attack_surface_focus
        lines.extend(
            [
                f"- Service: `{focus.get('service') or '-'}`",
                f"- CVE: `{focus.get('cve') or '-'}`",
                f"- Title: {focus.get('title') or focus.get('label') or '-'}",
                f"- Status: `{focus.get('status') or '-'}`",
                f"- Selected by: `{focus.get('selected_by') or '-'}`",
                f"- Selection query: `{focus.get('selection_query') or '-'}`",
            ]
        )
    else:
        lines.append("No attack surface focus selected.")
    lines.extend(["", "## Operator Decisions", ""])
    if state.operator_control_strategy:
        strategy = state.operator_control_strategy
        lines.extend(
            [
                "### Post-Primitive Direction",
                "",
                f"- ID: `{strategy.get('id') or '-'}`",
                f"- Label: {strategy.get('label') or '-'}",
                f"- Summary: {strategy.get('summary') or '-'}",
                f"- Selected by: `{strategy.get('selected_by') or '-'}`",
                f"- Selection query: `{strategy.get('selection_query') or '-'}`",
            ]
        )
    else:
        lines.append("- Post-primitive direction: not selected.")
    if state.operator_l4_command:
        command = state.operator_l4_command
        lines.extend(
            [
                "",
                "### L4 Command Objective",
                "",
                f"- ID: `{command.get('id') or '-'}`",
                f"- Label: {command.get('label') or '-'}",
                f"- Summary: {command.get('summary') or '-'}",
                f"- Command: `{command.get('command') or command.get('objective') or '-'}`",
                f"- Verification hint: {command.get('verification_hint') or '-'}",
                f"- Selected by: `{command.get('selected_by') or '-'}`",
                f"- Selection query: `{command.get('selection_query') or '-'}`",
            ]
        )
    else:
        lines.append("- L4 command objective: not selected.")
    if state.operator_impact_goal:
        goal = state.operator_impact_goal
        lines.extend(
            [
                "",
                "### Impact Goal",
                "",
                f"- ID: `{goal.get('id') or '-'}`",
                f"- Label: {goal.get('label') or '-'}",
                f"- Summary: {goal.get('summary') or '-'}",
                f"- Objective: {goal.get('objective') or '-'}",
                f"- Verification hint: {goal.get('verification_hint') or '-'}",
                f"- Selected by: `{goal.get('selected_by') or '-'}`",
                f"- Selection query: `{goal.get('selection_query') or '-'}`",
            ]
        )
    else:
        lines.append("- Impact goal: not selected.")
    lines.extend(["", "## Attack Paths", ""])
    if state.attack_paths:
        lines.append("| Family | Service | Status | Attempts | Last Tool | Failure Reasons | Next Guidance |")
        lines.append("| --- | --- | --- | ---: | --- | --- | --- |")
        for path in sorted(state.attack_paths, key=lambda item: item.last_updated_step, reverse=True):
            lines.append(
                f"| {path.family} | {path.service or '-'} | {path.status} | {path.attempts} | "
                f"{path.last_tool_id or '-'} | {_join_short(path.failure_reasons[-3:])} | {_join_short(path.next_guidance[:3])} |"
            )
    else:
        lines.append("No attack paths recorded.")
    lines.extend(["", "## Proof Loop Evidence", ""])
    proof_rows = _proof_loop_rows(state)
    if proof_rows:
        lines.append("| Tool | Status | Stages | Failures | Required Next Steps |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in proof_rows:
            lines.append(
                f"| {row['tool']} | {row['status']} | {row['stages']} | {row['failures']} | {row['next_steps']} |"
            )
    else:
        lines.append("No structured proof-loop observations recorded.")
    lines.extend(["", "## Model Evidence Judgements", ""])
    if state.model_evidence_judgements:
        lines.append("| Level | Status | Accepted | Source | Target | Service | Summary | Evidence Refs |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for judgement in state.model_evidence_judgements[-12:]:
            lines.append(
                f"| {judgement.level} | {judgement.status} | {judgement.accepted} | {judgement.evidence_source or judgement.source} | "
                f"{judgement.target or '-'} | {judgement.service or '-'} | {_cell(judgement.summary or judgement.rejection_reason)} | "
                f"{_join_short(judgement.evidence_refs[:3])} |"
            )
    else:
        lines.append("No model evidence judgements recorded.")
    lines.extend(["", "## Human Gates", ""])
    if state.gates:
        for gate in state.gates:
            lines.append(
                f"- `{gate.tool_id or gate.action}` phase=`{gate.phase}` risk=`{gate.risk_level}` confirmed=`{gate.confirmed}` target=`{gate.target}`"
            )
    else:
        lines.append("No human gates recorded.")
    lines.extend(["", "## Next Actions", ""])
    if state.next_actions:
        lines.extend(f"- {action}" for action in state.next_actions)
    else:
        lines.append("- No next actions recorded.")
    lines.extend(["", "## Recent Observations", ""])
    for observation in state.observations[-10:]:
        lines.append(f"- `{observation.tool_id}`: `{observation.status}` - {observation.summary[:160]}")
    lines.extend(["", "## Resume Guidance", ""])
    lines.extend(_resume_guidance(state))
    return "\n".join(lines) + "\n"


def _findings_report_input(state: RunState) -> dict[str, Any]:
    findings = _security_findings(state)
    return {
        "kind": "netsec_target_findings_report_input_v1",
        "run_id": state.run_id,
        "target": state.selected_target or state.intent.target or "",
        "mode": state.intent.mode,
        "scope": state.intent.authorized_scope or state.intent.target or state.selected_target or "",
        "success_levels": {
            "l1_discovery": state.summary.l1_discovery,
            "l2_hypothesis": state.summary.l2_hypothesis,
            "l3_attack_surface": state.summary.l3_validation,
            "command_primitive": state.summary.command_primitive,
            "l4_control": state.summary.l4_control,
            "l5_impact": state.summary.l5_impact,
            "impact_without_session": state.summary.impact_without_session,
        },
        "reporting_rules": [
            "Use only facts in this JSON or referenced run artifacts; do not invent exploitation success.",
            "Distinguish L3 attack-surface evidence from command execution, feedback-capable L4, and L5 impact.",
            "Default credentials and exposed management consoles are valid security findings even when they are not RCE/CVE findings.",
            "If a finding is only a hypothesis or validation-ready candidate, label it as unconfirmed exploitation and describe the next validation step.",
            "Include proof-of-concept steps only at the level supported by evidence; use redacted credential identifiers instead of secret material.",
        ],
        "services": [
            {
                "host": service.host,
                "port": service.port,
                "protocol": service.protocol,
                "state": service.state,
                "service": service.service,
                "product": service.product,
                "version": service.version,
                "banner": service.banner[:300],
            }
            for service in state.services
            if service.state == "open"
        ],
        "findings": findings,
        "notable_non_findings": _notable_non_findings(state),
        "operator_focus": state.attack_surface_focus or {},
        "operator_decisions": {
            "control_strategy": state.operator_control_strategy or {},
            "l4_command": state.operator_l4_command or {},
            "impact_goal": state.operator_impact_goal or {},
        },
        "model_evidence_judgements": [
            {
                "id": judgement.id,
                "level": judgement.level,
                "status": judgement.status,
                "accepted": judgement.accepted,
                "target": judgement.target,
                "service": judgement.service,
                "cve": judgement.cve,
                "summary": judgement.summary,
                "evidence": judgement.evidence,
                "evidence_refs": judgement.evidence_refs,
                "evidence_source": judgement.evidence_source,
                "target_side_evidence": judgement.target_side_evidence,
                "confidence": judgement.confidence,
                "rejection_reason": judgement.rejection_reason,
            }
            for judgement in state.model_evidence_judgements
        ],
        "evidence_index": _report_evidence_index(state),
        "llm_report_template": _llm_findings_template(),
    }


def _security_findings(state: RunState) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(row: dict[str, Any]) -> None:
        key = _finding_key(row)
        if key in seen:
            return
        seen.add(key)
        row["id"] = row.get("id") or f"finding-{len(rows) + 1:02d}"
        rows.append(row)

    for hypothesis in state.hypotheses:
        if not _is_reportable_hypothesis(hypothesis):
            continue
        add(_finding_from_hypothesis(state, hypothesis))

    for observation in state.observations:
        for finding in observation.parsed_findings:
            if not isinstance(finding, dict) or not _is_reportable_finding(finding):
                continue
            add(_finding_from_parsed_finding(state, finding, observation))

    return sorted(rows, key=lambda item: (_severity_sort(item.get("severity")), str(item.get("title") or "")))


def _is_reportable_hypothesis(hypothesis: Any) -> bool:
    status = str(getattr(hypothesis, "status", "") or "").lower()
    text = " ".join(
        [
            str(getattr(hypothesis, "id", "") or ""),
            str(getattr(hypothesis, "title", "") or ""),
            str(getattr(hypothesis, "cve", "") or ""),
            str(getattr(hypothesis, "service", "") or ""),
            str(getattr(hypothesis, "rationale", "") or ""),
            " ".join(str(item) for item in getattr(hypothesis, "evidence", []) or []),
        ]
    ).lower()
    if status in {"validated_negative", "not_vulnerable", "no_clear_hypothesis", "needs_more_fingerprint", "attempted"}:
        return False
    if getattr(hypothesis, "cve", None):
        return True
    if status in {"validated", "confirmed", "vulnerable", "validation_evidence_seen", "validation_ready"}:
        return True
    return any(token in text for token in ("default credential", "default admin", "admin credentials", "weak credential", "management console", "activemqrealm"))


def _is_reportable_finding(finding: dict[str, Any]) -> bool:
    finding_type = str(finding.get("type") or "")
    status = str(finding.get("status") or "").lower()
    text = json.dumps(finding, ensure_ascii=False, sort_keys=True, default=str).lower()
    if finding_type in {"validation_result", "metasploit_check_result", "target_command_result", "impact_result"}:
        return status not in {"validated_negative", "not_vulnerable", "unknown"}
    if finding_type in {"vulnerability_hypothesis", "service_l2_judgement"}:
        return any(token in text for token in ("default credential", "default admin", "admin credentials", "weak credential", "management console", "activemqrealm"))
    if finding.get("cve"):
        return status not in {"validated_negative", "not_vulnerable"}
    return False


def _finding_from_hypothesis(state: RunState, hypothesis: Any) -> dict[str, Any]:
    title = str(getattr(hypothesis, "title", "") or getattr(hypothesis, "id", "") or "Security finding")
    cve = str(getattr(hypothesis, "cve", "") or "")
    service = str(getattr(hypothesis, "service", "") or "")
    status = str(getattr(hypothesis, "status", "") or "hypothesis")
    evidence = [str(item)[:500] for item in list(getattr(hypothesis, "evidence", []) or [])[:8]]
    text = " ".join([title, cve, service, status, " ".join(evidence)]).lower()
    return {
        "id": str(getattr(hypothesis, "id", "") or cve or title),
        "title": title,
        "category": _finding_category(cve=cve, text=text),
        "severity": _finding_severity(getattr(hypothesis, "severity", "unknown"), cve=cve, text=text, status=status),
        "target": str(getattr(hypothesis, "target", "") or state.selected_target or state.intent.target or ""),
        "affected_service": service,
        "cve": cve,
        "status": status,
        "evidence": evidence,
        "proof_of_concept": _poc_hint(cve=cve, service=service, text=text, status=status),
        "impact": _impact_hint(cve=cve, text=text, status=status),
        "recommendation": _recommendation_hint(cve=cve, text=text),
        "evidence_source": "vulnerability_hypothesis",
    }


def _finding_from_parsed_finding(state: RunState, finding: dict[str, Any], observation: Any) -> dict[str, Any]:
    cve = str(finding.get("cve") or "")
    service = str(finding.get("service") or _service_from_finding(finding) or "")
    title = str(finding.get("title") or finding.get("summary") or finding.get("name") or cve or "Security finding")
    status = str(finding.get("status") or finding.get("result") or "evidence_seen")
    evidence = _finding_evidence_from_dict(finding)
    text = json.dumps(finding, ensure_ascii=False, sort_keys=True, default=str).lower()
    return {
        "id": str(finding.get("id") or cve or title),
        "title": title,
        "category": _finding_category(cve=cve, text=text),
        "severity": _finding_severity(str(finding.get("severity") or "unknown"), cve=cve, text=text, status=status),
        "target": str(finding.get("target") or finding.get("host") or state.selected_target or state.intent.target or ""),
        "affected_service": service,
        "cve": cve,
        "status": status,
        "evidence": evidence,
        "proof_of_concept": _poc_hint(cve=cve, service=service, text=text, status=status),
        "impact": _impact_hint(cve=cve, text=text, status=status),
        "recommendation": _recommendation_hint(cve=cve, text=text),
        "evidence_source": str(getattr(observation, "tool_id", "") or "parsed_finding"),
        "artifact_paths": list(getattr(observation, "artifact_paths", []) or [])[:4],
    }


def _finding_key(row: dict[str, Any]) -> str:
    cve = str(row.get("cve") or "").upper()
    service = str(row.get("affected_service") or "").lower()
    title = str(row.get("title") or "").lower()
    target = str(row.get("target") or "").lower()
    return f"{target}:{service}:{cve or title[:80]}"


def _finding_category(*, cve: str, text: str) -> str:
    if cve:
        return "CVE / Vulnerable Component"
    if any(token in text for token in ("default credential", "default admin", "admin credentials", "weak credential", "activemqrealm")):
        return "Weak Credentials / Management Access"
    if "management console" in text or "admin console" in text:
        return "Exposed Management Interface"
    if "command" in text or "rce" in text:
        return "Command Execution Evidence"
    return "Security Observation"


def _finding_severity(raw: str, *, cve: str, text: str, status: str) -> str:
    severity = str(raw or "").strip().lower()
    if severity in {"critical", "high", "medium", "low", "info", "informational"}:
        return "Informational" if severity in {"info", "informational"} else severity.title()
    if cve in {"CVE-2021-44228", "CVE-2023-46604"}:
        return "Critical"
    if any(token in text for token in ("default credential", "default admin", "admin credentials", "weak credential")):
        return "High"
    if status.lower() in {"validated", "confirmed", "vulnerable", "validation_evidence_seen"}:
        return "High"
    if "management console" in text or "activemqrealm" in text:
        return "Medium"
    return "Medium"


def _severity_sort(value: Any) -> int:
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    return order.get(str(value), 5)


def _poc_hint(*, cve: str, service: str, text: str, status: str) -> str:
    if cve == "CVE-2021-44228":
        return (
            "Evidence supports a Log4Shell candidate. Validate with a benign Log4Shell scanner or JNDI/OOB canary against the real logged input sink; "
            "in this lab, X-Lab-Input with a marshalsec LDAP reference and HTTP class server is the known reference workflow."
        )
    if cve == "CVE-2023-46604":
        return (
            "Evidence supports an ActiveMQ OpenWire CVE-2023-46604 candidate. Validate with Metasploit check or the operator-reviewed OOB proof script "
            "`python3 /tmp/amq46604_oob.py --rhost <target> --lhost <kali_lhost>`."
        )
    if any(token in text for token in ("default credential", "default admin", "admin credentials")):
        return "Authenticated HTTP access succeeded with a bounded default credential candidate; secret material is intentionally redacted."
    if "activemqrealm" in text:
        return "HTTP Basic authentication realm ActiveMQRealm was observed; test only bounded configured/default candidates."
    return "See evidence and referenced raw artifacts for reproduction details."


def _impact_hint(*, cve: str, text: str, status: str) -> str:
    if cve in {"CVE-2021-44228", "CVE-2023-46604"}:
        if status.lower() in {"validated", "confirmed", "vulnerable", "validation_evidence_seen", "validation_ready", "hypothesis"}:
            return "Potential remote code execution if the candidate is confirmed and a command primitive is established."
    if any(token in text for token in ("default credential", "default admin", "admin credentials")):
        return "Unauthorized management access may allow broker/application administration, data exposure, service disruption, or support further attack paths."
    if "management console" in text or "activemqrealm" in text:
        return "Exposed management surface increases attack surface and may enable credential attacks or administrative misuse."
    if "command primitive" in text:
        return "Target-side command execution primitive has security impact; review whether feedback-capable L4 or L5 impact was proven."
    return "Impact depends on confirmation status; review validation and proof evidence."


def _recommendation_hint(*, cve: str, text: str) -> str:
    if cve == "CVE-2021-44228":
        return "Upgrade Log4j to a fixed version, remove vulnerable JNDI lookup behavior, restrict outbound LDAP/RMI where possible, and retest all logged input sinks."
    if cve == "CVE-2023-46604":
        return "Upgrade Apache ActiveMQ to a fixed release, restrict OpenWire exposure to trusted networks, and verify the broker is no longer vulnerable."
    if any(token in text for token in ("default credential", "default admin", "admin credentials", "weak credential")):
        return "Disable default credentials, enforce unique strong passwords, restrict management access, and audit administrative sessions."
    if "management console" in text or "activemqrealm" in text:
        return "Restrict management interfaces to trusted administration networks and require strong authenticated access."
    return "Validate the finding, reduce exposed attack surface, and apply vendor hardening guidance."


def _finding_evidence_from_dict(finding: dict[str, Any]) -> list[str]:
    evidence = finding.get("evidence")
    rows = [str(item)[:500] for item in evidence[:8]] if isinstance(evidence, list) else []
    if not rows:
        for key in ("summary", "rationale", "raw", "body_preview"):
            value = str(finding.get(key) or "").strip()
            if value:
                rows.append(value[:500])
    return rows[:8]


def _service_from_finding(finding: dict[str, Any]) -> str:
    port = finding.get("port")
    service = str(finding.get("service") or "")
    if service:
        return service
    if port:
        return f"tcp:{port}"
    return ""


def _notable_non_findings(state: RunState) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for judgement in state.service_judgements[-20:]:
        if judgement.status in {"no_clear_hypothesis", "needs_more_fingerprint"}:
            rows.append(
                {
                    "service": judgement.service or (f"tcp:{judgement.port}" if judgement.port else ""),
                    "target": judgement.target,
                    "status": judgement.status,
                    "summary": judgement.rationale[:300],
                    "evidence": judgement.evidence[:3],
                }
            )
    return rows[:12]


def _report_evidence_index(state: RunState) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for observation in state.observations[-30:]:
        finding_types = []
        for finding in observation.parsed_findings[:6]:
            if isinstance(finding, dict):
                finding_types.append(str(finding.get("type") or "unknown"))
        rows.append(
            {
                "tool_id": observation.tool_id,
                "status": observation.status,
                "summary": observation.summary[:300],
                "finding_types": finding_types,
                "artifact_paths": observation.artifact_paths[:4],
            }
        )
    return rows


def _llm_findings_template() -> dict[str, Any]:
    return {
        "title": "Authorized Security Assessment Findings Report",
        "sections": [
            "Executive Summary",
            "Scope and Methodology",
            "Findings Overview Table",
            "Detailed Findings",
            "Exploitation/PoC Evidence",
            "Impact Analysis",
            "Remediation Recommendations",
            "Retest Checklist",
            "Evidence Appendix",
        ],
        "finding_detail_fields": [
            "Title",
            "Severity",
            "Affected Asset/Service",
            "CVE or Category",
            "Status",
            "Evidence",
            "Proof of Concept",
            "Impact",
            "Remediation",
        ],
    }


def _findings_report_prompt(payload: dict[str, Any]) -> str:
    return "\n".join(
        [
            "# LLM Findings Report Prompt",
            "",
            "Use the JSON in `findings-report-input.json` to write `findings-report.md` as a professional authorized penetration-test findings report.",
            "",
            "Rules:",
            "",
            "- Do not invent vulnerabilities, exploit success, sessions, credentials, or impact beyond the evidence.",
            "- Clearly distinguish hypothesis, validation-ready L3, command primitive, feedback-capable L4, and L5 impact.",
            "- Include default credentials and exposed management consoles as findings when supported by evidence, even if they are not CVEs.",
            "- Provide risk ratings, affected services, concise PoC/evidence, impact, and remediation.",
            "- Reference raw artifact paths when useful.",
            "",
            "Required sections:",
            "",
            *[f"- {section}" for section in payload.get("llm_report_template", {}).get("sections", [])],
            "",
        ]
    )


def _findings_markdown_report(payload: dict[str, Any]) -> str:
    findings = list(payload.get("findings") or [])
    lines = [
        f"# Security Findings Report - {payload.get('target') or 'Unknown Target'}",
        "",
        "## Executive Summary",
        "",
        f"- Run ID: `{payload.get('run_id')}`",
        f"- Mode: `{payload.get('mode')}`",
        f"- Findings: `{len(findings)}`",
        f"- Highest severity: `{findings[0].get('severity') if findings else 'None'}`",
        "",
        "This report summarizes security findings observed during the authorized NetSec Agent run. It is evidence-driven; unconfirmed candidates are labelled by status.",
        "",
        "## Findings Overview",
        "",
    ]
    if findings:
        lines.append("| Severity | Title | Affected Service | CVE/Category | Status |")
        lines.append("| --- | --- | --- | --- | --- |")
        for finding in findings:
            cve_or_category = finding.get("cve") or finding.get("category") or "-"
            lines.append(
                f"| {finding.get('severity') or '-'} | {finding.get('title') or '-'} | "
                f"{finding.get('affected_service') or '-'} | {cve_or_category} | {finding.get('status') or '-'} |"
            )
    else:
        lines.append("No reportable security findings were recorded.")
    lines.extend(["", "## Detailed Findings", ""])
    for index, finding in enumerate(findings, start=1):
        lines.extend(
            [
                f"### {index}. {finding.get('title') or 'Security finding'}",
                "",
                f"- Severity: `{finding.get('severity') or '-'}`",
                f"- Category: `{finding.get('category') or '-'}`",
                f"- Affected service: `{finding.get('affected_service') or '-'}`",
                f"- CVE: `{finding.get('cve') or '-'}`",
                f"- Status: `{finding.get('status') or '-'}`",
                "",
                "**Evidence**",
                "",
            ]
        )
        evidence = list(finding.get("evidence") or [])
        if evidence:
            lines.extend(f"- {item}" for item in evidence)
        else:
            lines.append("- No concise evidence summary recorded; inspect referenced artifacts.")
        lines.extend(
            [
                "",
                "**Proof of Concept**",
                "",
                finding.get("proof_of_concept") or "See evidence.",
                "",
                "**Impact**",
                "",
                finding.get("impact") or "Impact not assessed.",
                "",
                "**Recommendation**",
                "",
                finding.get("recommendation") or "Validate and remediate according to vendor guidance.",
                "",
            ]
        )
    lines.extend(["## Evidence Appendix", ""])
    for row in list(payload.get("evidence_index") or [])[:20]:
        artifacts = ", ".join(row.get("artifact_paths") or [])
        lines.append(f"- `{row.get('tool_id')}` status=`{row.get('status')}` findings=`{', '.join(row.get('finding_types') or [])}` artifacts={artifacts or '-'}")
    return "\n".join(lines) + "\n"


def jsonable(value: Any) -> Any:
    if hasattr(value, "__dataclass_fields__"):
        return asdict(value)
    if isinstance(value, Path):
        return str(value)
    return value


def _outcome_assessment(state: RunState) -> list[str]:
    lines: list[str] = []
    validation_counts = _validation_counts(state)
    if state.summary.l1_discovery:
        lines.append("- L1 discovery reached: at least one open service was observed.")
    else:
        lines.append("- L1 discovery not reached: no open service evidence is recorded.")
    if state.summary.l2_hypothesis:
        if state.hypotheses:
            lines.append("- L2 hypothesis reached: the model wrote at least one vulnerability hypothesis.")
        else:
            lines.append("- L2 candidate interpretation reached: observed services are enough to form a candidate explanation, even if the model did not persist a formal hypothesis object yet.")
    else:
        lines.append("- L2 hypothesis not reached: continue service enumeration or ask the model to synthesize hypotheses from versioned evidence.")
    if state.summary.l3_validation:
        lines.append(
            "- L3 attack surface reached: at least one candidate path has been validated enough by probe/check/access evidence to justify exploitation attempts. "
            f"Positive confirmations: `{validation_counts['positive']}`; negative validations: `{validation_counts['negative']}`; "
            f"attempted validations: `{validation_counts['attempted']}`. "
            "L3 is not exploitation success; command primitive/L4/L5 evidence must be assessed separately."
        )
    else:
        if state.intent.mode == "safe_mode":
            lines.append("- L3 attack surface not reached: `safe_mode` may stop after low-risk discovery/hypothesis without testing candidate paths.")
        elif state.intent.mode in {"manual_review", "manual_review", "manual_review", "open_mode"}:
            lines.append(
                f"- L3 attack surface not reached: `{state.intent.mode}` permits attack-surface testing, but no validated candidate-path evidence was recorded in RunState. "
                "Review parser output, tool feedback, and model hypotheses for a possible state-update gap."
            )
        else:
            lines.append("- L3 attack surface not reached: no structured attack-surface evidence is recorded.")
    if state.summary.l4_control:
        lines.append("- L4 control reached: feedback-capable session, remote command output, or target-readable proof readback is recorded.")
    else:
        if _is_validation_boundary(state):
            lines.append(
                "- L4 control not reached because the current mode is a validation boundary, not because the run failed. "
                "`manual_review` is designed to stop after L3 attack-surface evidence unless the operator resumes in `manual_review` or `open_mode`."
            )
        elif state.intent.mode == "open_mode":
            lines.append(
                "- L4 control not reached: `open_mode` would allow registered control/session actions inside the authorized scope, "
                "but no feedback-capable session, remote output, or target-readable proof readback was recorded."
            )
        elif state.intent.mode == "manual_review":
            lines.append(
                "- L4 control not reached: `manual_review` permits RCE/control attempts through registered gated tools, "
                "but no feedback-capable control/session evidence was recorded."
            )
        else:
            lines.append("- L4 control not reached: RCE/control actions require the correct mode and human gate.")
    if state.summary.command_primitive:
        lines.append(
            "- Command primitive reached: target command execution produced hard external evidence, such as a target-source callback or equivalent proof. "
            "This can support L5 impact attempts in `open_mode` even when L4 session/control remains false."
        )
    if state.summary.l5_impact:
        lines.append("- L5 impact reached: explicit target-impact evidence is recorded, such as service stop/crash, reboot/shutdown, file/data impact, or before/after target-state change.")
        if state.summary.impact_without_session:
            lines.append("- L5 impact was achieved through a command primitive without a feedback-capable L4 session/control channel.")
    else:
        if state.intent.mode == "open_mode":
            lines.append(
                "- L5 impact not reached: `open_mode` can continue toward impact validation inside the authorized lab, "
                "but no structured impact evidence was recorded."
            )
        elif state.intent.mode == "manual_review":
            lines.append("- L5 impact not reached: `manual_review` requires explicit impact evidence and snapshot-aware execution.")
        else:
            lines.append("- L5 impact not reached: impact execution follows the selected risk mode and should preserve before/after recovery evidence.")
    if state.last_control_action:
        lines.append(f"- Last model control action: `{state.last_control_action}`.")
    if state.last_control_reason:
        lines.append(f"- Last model control reason: {state.last_control_reason}")
    return lines


def _validation_counts(state: RunState) -> dict[str, int]:
    positive_statuses = {"validated", "confirmed", "validated_positive", "vulnerable"}
    negative_statuses = {"validated_negative", "not_vulnerable", "auth_failed", "denied"}
    attempted_statuses = {"attempted", "validation_evidence_seen", "failed", "uncertain"}
    counts = {"positive": 0, "negative": 0, "attempted": 0}
    for hypothesis in state.hypotheses:
        status = str(hypothesis.status or "")
        if status in positive_statuses:
            counts["positive"] += 1
        elif status in negative_statuses:
            counts["negative"] += 1
        elif status in attempted_statuses:
            counts["attempted"] += 1
    for observation in state.observations:
        for finding in observation.parsed_findings:
            status = str(finding.get("status") or "")
            finding_type = str(finding.get("type") or "")
            if finding_type == "validation_result":
                if status in {"validated_positive", "confirmed", "vulnerable"}:
                    counts["positive"] += 1
                elif status in {"validated_negative", "not_vulnerable"}:
                    counts["negative"] += 1
                elif status:
                    counts["attempted"] += 1
            elif finding_type == "metasploit_check_result":
                if status == "vulnerable":
                    counts["positive"] += 1
                elif status == "not_vulnerable":
                    counts["negative"] += 1
                elif status:
                    counts["attempted"] += 1
            elif finding_type == "access_check" and finding.get("validation_attempted"):
                if finding.get("control_evidence"):
                    counts["positive"] += 1
                elif status in {"auth_failed", "denied", "failed"}:
                    counts["negative"] += 1
                else:
                    counts["attempted"] += 1
    return counts


def _resume_guidance(state: RunState) -> list[str]:
    lines = [
        f"- Resume this run with: `python -m agent runs resume {state.run_id} --live --rich`",
        f"- Review status with: `python -m agent runs status {state.run_id}`",
        f"- Export evidence bundle with: `python -m agent runs bundle {state.run_id}`",
    ]
    if state.summary.l2_hypothesis and not state.summary.l3_validation and state.intent.mode == "safe_mode":
        lines.append("- To test candidate attack surfaces non-destructively, consider `manual_review` mode after confirming scope and snapshot state.")
    if state.summary.l2_hypothesis and not state.summary.l3_validation and state.intent.mode in {"manual_review", "manual_review", "manual_review", "open_mode"}:
        lines.append(
            f"- `{state.intent.mode}` should be able to identify/test candidate attack surfaces. Review `runs trace`, `runs context`, and parser findings before treating this as complete."
        )
    if state.intent.mode in {"manual_review", "open_mode"} and state.summary.l3_validation and not state.summary.l4_control:
        lines.append(
            f"- To continue toward L4 control across unresolved attack surfaces: `python -m agent runs resume {state.run_id} --mode {state.intent.mode} --execute --live --rich --max-steps 24`"
        )
    if state.intent.mode in {"manual_review", "open_mode"} and state.summary.l4_control and not state.summary.l5_impact:
        lines.append(
            f"- To continue toward L5 impact validation: `python -m agent runs resume {state.run_id} --mode {state.intent.mode} --execute --live --rich --max-steps 24`"
        )
    if _is_validation_boundary(state):
        lines.extend(
            [
                "- Current mode boundary: `manual_review` reached L3 attack-surface evidence and will not perform RCE/control actions.",
                f"- To continue toward L4 control with interactive confirmation: `python -m agent runs resume {state.run_id} --mode manual_review --execute --live --rich --interactive-gates --max-steps 24`",
                f"- In a fully isolated owned lab, to continue without extra risk gates inside the authorized scope: `python -m agent runs resume {state.run_id} --mode open_mode --execute --live --rich --max-steps 24`",
            ]
        )
    if state.gates and not any(gate.confirmed for gate in state.gates):
        lines.append("- One or more gates are unconfirmed; use an explicit mode and interactive gate flow before high-risk actions.")
    return lines


def _llm_usage_lines(totals: dict[str, int]) -> list[str]:
    if not totals:
        return ["- Exact provider token usage was not recorded for this run."]
    preferred = ("prompt_tokens", "completion_tokens", "total_tokens")
    lines = []
    for key in preferred:
        if key in totals:
            lines.append(f"- {key}: `{totals[key]}`")
    for key in sorted(set(totals) - set(preferred)):
        lines.append(f"- {key}: `{totals[key]}`")
    return lines or ["- Exact provider token usage was not recorded for this run."]


def _llm_usage_route_lines(snapshot: dict[str, Any]) -> list[str]:
    if not snapshot:
        return []
    lines: list[str] = []
    budget = snapshot.get("budget") if isinstance(snapshot.get("budget"), dict) else {}
    last_route = snapshot.get("last_route") if isinstance(snapshot.get("last_route"), dict) else {}
    if budget:
        lines.append(
            f"- budget: `{budget.get('status', 'untracked')}` "
            f"({budget.get('consumed_tokens', 0)}/{budget.get('limit_tokens', 'unbounded')} tokens)"
        )
    if last_route:
        provider = str(last_route.get("provider") or "")
        model = str(last_route.get("model") or "")
        label = str(last_route.get("label") or "route")
        lines.append(f"- last route: `{label}` {provider}/{model}".strip())
        if last_route.get("fallback_used"):
            lines.append("- fallback: `used`")
    routes = snapshot.get("routes") if isinstance(snapshot.get("routes"), list) else []
    if routes:
        lines.append("- routes:")
        for route in routes[-3:]:
            if not isinstance(route, dict):
                continue
            lines.append(
                f"  - {route.get('label', 'route')} · {route.get('provider', '')}/{route.get('model', '')} "
                f"· step {route.get('step_index', 0)}"
            )
    return lines


def _join_short(values: list[str]) -> str:
    text = "; ".join(str(value).replace("|", "\\|") for value in values if str(value).strip())
    if len(text) > 240:
        return text[:237] + "..."
    return text or "-"


def _cell(value: Any) -> str:
    text = str(value or "").replace("|", "\\|").replace("\n", " ").strip()
    if len(text) > 220:
        return text[:217] + "..."
    return text or "-"


def _focus_label(focus: dict[str, Any] | None) -> str:
    if not isinstance(focus, dict) or not focus:
        return "none"
    parts = [
        str(focus.get("service") or "").strip(),
        str(focus.get("cve") or "").strip(),
        str(focus.get("title") or focus.get("label") or "").strip(),
    ]
    return " | ".join(part for part in parts if part) or str(focus.get("id") or "selected")


def _decision_label(decision: dict[str, Any] | None) -> str:
    if not isinstance(decision, dict) or not decision:
        return "none"
    objective = str(decision.get("objective") or "").strip()
    if objective:
        return f"{decision.get('label') or decision.get('id') or 'selected'}: {objective}"
    return str(decision.get("label") or decision.get("id") or "selected")


def _proof_loop_rows(state: RunState) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for observation in state.observations:
        for finding in observation.parsed_findings:
            if str(finding.get("type") or "") != "proof_loop_observation":
                continue
            stage_flags = finding.get("stage_flags") if isinstance(finding.get("stage_flags"), dict) else {}
            stages = [
                key
                for key in (
                    "listener_ready",
                    "trigger_sent",
                    "jndi_lookup_seen",
                    "payload_fetch_seen",
                    "proof_callback_seen",
                    "impact_observed",
                )
                if bool(stage_flags.get(key))
            ]
            failures = finding.get("failure_reasons") if isinstance(finding.get("failure_reasons"), list) else []
            next_steps = finding.get("required_next_steps") if isinstance(finding.get("required_next_steps"), list) else []
            rows.append(
                {
                    "tool": observation.tool_id,
                    "status": str(finding.get("status") or "-").replace("|", "\\|"),
                    "stages": _join_short([str(item) for item in stages]),
                    "failures": _join_short([str(item) for item in failures]),
                    "next_steps": _join_short([str(item) for item in next_steps[:2]]),
                }
            )
    return rows[-12:]


def _load_llm_usage_totals(run_dir: Path) -> dict[str, int]:
    session_path = run_dir / "session" / "session.json"
    if not session_path.exists():
        return {}
    try:
        payload = json.loads(session_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    raw = payload.get("llm_usage_totals")
    if not isinstance(raw, dict):
        return {}
    totals: dict[str, int] = {}
    for key, value in raw.items():
        if isinstance(value, bool):
            continue
        try:
            totals[str(key)] = int(value)
        except (TypeError, ValueError):
            continue
    return totals


def _load_llm_usage_snapshot(run_dir: Path) -> dict[str, Any]:
    path = run_dir / "session" / "llm-usage.json"
    if not path.exists():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _is_validation_boundary(state: RunState) -> bool:
    return (
        state.intent.mode == "manual_review"
        and state.summary.l3_validation
        and not state.summary.l4_control
    )
