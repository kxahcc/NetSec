from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

from agent.core.observation_packet import compact_observation_packet
from agent.core.run_state import ToolObservation
from agent.core.tool_result_envelope import compact_tool_result_envelope


MAX_PROMPT_FINDINGS = 6
MAX_TEXT_PREVIEW_CHARS = 700
MAX_RAW_PREVIEW_CHARS = 320
MAX_GENERIC_JSON_CHARS = 2400
MAX_DICT_ITEMS = 14
MAX_LIST_ITEMS = 10

CRITICAL_FINDING_KEYS = (
    "type",
    "source",
    "tool_id",
    "host",
    "target",
    "port",
    "protocol",
    "service",
    "product",
    "version",
    "status",
    "cve",
    "module",
    "payload",
    "delivery_url",
    "command",
    "control_evidence",
    "impact_observed",
    "credential_valid",
    "conceptual_context_id",
    "error",
    "guidance",
    "retry_guidance",
    "proof_required",
    "recommended_next_goal",
    "followup",
    "failure_reason",
    "confidence",
    "evidence",
    "input_sinks",
    "summary",
    "path",
    "log_path",
    "job_id",
    "session_id",
    "url",
    "artifact_paths",
    "command_evidence",
    "service_states",
    "state_changes",
    "session_type",
    "info",
    "tunnel",
    "via",
    "workspace",
    "counts",
    "sessions",
    "jobs",
    "local_handler_lifecycle",
)


def compact_observation_for_prompt(observation: ToolObservation) -> ToolObservation:
    """Return an observation copy whose findings are safe for append-only prompts."""

    return replace(
        observation,
        summary=_compact_text(observation.summary, limit=1200, preserve_lines=True),
        parsed_findings=compact_findings_for_prompt(observation.parsed_findings, limit=MAX_PROMPT_FINDINGS),
        observation_packet=compact_observation_packet(observation.observation_packet),
        tool_result_envelope=compact_tool_result_envelope(observation.tool_result_envelope),
        artifact_paths=list(observation.artifact_paths[:5]),
        request_arguments=_compact_value(observation.request_arguments, limit=MAX_TEXT_PREVIEW_CHARS),
    )


def compact_findings_for_prompt(findings: Any, *, limit: int = MAX_PROMPT_FINDINGS) -> list[dict[str, Any]]:
    if not isinstance(findings, (list, tuple)):
        return []
    rows: list[dict[str, Any]] = []
    selected = _select_prompt_findings([item for item in findings if isinstance(item, dict)], limit=limit)
    for finding in selected:
        if isinstance(finding, dict):
            rows.append(compact_finding_for_prompt(finding))
    if len(findings) > len(selected):
        rows.append({"type": "findings_truncated", "omitted_count": len(findings) - len(selected)})
    return rows


def compact_finding_for_prompt(finding: dict[str, Any]) -> dict[str, Any]:
    finding_type = str(finding.get("type") or "")
    if finding_type == "kali_bash_result":
        return _compact_kali_bash_result(finding)
    if finding_type == "kali_bash_listener_state":
        return _compact_kali_listener_state(finding)
    if finding_type == "metasploit_session":
        return _compact_metasploit_session(finding)
    if finding_type == "metasploit_workspace_state":
        return _compact_metasploit_workspace_state(finding)
    if finding_type == "resource_read_result":
        return _compact_resource_read_result(finding)
    if finding_type == "tool_detail_result":
        return _compact_tool_detail_result(finding)
    if finding_type == "tool_call_result":
        return _compact_tool_call_result(finding)
    if finding_type == "metasploit_module_info":
        return _compact_metasploit_module_info(finding)
    if finding_type == "mandatory_work_order_required":
        return _compact_mandatory_work_order_required(finding)

    compact = _compact_value(finding, limit=MAX_TEXT_PREVIEW_CHARS)
    if isinstance(compact, dict):
        _restore_critical_keys(compact, finding)
        raw_text = json.dumps(compact, ensure_ascii=False, sort_keys=True, default=str)
        if len(raw_text) <= MAX_GENERIC_JSON_CHARS:
            return compact
        return _important_finding_projection(compact, raw_text)
    return {"type": finding_type or "finding", "summary_preview": _compact_text(compact, limit=MAX_TEXT_PREVIEW_CHARS)}


def _compact_kali_bash_result(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "kali_bash_result",
        "status": finding.get("status"),
        "returncode": finding.get("returncode"),
        "session_id": finding.get("session_id"),
        "job_id": finding.get("job_id"),
        "pid": finding.get("pid"),
        "background": finding.get("background"),
        "alive": finding.get("alive"),
        "terminated": finding.get("terminated"),
        "log_path": finding.get("log_path"),
        "job_log_excerpt": _compact_text(finding.get("job_log_excerpt") or "", limit=800, preserve_lines=True),
        "stdout_preview": _compact_text(finding.get("stdout_preview") or "", limit=500, preserve_lines=True),
        "stderr_preview": _compact_text(finding.get("stderr_preview") or "", limit=300, preserve_lines=True),
    }


def _compact_kali_listener_state(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "kali_bash_listener_state",
        "status": finding.get("status"),
        "alive": finding.get("alive"),
        "job_id": finding.get("job_id"),
        "log_path": finding.get("log_path"),
        "reason": _compact_text(finding.get("reason") or "", limit=240, preserve_lines=True),
        "raw_preview": _compact_text(finding.get("raw_preview") or "", limit=500, preserve_lines=True),
        "raw_chars": finding.get("raw_chars"),
    }


def _compact_metasploit_session(finding: dict[str, Any]) -> dict[str, Any]:
    row = {
        "type": "metasploit_session",
        "status": finding.get("status"),
        "target": finding.get("target"),
        "host": finding.get("host"),
        "service": finding.get("service"),
        "port": finding.get("port"),
        "session_id": finding.get("session_id"),
        "session_type": finding.get("session_type"),
        "info": _compact_text(finding.get("info") or "", limit=220, preserve_lines=True),
        "tunnel": _compact_text(finding.get("tunnel") or "", limit=240, preserve_lines=True),
        "via": _compact_text(finding.get("via") or "", limit=180, preserve_lines=True),
        "workspace": finding.get("workspace"),
        "counts": _compact_value(finding.get("counts") or {}, limit=220),
        "sessions": _compact_value(finding.get("sessions") or {}, limit=260),
        "jobs": _compact_value(finding.get("jobs") or {}, limit=260),
        "local_handler_lifecycle": finding.get("local_handler_lifecycle"),
        "impact_observed": finding.get("impact_observed"),
        "control_evidence": finding.get("control_evidence"),
        "credential_valid": finding.get("credential_valid"),
        "summary": _compact_text(finding.get("summary") or finding.get("raw") or "", limit=360, preserve_lines=True),
        "raw_chars": len(str(finding.get("raw") or "")),
    }
    if isinstance(finding.get("command_evidence"), dict):
        row["command_evidence"] = _compact_value(finding.get("command_evidence"), limit=240)
    return row


def _compact_metasploit_workspace_state(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "metasploit_workspace_state",
        "status": finding.get("status"),
        "workspace": finding.get("workspace"),
        "counts": _compact_value(finding.get("counts") or {}, limit=220),
        "sessions": _compact_value(finding.get("sessions") or {}, limit=260),
        "jobs": _compact_value(finding.get("jobs") or {}, limit=260),
        "summary": _compact_text(finding.get("summary") or finding.get("raw") or "", limit=360, preserve_lines=True),
        "raw_chars": len(str(finding.get("raw") or "")),
    }


def _compact_resource_read_result(finding: dict[str, Any]) -> dict[str, Any]:
    resource = finding.get("resource") if isinstance(finding.get("resource"), dict) else {}
    if not resource and finding.get("uri"):
        row = _compact_value(finding, limit=MAX_TEXT_PREVIEW_CHARS)
        return row if isinstance(row, dict) else {"type": "resource_read_result", "uri": str(finding.get("uri") or "")}
    uri = str(resource.get("uri") or "")
    text = str(resource.get("text") or "")
    # resource_read returns a JSON resource slice whose real evidence is nested
    # under ``text``. Keep that bounded slice visible to the next model turn;
    # otherwise the prompt only contains the outer JSON prefix and the model
    # needlessly repeats the same read.
    slice_payload = _json_object(text)
    content = text
    if isinstance(slice_payload, dict) and isinstance(slice_payload.get("text"), str):
        content = str(slice_payload.get("text") or "")
    row: dict[str, Any] = {
        "type": "resource_read_result",
        "uri": uri,
        "mimeType": resource.get("mimeType"),
        "status": slice_payload.get("status") if isinstance(slice_payload, dict) else resource.get("status"),
        "mode": slice_payload.get("mode") if isinstance(slice_payload, dict) else resource.get("mode"),
        "artifact_hash": slice_payload.get("artifact_hash") if isinstance(slice_payload, dict) else resource.get("artifact_hash"),
        "returned_line_start": slice_payload.get("returned_line_start") if isinstance(slice_payload, dict) else resource.get("returned_line_start"),
        "returned_line_end": slice_payload.get("returned_line_end") if isinstance(slice_payload, dict) else resource.get("returned_line_end"),
        "truncated": slice_payload.get("truncated") if isinstance(slice_payload, dict) else resource.get("truncated"),
        "text_chars": len(content),
        "content_excerpt": _compact_text(content, limit=MAX_TEXT_PREVIEW_CHARS, preserve_lines=True),
        # Keep the old field for consumers that already render it, but point it
        # at the actual slice rather than the wrapper JSON.
        "text_preview": _compact_text(content, limit=MAX_TEXT_PREVIEW_CHARS, preserve_lines=True),
        "prompt_policy": "Full resource text is stored in the artifact path; prompt feedback keeps only this compact view.",
    }
    parsed = slice_payload
    if isinstance(parsed, dict):
        row["resource_keys"] = sorted(str(key) for key in parsed.keys())[:20]
        if uri.endswith("current-context"):
            row["current_context"] = _compact_current_context(parsed)
        elif uri.endswith("current-session"):
            row["current_session"] = _compact_current_session(parsed)
        elif uri.endswith("run-index"):
            row["run_index"] = {
                "run_count": parsed.get("run_count"),
                "latest_run_id": _latest_run_id(parsed.get("runs")),
            }
        elif uri.endswith("tool-inventory"):
            row["tool_inventory"] = _compact_inventory(parsed)
        elif uri.endswith("tool-registration-templates"):
            templates = parsed.get("templates") if isinstance(parsed.get("templates"), list) else []
            row["template_count"] = len(templates)
            row["template_ids"] = [str(item.get("id") or item.get("tool_id") or "") for item in templates[:12] if isinstance(item, dict)]
    return row


def _compact_current_context(payload: dict[str, Any]) -> dict[str, Any]:
    snapshot = payload.get("context_snapshot") if isinstance(payload.get("context_snapshot"), dict) else {}
    decision = snapshot.get("decision_context") if isinstance(snapshot.get("decision_context"), dict) else {}
    working = decision.get("working_window") if isinstance(decision.get("working_window"), dict) else {}
    attack_chain = working.get("attack_chain") if isinstance(working.get("attack_chain"), dict) else {}
    path_manager = working.get("attack_path_manager") if isinstance(working.get("attack_path_manager"), dict) else {}
    return {
        "run_id": payload.get("run_id"),
        "phase": snapshot.get("phase"),
        "step_index": snapshot.get("step_index"),
        "llm_turn_count": snapshot.get("llm_turn_count"),
        "selected_target": snapshot.get("selected_target"),
        "context_budget": payload.get("context_budget") or snapshot.get("context_budget") or {},
        "success_levels": attack_chain.get("success_levels"),
        "coverage_gaps": list(attack_chain.get("coverage_gaps") or [])[:8],
        "path_count": len(path_manager.get("paths") or []) if isinstance(path_manager.get("paths"), list) else 0,
        "active_control_proof_attempt_count": len(path_manager.get("active_control_proof_attempts") or [])
        if isinstance(path_manager.get("active_control_proof_attempts"), list)
        else 0,
        "primary_control_path": path_manager.get("primary_control_path"),
    }


def _compact_current_session(payload: dict[str, Any]) -> dict[str, Any]:
    index = payload.get("session_index") if isinstance(payload.get("session_index"), dict) else {}
    recap = payload.get("session_recap") if isinstance(payload.get("session_recap"), dict) else {}
    checkpoints = payload.get("checkpoints") if isinstance(payload.get("checkpoints"), list) else []
    transcript_tail = payload.get("transcript_tail") if isinstance(payload.get("transcript_tail"), list) else []
    return {
        "run_id": payload.get("run_id"),
        "headline": recap.get("headline"),
        "turn_count": index.get("turn_count"),
        "checkpoint_count": len(checkpoints),
        "latest_checkpoint": checkpoints[-1] if checkpoints else None,
        "transcript_tail_count": len(transcript_tail),
        "metasploit_state_keys": sorted((payload.get("metasploit_state") or {}).keys())
        if isinstance(payload.get("metasploit_state"), dict)
        else [],
        "kali_shell_state_keys": sorted((payload.get("kali_shell_state") or {}).keys())
        if isinstance(payload.get("kali_shell_state"), dict)
        else [],
    }


def _compact_inventory(payload: dict[str, Any]) -> dict[str, Any]:
    tools = payload.get("tools") if isinstance(payload.get("tools"), list) else []
    return {
        "available_count": payload.get("available_count"),
        "registered_count": payload.get("registered_count"),
        "tool_count": len(tools),
        "tool_ids": [str(item.get("id") or item.get("binary") or "") for item in tools[:20] if isinstance(item, dict)],
    }


def _compact_tool_detail_result(finding: dict[str, Any]) -> dict[str, Any]:
    tool = finding.get("tool") if isinstance(finding.get("tool"), dict) else {}
    if not tool and isinstance(finding.get("tool"), (str, int)):
        return {"type": "tool_detail_result", "tool": {"id": str(finding.get("tool") or "")}}
    if not tool and "omitted_heavy_keys" in finding:
        row = _compact_value(finding, limit=MAX_TEXT_PREVIEW_CHARS)
        return row if isinstance(row, dict) else {"type": "tool_detail_result"}
    input_schema = tool.get("input_schema") if isinstance(tool.get("input_schema"), dict) else {}
    return {
        "type": "tool_detail_result",
        "tool": {
            "id": tool.get("id"),
            "binary": tool.get("binary"),
            "category": tool.get("category"),
            "phases": list(tool.get("phases") or [])[:12],
            "risk_level": tool.get("risk_level"),
            "timeout_seconds": tool.get("timeout_seconds"),
            "input_schema": _compact_value(input_schema, limit=MAX_TEXT_PREVIEW_CHARS),
            "input_schema_keys": sorted(str(key) for key in input_schema.keys()),
            "output_parser": tool.get("output_parser"),
            "min_mode": tool.get("min_mode"),
            "direct_execution_from_mode": tool.get("direct_execution_from_mode"),
            "requires_human_gate": tool.get("requires_human_gate"),
            "requires_policy_decision": tool.get("requires_policy_decision"),
            "requires_adapter": tool.get("requires_adapter"),
            "requires_review": tool.get("requires_review"),
            "visible_to_llm": tool.get("visible_to_llm", True),
            "hidden": tool.get("hidden", False),
            "notes": _compact_text(tool.get("notes") or tool.get("summary") or "", limit=500, preserve_lines=True),
            "retry_strategies": list(tool.get("retry_strategies") or [])[:12],
            "policy_keys": sorted((tool.get("policy") or {}).keys()) if isinstance(tool.get("policy"), dict) else [],
        },
        "omitted_heavy_keys": ["mcp_descriptor", "policy"],
    }


def _compact_tool_call_result(finding: dict[str, Any]) -> dict[str, Any]:
    result = finding.get("result") if isinstance(finding.get("result"), dict) else {}
    output = result.get("output") if isinstance(result.get("output"), dict) else {}
    return {
        "type": "tool_call_result",
        "tool_id": finding.get("tool_id"),
        "result": {
            "tool": result.get("tool"),
            "policy_decision": result.get("policy_decision"),
            "output": {
                "tool_id": output.get("tool_id"),
                "status": output.get("status"),
                "returncode": output.get("returncode"),
                "summary": _compact_text(output.get("summary") or output.get("stderr") or "", limit=500, preserve_lines=True),
                "stderr_preview": _compact_text(output.get("stderr") or "", limit=300, preserve_lines=True),
                "artifact_paths": list(output.get("artifact_paths") or [])[:4],
                "parsed_findings": compact_findings_for_prompt(output.get("parsed_findings") or [], limit=4),
            },
            "run_dir": result.get("run_dir"),
        },
    }


def _compact_metasploit_module_info(finding: dict[str, Any]) -> dict[str, Any]:
    options = finding.get("options") if isinstance(finding.get("options"), dict) else {}
    targets = finding.get("targets") if isinstance(finding.get("targets"), dict) else {}
    payloads = finding.get("target_compatible_payloads") if isinstance(finding.get("target_compatible_payloads"), list) else []
    return {
        "type": "metasploit_module_info",
        "module": finding.get("module"),
        "name": finding.get("name"),
        "rank": finding.get("rank"),
        "cve": finding.get("cve"),
        "check_supported": finding.get("check_supported"),
        "description": _compact_text(finding.get("description") or "", limit=700, preserve_lines=True),
        "required_options": list(finding.get("required_options") or [])[:20],
        "option_count": len(options),
        "options": _compact_msf_options(options),
        "default_option_keys": sorted((finding.get("default_options") or {}).keys())
        if isinstance(finding.get("default_options"), dict)
        else [],
        "target_count": len(targets),
        "targets_sample": list(targets.keys())[:12],
        "compatible_payload_count": len(payloads),
        "target_compatible_payloads_sample": [str(item)[:160] for item in payloads[:20]],
        "payload_catalog_status": finding.get("payload_catalog_status"),
        "references": _compact_value(finding.get("references") or [], limit=180),
        "raw_chars": len(str(finding.get("raw") or "")),
    }


def _compact_mandatory_work_order_required(finding: dict[str, Any]) -> dict[str, Any]:
    orders = finding.get("pending_work_orders") if isinstance(finding.get("pending_work_orders"), list) else []
    compact_orders: list[dict[str, Any]] = []
    for order in orders[:4]:
        if not isinstance(order, dict):
            continue
        suggestions = order.get("suggested_arguments") if isinstance(order.get("suggested_arguments"), list) else []
        compact_orders.append(
            {
                "kind": order.get("kind"),
                "target": order.get("target"),
                "port": order.get("port"),
                "service": order.get("service"),
                "reason": _compact_text(order.get("reason") or "", limit=220),
                "suggested_tools": list(order.get("suggested_tools") or [])[:4],
                "suggested_arguments": _compact_value(suggestions[:2], limit=260),
            }
        )
    return {
        "type": "mandatory_work_order_required",
        "requested_tool_id": finding.get("requested_tool_id"),
        "pending_count": finding.get("pending_count"),
        "pending_work_orders": compact_orders,
        "allowed_next_tools": list(finding.get("allowed_next_tools") or [])[:8],
        "summary": _compact_text(finding.get("summary") or "", limit=260),
        "repair_guidance": [
            _compact_text(item, limit=220)
            for item in (finding.get("repair_guidance") or [])[:4]
            if str(item).strip()
        ],
    }


def _compact_msf_options(options: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for key, value in list(options.items())[:24]:
        item = value if isinstance(value, dict) else {}
        rows.append(
            {
                "name": str(key),
                "required": bool(item.get("required", False)),
                "default": _compact_text(item.get("default") or item.get("value") or "", limit=120),
                "description": _compact_text(item.get("desc") or item.get("description") or "", limit=160),
            }
        )
    if len(options) > 24:
        rows.append({"name": "...", "omitted_count": len(options) - 24})
    return rows


def _important_finding_projection(compact: dict[str, Any], raw_text: str) -> dict[str, Any]:
    row = {key: compact.get(key) for key in CRITICAL_FINDING_KEYS if key in compact}
    if isinstance(row.get("command_evidence"), dict):
        row["command_evidence"] = _compact_value(row["command_evidence"], limit=240)
    if isinstance(row.get("service_states"), list):
        row["service_states"] = _compact_value(row["service_states"], limit=180)
    if isinstance(row.get("state_changes"), list):
        row["state_changes"] = _compact_value(row["state_changes"], limit=180)
    row.setdefault("type", compact.get("type") or "finding")
    row["prompt_compacted"] = True
    row["original_json_chars"] = len(raw_text)
    omitted = sorted(str(key) for key in compact.keys() if key not in row)
    if omitted:
        row["omitted_keys"] = omitted[:20]
    return row


def _select_prompt_findings(findings: list[dict[str, Any]], *, limit: int) -> list[dict[str, Any]]:
    if len(findings) <= limit:
        return findings

    def score(item: dict[str, Any], index: int) -> tuple[int, int]:
        value = 0
        finding_type = str(item.get("type") or "")
        if finding_type == "target_command_result":
            value += 100
        if bool(item.get("impact_observed")):
            value += 80
        if bool(item.get("control_evidence")):
            value += 70
        if finding_type in {"metasploit_session", "metasploit_workspace_state", "access_check"}:
            value += 55
        if finding_type in {"metasploit_payload_delivery", "metasploit_command_proof_pending"}:
            value += 50
        if finding_type in {"metasploit_check_result", "validation_result", "nuclei_result"}:
            value += 45
        if item.get("cve") or item.get("module"):
            value += 20
        if item.get("source_ip") or isinstance(item.get("command_evidence"), dict):
            value += 20
        if finding_type in {"findings_truncated", "llm_structured_extraction_candidate"}:
            value -= 10
        return (-value, index)

    ranked = sorted(enumerate(findings), key=lambda pair: score(pair[1], pair[0]))
    selected_indexes = sorted(index for index, _ in ranked[:limit])
    return [findings[index] for index in selected_indexes]


def _restore_critical_keys(compact: dict[str, Any], original: dict[str, Any]) -> None:
    for key in CRITICAL_FINDING_KEYS:
        if key in compact or key not in original:
            continue
        compact[key] = _compact_value(original[key], limit=240)


def _compact_value(value: Any, *, limit: int) -> Any:
    if isinstance(value, dict):
        compact: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_DICT_ITEMS:
                compact["..."] = f"{len(value) - MAX_DICT_ITEMS} more key(s)"
                break
            key_text = str(key)
            if key_text.lower() in {"text", "raw", "stdout", "stderr", "content", "transcript_tail"}:
                compact[f"{key_text}_preview"] = _compact_text(item, limit=min(limit, MAX_RAW_PREVIEW_CHARS), preserve_lines=True)
                compact[f"{key_text}_chars"] = len(str(item or ""))
            else:
                compact[key_text] = _compact_value(item, limit=limit)
        return compact
    if isinstance(value, (list, tuple, set)):
        rows = [_compact_value(item, limit=limit) for item in list(value)[:MAX_LIST_ITEMS]]
        if len(value) > MAX_LIST_ITEMS:
            rows.append(f"...[{len(value) - MAX_LIST_ITEMS} more item(s)]")
        return rows
    if isinstance(value, str):
        return _compact_text(value, limit=limit, preserve_lines=True)
    return value


def _compact_text(value: Any, *, limit: int, preserve_lines: bool = False) -> str:
    text = str(value or "")
    if not preserve_lines:
        text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"


def _json_object(text: str) -> dict[str, Any] | None:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _latest_run_id(runs: Any) -> str:
    if isinstance(runs, list) and runs and isinstance(runs[0], dict):
        return str(runs[0].get("run_id") or "")
    return ""
