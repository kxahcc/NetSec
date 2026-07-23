from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from agent.core.models import ToolOutput
from agent.core.run_state import ToolObservation


MAX_PACKET_FACTS = 10
MAX_PACKET_NEXT_CALLS = 8
MAX_PACKET_ARTIFACTS = 8


def build_observation_packet(output: ToolOutput, observation: ToolObservation) -> dict[str, Any]:
    """Build the model-facing result packet for one executed tool.

    Raw stdout/stderr remains in artifacts.  The packet is the concise handoff
    from parser/result-analyst layers to the planner: what happened, what facts
    are supported, where the raw evidence lives, and which exact follow-up calls
    can satisfy any guard/work-order feedback.
    """

    findings = list(observation.parsed_findings or [])
    packet: dict[str, Any] = {
        "type": "observation_packet",
        "schema_version": "v1",
        "tool_id": observation.tool_id,
        "status": observation.status,
        "returncode": observation.returncode,
        "failure_category": observation.failure_category,
        "summary": _compact_text(observation.summary, limit=500),
        "key_facts": _key_facts(findings),
        "analyst_findings": _analyst_findings(findings),
        "work_order_updates": _work_order_updates(findings),
        "coverage_gaps": _coverage_gaps(observation, findings),
        "next_exact_tool_calls": _next_exact_tool_calls(findings),
        "raw_artifacts": list(observation.artifact_paths or output.artifact_paths or [])[:MAX_PACKET_ARTIFACTS],
        "request_arguments": _compact_arguments(observation.request_arguments),
        "readback_hint": (
            "If this packet is insufficient, read the listed raw_artifacts with local_file_read/resource_read "
            "or use a narrow shell command such as sed/head/tail/grep against the artifact path."
        ),
    }
    if packet["coverage_gaps"]:
        packet["key_facts"].extend(_compact_list(packet["coverage_gaps"], limit=4))
        packet["next_exact_tool_calls"].extend(_next_calls_from_coverage_gaps(packet["coverage_gaps"]))
        packet["next_exact_tool_calls"] = packet["next_exact_tool_calls"][:MAX_PACKET_NEXT_CALLS]
    if not packet["key_facts"] and findings:
        packet["key_facts"] = [
            {
                "type": "parsed_finding_available",
                "summary": "Structured findings were produced; inspect analyst_findings or raw_artifacts if more detail is needed.",
                "finding_count": len(findings),
            }
        ]
    return packet


def compact_observation_packet(packet: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(packet, dict):
        return {}
    return {
        "type": "observation_packet",
        "schema_version": packet.get("schema_version") or "v1",
        "tool_id": packet.get("tool_id"),
        "status": packet.get("status"),
        "returncode": packet.get("returncode"),
        "failure_category": packet.get("failure_category"),
        "summary": _compact_text(packet.get("summary") or "", limit=360),
        "key_facts": _compact_list(packet.get("key_facts"), limit=8),
        "analyst_findings": _compact_list(packet.get("analyst_findings"), limit=6),
        "work_order_updates": _compact_list(packet.get("work_order_updates"), limit=4),
        "coverage_gaps": _compact_list(packet.get("coverage_gaps"), limit=4),
        "next_exact_tool_calls": _compact_list(packet.get("next_exact_tool_calls"), limit=8),
        "raw_artifacts": list(packet.get("raw_artifacts") or [])[:MAX_PACKET_ARTIFACTS],
        "request_arguments": _compact_arguments(packet.get("request_arguments") or {}),
        "readback_hint": _compact_text(packet.get("readback_hint") or "", limit=260),
        "tool_result_envelope": _compact_mapping(packet.get("tool_result_envelope") or {}),
    }


def _key_facts(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        finding_type = str(finding.get("type") or "")
        if finding_type == "mandatory_work_order_required":
            continue
        fact = _fact_from_finding(finding)
        if fact:
            rows.append(fact)
        if len(rows) >= MAX_PACKET_FACTS:
            break
    return rows


def _fact_from_finding(finding: dict[str, Any]) -> dict[str, Any] | None:
    finding_type = str(finding.get("type") or "")
    if finding_type in {"service", "http_response", "web_fingerprint", "httpx_probe"}:
        return _project(
            finding,
            keys=("type", "host", "target", "port", "protocol", "service", "product", "version", "status", "status_code", "url", "body_preview"),
        )
    if finding_type in {"validation_result", "metasploit_check_result", "nuclei_result", "vulnerability_hypothesis"}:
        return _project(
            finding,
            keys=("type", "target", "host", "service", "port", "cve", "title", "status", "confidence", "summary", "recommended_next_goal", "input_sinks"),
        )
    if finding_type == "service_l2_judgement":
        return _project(
            finding,
            keys=("type", "target", "host", "service", "port", "protocol", "status", "rationale", "summary", "recommended_next_goal"),
        )
    if finding_type == "metasploit_session":
        return _project(
            finding,
            keys=(
                "type",
                "target",
                "host",
                "service",
                "port",
                "status",
                "session_id",
                "session_type",
                "info",
                "tunnel",
                "via",
                "workspace",
                "counts",
                "sessions",
                "jobs",
                "control_evidence",
                "impact_observed",
                "credential_valid",
                "command_evidence",
                "summary",
            ),
        )
    if finding_type == "metasploit_workspace_state":
        return _project(
            finding,
            keys=("type", "status", "workspace", "counts", "sessions", "jobs", "summary"),
        )
    if finding_type in {"target_command_result", "proof_loop_observation", "access_check"}:
        return _project(
            finding,
            keys=("type", "target", "host", "service", "port", "status", "control_evidence", "impact_observed", "credential_valid", "command_evidence", "summary"),
        )
    if finding_type in {"evidence_judgement", "evidence_judgment", "model_evidence_judgement", "model_evidence_judgment"}:
        return _project(
            finding,
            keys=(
                "type",
                "level",
                "status",
                "target",
                "host",
                "service",
                "port",
                "cve",
                "summary",
                "evidence_source",
                "target_side_evidence",
                "confidence",
            ),
        )
    if finding_type in {"tool_exec_failure_feedback", "local_tool_result", "kali_bash_result"}:
        return _project(
            finding,
            keys=("type", "status", "failure_class", "returncode", "summary", "repair_guidance", "stderr_preview", "stdout_preview", "log_path"),
        )
    if finding_type:
        return _project(finding, keys=("type", "status", "summary", "host", "target", "port", "service", "cve", "url", "path"))
    return None


def _analyst_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    analyst_rows = [
        finding
        for finding in findings
        if isinstance(finding, dict) and str(finding.get("source") or "") == "llm_tool_output_analyst"
    ]
    return [_compact_mapping(item) for item in analyst_rows[:6]]


def _work_order_updates(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("type") != "mandatory_work_order_required":
            continue
        orders = finding.get("pending_work_orders") if isinstance(finding.get("pending_work_orders"), list) else []
        rows.append(
            {
                "type": "mandatory_work_order_required",
                "requested_tool_id": finding.get("requested_tool_id"),
                "pending_count": finding.get("pending_count"),
                "pending_work_orders": [
                    {
                        "kind": order.get("kind"),
                        "target": order.get("target"),
                        "port": order.get("port"),
                        "service": order.get("service"),
                        "reason": _compact_text(order.get("reason") or "", limit=220),
                        "suggested_tools": list(order.get("suggested_tools") or [])[:4],
                    }
                    for order in orders[:4]
                    if isinstance(order, dict)
                ],
            }
        )
    return rows


def _next_exact_tool_calls(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("type") != "mandatory_work_order_required":
            continue
        orders = finding.get("pending_work_orders") if isinstance(finding.get("pending_work_orders"), list) else []
        for order in orders:
            if not isinstance(order, dict):
                continue
            suggestions = order.get("suggested_arguments") if isinstance(order.get("suggested_arguments"), list) else []
            for suggestion in suggestions:
                if not isinstance(suggestion, dict):
                    continue
                tool_id = str(suggestion.get("tool_id") or "").strip()
                args = suggestion.get("arguments") if isinstance(suggestion.get("arguments"), dict) else {}
                if not tool_id:
                    continue
                key = f"{tool_id}:{args}"
                if key in seen:
                    continue
                seen.add(key)
                calls.append(
                    {
                        "tool_id": tool_id,
                        "arguments": _compact_arguments(args),
                        "reason": f"Satisfy pending {order.get('kind') or 'work_order'} for {order.get('target') or ''}:{order.get('port') or ''}".strip(),
                    }
                )
                if len(calls) >= MAX_PACKET_NEXT_CALLS:
                    return calls
    return calls


def _coverage_gaps(observation: ToolObservation, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if observation.tool_id not in {"httpx_probe", "whatweb_fingerprint", "curl_http_probe"}:
        return []
    requested = _requested_http_urls(observation)
    if not requested:
        return []
    gaps: list[dict[str, Any]] = []
    for request in requested[:24]:
        if _request_has_http_finding(request, findings, observation):
            continue
        gaps.append(
            {
                "type": "requested_http_probe_missing",
                "url": request["url"],
                "host": request["host"],
                "port": request["port"],
                "summary": (
                    f"{observation.tool_id} was asked to probe {request['url']}, "
                    "but no parsed output row for that host:port was observed."
                ),
                "recommended_next_goal": "Probe this exact URL with a single-target fallback before treating HTTP coverage as complete.",
                "suggested_tool_call": {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": request["url"], "method": "GET"},
                },
            }
        )
        if len(gaps) >= 6:
            break
    return gaps


def _next_calls_from_coverage_gaps(gaps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    seen: set[str] = set()
    for gap in gaps:
        call = gap.get("suggested_tool_call") if isinstance(gap.get("suggested_tool_call"), dict) else {}
        tool_id = str(call.get("tool_id") or "").strip()
        args = call.get("arguments") if isinstance(call.get("arguments"), dict) else {}
        if not tool_id or not args:
            continue
        key = f"{tool_id}:{args}"
        if key in seen:
            continue
        seen.add(key)
        calls.append(
            {
                "tool_id": tool_id,
                "arguments": _compact_arguments(args),
                "reason": str(gap.get("summary") or "Fallback for missing requested HTTP probe result.")[:260],
            }
        )
    return calls


def _requested_http_urls(observation: ToolObservation) -> list[dict[str, Any]]:
    args = observation.request_arguments if isinstance(observation.request_arguments, dict) else {}
    values: list[Any] = []
    if observation.tool_id in {"curl_http_probe", "whatweb_fingerprint"}:
        values.append(args.get("url"))
    elif observation.tool_id == "httpx_probe":
        raw = args.get("urls_or_hosts") or args.get("url") or args.get("target")
        if isinstance(raw, str):
            values.extend([item.strip() for item in raw.split(",") if item.strip()])
        elif isinstance(raw, list):
            values.extend(raw)
    requests: list[dict[str, Any]] = []
    for value in values:
        url = _normalize_url(str(value or "").strip())
        if not url:
            continue
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if not host:
            continue
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        requests.append({"url": url, "host": host, "port": port})
    return requests


def _normalize_url(value: str) -> str:
    if not value:
        return ""
    if "://" not in value:
        value = f"http://{value}"
    parsed = urlparse(value)
    if not parsed.hostname:
        return ""
    path = parsed.path or "/"
    netloc = parsed.netloc
    return parsed._replace(path=path, params="", query=parsed.query, fragment="", netloc=netloc).geturl()


def _request_has_http_finding(request: dict[str, Any], findings: list[dict[str, Any]], observation: ToolObservation) -> bool:
    if observation.tool_id == "curl_http_probe" and observation.status == "success":
        return any(str(item.get("type") or "") == "http_response" for item in findings if isinstance(item, dict))
    host = str(request.get("host") or "")
    port = int(request.get("port") or 0)
    url = str(request.get("url") or "")
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        text = " ".join(
            str(finding.get(key) or "")
            for key in ("url", "matched_at", "host", "target", "raw")
        )
        if url and url in text:
            return True
        finding_host = str(finding.get("host") or finding.get("target") or "")
        try:
            finding_port = int(finding.get("port") or 0)
        except (TypeError, ValueError):
            finding_port = 0
        if finding_host and host and finding_host == host and finding_port == port:
            return True
        if host and host in text and f":{port}" in text:
            return True
    return False


def _project(finding: dict[str, Any], *, keys: tuple[str, ...]) -> dict[str, Any]:
    row: dict[str, Any] = {}
    for key in keys:
        if key not in finding:
            continue
        value = finding[key]
        if isinstance(value, str):
            row[key] = _compact_text(value, limit=360)
        elif isinstance(value, dict):
            row[key] = _compact_mapping(value)
        elif isinstance(value, list):
            row[key] = _compact_list(value, limit=6)
        else:
            row[key] = value
    row.setdefault("type", finding.get("type") or "finding")
    return row


def _compact_arguments(arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return {}
    keep: dict[str, Any] = {}
    for key, value in arguments.items():
        key_text = str(key)
        if key_text.lower() in {"content", "stdin", "script", "command", "cmd", "xml", "payload_text"}:
            text = str(value or "")
            keep[f"{key_text}_preview"] = _compact_text(text, limit=220)
            keep[f"{key_text}_chars"] = len(text)
            continue
        if isinstance(value, str):
            keep[key_text] = _compact_text(value, limit=220)
        elif isinstance(value, dict):
            keep[key_text] = _compact_mapping(value)
        elif isinstance(value, list):
            keep[key_text] = _compact_list(value, limit=6)
        else:
            keep[key_text] = value
    return keep


def _compact_mapping(value: dict[str, Any]) -> dict[str, Any]:
    row: dict[str, Any] = {}
    for index, (key, item) in enumerate(value.items()):
        if index >= 10:
            row["..."] = f"{len(value) - 10} more key(s)"
            break
        if isinstance(item, str):
            row[str(key)] = _compact_text(item, limit=220)
        elif isinstance(item, dict):
            row[str(key)] = _compact_mapping(item)
        elif isinstance(item, list):
            row[str(key)] = _compact_list(item, limit=6)
        else:
            row[str(key)] = item
    return row


def _compact_list(value: Any, *, limit: int) -> list[Any]:
    if not isinstance(value, list):
        return []
    rows: list[Any] = []
    for item in value[:limit]:
        if isinstance(item, dict):
            rows.append(_compact_mapping(item))
        elif isinstance(item, str):
            rows.append(_compact_text(item, limit=220))
        else:
            rows.append(item)
    if len(value) > limit:
        rows.append(f"...[{len(value) - limit} more item(s)]")
    return rows


def _compact_text(value: Any, *, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 15)].rstrip() + " ...[truncated]"
