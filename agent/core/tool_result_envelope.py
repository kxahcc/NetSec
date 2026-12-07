from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlparse

from pydantic import ValidationError

from agent.core.common import compact_plain_lines as _compact_text
from agent.core.models import ToolOutput
from agent.core.redaction import redact_secrets
from agent.core.run_state import ToolObservation
from netsec_v2_contracts import (
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    TargetBinding,
    ToolArtifactKind,
    ToolArtifactReference,
    ToolResourceReadHint,
    ToolResultContextLane,
    ToolResultContextPolicy,
    ToolResultEnvelope,
    ToolResultFreshness,
)


MAX_ENVELOPE_FACTS = 8
MAX_ENVELOPE_FINDINGS = 6
MAX_RESULT_PREVIEW_CHARS = 1400
MAX_ENVELOPE_ARTIFACTS = 8
MAX_ENVELOPE_HINTS = 8
MAX_PREVIEW_CHARS = 900

_REFRESHABLE_FAMILIES = {
    "web_surface_probe",
    "port_service_scan",
    "service_fingerprint",
    "technology_fingerprint",
    "runtime_context_read",
    "tool_discovery",
}

_DURABLE_PROOF_FAMILIES = {
    "control_validation",
    "exploit_execution",
    "command_primitive",
    "impact_validation",
    "evidence_judge",
}


def _http_status_code(output: ToolOutput) -> int | None:
    text = "\n".join(
        (
            str(output.summary or ""),
            str(output.stdout or "")[:20000],
            str(output.stderr or "")[:4000],
        )
    )
    matches = re.findall(r"HTTP/\d(?:\.\d)?\s+(\d{3})", text)
    if not matches:
        return None
    try:
        status = int(matches[0])
    except ValueError:
        return None
    return status if 100 <= status <= 599 else None


def tool_observation_status(output: ToolOutput, *, http_status_code: int | None) -> str:
    """Separate execution completion from whether an observation was captured."""

    status = str(output.status or "").strip().lower()
    if status == "blocked":
        return "blocked"
    if status in {
        "cancelled",
        "canceled",
        "invalid_arguments",
        "missing_binary",
        "not_implemented",
        "waiting_agent",
        "waiting_user",
    }:
        return "not_executed"
    if http_status_code is not None:
        return "captured"
    if status in {"success", "completed", "partial", "ok", "dry_run"}:
        return "captured"
    if status in {"failed", "error", "timeout", "timed_out"}:
        return "not_captured"
    return "unknown"


def build_tool_result_envelope(
    output: ToolOutput,
    observation: ToolObservation,
    *,
    engagement_id: str | None = None,
    run_id: str | None = None,
    agent_role: str = "host_pentest",
    worker_kind: str = "host_tool_runtime",
    namespace: str | None = None,
) -> ToolResultEnvelope:
    """Create the canonical V2 model-facing result envelope for a Host tool call.

    ``namespace`` scopes the envelope and its observation evidence ids (2.4):
    concurrent subagents each produce refs under their own
    ``subagent:<agent_id>`` namespace so evidence never collides and the
    parent can validate the refs a child hands back before merging them.

    The envelope deliberately separates raw artifact bodies from prompt-visible
    facts.  It is safe to store in checkpoints and to expose in LangGraph node
    state; the LLM can load exact raw details later through the hinted resource
    tools when a claim needs proof.
    """

    packet = observation.observation_packet if isinstance(observation.observation_packet, dict) else {}
    tool_family = classify_tool_family(output.tool_id)
    observed_at = _parse_timestamp(output.ended_at) or _parse_timestamp(output.started_at) or datetime.now(timezone.utc)
    target_binding = infer_target_binding(output=output, observation=observation, run_id=run_id)
    artifact_refs = tuple(
        _artifact_reference(path)
        for path in list(observation.artifact_paths or output.artifact_paths or ())[:MAX_ENVELOPE_ARTIFACTS]
        if str(path).strip()
    )
    resource_hints = tuple(
        _resource_hint(artifact)
        for artifact in artifact_refs[:MAX_ENVELOPE_HINTS]
    )
    output_hash = _stable_hash(
        {
            "tool_id": output.tool_id,
            "status": output.status,
            "returncode": output.returncode,
            "stdout": output.stdout,
            "stderr": output.stderr,
            "parsed_findings": output.parsed_findings,
            "artifacts": [artifact.artifact_uri for artifact in artifact_refs],
        }
    )
    input_hash = _stable_hash(
        {
            "tool_id": output.tool_id,
            "command": output.command,
            "request_arguments": output.request_arguments,
        }
    )
    declared_evidence_refs = _evidence_references_from_findings(output.parsed_findings)
    observation_evidence_ref = _observation_evidence_reference(
        output=output,
        output_hash=output_hash,
        target_binding=target_binding,
        artifact_refs=artifact_refs,
        observed_at=observed_at,
        agent_role=agent_role,
        worker_kind=worker_kind,
        run_id=run_id,
        namespace=namespace,
    )
    evidence_by_id = {ref.evidence_id: ref for ref in declared_evidence_refs}
    if observation_evidence_ref is not None:
        evidence_by_id.setdefault(observation_evidence_ref.evidence_id, observation_evidence_ref)
    evidence_refs = tuple(evidence_by_id.values())[:12]
    namespace_prefix = f"{namespace}:" if namespace else ""
    http_status_code = _http_status_code(output)
    execution_status = str(output.status or "unknown")
    return ToolResultEnvelope(
        envelope_id=f"toolenv_{namespace_prefix}{output_hash[:20]}",
        information_source=("knowledge" if output.tool_id.startswith("knowledge_") else "observation"),
        engagement_id=engagement_id,
        run_id=run_id,
        agent_role=agent_role,
        worker_kind=worker_kind,
        tool_id=output.tool_id,
        tool_family=tool_family,
        command=tuple(str(item) for item in output.command[:16]),
        request_arguments=_compact_value(output.request_arguments, limit=1200),
        status=execution_status,
        execution_status=execution_status,
        observation_status=tool_observation_status(
            output,
            http_status_code=http_status_code,
        ),
        http_status_code=http_status_code,
        returncode=output.returncode,
        summary=_compact_text(packet.get("summary") or observation.summary or output.summary, limit=1500),
        result_preview=_result_preview(output),
        key_facts=tuple(_compact_value(item, limit=700) for item in _list(packet.get("key_facts"))[:MAX_ENVELOPE_FACTS] if isinstance(item, dict)),
        parsed_findings_preview=tuple(
            _compact_value(item, limit=700)
            for item in _select_findings(output.parsed_findings or observation.parsed_findings)[:MAX_ENVELOPE_FINDINGS]
            if isinstance(item, dict)
        ),
        analyst_findings=tuple(
            _compact_value(item, limit=700)
            for item in _list(packet.get("analyst_findings"))[:MAX_ENVELOPE_FINDINGS]
            if isinstance(item, dict)
        ),
        failure_category=str(observation.failure_category or ""),
        failure_class=classify_failure_class(output=output, observation=observation),
        target_binding=target_binding,
        evidence_level=_evidence_level(output.parsed_findings or observation.parsed_findings),
        evidence_refs=evidence_refs,
        artifact_refs=artifact_refs,
        resource_hints=resource_hints,
        observed_at=observed_at,
        valid_until=_valid_until(observed_at, tool_family=tool_family),
        freshness=ToolResultFreshness.FRESH,
        input_hash=f"sha256:{input_hash}",
        output_hash=f"sha256:{output_hash}",
        context_policy=_context_policy(output=output, tool_family=tool_family, artifact_refs=artifact_refs),
        warnings=_envelope_warnings(output=output, observation=observation, artifact_refs=artifact_refs, target_binding=target_binding),
    )


def _result_preview(output: ToolOutput) -> str:
    """Return a bounded, redacted excerpt of what the tool actually returned.

    The full body stays addressable through artifact refs; this preview exists
    so operators and the product conversation can see real tool output without
    opening the artifact. JSON output is compacted for readability.
    """

    raw = str(output.stdout or output.stderr or output.summary or "").strip()
    if not raw:
        return ""
    try:
        parsed = json.loads(raw)
        compacted = json.dumps(redact_secrets(parsed), ensure_ascii=False, indent=2)
        if len(compacted) > MAX_RESULT_PREVIEW_CHARS:
            compacted = compacted[:MAX_RESULT_PREVIEW_CHARS].rstrip() + "\n...[preview truncated]"
        return compacted
    except (TypeError, ValueError):
        pass
    text = str(redact_secrets(raw))
    if len(text) > MAX_RESULT_PREVIEW_CHARS:
        text = text[:MAX_RESULT_PREVIEW_CHARS].rstrip() + "\n...[preview truncated]"
    return text


def compact_tool_result_envelope(value: ToolResultEnvelope | dict[str, Any] | None) -> dict[str, Any]:
    """Return the small prompt-facing projection of a tool result envelope."""

    envelope = _envelope_dict(value)
    if not envelope:
        return {}
    return {
        "schema_version": envelope.get("schema_version") or "v2.contracts/1",
        "envelope_id": envelope.get("envelope_id"),
        "information_source": envelope.get("information_source") or "observation",
        "tool_id": envelope.get("tool_id"),
        "tool_family": envelope.get("tool_family"),
        "status": envelope.get("status"),
        "execution_status": envelope.get("execution_status") or envelope.get("status"),
        "observation_status": envelope.get("observation_status") or "unknown",
        "http_status_code": envelope.get("http_status_code"),
        "returncode": envelope.get("returncode"),
        "summary": _compact_text(envelope.get("summary") or "", limit=520),
        "result_preview": _compact_text(envelope.get("result_preview") or "", limit=600),
        "failure_category": envelope.get("failure_category") or "",
        "failure_class": envelope.get("failure_class") or "",
        "target_binding": _compact_value(envelope.get("target_binding") or {}, limit=500),
        "evidence_level": envelope.get("evidence_level") or "",
        "key_facts": [
            _compact_value(item, limit=480)
            for item in _list(envelope.get("key_facts"))[:MAX_ENVELOPE_FACTS]
            if isinstance(item, dict)
        ],
        "artifact_refs": [
            {
                "artifact_uri": item.get("artifact_uri"),
                "artifact_hash": item.get("artifact_hash"),
                "artifact_kind": item.get("artifact_kind"),
                "byte_count": item.get("byte_count"),
                "preview": _compact_text(item.get("preview") or "", limit=220),
            }
            for item in _list(envelope.get("artifact_refs"))[:MAX_ENVELOPE_ARTIFACTS]
            if isinstance(item, dict)
        ],
        "resource_hints": [
            {
                "uri": item.get("uri"),
                "label": item.get("label"),
                "read_modes": list(item.get("read_modes") or ())[:6],
                "reason": _compact_text(item.get("reason") or "", limit=260),
                "suggested_query": item.get("suggested_query") or "",
            }
            for item in _list(envelope.get("resource_hints"))[:MAX_ENVELOPE_HINTS]
            if isinstance(item, dict)
        ],
        "freshness": envelope.get("freshness") or "unknown",
        "valid_until": envelope.get("valid_until"),
        "supersedes": list(envelope.get("supersedes") or [])[:8],
        "superseded_by": envelope.get("superseded_by"),
        "staleness_reason": _compact_text(envelope.get("staleness_reason") or "", limit=300),
        "input_hash": envelope.get("input_hash") or "",
        "output_hash": envelope.get("output_hash") or "",
        "context_policy": _compact_value(envelope.get("context_policy") or {}, limit=600),
        "warnings": [_compact_text(item, limit=220) for item in _list(envelope.get("warnings"))[:6]],
    }


def refresh_observation_envelope_lifecycle(observations: list[ToolObservation]) -> None:
    """Mark older refreshable tool observations as superseded by newer facts.

    This is intentionally conservative: proof-bearing exploit/control/impact
    observations stay durable; passive/fingerprint/context reads can be
    superseded when a newer result covers the same target and tool family.
    """

    latest_by_key: dict[str, ToolObservation] = {}
    superseded_by_latest: dict[str, list[str]] = {}
    for observation in observations:
        envelope = _envelope_dict(observation.tool_result_envelope)
        if not envelope:
            continue
        family = str(envelope.get("tool_family") or "")
        if family not in _REFRESHABLE_FAMILIES:
            continue
        if family in _DURABLE_PROOF_FAMILIES:
            continue
        if str(envelope.get("status") or "").lower() not in {"success", "completed"}:
            continue
        key = _lifecycle_key(envelope)
        if not key:
            continue
        previous = latest_by_key.get(key)
        if previous is not None:
            previous_envelope = dict(previous.tool_result_envelope)
            current_id = str(envelope.get("envelope_id") or "")
            previous_id = str(previous_envelope.get("envelope_id") or "")
            if previous_id and current_id and previous_id != current_id:
                previous_envelope["freshness"] = ToolResultFreshness.SUPERSEDED.value
                previous_envelope["superseded_by"] = current_id
                previous_envelope["staleness_reason"] = (
                    f"Superseded by newer {family} result for the same target/tool family."
                )
                previous.tool_result_envelope = previous_envelope
                packet = previous.observation_packet if isinstance(previous.observation_packet, dict) else {}
                if packet:
                    packet["tool_result_envelope"] = compact_tool_result_envelope(previous_envelope)
                    previous.observation_packet = packet
                superseded_by_latest.setdefault(current_id, []).append(previous_id)
        latest_by_key[key] = observation

    for observation in observations:
        envelope = _envelope_dict(observation.tool_result_envelope)
        envelope_id = str(envelope.get("envelope_id") or "")
        supersedes = superseded_by_latest.get(envelope_id)
        if not supersedes:
            continue
        envelope["supersedes"] = list(dict.fromkeys([*supersedes, *_list(envelope.get("supersedes"))]))[:12]
        observation.tool_result_envelope = envelope
        packet = observation.observation_packet if isinstance(observation.observation_packet, dict) else {}
        if packet:
            packet["tool_result_envelope"] = compact_tool_result_envelope(envelope)
            observation.observation_packet = packet


def classify_tool_family(tool_id: str) -> str:
    normalized = str(tool_id or "").strip().lower()
    if normalized in {"tool_search"}:
        return "tool_discovery"
    if normalized in {"tool_detail"}:
        return "tool_schema_lookup"
    if normalized in {"resource_read", "local_file_read"}:
        return "runtime_context_read"
    if normalized in {"httpx_probe", "curl_http_probe", "whatweb_fingerprint", "nuclei_fingerprint"}:
        return "web_surface_probe"
    if normalized in {"nuclei_safe_templates"}:
        return "web_safe_validation"
    if normalized in {"nmap_scan", "nmap_service_scan", "naabu_scan"} or normalized.startswith("nmap_"):
        return "port_service_scan"
    if normalized in {"metasploit_session_list", "metasploit_session_action", "metasploit_workspace_state"}:
        return "control_validation"
    if normalized in {"metasploit_check", "metasploit_module_run"}:
        return "vulnerability_validation"
    if normalized in {"metasploit_exploit"}:
        return "exploit_execution"
    if normalized in {"target_shell_command", "kali_bash_exec", "python_probe_runner"}:
        return "command_primitive"
    if "waf" in normalized or "cdn" in normalized or "tls" in normalized:
        return "technology_fingerprint"
    if "impact" in normalized:
        return "impact_validation"
    if "evidence" in normalized or "judge" in normalized:
        return "evidence_judge"
    return "generic_tool"


def classify_failure_class(*, output: ToolOutput, observation: ToolObservation) -> str:
    if str(output.status or "").lower() in {"success", "completed"} and (output.returncode in (None, 0)):
        return ""
    category = str(observation.failure_category or "").strip().lower()
    text = f"{output.stderr}\n{output.stdout}\n{output.summary}\n{category}".lower()
    if output.returncode == 124 or "timed out" in text or "timeout" in text:
        return "timeout"
    if "not found" in text or "no such file" in text or "missing" in text or "dependency" in text:
        return "dependency_missing"
    if "connection refused" in text or "no route to host" in text or "unreachable" in text or "network is unreachable" in text:
        return "target_unreachable"
    if "unauthorized" in text or "forbidden" in text or "authentication" in text or "login failed" in text:
        return "auth_failed"
    if "policy" in text or "scope" in text or "blocked" in text or "denied" in text:
        return "policy_blocked"
    if "invalid argument" in text or "usage:" in text or "schema" in text:
        return "tool_misuse"
    if "evidence" in text and ("missing" in text or "insufficient" in text or "required" in text):
        return "evidence_insufficient"
    if output.returncode not in (None, 0):
        return "execution_error"
    return category or "unknown"


def infer_target_binding(
    *,
    output: ToolOutput,
    observation: ToolObservation,
    run_id: str | None = None,
) -> TargetBinding | None:
    source_maps: list[dict[str, Any]] = []
    source_maps.append(dict(output.request_arguments or {}))
    source_maps.append(dict(observation.request_arguments or {}))
    for finding in list(output.parsed_findings or observation.parsed_findings or ())[:12]:
        if isinstance(finding, dict):
            source_maps.append(finding)
    merged: dict[str, Any] = {}
    for item in source_maps:
        for key in (
            "asset_id",
            "domain",
            "host",
            "target",
            "ip",
            "url",
            "matched_at",
            "service",
            "port",
            "rhost",
            "rport",
            "run_id",
        ):
            if key not in merged and item.get(key) not in (None, "", []):
                merged[key] = item.get(key)
    url = _first_url(merged)
    if not url:
        # Shell/native tools (kali-bash, metasploit rpc, browser probes) name
        # their target inside the command or the request arguments instead of a
        # structured ``url``/``target`` key.  Without this fallback those
        # envelopes produced no target binding, so the Tool Runtime minted no
        # observation evidence for them and a real proof (e.g. a uid=33(www-data)
        # command-injection readback) could never be bound to a finding.
        url = _url_from_command_text(
            list(output.command or ()) + list(observation.command or ()),
            [
                *_string_values(output.request_arguments),
                *_string_values(observation.request_arguments),
            ],
        )
    host = _as_text(merged.get("host") or merged.get("target") or merged.get("rhost"))
    parsed_url = urlparse(url) if url else None
    hostname = parsed_url.hostname if parsed_url else ""
    ip = _as_text(merged.get("ip"))
    domain = _domain_candidate(hostname or host)
    if _looks_like_ip(hostname or host):
        ip = hostname or host
        domain = ""
    port = _coerce_port(merged.get("port") or merged.get("rport") or (parsed_url.port if parsed_url else None))
    try:
        return TargetBinding(
            asset_id=_as_text(merged.get("asset_id")) or None,
            domain=domain or None,
            ip=ip or None,
            url=url or None,
            service=_as_text(merged.get("service")) or None,
            port=port,
            run_id=_as_text(run_id or merged.get("run_id")) or None,
        )
    except ValidationError:
        return None


def _context_policy(
    *,
    output: ToolOutput,
    tool_family: str,
    artifact_refs: tuple[ToolArtifactReference, ...],
) -> ToolResultContextPolicy:
    output_size = len(output.stdout or "") + len(output.stderr or "")
    lane = ToolResultContextLane.HOT
    token_budget = 900
    cacheable = True
    if tool_family in _DURABLE_PROOF_FAMILIES:
        lane = ToolResultContextLane.PINNED
        token_budget = 1200
        cacheable = False
    elif tool_family in {"tool_discovery", "tool_schema_lookup", "runtime_context_read"}:
        lane = ToolResultContextLane.RETRIEVED
        token_budget = 700
    elif output_size > 10_000 or artifact_refs:
        lane = ToolResultContextLane.HOT
        token_budget = 1100
    return ToolResultContextPolicy(
        lane=lane,
        summary_in_prompt=True,
        facts_in_prompt=True,
        raw_body_in_prompt=False,
        cacheable=cacheable,
        token_budget_hint=token_budget,
        max_prompt_chars=1600 if lane is ToolResultContextLane.PINNED else 1200,
        refresh_policy=(
            "Proof-bearing result: keep compact evidence hot/pinned and use resource hints for exact artifacts."
            if tool_family in _DURABLE_PROOF_FAMILIES
            else "Refreshable result: keep compact facts hot; newer same-target observations may supersede it."
        ),
    )


def _artifact_reference(path: str) -> ToolArtifactReference:
    uri = str(path)
    local_path = Path(uri)
    byte_count: int | None = None
    artifact_hash: str | None = None
    preview = ""
    if _looks_like_local_path(uri) and local_path.exists() and local_path.is_file():
        byte_count = local_path.stat().st_size
        artifact_hash = f"sha256:{_file_sha256(local_path)}"
        preview = _file_preview(local_path, limit=MAX_PREVIEW_CHARS)
    kind = _artifact_kind(uri)
    return ToolArtifactReference(
        artifact_uri=uri,
        artifact_hash=artifact_hash,
        artifact_kind=kind,
        mime_type="application/json" if uri.lower().endswith(".json") else "text/plain",
        byte_count=byte_count,
        preview=preview,
        read_modes=("head", "tail", "range", "grep", "jsonpath") if uri.lower().endswith(".json") else ("head", "tail", "range", "grep"),
    )


def _resource_hint(artifact: ToolArtifactReference) -> ToolResourceReadHint:
    return ToolResourceReadHint(
        uri=artifact.artifact_uri,
        label=f"{artifact.artifact_kind.value} artifact",
        reason="Raw tool output is deferred; read a focused slice only when exact evidence or parser debugging is needed.",
        read_modes=artifact.read_modes,
        suggested_query="Use grep/jsonpath for evidence lines; avoid loading full artifacts into prompt unless necessary.",
        max_preview_chars=8000,
    )


def _evidence_references_from_findings(findings: Any) -> tuple[EvidenceReference, ...]:
    refs: list[EvidenceReference] = []
    for finding in _list(findings):
        if not isinstance(finding, dict):
            continue
        for key in ("evidence_refs", "evidence", "refs"):
            raw_refs = finding.get(key)
            if not isinstance(raw_refs, (list, tuple)):
                continue
            for raw_ref in raw_refs:
                if isinstance(raw_ref, EvidenceReference):
                    refs.append(raw_ref)
                elif isinstance(raw_ref, dict):
                    try:
                        refs.append(EvidenceReference.model_validate(raw_ref))
                    except ValidationError:
                        continue
    deduped: dict[str, EvidenceReference] = {}
    for ref in refs:
        deduped[ref.evidence_id] = ref
    return tuple(deduped.values())[:12]


def _observation_evidence_reference(
    *,
    output: ToolOutput,
    output_hash: str,
    target_binding: TargetBinding | None,
    artifact_refs: tuple[ToolArtifactReference, ...],
    observed_at: datetime,
    agent_role: str,
    worker_kind: str,
    run_id: str | None,
    namespace: str | None = None,
) -> EvidenceReference | None:
    """Create an addressable raw observation without promoting its claim.

    Native Kali adapters always preserve stdout/stderr artifacts, but most
    parsers emit findings rather than complete EvidenceReference contracts.
    The Tool Runtime owns this conversion: a target-bound artifact becomes an
    observation candidate, while Evidence Judge remains the only authority
    that can accept it as proof for an L3/L4/L5 claim.
    """

    normalized_tool_id = str(output.tool_id or "").strip().lower()
    if normalized_tool_id.startswith("knowledge_"):
        return None
    if target_binding is None or not artifact_refs:
        return None
    if not any(
        (
            target_binding.asset_id,
            target_binding.domain,
            target_binding.ip,
            target_binding.url,
            target_binding.service,
        )
    ):
        return None
    artifact = next(
        (item for item in artifact_refs if item.artifact_kind is not ToolArtifactKind.RAW_STDERR),
        artifact_refs[0],
    )
    normalized_role = str(agent_role or "").strip().lower()
    normalized_worker = str(worker_kind or "").strip().lower()
    stage = (
        EvidenceStage.HOST_PENTEST
        if run_id or normalized_role in {"host_pentest", "evidence_judge"} or "host" in normalized_worker
        else EvidenceStage.WEB_ASSET
    )
    evidence_type = (
        EvidenceType.SCREENSHOT
        if artifact.artifact_kind is ToolArtifactKind.SCREENSHOT
        else EvidenceType.RAW_OUTPUT
    )
    namespace_prefix = f"{namespace}:" if namespace else ""
    return EvidenceReference(
        evidence_id=f"ev_tool_{namespace_prefix}{output_hash[:24]}",
        stage=stage,
        target_binding=target_binding,
        artifact_uri=artifact.artifact_uri,
        artifact_hash=artifact.artifact_hash,
        evidence_type=evidence_type,
        observed_at=observed_at,
        confidence=1.0,
    )


def _evidence_level(findings: Any) -> str:
    ranked = ("l5", "l4", "command_primitive", "l3", "l2", "l1", "candidate", "attempted")
    seen: set[str] = set()
    for finding in _list(findings):
        if not isinstance(finding, dict):
            continue
        for key in ("level", "evidence_level", "success_level", "stage_cap", "claim_level"):
            raw = str(finding.get(key) or "").strip().lower()
            if raw:
                seen.add(raw)
    for level in ranked:
        if level in seen or any(level in item for item in seen):
            return level
    return ""


def _valid_until(observed_at: datetime, *, tool_family: str) -> datetime | None:
    if tool_family in _DURABLE_PROOF_FAMILIES:
        return None
    ttl_seconds = {
        "web_surface_probe": 3600,
        "port_service_scan": 3600,
        "service_fingerprint": 3600,
        "technology_fingerprint": 3600,
        "runtime_context_read": 900,
        "tool_discovery": 1800,
        "tool_schema_lookup": 3600,
    }.get(tool_family, 1800)
    return observed_at + timedelta(seconds=ttl_seconds)


def _envelope_warnings(
    *,
    output: ToolOutput,
    observation: ToolObservation,
    artifact_refs: tuple[ToolArtifactReference, ...],
    target_binding: TargetBinding | None,
) -> tuple[str, ...]:
    warnings: list[str] = []
    raw_size = len(output.stdout or "") + len(output.stderr or "")
    if raw_size > 4000 and not artifact_refs:
        warnings.append("large tool output has no artifact reference; prompt will only retain compact previews")
    if target_binding is None:
        warnings.append("target binding could not be inferred; downstream claims must bind evidence before state transition")
    if observation.failure_category and not classify_failure_class(output=output, observation=observation):
        warnings.append("failure category exists without normalized failure class")
    return tuple(warnings[:6])


def _select_findings(findings: Any) -> list[dict[str, Any]]:
    rows = [dict(item) for item in _list(findings) if isinstance(item, dict)]
    priority = {
        "evidence_judgement": 0,
        "evidence_judgment": 0,
        "model_evidence_judgement": 0,
        "validation_result": 1,
        "metasploit_session": 1,
        "target_command_result": 1,
        "proof_loop_observation": 1,
        "vulnerability_hypothesis": 2,
        "service_l2_judgement": 2,
        "service": 3,
        "http_response": 3,
        "web_fingerprint": 3,
        "httpx_probe": 3,
        "tool_exec_failure_feedback": 4,
    }
    rows.sort(key=lambda item: priority.get(str(item.get("type") or ""), 10))
    return rows


def _lifecycle_key(envelope: dict[str, Any]) -> str:
    family = str(envelope.get("tool_family") or "")
    target = envelope.get("target_binding") if isinstance(envelope.get("target_binding"), dict) else {}
    if family == "runtime_context_read":
        args = envelope.get("request_arguments") if isinstance(envelope.get("request_arguments"), dict) else {}
        return f"{family}|{args.get('uri') or envelope.get('input_hash') or ''}"
    keys = [
        str(target.get("asset_id") or ""),
        str(target.get("domain") or ""),
        str(target.get("ip") or ""),
        str(target.get("url") or ""),
        str(target.get("service") or ""),
        str(target.get("port") or ""),
    ]
    joined = "|".join(item for item in keys if item)
    if not joined:
        return ""
    return f"{family}|{joined}"


def _envelope_dict(value: ToolResultEnvelope | dict[str, Any] | None) -> dict[str, Any]:
    if isinstance(value, ToolResultEnvelope):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return dict(value)
    return {}


def _parse_timestamp(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _artifact_kind(uri: str) -> ToolArtifactKind:
    lower = uri.lower()
    if "stderr" in lower:
        return ToolArtifactKind.RAW_STDERR
    if "stdout" in lower:
        return ToolArtifactKind.RAW_STDOUT
    if lower.endswith(".json"):
        return ToolArtifactKind.STRUCTURED_JSON
    if any(lower.endswith(suffix) for suffix in (".png", ".jpg", ".jpeg", ".webp")):
        return ToolArtifactKind.SCREENSHOT
    if "log" in lower:
        return ToolArtifactKind.LOG
    return ToolArtifactKind.OTHER


def _looks_like_local_path(uri: str) -> bool:
    parsed = urlparse(uri)
    return not parsed.scheme or (len(parsed.scheme) == 1 and ":" in uri[:3])


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _file_preview(path: Path, *, limit: int) -> str:
    try:
        with path.open("rb") as handle:
            data = handle.read(max(1, limit))
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace")
    if len(text) >= limit and path.stat().st_size > limit:
        return text + "\n...[preview truncated]"
    return text


def _stable_hash(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _compact_value(value: Any, *, limit: int) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 16:
                result["..."] = f"{len(value) - 16} more key(s)"
                break
            result[str(key)] = _compact_value(item, limit=max(120, limit // 2))
        return result
    if isinstance(value, (list, tuple)):
        rows = [_compact_value(item, limit=max(120, limit // 2)) for item in list(value)[:10]]
        if len(value) > 10:
            rows.append(f"...[{len(value) - 10} more item(s)]")
        return rows
    if isinstance(value, str):
        return _compact_text(value, limit=limit)
    return value




def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return []


def _as_text(value: Any) -> str:
    return str(value or "").strip()


def _first_url(values: dict[str, Any]) -> str:
    for key in ("url", "matched_at", "target"):
        value = _as_text(values.get(key))
        if value.startswith(("http://", "https://")):
            return value
    return ""


def _string_values(values: Any) -> list[str]:
    """Flatten a request-argument mapping into its string values."""

    if not isinstance(values, dict):
        return []
    out: list[str] = []
    for value in values.values():
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, (list, tuple)):
            out.extend(str(item) for item in value)
        elif isinstance(value, dict):
            out.extend(_string_values(value))
        elif value is not None:
            out.append(str(value))
    return out


_URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>|;]+")


def _url_from_command_text(
    command: Sequence[str] | list[str],
    argument_values: list[str],
) -> str:
    """First absolute target URL named by a shell command / request arguments.

    Tool adapters that shell out (kali-bash, metasploit rpc, browser probes) put
    the target inside the command string; the structured ``url`` key stays
    empty.  Ordering is command first, then request-argument values, so the URL
    the operator literally asked the tool to touch wins.
    """

    seen: set[str] = set()
    for text in list(command) + list(argument_values):
        for match in _URL_IN_TEXT.finditer(str(text or "")):
            candidate = match.group(0).rstrip(".,;:)]}")
            if candidate in seen:
                continue
            seen.add(candidate)
            try:
                parsed = urlparse(candidate)
            except ValueError:
                # The permissive command-text regex can capture an unfinished
                # bracketed IPv6 authority (for example ``http://[::1``).
                # A malformed candidate is not target evidence and must not
                # fail the entire tool-result envelope.
                continue
            if parsed.netloc and not parsed.netloc.startswith("$"):
                return candidate
    return ""


def _domain_candidate(value: str) -> str:
    text = str(value or "").strip()
    if not text or _looks_like_ip(text):
        return ""
    if "/" in text and not text.startswith(("http://", "https://")):
        text = text.split("/", 1)[0]
    return text


def _looks_like_ip(value: str) -> bool:
    parts = str(value or "").split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def _coerce_port(value: Any) -> int | None:
    if isinstance(value, int) and 1 <= value <= 65535:
        return value
    if isinstance(value, str) and value.isdigit():
        port = int(value)
        if 1 <= port <= 65535:
            return port
    return None
