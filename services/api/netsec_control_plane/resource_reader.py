from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from agent.core.redaction import redact_text
from netsec_v2_contracts import (
    AgentEvent,
    ContractViolation,
    EvidenceReference,
    HostRunRecord,
    ToolResourceReadMatch,
    ToolResourceReadMode,
    ToolResourceReadRequest,
    ToolResourceReadResponse,
    ToolResultEnvelope,
)

from .store import ControlPlaneStore


MAX_RESOURCE_FILE_BYTES = 20 * 1024 * 1024
DEFAULT_ALLOWED_ROOTS = (
    "runtime",
    "artifacts",
    "knowledge",
    "skills",
    "configs",
    "docs",
)


@dataclass
class ResourceReferenceIndex:
    envelope_by_id: dict[str, ToolResultEnvelope] = field(default_factory=dict)
    event_by_id: dict[str, AgentEvent] = field(default_factory=dict)
    evidence_by_id: dict[str, EvidenceReference] = field(default_factory=dict)
    evidence_by_uri: dict[str, list[EvidenceReference]] = field(default_factory=dict)
    envelope_id_by_uri: dict[str, str] = field(default_factory=dict)
    artifact_hash_by_uri: dict[str, str] = field(default_factory=dict)
    referenced_uris: set[str] = field(default_factory=set)
    referenced_roots: set[Path] = field(default_factory=set)


def read_engagement_resource(
    store: ControlPlaneStore,
    engagement_id: str,
    request: ToolResourceReadRequest,
    *,
    workspace_root: Path | None = None,
) -> ToolResourceReadResponse:
    """Read a narrow slice of an Agent-visible resource or raw artifact.

    This is the control-plane equivalent of a mature Agent "resource_read"
    tool.  ToolResultEnvelope keeps raw stdout/stderr out of the model prompt;
    this reader gives the model a governed path to load exact lines only when
    they are needed for evidence, parser repair or failure attribution.
    """

    workspace_root = (workspace_root or Path.cwd()).resolve()
    events = store.list_events(engagement_id)
    index = build_resource_reference_index(store, engagement_id, events=events, workspace_root=workspace_root)

    virtual = _read_virtual_resource(request, index)
    if virtual is not None:
        return virtual

    path, resolved_uri, warnings = _resolve_resource_path(
        request.uri,
        index=index,
        workspace_root=workspace_root,
    )
    if path is None:
        return ToolResourceReadResponse(
            uri=request.uri,
            resolved_uri=resolved_uri,
            mode=request.mode,
            status="not_found" if not resolved_uri else "blocked",
            warnings=tuple(warnings),
        )
    if not path.exists() or not path.is_file():
        return ToolResourceReadResponse(
            uri=request.uri,
            resolved_uri=str(path),
            mode=request.mode,
            status="not_found",
            warnings=tuple([*warnings, "resource path does not exist or is not a file"]),
        )
    try:
        byte_count = path.stat().st_size
    except OSError as exc:
        return ToolResourceReadResponse(
            uri=request.uri,
            resolved_uri=str(path),
            mode=request.mode,
            status="error",
            warnings=tuple([*warnings, f"stat failed: {type(exc).__name__}: {exc}"]),
        )
    if byte_count > MAX_RESOURCE_FILE_BYTES and request.mode is not ToolResourceReadMode.GREP:
        return ToolResourceReadResponse(
            uri=request.uri,
            resolved_uri=str(path),
            mode=request.mode,
            status="blocked",
            byte_count=byte_count,
            warnings=tuple(
                [
                    *warnings,
                    (
                        f"resource is {byte_count} byte(s); use grep or a narrower exported artifact instead of "
                        f"loading files larger than {MAX_RESOURCE_FILE_BYTES} bytes"
                    ),
                ]
            ),
        )

    artifact_hash = f"sha256:{_sha256_file(path)}"
    expected_hash = (request.expected_hash or index.artifact_hash_by_uri.get(request.uri) or "").strip()
    if expected_hash and expected_hash != artifact_hash:
        return ToolResourceReadResponse(
            uri=request.uri,
            resolved_uri=str(path),
            mode=request.mode,
            status="blocked",
            artifact_hash=artifact_hash,
            byte_count=byte_count,
            warnings=tuple([*warnings, f"artifact hash mismatch: expected {expected_hash}, got {artifact_hash}"]),
        )

    try:
        if request.mode is ToolResourceReadMode.HEAD:
            response = _read_head(path, request)
        elif request.mode is ToolResourceReadMode.TAIL:
            response = _read_tail(path, request)
        elif request.mode is ToolResourceReadMode.RANGE:
            response = _read_range(path, request)
        elif request.mode is ToolResourceReadMode.GREP:
            response = _read_grep(path, request)
        elif request.mode is ToolResourceReadMode.JSONPATH:
            response = _read_jsonpath(path, request)
        elif request.mode is ToolResourceReadMode.FULL:
            response = _read_full(path, request)
        else:
            return ToolResourceReadResponse(
                uri=request.uri,
                resolved_uri=str(path),
                mode=request.mode,
                status="unsupported",
                artifact_hash=artifact_hash,
                byte_count=byte_count,
                warnings=tuple([*warnings, f"unsupported resource read mode {request.mode}"]),
            )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, re.error) as exc:
        return ToolResourceReadResponse(
            uri=request.uri,
            resolved_uri=str(path),
            mode=request.mode,
            status="error",
            artifact_hash=artifact_hash,
            byte_count=byte_count,
            warnings=tuple([*warnings, f"{type(exc).__name__}: {exc}"]),
        )

    evidence_refs = tuple(ref.evidence_id for ref in index.evidence_by_uri.get(request.uri, []) if ref.evidence_id)
    return response.model_copy(
        update={
            "uri": request.uri,
            "resolved_uri": str(path),
            "mime_type": _mime_type(path),
            "artifact_hash": artifact_hash,
            "byte_count": byte_count,
            "line_count": response.line_count or _line_count(path),
            "source_envelope_id": index.envelope_id_by_uri.get(request.uri, ""),
            "evidence_refs": evidence_refs,
            "warnings": tuple([*warnings, *response.warnings]),
        }
    )


def build_resource_reference_index(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    events: tuple[AgentEvent, ...] | None = None,
    workspace_root: Path | None = None,
) -> ResourceReferenceIndex:
    workspace_root = (workspace_root or Path.cwd()).resolve()
    events = events if events is not None else store.list_events(engagement_id)
    index = ResourceReferenceIndex()
    for event in events:
        index.event_by_id[event.event_id] = event
        _index_event_payload(event, index=index, workspace_root=workspace_root)
    try:
        assessment = store.get_web_assessment(engagement_id)
    except ContractViolation:
        assessment = None
    if assessment is not None:
        for ref in assessment.evidence_refs:
            _index_evidence_ref(ref, index=index, workspace_root=workspace_root)
        for finding in assessment.candidate_findings:
            for ref in finding.evidence_refs:
                _index_evidence_ref(ref, index=index, workspace_root=workspace_root)
        for observation in assessment.web_surface.service_observations:
            for ref in observation.evidence_refs:
                _index_evidence_ref(ref, index=index, workspace_root=workspace_root)
        for ref in assessment.web_surface.screenshots:
            _index_evidence_ref(ref, index=index, workspace_root=workspace_root)
    try:
        host_runs = store.list_host_runs(engagement_id)
    except ContractViolation:
        host_runs = ()
    for host_run in host_runs:
        _index_host_run(host_run, index=index, workspace_root=workspace_root)
    return index


def resource_read_audit_payload(
    request: ToolResourceReadRequest,
    response: ToolResourceReadResponse,
) -> dict[str, Any]:
    return {
        "schema_version": "netsec.resource_read_audit/1",
        "actor_id": request.actor_id,
        "uri": request.uri,
        "mode": request.mode.value,
        "query": request.query if request.mode in {ToolResourceReadMode.GREP, ToolResourceReadMode.JSONPATH} else "",
        "reason": request.reason,
        "status": response.status,
        "resolved_uri": response.resolved_uri,
        "artifact_hash": response.artifact_hash,
        "byte_count": response.byte_count,
        "line_count": response.line_count,
        "returned_line_start": response.returned_line_start,
        "returned_line_end": response.returned_line_end,
        "match_count": len(response.matches),
        "truncated": response.truncated,
        "source_envelope_id": response.source_envelope_id,
        "evidence_refs": list(response.evidence_refs[:12]),
        "warning_count": len(response.warnings),
        "warnings": list(response.warnings[:8]),
    }


def _index_event_payload(event: AgentEvent, *, index: ResourceReferenceIndex, workspace_root: Path) -> None:
    payload = event.payload if isinstance(event.payload, dict) else {}
    for envelope in _envelopes_from_payload(payload):
        index.envelope_by_id[envelope.envelope_id] = envelope
        for artifact in envelope.artifact_refs:
            _index_uri(
                artifact.artifact_uri,
                index=index,
                workspace_root=workspace_root,
                envelope_id=envelope.envelope_id,
                artifact_hash=artifact.artifact_hash or "",
            )
        for hint in envelope.resource_hints:
            _index_uri(hint.uri, index=index, workspace_root=workspace_root, envelope_id=envelope.envelope_id)
        for ref in envelope.evidence_refs:
            _index_evidence_ref(ref, index=index, workspace_root=workspace_root)
    for ref in event.evidence_refs:
        _index_evidence_ref(ref, index=index, workspace_root=workspace_root)
    for ref in _evidence_refs_from_payload(payload):
        _index_evidence_ref(ref, index=index, workspace_root=workspace_root)
    for key in (
        "artifact_refs",
        "agent_context_file",
        "host_stage_context_file",
        "latest_checkpoint",
        "context_file",
        "report_path",
    ):
        for uri in _strings_from_any(payload.get(key)):
            _index_uri(uri, index=index, workspace_root=workspace_root)
    task = payload.get("task")
    if isinstance(task, dict):
        for uri in _strings_from_any(task.get("evidence_refs")):
            _index_uri(uri, index=index, workspace_root=workspace_root)
        metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
        for key in ("agent_context_file", "host_stage_context_file", "artifact_refs"):
            for uri in _strings_from_any(metadata.get(key)):
                _index_uri(uri, index=index, workspace_root=workspace_root)


def _index_host_run(host_run: HostRunRecord, *, index: ResourceReferenceIndex, workspace_root: Path) -> None:
    for ref in host_run.handoff.evidence_refs:
        _index_evidence_ref(ref, index=index, workspace_root=workspace_root)
    for uri in _strings_from_any(host_run.log_artifact_uri):
        _index_uri(uri, index=index, workspace_root=workspace_root)
        path = _path_from_uri(uri, workspace_root=workspace_root)
        if path is not None:
            index.referenced_roots.add(path if path.is_dir() else path.parent)


def _index_evidence_ref(ref: EvidenceReference, *, index: ResourceReferenceIndex, workspace_root: Path) -> None:
    index.evidence_by_id[ref.evidence_id] = ref
    if ref.artifact_uri:
        index.evidence_by_uri.setdefault(ref.artifact_uri, []).append(ref)
        _index_uri(
            ref.artifact_uri,
            index=index,
            workspace_root=workspace_root,
            artifact_hash=ref.artifact_hash or "",
        )


def _index_uri(
    uri: str,
    *,
    index: ResourceReferenceIndex,
    workspace_root: Path,
    envelope_id: str = "",
    artifact_hash: str = "",
) -> None:
    text = str(uri or "").strip()
    if not text:
        return
    index.referenced_uris.add(text)
    if envelope_id:
        index.envelope_id_by_uri[text] = envelope_id
    if artifact_hash:
        index.artifact_hash_by_uri[text] = artifact_hash
    path = _path_from_uri(text, workspace_root=workspace_root)
    if path is not None:
        index.referenced_roots.add(path if path.is_dir() else path.parent)


def _envelopes_from_payload(payload: dict[str, Any]) -> tuple[ToolResultEnvelope, ...]:
    values: list[Any] = []
    raw = payload.get("tool_result_envelopes")
    if isinstance(raw, (list, tuple)):
        values.extend(raw)
    raw_single = payload.get("tool_result_envelope")
    if isinstance(raw_single, dict):
        values.append(raw_single)
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    raw = metadata.get("tool_result_envelopes")
    if isinstance(raw, (list, tuple)):
        values.extend(raw)
    envelopes: list[ToolResultEnvelope] = []
    for value in values:
        if not isinstance(value, dict):
            continue
        try:
            envelopes.append(ToolResultEnvelope.model_validate(value))
        except ValueError:
            continue
    return tuple(envelopes)


def _evidence_refs_from_payload(payload: dict[str, Any]) -> tuple[EvidenceReference, ...]:
    values: list[Any] = []
    for key in ("evidence_refs", "evidence", "refs"):
        raw = payload.get(key)
        if isinstance(raw, (list, tuple)):
            values.extend(raw)
    refs: list[EvidenceReference] = []
    for value in values:
        if not isinstance(value, dict):
            continue
        try:
            refs.append(EvidenceReference.model_validate(value))
        except ValueError:
            continue
    return tuple(refs)


def _read_virtual_resource(
    request: ToolResourceReadRequest,
    index: ResourceReferenceIndex,
) -> ToolResourceReadResponse | None:
    parsed = urlparse(request.uri)
    if parsed.scheme != "netsec":
        return None
    route = parsed.netloc
    path_parts = tuple(part for part in parsed.path.strip("/").split("/") if part)
    if route in {"tool-result-envelope", "tool-result-envelopes"} and path_parts:
        envelope_id = path_parts[0]
        envelope = index.envelope_by_id.get(envelope_id)
        if envelope is None:
            return ToolResourceReadResponse(
                uri=request.uri,
                mode=request.mode,
                status="not_found",
                warnings=(f"tool result envelope {envelope_id} was not found in engagement event history",),
            )
        return _virtual_json_response(request, envelope.model_dump(mode="json"), source_envelope_id=envelope_id)
    if route in {"event", "events"} and path_parts:
        event_id = path_parts[0]
        event = index.event_by_id.get(event_id)
        if event is None:
            return ToolResourceReadResponse(
                uri=request.uri,
                mode=request.mode,
                status="not_found",
                warnings=(f"event {event_id} was not found in engagement event history",),
            )
        return _virtual_json_response(request, event.model_dump(mode="json"))
    if route in {"evidence", "evidence-ref"} and path_parts:
        evidence_id = path_parts[0]
        ref = index.evidence_by_id.get(evidence_id)
        if ref is None:
            return ToolResourceReadResponse(
                uri=request.uri,
                mode=request.mode,
                status="not_found",
                warnings=(f"evidence ref {evidence_id} was not found in engagement evidence history",),
            )
        return _virtual_json_response(request, ref.model_dump(mode="json"), evidence_refs=(evidence_id,))
    return ToolResourceReadResponse(
        uri=request.uri,
        mode=request.mode,
        status="unsupported",
        warnings=(f"unsupported netsec resource uri: {request.uri}",),
    )


def _virtual_json_response(
    request: ToolResourceReadRequest,
    value: Any,
    *,
    source_envelope_id: str = "",
    evidence_refs: tuple[str, ...] = (),
) -> ToolResourceReadResponse:
    text = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, default=str)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    response = _slice_text(text, request)
    json_value = value if request.mode is ToolResourceReadMode.JSONPATH and not request.query else None
    if request.mode is ToolResourceReadMode.JSONPATH and request.query:
        json_value = _apply_jsonpath(value, request.query)
        response = _jsonpath_response(json_value, request)
    return response.model_copy(
        update={
            "uri": request.uri,
            "resolved_uri": request.uri,
            "mode": request.mode,
            "mime_type": "application/json",
            "artifact_hash": f"sha256:{digest}",
            "byte_count": len(text.encode("utf-8")),
            "line_count": len(text.splitlines()) or 1,
            "json_value": json_value,
            "source_envelope_id": source_envelope_id,
            "evidence_refs": evidence_refs,
            "cacheable": True,
        }
    )


def _resolve_resource_path(
    uri: str,
    *,
    index: ResourceReferenceIndex,
    workspace_root: Path,
) -> tuple[Path | None, str, list[str]]:
    warnings: list[str] = []
    path = _path_from_uri(uri, workspace_root=workspace_root)
    if path is None:
        return None, "", [f"unsupported resource uri scheme for local artifact read: {uri}"]
    resolved = path.resolve()
    allowed_roots = _allowed_roots(index=index, workspace_root=workspace_root)
    referenced = uri in index.referenced_uris or str(path) in index.referenced_uris or path.as_posix() in index.referenced_uris
    if not referenced and not any(_is_relative_to(resolved, root) for root in allowed_roots):
        return None, str(resolved), [
            "resource path is outside indexed engagement artifacts and configured safe roots",
        ]
    return resolved, str(resolved), warnings


def _allowed_roots(*, index: ResourceReferenceIndex, workspace_root: Path) -> tuple[Path, ...]:
    roots: list[Path] = [workspace_root]
    for name in DEFAULT_ALLOWED_ROOTS:
        roots.append((workspace_root / name).resolve())
    roots.extend(root.resolve() for root in index.referenced_roots)
    deduped: dict[str, Path] = {}
    for root in roots:
        text = str(root)
        if text not in deduped:
            deduped[text] = root
    return tuple(deduped.values())


def _path_from_uri(uri: str, *, workspace_root: Path) -> Path | None:
    text = str(uri or "").strip()
    if not text:
        return None
    parsed = urlparse(text)
    if parsed.scheme == "file":
        return Path(unquote(parsed.path))
    if parsed.scheme and not (len(parsed.scheme) == 1 and ":" in text[:3]):
        return None
    candidate = Path(text)
    if not candidate.is_absolute():
        candidate = workspace_root / candidate
    return candidate


def _read_head(path: Path, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    lines: list[str] = []
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total += 1
            if len(lines) < request.line_count:
                lines.append(line.rstrip("\n"))
    text, truncated = _clip_text("\n".join(lines), max_chars=request.max_chars)
    return ToolResourceReadResponse(
        uri=str(path),
        resolved_uri=str(path),
        mode=request.mode,
        line_count=total,
        returned_line_start=1 if lines else None,
        returned_line_end=len(lines) if lines else None,
        text=redact_text(text),
        truncated=truncated or total > len(lines),
    )


def _read_tail(path: Path, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    rows: deque[tuple[int, str]] = deque(maxlen=request.line_count)
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total += 1
            rows.append((total, line.rstrip("\n")))
    lines = list(rows)
    text, truncated = _clip_text("\n".join(line for _, line in lines), max_chars=request.max_chars)
    return ToolResourceReadResponse(
        uri=str(path),
        resolved_uri=str(path),
        mode=request.mode,
        line_count=total,
        returned_line_start=lines[0][0] if lines else None,
        returned_line_end=lines[-1][0] if lines else None,
        text=redact_text(text),
        truncated=truncated or total > len(lines),
    )


def _read_range(path: Path, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    start = request.start_line or 1
    end = start + request.line_count - 1
    rows: list[tuple[int, str]] = []
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total += 1
            if start <= total <= end:
                rows.append((total, line.rstrip("\n")))
            if total > end:
                break
        for _ in handle:
            total += 1
    text, truncated = _clip_text("\n".join(line for _, line in rows), max_chars=request.max_chars)
    return ToolResourceReadResponse(
        uri=str(path),
        resolved_uri=str(path),
        mode=request.mode,
        line_count=total,
        returned_line_start=rows[0][0] if rows else None,
        returned_line_end=rows[-1][0] if rows else None,
        text=redact_text(text),
        truncated=truncated or bool(rows and rows[-1][0] < total),
    )


def _read_full(path: Path, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    raw = path.read_text(encoding="utf-8", errors="replace")
    text, truncated = _clip_text(raw, max_chars=request.max_chars)
    return ToolResourceReadResponse(
        uri=str(path),
        resolved_uri=str(path),
        mode=request.mode,
        line_count=len(raw.splitlines()) or 1,
        returned_line_start=1 if raw else None,
        returned_line_end=len(raw.splitlines()) or (1 if raw else None),
        text=redact_text(text),
        truncated=truncated,
    )


def _read_grep(path: Path, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    query = request.query.strip()
    if not query:
        return ToolResourceReadResponse(
            uri=str(path),
            resolved_uri=str(path),
            mode=request.mode,
            status="unsupported",
            warnings=("grep mode requires query",),
        )
    flags = 0 if request.case_sensitive else re.IGNORECASE
    pattern_text = query[6:] if query.startswith("regex:") else re.escape(query)
    pattern = re.compile(pattern_text, flags)
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    matches: list[ToolResourceReadMatch] = []
    for index, line in enumerate(lines):
        if not pattern.search(line):
            continue
        before = tuple(redact_text(item) for item in lines[max(0, index - request.context_lines) : index])
        after = tuple(
            redact_text(item)
            for item in lines[index + 1 : min(len(lines), index + 1 + request.context_lines)]
        )
        matches.append(
            ToolResourceReadMatch(
                line_number=index + 1,
                text=redact_text(line),
                before=before,
                after=after,
            )
        )
        if len(matches) >= request.max_matches:
            break
    rendered = "\n".join(f"{match.line_number}: {match.text}" for match in matches)
    text, truncated = _clip_text(rendered, max_chars=request.max_chars)
    return ToolResourceReadResponse(
        uri=str(path),
        resolved_uri=str(path),
        mode=request.mode,
        line_count=len(lines),
        text=text,
        matches=tuple(matches),
        truncated=truncated or len(matches) >= request.max_matches,
        warnings=(f"grep matched {len(matches)} line(s); use range/head/tail for surrounding detail" if matches else "grep matched no lines",),
    )


def _read_jsonpath(path: Path, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    value = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    selected = _apply_jsonpath(value, request.query or "$")
    return _jsonpath_response(selected, request).model_copy(
        update={
            "uri": str(path),
            "resolved_uri": str(path),
            "line_count": _line_count(path),
        }
    )


def _jsonpath_response(value: Any, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    rendered = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, default=str)
    text, truncated = _clip_text(rendered, max_chars=request.max_chars)
    return ToolResourceReadResponse(
        uri=request.uri,
        resolved_uri=request.uri,
        mode=ToolResourceReadMode.JSONPATH,
        mime_type="application/json",
        text=redact_text(text),
        json_value=redact_json(value),
        truncated=truncated,
        warnings=() if request.query else ("jsonpath query empty; returned whole JSON value within max_chars",),
    )


def _slice_text(text: str, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    tmp_lines = text.splitlines()
    if request.mode is ToolResourceReadMode.TAIL:
        selected = tmp_lines[-request.line_count :]
        start = len(tmp_lines) - len(selected) + 1 if selected else None
    elif request.mode is ToolResourceReadMode.RANGE:
        start_index = max((request.start_line or 1) - 1, 0)
        selected = tmp_lines[start_index : start_index + request.line_count]
        start = start_index + 1 if selected else None
    elif request.mode is ToolResourceReadMode.FULL:
        selected = tmp_lines
        start = 1 if selected else None
    elif request.mode is ToolResourceReadMode.GREP:
        pseudo = ToolResourceReadRequest(
            uri=request.uri,
            mode=ToolResourceReadMode.GREP,
            query=request.query,
            max_chars=request.max_chars,
            line_count=request.line_count,
            context_lines=request.context_lines,
            max_matches=request.max_matches,
            case_sensitive=request.case_sensitive,
        )
        return _grep_text(text, pseudo)
    else:
        selected = tmp_lines[: request.line_count]
        start = 1 if selected else None
    rendered, truncated = _clip_text("\n".join(selected), max_chars=request.max_chars)
    return ToolResourceReadResponse(
        uri=request.uri,
        resolved_uri=request.uri,
        mode=request.mode,
        line_count=len(tmp_lines),
        returned_line_start=start,
        returned_line_end=(start + len(selected) - 1) if start is not None else None,
        text=redact_text(rendered),
        truncated=truncated or len(selected) < len(tmp_lines),
    )


def _grep_text(text: str, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    query = request.query.strip()
    if not query:
        return ToolResourceReadResponse(uri=request.uri, mode=request.mode, status="unsupported", warnings=("grep mode requires query",))
    flags = 0 if request.case_sensitive else re.IGNORECASE
    pattern = re.compile(query[6:] if query.startswith("regex:") else re.escape(query), flags)
    lines = text.splitlines()
    matches: list[ToolResourceReadMatch] = []
    for index, line in enumerate(lines):
        if not pattern.search(line):
            continue
        matches.append(
            ToolResourceReadMatch(
                line_number=index + 1,
                text=redact_text(line),
                before=tuple(redact_text(item) for item in lines[max(0, index - request.context_lines) : index]),
                after=tuple(
                    redact_text(item)
                    for item in lines[index + 1 : min(len(lines), index + 1 + request.context_lines)]
                ),
            )
        )
        if len(matches) >= request.max_matches:
            break
    rendered, truncated = _clip_text("\n".join(f"{match.line_number}: {match.text}" for match in matches), max_chars=request.max_chars)
    return ToolResourceReadResponse(
        uri=request.uri,
        resolved_uri=request.uri,
        mode=request.mode,
        line_count=len(lines),
        text=rendered,
        matches=tuple(matches),
        truncated=truncated or len(matches) >= request.max_matches,
        warnings=(f"grep matched {len(matches)} line(s)" if matches else "grep matched no lines",),
    )


def _apply_jsonpath(value: Any, query: str) -> Any:
    text = query.strip() or "$"
    if text in {"$", "."}:
        return value
    if text.startswith("$"):
        text = text[1:]
    if text.startswith("."):
        text = text[1:]
    tokens = _jsonpath_tokens(text)
    current: list[Any] = [value]
    for token in tokens:
        next_values: list[Any] = []
        for item in current:
            next_values.extend(_jsonpath_step(item, token))
        current = next_values
    if len(current) == 1:
        return current[0]
    return current


def _jsonpath_tokens(text: str) -> list[str]:
    tokens: list[str] = []
    current = ""
    bracket_depth = 0
    for char in text:
        if char == "." and bracket_depth == 0:
            if current:
                tokens.append(current)
                current = ""
            continue
        if char == "[":
            bracket_depth += 1
        elif char == "]" and bracket_depth:
            bracket_depth -= 1
        current += char
    if current:
        tokens.append(current)
    return tokens


def _jsonpath_step(value: Any, token: str) -> list[Any]:
    if token == "*":
        if isinstance(value, dict):
            return list(value.values())
        if isinstance(value, list):
            return list(value)
        return []
    name = token
    selectors: list[str] = []
    while "[" in name and name.endswith("]"):
        prefix, selector = name.rsplit("[", 1)
        name = prefix
        selectors.insert(0, selector[:-1].strip("'\""))
    current: list[Any] = [value]
    if name:
        current = [item[name] for item in current if isinstance(item, dict) and name in item]
    for selector in selectors:
        next_values: list[Any] = []
        for item in current:
            if selector == "*":
                if isinstance(item, dict):
                    next_values.extend(item.values())
                elif isinstance(item, list):
                    next_values.extend(item)
                continue
            if isinstance(item, list):
                try:
                    next_values.append(item[int(selector)])
                except (ValueError, IndexError):
                    continue
            elif isinstance(item, dict) and selector in item:
                next_values.append(item[selector])
        current = next_values
    return current


def redact_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): redact_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_json(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_json(item) for item in value)
    if isinstance(value, str):
        return redact_text(value)
    return value


def _line_count(path: Path) -> int:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _clip_text(text: str, *, max_chars: int) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    return text[:max_chars] + "\n...[resource slice truncated]", True


def _mime_type(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".json" or suffix == ".jsonl":
        return "application/json"
    if suffix in {".png", ".jpg", ".jpeg", ".webp", ".gif"}:
        return f"image/{suffix.lstrip('.')}"
    if suffix in {".md", ".txt", ".log", ".out", ".err"}:
        return "text/plain"
    return "application/octet-stream" if _looks_binary(path) else "text/plain"


def _looks_binary(path: Path) -> bool:
    try:
        sample = path.read_bytes()[:2048]
    except OSError:
        return False
    return b"\x00" in sample


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _strings_from_any(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, (list, tuple, set)):
        return tuple(str(item).strip() for item in value if str(item).strip())
    if value is None:
        return ()
    return (str(value).strip(),) if str(value).strip() else ()
