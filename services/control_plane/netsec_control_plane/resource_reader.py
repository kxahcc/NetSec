from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlparse

from jsonpath_ng.ext import parse as parse_jsonpath

from agent.core.redaction import redact_secrets, redact_text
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
    supported_uri_hint,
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
_RESOURCE_SLICE_TRUNCATION_MARKER = "\n...[resource slice truncated]"
_GREP_MATCH_TEXT_LIMIT = 4_000 - len(_RESOURCE_SLICE_TRUNCATION_MARKER)
_GREP_CONTEXT_TEXT_LIMIT = 2_000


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
    skill_registry: Any | None = None,
    virtual_resource_loader: Callable[[str], Any | None] | None = None,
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
    requested_uri = request.uri
    raw_uri = str(requested_uri or "").strip()
    if raw_uri and not urlparse(raw_uri).scheme:
        if raw_uri in index.evidence_by_id:
            request = request.model_copy(
                update={"uri": f"netsec://evidence/{quote(raw_uri, safe=':')}"}
            )
        elif raw_uri in index.envelope_by_id:
            request = request.model_copy(
                update={"uri": f"netsec://tool-result-envelope/{quote(raw_uri, safe=':')}"}
            )

    skill_resource = _resolve_skill_resource(request, skill_registry)
    if skill_resource is not None:
        path, resolved_uri, warnings, error_response = skill_resource
        if error_response is not None:
            return error_response
    else:
        virtual = _read_virtual_resource(
            request,
            index,
            store=store,
            engagement_id=engagement_id,
            events=events,
            workspace_root=workspace_root,
            virtual_resource_loader=virtual_resource_loader,
        )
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


def _resolve_skill_resource(
    request: ToolResourceReadRequest,
    skill_registry: Any | None,
) -> tuple[Path | None, str, list[str], ToolResourceReadResponse | None] | None:
    parsed = urlparse(request.uri)
    if parsed.scheme != "netsec" or parsed.netloc != "skills":
        return None
    path_parts = tuple(unquote(part) for part in parsed.path.strip("/").split("/") if part)
    if not path_parts or skill_registry is None:
        response = ToolResourceReadResponse(
            uri=request.uri,
            mode=request.mode,
            status="not_found",
            warnings=("Skill resource URI requires an enabled Skill name and registered package.",),
        )
        return None, request.uri, [], response
    skill_name = path_parts[0]
    resource_path = "/".join(path_parts[1:]) or "SKILL.md"
    try:
        path = skill_registry.resolve_resource(skill_name, resource_path, allow_disabled=False)
    except FileNotFoundError as exc:
        response = ToolResourceReadResponse(
            uri=request.uri,
            mode=request.mode,
            status="not_found",
            warnings=(str(exc),),
        )
        return None, request.uri, [], response
    except (OSError, ValueError) as exc:
        response = ToolResourceReadResponse(
            uri=request.uri,
            mode=request.mode,
            status="blocked",
            warnings=(str(exc),),
        )
        return None, request.uri, [], response
    return path, request.uri, [], None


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
        target_state = _safe_store_call(
            lambda: store.get_host_target_state(
                engagement_id,
                host_run.run_id,
            ),
            None,
        )
        if isinstance(target_state, Mapping):
            _index_host_target_state(
                target_state,
                index=index,
                workspace_root=workspace_root,
            )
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
    # Persistent Host target sessions keep their canonical evidence index in
    # the checkpoint state.  Those records are target evidence even when the
    # parent event only carries the evidence-id list, and without this branch
    # the model could see an ID in its workboard but netsec://evidence/<id>
    # returned 404.
    state_payload = payload.get("state") if isinstance(payload.get("state"), dict) else {}
    evidence_index = (
        state_payload.get("evidence_index")
        if isinstance(state_payload.get("evidence_index"), dict)
        else {}
    )
    for evidence_id, raw_record in evidence_index.items():
        if not isinstance(raw_record, dict):
            continue
        ref = _evidence_ref_from_host_target_record(
            event,
            evidence_id=str(evidence_id),
            record=raw_record,
            state=state_payload,
        )
        if ref is not None:
            _index_evidence_ref(ref, index=index, workspace_root=workspace_root)
    for key in (
        "artifact_refs",
        "agent_context_file",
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
        for key in ("agent_context_file", "artifact_refs"):
            for uri in _strings_from_any(metadata.get(key)):
                _index_uri(uri, index=index, workspace_root=workspace_root)


def _evidence_ref_from_host_target_record(
    event: AgentEvent | None,
    *,
    evidence_id: str,
    record: Mapping[str, Any],
    state: Mapping[str, Any],
) -> EvidenceReference | None:
    artifact_uri = str(record.get("artifact_uri") or "").strip()
    if not evidence_id or not artifact_uri:
        return None
    target_binding = (
        dict(record.get("target_binding"))
        if isinstance(record.get("target_binding"), Mapping)
        else {}
    )
    if not target_binding:
        target_binding = {
            "url": str(record.get("url") or state.get("target") or "") or None,
            "asset_id": str(state.get("target_state", {}).get("asset_id") or "") or None
            if isinstance(state.get("target_state"), Mapping)
            else None,
            "run_id": str(state.get("host_run_id") or event.run_id or "") or None,
        }
        target_binding = {
            key: value for key, value in target_binding.items() if value
        }
    try:
        return EvidenceReference.model_validate(
            {
                "schema_version": "v2.contracts/1",
                "information_source": "observation",
                "evidence_id": evidence_id,
                "mission_id": (
                    event.mission_id if event is not None else None
                )
                or state.get("mission_id"),
                "conversation_id": event.conversation_id if event is not None else None,
                "graph_run_id": event.graph_run_id if event is not None else None,
                "stage": record.get("stage") or "host_pentest",
                "target_binding": target_binding,
                "artifact_uri": artifact_uri,
                "artifact_hash": record.get("artifact_hash"),
                "evidence_type": record.get("evidence_type") or "raw_output",
                "observed_at": record.get("observed_at")
                or (event.created_at if event is not None else datetime.now(timezone.utc)),
                "confidence": record.get("confidence", 1.0),
            }
        )
    except ValueError:
        return None


def _index_host_target_state(
    state: Mapping[str, Any],
    *,
    index: ResourceReferenceIndex,
    workspace_root: Path,
) -> None:
    evidence_index = (
        state.get("evidence_index")
        if isinstance(state.get("evidence_index"), Mapping)
        else {}
    )
    for evidence_id, raw_record in evidence_index.items():
        if not isinstance(raw_record, Mapping):
            continue
        ref = _evidence_ref_from_host_target_record(
            None,
            evidence_id=str(evidence_id),
            record=raw_record,
            state=state,
        )
        if ref is not None:
            _index_evidence_ref(
                ref,
                index=index,
                workspace_root=workspace_root,
            )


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
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
    workspace_root: Path,
    virtual_resource_loader: Callable[[str], Any | None] | None = None,
) -> ToolResourceReadResponse | None:
    parsed = urlparse(request.uri)
    if parsed.scheme != "netsec":
        return None
    route = parsed.netloc
    if route in {"artifacts", "artifact"}:
        # ``_path_from_uri`` already maps this scheme into the governed
        # workspace.  Falling through to the unsupported-route response made
        # the prompt-advertised netsec://artifacts/<path> form unusable.
        return None
    path_parts = tuple(part for part in parsed.path.strip("/").split("/") if part)
    if route in {"current-context", "current-session", "agent-context"}:
        payload = _current_context_resource_payload(
            store,
            engagement_id,
            events=events,
            index=index,
            session_only=route == "current-session",
        )
        return _virtual_json_response(request, payload)
    if route in {"tool-result-envelope", "tool-result-envelopes"} and path_parts:
        envelope_id = path_parts[0]
        envelope = index.envelope_by_id.get(envelope_id)
        if envelope is None and envelope_id.startswith("toolenv_"):
            # Some model projections shorten an evidence-backed tool result to
            # ``toolenv_<digest>`` even though the authoritative evidence id is
            # ``ev_tool_<digest>``. Resolve that exact alias rather than forcing a
            # dead-end retry after the raw fact tail has been compacted.
            alias = index.evidence_by_id.get(f"ev_tool_{envelope_id[8:]}")
            alias_path = (
                _path_from_uri(alias.artifact_uri, workspace_root=workspace_root)
                if alias is not None
                else None
            )
            if alias is not None and alias_path is not None and alias_path.is_file():
                raw_text = alias_path.read_text(encoding="utf-8", errors="replace")
                root_jsonpath = (
                    request.mode is ToolResourceReadMode.JSONPATH
                    and request.query.strip() in {"", "$", "$."}
                )
                if root_jsonpath:
                    try:
                        response = _jsonpath_response(json.loads(raw_text), request)
                    except (TypeError, ValueError):
                        response = _slice_text(raw_text, request)
                else:
                    response = _slice_text(raw_text, request)
                return response.model_copy(
                    update={
                        "uri": request.uri,
                        "resolved_uri": alias.artifact_uri,
                        "mime_type": "text/plain",
                        "artifact_hash": alias.artifact_hash or "",
                        "byte_count": len(raw_text.encode("utf-8")),
                        "line_count": len(raw_text.splitlines()) or 1,
                        "source_envelope_id": envelope_id,
                        "evidence_refs": (alias.evidence_id,),
                        "cacheable": True,
                    }
                )
        if envelope is None:
            return ToolResourceReadResponse(
                uri=request.uri,
                mode=request.mode,
                status="not_found",
                warnings=(f"tool result envelope {envelope_id} was not found in engagement event history",),
            )
        artifact = next(
            (
                item
                for item in envelope.artifact_refs
                if item.artifact_kind == "raw_stdout" or item.artifact_uri.endswith(".stdout.txt")
            ),
            None,
        )
        artifact_path = (
            _path_from_uri(artifact.artifact_uri, workspace_root=workspace_root)
            if artifact is not None
            else None
        )
        root_jsonpath = (
            request.mode is ToolResourceReadMode.JSONPATH
            and request.query.strip() in {"", "$", "$."}
        )
        if (
            artifact is not None
            and artifact_path is not None
            and artifact_path.is_file()
            and (request.mode is not ToolResourceReadMode.JSONPATH or root_jsonpath)
        ):
            raw_text = artifact_path.read_text(encoding="utf-8", errors="replace")
            if root_jsonpath:
                try:
                    response = _jsonpath_response(json.loads(raw_text), request)
                except (TypeError, ValueError):
                    response = _slice_text(raw_text, request)
            else:
                response = _slice_text(raw_text, request)
            return response.model_copy(
                update={
                    "uri": request.uri,
                    "resolved_uri": artifact.artifact_uri,
                    "mime_type": artifact.mime_type or "text/plain",
                    "artifact_hash": artifact.artifact_hash,
                    "byte_count": artifact.byte_count or len(raw_text.encode("utf-8")),
                    "line_count": len(raw_text.splitlines()) or 1,
                    "source_envelope_id": envelope_id,
                    "cacheable": True,
                }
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
    if route in {"event", "events"} and not path_parts:
        # The bare route answers with the ids that exist, the way the asset list does.
        # Measured on the second acceptance run: the model asked for ``netsec://event``
        # (no id) and spent a turn on "unsupported netsec resource uri" plus the route
        # table -- a wrong guess that could have taught the address space instead.
        recent = list(index.event_by_id.keys())[-50:]
        return _virtual_json_response(
            request,
            {
                "event_count": len(index.event_by_id),
                "recent_event_ids": recent,
                "hint": "netsec://event/<event_id> reads one recorded event",
            },
        )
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
        artifact_path = _path_from_uri(
            ref.artifact_uri,
            workspace_root=workspace_root,
        )
        if artifact_path is not None and artifact_path.is_file():
            raw_text = artifact_path.read_text(encoding="utf-8", errors="replace")
            root_jsonpath = (
                request.mode is ToolResourceReadMode.JSONPATH
                and request.query.strip() in {"", "$", "$."}
            )
            if root_jsonpath:
                try:
                    response = _jsonpath_response(json.loads(raw_text), request)
                except (TypeError, ValueError):
                    response = _slice_text(raw_text, request)
            else:
                response = _slice_text(raw_text, request)
            return response.model_copy(
                update={
                    "uri": request.uri,
                    "resolved_uri": ref.artifact_uri,
                    "mime_type": _mime_type(artifact_path),
                    "artifact_hash": ref.artifact_hash or "",
                    "byte_count": len(raw_text.encode("utf-8")),
                    "line_count": len(raw_text.splitlines()) or 1,
                    "source_envelope_id": index.envelope_id_by_uri.get(
                        ref.artifact_uri,
                        "",
                    ),
                    "evidence_refs": (evidence_id,),
                }
            )
        return _virtual_json_response(
            request,
            {
                **ref.model_dump(mode="json"),
                "warning": (
                    "The evidence record exists, but its referenced artifact "
                    "is not available in this workspace."
                ),
            },
            evidence_refs=(evidence_id,),
        )
    if route in {"artifacts", "artifact"}:
        # Fall through to the governed local artifact reader so
        # netsec://artifacts/<relative-path> resolves like a plain artifact
        # path under the workspace artifacts root.
        return None
    if route in {"assets", "asset"}:
        assets = _safe_store_call(lambda: store.list_assets(engagement_id), ())
        if path_parts:
            asset_id = path_parts[0]
            matched = next(
                (asset for asset in assets if str(getattr(asset, "asset_id", "") or "") == asset_id),
                None,
            )
            if matched is None:
                return ToolResourceReadResponse(
                    uri=request.uri,
                    mode=request.mode,
                    status="not_found",
                    warnings=(f"asset {asset_id} was not found in engagement assets",),
                )
            return _virtual_json_response(request, _asset_context_row(matched))
        return _virtual_json_response(
            request,
            {
                "asset_count": len(assets),
                "assets": [_asset_context_row(asset) for asset in assets],
            },
        )
    if route == "context" and path_parts:
        payload = _context_task_payload(events, path_parts[0])
        if payload is None:
            return ToolResourceReadResponse(
                uri=request.uri,
                mode=request.mode,
                status="not_found",
                warnings=(f"runtime task {path_parts[0]} was not found in engagement event history",),
            )
        return _virtual_json_response(request, payload)
    if route == "context" and not path_parts:
        # Same teaching for the task-context route: the ids, not just a refusal.
        task_ids: list[str] = []
        for event in events:
            event_payload = event.payload if isinstance(event.payload, dict) else {}
            candidate = event_payload.get("task") if isinstance(event_payload.get("task"), dict) else {}
            task_id = str(
                candidate.get("task_id") or event_payload.get("task_id") or ""
            ).strip()
            if task_id and task_id not in task_ids:
                task_ids.append(task_id)
        return _virtual_json_response(
            request,
            {
                "task_count": len(task_ids),
                "task_ids": task_ids[-50:],
                "hint": "netsec://context/<task_id> reads one runtime task's context",
            },
        )
    if virtual_resource_loader is not None:
        payload = virtual_resource_loader(request.uri)
        if payload is not None:
            return _virtual_json_response(request, payload)
    return ToolResourceReadResponse(
        uri=request.uri,
        mode=request.mode,
        status="unsupported",
        # a wrong URI has to teach the address space.  Guessing cost turns
        # (r11/r21 asked for netsec://context, netsec://evidence, netsec://artifacts/
        # with no path) and the old answer was only "unsupported".
        warnings=(f"unsupported netsec resource uri: {request.uri}", *supported_uri_hint()),
    )


def _context_task_payload(
    events: tuple[AgentEvent, ...],
    task_id: str,
) -> dict[str, Any] | None:
    """Build a compact runtime-task context view for ``netsec://context/<task>``."""

    normalized = task_id.strip()
    payload: dict[str, Any] | None = None
    for event in events:
        if event.event_type not in {"agent_runtime.task_created", "agent_runtime.task_updated"}:
            continue
        event_payload = event.payload if isinstance(event.payload, dict) else {}
        task_payload = event_payload.get("task")
        update = event_payload.get("update")
        candidate: dict[str, Any] | None = None
        if isinstance(task_payload, dict) and str(task_payload.get("task_id") or "") == normalized:
            candidate = dict(task_payload)
        elif isinstance(update, dict) and str(event_payload.get("task_id") or "") == normalized:
            candidate = dict(update)
        if candidate is None:
            continue
        candidate = redact_secrets(candidate)
        if payload is None:
            payload = candidate
        else:
            payload.update({key: value for key, value in candidate.items() if value not in (None, "", [])})
    if payload is None:
        return None
    return {
        "schema_version": "netsec.runtime_task_context/1",
        "task_id": normalized,
        "task": payload,
        "usage_hint": (
            "This is the compact task view from engagement events. Use resource_read "
            "with netsec://tool-result-envelope/<id> or netsec://artifacts/<relative-path> "
            "for exact raw evidence."
        ),
    }


def _current_context_resource_payload(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    events: tuple[AgentEvent, ...],
    index: ResourceReferenceIndex,
    session_only: bool = False,
) -> dict[str, Any]:
    engagement = store.get_engagement(engagement_id)
    assets = _safe_store_call(lambda: store.list_assets(engagement_id), ())
    assessment = _safe_store_call(lambda: store.get_web_assessment(engagement_id), None)
    host_runs = _safe_store_call(lambda: store.list_host_runs(engagement_id), ())
    runtime_tasks = _runtime_task_view(events)
    sessions = _runtime_session_view(runtime_tasks, events)
    payload: dict[str, Any] = {
        "schema_version": "netsec.current_context_resource/1",
        "engagement_id": engagement_id,
        "resource_kind": "current_session" if session_only else "current_context",
        "scope_snapshot": _model_dump(getattr(engagement, "scope_snapshot", {})),
        "runtime": {
            "task_count": len(runtime_tasks),
            "active_task_count": sum(1 for task in runtime_tasks if task.get("status") in {"ready", "running", "waiting_user"}),
            "completed_task_count": sum(1 for task in runtime_tasks if task.get("status") == "completed"),
            "failed_task_count": sum(1 for task in runtime_tasks if task.get("status") == "failed"),
            "active_lease_count": sum(
                1
                for task in runtime_tasks
                if isinstance(task.get("lease"), dict) and task["lease"].get("status") == "active"
            ),
            "tasks": runtime_tasks[:80],
            "sessions": sessions[:40],
        },
        "recent_events": _recent_event_view(events, limit=30),
        "resource_index": {
            "tool_result_envelope_count": len(index.envelope_by_id),
            "evidence_ref_count": len(index.evidence_by_id),
            "event_count": len(index.event_by_id),
            "referenced_uri_count": len(index.referenced_uris),
        },
        "read_guidance": {
            "default": "Use jsonpath or grep against this resource for focused state reads; use netsec://event/<id>, netsec://evidence/<id>, netsec://tool-result-envelope/<id>, or netsec://artifacts/<relative-path> for exact objects.",
            "raw_output_policy": "Raw stdout/stderr stays in referenced artifacts; request narrow resource_read slices only when evidence or parser repair requires exact lines.",
        },
    }
    if session_only:
        return redact_secrets(payload)
    payload.update(
        {
            "assets": {
                "count": len(assets),
                "approved_count": sum(1 for asset in assets if str(getattr(asset, "status", "")) == "approved"),
                "candidate_count": sum(1 for asset in assets if str(getattr(asset, "status", "")) == "candidate"),
                "items": [_asset_context_row(asset) for asset in assets[:200]],
            },
            "web_assessment": _web_assessment_context(assessment),
            "host_runs": [_host_run_context_row(run) for run in host_runs[:80]],
        }
    )
    return redact_secrets(payload)


def _runtime_task_view(events: tuple[AgentEvent, ...]) -> list[dict[str, Any]]:
    tasks: dict[str, dict[str, Any]] = {}
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.task_created":
            raw_task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
            task_id = str(raw_task.get("task_id") or payload.get("task_id") or "")
            if not task_id:
                continue
            tasks[task_id] = _compact_runtime_task(raw_task, event=event)
        elif event.event_type == "agent_runtime.task_updated":
            task_id = str(payload.get("task_id") or "")
            if not task_id:
                continue
            current = tasks.setdefault(task_id, _compact_runtime_task({"task_id": task_id}, event=event))
            update = payload.get("update") if isinstance(payload.get("update"), dict) else {}
            for key in ("status", "next_action", "context_fingerprint"):
                if update.get(key) is not None:
                    current[key] = update.get(key)
            if update.get("blockers") is not None:
                current["blockers"] = list(update.get("blockers") or ())
            metadata = update.get("metadata") if isinstance(update.get("metadata"), dict) else {}
            if metadata:
                current["metadata_summary"] = _compact_mapping(metadata, max_keys=12)
            current["updated_event_id"] = event.event_id
            current["updated_at"] = event.created_at.isoformat()
        elif event.event_type == "agent_runtime.task_leased":
            task_id = str(payload.get("task_id") or "")
            if not task_id:
                continue
            current = tasks.setdefault(task_id, _compact_runtime_task({"task_id": task_id}, event=event))
            current["status"] = "running"
            lease = payload.get("lease") if isinstance(payload.get("lease"), dict) else {}
            current["lease"] = _compact_mapping(lease, max_keys=8)
            current["updated_event_id"] = event.event_id
            current["updated_at"] = event.created_at.isoformat()
        elif event.event_type == "agent_runtime.task_heartbeat":
            task_id = str(payload.get("task_id") or "")
            if not task_id:
                continue
            current = tasks.setdefault(task_id, _compact_runtime_task({"task_id": task_id}, event=event))
            lease = payload.get("lease") if isinstance(payload.get("lease"), dict) else {}
            current["lease"] = _compact_mapping(lease, max_keys=8)
            current["last_heartbeat_event_id"] = event.event_id
            current["updated_at"] = event.created_at.isoformat()
        elif event.event_type == "agent_runtime.task_released":
            task_id = str(payload.get("task_id") or "")
            if not task_id:
                continue
            current = tasks.setdefault(task_id, _compact_runtime_task({"task_id": task_id}, event=event))
            current["status"] = payload.get("status") or current.get("status") or "deferred"
            lease = payload.get("lease") if isinstance(payload.get("lease"), dict) else {}
            current["lease"] = _compact_mapping(lease, max_keys=8) if lease else current.get("lease", {})
            current["release_reason"] = payload.get("reason") or ""
            current["updated_event_id"] = event.event_id
            current["updated_at"] = event.created_at.isoformat()
    return sorted(
        tasks.values(),
        key=lambda item: (str(item.get("updated_at") or item.get("created_at") or ""), int(item.get("priority") or 0)),
        reverse=True,
    )


def _compact_runtime_task(raw_task: dict[str, Any], *, event: AgentEvent) -> dict[str, Any]:
    metadata = raw_task.get("metadata") if isinstance(raw_task.get("metadata"), dict) else {}
    lease = raw_task.get("lease") if isinstance(raw_task.get("lease"), dict) else {}
    return {
        "task_id": str(raw_task.get("task_id") or ""),
        "agent_role": str(raw_task.get("agent_role") or ""),
        "worker_kind": str(raw_task.get("worker_kind") or ""),
        "phase": str(raw_task.get("phase") or ""),
        "title": str(raw_task.get("title") or "")[:240],
        "objective": str(raw_task.get("objective") or "")[:600],
        "status": str(raw_task.get("status") or "planned"),
        "priority": raw_task.get("priority") if isinstance(raw_task.get("priority"), int) else 0,
        "target_asset_ids": list(raw_task.get("target_asset_ids") or ())[:20],
        "host_run_id": raw_task.get("host_run_id") or "",
        "session_id": raw_task.get("session_id") or "",
        "parent_task_id": raw_task.get("parent_task_id") or "",
        "branch_id": raw_task.get("branch_id") or "",
        "next_action": str(raw_task.get("next_action") or "")[:500],
        "blockers": list(raw_task.get("blockers") or ())[:12],
        "evidence_refs": list(raw_task.get("evidence_refs") or ())[:24],
        "context_fingerprint": raw_task.get("context_fingerprint") or "",
        "lease": _compact_mapping(lease, max_keys=8) if lease else {},
        "metadata_summary": _compact_mapping(metadata, max_keys=12),
        "created_event_id": event.event_id,
        "updated_event_id": event.event_id,
        "created_at": str(raw_task.get("created_at") or event.created_at.isoformat()),
        "updated_at": str(raw_task.get("updated_at") or event.created_at.isoformat()),
    }


def _runtime_session_view(tasks: list[dict[str, Any]], events: tuple[AgentEvent, ...]) -> list[dict[str, Any]]:
    sessions: dict[str, dict[str, Any]] = {}
    for task in tasks:
        session_id = str(task.get("session_id") or "")
        if not session_id:
            continue
        session = sessions.setdefault(
            session_id,
            {
                "session_id": session_id,
                "agent_roles": set(),
                "worker_kinds": set(),
                "task_ids": [],
                "active_task_count": 0,
                "terminal_task_count": 0,
                "host_run_ids": set(),
                "latest_status": "",
                "updated_at": "",
            },
        )
        session["agent_roles"].add(str(task.get("agent_role") or ""))
        session["worker_kinds"].add(str(task.get("worker_kind") or ""))
        session["task_ids"].append(str(task.get("task_id") or ""))
        if task.get("status") in {"ready", "running", "waiting_user"}:
            session["active_task_count"] += 1
        if task.get("status") in {"completed", "failed", "cancelled"}:
            session["terminal_task_count"] += 1
        if task.get("host_run_id"):
            session["host_run_ids"].add(str(task.get("host_run_id")))
        if str(task.get("updated_at") or "") >= str(session.get("updated_at") or ""):
            session["updated_at"] = str(task.get("updated_at") or "")
            session["latest_status"] = str(task.get("status") or "")
    for event in events:
        if not event.event_type.startswith("agent_runtime."):
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        for key in ("session_id", "root_session_id"):
            session_id = str(payload.get(key) or "")
            if not session_id:
                continue
            session = sessions.setdefault(
                session_id,
                {
                    "session_id": session_id,
                    "agent_roles": set(),
                    "worker_kinds": set(),
                    "task_ids": [],
                    "active_task_count": 0,
                    "terminal_task_count": 0,
                    "host_run_ids": set(),
                    "latest_status": "",
                    "updated_at": event.created_at.isoformat(),
                },
            )
            session["updated_at"] = max(str(session.get("updated_at") or ""), event.created_at.isoformat())
    rows: list[dict[str, Any]] = []
    for session in sessions.values():
        rows.append(
            {
                "session_id": session["session_id"],
                "agent_roles": sorted(item for item in session["agent_roles"] if item),
                "worker_kinds": sorted(item for item in session["worker_kinds"] if item),
                "task_ids": list(dict.fromkeys(session["task_ids"]))[:40],
                "task_count": len(set(session["task_ids"])),
                "active_task_count": int(session["active_task_count"]),
                "terminal_task_count": int(session["terminal_task_count"]),
                "host_run_ids": sorted(item for item in session["host_run_ids"] if item)[:20],
                "latest_status": str(session.get("latest_status") or ""),
                "updated_at": str(session.get("updated_at") or ""),
            }
        )
    return sorted(rows, key=lambda item: str(item.get("updated_at") or ""), reverse=True)


def _asset_context_row(asset: Any) -> dict[str, Any]:
    value = _model_dump(asset)
    return {
        "asset_id": value.get("asset_id") or "",
        "asset_type": value.get("asset_type") or "",
        "value": value.get("value") or "",
        "status": value.get("status") or "",
        "confidence": value.get("confidence") or value.get("ownership_confidence") or "",
        "sources": value.get("sources") or value.get("source_ids") or (),
        "risk_flags": value.get("risk_flags") or (),
        "tags": value.get("tags") or (),
        "last_seen_at": value.get("last_seen_at") or "",
    }


def _web_assessment_context(assessment: Any) -> dict[str, Any]:
    if assessment is None:
        return {"present": False}
    value = _model_dump(assessment)
    surface = value.get("web_surface") if isinstance(value.get("web_surface"), dict) else {}
    return {
        "present": True,
        "asset_ids": list(value.get("asset_ids") or ())[:80],
        "updated_at": value.get("updated_at") or "",
        "surface": {
            "url_count": len(surface.get("urls") or ()),
            "urls": list(surface.get("urls") or ())[:40],
            "technologies": list(surface.get("technologies") or ())[:40],
            "services": list(surface.get("services") or ())[:40],
            "service_observation_count": len(surface.get("service_observations") or ()),
            "screenshot_count": len(surface.get("screenshots") or ()),
        },
        "candidate_findings": [
            {
                "finding_id": finding.get("finding_id") or "",
                "title": finding.get("title") or "",
                "category": finding.get("category") or "",
                "confidence": finding.get("confidence") or "",
                "evidence_refs": list(finding.get("evidence_refs") or ())[:12],
            }
            for finding in list(value.get("candidate_findings") or ())[:40]
            if isinstance(finding, dict)
        ],
        "evidence_refs": list(value.get("evidence_refs") or ())[:40],
    }


def _host_run_context_row(run: Any) -> dict[str, Any]:
    value = _model_dump(run)
    handoff = value.get("handoff") if isinstance(value.get("handoff"), dict) else {}
    target = handoff.get("target") if isinstance(handoff.get("target"), dict) else {}
    return {
        "run_id": value.get("run_id") or "",
        "status": value.get("status") or "",
        "target": {
            "host": target.get("host") or "",
            "ip": target.get("ip") or "",
            "port": target.get("port") or "",
            "url": target.get("url") or "",
        },
        "checkpoint_id": value.get("checkpoint_id") or "",
        "execution_requested": value.get("execution_requested", False),
        "evidence_refs": list(value.get("evidence_refs") or ())[:40],
        "created_at": value.get("created_at") or "",
        "updated_at": value.get("updated_at") or "",
    }


def _recent_event_view(events: tuple[AgentEvent, ...], *, limit: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for event in list(events)[-limit:]:
        payload = event.payload if isinstance(event.payload, dict) else {}
        rows.append(
            {
                "event_id": event.event_id,
                "event_type": event.event_type,
                "actor": event.actor,
                "run_id": event.run_id or "",
                "created_at": event.created_at.isoformat(),
                "payload_keys": sorted(str(key) for key in payload.keys())[:30],
            }
        )
    return rows


def _compact_mapping(value: dict[str, Any], *, max_keys: int) -> dict[str, Any]:
    compact: dict[str, Any] = {}
    for key in sorted(value.keys(), key=str)[:max_keys]:
        item = value[key]
        if isinstance(item, (str, int, float, bool)) or item is None:
            compact[str(key)] = item
        elif isinstance(item, (list, tuple, set)):
            compact[str(key)] = list(item)[:12]
        elif isinstance(item, dict):
            compact[str(key)] = {str(child_key): child_value for child_key, child_value in list(item.items())[:8]}
        else:
            compact[str(key)] = str(item)
    return compact


def _model_dump(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if hasattr(value, "model_dump"):
        dumped = value.model_dump(mode="json")
        return dumped if isinstance(dumped, dict) else {}
    if hasattr(value, "__dict__"):
        return dict(value.__dict__)
    return {}


def _safe_store_call(callback: Any, default: Any) -> Any:
    try:
        return callback()
    except ContractViolation:
        return default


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
        try:
            json_value = _apply_jsonpath(value, request.query)
            response = _jsonpath_response(json_value, request)
        except ValueError as exc:
            return ToolResourceReadResponse(
                uri=request.uri,
                mode=request.mode,
                status="unsupported",
                warnings=(str(exc),),
            )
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
    # Tool adapters can report their logical workspace as ``/workspace`` even
    # when the control plane runs from another checkout path. Map only the
    # governed roots back onto this workspace; arbitrary absolute file paths
    # remain blocked.
    looks_like_absolute_workspace = path.is_absolute() or (
        len(path.parts) >= 2 and path.parts[0] in {"/", "\\"}
    )
    if (
        looks_like_absolute_workspace
        and len(path.parts) >= 2
        and path.parts[1] in {"workspace", *DEFAULT_ALLOWED_ROOTS}
    ):
        workspace_relative = (
            Path(*path.parts[2:])
            if path.parts[1] == "workspace"
            else Path(*path.parts[1:])
        )
        if workspace_relative.parts and workspace_relative.parts[0] in DEFAULT_ALLOWED_ROOTS:
            path = workspace_root / workspace_relative
    # Run-scoped workers sometimes cite the logical package path
    # ``artifacts/<name>`` while the artifact actually lives under
    # ``artifacts/runs/<run_id>/artifacts/<name>``. Resolve that exact
    # single-run form before treating the request as not_found.
    raw_uri = str(uri or "").strip()
    run_artifact_rest = ""
    if raw_uri.startswith("artifacts/"):
        run_artifact_rest = raw_uri[len("artifacts/"):]
    elif raw_uri.startswith("netsec://artifacts/"):
        run_artifact_rest = raw_uri[len("netsec://artifacts/"):]
    if not path.exists() and run_artifact_rest:
        parts = Path(run_artifact_rest).parts
        if run_artifact_rest and not any(part in {"", ".", ".."} for part in parts):
            matches = sorted((workspace_root / "artifacts" / "runs").glob(f"*/artifacts/{run_artifact_rest}"))
            if len(matches) == 1:
                path = matches[0]
    # Model-authored paths occasionally normalize an underscore in the worker
    # run id to a hyphen (``aw-host_pentest`` -> ``aw-host-pentest``).  The
    # evidence basename is a strong, engagement-indexed identity.  Resolve it
    # only when exactly one referenced artifact has that basename; never guess
    # by prefix and never cross-name an evidence file.
    if not path.exists() and "/evidence/" in raw_uri.replace("\\", "/"):
        requested_name = Path(urlparse(raw_uri).path).name
        matches = sorted(
            {
                candidate
                for candidate in index.referenced_uris
                if Path(urlparse(candidate).path).name == requested_name
            }
        )
        # The same evidence basename can be indexed under both the worker run id
        # and a presentation alias (`aw-host_pentest` vs `aw-host-pentest`).
        # Ambiguity in the *spelling* is not ambiguity in the artifact when only
        # one candidate exists on disk. Prefer the unique existing file; never
        # pick between multiple real files by path order.
        existing_candidates: list[Path] = []
        for candidate in matches:
            candidate_path = _path_from_uri(
                candidate,
                workspace_root=workspace_root,
            )
            if candidate_path is not None and candidate_path.is_file():
                existing_candidates.append(candidate_path)
        unique_existing = sorted(
            {candidate.resolve() for candidate in existing_candidates},
            key=str,
        )
        if len(unique_existing) == 1:
            path = unique_existing[0]
        elif len(matches) == 1:
            canonical = _path_from_uri(matches[0], workspace_root=workspace_root)
            if canonical is not None and canonical.is_file():
                path = canonical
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
    if parsed.scheme == "netsec" and parsed.netloc in {"artifacts", "artifact"}:
        return workspace_root / "artifacts" / Path(unquote(parsed.path.lstrip("/")))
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
    clipped_lines: list[int] = []
    for index, line in enumerate(lines):
        if not pattern.search(line):
            continue
        match_text, clipped = _clip_text(
            redact_text(line),
            max_chars=_GREP_MATCH_TEXT_LIMIT,
        )
        if clipped:
            clipped_lines.append(index + 1)
        before = tuple(
            _clip_text(redact_text(item), max_chars=_GREP_CONTEXT_TEXT_LIMIT)[0]
            for item in lines[max(0, index - request.context_lines) : index]
        )
        after = tuple(
            _clip_text(redact_text(item), max_chars=_GREP_CONTEXT_TEXT_LIMIT)[0]
            for item in lines[index + 1 : min(len(lines), index + 1 + request.context_lines)]
        )
        matches.append(
            ToolResourceReadMatch(
                line_number=index + 1,
                text=match_text,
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
        warnings=(
            *(
                (
                    f"grep matched {len(matches)} line(s); use range/head/tail for surrounding detail",
                )
                if matches
                else ("grep matched no lines",)
            ),
            *(
                (
                    "grep match text on line(s) "
                    f"{', '.join(str(item) for item in clipped_lines[:12])} "
                    "was clipped at 4000 characters; use jsonpath or a narrower query "
                    "for the remaining content",
                )
                if clipped_lines
                else ()
            ),
        ),
    )


def _read_jsonpath(path: Path, request: ToolResourceReadRequest) -> ToolResourceReadResponse:
    value = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    try:
        selected = _apply_jsonpath(value, request.query or "$")
    except ValueError as exc:
        return ToolResourceReadResponse(
            uri=str(path),
            resolved_uri=str(path),
            mode=request.mode,
            status="unsupported",
            warnings=(str(exc),),
        )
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
    clipped_lines: list[int] = []
    for index, line in enumerate(lines):
        if not pattern.search(line):
            continue
        match_text, clipped = _clip_text(
            redact_text(line),
            max_chars=_GREP_MATCH_TEXT_LIMIT,
        )
        if clipped:
            clipped_lines.append(index + 1)
        matches.append(
            ToolResourceReadMatch(
                line_number=index + 1,
                text=match_text,
                before=tuple(
                    _clip_text(
                        redact_text(item),
                        max_chars=_GREP_CONTEXT_TEXT_LIMIT,
                    )[0]
                    for item in lines[max(0, index - request.context_lines) : index]
                ),
                after=tuple(
                    _clip_text(
                        redact_text(item),
                        max_chars=_GREP_CONTEXT_TEXT_LIMIT,
                    )[0]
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
        warnings=(
            *(
                (f"grep matched {len(matches)} line(s)",)
                if matches
                else ("grep matched no lines",)
            ),
            *(
                (
                    "grep match text on line(s) "
                    f"{', '.join(str(item) for item in clipped_lines[:12])} "
                    "was clipped at 4000 characters; use jsonpath or a narrower query "
                    "for the remaining content",
                )
                if clipped_lines
                else ()
            ),
        ),
    )


def _apply_jsonpath(value: Any, query: str) -> Any:
    text = query.strip() or "$"
    try:
        matches = [match.value for match in parse_jsonpath(text).find(value)]
    except Exception as exc:  # jsonpath-ng exposes parser-specific exceptions.
        raise ValueError(f"invalid JSONPath {text!r}: {exc}") from exc
    if len(matches) == 1:
        return matches[0]
    return matches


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
    return text[:max_chars] + _RESOURCE_SLICE_TRUNCATION_MARKER, True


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
