from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import (
    AgentEvent,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    HostRunRecord,
    TargetBinding,
    ToolResultEnvelope,
)

from .recovery import HostRunRecoveryResponse, HostRunSnapshotCheck, build_host_run_recovery_response
from .store import ControlPlaneStore

HOST_EVIDENCE_SYNC_EVENT = "host_run.evidence_synced"


class HostEvidenceArtifactSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str
    artifact_uri: str
    artifact_hash: str = ""
    evidence_type: EvidenceType = EvidenceType.RAW_OUTPUT
    observed_at: datetime
    tool_id: str = ""
    stream: str = ""
    sequence: int = 0


class HostRunEvidenceSyncRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sync_id: str
    engagement_id: str
    run_id: str
    synced_at: datetime
    run_dir: str
    session_dir: str | None = None
    session_available: bool = False
    snapshot_ok: bool = False
    snapshot_reason: str = ""
    checkpoint_count: int = 0
    latest_checkpoint: str = ""
    latest_recap_at: str = ""
    latest_recap_headline: str = ""
    raw_artifact_count: int = 0
    support_artifact_count: int = 0
    artifact_count: int = 0
    evidence_ref_count: int = 0
    source_sha256: str = ""
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    artifacts: tuple[HostEvidenceArtifactSummary, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)


class HostRunEvidenceSyncResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    host_run: HostRunRecord
    recovery: HostRunRecoveryResponse
    sync: HostRunEvidenceSyncRecord
    event: AgentEvent


def sync_host_run_evidence(
    store: ControlPlaneStore,
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    actor: str = "operator",
    recovery: HostRunRecoveryResponse | None = None,
    target_state: dict[str, Any] | None = None,
) -> HostRunEvidenceSyncResponse:
    events = store.list_events(engagement_id)
    recovery = recovery or build_host_run_recovery_response(engagement_id, host_run, events=events)
    if target_state is None:
        try:
            stored_state = store.get_host_target_state(
                engagement_id,
                host_run.run_id,
            )
        except Exception:  # noqa: BLE001 - envelope projection remains the fallback
            stored_state = None
        target_state = dict(stored_state) if isinstance(stored_state, Mapping) else None
    sync = build_host_run_evidence_sync_record(
        engagement_id,
        host_run,
        recovery=recovery,
        events=events,
        target_state=target_state,
    )
    existing_event = find_host_run_evidence_sync_event(events, sync.sync_id)
    if existing_event is None:
        existing_event = emit_control_plane_event(store,
            engagement_id,
            event_type=HOST_EVIDENCE_SYNC_EVENT,
            actor=actor,
            run_id=host_run.run_id,
            mission_id=host_run.mission_id,
            conversation_id=host_run.conversation_id,
            graph_run_id=host_run.graph_run_id,
            payload=sync.model_dump(mode="json"),
        )
    return HostRunEvidenceSyncResponse(
        engagement_id=engagement_id,
        host_run=host_run,
        recovery=recovery,
        sync=sync,
        event=existing_event,
    )


def build_host_run_evidence_sync_record(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    recovery: HostRunRecoveryResponse | None = None,
    events: tuple[AgentEvent, ...] = (),
    target_state: Mapping[str, Any] | None = None,
) -> HostRunEvidenceSyncRecord:
    recovery = recovery or build_host_run_recovery_response(engagement_id, host_run, events=events)
    scoped_events = tuple(event for event in events if _belongs_to_run(event, host_run))
    envelopes = _tool_result_envelopes(scoped_events)
    evidence_refs = _sort_evidence_refs(
        ref for event in scoped_events for ref in event.evidence_refs
    )
    # Strix parity: every Tool-Runtime-signed observation is durable attempt
    # evidence, independent of model-authored acceptance.  The model can
    # never claim a tool ran if the tool adapter did not sign an envelope;
    # keeping those refs in the Host proof package makes tool attempts
    # auditable even when the final response omits evidence_ref_ids.
    envelope_evidence_refs = _sort_evidence_refs(
        ref for envelope in envelopes for ref in envelope.evidence_refs
    )
    envelope_artifacts = _artifact_summaries(envelopes)
    target_state_refs, target_state_artifacts = _target_state_evidence(
        host_run,
        target_state,
    )
    filesystem_artifacts = _filesystem_artifact_summaries(host_run, recovery)
    artifacts = _merge_artifact_summaries(
        envelope_artifacts,
        target_state_artifacts,
        filesystem_artifacts,
    )
    filesystem_refs = _filesystem_evidence_refs(host_run, filesystem_artifacts)
    evidence_refs = _sort_evidence_refs(
        (
            *evidence_refs,
            *envelope_evidence_refs,
            *target_state_refs,
            *filesystem_refs,
        )
    )
    snapshot_check = recovery.snapshot_check or HostRunSnapshotCheck()
    warnings: list[str] = []
    if not scoped_events:
        warnings.append("No Host Agent runtime events are available yet.")
    if not envelopes:
        warnings.append("No ToolResultEnvelope has been recorded for this Host Mission yet.")
    if filesystem_refs:
        warnings.append(
            "Host filesystem artifacts were imported as traceable evidence projections; Evidence Judge acceptance remains separate."
        )
    if not evidence_refs:
        warnings.append("No Evidence Judge-accepted reference is available; tool attempts remain unproven.")
    if not snapshot_check.ok:
        warnings.append(snapshot_check.reason or "Durable checkpoint verification is not available.")
    latest_recap = recovery.latest_recap if isinstance(recovery.latest_recap, dict) else {}
    latest_recap_at = str(latest_recap.get("created_at") or host_run.updated_at.isoformat())
    latest_recap_headline = str(latest_recap.get("latest_phase") or recovery.flow.latest_phase)
    source_payload = {
        "engagement_id": engagement_id,
        "run_id": host_run.run_id,
        "execution_backend": host_run.execution_backend,
        "checkpoint_ids": [item.checkpoint_id for item in recovery.checkpoint_summaries],
        "envelope_ids": [item.envelope_id for item in envelopes],
        "artifact_refs": [item.model_dump(mode="json") for item in artifacts],
        "evidence_refs": [item.model_dump(mode="json") for item in evidence_refs],
        "warnings": warnings,
    }
    source_sha256 = _sha256_json(source_payload)
    return HostRunEvidenceSyncRecord(
        sync_id=f"host-evidence-{host_run.run_id}-{source_sha256[:16]}",
        engagement_id=engagement_id,
        run_id=host_run.run_id,
        synced_at=datetime.now(timezone.utc),
        run_dir=str(host_run.log_artifact_uri or f"netsec://host-runs/{host_run.run_id}"),
        session_dir="netsec://events/agent-runtime",
        session_available=recovery.session_available,
        snapshot_ok=snapshot_check.ok,
        snapshot_reason=str(snapshot_check.reason or ""),
        checkpoint_count=recovery.flow.checkpoint_count,
        latest_checkpoint=recovery.flow.latest_checkpoint,
        latest_recap_at=latest_recap_at,
        latest_recap_headline=latest_recap_headline,
        raw_artifact_count=sum(1 for item in artifacts if item.evidence_type is EvidenceType.RAW_OUTPUT),
        support_artifact_count=sum(1 for item in artifacts if item.evidence_type is not EvidenceType.RAW_OUTPUT),
        artifact_count=len(artifacts),
        evidence_ref_count=len(evidence_refs),
        source_sha256=source_sha256,
        warnings=tuple(dict.fromkeys(warnings)),
        artifacts=artifacts,
        evidence_refs=evidence_refs,
    )


def collect_host_run_evidence_sync_records(events: tuple[AgentEvent, ...]) -> tuple[HostRunEvidenceSyncRecord, ...]:
    records: list[HostRunEvidenceSyncRecord] = []
    for event in events:
        if event.event_type != HOST_EVIDENCE_SYNC_EVENT:
            continue
        try:
            record = HostRunEvidenceSyncRecord.model_validate(event.payload)
        except Exception:
            continue
        records.append(record)
    return tuple(sorted(records, key=lambda record: (record.synced_at, record.run_id), reverse=True))


def find_host_run_evidence_sync_record(
    events: tuple[AgentEvent, ...],
    sync_id: str,
) -> HostRunEvidenceSyncRecord | None:
    return next((item for item in collect_host_run_evidence_sync_records(events) if item.sync_id == sync_id), None)


def _is_checkpoint_projection(ref: EvidenceReference) -> bool:
    uri = str(ref.artifact_uri or "").lower()
    return uri.startswith("langgraph://checkpoint") or (ref.evidence_type is EvidenceType.SESSION and "checkpoint" in uri)


def collect_host_evidence_refs(events: tuple[AgentEvent, ...]) -> tuple[EvidenceReference, ...]:
    refs: list[EvidenceReference] = []
    for event in events:
        refs.extend(
            ref
            for ref in event.evidence_refs
            if ref.stage is EvidenceStage.HOST_PENTEST and not _is_checkpoint_projection(ref)
        )
    for record in collect_host_run_evidence_sync_records(events):
        refs.extend(
            ref
            for ref in record.evidence_refs
            if ref.stage is EvidenceStage.HOST_PENTEST and not _is_checkpoint_projection(ref)
        )
    # Tool-result envelopes are durable attempt evidence even before a terminal
    # Host evidence sync has been written. Reading only ``event.evidence_refs``
    # made a judge cite a signed envelope reference and then see ``record_missing``
    # because the nested envelope evidence had not yet been projected onto the
    # event itself.
    for envelope in _tool_result_envelopes(events):
        refs.extend(
            ref
            for ref in envelope.evidence_refs
            if ref.stage is EvidenceStage.HOST_PENTEST and not _is_checkpoint_projection(ref)
        )
    return _sort_evidence_refs(refs)


def merge_evidence_refs(*groups: Iterable[EvidenceReference]) -> tuple[EvidenceReference, ...]:
    return _sort_evidence_refs(ref for group in groups for ref in group)


def collect_evidence_refs(
    *,
    assessment_refs: Iterable[EvidenceReference] = (),
    host_events: tuple[AgentEvent, ...] = (),
) -> tuple[EvidenceReference, ...]:
    return merge_evidence_refs(assessment_refs, collect_host_evidence_refs(host_events))


def find_host_run_evidence_sync_event(events: tuple[AgentEvent, ...], sync_id: str) -> AgentEvent | None:
    return next(
        (
            event
            for event in reversed(events)
            if event.event_type == HOST_EVIDENCE_SYNC_EVENT and str(event.payload.get("sync_id") or "") == sync_id
        ),
        None,
    )


def _belongs_to_run(event: AgentEvent, host_run: HostRunRecord) -> bool:
    return bool(
        event.run_id == host_run.run_id
        or (host_run.mission_id and event.mission_id == host_run.mission_id)
        or (host_run.conversation_id and event.conversation_id == host_run.conversation_id)
        or (host_run.graph_run_id and event.graph_run_id == host_run.graph_run_id)
    )


def _tool_result_envelopes(events: tuple[AgentEvent, ...]) -> tuple[ToolResultEnvelope, ...]:
    rows: dict[str, ToolResultEnvelope] = {}
    for event in events:
        candidates: list[Any] = []
        payload = event.payload if isinstance(event.payload, dict) else {}
        candidates.extend(payload.get("tool_result_envelopes", ()) if isinstance(payload.get("tool_result_envelopes"), list) else ())
        candidates.extend(
            result.get("envelope")
            for result in payload.get("recent_results", ())
            if isinstance(result, Mapping)
            and isinstance(result.get("envelope"), Mapping)
        )
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        candidates.extend(metadata.get("tool_result_envelopes", ()) if isinstance(metadata.get("tool_result_envelopes"), list) else ())
        for candidate in candidates:
            if not isinstance(candidate, dict):
                continue
            try:
                envelope = ToolResultEnvelope.model_validate(candidate)
            except Exception:
                continue
            rows[envelope.envelope_id] = envelope
    return tuple(rows.values())


def _target_state_evidence(
    host_run: HostRunRecord,
    target_state: Mapping[str, Any] | None,
) -> tuple[tuple[EvidenceReference, ...], tuple[HostEvidenceArtifactSummary, ...]]:
    """Project the persistent target evidence index into the Host proof package."""

    if not isinstance(target_state, Mapping):
        return (), ()
    raw_index = target_state.get("evidence_index")
    if not isinstance(raw_index, Mapping):
        return (), ()
    binding = _host_target_binding(host_run)
    refs: list[EvidenceReference] = []
    artifacts: list[HostEvidenceArtifactSummary] = []
    for raw_id, raw_record in raw_index.items():
        if not isinstance(raw_record, Mapping):
            continue
        evidence_id = str(
            raw_record.get("evidence_id") or raw_id or ""
        ).strip()
        artifact_uri = str(
            raw_record.get("artifact_uri")
            or raw_record.get("artifact_path")
            or ""
        ).strip()
        if not evidence_id or not artifact_uri:
            continue
        observed_at = _parse_datetime(raw_record.get("observed_at"))
        artifact_hash = str(
            raw_record.get("artifact_hash")
            or raw_record.get("content_hash")
            or ""
        ).strip()
        refs.append(
            EvidenceReference(
                evidence_id=evidence_id,
                stage=EvidenceStage.HOST_PENTEST,
                target_binding=binding,
                artifact_uri=artifact_uri,
                artifact_hash=artifact_hash or None,
                evidence_type=EvidenceType.RAW_OUTPUT,
                observed_at=observed_at,
                confidence=1.0,
            )
        )
        artifacts.append(
            HostEvidenceArtifactSummary(
                kind="raw_output",
                artifact_uri=artifact_uri,
                artifact_hash=artifact_hash,
                evidence_type=EvidenceType.RAW_OUTPUT,
                observed_at=observed_at,
                tool_id=str(raw_record.get("tool_id") or ""),
                stream="stdout",
            )
        )
    return _sort_evidence_refs(refs), _merge_artifact_summaries(artifacts)


def _artifact_summaries(envelopes: tuple[ToolResultEnvelope, ...]) -> tuple[HostEvidenceArtifactSummary, ...]:
    rows: dict[str, HostEvidenceArtifactSummary] = {}
    sequence = 0
    for envelope in envelopes:
        for artifact in envelope.artifact_refs:
            sequence += 1
            evidence_type = (
                EvidenceType.RAW_OUTPUT
                if artifact.artifact_kind.value in {"raw_stdout", "raw_stderr", "combined", "structured_json"}
                else EvidenceType.SESSION
            )
            rows[artifact.artifact_uri] = HostEvidenceArtifactSummary(
                kind=artifact.artifact_kind.value,
                artifact_uri=artifact.artifact_uri,
                artifact_hash=str(artifact.artifact_hash or ""),
                evidence_type=evidence_type,
                observed_at=envelope.observed_at,
                tool_id=envelope.tool_id,
                sequence=sequence,
            )
    return tuple(sorted(rows.values(), key=lambda item: (item.observed_at, item.artifact_uri), reverse=True))


def _filesystem_artifact_summaries(
    host_run: HostRunRecord,
    recovery: HostRunRecoveryResponse,
) -> tuple[HostEvidenceArtifactSummary, ...]:
    run_dir = _host_run_dir(host_run, recovery)
    if run_dir is None:
        return ()
    rows: dict[str, HostEvidenceArtifactSummary] = {}
    index_path = run_dir / "artifact-index.jsonl"
    for record in _jsonl_records(index_path):
        artifact_path = str(record.get("path") or record.get("latest_path") or "").strip()
        if not artifact_path:
            continue
        observed_at = _parse_datetime(record.get("timestamp"))
        stream = str(record.get("stream") or "")
        tool_id = str(record.get("tool_id") or "")
        sequence = _int_value(record.get("sequence")) or 0
        kind = "raw" if stream in {"stdout", "stderr", "combined", "output"} else (stream or "artifact")
        rows[artifact_path] = HostEvidenceArtifactSummary(
            kind=kind,
            artifact_uri=artifact_path,
            artifact_hash=_file_sha256(artifact_path),
            evidence_type=EvidenceType.RAW_OUTPUT,
            observed_at=observed_at,
            tool_id=tool_id,
            stream=stream,
            sequence=sequence,
        )
    report_path = run_dir / "report.json"
    if report_path.exists():
        rows[str(report_path)] = HostEvidenceArtifactSummary(
            kind="report_json",
            artifact_uri=str(report_path),
            artifact_hash=_file_sha256(report_path),
            evidence_type=EvidenceType.REPORT_FRAGMENT,
            observed_at=_file_mtime(report_path),
            tool_id="host_report",
            stream="report",
            sequence=max((item.sequence for item in rows.values()), default=0) + 1,
        )
    for checkpoint in recovery.checkpoint_summaries:
        if not checkpoint.checkpoint_path:
            continue
        rows.setdefault(
            checkpoint.checkpoint_path,
            HostEvidenceArtifactSummary(
                kind="checkpoint",
                artifact_uri=checkpoint.checkpoint_path,
                artifact_hash=_file_sha256(checkpoint.checkpoint_path),
                evidence_type=EvidenceType.SESSION,
                observed_at=_parse_datetime(checkpoint.created_at),
                tool_id="host_recovery",
                stream="checkpoint",
                sequence=max((item.sequence for item in rows.values()), default=0) + 1,
            ),
        )
    return tuple(sorted(rows.values(), key=lambda item: (item.observed_at, item.artifact_uri), reverse=True))


def _filesystem_evidence_refs(
    host_run: HostRunRecord,
    artifacts: tuple[HostEvidenceArtifactSummary, ...],
) -> tuple[EvidenceReference, ...]:
    target_binding = _host_target_binding(host_run)
    refs: list[EvidenceReference] = []
    for artifact in artifacts:
        if artifact.kind == "checkpoint":
            # Checkpoints are internal recovery metadata (session resume),
            # not tool-signed attack evidence. Keep them in the sync package
            # artifacts for auditability, but do not let hundreds of
            # checkpoint projections drown real tool proof in reports.
            continue
        evidence_id = _stable_evidence_id(host_run.run_id, artifact.artifact_uri, artifact.kind)
        confidence = 0.55 if artifact.evidence_type is EvidenceType.RAW_OUTPUT else 0.45
        refs.append(
            EvidenceReference(
                evidence_id=evidence_id,
                mission_id=host_run.mission_id,
                conversation_id=host_run.conversation_id,
                graph_run_id=host_run.graph_run_id,
                stage=EvidenceStage.HOST_PENTEST,
                target_binding=target_binding,
                artifact_uri=artifact.artifact_uri,
                artifact_hash=artifact.artifact_hash or None,
                evidence_type=artifact.evidence_type,
                observed_at=artifact.observed_at,
                confidence=confidence,
            )
        )
    return tuple(refs)


def _merge_artifact_summaries(
    *groups: tuple[HostEvidenceArtifactSummary, ...],
) -> tuple[HostEvidenceArtifactSummary, ...]:
    rows: dict[str, HostEvidenceArtifactSummary] = {}
    for group in groups:
        for item in group:
            existing = rows.get(item.artifact_uri)
            if existing is None or item.observed_at > existing.observed_at:
                rows[item.artifact_uri] = item
    return tuple(sorted(rows.values(), key=lambda item: (item.observed_at, item.artifact_uri), reverse=True))


def _sort_evidence_refs(refs: Iterable[EvidenceReference]) -> tuple[EvidenceReference, ...]:
    unique: dict[str, EvidenceReference] = {}
    for ref in refs:
        key = ref.evidence_id or ref.artifact_uri
        existing = unique.get(key)
        if existing is None or ref.observed_at > existing.observed_at:
            unique[key] = ref
    return tuple(sorted(unique.values(), key=lambda item: (item.observed_at, item.evidence_id), reverse=True))


def _sha256_json(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _host_run_dir(host_run: HostRunRecord, recovery: HostRunRecoveryResponse) -> Path | None:
    candidates = (host_run.log_artifact_uri, recovery.run_dir)
    for candidate in candidates:
        text = str(candidate or "").strip()
        if not text or text.startswith("netsec://"):
            continue
        path = Path(text)
        return path.parent if path.is_file() else path
    return None


def _jsonl_records(path: Path) -> tuple[dict[str, Any], ...]:
    if not path.exists():
        return ()
    rows: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            text = line.strip()
            if not text:
                continue
            value = json.loads(text)
            if isinstance(value, dict):
                rows.append(value)
    except (OSError, json.JSONDecodeError):
        return ()
    return tuple(rows)


def _host_target_binding(host_run: HostRunRecord) -> TargetBinding:
    target = host_run.handoff.target
    return TargetBinding(
        asset_id=target.asset_id or None,
        domain=target.host or None,
        ip=target.ip or None,
        url=target.url or None,
        service=target.service or None,
        port=target.port,
        run_id=host_run.run_id,
    )


def _stable_evidence_id(run_id: str, artifact_uri: str, kind: str) -> str:
    digest = hashlib.sha256(f"{run_id}\n{kind}\n{artifact_uri}".encode("utf-8", errors="replace")).hexdigest()
    return f"hostfs-{run_id}-{digest[:16]}"


def _file_sha256(path: str | Path) -> str:
    try:
        file_path = Path(path)
        if not file_path.exists() or not file_path.is_file():
            return ""
        digest = hashlib.sha256()
        with file_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return f"sha256:{digest.hexdigest()}"
    except OSError:
        return ""


def _file_mtime(path: str | Path) -> datetime:
    try:
        return datetime.fromtimestamp(Path(path).stat().st_mtime, tz=timezone.utc)
    except OSError:
        return datetime.now(timezone.utc)


def _parse_datetime(value: Any) -> datetime:
    text = str(value or "").strip()
    if text:
        try:
            if text.endswith("Z"):
                text = f"{text[:-1]}+00:00"
            parsed = datetime.fromisoformat(text)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _int_value(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None
