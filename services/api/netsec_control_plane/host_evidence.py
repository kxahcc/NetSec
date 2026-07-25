from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from pydantic import BaseModel, ConfigDict, Field

from agent.storage.session import SessionStore
from netsec_v2_contracts import AgentEvent, EvidenceReference, EvidenceStage, EvidenceType, HostRunRecord, TargetBinding

from .recovery import HostRunRecoveryResponse, HostRunSnapshotCheck, build_host_run_recovery_response
from .store import ControlPlaneStore

HOST_EVIDENCE_SYNC_EVENT = "host_run.evidence_synced"


class HostEvidenceArtifactSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str
    artifact_uri: str
    artifact_hash: str = ""
    evidence_type: EvidenceType = EvidenceType.SESSION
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
) -> HostRunEvidenceSyncResponse:
    recovery = recovery or build_host_run_recovery_response(engagement_id, host_run)
    sync = build_host_run_evidence_sync_record(engagement_id, host_run, recovery=recovery)
    existing_event = find_host_run_evidence_sync_event(store.list_events(engagement_id), sync.sync_id)
    if existing_event is not None:
        return HostRunEvidenceSyncResponse(
            engagement_id=engagement_id,
            host_run=host_run,
            recovery=recovery,
            sync=sync,
            event=existing_event,
        )
    event = store.append_event(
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
        event=event,
    )


def build_host_run_evidence_sync_record(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    recovery: HostRunRecoveryResponse | None = None,
) -> HostRunEvidenceSyncRecord:
    recovery = recovery or build_host_run_recovery_response(engagement_id, host_run)
    run_dir = _resolve_run_dir(host_run, recovery)
    if run_dir is None:
        raise ValueError(f"host run {host_run.run_id} does not expose a syncable run directory")

    session = SessionStore.open_existing(run_dir, host_run.run_id)
    session_available = recovery.session_available and session.has_session_data()
    evidence_sources = _collect_evidence_sources(run_dir, session, recovery)
    artifact_summaries = _build_artifact_summaries(evidence_sources)
    evidence_refs = _build_evidence_refs(host_run, evidence_sources)
    if not evidence_refs:
        raise ValueError(f"no host evidence artifacts found for run {host_run.run_id}")

    snapshot_check = recovery.snapshot_check or HostRunSnapshotCheck()
    latest_recap = recovery.latest_recap if isinstance(recovery.latest_recap, dict) else None
    latest_recap_headline = ""
    latest_recap_at = ""
    if isinstance(latest_recap, dict):
        latest_recap_at = str(latest_recap.get("created_at") or "")
        recap_payload = latest_recap.get("recap") if isinstance(latest_recap.get("recap"), dict) else {}
        latest_recap_headline = str(recap_payload.get("headline") or latest_recap.get("headline") or "")
    warnings = _collect_sync_warnings(run_dir, session, recovery, evidence_refs)

    source_sha256 = _sha256_json(
        {
            "engagement_id": engagement_id,
            "run_id": host_run.run_id,
            "run_dir": str(run_dir),
            "session_available": session_available,
            "snapshot_ok": bool(snapshot_check.ok),
            "snapshot_reason": snapshot_check.reason or "",
            "checkpoint_count": int(recovery.flow.checkpoint_count),
            "latest_checkpoint": recovery.flow.latest_checkpoint or "",
            "latest_recap_at": latest_recap_at,
            "latest_recap_headline": latest_recap_headline,
            "artifacts": [
                {
                    "kind": artifact.kind,
                    "artifact_uri": artifact.artifact_uri,
                    "artifact_hash": artifact.artifact_hash or "",
                    "evidence_type": artifact.evidence_type.value,
                    "observed_at": artifact.observed_at.isoformat(),
                    "tool_id": artifact.tool_id,
                    "stream": artifact.stream,
                    "sequence": artifact.sequence,
                }
                for artifact in artifact_summaries
            ],
            "evidence_refs": [
                {
                    "evidence_id": ref.evidence_id,
                    "stage": ref.stage.value,
                    "type": ref.evidence_type.value,
                    "target": _target_binding_signature(ref.target_binding),
                    "artifact_uri": ref.artifact_uri,
                    "artifact_hash": ref.artifact_hash or "",
                    "observed_at": ref.observed_at.isoformat(),
                }
                for ref in _sort_evidence_refs(evidence_refs)
            ],
            "warnings": list(warnings),
        }
    )
    sync_id = f"host-evidence-{host_run.run_id}-{source_sha256[:16]}"
    return HostRunEvidenceSyncRecord(
        sync_id=sync_id,
        engagement_id=engagement_id,
        run_id=host_run.run_id,
        synced_at=datetime.now(timezone.utc),
        run_dir=str(run_dir),
        session_dir=str(session.session_dir),
        session_available=session_available,
        snapshot_ok=bool(snapshot_check.ok),
        snapshot_reason=str(snapshot_check.reason or ""),
        checkpoint_count=int(recovery.flow.checkpoint_count),
        latest_checkpoint=str(recovery.flow.latest_checkpoint or ""),
        latest_recap_at=latest_recap_at,
        latest_recap_headline=latest_recap_headline,
        raw_artifact_count=sum(1 for source in evidence_sources if source["kind"] == "raw"),
        support_artifact_count=sum(1 for source in evidence_sources if source["kind"] != "raw"),
        artifact_count=len(evidence_sources),
        evidence_ref_count=len(evidence_refs),
        source_sha256=source_sha256,
        warnings=warnings,
        artifacts=artifact_summaries,
        evidence_refs=_sort_evidence_refs(evidence_refs),
    )


def collect_host_run_evidence_sync_records(events: tuple[AgentEvent, ...]) -> tuple[HostRunEvidenceSyncRecord, ...]:
    records: list[HostRunEvidenceSyncRecord] = []
    for event in events:
        if event.event_type != HOST_EVIDENCE_SYNC_EVENT:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        try:
            record = HostRunEvidenceSyncRecord.model_validate(payload)
        except Exception:
            continue
        if not record.run_id and event.run_id:
            record = record.model_copy(update={"run_id": str(event.run_id)})
        records.append(record)
    return tuple(sorted(records, key=lambda record: (record.synced_at, record.run_id), reverse=True))


def find_host_run_evidence_sync_record(
    events: tuple[AgentEvent, ...],
    sync_id: str,
) -> HostRunEvidenceSyncRecord | None:
    for record in collect_host_run_evidence_sync_records(events):
        if record.sync_id == sync_id:
            return record
    return None


def collect_host_evidence_refs(events: tuple[AgentEvent, ...]) -> tuple[EvidenceReference, ...]:
    refs: list[EvidenceReference] = []
    for record in collect_host_run_evidence_sync_records(events):
        refs.extend(record.evidence_refs)
    return _sort_evidence_refs(tuple(refs))


def merge_evidence_refs(*groups: Iterable[EvidenceReference]) -> tuple[EvidenceReference, ...]:
    refs: list[EvidenceReference] = []
    for group in groups:
        refs.extend(group)
    return _sort_evidence_refs(tuple(refs))


def collect_evidence_refs(
    *,
    assessment_refs: Iterable[EvidenceReference] = (),
    host_events: tuple[AgentEvent, ...] = (),
) -> tuple[EvidenceReference, ...]:
    return merge_evidence_refs(assessment_refs, collect_host_evidence_refs(host_events))


def _collect_evidence_sources(
    run_dir: Path,
    session: SessionStore,
    recovery: HostRunRecoveryResponse,
) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []
    sources.extend(_load_raw_artifact_sources(run_dir))
    sources.extend(_load_session_artifact_sources(run_dir, session, recovery))
    return sources


def _load_raw_artifact_sources(run_dir: Path) -> list[dict[str, Any]]:
    index_path = run_dir / "artifact-index.jsonl"
    if not index_path.exists():
        return []
    sources: list[dict[str, Any]] = []
    try:
        lines = index_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        path = Path(str(payload.get("path") or payload.get("latest_path") or ""))
        if not path.exists() and payload.get("latest_path"):
            path = Path(str(payload.get("latest_path")))
        if not path.exists():
            continue
        sources.append(
            {
                "kind": "raw",
                "artifact_uri": str(path),
                "artifact_hash": f"sha256:{_sha256_file(path)}",
                "evidence_type": EvidenceType.RAW_OUTPUT,
                "tool_id": str(payload.get("tool_id") or ""),
                "stream": str(payload.get("stream") or ""),
                "sequence": int(payload.get("sequence") or 0),
                "observed_at": _mtime_utc(path),
            }
        )
    return sources


def _load_session_artifact_sources(
    run_dir: Path,
    session: SessionStore,
    recovery: HostRunRecoveryResponse,
) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []
    support_candidates = [
        ("session", session.session_path, EvidenceType.SESSION),
        ("transcript", session.transcript_path, EvidenceType.SESSION),
        ("recap", session.recap_path, EvidenceType.REPORT_FRAGMENT),
        ("context", session.context_path, EvidenceType.SESSION),
        ("metasploit", session.metasploit_path, EvidenceType.SESSION),
        ("kali_shell", session.kali_shell_path, EvidenceType.SESSION),
        ("checkpoint_manifest", session.latest_checkpoint_path, EvidenceType.SESSION),
        ("snapshot_manifest", session.snapshot_manifest_path, EvidenceType.SESSION),
        ("timeline", run_dir / "timeline.jsonl", EvidenceType.SESSION),
        ("report", run_dir / "report.json", EvidenceType.REPORT_FRAGMENT),
        ("artifact_index", run_dir / "artifact-index.jsonl", EvidenceType.SESSION),
    ]
    for checkpoint in recovery.checkpoint_summaries:
        checkpoint_path = Path(str(checkpoint.checkpoint_path or ""))
        support_candidates.append((f"checkpoint_{checkpoint.checkpoint_id}", checkpoint_path, EvidenceType.SESSION))

    for kind, path, evidence_type in support_candidates:
        if not path.exists():
            continue
        sources.append(
            {
                "kind": kind,
                "artifact_uri": str(path),
                "artifact_hash": f"sha256:{_sha256_file(path)}",
                "evidence_type": evidence_type,
                "tool_id": "",
                "stream": "",
                "sequence": 0,
                "observed_at": _mtime_utc(path),
            }
        )
    return sources


def _build_evidence_refs(host_run: HostRunRecord, sources: list[dict[str, Any]]) -> tuple[EvidenceReference, ...]:
    target = host_run.handoff.target
    binding_kwargs: dict[str, Any] = {"asset_id": target.asset_id, "run_id": host_run.run_id}
    if target.host:
        binding_kwargs["domain"] = target.host
    if target.ip:
        binding_kwargs["ip"] = target.ip
    if target.url:
        binding_kwargs["url"] = target.url
    if target.service:
        binding_kwargs["service"] = target.service
    if target.port:
        binding_kwargs["port"] = target.port
    binding = TargetBinding(**binding_kwargs)
    refs: list[EvidenceReference] = []
    for index, source in enumerate(sources):
        artifact_uri = str(source.get("artifact_uri") or "")
        if not artifact_uri:
            continue
        kind = str(source.get("kind") or "artifact")
        artifact_hash = str(source.get("artifact_hash") or "") or None
        observed_at = source.get("observed_at")
        if not isinstance(observed_at, datetime):
            observed_at = datetime.now(timezone.utc)
        ref_digest = hashlib.sha256(
            json.dumps(
                {
                    "run_id": host_run.run_id,
                    "kind": kind,
                    "artifact_uri": artifact_uri,
                    "artifact_hash": artifact_hash or "",
                    "sequence": int(source.get("sequence") or index),
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()[:12]
        refs.append(
            EvidenceReference(
                evidence_id=f"host_evidence_{host_run.run_id}_{kind}_{ref_digest}",
                mission_id=host_run.mission_id,
                conversation_id=host_run.conversation_id,
                graph_run_id=host_run.graph_run_id,
                stage=EvidenceStage.HOST_PENTEST,
                target_binding=binding,
                artifact_uri=artifact_uri,
                artifact_hash=artifact_hash,
                evidence_type=source.get("evidence_type") or EvidenceType.SESSION,
                observed_at=observed_at,
                confidence=1.0 if kind == "raw" else 0.9,
            )
        )
    return _sort_evidence_refs(tuple(refs))


def _collect_sync_warnings(
    run_dir: Path,
    session: SessionStore,
    recovery: HostRunRecoveryResponse,
    evidence_refs: Iterable[EvidenceReference],
) -> tuple[str, ...]:
    warnings: list[str] = []
    if not run_dir.exists():
        warnings.append(f"run directory {run_dir} is missing")
    if not evidence_refs:
        warnings.append("no evidence references were discovered")
    if not recovery.session_available:
        warnings.append("session artifacts are not available yet")
    if recovery.snapshot_check and not recovery.snapshot_check.ok:
        warnings.append(recovery.snapshot_check.reason or "snapshot verification failed")
    elif not session.has_session_data():
        warnings.append("session store is empty")
    return tuple(dict.fromkeys(warnings))


def _build_artifact_summaries(sources: list[dict[str, Any]]) -> tuple[HostEvidenceArtifactSummary, ...]:
    summaries: list[HostEvidenceArtifactSummary] = []
    for source in sources:
        artifact_uri = str(source.get("artifact_uri") or "")
        if not artifact_uri:
            continue
        observed_at = source.get("observed_at")
        if not isinstance(observed_at, datetime):
            observed_at = datetime.now(timezone.utc)
        summaries.append(
            HostEvidenceArtifactSummary(
                kind=str(source.get("kind") or "artifact"),
                artifact_uri=artifact_uri,
                artifact_hash=str(source.get("artifact_hash") or ""),
                evidence_type=source.get("evidence_type") or EvidenceType.SESSION,
                observed_at=observed_at,
                tool_id=str(source.get("tool_id") or ""),
                stream=str(source.get("stream") or ""),
                sequence=int(source.get("sequence") or 0),
            )
        )
    return tuple(sorted(summaries, key=_artifact_sort_key, reverse=True))


def find_host_run_evidence_sync_event(events: tuple[AgentEvent, ...], sync_id: str) -> AgentEvent | None:
    for event in reversed(events):
        if event.event_type != HOST_EVIDENCE_SYNC_EVENT:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("sync_id") or "") == sync_id:
            return event
    return None


def _target_binding_signature(binding: TargetBinding) -> dict[str, Any]:
    return {
        "asset_id": binding.asset_id,
        "domain": binding.domain,
        "ip": binding.ip,
        "url": binding.url,
        "service": binding.service,
        "port": binding.port,
        "run_id": binding.run_id,
    }


def _artifact_sort_key(artifact: HostEvidenceArtifactSummary) -> tuple[str, str, str]:
    return (artifact.observed_at.isoformat(), artifact.kind, artifact.artifact_uri)


def _sort_evidence_refs(refs: Iterable[EvidenceReference]) -> tuple[EvidenceReference, ...]:
    unique: dict[str, EvidenceReference] = {}
    for ref in refs:
        key = ref.evidence_id or ref.artifact_uri
        existing = unique.get(key)
        if existing is None or _ref_sort_key(ref) > _ref_sort_key(existing):
            unique[key] = ref
    return tuple(sorted(unique.values(), key=_ref_sort_key, reverse=True))


def _ref_sort_key(ref: EvidenceReference) -> tuple[str, str, str]:
    return (ref.observed_at.isoformat(), ref.stage.value, ref.evidence_id)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_json(payload: dict[str, Any]) -> str:
    data = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _mtime_utc(path: Path) -> datetime:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    except OSError:
        return datetime.now(timezone.utc)


def _resolve_run_dir(
    host_run: HostRunRecord,
    recovery: HostRunRecoveryResponse | None = None,
) -> Path | None:
    if recovery and recovery.run_dir:
        return Path(recovery.run_dir)
    uri = str(host_run.log_artifact_uri or "").strip()
    if not uri:
        return None
    path = Path(uri)
    if path.is_file():
        path = path.parent
    while path.name in {"session", "checkpoints", "snapshots"}:
        path = path.parent
    return path
