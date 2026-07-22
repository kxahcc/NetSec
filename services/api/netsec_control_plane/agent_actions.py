from __future__ import annotations

import hashlib
from typing import Any

from netsec_v2_contracts import (
    AgentActionCandidate,
    AgentActionCandidateStatus,
    AgentActionRisk,
    AgentEvent,
    HostRunRecord,
    HostRunStatus,
)

from .recovery import HostRunRecoveryResponse
from .store import ControlPlaneStore

AGENT_ACTION_CANDIDATES_CREATED_EVENT = "agent_action.candidates_created"
AGENT_ACTION_DECISION_EVENTS = {
    "agent_action.approved",
    "agent_action.rejected",
    "agent_action.completed",
}


def collect_agent_action_candidates(events: tuple[AgentEvent, ...]) -> tuple[AgentActionCandidate, ...]:
    candidates: dict[str, AgentActionCandidate] = {}
    for event in events:
        if event.event_type == AGENT_ACTION_CANDIDATES_CREATED_EVENT:
            for raw_candidate in _list_of_dicts(event.payload.get("candidates")):
                try:
                    candidate = AgentActionCandidate.model_validate(raw_candidate)
                except ValueError:
                    continue
                candidates[candidate.action_id] = candidate
            continue
        if event.event_type in AGENT_ACTION_DECISION_EVENTS:
            raw_candidate = event.payload.get("candidate")
            if not isinstance(raw_candidate, dict):
                continue
            try:
                candidate = AgentActionCandidate.model_validate(raw_candidate)
            except ValueError:
                continue
            candidates[candidate.action_id] = candidate
    return tuple(sorted(candidates.values(), key=lambda item: (item.created_at, item.action_id), reverse=True))


def append_host_run_action_candidates(
    store: ControlPlaneStore,
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    actor: str,
    recovery: HostRunRecoveryResponse | None = None,
    evidence_sync_event: AgentEvent | None = None,
) -> AgentEvent | None:
    """Append Host Pentest recovery/sync actions as first-class Agent Action candidates.

    Host actions are intentionally not marked as platform auto-retryable. They may lead
    back into V1 Host Agent execution where PoC/RCE gates can appear, so the platform
    exposes operator-ready next steps while preserving the existing Human Gate boundary.
    """

    existing = {candidate.action_id for candidate in collect_agent_action_candidates(store.list_events(engagement_id))}
    candidates = [
        candidate
        for candidate in _build_host_run_action_candidates(
            engagement_id,
            host_run,
            recovery=recovery,
            evidence_sync_event=evidence_sync_event,
        )
        if candidate.action_id not in existing
    ]
    if not candidates:
        return None
    return store.append_event(
        engagement_id,
        event_type=AGENT_ACTION_CANDIDATES_CREATED_EVENT,
        actor=actor,
        run_id=host_run.run_id,
        payload={
            "schema_version": "netsec.agent_action_candidates/1",
            "source": "host_run_recovery",
            "source_run_id": host_run.run_id,
            "host_run_status": host_run.status.value,
            "evidence_sync_event_type": evidence_sync_event.event_type if evidence_sync_event else None,
            "candidate_ids": [candidate.action_id for candidate in candidates],
            "candidates": [candidate.model_dump(mode="json") for candidate in candidates],
        },
    )


def _build_host_run_action_candidates(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    recovery: HostRunRecoveryResponse | None,
    evidence_sync_event: AgentEvent | None,
) -> tuple[AgentActionCandidate, ...]:
    candidates: list[AgentActionCandidate] = []
    if evidence_sync_event is not None and evidence_sync_event.event_type in {
        "host_run.evidence_sync_failed",
        "host_run.evidence_sync_skipped",
    }:
        candidates.append(
            _host_evidence_sync_candidate(
                engagement_id,
                host_run,
                evidence_sync_event=evidence_sync_event,
            )
        )

    if host_run.status in {HostRunStatus.FAILED, HostRunStatus.CANCELLED}:
        if _recovery_has_resume_checkpoint(recovery):
            candidates.append(_host_resume_candidate(engagement_id, host_run, recovery=recovery))
        else:
            candidates.append(_host_recovery_inspection_candidate(engagement_id, host_run, recovery=recovery))
    return tuple(candidates)


def _host_evidence_sync_candidate(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    evidence_sync_event: AgentEvent,
) -> AgentActionCandidate:
    reason = str(evidence_sync_event.payload.get("reason") or "host evidence sync requires operator inspection")
    action_id = _agent_action_candidate_id(
        engagement_id,
        host_run.run_id,
        "host_evidence_sync",
        _short_hash(reason),
    )
    target = _host_target_label(host_run)
    return AgentActionCandidate(
        action_id=action_id,
        engagement_id=engagement_id,
        agent_role="host_pentest",
        source_run_id=host_run.run_id,
        source_plan_id=f"host-recovery:{host_run.status.value}",
        source_action_id=evidence_sync_event.event_id,
        action_type="sync_host_evidence",
        title="Sync or repair Host Agent evidence",
        status=AgentActionCandidateStatus.PROPOSED,
        risk=AgentActionRisk.LOCAL_ENVIRONMENT,
        requires_user_confirmation=False,
        auto_retry_eligible=False,
        retry_after_action=False,
        affected_asset_ids=_host_asset_ids(host_run),
        affected_targets=(target,),
        tool_names=("session_store", "evidence_store"),
        operator_action=(
            "Inspect the Host run directory, confirm the session/evidence artifacts are present, "
            "then use Sync Host evidence from the recovery panel."
        ),
        agent_instruction=(
            "Do not infer Host success from missing evidence. Treat the run as unsynced until the platform "
            "records host_run.evidence_synced with evidence references."
        ),
        suggested_readiness_checks=("host_run_directory", "session_store", "evidence_store"),
        safety_notes=(
            "This action is local evidence bookkeeping and must not execute target-facing tools.",
            reason,
        ),
    )


def _host_resume_candidate(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    recovery: HostRunRecoveryResponse | None,
) -> AgentActionCandidate:
    checkpoint = _latest_checkpoint_label(recovery)
    action_id = _agent_action_candidate_id(engagement_id, host_run.run_id, "host_resume", checkpoint)
    target = _host_target_label(host_run)
    return AgentActionCandidate(
        action_id=action_id,
        engagement_id=engagement_id,
        agent_role="host_pentest",
        source_run_id=host_run.run_id,
        source_plan_id=f"host-recovery:{host_run.status.value}",
        source_action_id=checkpoint,
        action_type="prepare_host_resume",
        title="Prepare Host Agent resume from checkpoint",
        status=AgentActionCandidateStatus.AWAITING_USER,
        risk=AgentActionRisk.HIGH_RISK_GATE,
        requires_user_confirmation=True,
        auto_retry_eligible=False,
        retry_after_action=False,
        affected_asset_ids=_host_asset_ids(host_run),
        affected_targets=(target,),
        tool_names=("host_agent", "session_store", "scope_guard", "policy_engine"),
        operator_action=(
            f"Review recovery state for {target}, then prepare a Host resume from checkpoint {checkpoint}. "
            "Starting the resumed run remains a separate user-controlled action."
        ),
        agent_instruction=(
            "Load the V2 handoff, approved scope snapshot, prior evidence references, selected skills, "
            "and checkpoint recap before proposing any resumed Host action."
        ),
        suggested_profile_updates={
            "host_resume.checkpoint": checkpoint,
            "host_resume.mode": "operator_prepared",
        },
        suggested_readiness_checks=("host_recovery", "scope_guard", "policy_engine", "model_provider", "kali_tools"),
        safety_notes=(
            "Preparing a resume is local state management; executing the resumed Host Agent may reach high-risk gates.",
            "The platform must keep RCE/L4/L5 actions behind the original Human Gate.",
        ),
    )


def _host_recovery_inspection_candidate(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    recovery: HostRunRecoveryResponse | None,
) -> AgentActionCandidate:
    reason = _recovery_missing_reason(recovery)
    action_id = _agent_action_candidate_id(
        engagement_id,
        host_run.run_id,
        "host_recovery_inspection",
        _short_hash(reason),
    )
    target = _host_target_label(host_run)
    return AgentActionCandidate(
        action_id=action_id,
        engagement_id=engagement_id,
        agent_role="host_pentest",
        source_run_id=host_run.run_id,
        source_plan_id=f"host-recovery:{host_run.status.value}",
        source_action_id="host_runtime_inspection",
        action_type="inspect_host_recovery",
        title="Inspect Host Agent runtime recovery state",
        status=AgentActionCandidateStatus.AWAITING_USER,
        risk=AgentActionRisk.LOCAL_ENVIRONMENT,
        requires_user_confirmation=True,
        auto_retry_eligible=False,
        retry_after_action=False,
        affected_asset_ids=_host_asset_ids(host_run),
        affected_targets=(target,),
        tool_names=("host_agent", "session_store", "kali_tools", "model_provider"),
        operator_action=(
            "Open Host recovery, inspect logs/session availability, repair provider/tool/runtime configuration, "
            "and create a fresh prepared Host run if no checkpoint is recoverable."
        ),
        agent_instruction=(
            "Classify the Host run as failed without recoverable checkpoint. Do not continue attack-chain reasoning "
            "until runtime cause and scope-safe next step are established."
        ),
        suggested_readiness_checks=("host_runtime_logs", "model_provider", "metasploit_rpc", "kali_tools", "session_store"),
        safety_notes=(
            "Runtime inspection is local. Any target-facing rerun must be created through a new approved Host run.",
            reason,
        ),
    )


def _recovery_has_resume_checkpoint(recovery: HostRunRecoveryResponse | None) -> bool:
    if recovery is None or not recovery.session_available:
        return False
    return bool(
        recovery.latest_checkpoint
        or recovery.flow.latest_checkpoint
        or recovery.flow.resume_ready
        or recovery.flow.checkpoint_count > 0
        or recovery.session_index.latest_checkpoint
        or recovery.session_index.resume_ready
    )


def _latest_checkpoint_label(recovery: HostRunRecoveryResponse | None) -> str:
    if recovery is None:
        return "latest"
    if recovery.latest_checkpoint and recovery.latest_checkpoint.checkpoint_id:
        return recovery.latest_checkpoint.checkpoint_id
    return (
        recovery.flow.latest_checkpoint
        or recovery.session_index.latest_checkpoint
        or recovery.session_index.source_checkpoint_id
        or "latest"
    )


def _recovery_missing_reason(recovery: HostRunRecoveryResponse | None) -> str:
    if recovery is None:
        return "recovery state could not be loaded"
    if not recovery.run_dir:
        return "host run has no runtime directory"
    if not recovery.session_available:
        return "host run has no available session index/checkpoint data"
    if recovery.snapshot_check is not None and not recovery.snapshot_check.ok:
        return recovery.snapshot_check.reason or "host run snapshot verification failed"
    return "host run has no resumable checkpoint"


def _host_asset_ids(host_run: HostRunRecord) -> tuple[str, ...]:
    asset_id = host_run.handoff.target.asset_id
    return (asset_id,) if asset_id else ()


def _host_target_label(host_run: HostRunRecord) -> str:
    target = host_run.handoff.target
    return target.url or target.host or target.ip or target.asset_id or host_run.run_id


def _agent_action_candidate_id(engagement_id: str, run_id: str, plan_id: str, source_action_id: str) -> str:
    seed = "|".join((engagement_id, run_id, plan_id, source_action_id))
    return f"agent_action_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:20]}"


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _list_of_dicts(value: object) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, dict))
