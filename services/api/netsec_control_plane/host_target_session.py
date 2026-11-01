"""Authoritative state helpers for the persistent Host target session."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from netsec_agent_framework.host_target_loop import HostTargetLoopState
from netsec_v2_contracts import ContractViolation


HOST_TARGET_LOOP_EVENT_TYPES = {
    "initialize": "host.session.started",
    "agent_turn": "host.agent_turn.completed",
    "tool_actions": "host.tool_batch.completed",
    "human_gate": "host.gate.requested",
    "verify_claims": "host.evidence.judged",
    "finish": "host.session.finished",
    "cancelled": "host.session.cancelled",
    "budget_exhausted": "host.session.budget_exhausted",
    "gate_resolved": "host.gate.resolved",
}

_HOST_TARGET_EVENT_TYPE_SET = frozenset(HOST_TARGET_LOOP_EVENT_TYPES.values())


def build_initial_host_target_state(
    host_run: Any,
    *,
    task: Any,
) -> HostTargetLoopState:
    """Build one target-level state from the durable Host handoff."""

    handoff = host_run.handoff
    target = handoff.target
    target_value = str(target.url or target.host or target.ip or "")
    obligations: dict[str, dict[str, Any]] = {}
    hypotheses: list[dict[str, Any]] = []
    for hypothesis in handoff.asm_hypotheses:
        obligation_id = stable_host_obligation_id(
            "hypothesis",
            hypothesis.hypothesis_id,
        )
        row = {
            "id": obligation_id,
            "claim_class": hypothesis.claim_code,
            "claim_kind": "hypothesis",
            "claim": hypothesis.claim,
            "target": hypothesis.target_binding or target_value,
            "status": "pending",
            "why": list(hypothesis.why),
            "evidence_criteria": list(hypothesis.evidence_criteria),
            "falsification_criteria": list(hypothesis.falsification_criteria),
            "suggested_probes": list(hypothesis.suggested_probes),
            "required_depth": hypothesis.required_depth,
            "evidence_refs": [
                ref.evidence_id for ref in hypothesis.evidence_refs
            ],
        }
        obligations[obligation_id] = row
        hypotheses.append(row | {"id": hypothesis.hypothesis_id})
    for candidate in handoff.hypotheses:
        obligation_id = stable_host_obligation_id(
            "candidate",
            candidate.finding_id,
        )
        row = {
            "id": obligation_id,
            "claim_class": candidate.category,
            "claim_kind": candidate.channel_type or "candidate",
            "claim": candidate.title,
            "target": candidate.url or target_value,
            "status": "pending",
            "parameter": candidate.param,
            "method": candidate.method,
            "evidence_refs": [
                ref.evidence_id for ref in candidate.evidence_refs
            ],
        }
        obligations[obligation_id] = row
        hypotheses.append(row | {"id": candidate.finding_id})

    evidence_refs = {
        ref.evidence_id: {
            "evidence_id": ref.evidence_id,
            "artifact_uri": ref.artifact_uri,
            "artifact_hash": ref.artifact_hash,
            "observed_at": ref.observed_at.isoformat() if ref.observed_at else "",
        }
        for ref in (
            *handoff.evidence_refs,
            *handoff.chain_evidence_refs,
        )
        if ref.evidence_id
    }
    return HostTargetLoopState(
        engagement_id=str(host_run.engagement_id),
        mission_id=str(host_run.mission_id or ""),
        host_run_id=str(host_run.run_id),
        target=target_value,
        scope_snapshot_id=str(handoff.scope_snapshot.snapshot_id),
        risk_mode=str(getattr(handoff.risk_mode, "value", handoff.risk_mode)),
        objective_scope={
            "objective": str(handoff.scope_snapshot.objectives or ""),
            "proof_channels": list(handoff.scope_snapshot.proof_channels),
            "approved_asset_ids": list(handoff.approved_asset_ids),
        },
        target_state={
            "asset_id": target.asset_id,
            "host": target.host,
            "ip": target.ip,
            "url": target.url,
            "port": target.port,
            "service": target.service,
            "service_findings": [dict(item) for item in handoff.service_findings],
            "attack_paths": [
                item.model_dump(mode="json")
                for item in handoff.attack_paths
            ],
        },
        hypotheses=hypotheses,
        obligations=obligations,
        evidence_refs=list(evidence_refs),
        evidence_index=evidence_refs,
        project_memory=[
            {"kind": "handoff_service_finding", **dict(item)}
            for item in handoff.service_findings[:24]
        ],
        budget={
            "max_tool_calls": 256,
            "max_turns": 32,
            "scope": "host_target_session",
        },
    )


def stable_host_obligation_id(kind: str, source_id: str) -> str:
    value = str(source_id or "").strip()
    if not value:
        raise ContractViolation("Host target obligation source id must not be empty")
    return f"obligation:{kind}:{value}"


def latest_host_target_state(
    events: Iterable[Any],
    *,
    engagement_id: str,
    run_id: str,
) -> HostTargetLoopState | None:
    for event in reversed(tuple(events)):
        if str(_field(event, "engagement_id")) != engagement_id:
            continue
        if str(_field(event, "run_id") or "") != run_id:
            continue
        if str(_field(event, "event_type")) not in _HOST_TARGET_EVENT_TYPE_SET:
            continue
        payload = _field(event, "payload")
        payload = payload if isinstance(payload, Mapping) else {}
        raw_state = payload.get("state")
        if not isinstance(raw_state, Mapping):
            continue
        try:
            state = HostTargetLoopState.model_validate(dict(raw_state))
        except ValueError:
            continue
        if state.host_run_id == run_id and state.engagement_id == engagement_id:
            return state
    return None


def _field(event: Any, name: str) -> Any:
    return event.get(name) if isinstance(event, Mapping) else getattr(event, name, None)


def host_target_event_payload(
    state: HostTargetLoopState,
    *,
    node_id: str,
) -> dict[str, Any]:
    return {
        "schema_version": "netsec.host_target_session_event/1",
        "transition": node_id,
        "state": state.model_dump(mode="json"),
        "phase_label": state.phase_label,
        "turn_index": state.turn_index,
        "terminal_status": state.terminal_status,
        "hypotheses": state.hypotheses[-32:],
        "obligations": list(state.obligations.values())[:128],
        "evidence_refs": list(dict.fromkeys(state.evidence_refs))[:96],
        "recent_results": state.recent_results[-12:],
        "context_metrics": state.context_metrics[-8:],
        "model_usage": dict(state.model_usage),
        "budget": dict(state.budget),
    }
