"""Control-plane composition for the shadow Host target Agent loop."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from netsec_agent_framework.host_target_adapters import (
    HostClaimJudgeAdapter,
    HostClaimProvider,
    HostTargetEventEmitter,
)
from netsec_agent_framework.host_target_loop import HostTargetLoopState

from .evidence_replay import verify_judgements
from .judgement_self_review import apply_self_review_gate


def build_host_target_event_emitter(
    store: Any,
    *,
    actor: str = "host_target_agent",
) -> HostTargetEventEmitter:
    """Bind Host session events to the control-plane append-only ledger."""

    def emit(
        event_type: str,
        payload: dict[str, Any],
        state: HostTargetLoopState,
    ) -> Any:
        return store.append_event(
            state.engagement_id,
            event_type=event_type,
            actor=actor,
            payload=dict(payload),
            run_id=state.host_run_id or None,
            mission_id=state.mission_id or None,
        )

    return emit


class ControlPlaneEvidenceVerifier:
    """Replay Judge citations through the canonical evidence-ledger authority."""

    def __init__(
        self,
        *,
        read_bytes: Callable[[str], bytes | None] | None = None,
    ) -> None:
        self.read_bytes = read_bytes

    def __call__(
        self,
        verdicts: tuple[dict[str, Any], ...],
        state: HostTargetLoopState,
    ) -> tuple[Iterable[Mapping[str, Any]], Mapping[str, Any]]:
        index: dict[str, dict[str, str]] = {}
        for evidence_id, record in state.evidence_index.items():
            artifact_uri = str(record.get("artifact_uri") or "").strip()
            artifact_hash = str(record.get("artifact_hash") or "").strip()
            if evidence_id and artifact_uri:
                index[evidence_id] = {
                    "artifact_uri": artifact_uri,
                    "artifact_hash": artifact_hash,
                }
        verified, report = verify_judgements(
            verdicts,
            index,
            read_bytes=self.read_bytes,
            # The model may only accept evidence it actually opened.  The
            # proving loop records that read state in evidence_index.
            read_evidence_ids=tuple(
                evidence_id
                for evidence_id, record in state.evidence_index.items()
                if bool(record.get("agent_read"))
            ),
        )
        return verified, report


def build_control_plane_claim_judge(
    provider: HostClaimProvider,
    *,
    read_bytes: Callable[[str], bytes | None] | None = None,
) -> HostClaimJudgeAdapter:
    """Compose an independent model Judge with replay and self-review gates."""

    return HostClaimJudgeAdapter(
        provider,
        evidence_verifier=ControlPlaneEvidenceVerifier(read_bytes=read_bytes),
        self_review_gate=apply_self_review_gate,
    )
