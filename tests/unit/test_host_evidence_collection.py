from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/control_plane"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.host_evidence import collect_evidence_refs  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    AgentEvent,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    TargetBinding,
    ToolResultEnvelope,
)


def test_tool_envelope_evidence_is_collectable_before_terminal_sync() -> None:
    evidence = EvidenceReference(
        evidence_id="ev-envelope-readback-1",
        stage=EvidenceStage.HOST_PENTEST,
        target_binding=TargetBinding(asset_id="asset-1", run_id="host-1"),
        artifact_uri="artifacts/readback.txt",
        artifact_hash="sha256:test",
        evidence_type=EvidenceType.READBACK,
    )
    envelope = ToolResultEnvelope(
        envelope_id="toolenv-readback-1",
        run_id="host-1",
        tool_id="curl_http_probe",
        status="success",
        summary="Unique marker read back",
        evidence_refs=(evidence,),
    )
    event = AgentEvent(
        event_id="event-1",
        engagement_id="eng-1",
        event_type="agent_runtime.tool_loop_turn_recorded",
        actor="agent_worker",
        run_id="host-1",
        payload={"tool_result_envelopes": [envelope.model_dump(mode="json")]},
    )

    refs = collect_evidence_refs(host_events=(event,))

    assert evidence.evidence_id in {ref.evidence_id for ref in refs}


def test_recent_result_nested_envelope_contributes_host_evidence() -> None:
    evidence = EvidenceReference(
        evidence_id="ev-recent-result-proof",
        stage=EvidenceStage.HOST_PENTEST,
        target_binding=TargetBinding(url="http://target.test/upload.php", run_id="host-2"),
        artifact_uri="artifacts/upload-proof.json",
        artifact_hash="sha256:proof",
        evidence_type=EvidenceType.READBACK,
    )
    envelope = ToolResultEnvelope(
        envelope_id="toolenv-recent-result",
        run_id="host-2",
        tool_id="http_state_change_workflow",
        status="failed",
        summary="Upload proved, cleanup unresolved",
        evidence_refs=(evidence,),
    )
    event = AgentEvent(
        event_id="event-recent-result",
        engagement_id="eng-2",
        event_type="host.tool_batch.completed",
        actor="host_target_agent",
        run_id="host-2",
        payload={
            "recent_results": [
                {
                    "tool_id": "http_state_change_workflow",
                    "envelope": envelope.model_dump(mode="json"),
                }
            ]
        },
    )

    refs = collect_evidence_refs(host_events=(event,))

    assert [ref.evidence_id for ref in refs] == [evidence.evidence_id]
