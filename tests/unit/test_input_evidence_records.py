from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/control_plane"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.app import _input_evidence_context_from_refs  # noqa: E402
from netsec_legacy_v2_runtime.runner_helpers import _judge_input_records  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    TargetBinding,
)


def test_input_evidence_records_carry_tool_key_facts() -> None:
    store = InMemoryControlPlaneStore()
    engagement_id = "eng-input-evidence"
    store.create_engagement(
        EngagementCreateRequest(engagement_id=engagement_id, root_domains=("example.test",))
    )
    evidence = EvidenceReference(
        evidence_id="ev_httpx_1",
        stage=EvidenceStage.HOST_PENTEST,
        target_binding=TargetBinding(
            asset_id="asset-1",
            url="https://app.example.test/",
            run_id="host-1",
        ),
        artifact_uri="runtime/evidence/httpx-1.json",
        artifact_hash="sha256:test",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )
    store.append_event(
        engagement_id,
        event_type="web_surface.assessed",
        actor="web_surface_probe",
        evidence_refs=(evidence,),
        payload={
            "tool_result_envelopes": [
                {
                    "envelope_id": "toolenv_httpx_1",
                    "tool_id": "httpx",
                    "status": "success",
                    "summary": "httpx observed a redirect",
                    "evidence_level": "observation",
                    "evidence_refs": [evidence.model_dump(mode="json")],
                    "key_facts": [
                        {
                            "type": "web_service_observation",
                            "url": "https://app.example.test/",
                            "status_code": 302,
                        }
                    ],
                }
            ]
        },
    )

    context = _input_evidence_context_from_refs(
        engagement_id,
        ("ev_httpx_1",),
        active_store=store,
    )
    record = context["input_evidence_records"][0]

    assert record["tool_id"] == "httpx"
    assert record["tool_status"] == "success"
    assert record["tool_summary"] == "httpx observed a redirect"
    assert record["evidence_level"] == "observation"
    assert record["key_facts"][0]["status_code"] == 302

    prompt_rows = _judge_input_records(
        {"context_refs": {"extra_context": context}},
        {"metadata": {}},
    )
    assert prompt_rows[0]["tool_id"] == "httpx"
    assert prompt_rows[0]["key_facts"][0]["status_code"] == 302
