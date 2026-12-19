"""The model's priority is the model's, and a rule answer says so (C.46).

The console used to show a weight-table score as if the agent had judged the surface.  These
tests pin the three properties that stop that from happening again: a priority without a reason
or without real evidence is refused; a recorded priority is what the reading publishes; and a
reading with no recorded priority is labelled as the platform's own rule.
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402
from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    _enforce_stage1_prioritisation_step,
)
from netsec_control_plane.stage1_prioritisation import evaluate_prioritisation  # noqa: E402
from netsec_v2_contracts.models import WebServiceObservation, WebSurface  # noqa: E402
from netsec_control_plane.app_helpers import _build_stage1_recommendations  # noqa: E402


def test_stage1_cannot_complete_without_a_recorded_model_priority() -> None:
    normalized = {
        "status": "completed",
        "summary": "surface mapped",
        "failure_attribution": {"blockers": []},
        "repair_actions": [],
    }

    deferred = _enforce_stage1_prioritisation_step(
        normalized,
        successful_tool_ids={"curl_http_probe"},
        worker_kind="web_surface",
    )
    assert deferred["status"] == "deferred"
    assert deferred["blocker"] == "stage1_prioritisation_missing"

    accepted = _enforce_stage1_prioritisation_step(
        {
            "status": "completed",
            "summary": "surface mapped",
            "failure_attribution": {"blockers": []},
            "repair_actions": [],
        },
        successful_tool_ids={"stage1_prioritisation"},
        worker_kind="web_surface",
    )
    assert accepted["status"] == "completed"


def test_stage1_priority_recorded_in_an_earlier_claim_satisfies_the_gate() -> None:
    completed = {
        "status": "completed",
        "summary": "surface mapped",
        "failure_attribution": {"blockers": []},
        "repair_actions": [],
    }

    accepted = _enforce_stage1_prioritisation_step(
        completed,
        successful_tool_ids=set(),
        worker_kind="web_surface",
        recorded_in_engagement=True,
    )

    assert accepted["status"] == "completed"
    assert "stage1_prioritisation_missing" not in accepted.get("failure_attribution", {}).get(
        "blockers", ()
    )


def test_a_priority_without_a_reason_is_refused() -> None:
    decision = evaluate_prioritisation(
        [{"unit": "asset-1", "priority": "high", "reason": "", "evidence_refs": ["ev-1"]}],
        known_evidence_ids=["ev-1"],
    )
    assert decision.accepted == ()
    assert "reason" in decision.rejected[0]["reason"]


def test_a_priority_resting_on_evidence_that_does_not_exist_is_refused() -> None:
    decision = evaluate_prioritisation(
        [
            {
                "unit": "asset-1",
                "priority": "high",
                "reason": "The login page and the upload form are the same box.",
                "evidence_refs": ["ev-does-not-exist"],
            }
        ],
        known_evidence_ids=["ev-1"],
    )
    assert decision.accepted == ()
    assert "not found" in decision.rejected[0]["reason"]


def test_a_gate_outside_the_allowed_set_is_refused() -> None:
    decision = evaluate_prioritisation(
        [
            {
                "unit": "asset-1",
                "priority": "medium",
                "reason": "Worth a look once the login page is done.",
                "evidence_refs": ["ev-1"],
                "validation": {"tools": ["nmap"], "gate": "whatever-i-say"},
            }
        ],
        known_evidence_ids=["ev-1"],
        known_tools=["nmap"],
    )
    assert decision.accepted == ()
    assert "gate" in decision.rejected[0]["reason"]


def test_a_complete_priority_is_accepted() -> None:
    decision = evaluate_prioritisation(
        [
            {
                "unit": "asset-1",
                "priority": "high",
                "reason": "Same box as the login page; one pass answers several questions.",
                "evidence_refs": ["ev-1"],
                "validation": {"tools": ["curl_http_probe"], "gate": "manual_review", "rationale": "Read the response."},
            }
        ],
        known_evidence_ids=["ev-1"],
        known_tools=["curl_http_probe"],
    )
    assert decision.accepted and decision.accepted[0].priority == "high"
    assert decision.rejected == ()


def _engagement_with_a_live_asset() -> tuple[InMemoryControlPlaneStore, str, str]:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-prioritisation-source"
    assert (
        client.post(
            "/engagements",
            json={"engagement_id": engagement_id, "root_urls": ["http://192.168.78.1:9100/"]},
        ).status_code
        == 200
    )
    asset_id = client.get(f"/engagements/{engagement_id}/assets").json()["assets"][0]["asset_id"]
    store.record_web_assessment(
        engagement_id,
        web_surface=WebSurface(
            service_observations=(
                WebServiceObservation(
                    service_id=asset_id,
                    host="192.168.78.1",
                    port=9100,
                    service="http",
                    url="http://192.168.78.1:9100/",
                ),
            )
        ),
    )
    return store, engagement_id, asset_id


def test_the_reading_says_when_the_model_did_not_decide() -> None:
    """No recorded prioritisation -> the recommendation is the rule's, and it says so."""

    store, engagement_id, _asset_id = _engagement_with_a_live_asset()
    reading = _build_stage1_recommendations(store, engagement_id)
    assert reading.recommendations, "the rule fallback should still answer"
    for item in reading.recommendations:
        assert item.source == "rule-fallback"
        assert item.reason == ""


def test_a_recorded_priority_is_what_the_console_reads() -> None:
    """With a recorded prioritisation the reading is the model's, level included."""

    store, engagement_id, asset_id = _engagement_with_a_live_asset()
    sentence = "先测它：登录页与上传点同源，一次能带出多条链。"
    store.append_event(
        engagement_id,
        event_type="stage1.prioritisation.recorded",
        actor="web_asset_agent",
        payload={
            "schema_version": "netsec.stage1_prioritisation/1",
            "items": [
                {
                    "unit": asset_id,
                    "priority": "high",
                    "reason": sentence,
                    "evidence_refs": ["ev-whatever"],
                    "validation": {"tools": ["curl_http_probe"], "gate": "manual_review", "rationale": "读响应。"},
                }
            ],
        },
    )
    reading = _build_stage1_recommendations(store, engagement_id)
    item = next(entry for entry in reading.recommendations if entry.asset_id == asset_id)
    assert item.source == "model"
    assert item.reason == sentence
    assert item.attention_level == "high"
    assert item.evidence_ref_count == 1


def test_the_record_route_refuses_an_unsupported_item_and_keeps_the_supported_one() -> None:
    """The route is the model's door in: it must accept what is backed and refuse what is not."""

    store, engagement_id, asset_id = _engagement_with_a_live_asset()
    client = TestClient(create_app(store=store))
    # The live-assessment path above records no evidence refs in this fixture, so cite one by
    # recording an event that carries it -- that is exactly where the platform looks.
    from netsec_v2_contracts.models import EvidenceReference, EvidenceStage, EvidenceType, TargetBinding

    ref = EvidenceReference(
        evidence_id="ev-prioritisation-1",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=TargetBinding(url="http://192.168.78.1:9100/"),
        artifact_uri="artifact://prioritisation/1",
        evidence_type=EvidenceType.READBACK,
    )
    store.append_event(
        engagement_id,
        event_type="web_surface.assessed",
        actor="web_asset_agent",
        payload={"schema_version": "netsec.test/1"},
        evidence_refs=(ref,),
    )
    response = client.post(
        f"/engagements/{engagement_id}/stage1/prioritisation:record",
        json={
            "actor_id": "web_asset_agent",
            "items": [
                {
                    "unit": asset_id,
                    "priority": "high",
                    "reason": "登录页与上传点同源，先测它一次能带出多条链。",
                    "evidence_refs": ["ev-prioritisation-1"],
                },
                {
                    "unit": "asset-nothing-backs-this",
                    "priority": "high",
                    "reason": "",  # nothing to read: refused
                    "evidence_refs": ["ev-prioritisation-1"],
                },
            ],
        },
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["accepted"] == 1
    assert len(payload["rejected"]) == 1
    assert payload["rejected"][0]["unit"] == "asset-nothing-backs-this"
    reading = _build_stage1_recommendations(store, engagement_id)
    item = next(entry for entry in reading.recommendations if entry.asset_id == asset_id)
    assert item.source == "model"
