from __future__ import annotations

import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from fastapi.testclient import TestClient

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.agent_worker_runner import _enforce_fingerprint_cve_step  # noqa: E402
from netsec_control_plane.agent_worker_runner import _initial_messages  # noqa: E402


def _completed(metadata: dict[str, object] | None = None) -> dict[str, object]:
    return {"status": "completed", "metadata": metadata or {}}


def test_g8_fingerprints_without_cve_lookup_retry() -> None:
    parsed = {"technologies": [{"name": "jQuery", "version": "1.11.3"}]}
    normalized = _enforce_fingerprint_cve_step(
        _completed(),
        parsed=parsed,
        claimed_tool_ids=set(),
        worker_kind="technology_waf",
        envelope={},
    )
    assert normalized["status"] == "deferred"
    assert normalized["blocker"] == "cve_lookup_required"
    assert normalized["failure_attribution"]["category"] == "structured_output_invalid"
    assert "cve_lookup_required" in normalized["repair_actions"]


def test_g8_cve_lookup_in_claim_satisfies_step() -> None:
    parsed = {"technologies": [{"name": "jQuery", "version": "1.11.3"}]}
    normalized = _enforce_fingerprint_cve_step(
        _completed(),
        parsed=parsed,
        claimed_tool_ids={"cve_lookup"},
        worker_kind="technology_waf",
        envelope={},
    )
    assert normalized["status"] == "completed"


def test_g8_no_fingerprints_no_retry() -> None:
    normalized = _enforce_fingerprint_cve_step(
        _completed(),
        parsed={},
        claimed_tool_ids=set(),
        worker_kind="technology_waf",
        envelope={},
    )
    assert normalized["status"] == "completed"


def test_g37_retrieval_decision_policy_is_in_prompt() -> None:
    envelope = {
        "agent_role": "web_asset_intelligence",
        "node_id": "technology_waf",
        "node_phase": "web_surface_assessment",
        "system_prompt": "worker",
        "task_prompt": "",
        "response_contract": {},
    }
    messages = _initial_messages(envelope=envelope, task={"worker_kind": "technology_waf"})
    user = json.loads(messages[1]["content"])
    policy = user["knowledge_retrieval_policy"]
    assert "cve_lookup and knowledge_search" in policy["must_retrieve"]
    assert "prohibited" in policy


def test_g33_skill_usage_feedback_event_recorded() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-skill-feedback-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "skill feedback task",
            "objective": "verify skill feedback",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]
    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "worker-skill",
            "worker_id": "worker-skill",
            "include_planned": True,
        },
    ).json()
    report = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "actor_id": "agent_worker",
            "lease_id": claimed["task"]["lease"]["lease_id"],
            "worker_id": "worker-skill",
            "holder_id": "worker-skill",
            "status": "completed",
            "summary": "surface mapped",
            "next_action": "none",
            "evidence_refs": ["ev:obs-1"],
            "release_lease": True,
            "metadata": {"applied_skill_refs": ["web-scan-methodology"]},
        },
    )
    assert report.status_code == 200
    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    feedback = [e for e in events if e["event_type"] == "agent_runtime.skill_usage_feedback_recorded"]
    assert len(feedback) == 1
    assert feedback[0]["payload"]["skill_refs"] == ["web-scan-methodology"]
    assert feedback[0]["payload"]["evidence_ref_count"] == 1
