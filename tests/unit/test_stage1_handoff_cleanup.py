from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(
    0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent")
)
sys.path.insert(
    0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service")
)
sys.path.insert(
    0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service")
)
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import create_app  # noqa: E402


def test_prepare_host_runs_cancels_superseded_stage1_ready_task() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-stage1-handoff-cleanup-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "manual-1",
                    "source_type": "operator_manual",
                }
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]
    client.post(
        f"/engagements/{engagement_id}/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    client.post(
        f"/engagements/{engagement_id}/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {"dry_run": True},
        },
    )
    best_effort = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Knowledge retrieval",
            "objective": "Retrieve knowledge context.",
            "worker_kind": "knowledge_retriever",
            "priority": 72,
            "actor_id": "operator",
        },
    )
    best_effort_task_id = best_effort.json()["task"]["task_id"]
    enrichment = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Safe validation",
            "objective": "Validate web channels.",
            "worker_kind": "safe_validation",
            "priority": 82,
            "actor_id": "operator",
        },
    )
    enrichment_task_id = enrichment.json()["task"]["task_id"]
    leased = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{enrichment_task_id}:lease",
        json={
            "holder_id": "stage1-test-worker",
            "ttl_seconds": 120,
            "actor_id": "operator",
            "note": "lease before Stage 2 handoff",
        },
    )
    assert leased.status_code == 200
    stage2_judge = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "evidence_judge",
            "title": "Evidence judge",
            "objective": "Judge unified evidence.",
            "worker_kind": "evidence_judge",
            "priority": 76,
            "actor_id": "operator",
        },
    )
    stage2_judge_task_id = stage2_judge.json()["task"]["task_id"]

    prepared = client.post(
        f"/engagements/{engagement_id}/host-runs:prepare",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    assert prepared.status_code == 200

    snapshot = client.get(
        f"/engagements/{engagement_id}/agent-runtime?lightweight=1"
    ).json()
    best_effort_task = next(
        item for item in snapshot["tasks"] if item["task_id"] == best_effort_task_id
    )
    assert best_effort_task["status"] == "cancelled"
    enrichment_task = next(
        item for item in snapshot["tasks"] if item["task_id"] == enrichment_task_id
    )
    assert enrichment_task["status"] == "cancelled"
    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    assert any(
        event["event_type"] == "agent_runtime.task_released"
        and event["payload"].get("task_id") == enrichment_task_id
        for event in events
    ), events
    assert enrichment_task["lease"]["status"] == "released"
    stage2_judge_task = next(
        item for item in snapshot["tasks"] if item["task_id"] == stage2_judge_task_id
    )
    assert stage2_judge_task["status"] == "ready"
