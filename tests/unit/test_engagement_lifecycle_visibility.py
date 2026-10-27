"""A project's cancel/restore decision is visible on the next read.

The console shows the project state from the engagement list, which is served from a
short-lived view cache, and from a bounded recent-event window.  Both were ways for the
display to lag a decision the operator had just made: the button said "restore" while the
badge still said "cancelled", or the badge went back to "running" once a busy project
pushed the decision out of the window.  These tests pin the decision to the next read.
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402


def _cancelled(client: TestClient, engagement_id: str) -> bool:
    response = client.get("/engagements")
    assert response.status_code == 200
    summaries = [
        item for item in response.json()["engagements"] if item["engagement_id"] == engagement_id
    ]
    assert summaries, "the project disappeared from the catalog"
    return bool(summaries[0]["cancelled"])


def test_a_decision_does_not_wait_for_the_view_cache_to_expire() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-lifecycle-cache-1"
    assert (
        client.post(
            "/engagements",
            json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
        ).status_code
        == 200
    )
    # Warm the list cache: without an explicit invalidation the next read is the cached
    # projection, which is exactly how the console came to show the previous state.
    assert _cancelled(client, engagement_id) is False

    for action, expected in (("cancel", True), ("restore", False), ("cancel", True)):
        response = client.post(
            f"/engagements/{engagement_id}/lifecycle:{action}",
            json={"actor_id": "operator", "reason": "test"},
        )
        assert response.status_code == 200, response.text
        assert response.json()["lifecycle"]["cancelled"] is expected
        assert _cancelled(client, engagement_id) is expected


def test_a_late_busy_project_still_reports_its_decision() -> None:
    """200 unrelated events must not hide a decision the project is still living under."""

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-lifecycle-window-1"
    assert (
        client.post(
            "/engagements",
            json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
        ).status_code
        == 200
    )
    response = client.post(
        f"/engagements/{engagement_id}/lifecycle:cancel",
        json={"actor_id": "operator", "reason": "test"},
    )
    assert response.status_code == 200, response.text
    for index in range(240):
        store.append_event(
            engagement_id,
            event_type="agent_runtime.task_heartbeat",
            actor="worker",
            payload={"schema_version": "netsec.test/1", "index": index},
        )

    assert _cancelled(client, engagement_id) is True


def test_cancelling_a_project_retires_its_runtime_tasks_and_rejects_claims() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-lifecycle-runtime-cancel-1"
    assert (
        client.post(
            "/engagements",
            json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
        ).status_code
        == 200
    )
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "must stop with the project",
            "objective": "verify project cancellation reaches durable tasks",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    assert created.status_code == 200, created.text
    task_id = created.json()["task"]["task_id"]
    cancelled = client.post(
        f"/engagements/{engagement_id}/lifecycle:cancel",
        json={"actor_id": "operator", "reason": "stop everything"},
    )
    assert cancelled.status_code == 200, cancelled.text
    assert task_id in cancelled.json()["cancelled_task_ids"]

    snapshot = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    task = next(item for item in snapshot["tasks"] if item["task_id"] == task_id)
    assert task["status"] == "cancelled"
    assert task["blockers"] == ["engagement_cancelled"]

    claim = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "worker-a",
            "worker_id": "worker-a",
        },
    )
    assert claim.status_code == 400
    assert "engagement_cancelled" in claim.json()["detail"]


def test_cancelling_one_runtime_task_is_durable_and_cannot_be_claimed() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-task-cancel-durable-1"
    assert (
        client.post(
            "/engagements",
            json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
        ).status_code
        == 200
    )
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "cancelled lane stays cancelled",
            "objective": "verify task cancellation survives projection rebuild",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    assert created.status_code == 200, created.text
    task_id = created.json()["task"]["task_id"]
    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "worker-a",
            "worker_id": "worker-a",
        },
    )
    assert claimed.status_code == 200, claimed.text
    lease_id = claimed.json()["task"]["lease"]["lease_id"]

    cancelled = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:cancel",
        json={"actor_id": "operator", "reason": "superseded by direct Host"},
    )
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["task"]["status"] == "cancelled"

    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    update = next(
        event
        for event in events
        if event["event_type"] == "agent_runtime.task_updated"
        and event["payload"]["task_id"] == task_id
        and event["payload"]["update"]["status"] == "cancelled"
    )
    assert update["payload"]["update"]["blockers"] == ["task_cancelled"]

    late_worker_report = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "actor_id": "worker-a",
            "lease_id": lease_id,
            "worker_id": "worker-a",
            "holder_id": "worker-a",
            "status": "deferred",
            "summary": "worker stopped after cancellation",
            "next_action": "retain for recovery",
            "blockers": ["worker_stopped"],
            "release_lease": True,
        },
    )
    assert late_worker_report.status_code == 200, late_worker_report.text
    assert late_worker_report.json()["task"]["status"] == "cancelled"
    assert any(
        event["event_type"] == "agent_runtime.worker_report_rejected"
        for event in late_worker_report.json()["events"]
    )

    claim = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "worker-a",
            "worker_id": "worker-a",
        },
    )
    assert claim.status_code == 200
    assert claim.json()["claimed"] is False
