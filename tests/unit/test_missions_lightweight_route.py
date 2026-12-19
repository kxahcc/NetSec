from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from fastapi.testclient import TestClient  # noqa: E402

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.app import create_app  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    HostRunRecord,
    MissionType,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
)


def test_missions_lightweight_route_returns_task_catalog() -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-light-route",
            root_domains=("example.test",),
        )
    )
    client = TestClient(create_app(store=store, enable_background_services=False))

    response = client.get("/missions?lightweight=true")

    assert response.status_code == 200, response.text
    missions = response.json()["missions"]
    assert len(missions) >= 1
    assert missions[0]["engagement_id"] == "eng-light-route"
    assert missions[0]["mission_type"]
    assert missions[0]["title"]
    selected_events = store.list_events_by_types_globally(("engagement.created",))
    assert len(selected_events) == 1
    assert selected_events[0].engagement_id == "eng-light-route"


def test_engagements_lightweight_route_returns_project_catalog() -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-projects-light",
            root_domains=("example.test",),
        )
    )
    client = TestClient(create_app(store=store, enable_background_services=False))

    response = client.get("/engagements?lightweight=true")

    assert response.status_code == 200, response.text
    engagements = response.json()["engagements"]
    assert len(engagements) == 1
    assert engagements[0]["engagement_id"] == "eng-projects-light"
    assert engagements[0]["current_phase"]
    assert engagements[0]["scope_snapshot"]["allowed_roots"] == ["example.test"]


def test_host_cancellation_invalidates_all_task_catalogs() -> None:
    store = InMemoryControlPlaneStore()
    project_record = store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-host-catalog-cache",
            root_domains=("example.test",),
        )
    )
    run_id = "host-catalog-cache"
    store.create_host_run(
        HostRunRecord(
            run_id=run_id,
            engagement_id=project_record.engagement_id,
            handoff=PentestHandoff(
                handoff_id="handoff-catalog-cache",
                source_package_id="pkg-catalog-cache",
                target=PentestTarget(
                    asset_id="asset-catalog-cache",
                    host="example.test",
                ),
                approved_asset_ids=("asset-catalog-cache",),
                scope_snapshot=project_record.scope_snapshot,
                run_isolation=RunIsolation(
                    run_namespace=run_id,
                    evidence_namespace="evidence-catalog-cache",
                    approval_queue_id="approval-catalog-cache",
                ),
            ),
        ),
        actor="operator",
    )
    client = TestClient(create_app(store=store, enable_background_services=False))

    before = client.get("/missions?lightweight=true")
    assert before.status_code == 200, before.text
    assert client.get("/agent-conversations?include_archived=true").status_code == 200
    assert client.get("/engagements?lightweight=true").status_code == 200
    host_before = next(
        mission
        for mission in before.json()["missions"]
        if mission["mission_type"] == MissionType.HOST_PENTEST.value
    )
    assert host_before["status"] == "planned"

    cancelled = client.post(
        f"/engagements/{project_record.engagement_id}/host-runs/{run_id}:cancel",
        json={
            "actor_id": "operator",
            "reason": "cache freshness regression",
            "terminate_process": False,
        },
    )
    assert cancelled.status_code == 200, cancelled.text

    after = client.get("/missions?lightweight=true")
    assert after.status_code == 200, after.text
    host_after = next(
        mission
        for mission in after.json()["missions"]
        if mission["mission_type"] == MissionType.HOST_PENTEST.value
    )
    assert host_after["status"] == "cancelled"

    conversations = client.get("/agent-conversations?include_archived=true")
    assert conversations.status_code == 200, conversations.text
    host_conversations = [
        conversation
        for conversation in conversations.json()["conversations"]
        if conversation.get("host_run_id") == run_id
        or conversation.get("conversation_id")
        == cancelled.json()["host_run"].get("conversation_id")
    ]
    assert host_conversations, conversations.text
    assert all(conversation["status"] == "cancelled" for conversation in host_conversations)

    engagements = client.get("/engagements?lightweight=true")
    assert engagements.status_code == 200, engagements.text
    project = next(
        engagement
        for engagement in engagements.json()["engagements"]
        if engagement["engagement_id"] == project_record.engagement_id
    )
    assert project["metrics"]["cancelled_host_run_count"] == 1
