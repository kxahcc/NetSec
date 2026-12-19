"""The primary lane's start is a record, not something a reader derives.

The Host lane writes ``mission.created`` / ``conversation.created`` / ``graph_run.created``
when it is built, so its start is a fact with a time.  The primary (Recon) lane's start was
only ever derived from sessions and task events, so it had no recorded time: measured on the
fifth acceptance run the sidebar showed the Recon session created at 15:52 while the Host
session it precedes was created at 13:05 -- the two stages ordered backwards.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from fastapi.testclient import TestClient  # noqa: E402

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.mission_identity import (  # noqa: E402
    runtime_conversation_id,
    stage1_mission_id,
)
from netsec_control_plane.missions import record_primary_lane_creation  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)


def test_creation_writes_the_three_records_with_the_projections_own_ids() -> None:
    store = InMemoryControlPlaneStore()
    record = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-primary", root_domains=["example.test"]),
        owner_user_id="tester",
    )

    events = record_primary_lane_creation(store, engagement=record, actor="operator")

    assert [event.event_type for event in events] == [
        "mission.created",
        "conversation.created",
        "graph_run.created",
    ]
    mission = events[0].payload["mission"]
    conversation = events[1].payload["conversation"]
    assert mission["mission_id"] == stage1_mission_id("eng-primary")
    assert mission["mission_type"] == "web_asset"
    assert conversation["conversation_id"] == runtime_conversation_id("eng-primary", "supervisor")
    # The time is the engagement's, not the moment somebody looked.
    recorded = mission["created_at"].replace("Z", "+00:00")
    assert recorded == record.created_at.isoformat()
    assert conversation["created_at"] == mission["created_at"]


def test_creation_does_not_write_a_second_lane_on_a_second_call() -> None:
    store = InMemoryControlPlaneStore()
    record = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-once", root_domains=["example.test"]),
        owner_user_id="tester",
    )

    record_primary_lane_creation(store, engagement=record, actor="operator")
    again = record_primary_lane_creation(store, engagement=record, actor="operator")

    assert again == ()
    created = [event for event in store.list_events("eng-once") if event.event_type == "conversation.created"]
    assert len(created) == 1


def test_the_projection_still_shows_one_primary_mission() -> None:
    """The recorded lane must be the *same* lane the projection derives, not a second one."""

    store = InMemoryControlPlaneStore()
    record = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-single", root_domains=["example.test"]),
        owner_user_id="tester",
    )
    record_primary_lane_creation(store, engagement=record, actor="operator")
    client = TestClient(create_app(store=store))

    payload = client.get("/engagements/eng-single/missions").json()

    missions = payload.get("missions") or []
    assert len(missions) == 1, missions
    assert missions[0]["mission_id"] == stage1_mission_id("eng-single")


def test_the_api_creation_path_records_it(tmp_path: Path) -> None:
    store = InMemoryControlPlaneStore()
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "model-provider.json",
        secret_path=tmp_path / "model-provider.env",
        environ={},
    )
    client = TestClient(create_app(store=store, model_config_store=model_store))

    created = client.post(
        "/operator-intake:commit",
        json={
            "message": "assess http://127.0.0.1:9100/",
            "actor_id": "operator",
            "seed_candidate_assets": True,
            "wait_for_graph": False,
        },
    )
    assert created.status_code in {200, 201}, created.text
    body = created.json()
    engagement_id = body.get("engagement_id") or (body.get("engagement") or {}).get("engagement_id")
    assert engagement_id, body

    types = [event.event_type for event in store.list_events(engagement_id)]
    assert "mission.created" in types, types
    assert "conversation.created" in types, types
