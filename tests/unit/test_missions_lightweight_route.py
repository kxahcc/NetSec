from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from fastapi.testclient import TestClient  # noqa: E402

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.app import create_app  # noqa: E402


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
