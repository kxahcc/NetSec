"""A mission that has stopped working keeps the reading it had when it stopped (C.59b).

Mission coverage is derived from the engagement's live event log, so without a snapshot a
*finished* mission's numbers move as its sibling lane records more -- the same mission reads
95% one day and 90% the next, and two runs cannot be compared.  The snapshot is written once,
when the graph run stops for good, and the reading a finished mission publishes is that
snapshot.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from fastapi.testclient import TestClient  # noqa: E402
from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.agent_framework_bridge import _freeze_mission_coverage_once  # noqa: E402
from netsec_control_plane.obligation_runtime import (  # noqa: E402
    MISSION_COVERAGE_EVENT,
    mission_coverage_payload,
)
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402

ENGAGEMENT = "eng-freeze-1"
MISSION = "mission-freeze-a"


def _observation(url: str, mission_id: str) -> dict:
    return {
        "event_type": "agent_runtime.tool_call_completed",
        "payload": {"tool_id": "curl_http_probe", "arguments_preview": {"url": url}},
        "mission_id": mission_id,
    }


def _store_with(*events: dict) -> InMemoryControlPlaneStore:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    client.post(
        "/engagements",
        json={"engagement_id": ENGAGEMENT, "root_domains": ["example.test"]},
    )
    for event in events:
        store.append_event(
            ENGAGEMENT,
            event_type=event["event_type"],
            actor="test",
            mission_id=event.get("mission_id"),
            payload=event["payload"],
        )
    return store


def _graph_run(*, status: str = "completed", dry_run: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        status=status,
        dry_run=dry_run,
        final_state=SimpleNamespace(mission_id=MISSION, graph_run_id="graph_run_freeze_1"),
    )


def _snapshots(store: InMemoryControlPlaneStore) -> list[dict]:
    return [
        event.payload
        for event in store.list_events(ENGAGEMENT)
        if event.event_type == MISSION_COVERAGE_EVENT
    ]


def test_the_snapshot_counts_only_its_own_mission() -> None:
    store = _store_with(
        _observation("http://example.test/a", MISSION),
        _observation("http://example.test/b", "mission-other"),
    )

    payload = mission_coverage_payload(
        engagement_id=ENGAGEMENT,
        mission_id=MISSION,
        graph_run_id="graph_run_freeze_1",
        graph_run_status="completed",
        events=tuple(store.list_events(ENGAGEMENT)),
    )

    assert payload["summary"]["obligation_total"] == 1
    assert payload["mission_id"] == MISSION
    assert payload["graph_run_status"] == "completed"


def test_one_snapshot_per_mission_and_graph_run() -> None:
    store = _store_with(_observation("http://example.test/a", MISSION))

    _freeze_mission_coverage_once(
        store, ENGAGEMENT, graph_run=_graph_run(), event_type="agent_framework.graph_run"
    )
    _freeze_mission_coverage_once(
        store, ENGAGEMENT, graph_run=_graph_run(), event_type="agent_framework.graph_run"
    )

    assert len(_snapshots(store)) == 1


def test_a_dry_or_resumable_run_freezes_nothing() -> None:
    for run in (
        _graph_run(dry_run=True),
        _graph_run(status="interrupted"),
        _graph_run(status="blocked"),
    ):
        store = _store_with(_observation("http://example.test/a", MISSION))
        _freeze_mission_coverage_once(
            store, ENGAGEMENT, graph_run=run, event_type="agent_framework.graph_run"
        )
        assert _snapshots(store) == [], run.status


def test_a_finished_missions_reading_stops_moving() -> None:
    """The variance fix: a sibling lane's later work no longer rewrites a finished mission."""

    store = _store_with(_observation("http://example.test/a", MISSION))
    _freeze_mission_coverage_once(
        store, ENGAGEMENT, graph_run=_graph_run(), event_type="agent_framework.graph_run"
    )
    client = TestClient(create_app(store=store))

    before = client.get(
        f"/engagements/{ENGAGEMENT}/obligations", params={"mission_id": MISSION}
    ).json()
    # A sibling lane keeps working: the engagement-wide reading must grow, the mission's must
    # not -- and the mission's reading has to say that it is frozen.
    store.append_event(
        ENGAGEMENT,
        event_type="agent_runtime.tool_call_completed",
        actor="test",
        mission_id=MISSION,
        payload={"tool_id": "curl_http_probe", "arguments_preview": {"url": "http://example.test/c"}},
    )
    after = client.get(
        f"/engagements/{ENGAGEMENT}/obligations", params={"mission_id": MISSION}
    ).json()
    wide = client.get(f"/engagements/{ENGAGEMENT}/obligations").json()

    assert before["frozen"] is True and after["frozen"] is True
    assert before["summary"]["obligation_total"] == after["summary"]["obligation_total"] == 1
    assert before["frozen_at"] == after["frozen_at"]
    assert wide["summary"]["obligation_total"] == 2
