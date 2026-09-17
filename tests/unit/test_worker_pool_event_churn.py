"""F58: re-asserting the same pool configuration is not a new fact.

The daemon PUTs the pool policy every poll; the endpoint appended an event each
time, which is how 2032 ``worker_pool_configured`` events accumulated across 21
engagements -- including dozens of identical re-assertions every few minutes for
a day after a run had reached a terminal state.
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402


def _client():
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-pool-churn"
    created = client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    assert created.status_code == 200, created.text
    return client, store, engagement_id


def _configure(client: TestClient, engagement_id: str, **overrides) -> dict:
    body = {
        "actor_id": "embedded_agent_worker",
        "enabled": True,
        "paused": False,
        "reason": "engagement completed: every Host run is terminal and no claimable task remains",
    }
    body.update(overrides)
    response = client.put(f"/engagements/{engagement_id}/agent-runtime/worker-pool", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _pool_events(store, engagement_id: str) -> list[str]:
    return [
        str(event.event_id)
        for event in store.list_events(engagement_id)
        if str(event.event_type or "") == "agent_runtime.worker_pool_configured"
    ]


def test_an_identical_reassertion_reuses_the_previous_event() -> None:
    client, store, engagement_id = _client()
    # Creating a non-demo engagement auto-enables the pool: that one is a real
    # fact and stays.  The churn this test is about is the re-assertions after it.
    seeded = len(_pool_events(store, engagement_id))
    assert seeded == 1
    first = _configure(client, engagement_id)
    second = _configure(client, engagement_id)
    third = _configure(client, engagement_id)

    events = _pool_events(store, engagement_id)
    assert len(events) == seeded + 1, events
    assert second["event"]["event_id"] == first["event"]["event_id"]
    assert third["event"]["event_id"] == first["event"]["event_id"]
    # The status is still computed and returned on every call.
    assert second["policy"]["enabled"] is True


def test_a_real_change_still_records_an_event() -> None:
    client, store, engagement_id = _client()
    seeded = len(_pool_events(store, engagement_id))
    _configure(client, engagement_id)
    # A different reason (pause / stop / budget) is a new fact.
    _configure(client, engagement_id, reason="engagement cost budget exhausted")
    # A different policy is a new fact.
    _configure(client, engagement_id, reason="engagement cost budget exhausted", paused=True)

    assert len(_pool_events(store, engagement_id)) == seeded + 3
