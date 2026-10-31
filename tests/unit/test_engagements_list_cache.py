from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402


def test_engagements_list_cache_serves_and_invalidates() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000)))

    empty = client.get("/engagements")
    assert empty.status_code == 200
    assert empty.json()["engagements"] == []

    created = client.post(
        "/engagements",
        json={"root_domains": ["example.test"], "risk_mode": "safe_mode", "demo_mode": False},
    )
    assert created.status_code == 200

    listed = client.get("/engagements")
    assert listed.status_code == 200
    assert len(listed.json()["engagements"]) == 1

    # Cache hit path must not raise UnboundLocalError.
    again = client.get("/engagements")
    assert again.status_code == 200
    assert len(again.json()["engagements"]) == 1


def test_daemon_engagement_list_batches_scheduler_reads() -> None:
    class CountingStore:
        def __init__(self) -> None:
            self.inner = InMemoryControlPlaneStore()
            self.global_host_run_reads = 0
            self.batch_signature_reads = 0
            self.single_signature_reads = 0
            self.recent_event_reads = 0
            self.global_latest_event_reads = 0

        def __getattr__(self, name: str):
            return getattr(self.inner, name)

        def list_host_runs_globally(self):
            self.global_host_run_reads += 1
            return self.inner.list_host_runs_globally()

        def event_ledger_signatures(self):
            self.batch_signature_reads += 1
            return {
                record.engagement_id: (0, 0)
                for record in self.inner.list_engagements()
            }

        def event_ledger_signature(self, engagement_id: str):
            self.single_signature_reads += 1
            return self.inner.event_ledger_signature(engagement_id)

        def list_recent_events(self, engagement_id: str, **kwargs):
            self.recent_event_reads += 1
            return self.inner.list_recent_events(engagement_id, **kwargs)

        def list_latest_events_by_type_globally(self, event_type: str):
            self.global_latest_event_reads += 1
            return self.inner.list_latest_events_by_type_globally(event_type)

    store = CountingStore()
    client = TestClient(create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000)))
    for index in range(3):
        created = client.post(
            "/engagements",
            json={"root_domains": [f"example-{index}.test"], "risk_mode": "safe_mode"},
        )
        assert created.status_code == 200

    listed = client.get("/engagements?daemon=1")
    assert listed.status_code == 200
    assert len(listed.json()["engagements"]) == 3
    assert store.global_host_run_reads == 1
    assert store.batch_signature_reads == 1
    assert store.single_signature_reads == 0
    assert store.recent_event_reads == 0
    assert store.global_latest_event_reads == 4

    cached = client.get("/engagements?daemon=1")
    assert cached.status_code == 200
    assert len(cached.json()["engagements"]) == 3
    # Even if a TTL refresh runs, it must use the batched scheduler reads.
    assert store.single_signature_reads == 0
    assert store.recent_event_reads == 0


def test_daemon_summary_exposes_open_mode_handoff_readiness() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000)))
    created = client.post(
        "/engagements",
        json={"root_domains": ["example.test"], "risk_mode": "open_mode"},
    )
    assert created.status_code == 200
    engagement_id = created.json()["engagement_id"]
    store.append_event(
        engagement_id,
        event_type="agent_framework.graph_run",
        actor="runtime",
        payload={
            "status": "waiting_worker",
            "current_phase": "stage1_summary",
            "final_state": {
                "metadata": {"stage2_ready_asset_ids": ["asset-url-1"]},
            },
        },
    )

    listed = client.get("/engagements?daemon=1")

    assert listed.status_code == 200
    summary = next(
        row
        for row in listed.json()["engagements"]
        if row["engagement_id"] == engagement_id
    )
    assert summary["current_phase"] == "stage1_summary"
    assert summary["ready_for_handoff"] is True
