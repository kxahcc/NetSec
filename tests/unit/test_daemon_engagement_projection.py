from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from fastapi.testclient import TestClient  # noqa: E402

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402


def test_daemon_engagement_projection_is_lightweight_but_sufficient() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    created = client.post(
        "/engagements",
        json={
            "engagement_id": "eng-daemon-projection-1",
            "root_domains": ["example.test"],
            "risk_mode": "open_mode",
        },
    )

    assert created.status_code == 200, created.text
    listed = client.get("/engagements", params={"daemon": "1"})

    assert listed.status_code == 200, listed.text
    rows = listed.json()["engagements"]
    assert len(rows) == 1
    row = rows[0]
    assert row["engagement_id"] == "eng-daemon-projection-1"
    assert row["scope_snapshot"]["risk_mode"] == "open_mode"
    assert row["current_phase"] == "asset_discovery"
    assert row["metrics"]["host_run_count"] == 0
    assert row["metrics"]["running_host_run_count"] == 0
    assert row["worker_pool"] == {"enabled": True, "paused": False}
