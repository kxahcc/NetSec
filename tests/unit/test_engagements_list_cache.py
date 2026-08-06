from __future__ import annotations

import sys
from pathlib import Path

import pytest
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
