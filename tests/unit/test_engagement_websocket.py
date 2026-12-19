from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from netsec_control_plane.engagement_websocket import (  # noqa: E402
    register_engagement_event_websocket,
)


def test_websocket_closes_explicitly_when_idle_timeout_is_zero() -> None:
    store = SimpleNamespace(
        get_engagement=lambda engagement_id: object(),
        list_events=lambda engagement_id: [],
    )
    runtime = SimpleNamespace(
        active_settings=SimpleNamespace(auth_enabled=False),
        active_store=store,
    )
    app = FastAPI()
    register_engagement_event_websocket(app, lambda: runtime)

    with TestClient(app) as client:
        with client.websocket_connect(
            "/engagements/e-1/events:ws?idle_timeout_seconds=0"
        ) as websocket:
            opened = websocket.receive_json()
            closed = websocket.receive_json()

    assert opened == {
        "type": "stream_opened",
        "engagement_id": "e-1",
        "cursor": None,
        "transport": "websocket",
    }
    assert closed == {
        "type": "stream_closed",
        "engagement_id": "e-1",
        "cursor": None,
        "sent_count": 0,
        "reason": "idle_timeout",
    }
