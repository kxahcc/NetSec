"""Process-local caches must not retain full event ledgers."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import app as control_plane_app  # noqa: E402


def test_mission_projection_cache_does_not_retain_events(monkeypatch) -> None:
    engagement_id = "eng-cache-no-events"
    events = (SimpleNamespace(event_id="evt-1", payload={}),)

    class Store:
        @staticmethod
        def get_engagement(engagement_id: str) -> SimpleNamespace:
            return SimpleNamespace(engagement_id=engagement_id)

        @staticmethod
        def list_assets(engagement_id: str) -> tuple[()]:
            return ()

        @staticmethod
        def get_web_assessment(engagement_id: str) -> None:
            return None

        @staticmethod
        def list_host_runs(engagement_id: str) -> tuple[()]:
            return ()

        @staticmethod
        def event_ledger_signature(engagement_id: str) -> tuple[int, int]:
            return (1, 1)

        @staticmethod
        def list_events(engagement_id: str) -> tuple[SimpleNamespace]:
            return events

    class ViewCache:
        def mark_stale(self) -> None:
            return None

    monkeypatch.setattr(
        control_plane_app,
        "build_current_engagement_agent_runtime",
        lambda **kwargs: "runtime-snapshot",
    )
    monkeypatch.setattr(
        control_plane_app,
        "build_mission_control_projection",
        lambda **kwargs: "mission-projection",
    )

    try:
        projection, no_events = control_plane_app._current_mission_projection(
            engagement_id,
            include_events=False,
            active_model_config_store=SimpleNamespace(),
            active_store=Store,
            conversations_view_cache=ViewCache(),
            missions_view_cache=ViewCache(),
        )
        assert projection == "mission-projection"
        assert no_events == ()
        assert len(control_plane_app._mission_projection_cache[engagement_id]) == 3

        projection, current_events = control_plane_app._current_mission_projection(
            engagement_id,
            include_events=True,
            active_model_config_store=SimpleNamespace(),
            active_store=Store,
            conversations_view_cache=ViewCache(),
            missions_view_cache=ViewCache(),
        )
        assert projection == "mission-projection"
        assert current_events is events
    finally:
        control_plane_app._mission_projection_cache.pop(engagement_id, None)
