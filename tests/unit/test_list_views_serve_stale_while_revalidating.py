"""A cached list view must not make the request pay its rebuild.

Measured on the live console (2026-09-21): ``/engagements`` took 17.7s, ``/missions`` 15.9s and
``/agent-conversations`` 15.4s to rebuild across 27 projects, while their TTLs are 10-15s -- so
the console stalled on a rebuild almost every time a page opened.  The caches also *dropped*
the expired entry, so there was nothing stale to serve.

Three pins, each of which fails without its fix:

1. a fresh value is served without rebuilding;
2. an expired value is served at once and the rebuild happens behind the request;
3. with nothing cached, the first call still builds (there is nothing to serve).
"""

from __future__ import annotations

import time

from netsec_control_plane.app_models import _AppScopedViewCache


def _wait_for(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_a_fresh_value_is_served_without_rebuilding() -> None:
    cache = _AppScopedViewCache(max_age_seconds=60.0)
    cache.set("k", "first")
    calls: list[str] = []

    result = cache.serve("k", lambda: calls.append("rebuilt") or "second")

    assert result == "first"
    assert calls == [], "a fresh view was rebuilt anyway"


def test_a_stale_value_is_served_at_once_and_refreshed_behind_the_request() -> None:
    cache = _AppScopedViewCache(max_age_seconds=0.05)
    cache.set("k", "stale")
    time.sleep(0.1)
    calls: list[str] = []

    started = time.monotonic()
    result = cache.serve("k", lambda: calls.append("rebuilt") or "fresh")
    elapsed = time.monotonic() - started

    assert result == "stale", "the request should have been served the stale view"
    assert elapsed < 0.05, f"the stale view was not served at once ({elapsed:.3f}s)"
    assert _wait_for(lambda: calls == ["rebuilt"]), "no background refresh was started"
    assert _wait_for(lambda: cache.get("k") == "fresh"), (
        "the refreshed value was not stored"
    )


def test_the_first_call_still_builds_in_request() -> None:
    cache = _AppScopedViewCache(max_age_seconds=60.0)

    result = cache.serve("k", lambda: "built")

    assert result == "built"
    assert cache.get("k") == "built"


def test_marking_stale_keeps_the_value_for_the_next_request() -> None:
    cache = _AppScopedViewCache(max_age_seconds=60.0)
    cache.set("k", "old")
    calls: list[str] = []

    cache.mark_stale()
    started = time.monotonic()
    result = cache.serve("k", lambda: calls.append("rebuilt") or "new")
    elapsed = time.monotonic() - started

    assert result == "old", "a stale projection should not clear its cached list view"
    assert elapsed < 0.05, (
        f"the stale list view was rebuilt synchronously ({elapsed:.3f}s)"
    )
    assert _wait_for(lambda: calls == ["rebuilt"]), (
        "the stale list view was not refreshed in background"
    )
    assert _wait_for(lambda: cache.get("k") == "new")


def test_the_three_list_routes_go_through_the_stale_path() -> None:
    """Wiring pin: the cache is useless if the routes still call ``get``/``set`` directly."""

    from pathlib import Path

    root = (
        Path(__file__).resolve().parents[2]
        / "services"
        / "control_plane"
        / "netsec_control_plane"
    )
    for filename, key in (
        ("route_engagements_misc.py", "engagements_view_cache.serve("),
        ("route_missions.py", "missions_view_cache.serve("),
        ("route_agent_conversations.py", "conversations_view_cache.serve("),
    ):
        source = (root / filename).read_text(encoding="utf-8")
        assert key in source, f"{filename} does not serve stale while revalidating"


def test_projection_recompute_marks_list_views_stale_instead_of_clearing_them() -> None:
    """Wiring pin: a projection refresh must not recreate the synchronous rebuild."""

    from pathlib import Path

    source = (
        Path(__file__).resolve().parents[2]
        / "services"
        / "control_plane"
        / "netsec_control_plane"
        / "mission_report_projection.py"
    ).read_text(encoding="utf-8")
    assert "conversations_view_cache.mark_stale()" in source
    assert "missions_view_cache.mark_stale()" in source
    assert "engagements_view_cache.mark_stale()" in source
    assert "daemon_engagements_view_cache.mark_stale()" in source


def test_cold_start_warms_the_two_global_list_caches() -> None:
    """Wiring pin: warming projections alone leaves the first list request cold."""

    from pathlib import Path

    source = (
        Path(__file__).resolve().parents[2]
        / "services"
        / "control_plane"
        / "netsec_control_plane"
        / "app_cold_start.py"
    ).read_text(encoding="utf-8")
    assert "missions_view_cache.set(" in source
    assert "conversations_view_cache.set(" in source


def test_knowledge_catalog_uses_the_stale_path() -> None:
    """Wiring pin: the catalog must not rebuild synchronously after TTL expiry."""

    from pathlib import Path

    source = (
        Path(__file__).resolve().parents[2]
        / "services"
        / "control_plane"
        / "netsec_control_plane"
        / "route_knowledge.py"
    ).read_text(encoding="utf-8")
    assert "knowledge_catalog_view_cache.serve(" in source
    assert "knowledge:reconciliation:system" in source
