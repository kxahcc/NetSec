"""Phase 1 closes what it hands off, with the handoff named (C.59b③).

Mapping enumerates more than it can settle: a URL a page referenced but nothing fetched is an
open obligation, and the lane that fetches it is phase 2.  Leaving it open costs three verdict
attempts and then a platform-authored `inconclusive` -- a worse answer than what actually
happened.  The handoff closes those units as `not_attempted`, names the host run in the reason,
and keeps the gap visible (`missing=[no_capability]`); nothing here decides whether a class is
present, and units belonging to other targets are left alone.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from fastapi.testclient import TestClient  # noqa: E402
from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.agent_framework_bridge import _close_handed_off_obligations  # noqa: E402
from netsec_control_plane.obligation_runtime import (  # noqa: E402
    events_of_mission,
    obligation_ledger_from_events,
)
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402

ENGAGEMENT = "eng-handoff-1"
MISSION = "mission-handoff-1"
HOST_RUN = "host_asset_url_1_handoff_deadbeef"


def _observed(url: str) -> dict:
    return {
        "event_type": "agent_runtime.tool_call_completed",
        "payload": {"tool_id": "curl_http_probe", "arguments_preview": {"url": url}},
    }


def _store() -> tuple[InMemoryControlPlaneStore, str]:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    client.post(
        "/engagements",
        json={"engagement_id": ENGAGEMENT, "root_domains": ["example.test"]},
    )
    ingested = client.post(
        f"/engagements/{ENGAGEMENT}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "url",
                    "value": "http://example.test/",
                    "source_id": "test",
                    "source_type": "operator_manual",
                }
            ]
        },
    ).json()
    asset_id = str(ingested["assets"][0]["asset_id"])
    client.post(
        f"/engagements/{ENGAGEMENT}/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    for url in ("http://example.test/vulnerabilities/xss_r", "http://other.test/admin"):
        store.append_event(
            ENGAGEMENT,
            event_type=_observed(url)["event_type"],
            actor="test",
            mission_id=MISSION,
            payload=_observed(url)["payload"],
        )
    return store, asset_id


def test_the_handoff_closes_its_own_units_and_names_the_run() -> None:
    store, asset_id = _store()
    before = obligation_ledger_from_events(store.list_events(ENGAGEMENT))
    assert len(before.open_records()) == 2, [r.key.unit_id for r in before.open_records()]

    closed = _close_handed_off_obligations(
        store=store,
        engagement_id=ENGAGEMENT,
        mission_id=MISSION,
        selected_asset_ids=(asset_id,),
        host_run_ids=(HOST_RUN,),
        actor="test",
    )

    assert closed == 1, closed
    scoped = obligation_ledger_from_events(
        events_of_mission(tuple(store.list_events(ENGAGEMENT)), MISSION)
    )
    handed = next(record for record in scoped.records.values() if "xss_r" in record.key.unit_id)
    assert handed.status == "not_attempted"
    assert handed.terminal is True
    assert list(handed.missing) == ["no_capability"]
    assert HOST_RUN in handed.reason
    assert any("xss_r" in str(row.get("unit")) for row in scoped.gaps())


def test_a_unit_belonging_to_another_target_is_left_open() -> None:
    store, asset_id = _store()

    _close_handed_off_obligations(
        store=store,
        engagement_id=ENGAGEMENT,
        mission_id=MISSION,
        selected_asset_ids=(asset_id,),
        host_run_ids=(HOST_RUN,),
        actor="test",
    )

    ledger = obligation_ledger_from_events(store.list_events(ENGAGEMENT))
    other = next(record for record in ledger.records.values() if "other.test" in record.key.unit_id)
    assert other.terminal is False


def test_entering_the_lane_records_the_handoff_when_the_run_already_exists() -> None:
    """The handoff is a fact about the *targets*, not about who created the run.

    Measured on eng_accept_20260917_dvwa_full_r22 and eng_probe_20260918_s18: both
    engagements have host runs and **zero** ``mission.handoff_recorded`` events,
    because a run that already existed returned from the lane entry before the
    handoff was written -- and the mapping ledger reads that event to close the
    units phase 1 enumerated but never fetched.
    """

    from netsec_agent_framework.state import NetSecAgentGlobalState

    from netsec_control_plane.agent_framework_bridge import _ensure_host_lane_run
    from types import SimpleNamespace

    events: list[dict] = []

    class _Asset:
        def __init__(self) -> None:
            self.asset_id = "asset-1"
            self.value = "http://example.test/"

    class _Run:
        run_id = "host-run-existing"

    class _Store:
        def list_host_runs(self, engagement_id: str):  # noqa: ANN202, ARG002
            return [_Run()]

        def list_assets(self, engagement_id: str):  # noqa: ANN202, ARG002
            return [_Asset()]

        def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
            return list(events)

        def append_event(self, engagement_id, *, event_type, actor="", mission_id=None, payload=None, **kwargs):  # noqa: ANN001, ANN003, ANN202, ARG002
            # The store hands back event *objects*, and the dedupe reads them the
            # same way it will in production.
            events.append(
                SimpleNamespace(
                    event_type=event_type,
                    actor=actor,
                    mission_id=mission_id,
                    payload=dict(payload or {}),
                )
            )

    state = NetSecAgentGlobalState(
        engagement_id=ENGAGEMENT,
        mission_id=MISSION,
        selected_target_ids=("asset-1",),
    )

    runs, failure = _ensure_host_lane_run(
        store=_Store(),
        engagement_id=ENGAGEMENT,
        state=state,
        actor="operator",
        reason="lane entry",
        handoff_fn=None,
    )

    assert runs == ("host-run-existing",) and failure == ""
    assert [event.event_type for event in events] == ["mission.handoff_recorded"]
    assert events[0].payload["hosts"] == ["example.test"]
    assert events[0].payload["host_run_ids"] == ["host-run-existing"]


def test_a_second_entry_does_not_write_a_second_handoff() -> None:
    """Non-vacuous: one fact, one event."""

    from netsec_agent_framework.state import NetSecAgentGlobalState

    from netsec_control_plane.agent_framework_bridge import _ensure_host_lane_run
    from types import SimpleNamespace

    events: list[dict] = []

    class _Asset:
        asset_id = "asset-1"
        value = "http://example.test/"

    class _Run:
        run_id = "host-run-existing"

    class _Store:
        def list_host_runs(self, engagement_id: str):  # noqa: ANN202, ARG002
            return [_Run()]

        def list_assets(self, engagement_id: str):  # noqa: ANN202, ARG002
            return [_Asset()]

        def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
            return list(events)

        def append_event(self, engagement_id, *, event_type, actor="", mission_id=None, payload=None, **kwargs):  # noqa: ANN001, ANN003, ANN202, ARG002
            events.append(
                SimpleNamespace(
                    event_type=event_type,
                    mission_id=mission_id,
                    payload=dict(payload or {}),
                )
            )

    state = NetSecAgentGlobalState(
        engagement_id=ENGAGEMENT,
        mission_id=MISSION,
        selected_target_ids=("asset-1",),
    )
    for _ in range(2):
        _ensure_host_lane_run(
            store=_Store(),
            engagement_id=ENGAGEMENT,
            state=state,
            actor="operator",
            reason="lane entry",
            handoff_fn=None,
        )

    assert [event.event_type for event in events] == ["mission.handoff_recorded"]
