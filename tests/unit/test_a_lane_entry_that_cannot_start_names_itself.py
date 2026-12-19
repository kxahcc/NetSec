"""A Host lane entry that cannot start must be readable afterwards.

The lane entry returns a token that says why it could not start, and the token used to
be droppable: the legacy ``target_selection`` branch that consumed it is unreachable
under the obligation graph, and a handler that returns early records no event.  Measured
on the fifth acceptance run: the target-selection gate chose its targets at 11:55:30, the
first Host run appeared at 13:04:54, and nothing in between said why.

The second half of the same measurement is the gate itself: choosing the targets and
opening the lane are one action (``prepare_host_runs`` / ``return_to_web_assessment`` in
``state.py``), and they were implemented as two halves in two places -- so open mode,
which approves the interrupt directly, only ever ran the first half.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_agent_framework.state import NetSecAgentGlobalState  # noqa: E402
from netsec_v2_contracts import AssetType  # noqa: E402
from netsec_control_plane.agent_framework_bridge import (  # noqa: E402
    HOST_LANE_ENTRY_GAP_EVENT,
    _approve_stage2_target_selection,
    _ensure_host_lane_run,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


class _Store:
    """The smallest store the lane entry touches, plus a record of what it appended."""

    def __init__(self, *, host_runs: tuple = (), events: tuple = (), asset_types: dict | None = None) -> None:
        self._host_runs = tuple(host_runs)
        self._events = list(events)
        self._asset_types = dict(asset_types or {})
        self.appended: list[dict] = []
        self.selected_batches: list[tuple] = []
        self.selected_routes: list[tuple] = []

    def list_host_runs(self, engagement_id: str) -> tuple:
        return self._host_runs

    def list_events(self, engagement_id: str) -> list:
        return list(self._events)

    def get_asset(self, engagement_id: str, asset_id: str):
        asset_type = self._asset_types.get(asset_id)
        if asset_type is None:
            raise KeyError(asset_id)
        return type("_Asset", (), {"asset_id": asset_id, "asset_type": asset_type})()

    def select_targets(
        self,
        engagement_id: str,
        asset_ids,
        *,
        actor_id: str,
        reason: str = "",
        routes=(),
        **_: object,
    ):
        batch = tuple(asset_ids)
        if batch in self.selected_batches:
            # The real store refuses a second decision for the same batch; the fake
            # has to refuse too, or the test would pass over a double selection.
            raise AssertionError("target selection already decided for this batch")
        self.selected_batches.append(batch)
        self.selected_routes.append(tuple(routes))
        # The real store records the decision as an event, and the lane entry reads
        # that record back.  Without it the fake would make the lane entry select twice.
        self._events.append(_Event("targets.selected", {"asset_ids": list(batch), "reason": reason}))
        return object()

    def append_event(self, engagement_id: str, *, event_type: str, actor: str, payload: dict | None = None, **_: object):
        self.appended.append({"event_type": event_type, "actor": actor, "payload": payload or {}})
        return _Event(event_type, payload or {})


def _state(selected: tuple[str, ...] = ("asset-1",)) -> NetSecAgentGlobalState:
    return NetSecAgentGlobalState(engagement_id="eng-1", selected_target_ids=selected)


def test_a_lane_entry_with_no_handoff_fn_records_the_gap() -> None:
    store = _Store()

    run_ids, token = _ensure_host_lane_run(
        store=store,
        engagement_id="eng-1",
        state=_state(),
        actor="runtime_dispatcher",
        reason="test",
        handoff_fn=None,
    )

    assert run_ids == () and token == "host_lane_handoff_unavailable"
    gaps = [item for item in store.appended if item["event_type"] == HOST_LANE_ENTRY_GAP_EVENT]
    assert len(gaps) == 1, store.appended
    assert gaps[0]["payload"]["token"] == "host_lane_handoff_unavailable"
    assert gaps[0]["payload"]["selected_asset_ids"] == ["asset-1"]


def test_a_handoff_that_returns_nothing_records_the_gap() -> None:
    store = _Store()

    run_ids, token = _ensure_host_lane_run(
        store=store,
        engagement_id="eng-1",
        state=_state(),
        actor="runtime_dispatcher",
        reason="test",
        handoff_fn=lambda selected, actor, reason: (),
    )

    assert run_ids == () and token == "host_lane_handoff_returned_no_runs"
    assert [item["payload"]["token"] for item in store.appended] == [
        "host_lane_handoff_returned_no_runs"
    ]


def test_approving_a_selection_both_selects_and_opens_the_lane() -> None:
    """The gate's one action: the two halves cannot drift because they are one call."""

    store = _Store(asset_types={"asset-9": AssetType.URL})
    opened: list[tuple] = []

    def _handoff(selected, actor, reason):
        opened.append(tuple(selected))
        return ("host_run_1",)

    # The one rule: the run's own ready set.  An approved asset that is not ready is not
    # eligible -- the platform no longer hands over everything approved.
    state = NetSecAgentGlobalState(
        engagement_id="eng-1",
        approved_asset_ids=("asset-9",),
        metadata={"stage2_ready_asset_ids": ["asset-9"]},
    )
    result = _approve_stage2_target_selection(
        store=store,
        engagement_id="eng-1",
        state=state,
        actor="runtime_dispatcher",
        reason="open_mode autonomous Stage 2 target selection",
        host_handoff_fn=_handoff,
    )

    assert store.selected_batches == [("asset-9",)], "the targets must be durably selected"
    assert opened == [("asset-9",)], "and the lane must actually be opened"
    assert result["selected_asset_ids"] == ["asset-9"]
    assert result["host_run_ids"] == ["host_run_1"]
    assert result["selection_source"] == "stage2_ready"
    assert result["gap"] == ""


def test_the_batch_carries_each_targets_lane_and_which_reading_chose_it() -> None:
    """``routes`` is where "which lane, and why" lives, so it must not stay empty."""

    store = _Store(asset_types={"asset-url": AssetType.URL, "asset-ip": AssetType.IP})
    state = NetSecAgentGlobalState(
        engagement_id="eng-1",
        approved_asset_ids=("asset-url", "asset-ip"),
        metadata={"stage2_ready_asset_ids": ["asset-url", "asset-ip"]},
    )

    result = _approve_stage2_target_selection(
        store=store,
        engagement_id="eng-1",
        state=state,
        actor="runtime_dispatcher",
        reason="open_mode autonomous Stage 2 target selection",
        host_handoff_fn=lambda selected, actor, reason: ("host_run_1",),
    )

    assert store.selected_routes == [
        (
            {"asset_id": "asset-url", "lane": "web", "reason": "selected by stage2_ready"},
            {"asset_id": "asset-ip", "lane": "host", "reason": "selected by stage2_ready"},
        )
    ], store.selected_routes
    assert result["selection_source"] == "stage2_ready"


def test_an_approved_asset_that_is_not_ready_is_not_handed_over() -> None:
    """The rule that was dropped: "otherwise every approved asset"."""

    store = _Store(asset_types={"asset-approved": AssetType.URL})
    state = NetSecAgentGlobalState(
        engagement_id="eng-1", approved_asset_ids=("asset-approved",)
    )

    result = _approve_stage2_target_selection(
        store=store,
        engagement_id="eng-1",
        state=state,
        actor="runtime_dispatcher",
        reason="test",
        host_handoff_fn=lambda selected, actor, reason: ("host_run_1",),
    )

    assert result == {
        "selected_asset_ids": [],
        "host_run_ids": [],
        "selection_source": "no_ready_target",
        "gap": "stage2_no_eligible_targets",
    }
    assert store.selected_batches == [], "nothing may be selected without a ready reading"


def test_a_ready_set_is_named_as_the_reading_that_chose_the_batch() -> None:
    store = _Store(asset_types={"asset-9": AssetType.URL})
    state = NetSecAgentGlobalState(
        engagement_id="eng-1",
        approved_asset_ids=("asset-approved",),
        metadata={"stage2_ready_asset_ids": ["asset-9"]},
    )

    result = _approve_stage2_target_selection(
        store=store,
        engagement_id="eng-1",
        state=state,
        actor="runtime_dispatcher",
        reason="test",
        host_handoff_fn=lambda selected, actor, reason: ("host_run_1",),
    )

    assert result["selection_source"] == "stage2_ready"
    assert store.selected_batches == [("asset-9",)]


def test_an_approval_with_no_eligible_target_names_the_gap_and_opens_nothing() -> None:
    store = _Store()
    state = NetSecAgentGlobalState(engagement_id="eng-1")

    result = _approve_stage2_target_selection(
        store=store,
        engagement_id="eng-1",
        state=state,
        actor="runtime_dispatcher",
        reason="test",
        host_handoff_fn=lambda selected, actor, reason: ("host_run_1",),
    )

    assert result["gap"] == "stage2_no_eligible_targets"
    assert store.selected_batches == []
    assert result["host_run_ids"] == []
