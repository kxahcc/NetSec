"""A batch the platform chose takes what the operator's cap allows, and names the rest.

``deep_test_targets`` is the operator's capacity for deep testing, not a conclusion about
a target.  The lane entry used to hand its whole eligible set to ``select_targets``, which
refuses a batch over the cap -- so one platform-chosen batch larger than the cap failed
the entire lane entry: the run held eligible targets and never opened a Host run, and the
record only said the handoff failed.

Two rules, and they are different on purpose:

* the **platform's own** selection takes what fits the cap and records the deferred
  targets by name (a later batch, or the operator's own pick, can take them);
* an **operator's** explicit selection is never trimmed here -- asking for more than the
  cap is refused where the operator made the request, with a number they can act on.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_agent_framework.state import NetSecAgentGlobalState  # noqa: E402
from netsec_control_plane.agent_framework_bridge import (  # noqa: E402
    HOST_LANE_ENTRY_GAP_EVENT,
    _ensure_host_lane_run,
)
from netsec_v2_contracts import LayeredQuotas  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


class _Store:
    def __init__(self, *, deep_test_targets: int, events: tuple = ()) -> None:
        self._quotas = LayeredQuotas(deep_test_targets=deep_test_targets)
        self._events = list(events)
        self.appended: list[dict] = []
        self.selected_batches: list[tuple] = []

    def get_engagement(self, engagement_id: str):  # noqa: ANN202, ARG002
        return SimpleNamespace(
            scope_snapshot=SimpleNamespace(quotas=self._quotas),
        )

    def list_host_runs(self, engagement_id: str) -> tuple:  # noqa: ANN202, ARG002
        return ()

    def list_events(self, engagement_id: str) -> list:  # noqa: ANN202, ARG002
        return list(self._events)

    def select_targets(self, engagement_id, asset_ids, *, actor_id, reason="", routes=(), **_):  # noqa: ANN001, ANN202, ARG002
        batch = tuple(asset_ids)
        self.selected_batches.append(batch)
        self._events.append(_Event("targets.selected", {"asset_ids": list(batch), "reason": reason}))
        return object()

    def append_event(self, engagement_id, *, event_type, actor, payload=None, **_):  # noqa: ANN001, ANN202, ARG002
        self.appended.append({"event_type": event_type, "actor": actor, "payload": payload or {}})
        return _Event(event_type, payload or {})


def _state(*, ready: tuple[str, ...] = (), selected: tuple[str, ...] = ()) -> NetSecAgentGlobalState:
    return NetSecAgentGlobalState(
        engagement_id="eng-quota-1",
        selected_target_ids=selected,
        metadata={"stage2_ready_asset_ids": list(ready)},
    )


def test_the_platform_batch_is_trimmed_to_the_cap_and_the_rest_is_named() -> None:
    store = _Store(deep_test_targets=2)
    handed: list[tuple] = []

    run_ids, token = _ensure_host_lane_run(
        store=store,
        engagement_id="eng-quota-1",
        state=_state(ready=("asset-1", "asset-2", "asset-3")),
        actor="runtime_dispatcher",
        reason="lane entry",
        handoff_fn=lambda selected, actor, reason: (handed.append(tuple(selected)) or ("host-run-1",)),
    )

    assert token == ""
    assert run_ids == ("host-run-1",)
    assert handed == [("asset-1", "asset-2")], "the platform batch ignored the cap"
    limited = [
        item for item in store.appended if item["payload"].get("token") == "stage2_target_quota_limited"
    ]
    assert len(limited) == 1, store.appended
    assert "asset-3" in limited[0]["payload"]["reason"]
    assert limited[0]["payload"]["selected_asset_ids"] == ["asset-1", "asset-2"]


def test_a_cap_of_zero_opens_no_run_and_says_which_cap_stopped_it() -> None:
    store = _Store(deep_test_targets=0)
    handed: list[tuple] = []

    run_ids, token = _ensure_host_lane_run(
        store=store,
        engagement_id="eng-quota-1",
        state=_state(ready=("asset-1",)),
        actor="runtime_dispatcher",
        reason="lane entry",
        handoff_fn=lambda selected, actor, reason: (handed.append(tuple(selected)) or ("host-run-1",)),
    )

    assert run_ids == () and handed == []
    assert token == "host_lane_target_quota_exhausted"
    tokens = [item["payload"].get("token") for item in store.appended]
    assert tokens[0] == "stage2_target_quota_limited"
    assert tokens[-1] == "host_lane_target_quota_exhausted"
    assert store.selected_batches == [], "a batch over a zero cap was still selected"


def test_an_operators_own_selection_is_not_trimmed_here() -> None:
    store = _Store(deep_test_targets=2)
    handed: list[tuple] = []

    _ensure_host_lane_run(
        store=store,
        engagement_id="eng-quota-1",
        state=_state(selected=("asset-1", "asset-2", "asset-3")),
        actor="operator",
        reason="operator picked three",
        handoff_fn=lambda selected, actor, reason: (handed.append(tuple(selected)) or ("host-run-1",)),
    )

    assert handed == [("asset-1", "asset-2", "asset-3")], (
        "the platform trimmed a selection the operator made; the refusal belongs where "
        "the operator asked, with the cap to act on"
    )
