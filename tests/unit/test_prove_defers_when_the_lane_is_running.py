"""The prove role does not re-run the experiment for an obligation the lane already has."""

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
    _with_obligation_roles,
)
from netsec_control_plane.obligation_runtime import obligation_ledger_from_events  # noqa: E402
from netsec_control_plane.obligations import ObligationKey, ObligationLedger  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


class _Store:
    def __init__(self, runs=None, events=None) -> None:
        self._runs = list(runs or [])
        self._events = list(events or [])

    def list_host_runs(self, engagement_id):
        return self._runs

    def list_events(self, engagement_id):
        return self._events


class _RunningRun:
    run_id = "host_run_1"
    status = SimpleNamespace(value="running")


class _TerminalRun:
    run_id = "host_run_done"
    status = SimpleNamespace(value="succeeded")


def _class_ledger():
    key = ObligationKey.build(
        domain="web", unit_kind="input", endpoint="http://dvwa/login.php",
        name="id", claim_class="sqli",
    )
    return ObligationLedger.from_items([{"key": key, "origin": "enumeration"}])


def test_prove_defers_immediately_when_the_lane_is_running(monkeypatch):
    ledger = _class_ledger()
    record = next(iter(ledger.records.values()))
    import netsec_control_plane.obligation_runtime as obligation_runtime
    monkeypatch.setattr(
        obligation_runtime,
        "obligation_ledger_from_events",
        lambda events: ledger,
    )
    store = _Store(runs=[_RunningRun()])
    state = NetSecAgentGlobalState(
        engagement_id="eng-1",
        metadata={"current_obligation_id": record.obligation_id},
    )
    experiment_calls: list = []

    def base_caller(call, state):
        experiment_calls.append(str(getattr(call, "node_id", "")))
        return SimpleNamespace(node_id="prove", status="completed", state_patch={})

    guarded = _with_obligation_roles(
        base_caller, store=store, engagement_id="eng-1",
    )
    result = guarded(SimpleNamespace(node_id="prove", graph_node_id="prove"), state)

    assert result.status == "deferred"
    assert "already running" in str(result.notes[0])
    assert not experiment_calls, "the base caller (experiment path) was invoked"


def test_prove_still_runs_when_all_runs_are_terminal(monkeypatch):
    ledger = _class_ledger()
    record = next(iter(ledger.records.values()))
    import netsec_control_plane.obligation_runtime as obligation_runtime
    monkeypatch.setattr(
        obligation_runtime,
        "obligation_ledger_from_events",
        lambda events: ledger,
    )
    store = _Store(runs=[_TerminalRun()])
    state = NetSecAgentGlobalState(
        engagement_id="eng-1",
        metadata={"current_obligation_id": record.obligation_id},
    )

    def handoff(selected, actor, reason):
        return ("host_run_new",)

    guarded = _with_obligation_roles(
        lambda call, state: SimpleNamespace(
            node_id="prove", status="completed", state_patch={}
        ),
        store=store, engagement_id="eng-1", handoff_fn=handoff,
    )
    result = guarded(SimpleNamespace(node_id="prove", graph_node_id="prove"), state)
    assert result.status != "deferred" or "already running" not in str(
        getattr(result, "notes", ("",))
    )
