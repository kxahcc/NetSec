"""The task lifecycle paths publish codes, not platform sentences.

Cancelling a Host mission or superseding a Stage-1 enrichment lane used to write English
narration into the task's next step, which a Chinese console then showed verbatim (ledger
C.150, domain D1).  These two producers only fire inside a real run's lifecycle, so the
reading that proves the change is the payload they record -- captured here with a fake store.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane import app as control_plane_app  # noqa: E402


class _Store:
    def __init__(self) -> None:
        self.events: list[dict] = []

    def append_event(self, engagement_id, **kwargs):  # noqa: ANN001, ANN003
        self.events.append({"engagement_id": engagement_id, **kwargs})
        return SimpleNamespace(event_id=f"evt-{len(self.events)}")


def _task(**overrides):  # noqa: ANN003, ANN201
    base = {
        "task_id": "task-1",
        "host_run_id": None,
        "worker_kind": "safe_validation",
        "status": "ready",
        "lease": None,
        "attempt_count": 0,
        "mission_id": "mission-1",
        "conversation_id": "conv-1",
        "graph_run_id": "graph-1",
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def test_a_superseded_enrichment_lane_records_a_code(monkeypatch) -> None:
    store = _Store()
    claimed = _task(task_id="task-claimed", lease={"status": "released"}, attempt_count=2)
    never_claimed = _task(task_id="task-fresh")
    monkeypatch.setattr(
        control_plane_app,
        "current_engagement_agent_runtime",
        lambda *args, **kwargs: SimpleNamespace(tasks=(claimed, never_claimed)),
    )

    cancelled = control_plane_app._cancel_superseded_stage1_tasks(
        "eng-test", active_model_config_store=None, active_store=store
    )

    assert cancelled == ("task-claimed", "task-fresh")
    recorded = {
        event["payload"]["task_id"]: event["payload"]["update"]["next_action"]
        for event in store.events
    }
    assert recorded == {
        "task-claimed": "superseded_by_stage2",
        "task-fresh": "superseded_by_stage2_before_claim",
    }


def test_a_superseded_web_surface_lane_records_a_code(monkeypatch) -> None:
    store = _Store()
    task = _task(worker_kind="web_surface")
    monkeypatch.setattr(
        control_plane_app,
        "current_engagement_agent_runtime",
        lambda *args, **kwargs: SimpleNamespace(tasks=(task,)),
    )

    cancelled = control_plane_app._cancel_superseded_stage1_tasks(
        "eng-test", active_model_config_store=None, active_store=store
    )

    assert cancelled == ("task-1",)
    assert store.events[0]["payload"]["update"]["next_action"] == "superseded_by_stage2_before_claim"


def test_a_cancelled_host_mission_records_a_code(monkeypatch) -> None:
    store = _Store()
    monkeypatch.setattr(
        control_plane_app,
        "current_engagement_agent_runtime",
        lambda *args, **kwargs: SimpleNamespace(tasks=(_task(host_run_id="run-1"),)),
    )

    cancelled = control_plane_app._cancel_host_runtime_tasks(
        SimpleNamespace(engagement_id="eng-test", run_id="run-1"),
        actor_id="operator",
        reason="operator cancelled the run",
        active_model_config_store=None,
        active_store=store,
    )

    assert cancelled == ("task-1",)
    update = store.events[0]["payload"]["update"]
    assert update["next_action"] == "host_mission_cancelled"
    # The reason stays machine-readable; the console phrases both.
    assert update["blockers"] == ["host_run_cancelled"]
    assert update["metadata"]["cancellation_reason"] == "operator cancelled the run"
