"""The report-draft gate: rebuilt when content changed, not on every graph advance.

``_maybe_auto_report_drafts`` decides whether an open draft still matches the run.  Deciding
costs a *full* report rebuild (``current_mission_report`` / ``current_engagement_report``
replay every event and deep-copy the workspace per event), and the graph advance called it
unconditionally.  Measured 2026-09-21: one advance did not finish inside 150s and a single
``/report`` read took 77-120s.

Two pins, each of which fails without its fix:

1. an unchanged event stream returns before the rebuild;
2. a new non-report event re-opens the gate (the pin would otherwise pass by never running it).
"""

from __future__ import annotations

import netsec_control_plane.app as app_module


class _Event:
    def __init__(self, event_id: str, event_type: str) -> None:
        self.event_id = event_id
        self.event_type = event_type


class _Store:
    def __init__(self, events: list[_Event]) -> None:
        self.events = events
        self.reads = 0

    def list_recent_events(self, engagement_id: str, *, limit: int):
        self.reads += 1
        return tuple(self.events[-limit:])


class _Runtime:
    def __init__(self, store: _Store) -> None:
        self.active_store = store


def test_the_watermark_ignores_the_maintenance_own_writes() -> None:
    store = _Store(
        [
            _Event("ev_1", "agent_runtime.task_updated"),
            _Event("ev_2", "report.draft_created"),
            _Event("ev_3", "report.superseded"),
        ]
    )
    assert app_module._report_draft_watermark("eng-x", runtime=_Runtime(store)) == "ev_1"


def test_an_unchanged_stream_returns_before_the_rebuild(monkeypatch) -> None:
    engagement = "eng-x"
    store = _Store([_Event("ev_1", "agent_runtime.task_updated")])
    runtime = _Runtime(store)
    rebuilds: list[str] = []
    _stub_maintenance(monkeypatch, rebuilds)
    app_module._report_draft_watermarks.pop(engagement, None)

    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)
    first = len(rebuilds)
    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)

    assert first == 1, "the first call must actually run the maintenance"
    assert len(rebuilds) == 1, (
        "the second call rebuilt the report again although no non-report event arrived"
    )


def test_a_new_event_re_opens_the_gate(monkeypatch) -> None:
    engagement = "eng-y"
    store = _Store([_Event("ev_1", "agent_runtime.task_updated")])
    runtime = _Runtime(store)
    rebuilds: list[str] = []
    _stub_maintenance(monkeypatch, rebuilds)
    app_module._report_draft_watermarks.pop(engagement, None)

    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)
    store.events.append(_Event("ev_2", "agent_runtime.model_call_completed"))
    app_module._maybe_auto_report_drafts(engagement, runtime=runtime)

    assert len(rebuilds) == 2, "a new event did not re-open the gate"


class _Empty:
    missions: tuple[object, ...] = ()


class _NoRevisions:
    revisions: tuple[object, ...] = ()


def _stub_maintenance(monkeypatch, rebuilds: list[str]) -> None:
    """Replace the two expensive reads with counters, leaving the gate in place."""

    monkeypatch.setattr(
        app_module,
        "current_mission_projection",
        lambda *a, **k: rebuilds.append("projection") or _Empty(),
    )
    monkeypatch.setattr(
        app_module, "_report_lifecycle_projection", lambda *a, **k: _NoRevisions()
    )
