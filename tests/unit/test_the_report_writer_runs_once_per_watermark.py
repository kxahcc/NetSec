"""The report writer is launched once per content watermark, not once per advance.

A parked (``paused``) Host run is one of the states that may publish a report, so every
advance during the park launched another model pass: measured 2026-09-21, the same facts
produced "Report Writer Agent generated full mission results report" (and the audit one) on
advance after advance.  Nothing new on the event stream means nothing new to write.

Two pins, each of which fails without its fix:

1. a second launch at the same watermark is refused;
2. a new non-report event lets the next launch through.
"""

from __future__ import annotations

import netsec_control_plane.app as app_module


class _Run:
    def __init__(self, status: str) -> None:
        self.status = status
        self.run_id = "run-1"


class _Event:
    def __init__(self, event_type: str, event_id: str, payload: dict | None = None) -> None:
        self.event_type = event_type
        self.event_id = event_id
        self.payload = payload or {}


class _Store:
    def __init__(self) -> None:
        self.events: list[_Event] = [_Event("agent_runtime.host_run_paused", "ev_1")]
        self.appended: list[str] = []

    def list_host_runs(self, engagement_id: str):
        return (_Run("paused"),)

    def list_events(self, engagement_id: str):
        return tuple(self.events)

    def list_recent_events(self, engagement_id: str, *, limit: int):
        return tuple(self.events[-limit:])

    def append_event(self, engagement_id: str, *, event_type: str, payload=None, **kwargs):
        self.appended.append(event_type)
        self.events.append(_Event(event_type, f"ev_{len(self.events) + 1}", payload))
        return _Event(event_type, f"ev_{len(self.events)}")


class _Runtime:
    def __init__(self, store: _Store) -> None:
        self.active_store = store
        self.report_writer_single_flight: dict[str, object] = {}
        self.report_writer_single_flight_guard = __import__("threading").Lock()


class _ThreadStub:
    """Records launches instead of running the writer (the writer needs a model)."""

    launched: list[str] = []

    def __init__(self, *, target, name: str, daemon: bool) -> None:
        self.target = target
        self.name = name

    def start(self) -> None:
        _ThreadStub.launched.append(self.name)


def test_a_second_launch_at_the_same_watermark_is_refused(monkeypatch) -> None:
    engagement = "eng-writer"
    store = _Store()
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    first = len(_ThreadStub.launched)
    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert first == 1, "the first call must launch the writer"
    assert len(_ThreadStub.launched) == 1, (
        "the writer was launched again for an event stream that had not moved"
    )


def test_completed_writer_watermark_survives_process_restart(monkeypatch) -> None:
    engagement = "eng-writer-restart"
    store = _Store()
    store.events.append(
        _Event(
            "agent_runtime.report_writer_completed",
            "ev_writer_completed",
        )
    )
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert _ThreadStub.launched == []
    assert app_module._report_writer_watermarks[engagement] == "ev_1"


def test_runtime_lifecycle_does_not_move_the_report_watermark(monkeypatch) -> None:
    engagement = "eng-writer-2"
    store = _Store()
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    store.events.append(_Event("agent_runtime.model_call_completed", "ev_2"))
    store.events.append(_Event("agent_runtime.task_updated", "ev_3"))
    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert len(_ThreadStub.launched) == 1, (
        "Agent runtime accounting re-triggered the report writer"
    )


def test_watermark_scans_beyond_report_maintenance_noise(monkeypatch) -> None:
    engagement = "eng-writer-deep-watermark"
    store = _Store()
    store.events.append(_Event("host.asset.observed", "ev_content"))
    store.events.extend(
        _Event("report.draft_created", f"ev_report_{index}")
        for index in range(40)
    )
    runtime = _Runtime(store)

    assert app_module._report_draft_watermark(
        engagement, runtime=runtime
    ) == "ev_content"


def test_report_writer_model_usage_does_not_retrigger_itself(monkeypatch) -> None:
    engagement = "eng-writer-self-event"
    store = _Store()
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    store.events.append(
        _Event(
            "agent_runtime.model_call_completed",
            "ev_writer_model",
            {
                "task_id": "control_plane_hook.report_writer",
                "worker_kind": "report_writer",
            },
        )
    )
    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert len(_ThreadStub.launched) == 1, (
        "report-writer model usage must not move the content watermark"
    )


def test_scheduler_plumbing_does_not_move_the_watermark(monkeypatch) -> None:
    """An advance is not news: the writer must not re-run because the graph ticked."""

    engagement = "eng-writer-3"
    store = _Store()
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    first = len(_ThreadStub.launched)
    for plumbing in (
        "agent_framework.graph_run",
        "agent_framework.service_handler_executed",
    ):
        store.events.append(_Event(plumbing, f"ev_{plumbing}"))
    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert first == 1
    assert len(_ThreadStub.launched) == 1, (
        "the writer re-ran because the scheduler ticked, not because the run learned anything"
    )


def test_report_writer_lifecycle_does_not_reopen_its_own_watermark(monkeypatch) -> None:
    engagement = "eng-writer-own-events"
    store = _Store()
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    report_task_id = next(
        event.payload["task"]["task_id"]
        for event in store.events
        if event.event_type == "agent_runtime.task_created"
        and event.payload.get("task", {}).get("metadata", {}).get("report_writer")
    )
    store.events.extend(
        [
            _Event(
                "agent_runtime.task_updated",
                "ev_report_task_updated",
                {"task_id": report_task_id},
            ),
            _Event(
                "agent_runtime.model_call_completed",
                "ev_report_model",
                {"task_id": report_task_id},
            ),
            _Event(
                "agent_runtime.report_writer_deferred",
                "ev_report_deferred",
            ),
        ]
    )
    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert len(_ThreadStub.launched) == 1


def test_a_completed_writer_is_reopened_when_new_run_facts_arrive(monkeypatch) -> None:
    """A first draft must not permanently suppress the post-resume report."""

    engagement = "eng-writer-completed-then-resumed"
    store = _Store()
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    assert len(_ThreadStub.launched) == 1


def test_agent_framework_plumbing_does_not_retrigger_report_writer(
    monkeypatch,
) -> None:
    engagement = "eng-writer-framework-plumbing"
    store = _Store()
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    store.events.append(
        _Event("agent_runtime.report_writer_completed", "ev_writer_completed")
    )
    store.events.append(_Event("agent_framework.service_handler_executed", "ev_service"))
    store.events.append(_Event("agent_framework.graph_run", "ev_graph"))

    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert len(_ThreadStub.launched) == 1
    store.events.append(
        _Event("agent_runtime.report_writer_completed", "ev_report_completed")
    )
    app_module._enqueue_report_writer(engagement, runtime=runtime)
    assert len(_ThreadStub.launched) == 1, (
        "a report lifecycle event alone must not trigger a rewrite"
    )

    store.events.append(_Event("host_run.completed", "ev_resumed_failure"))
    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert len(_ThreadStub.launched) == 2, (
        "new Host facts after an earlier report must reopen the writer"
    )


def test_late_stage1_projection_does_not_reopen_completed_writer(monkeypatch) -> None:
    """R170: a late summary of already-handed-off facts is not a new report fact."""

    engagement = "eng-writer-stage1-summary"
    store = _Store()
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    assert len(_ThreadStub.launched) == 1

    store.events.append(
        _Event(
            "agent_runtime.report_writer_completed",
            "ev_writer_completed",
            {"content_watermark": "ev_1"},
        )
    )
    store.events.append(_Event("report.draft_created", "ev_report_draft"))
    store.events.append(_Event("stage1.summary", "ev_stage1_summary"))
    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert len(_ThreadStub.launched) == 1, (
        "a late Stage-1 projection reopened the completed report writer"
    )

    store.events.append(_Event("host_run.completed", "ev_new_host_fact"))
    app_module._enqueue_report_writer(engagement, runtime=runtime)
    assert len(_ThreadStub.launched) == 2, (
        "new Host facts after an earlier report must still reopen the writer"
    )


def test_reopened_writer_uses_regenerate_mode(monkeypatch) -> None:
    engagement = "eng-writer-regenerate"
    store = _Store()
    store.events.append(
        _Event("agent_runtime.report_writer_completed", "ev_report_completed")
    )
    store.events.append(_Event("host_run.completed", "ev_new_fact"))
    runtime = _Runtime(store)
    seen: list[bool] = []
    app_module._report_writer_watermarks.pop(engagement, None)

    class _ImmediateThread:
        def __init__(self, *, target, name: str, daemon: bool) -> None:
            self.target = target

        def start(self) -> None:
            self.target()

    monkeypatch.setattr(app_module.threading, "Thread", _ImmediateThread)
    monkeypatch.setattr(
        app_module,
        "_run_report_writer",
        lambda _engagement_id, **kwargs: (
            seen.append(bool(kwargs.get("regenerate")))
            or {"status": "completed"}
        ),
    )

    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert seen == [True]


def test_failed_writer_releases_its_watermark_for_retry(monkeypatch) -> None:
    engagement = "eng-writer-retry"
    store = _Store()
    runtime = _Runtime(store)
    launched: list[str] = []
    app_module._report_writer_watermarks.pop(engagement, None)

    class _ImmediateThread:
        def __init__(self, *, target, name: str, daemon: bool) -> None:
            self.target = target

        def start(self) -> None:
            launched.append("launched")
            self.target()

    monkeypatch.setattr(app_module.threading, "Thread", _ImmediateThread)
    monkeypatch.setattr(
        app_module,
        "_run_report_writer",
        lambda _engagement_id, **_kwargs: {
            "status": "deferred",
            "reason": "transient_provider_failure",
        },
    )

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert len(launched) == 2


def test_new_writer_supersedes_stale_ready_report_task(monkeypatch) -> None:
    engagement = "eng-writer-stale-task"
    store = _Store()
    store.events.append(
        _Event("agent_runtime.report_writer_completed", "ev_report_completed")
    )
    store.events.append(_Event("host_run.completed", "ev_new_report_fact"))
    runtime = _Runtime(store)
    runtime.active_model_config_store = object()
    app_module._report_writer_watermarks.pop(engagement, None)
    stale = type(
        "Task",
        (),
        {
            "task_id": "task.report.writer.old",
            "worker_kind": "report_writer",
            "status": "ready",
        },
    )()
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)
    monkeypatch.setattr(
        app_module,
        "current_engagement_agent_runtime",
        lambda *_args, **_kwargs: type("Snapshot", (), {"tasks": (stale,)})(),
    )

    app_module._enqueue_report_writer(engagement, runtime=runtime)

    update = next(
        event
        for event in store.events
        if event.event_type == "agent_runtime.task_updated"
        and event.payload.get("task_id") == stale.task_id
    )
    assert update.payload["update"]["status"] == "cancelled"
    assert update.payload["update"]["next_action"] == "report_writer_superseded"


def test_a_fact_event_still_moves_the_watermark(monkeypatch) -> None:
    engagement = "eng-writer-4"
    store = _Store()
    runtime = _Runtime(store)
    _ThreadStub.launched = []
    app_module._report_writer_watermarks.pop(engagement, None)
    monkeypatch.setattr(app_module.threading, "Thread", _ThreadStub)

    app_module._enqueue_report_writer(engagement, runtime=runtime)
    store.events.append(_Event("agent_runtime.evidence_judgement_recorded", "ev_fact"))
    app_module._enqueue_report_writer(engagement, runtime=runtime)

    assert len(_ThreadStub.launched) == 2, "a new judged fact did not reach the writer"
