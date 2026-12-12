"""A finished run names its unresolved obligations instead of idling for half an hour.

The settle that writes the named gaps waits for a streak of no-progress advances.  A run whose
task board is fully terminal spends that time in the slow-cadence wait, which returned before
the streak ever moved: measured on the fourth acceptance run (2026-09-21), 155 obligations sat
`pending` at 10:42 UTC with the daemon logging "the pool keeps driving" every poll.  The wait
now counts as one no-progress attempt -- but only when nothing on the board can run, so a live
run is never settled early.
"""

from __future__ import annotations

from netsec_legacy_v2_runtime.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig


def _daemon() -> AgentWorkerDaemon:
    return AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))


def test_a_terminal_board_counts_the_wait_as_no_progress() -> None:
    daemon = _daemon()
    rows = [
        {"task_id": "t1", "status": "completed"},
        {"task_id": "t2", "status": "cancelled"},
        {"task_id": "t3", "status": "failed"},
    ]

    counted = daemon._note_no_progress_when_nothing_can_run("eng-x", tasks=rows)

    assert counted is True
    assert daemon._idle_noop_streak["eng-x"] == 1


def test_a_board_with_anything_runnable_is_never_settled_by_a_wait() -> None:
    daemon = _daemon()
    rows = [
        {"task_id": "t1", "status": "completed"},
        {"task_id": "t2", "status": "ready"},
    ]

    counted = daemon._note_no_progress_when_nothing_can_run("eng-x", tasks=rows)

    assert counted is False
    assert daemon._idle_noop_streak.get("eng-x", 0) == 0


def test_a_quiet_terminal_board_settles_even_after_a_restart() -> None:
    """The streak is in memory; the quiet reading is durable.  A restart must not reset the wait."""

    import time

    class _Client:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []
            self.puts: list[tuple[str, dict]] = []

        def get_json(self, path: str):
            if path.endswith("/obligations"):
                return {"summary": {"open_obligation_count": 3}, "obligations": [{"obligation_id": "ob_1"}]}
            return {}

        def post_json(self, path: str, payload: dict):
            self.posts.append((path, payload))
            return {"event": {}}

        def put_json(self, path: str, payload: dict):
            self.puts.append((path, payload))
            return {"policy": payload}

    daemon = _daemon()
    daemon._completed_pool_settled.discard("eng-x")
    old = time.time() - 1200.0
    rows = (
        {"task_id": "t1", "status": "completed", "updated_at": "2026-09-21T10:00:00Z"},
        {"task_id": "t2", "status": "cancelled", "updated_at": "2026-09-21T10:00:00Z"},
    )
    # The quiet reading comes from the rows' own timestamps, so pin them to an old instant.
    import netsec_legacy_v2_runtime.agent_worker_daemon as daemon_module

    original = daemon_module._rows_latest_activity
    daemon_module._rows_latest_activity = lambda _rows: old
    try:
        client = _Client()
        daemon._settle_completed_engagement_pool(client, engagement_id="eng-x", tasks=rows)
    finally:
        daemon_module._rows_latest_activity = original

    gap_posts = [path for path, _payload in client.posts if path.endswith("/obligations:record-gap")]
    assert gap_posts, (
        "a fully terminal board that has been quiet for 20 minutes left its obligations owed"
    )
    assert daemon._completed_pool_settled


def test_the_chances_are_counted_durably_not_in_memory() -> None:
    """Six recorded marks settle the run even when this process never saw the streak."""

    class _Client:
        def __init__(self, marks: int) -> None:
            self.marks = marks
            self.posts: list[tuple[str, dict]] = []
            self.puts: list[tuple[str, dict]] = []

        def get_json(self, path: str):
            if path.endswith("/obligations"):
                return {"summary": {"open_obligation_count": 2}, "obligations": [{"obligation_id": "ob_1"}]}
            if "/events" in path:
                return {
                    "events": [
                        {"event_type": "agent_runtime.daemon_no_progress_advance"}
                        for _ in range(self.marks)
                    ]
                }
            return {}

        def post_json(self, path: str, payload: dict):
            self.posts.append((path, payload))
            return {"event": {}}

        def put_json(self, path: str, payload: dict):
            self.puts.append((path, payload))
            return {"policy": payload}

    rows = ({"task_id": "t1", "status": "completed"},)

    daemon = _daemon()
    daemon._completed_pool_settled.discard("eng-y")
    fresh = _Client(marks=6)
    daemon._settle_completed_engagement_pool(fresh, engagement_id="eng-y", tasks=rows)
    assert [path for path, _ in fresh.posts if path.endswith("/obligations:record-gap")], (
        "six durable marks did not let the settle name the gaps"
    )

    daemon2 = _daemon()
    daemon2._completed_pool_settled.discard("eng-z")
    early = _Client(marks=2)
    daemon2._settle_completed_engagement_pool(early, engagement_id="eng-z", tasks=rows)
    assert not [path for path, _ in early.posts if path.endswith("/obligations:record-gap")], (
       "two marks settled a run that may still have a driver"
    )


def test_an_advance_that_created_nothing_records_a_chance() -> None:
    """The mark has to sit where the cost is: an advance that materialised nothing."""

    class _Client:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []

        def get_json(self, path: str):
            return {"tasks": [{"task_id": "t1", "status": "completed"}]}

        def post_json(self, path: str, payload: dict):
            self.posts.append((path, payload))
            return {"status": "completed", "metrics": {"executed_node_count": 1}}

    daemon = _daemon()
    client = _Client()
    graph_row = {
        "task_id": "task.web.safe_validation.eng-marks",
        "status": "completed",
        "metadata": {"source": "agent_framework_service_handler", "graph_node_id": "stage1_summary"},
    }
    daemon._continue_idle_global_graph(
        client, engagement_id="eng-marks", tasks=(graph_row,)
    )

    marks = [
        payload
        for path, payload in client.posts
        if "/events" in path
        and str(payload.get("event_type")) == "agent_runtime.daemon_no_progress_advance"
    ]
    assert marks or daemon._idle_noop_streak.get("eng-marks", 0) >= 1, (
        "an advance that created nothing left no durable record of the chance"
    )


def test_a_kickoff_on_a_terminal_board_records_a_chance() -> None:
    """The path a finished run actually takes: no global rows, so only the kickoff advances."""

    class _Client:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []

        def get_json(self, path: str):
            return {}

        def post_json(self, path: str, payload: dict):
            self.posts.append((path, payload))
            return {"status": "completed", "metrics": {"executed_node_count": 1}}

    daemon = _daemon()
    client = _Client()
    daemon._kick_off_unstarted_pool_graph(
        client,
        engagement_id="eng-kick",
        rows=({"task_id": "t1", "status": "completed"},),
    )

    marks = [
        payload
        for path, payload in client.posts
        if "/events" in path
        and str(payload.get("event_type")) == "agent_runtime.daemon_no_progress_advance"
    ]
    assert marks, "a kickoff that materialised nothing on a terminal board left no record"
