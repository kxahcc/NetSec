"""The pool settlement waits for work that is in flight, and reopens if work appears later.

The first authorized full run (r27, 2026-09-22) settled its pool at 05:35:3x while a
web-surface worker was mid tool-loop: the settle saw no *claimable* task (a `running` task is not
claimable), closed the running row as a leftover, and the worker's 05:37 report put the task back
to `ready` with the pool already disabled -- a ready task with no driver, the run cut short at the
web-surface stage, and no report.  Three pins, each of which fails without its fix:

1. a running task keeps the pool alive;
2. the leftover sweep never cancels a running row;
3. settle + a later ready task reopens the pool instead of stranding it.
"""

from __future__ import annotations

from netsec_legacy_v2_runtime.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig


class _RecordingClient:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict[str, object]]] = []
        self.puts: list[tuple[str, dict[str, object]]] = []

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.posts.append((path, payload))
        return {"task": {"task_id": "task-1"}, "event": {}, "snapshot": {}}

    def put_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.puts.append((path, payload))
        return {"policy": payload}

    def get_json(self, path: str) -> dict[str, object]:
        return {"obligations": []}


def _daemon() -> AgentWorkerDaemon:
    return AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))


def _pool_puts(client: _RecordingClient) -> list[dict[str, object]]:
    return [payload for path, payload in client.puts if path.endswith("/worker-pool")]


def test_a_running_task_keeps_the_pool_alive() -> None:
    daemon = _daemon()
    client = _RecordingClient()
    running = {
        "task_id": "operator.web_asset_intelligence.web_surface.eng-x",
        "status": "running",
        "worker_kind": "web_surface",
        "metadata": {},
    }
    completed = {"task_id": "task.passive.recon.eng-x", "status": "completed", "metadata": {}}

    daemon._settle_completed_engagement_pool(
        client, engagement_id="eng-x", tasks=(running, completed)
    )

    assert _pool_puts(client) == [], "the pool settled while a worker was still running"
    assert client.posts == [], "the settle closed work while a worker was still running"


def test_the_leftover_sweep_never_cancels_a_running_row() -> None:
    daemon = _daemon()
    client = _RecordingClient()
    rows = [
        {"task_id": "task.ready.eng-x", "status": "ready"},
        {"task_id": "task.running.eng-x", "status": "running"},
    ]

    daemon._close_terminal_leftovers(client, engagement_id="eng-x", rows=list(rows))

    closed = [payload.get("next_action") for _path, payload in client.posts]
    assert closed == ["engagement_settled_task_closed"], f"wrong rows closed: {closed}"
    assert client.posts[0][0].endswith("task.ready.eng-x:update")


def test_work_that_appears_after_a_settle_reopens_the_pool() -> None:
    daemon = _daemon()
    client = _RecordingClient()
    daemon._completed_pool_settled.add("eng-x")
    ready = {
        "task_id": "operator.web_asset_intelligence.web_surface.eng-x",
        "status": "ready",
        "worker_kind": "web_surface",
        "metadata": {},
    }

    daemon._reopen_settled_engagement_for_new_work(
        client, engagement_id="eng-x", tasks=(ready,)
    )

    puts = _pool_puts(client)
    assert len(puts) == 1 and puts[0].get("enabled") is True, (
        "a claimable task appeared after the settle and the pool stayed disabled"
    )
    assert "eng-x" not in daemon._completed_pool_settled


def test_a_settled_engagement_with_no_workable_task_stays_settled() -> None:
    """The other direction: no work, no reopen -- the settle must not flap."""

    daemon = _daemon()
    client = _RecordingClient()
    daemon._completed_pool_settled.add("eng-x")
    done = {"task_id": "task.done.eng-x", "status": "completed", "metadata": {}}

    daemon._reopen_settled_engagement_for_new_work(
        client, engagement_id="eng-x", tasks=(done,)
    )

    assert _pool_puts(client) == []
    assert "eng-x" in daemon._completed_pool_settled
