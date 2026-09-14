"""Pool settlement + unclaimed-ready watchdog (r8/r9 acceptance findings)."""

from __future__ import annotations

from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig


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


def _daemon() -> AgentWorkerDaemon:
    return AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))


def test_finished_engagement_pool_is_settled_once() -> None:
    daemon = _daemon()
    client = _RecordingClient()
    tasks = (
        {"task_id": "task.report.writer.eng-1", "status": "completed", "worker_kind": "report_writer", "metadata": {}},
        {
            "task_id": "task.evidence.judge.eng-1",
            "status": "cancelled",
            "worker_kind": "evidence_judge",
            "metadata": {"source": "derived_projection", "execution_owner": "projection_only"},
        },
    )

    daemon._settle_completed_engagement_pool(client, engagement_id="eng-1", tasks=tasks)
    daemon._settle_completed_engagement_pool(client, engagement_id="eng-1", tasks=tasks)

    assert len(client.puts) == 1
    path, payload = client.puts[0]
    assert path.endswith("/agent-runtime/worker-pool")
    assert payload["enabled"] is False
    assert payload["paused"] is False


def test_pool_is_not_settled_while_real_work_or_a_report_is_pending() -> None:
    daemon = _daemon()
    client = _RecordingClient()
    daemon._settle_completed_engagement_pool(
        client,
        engagement_id="eng-2",
        tasks=({"task_id": "task.lane-1", "status": "ready", "worker_kind": "web_surface", "metadata": {}},),
    )
    daemon._settle_completed_engagement_pool(
        client,
        engagement_id="eng-3",
        tasks=(
            {
                "task_id": "task.report.writer.eng-3",
                "status": "ready",
                "worker_kind": "report_writer",
                "metadata": {"report_writer": True},
            },
        ),
    )
    assert client.puts == []


def test_unclaimed_ready_watchdog_reports_once_per_ready_set() -> None:
    daemon = _daemon()
    client = _RecordingClient()
    tasks = (
        {"task_id": "task.lane-1", "status": "ready", "worker_kind": "web_surface", "metadata": {}},
        # Projections never create demand, so they must not trip the watchdog.
        {
            "task_id": "task.knowledge.retriever.eng-9",
            "status": "ready",
            "worker_kind": "knowledge_retriever",
            "metadata": {"source": "derived_projection", "execution_owner": "projection_only"},
        },
    )
    daemon._last_pool_policy["eng-9"] = (True, False, 0.0)
    daemon._UNCLAIMED_READY_WATCHDOG_SECONDS = 0.0

    daemon._watch_unclaimed_ready_tasks(client, engagement_id="eng-9", tasks=tasks)
    daemon._watch_unclaimed_ready_tasks(client, engagement_id="eng-9", tasks=tasks)

    assert len(client.posts) == 1
    path, payload = client.posts[0]
    assert path.endswith("/agent-runtime/tasks/task.lane-1:update")
    assert payload["metadata"]["unclaimed_watchdog"]["ready_task_ids"] == ["task.lane-1"]

    # A different ready set is a new episode and is reported again.
    changed = (tasks[0], {"task_id": "task.lane-2", "status": "ready", "worker_kind": "web_surface", "metadata": {}})
    daemon._watch_unclaimed_ready_tasks(client, engagement_id="eng-9", tasks=changed)
    daemon._watch_unclaimed_ready_tasks(client, engagement_id="eng-9", tasks=changed)
    assert len(client.posts) == 3


def test_unclaimed_ready_watchdog_ignores_operator_paused_pools() -> None:
    daemon = _daemon()
    client = _RecordingClient()
    tasks = ({"task_id": "task.lane-1", "status": "ready", "worker_kind": "web_surface", "metadata": {}},)
    daemon._last_pool_policy["eng-10"] = (True, True, 0.0)
    daemon._UNCLAIMED_READY_WATCHDOG_SECONDS = 0.0
    daemon._watch_unclaimed_ready_tasks(client, engagement_id="eng-10", tasks=tasks)
    daemon._watch_unclaimed_ready_tasks(client, engagement_id="eng-10", tasks=tasks)
    assert client.posts == []
