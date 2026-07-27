from __future__ import annotations

from types import SimpleNamespace

from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig


class _FakeControlPlaneClient:
    def get_json(self, path: str) -> dict[str, object]:
        if path == "/system/status":
            return {"model": {"configured": True}}
        if path == "/engagements":
            return {
                "engagements": [
                    {"engagement_id": "eng-broken"},
                    {"engagement_id": "eng-healthy"},
                ]
            }
        raise AssertionError(path)

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        raise AssertionError((path, payload))


def test_embedded_worker_defaults_to_single_released_task_and_consumes_then_releases_one_host_node() -> None:
    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test"))
    assert daemon.config.max_tasks_per_engagement == 1

    calls: list[tuple[str, dict[str, object]]] = []

    class _GraphClient:
        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            calls.append((path, payload))
            return {}

    daemon._continue_authoritative_graphs(
        _GraphClient(),
        engagement_id="eng-host",
        tasks=(SimpleNamespace(host_run_id="host-run", mission_id="", conversation_id="", graph_run_id=""),),
    )

    assert len(calls) == 1
    assert calls[0][1]["max_nodes"] == 2


def test_embedded_agent_worker_isolates_engagement_failures(monkeypatch) -> None:
    attempted: list[str] = []

    def fake_runner(config, *, client, stop_requested):
        del client, stop_requested
        attempted.append(config.engagement_id)
        if config.engagement_id == "eng-broken":
            raise ValueError("malformed stale task")
        return SimpleNamespace(claimed_count=0, completed_count=0, failed_count=0, tasks=())

    monkeypatch.setattr("netsec_control_plane.agent_worker_daemon.run_agent_worker_runner", fake_runner)
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane.test",
            max_tasks_per_engagement=1,
        )
    )

    daemon._poll_once(_FakeControlPlaneClient())

    state = daemon.snapshot()
    assert attempted == ["eng-broken", "eng-healthy"]
    assert state["status"] == "degraded"
    assert state["engagement_error_count"] == 1
    assert state["last_failed_engagement_id"] == "eng-broken"
    assert "malformed stale task" in state["last_error"]
    assert state["last_success_at"]
