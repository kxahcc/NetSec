"""Subagents must actually run: fan-out planning + daemon dispatch.

r8/r9: ``subagent_spawned`` was 0 for the whole run while several independent
channels were validated serially.  Root cause: the deterministic coverage
fan-out existed only as an HTTP endpoint that nothing in production called, and
the canonical spawn route silently dropped the caller metadata that carries the
fan-out's dedupe key.
"""

from __future__ import annotations

from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig
from netsec_control_plane.route_engagements_agent_graph import _bounded_spawn_metadata


class _FanoutClient:
    def __init__(self, *, plan: dict) -> None:
        self.plan = plan
        self.posts: list[tuple[str, dict]] = []

    def post_json(self, path: str, payload: dict) -> dict:
        self.posts.append((path, payload))
        if path.endswith("/subagent-fanout:plan") or ":plan?" in path:
            return self.plan
        return {"result": {"agent_id": "sub_1"}}


def _daemon() -> AgentWorkerDaemon:
    return AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))


def _host_tasks(*nodes: tuple[str, str]) -> tuple[dict, ...]:
    rows = [
        {
            "task_id": "run-agent-1",
            "status": "running",
            "host_run_id": "host-run-1",
            "worker_kind": "host_pentest",
            "metadata": {"host_stage_run_agent": True},
        }
    ]
    for node, status in nodes:
        rows.append(
            {
                "task_id": f"host_stage.host-run-1.{node}",
                "status": status,
                "host_run_id": "host-run-1",
                "worker_kind": "host_pentest",
                "metadata": {"host_stage_node": node},
            }
        )
    return tuple(rows)


def test_fanout_is_dispatched_through_the_spawn_route_during_validation() -> None:
    daemon = _daemon()
    client = _FanoutClient(
        plan={
            "requests": [
                {"name": "sqli-validator", "task": "validate /login", "profile": "sql_injection_validator"},
                {"name": "xss-validator", "task": "validate /xss", "profile": "xss_validator"},
            ]
        }
    )
    daemon._dispatch_subagent_fanout(
        client,
        engagement_id="eng-1",
        tasks=_host_tasks(("l4_control_validation", "ready")),
    )
    paths = [path for path, _payload in client.posts]
    assert len([p for p in paths if ":plan" in p]) == 1
    spawn_posts = [payload for path, payload in client.posts if path.endswith("/agent-graph/agents")]
    assert [row["name"] for row in spawn_posts] == ["sqli-validator", "xss-validator"]
    # The run agent is passed as the parent so the child completion report can
    # reach the Host run it belongs to.
    assert "parent_agent_id=run-agent-1" in paths[0]


def test_fanout_is_skipped_without_a_live_validation_node() -> None:
    daemon = _daemon()
    client = _FanoutClient(plan={"requests": [{"name": "x", "task": "y"}]})
    daemon._dispatch_subagent_fanout(
        client,
        engagement_id="eng-1",
        tasks=_host_tasks(("web_access_validation", "ready")),
    )
    assert client.posts == []


def test_fanout_throttle_prevents_a_poll_storm() -> None:
    daemon = _daemon()
    client = _FanoutClient(plan={"requests": [{"name": "x", "task": "y"}]})
    tasks = _host_tasks(("l5_impact_validation", "running"))
    daemon._dispatch_subagent_fanout(client, engagement_id="eng-1", tasks=tasks)
    daemon._dispatch_subagent_fanout(client, engagement_id="eng-1", tasks=tasks)
    assert len([p for p, _ in client.posts if ":plan" in p]) == 1


def test_spawn_metadata_is_kept_and_bounded() -> None:
    bounded = _bounded_spawn_metadata(
        {
            "spawn_reason": "coverage_fanout",
            "subagent_parallel_group": "sqli",
            "long": "x" * 5000,
            "nested": {"a": 1, "deep": {"b": {"c": {"d": 1}}}},
            "rows": [{"k": "v"}, "plain", 3][:12],
            "ignored_object": object(),
        }
    )
    assert bounded["spawn_reason"] == "coverage_fanout"
    assert bounded["subagent_parallel_group"] == "sqli"
    assert len(bounded["long"]) == 2000
    assert "ignored_object" not in bounded
    assert bounded["rows"][0] == {"k": "v"}
    assert bounded["nested"]["a"] == 1


def test_spawn_metadata_ignores_non_mappings() -> None:
    assert _bounded_spawn_metadata(None) == {}
    assert _bounded_spawn_metadata("nope") == {}
