"""A projection row must not count as "the host subgraph is busy".

Measured on the fourth acceptance run (2026-09-21): the parked ``host_context_bootstrap``
node row sat ``ready`` with ``execution_owner=projection_only`` while the run agent that
executes it was ``completed``.  The recovery path asked "is any host-graph task
ready/running?" -- the projection said yes -- so it skipped, every poll, silently.  Nothing
materialised the next run agent, the obligations stood still, and every global advance cost
3-4 minutes and created nothing.

Two pins, each of which fails without its fix: a projection row must not park the subgraph,
and real ready work still must.
"""

from __future__ import annotations

from datetime import datetime, timezone

from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig


class _HostParkClient:
    def __init__(self, *, rows: list[dict]) -> None:
        self.rows = rows
        self.posts: list[tuple[str, dict]] = []

    def get_json(self, path: str):
        return {"tasks": self.rows}

    def post_json(self, path: str, payload: dict):
        self.posts.append((path, payload))
        return {"status": "completed", "metrics": {"executed_node_count": 1}}


def _daemon() -> AgentWorkerDaemon:
    return AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))


def _rows(*, node_owner: str) -> list[dict]:
    stamp = datetime.now(timezone.utc).isoformat()
    return [
        {
            "task_id": "host_stage.eng-x.run.host_evidence",
            "status": "completed",
            "host_run_id": "host_run_1",
            "updated_at": stamp,
            "metadata": {"host_stage_run_agent": True},
        },
        {
            "task_id": "host_stage.eng-x.run.l1_service_recheck",
            "status": "ready",
            "host_run_id": "host_run_1",
            "updated_at": stamp,
            "metadata": {"host_stage_node": True, "execution_owner": node_owner},
        },
    ]


def _host_advance_posts(client: _HostParkClient) -> list[str]:
    return [path for path, _payload in client.posts if "agent-framework:run" in path]


def test_a_projection_node_row_does_not_park_the_host_graph() -> None:
    daemon = _daemon()
    client = _HostParkClient(rows=_rows(node_owner="projection_only"))

    daemon._continue_idle_host_graph(client, engagement_id="eng-x")

    assert _host_advance_posts(client), (
        "a ready projection row parked the host subgraph: the run agent is terminal, nothing "
        "claims the projection, and no advance was issued"
    )


def test_real_ready_host_work_still_parks_it() -> None:
    daemon = _daemon()
    client = _HostParkClient(rows=_rows(node_owner="agent_worker"))

    daemon._continue_idle_host_graph(client, engagement_id="eng-x")

    assert _host_advance_posts(client) == [], (
        "the recovery path advanced a host graph that still has claimable work"
    )
