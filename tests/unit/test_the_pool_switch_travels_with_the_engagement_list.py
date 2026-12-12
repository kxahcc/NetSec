"""One poll, one reading of every project's switch.

The daemon polls every project and needs exactly one fact from each: is its worker pool on?
It read that from ``/agent-runtime/worker-pool``, which answers the same yes/no by replaying
the engagement's events *and* building a whole runtime snapshot -- measured 2026-09-21: 27
such calls a minute, none of which the scheduler needed beyond ``enabled``/``paused``.

The switch now travels on the row the poll already reads, and the control plane resolves it
with one indexed query.  Three pins, each of which fails without its fix:

1. the daemon uses the switch that came with the row, and does not call the endpoint;
2. a row without the switch still falls back to the endpoint (older control plane);
3. the list resolver reads one policy event, not the engagement's whole history.
"""

from __future__ import annotations

from netsec_legacy_v2_runtime.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig
from netsec_control_plane.app_helpers import _engagement_worker_pool_switch
from netsec_control_plane.app_models import WorkerPoolSwitch


class _PolicyEvent:
    def __init__(self, payload: dict) -> None:
        self.payload = payload


class _ListRowClient:
    """Records which reads the poll made for one engagement."""

    def __init__(self, *, payload: dict) -> None:
        self.payload = payload
        self.gets: list[str] = []
        self.posts: list[str] = []

    def get_json(self, path: str):
        self.gets.append(path)
        if path.endswith("/worker-pool"):
            return {"policy": {"enabled": True, "paused": False}}
        if path.endswith("/obligations"):
            return {"summary": {"open_obligation_count": 0}, "obligations": []}
        return {"tasks": []}

    def post_json(self, path: str, payload):
        self.posts.append(path)
        return {"task": {"task_id": "t"}, "event": {}, "snapshot": {}}

    def put_json(self, path: str, payload):
        return {"policy": payload}


def _daemon() -> AgentWorkerDaemon:
    return AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))


def _policy_reads(client: _ListRowClient) -> list[str]:
    return [path for path in client.gets if path.endswith("/worker-pool")]


def _row(*, with_switch: bool) -> dict:
    row: dict = {"engagement_id": "eng-x", "metrics": {}, "current_phase": "host_run_review"}
    if with_switch:
        row["worker_pool"] = {"enabled": False, "paused": True}
    return row


def test_the_daemon_uses_the_switch_that_came_with_the_row() -> None:
    daemon = _daemon()
    client = _ListRowClient(payload={})

    daemon._process_engagement_once(client, _row(with_switch=True), global_running_hosts=0)

    assert _policy_reads(client) == [], (
        "the daemon read the switch again although the row carried it"
    )
    enabled, paused, _stamp = daemon._last_pool_policy["eng-x"]
    assert (enabled, paused) == (False, True), "the row's switch was not what the poll applied"


def test_a_row_without_the_switch_falls_back_to_the_endpoint() -> None:
    daemon = _daemon()
    client = _ListRowClient(payload={})

    daemon._process_engagement_once(client, _row(with_switch=False), global_running_hosts=0)

    assert _policy_reads(client), (
        "a row without a switch was treated as if the switch were known"
    )
    enabled, paused, _stamp = daemon._last_pool_policy["eng-x"]
    assert (enabled, paused) == (True, False)


class _SwitchStore:
    def __init__(self, *, latest: tuple) -> None:
        self.latest = latest
        self.calls: list[tuple[str, int, str | None]] = []
        self.full_history_reads = 0

    def list_recent_events(self, engagement_id: str, *, limit: int, event_type_prefix: str | None = None):
        self.calls.append((engagement_id, limit, event_type_prefix))
        return self.latest

    def list_events(self, engagement_id: str):
        self.full_history_reads += 1
        return self.latest


class _Record:
    engagement_id = "eng-x"
    demo_mode = False


def test_the_list_resolver_reads_one_policy_event() -> None:
    store = _SwitchStore(
        latest=(_PolicyEvent({"policy": {"enabled": False, "paused": True}}),)
    )

    switch = _engagement_worker_pool_switch(_Record(), active_store=store)

    assert switch == WorkerPoolSwitch(enabled=False, paused=True)
    assert store.calls == [("eng-x", 1, "agent_runtime.worker_pool_configured")], (
        "the resolver did not ask for the latest policy event alone"
    )
    assert store.full_history_reads == 0, (
        "the resolver replayed the engagement's history to answer a yes/no question"
    )


def test_the_list_resolver_keeps_the_create_time_default() -> None:
    store = _SwitchStore(latest=())
    assert _engagement_worker_pool_switch(_Record(), active_store=store) == WorkerPoolSwitch(
        enabled=True, paused=False
    )

    class _DemoRecord:
        engagement_id = "eng-demo"
        demo_mode = True

    assert _engagement_worker_pool_switch(_DemoRecord(), active_store=store) == WorkerPoolSwitch(
        enabled=False, paused=True
    )
