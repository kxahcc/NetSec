"""A disabled worker pool leaves no open rows behind, and the ledger still names its gaps.

The convergence used to be reachable only for a *structurally finished* engagement.  An
engagement whose Host run is merely paused never becomes structurally finished, so its rows
stayed open for as long as the project existed: measured 2026-09-21, three engagements
disabled days earlier still carried 27 non-terminal rows between them (r7 alone: 6 ready +
1 running + 14 planned, report_writer and evidence judge among them) at zero active leases,
and the console read them as work in flight.

Two pins, each of which fails without its fix:

1. a disabled pool closes the rows nobody can claim, and says *why* they were closed;
2. a row whose lease is active belongs to a worker that is still deciding, so it survives.
"""

from __future__ import annotations

from netsec_legacy_v2_runtime.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig


class _DisabledPoolClient:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict[str, object]]] = []
        self.gets: list[str] = []

    def get_json(self, path: str) -> dict[str, object]:
        self.gets.append(path)
        if path.endswith("/agent-runtime/worker-pool"):
            return {"policy": {"enabled": False, "paused": True}}
        if path.endswith("/obligations"):
            # The open count is read from the projection's summary, the rows from the same
            # payload: the settle reads "does the ledger still owe?" from the summary, and the
            # gap writer needs the rows to name the gap.
            return {
                "summary": {"open_obligation_count": 1},
                "obligations": [{"obligation_id": "ob_1", "status": "open"}],
            }
        return {
            "tasks": [
                {"task_id": "task.ready.eng-x", "status": "ready"},
                {"task_id": "task.planned.eng-x", "status": "planned"},
                {"task_id": "task.held.eng-x", "status": "running", "lease": {"status": "active"}},
                {"task_id": "task.done.eng-x", "status": "completed"},
            ]
        }

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.posts.append((path, payload))
        return {"event": {}, "task": {"task_id": "t"}}

    def put_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        return {"policy": payload}


def _daemon() -> AgentWorkerDaemon:
    return AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))


def _closed_task_ids(client: _DisabledPoolClient) -> list[str]:
    return [
        path.rsplit("/", 1)[-1].replace(":update", "")
        for path, payload in client.posts
        if str(payload.get("status")) == "cancelled"
    ]


def test_a_disabled_pool_closes_the_rows_nobody_can_claim() -> None:
    daemon = _daemon()
    client = _DisabledPoolClient()

    leftovers = daemon._converge_disabled_board(client, engagement_id="eng-x")

    assert leftovers, "the disabled board reported no leftovers"
    closed = sorted(_closed_task_ids(client))
    assert closed == ["task.planned.eng-x", "task.ready.eng-x"], (
        f"wrong rows closed: {closed}"
    )
    for _path, payload in client.posts:
        if str(payload.get("status")) == "cancelled":
            metadata = payload.get("metadata") or {}
            assert metadata.get("superseded_by") == "pool_disabled", (
                "the closure does not say why it happened"
            )


def test_a_row_with_an_active_lease_survives_the_convergence() -> None:
    daemon = _daemon()
    client = _DisabledPoolClient()

    daemon._converge_disabled_board(client, engagement_id="eng-x")

    assert "task.held.eng-x" not in _closed_task_ids(client), (
        "a worker holding the lease had its row cancelled underneath it"
    )


def test_the_poll_reaches_the_convergence_for_a_disabled_pool() -> None:
    """The wiring half: the branch in the poll has to call the convergence, not just have it."""

    daemon = _daemon()
    client = _DisabledPoolClient()

    daemon._run_engagement_workers(client, engagement_id="eng-x", structurally_finished=False)

    assert sorted(_closed_task_ids(client)) == ["task.planned.eng-x", "task.ready.eng-x"], (
        "the poll did not converge a board whose pool is disabled: "
        f"{[path for path, _ in client.posts]}"
    )


def test_open_obligations_get_a_named_gap_in_the_same_pass() -> None:
    daemon = _daemon()
    client = _DisabledPoolClient()

    daemon._converge_disabled_board(client, engagement_id="eng-x")

    # The gap writer names what happened instead of accepting anything; without it the rows
    # disappear from the board while the ledger still reads "owed", which is how a converged
    # board and a lying coverage count were both true at once.
    gaps = [
        payload
        for path, payload in client.posts
        if path.endswith("/obligations:record-gap")
    ]
    assert len(gaps) == 1, f"expected one named gap, got {[path for path, _ in client.posts]}"
    assert gaps[0].get("obligation_id") == "ob_1"
    assert gaps[0].get("status") == "not_attempted"
    assert gaps[0].get("reason"), "a gap without a reason is a blank the reader cannot use"
