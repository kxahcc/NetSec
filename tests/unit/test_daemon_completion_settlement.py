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


class _SnapshotClient(_RecordingClient):
    """A client whose runtime snapshot is fixed, so a poll path can be driven."""

    def __init__(self, tasks: tuple[dict[str, object], ...]) -> None:
        super().__init__()
        self._tasks = tasks

    def get_json(self, path: str) -> dict[str, object]:
        return {"tasks": list(self._tasks)}


def test_a_finished_engagement_dispatches_closure_without_waking_the_pool() -> None:
    """A finished run must not be re-driven to get its report written.

    The old path cleared the worker-pool pause on a structurally finished
    engagement so the report-writer fallback could be reached -- which made the
    whole board live again, so the run's supervisor and stage lanes were claimable
    a second time and a finished baseline's task board refilled poll after poll
    (observed live: r21 kept re-creating closure retries, and a finished baseline
    still carried open tasks after 146 polls).
    """

    daemon = _daemon()
    client = _SnapshotClient(
        tasks=(
            {"task_id": "task.report.writer.eng-x", "status": "ready", "worker_kind": "report_writer", "metadata": {}},
            {"task_id": "derived.supervisor.root.eng-x", "status": "ready", "worker_kind": "supervisor", "metadata": {}},
            {"task_id": "host_stage.eng-x.run_agent", "status": "planned", "worker_kind": "run_agent", "metadata": {}},
        )
    )

    daemon._dispatch_closure_work(client, engagement_id="eng-x")

    # Only the report writer is dispatched, through its dedicated route.
    paths = [path for path, _payload in client.posts]
    assert any(path.endswith("/report-writer:enqueue") for path in paths)
    assert all("supervisor" not in path and "run_agent" not in path for path in paths)
    # The operator's policy is left alone: no pause is cleared.
    assert client.puts == []


def test_finished_run_does_not_cancel_a_ready_report_writer_before_dispatch() -> None:
    daemon = _daemon()
    client = _RecordingClient()
    tasks = (
        {
            "task_id": "task.report.writer.eng-r54",
            "status": "ready",
            "worker_kind": "report_writer",
            "metadata": {"report_writer": True},
        },
    )

    cancelled = daemon._supersede_finished_engagement_lane_tasks(
        client,
        engagement_id="eng-r54",
        tasks=tasks,
    )

    assert cancelled == 0
    assert client.posts == []


def test_the_daemon_no_longer_clears_a_pause_to_reach_the_report() -> None:
    """Deletion certificate for the auto-resume that re-drove finished runs."""

    daemon = _daemon()
    assert not hasattr(daemon, "_resume_finished_engagement_pool")
    assert not hasattr(daemon, "_finished_pool_resumed")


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


def test_settling_closes_the_leftovers_it_will_never_drive() -> None:
    """F66 (I-A at engagement level).

    r21 settled its pool while 169 tasks were still ready/deferred/blocked and
    nothing ever drove them again.  A settle already means "no claimable work
    left", so the board must be closed at the same moment -- one auditable
    event per task, with the reason attached.
    """

    daemon = _daemon()
    client = _RecordingClient()
    tasks = (
        {
            "task_id": "retry.l4_control.l4_control.aaa",
            "status": "deferred",
            "worker_kind": "host_pentest",
            "metadata": {"automatic_retry": True},
        },
        {
            "task_id": "retry.l4_control.l4_control.bbb",
            "status": "waiting_agent",
            "worker_kind": "host_pentest",
            "metadata": {"automatic_retry": True},
        },
        {
            "task_id": "task.evidence.judge.eng-9",
            "status": "blocked",
            "worker_kind": "evidence_judge",
            "metadata": {},
        },
    )

    daemon._settle_completed_engagement_pool(client, engagement_id="eng-9", tasks=tasks)

    closed = [payload for path, payload in client.posts if path.endswith(":update")]
    assert {payload["status"] for payload in closed} == {"cancelled"}
    assert all(payload["metadata"]["terminal_closure"] is True for payload in closed)
    assert all(
        payload["metadata"]["terminal_closure_reason"] == "engagement_settled"
        for payload in closed
    )
    assert len(closed) == len(tasks)
    assert client.puts and client.puts[0][1]["enabled"] is False


def test_a_running_task_without_a_live_lease_is_closed_on_a_finished_project() -> None:
    """r13 (2026-09-16): the attack_correlator task stayed ``running`` after its
    worker released the lease and never reported a verdict, so a structurally
    finished project kept an "in flight" task forever.  A *live* worker must
    still be protected.
    """

    daemon = _daemon()
    client = _RecordingClient()
    tasks = (
        {
            "task_id": "operator.attack_correlator.eng-1",
            "status": "running",
            "worker_kind": "attack_correlator",
            "metadata": {"source": "agent_framework_service_handler"},
            "lease": {"status": "released", "lease_id": "lease-1"},
        },
        {
            "task_id": "operator.web_surface.eng-1",
            "status": "running",
            "worker_kind": "web_surface",
            "metadata": {"source": "agent_framework_service_handler"},
            "lease": {"status": "active", "lease_id": "lease-2"},
        },
        # No lease information at all is not evidence of a dead worker.
        {
            "task_id": "operator.web_surface.eng-2",
            "status": "running",
            "worker_kind": "web_surface",
            "metadata": {"source": "agent_framework_service_handler"},
        },
    )

    cancelled = daemon._supersede_finished_engagement_lane_tasks(
        client, engagement_id="eng-1", tasks=tasks
    )

    assert cancelled == 1, "only the lease-less running task is superseded"
    assert len(client.posts) == 1
    path, payload = client.posts[0]
    assert path.endswith("attack_correlator.eng-1:update")
    assert payload["status"] == "cancelled"


def test_a_deferred_closure_task_does_not_keep_the_pool_alive() -> None:
    """r15 (2026-09-16): a finished run whose only leftovers were closure tasks
    (evidence judge planned / report recovery deferred) kept ``enabled=True`` and
    needed a manual stop.  Nothing claimable was left, so the pool must retire
    itself -- the guards that matter (no real ready task, no pending report
    writer) are inside the settle, and the extra `clean` gate only ever delayed
    it.
    """

    daemon = _daemon()
    client = _RecordingClient()
    tasks = (
        {
            "task_id": "host_stage.run.eng-15.host_evidence_judge",
            "status": "planned",
            "worker_kind": "host_pentest",
            "metadata": {"source": "host_stage_langgraph_materializer", "execution_owner": "projection_only"},
        },
        {
            "task_id": "host_stage.run.eng-15.host_report_recovery",
            "status": "deferred",
            "worker_kind": "host_pentest",
            "metadata": {"source": "host_stage_langgraph_materializer", "execution_owner": "projection_only"},
        },
    )

    daemon._settle_completed_engagement_pool(client, engagement_id="eng-15", tasks=tasks)

    assert len(client.puts) == 1
    assert client.puts[0][1]["enabled"] is False

    # A pending report writer still postpones it (the fallback runs in the loop).
    client.puts.clear()
    daemon._settle_completed_engagement_pool(
        client,
        engagement_id="eng-16",
        tasks=(
            {
                "task_id": "task.report.writer.eng-16",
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


# ---- finished engagements close every unattended task (O2) -----------------


def test_finished_engagement_closes_a_blocked_subagent_task() -> None:
    """r10 finished with a `blocked` channel-validation subagent task open.

    The sweep only looked at ready/planned, so the console kept reporting
    "1 open task, 2 blockers" on a run that was over -- and nothing could ever
    claim it.  Every unattended status must be closed, with the blockers kept
    as metadata so the information is not lost.
    """

    daemon = _daemon()
    client = _RecordingClient()
    tasks = (
        {
            "task_id": "operator.web_asset_intelligence.safe_validation.xss-validator.1",
            "status": "blocked",
            "worker_kind": "safe_validation",
            "blockers": ["re_dispatch_channel_validation", "needs_browser"],
            "metadata": {"source": "agent_spawn", "execution_owner": "agent_worker"},
        },
        # An agent that is still executing must never be cancelled.
        {
            "task_id": "operator.web_asset_intelligence.safe_validation.sqli-validator.2",
            "status": "running",
            "worker_kind": "safe_validation",
            "metadata": {"source": "agent_spawn"},
        },
        # A closure projection left over on a terminal run.  It used to be preserved
        # here "because it can still run"; on an engagement whose runs are all
        # terminal nothing drives it, and preserving these is how r21 kept 169
        # `retry.report_writer.*` tasks open long after the run had ended.  The
        # report is still written: the poll dispatches ready report-writer closure
        # work directly, without the pool.
        {
            "task_id": "task.evidence.judge.eng-11",
            "status": "ready",
            "worker_kind": "evidence_judge",
            "metadata": {"source": "derived_projection"},
        },
    )

    cancelled = daemon._supersede_finished_engagement_lane_tasks(
        client, engagement_id="eng-11", tasks=tasks
    )

    assert cancelled == 2
    path, payload = client.posts[0]
    assert path.endswith("xss-validator.1:update")
    assert payload["status"] == "cancelled"
    assert payload["metadata"]["preserved_status_before_supersede"] == "blocked"
    assert payload["metadata"]["preserved_blockers"] == [
        "re_dispatch_channel_validation",
        "needs_browser",
    ]
    closure_path, closure_payload = client.posts[1]
    assert closure_path.endswith("task.evidence.judge.eng-11:update")
    assert closure_payload["metadata"]["closure_task"] is True
    assert closure_payload["metadata"]["preserved_status_before_supersede"] == "ready"
    # The executing agent is untouched: a live worker is the one thing that has to
    # survive the sweep.
    assert all("sqli-validator.2" not in path for path, _payload in client.posts)
    assert "2 blocker(s)" in payload["summary"]


def test_finished_engagement_keeps_leased_work_alive() -> None:
    daemon = _daemon()
    client = _RecordingClient()
    tasks = (
        {
            "task_id": "task.lane-1",
            "status": "ready",
            "worker_kind": "web_surface",
            "lease": {"status": "active", "lease_id": "lease-1"},
            "metadata": {},
        },
        {"task_id": "task.lane-2", "status": "completed", "worker_kind": "web_surface", "metadata": {}},
    )
    assert daemon._supersede_finished_engagement_lane_tasks(
        client, engagement_id="eng-12", tasks=tasks
    ) == 0
    assert client.posts == []


class _HygieneClient:
    """Just enough of the HTTP client for the finished-pool hygiene path."""

    def __init__(self, *, policy: dict[str, object], tasks: tuple[dict[str, object], ...]) -> None:
        self.policy = policy
        self.tasks = tasks
        self.posts: list[tuple[str, dict[str, object]]] = []
        self.gets: list[str] = []

    def get_json(self, path: str) -> dict[str, object]:
        self.gets.append(path)
        if path.endswith("/worker-pool"):
            return {"policy": self.policy}
        if "lightweight=1" in path:
            return {"tasks": list(self.tasks)}
        return {}

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.posts.append((path, payload))
        return {}


def test_a_stopped_pool_still_closes_leftovers_on_a_finished_engagement() -> None:
    """The auto-stop disables the pool at the terminal state, so hygiene must
    not sit behind the pool-policy gate (r10 kept 1 open task + 2 blockers)."""

    daemon = _daemon()
    client = _HygieneClient(
        policy={"enabled": False, "paused": False},
        tasks=(
            {
                "task_id": "operator.web_asset_intelligence.safe_validation.xss-validator.9",
                "status": "blocked",
                "worker_kind": "safe_validation",
                "blockers": ["needs_browser"],
                "metadata": {"source": "agent_spawn"},
            },
        ),
    )
    summaries, tasks = daemon._run_engagement_workers(
        client,
        engagement_id="eng-13",
        structurally_finished=True,
    )
    assert summaries == []
    assert tasks and tasks[0]["status"] == "blocked"
    assert [payload["status"] for _path, payload in client.posts] == ["cancelled"]

    # The snapshot is throttled: the next poll of the same engagement does not
    # pay for it again inside the recheck interval.
    client.posts.clear()
    daemon._run_engagement_workers(client, engagement_id="eng-13", structurally_finished=True)
    assert client.posts == []


def test_an_undrivable_closure_task_is_named_instead_of_left_pending() -> None:
    """r13 (2026-09-16): ``host_report_recovery`` sat ``deferred`` on a finished
    project with the pool paused.  Closure tasks are exempt from the sweep so
    they can still run, but with no driver the state must say so rather than
    read as "in progress".
    """

    daemon = _daemon()
    client = _RecordingClient()
    tasks = (
        {
            "task_id": "host_stage.run.eng-14.host_report_recovery",
            "status": "deferred",
            "worker_kind": "host_pentest",
            "metadata": {"source": "host_stage_langgraph_materializer"},
            "lease": {"status": "released"},
        },
        # A live closure task is never annotated.
        {
            "task_id": "host_stage.run.eng-14.host_evidence_judge",
            "status": "ready",
            "worker_kind": "host_pentest",
            "metadata": {"source": "host_stage_langgraph_materializer"},
            "lease": {"status": "active"},
        },
    )
    daemon._last_pool_policy["eng-14"] = (False, True, 0.0)

    daemon._watch_undrivable_closure_tasks(client, engagement_id="eng-14", tasks=tasks)
    assert len(client.posts) == 1
    path, payload = client.posts[0]
    assert path.endswith("host_report_recovery:update")
    assert payload["next_action"] == "awaiting_worker_pool_driver"

    # Second observation: one bounded automatic attempt, not a silent wait.
    daemon._watch_undrivable_closure_tasks(client, engagement_id="eng-14", tasks=tasks)
    assert len(client.posts) == 2
    assert client.posts[1][0].endswith("host_report_recovery:retry")

    # Third: still undrivable, so it becomes an explicit blocker instead of a
    # state that keeps reading as "in progress".
    daemon._watch_undrivable_closure_tasks(client, engagement_id="eng-14", tasks=tasks)
    assert len(client.posts) == 3
    assert client.posts[2][1]["status"] == "blocked"
    assert client.posts[2][1]["blockers"] == ["awaiting_driver_after_retry"]

    # Then it stays put: no per-poll churn.
    daemon._watch_undrivable_closure_tasks(client, engagement_id="eng-14", tasks=tasks)
    assert len(client.posts) == 3

    # An enabled, unpaused pool is itself the driver: nothing to report.
    daemon._last_pool_policy["eng-14"] = (True, False, 0.0)
    daemon._watch_undrivable_closure_tasks(client, engagement_id="eng-14", tasks=tasks)
    assert len(client.posts) == 3


class _ObligationClient(_RecordingClient):
    """A client whose obligation projection reports a fixed open count."""

    def __init__(self, open_obligations: int, *, unreadable: bool = False) -> None:
        super().__init__()
        self._open = open_obligations
        self._unreadable = unreadable

    def get_json(self, path: str) -> dict[str, object]:
        if self._unreadable:
            raise RuntimeError("control plane unreachable")
        if path.endswith("/obligations"):
            return {"summary": {"open_obligation_count": self._open}}
        return {}


def test_a_run_the_ledger_still_owes_cannot_retire() -> None:
    """r25 (2026-09-20): a structurally finished run is not a finished run.

    The pool stayed enabled with 12 open obligations and re-read them on every poll while
    the daemon logged "the pool keeps driving" and drove nothing -- because the
    structurally-finished branch is also the branch that skips the graph, so the one driver
    that could open their prove/verify work was switched off by the reading that said the
    snapshot was terminal.
    """

    daemon = _daemon()

    assert daemon._ledger_owes_work(_ObligationClient(12), "eng-r25") is True
    assert daemon._ledger_owes_work(_ObligationClient(0), "eng-clean") is False
    # A reading nobody can take must not be the reason a pool never retires.
    assert daemon._ledger_owes_work(_ObligationClient(0, unreadable=True), "eng-x") is False

    # Both halves are required: the snapshot alone, or a clean ledger alone, is not enough.
    assert daemon._engagement_may_retire(
        structurally_finished=True, ledger_owes_work=False
    ) is True
    assert daemon._engagement_may_retire(
        structurally_finished=True, ledger_owes_work=True
    ) is False
    assert daemon._engagement_may_retire(
        structurally_finished=False, ledger_owes_work=False
    ) is False


def test_the_retire_rule_is_the_only_thing_that_stops_the_graph() -> None:
    """Two stop conditions, one rule each, both read in the same poll.

    The graph is driven whenever the run cannot retire.  The single exception is
    a stopped pool: driving a graph the operator (or the budget gate) paused
    would make "pause" mean nothing.  Both readings are taken here rather than
    from the TTL'd copy ``_continue_idle_global_graph`` compares against, so a
    stale policy cannot silently stop the first poll of an engagement.
    """

    import inspect

    from netsec_control_plane import agent_worker_daemon

    source = inspect.getsource(agent_worker_daemon.AgentWorkerDaemon._process_engagement_once)

    assert "if not retired and pool_will_drive:" in source, (
        "the graph must advance whenever the run cannot retire and the pool is driving"
    )
    assert "self._last_pool_policy.get(engagement_id)" in source, (
        "the pool reading must come from this poll, not from a TTL'd copy"
    )
    assert "retired = self._engagement_may_retire(" in source, (
        "the retire rule must be read from its one home"
    )
    assert "not structurally_finished and pool_will_drive" not in source, (
        "the snapshot alone must not decide whether the graph is driven"
   )


class _ObligationProjectionClient(_RecordingClient):
    """A client that serves the obligation projection the console and pack read."""

    def __init__(self, rows: tuple[dict[str, object], ...]) -> None:
        super().__init__()
        self._rows = rows
        self.reads = 0

    def get_json(self, path: str) -> dict[str, object]:
        self.reads += 1
        return {"obligations": list(self._rows)}


def test_retiring_the_pool_writes_a_named_gap_for_every_unsettled_obligation() -> None:
    """The other half of the retire path (C.112b/C.114).

    Retiring the pool means nobody will drive what is still open.  Until the platform had a
    write door for its own gap, those obligations simply stayed ``pending`` -- no driver and
    no terminal state, which a reader cannot tell apart from work still in flight (r25: 12
    of them, with the pool left enabled for the rest of the engagement's life).
    """

    daemon = _daemon()
    client = _ObligationProjectionClient(
        rows=(
            {"obligation_id": "obligation:web:endpoint:http://h/login.php::::sqli", "terminal": False, "missing": ["verdict"]},
            {"obligation_id": "obligation:web:endpoint:http://h/a::::ssrf", "terminal": False, "missing": []},
            {"obligation_id": "obligation:recon:endpoint:http://h::::endpoint_exists", "terminal": True},
        )
    )

    written = daemon._record_unfinished_obligation_gaps(client, engagement_id="eng-1")

    assert written == 2, "only the open obligations get a gap"
    paths = [path for path, _payload in client.posts]
    assert all(path.endswith("/obligations:record-gap") for path in paths), paths
    payloads = [payload for _path, payload in client.posts]
    # The platform states what happened, never what was found.
    assert {payload["status"] for payload in payloads} == {"not_attempted"}
    # A code, not a sentence: the console words platform gaps, and a platform that wrote
    # prose here would put English in a Chinese console.
    assert {payload["reason"] for payload in payloads} == {"no_driver_at_retirement"}
    # The obligation id travels in the body: its own ``://`` and ``/`` make it unusable as
    # a path segment.
    assert payloads[0]["obligation_id"] == "obligation:web:endpoint:http://h/login.php::::sqli"
    assert payloads[0]["missing"] == ["verdict", "no_driver_at_retirement"]
    assert payloads[1]["missing"] == ["no_driver_at_retirement"], (
        "an obligation must always say why it is closing without a conclusion"
    )


def test_the_settle_records_the_gaps_before_it_retires_the_pool() -> None:
    """One order matters: the gap is written while the engagement still has a reader."""

    import inspect

    from netsec_control_plane import agent_worker_daemon

    source = inspect.getsource(
        agent_worker_daemon.AgentWorkerDaemon._settle_completed_engagement_pool
    )

    assert source.index("_record_unfinished_obligation_gaps") < source.index(
        "worker-pool"
    ), "the gaps must be written before the pool is disabled"
