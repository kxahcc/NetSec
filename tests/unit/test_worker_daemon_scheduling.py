# -*- coding: utf-8 -*-
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
    _engagement_pool_allows_polling,
    _is_real_ready_task,
    plan_worker_submissions,
)
from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskClaimRequest,
    claimable_task_from_snapshot,
)


class _BudgetPauseFakeClient:
    def __init__(self) -> None:
        self.put_calls: list[tuple[str, dict]] = []

    def put_json(self, path: str, payload: dict) -> dict:
        self.put_calls.append((path, payload))
        return {}


def test_idle_daemon_reports_free_slots_from_capacity(tmp_path):
    """free_slots must reflect real capacity, not stay at its initial 0.

    The per-engagement claim path only refreshed free_slots when an engagement
    reached the claim stage, so a freshly started daemon whose engagements are
    all paused reported ``free_slots=0`` while completely idle.
    """
    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    class _StatusClient:
        def get_json(self, path: str) -> dict:
            return {"model": {"configured": True}}

        def post_json(self, path: str, payload: dict) -> dict:
            return {}

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane",
            max_parallel_tasks_per_engagement=4,
            # Keep the test hermetic: without this the daemon also loads the
            # operator's real runtime/config/agent-runtime.json, which on a live
            # deployment sets a different capacity and made this assertion
            # environment-dependent (8 != 4 on Kali, 4 on a clean checkout).
            agent_runtime_config_path=str(tmp_path / "agent-runtime.json"),
        )
    )

    daemon._poll_once(_StatusClient())

    assert daemon._state_value("free_slots") == 4
    assert daemon._in_flight_worker_count() == 0


def test_idle_projection_daemon_does_not_report_zero_capacity(tmp_path):
    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    class _ProjectionClient:
        def get_json(self, path: str) -> dict:
            return {"engagements": []}

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(
            control_plane_url="http://control-plane",
            execution_mode="projection",
            max_parallel_tasks_per_engagement=4,
            agent_runtime_config_path=str(tmp_path / "agent-runtime.json"),
        )
    )

    daemon._poll_once(_ProjectionClient())

    assert daemon._state_value("free_slots") == 4


def test_disabled_or_paused_pool_without_running_host_is_not_poll_demand():
    """Old stage2_handoff rows must not delay live work when their pool is off."""

    assert not _engagement_pool_allows_polling(
        {
            "current_phase": "stage2_handoff",
            "metrics": {"running_host_run_count": 0},
            "worker_pool": {"enabled": False, "paused": True},
        }
    )
    assert not _engagement_pool_allows_polling(
        {
            "current_phase": "stage2_handoff",
            "metrics": {"running_host_run_count": 0},
            "worker_pool": {"enabled": True, "paused": True},
        }
    )
    # A running Host run still needs lease hygiene and watchdog attention.
    assert _engagement_pool_allows_polling(
        {
            "current_phase": "host_pentest_running",
            "metrics": {"running_host_run_count": 1},
            "worker_pool": {"enabled": True, "paused": True},
        }
    )
    assert _engagement_pool_allows_polling(
        {
            "current_phase": "stage2_handoff",
            "metrics": {"running_host_run_count": 0},
            "worker_pool": {"enabled": True, "paused": False},
        }
    )


def test_budget_exhaustion_pauses_pool_once():
    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://control-plane")
    )
    client = _BudgetPauseFakeClient()
    daemon._pause_engagement_on_budget_exhaustion(
        client, "eng_1", "uncached token budget exhausted"
    )
    daemon._pause_engagement_on_budget_exhaustion(
        client, "eng_1", "uncached token budget exhausted"
    )
    assert len(client.put_calls) == 1
    path, payload = client.put_calls[0]
    assert "eng_1" in path
    assert payload["paused"] is True
    assert payload["enabled"] is True
    assert "budget" in payload["reason"]


def test_budget_pause_latch_clears_on_resume():
    from netsec_control_plane.agent_worker_daemon import (
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://control-plane")
    )
    client = _BudgetPauseFakeClient()
    daemon._pause_engagement_on_budget_exhaustion(client, "eng_1", "first exhaust")
    assert "eng_1" in daemon._budget_paused_engagements
    # Operator resume clears the latch so a later exhaustion can pause again.
    daemon._budget_paused_engagements.discard("eng_1")
    daemon._pause_engagement_on_budget_exhaustion(client, "eng_1", "second exhaust")
    assert len(client.put_calls) == 2


def test_pool_kickoff_waits_for_operator_review_phases():
    """A candidate awaiting approval is not an executable generation."""

    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    class _KickoffClient:
        def __init__(self) -> None:
            self.posts: list[str] = []

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append(path)
            return {"status": "completed", "metrics": {"tasks_created": 0}}

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane"))
    client = _KickoffClient()

    daemon._kick_off_unstarted_pool_graph(
        client,
        engagement_id="eng-awaiting-review",
        rows=(),
        phase="asset_review",
    )

    assert client.posts == []


def test_idle_global_advance_does_not_kick_off_review_projects():
    """The idle-advance fallback must honor the same phase boundary."""

    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    class _KickoffClient:
        def __init__(self) -> None:
            self.posts: list[str] = []

        def get_json(self, path: str) -> dict:
            return {}

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append(path)
            return {"status": "completed", "metrics": {"tasks_created": 0}}

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane"))
    client = _KickoffClient()

    daemon._continue_idle_global_graph(
        client,
        engagement_id="eng-awaiting-review",
        tasks=(),
        phase="asset_review",
    )

    assert client.posts == []


def test_running_host_subgraph_suppresses_global_graph_kickoff():
    """The Host lane owns execution; the global graph must not replay Stage 1."""

    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    class _RunningHostClient:
        def __init__(self) -> None:
            self.posts: list[str] = []

        def get_json(self, path: str) -> dict:
            if path.endswith("/agent-runtime?lightweight=1"):
                return {"tasks": []}
            return {}

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append(path)
            return {}

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane"))
    client = _RunningHostClient()

    daemon._run_engagement_workers(
        client,
        engagement_id="eng-running-host",
        own_running_host_runs=1,
        structurally_finished=False,
        pool_policy={"enabled": True, "paused": False},
        current_phase="host_pentest_running",
    )

    assert not any("agent-framework/graph:run" in path for path in client.posts)


def _task(*, status="ready", worker_kind="host_pentest", run_id="", node=None, source="host_target_loop_bootstrap", owner="agent_worker"):
    metadata = {
        "source": source,
        "execution_owner": owner,
    }
    if node:
        metadata["target_phase"] = node
    if run_id and source != "derived_projection":
        metadata.update({"target_agent_task": True, "host_target_loop": True})
    return {
        "task_id": f"task-{worker_kind}-{run_id}-{node or ''}",
        "status": status,
        "worker_kind": worker_kind,
        "host_run_id": run_id,
        "metadata": metadata,
    }


def test_is_real_ready_task_filters_projections():
    assert _is_real_ready_task(_task(run_id="A", node="web_attack_channel_review"))
    assert not _is_real_ready_task(_task(status="running", run_id="A", node="web_attack_channel_review"))
    assert not _is_real_ready_task(_task(source="derived_projection", run_id="", node=""))
    assert not _is_real_ready_task(_task(owner="projection_only", run_id="", node=""))


def test_two_runs_submit_in_parallel():
    tasks = (
        _task(run_id="A", node="web_existence_validation"),
        _task(run_id="B", node="l1_service_recheck"),
    )
    specs = plan_worker_submissions(tasks=tasks, active_run_ids=set(), active_lane_count=0, max_parallel=4)
    assert {s.host_run_id for s in specs} == {"A", "B"}
    assert all(s.kind == "run" for s in specs)


def test_same_run_stays_serial():
    tasks = (
        _task(run_id="A", node="web_attack_channel_review"),
        _task(run_id="A", node="web_existence_validation"),
    )
    specs = plan_worker_submissions(tasks=tasks, active_run_ids={"A"}, active_lane_count=0, max_parallel=4)
    assert specs == ()


def test_lane_fills_remaining_slot():
    # A is active (1 slot); max_parallel=3 leaves two slots: run B takes one,
    # the stage-1 lane fills the other.
    tasks = (
        _task(run_id="B", node="l1_service_recheck"),
        _task(worker_kind="passive_recon", run_id="", node=None),
    )
    specs = plan_worker_submissions(tasks=tasks, active_run_ids={"A"}, active_lane_count=0, max_parallel=3)
    assert [s.kind for s in specs] == ["run", "lane"]
    assert specs[0].host_run_id == "B"


def test_run_priority_over_lane_when_slot_is_single():
    # A is active; only one free slot: a ready host run must win over a lane.
    tasks = (
        _task(run_id="B", node="l1_service_recheck"),
        _task(worker_kind="passive_recon", run_id="", node=None),
    )
    specs = plan_worker_submissions(tasks=tasks, active_run_ids={"A"}, active_lane_count=0, max_parallel=2)
    assert [s.kind for s in specs] == ["run"]
    assert specs[0].host_run_id == "B"


def test_projections_create_no_demand():
    tasks = (
        _task(source="derived_projection", run_id="A", node=""),
        _task(owner="projection_only", run_id="", node=""),
    )
    specs = plan_worker_submissions(tasks=tasks, active_run_ids=set(), active_lane_count=0, max_parallel=4)
    assert specs == ()


def test_max_parallel_bounds_runs():
    tasks = (
        _task(run_id="A", node="x"),
        _task(run_id="B", node="x"),
        _task(run_id="C", node="x"),
    )
    specs = plan_worker_submissions(tasks=tasks, active_run_ids=set(), active_lane_count=0, max_parallel=2)
    assert len(specs) == 2


def test_host_run_wins_over_full_lane_pool() -> None:
    # If stage-1 lanes already fill max_parallel, a ready Host run must still
    # be submitted (one extra run slot) rather than starved behind lanes.
    tasks = (
        _task(run_id="B", node="web_attack_channel_review"),
        _task(worker_kind="passive_recon", run_id="", node=None),
    )
    specs = plan_worker_submissions(tasks=tasks, active_run_ids=set(), active_lane_count=4, max_parallel=4)
    assert [s.kind for s in specs] == ["run"]
    assert specs[0].host_run_id == "B"


def test_host_handoff_wins_over_full_lane_pool() -> None:
    tasks = (
        _task(
            worker_kind="host_handoff",
            run_id="",
            node=None,
            source="agent_framework_service_handler",
            owner="agent_worker",
        ).copy(),
        _task(worker_kind="passive_recon", run_id="", node=None),
    )
    tasks[0]["metadata"]["graph_node_id"] = "target_selection"
    specs = plan_worker_submissions(tasks=tuple(tasks), active_run_ids=set(), active_lane_count=4, max_parallel=4)
    assert [s.kind for s in specs] == ["lane"]


def test_ready_run_agent_creates_host_run_demand() -> None:
    task = _task(run_id="A", node="poc_strategy_selection")
    task["metadata"]["target_agent_task"] = True
    specs = plan_worker_submissions(tasks=(task,), active_run_ids=set(), active_lane_count=0, max_parallel=4)
    assert [s.kind for s in specs] == ["run"]
    assert specs[0].host_run_id == "A"


def _snapshot_with_tasks(*tasks):
    return AgentRuntimeSnapshot(
        engagement_id="eng",
        current_phase="host_pentest_running",
        current_task_id=tasks[0].task_id if tasks else "",
        tasks=tuple(tasks),
        context_window=AgentRuntimeContextWindow(strategy="compact"),
    )


def _rt_task(task_id, *, worker_kind="host_pentest", run_id="A", node="web_attack_channel_review", status="ready", source="host_target_loop_bootstrap", owner="agent_worker"):
    target_task = source != "derived_projection"
    return AgentRuntimeTask(
        task_id=task_id,
        engagement_id="eng",
        agent_role="host_pentest",
        title=task_id,
        objective="test",
        status=status,
        phase=node or "observe",
        worker_kind=worker_kind,
        host_run_id=run_id or None,
        metadata={
            "source": source,
            "execution_owner": owner,
            **(
                {
                    "target_agent_task": True,
                    "host_target_loop": True,
                    "target_phase": node or "observe",
                }
                if target_task
                else {}
            ),
        },
    )


def test_claim_next_scoped_to_host_run():
    snap = _snapshot_with_tasks(
        _rt_task("a-node", run_id="A", node="l1_service_recheck"),
        _rt_task("b-node", run_id="B", node="l1_service_recheck"),
    )
    claimed_a, _, _ = claimable_task_from_snapshot(
        snap,
        AgentRuntimeTaskClaimRequest(actor_id="op", worker_id="w", holder_id="h", execution_owner="agent_worker", worker_kind="host_pentest", host_run_id="A"),
    )
    assert claimed_a is not None and claimed_a.task_id == "a-node"
    claimed_b, _, _ = claimable_task_from_snapshot(
        snap,
        AgentRuntimeTaskClaimRequest(actor_id="op", worker_id="w", holder_id="h", execution_owner="agent_worker", worker_kind="host_pentest", host_run_id="B"),
    )
    assert claimed_b is not None and claimed_b.task_id == "b-node"


def test_claim_next_never_claims_projections():
    snap = _snapshot_with_tasks(
        _rt_task("proj", run_id="A", node="", source="derived_projection", owner="projection_only"),
        _rt_task("real", run_id="A", node="web_attack_channel_review"),
    )
    claimed, skipped, _ = claimable_task_from_snapshot(
        snap,
        AgentRuntimeTaskClaimRequest(actor_id="op", worker_id="w", holder_id="h", execution_owner="agent_worker", worker_kind="host_pentest", host_run_id="A"),
    )
    assert claimed is not None and claimed.task_id == "real"
    assert "proj" in skipped


def test_claim_next_never_reopens_a_retired_host_stage_task() -> None:
    snap = _snapshot_with_tasks(
        _rt_task(
            "host_stage.legacy.run_agent",
            run_id="A",
            node="l3_safe_validation",
            source="host_stage_run_agent_bootstrap",
        ),
    )
    snap.tasks[0].metadata.clear()
    snap.tasks[0].metadata.update(
        {
            "source": "host_stage_run_agent_bootstrap",
            "execution_owner": "agent_worker",
            "host_stage_run_agent": True,
            "host_stage_node": "l3_safe_validation",
        }
    )

    claimed, skipped, _ = claimable_task_from_snapshot(
        snap,
        AgentRuntimeTaskClaimRequest(
            actor_id="op",
            worker_id="w",
            holder_id="h",
            execution_owner="agent_worker",
            worker_kind="host_pentest",
            host_run_id="A",
        ),
    )

    assert claimed is None
    assert skipped == ("host_stage.legacy.run_agent",)


def test_engagement_has_active_work_ready_or_running():
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    ready = [_task(status="ready", source="agent_framework_service_handler", owner="agent_worker")]
    running = [_task(status="running", source="agent_framework_service_handler", owner="agent_worker")]
    terminal = [_task(status="completed", source="agent_framework_service_handler", owner="agent_worker")]
    assert daemon._engagement_has_active_work("eng-1", ready) is True
    assert daemon._engagement_has_active_work("eng-1", running) is True
    assert daemon._engagement_has_active_work("eng-1", terminal) is False
    assert daemon._engagement_has_active_work("eng-1", []) is False


def test_engagement_has_active_work_detects_live_futures():
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    daemon._pool = ThreadPoolExecutor(max_workers=1)
    gate = threading.Event()

    def slow():
        gate.wait(2.0)
        return "done"

    future = daemon._pool.submit(slow)
    daemon._engagement_futures.setdefault("eng-live", set()).add(future)
    try:
        assert daemon._engagement_has_active_work("eng-live", []) is True
        gate.set()
        future.result(timeout=2.0)
        assert daemon._engagement_has_active_work("eng-live", []) is False
    finally:
        daemon._pool.shutdown(wait=True)


def test_removed_engagement_futures_do_not_pin_scheduler_capacity():
    from concurrent.futures import Future
    from netsec_control_plane.agent_worker_daemon import (
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000")
    )
    lane = Future()
    lane.set_running_or_notify_cancel()
    run = Future()
    run.set_running_or_notify_cancel()
    daemon._engagement_futures["eng-deleted"] = {lane}
    daemon._lane_future_submitted_at[id(lane)] = 1.0
    daemon._run_futures[("eng-deleted", "run-deleted")] = run
    daemon._run_future_submitted_at[("eng-deleted", "run-deleted")] = 1.0

    removed = daemon._reap_orphan_worker_futures({"eng-live"})

    assert removed == 2
    assert "eng-deleted" not in daemon._engagement_futures
    assert ("eng-deleted", "run-deleted") not in daemon._run_futures
    assert daemon._in_flight_worker_count() == 0


def test_claimable_run_agent_matches_host_run_scope() -> None:
    snap = _snapshot_with_tasks(
        _rt_task("run-agent", run_id="A", node="poc_strategy_selection"),
    )
    claimed, _, _ = claimable_task_from_snapshot(
        snap,
        AgentRuntimeTaskClaimRequest(
            actor_id="op",
            worker_id="w",
            holder_id="h",
            execution_owner="agent_worker",
            worker_kind="host_pentest",
            host_run_id="A",
        ),
    )
    assert claimed is not None and claimed.task_id == "run-agent"


def test_finished_engagement_sweep_cancels_only_unclaimed_lane_tasks():
    """A finished engagement keeps nothing that could never be driven again.

    The first version of this sweep preserved closure-family tasks (evidence judge /
    report writer) on the theory that they "can still run".  On a finished engagement
    whose pool is off there is no driver for them at all -- measured 2026-09-18: r21 sat
    with **169** open tasks (154 ready + 10 deferred + 5 blocked, all
    ``retry.report_writer.*``) long after its run ended, which is what made a closed run
    look busy.  A task with an active lease is still never touched.
    """
    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    class _Client:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append((path, payload))
            return {}

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane"))
    client = _Client()
    tasks = (
        {"task_id": "lane-ready", "status": "ready"},
        {"task_id": "lane-planned", "status": "planned"},
        {"task_id": "lane-running", "status": "running", "lease": {"status": "active"}},
        {"task_id": "closure-judge", "status": "ready", "worker_kind": "evidence_judge"},
        {"task_id": "already-done", "status": "completed"},
    )

    cancelled = daemon._supersede_finished_engagement_lane_tasks(
        client,
        engagement_id="eng-finished",
        tasks=tasks,
    )

    assert cancelled == 3
    updated = {path.rsplit("/", 1)[-1] for path, _payload in client.posts}
    assert updated == {"lane-ready:update", "lane-planned:update", "closure-judge:update"}
    assert all(payload["status"] == "cancelled" for _path, payload in client.posts)
    closure_payload = next(
        payload for path, payload in client.posts if path.endswith("closure-judge:update")
    )
    assert closure_payload["metadata"]["closure_task"] is True
    assert "Closed with the run" in closure_payload["summary"]
    assert not any(path.endswith("lane-running:update") for path, _ in client.posts), (
        "a task with an active lease must never be swept"
    )


class _PausedPoolClient:
    def __init__(self, *, paused: bool, tasks: tuple[dict, ...] = ()) -> None:
        self.paused = paused
        self.tasks = tasks
        self.puts: list[tuple[str, dict]] = []
        self.posts: list[tuple[str, dict]] = []

    def get_json(self, path: str) -> dict:
        if path.endswith("/agent-runtime/worker-pool"):
            return {"policy": {"enabled": True, "paused": self.paused}}
        if "/agent-runtime" in path:
            return {"tasks": list(self.tasks)}
        return {}

    def post_json(self, path: str, payload: dict) -> dict:
        self.posts.append((path, payload))
        return {"status": "queued"}

    def put_json(self, path: str, payload: dict) -> dict:
        self.puts.append((path, payload))
        return {}


def test_finished_engagement_keeps_its_pause_and_still_gets_its_report():
    """终态项目的收尾不能被暂停挡住，但也不能靠"解除暂停"来通过。

    早前的做法是**清除暂停**，好让轮询走到报告写手那一步——代价是整块任务板重新变活：
    run 的 supervisor / run agent / 阶段 lane 又一次可被认领，于是已经结束的 run 被反复重新驱动、
    任务板反复长出新任务（实测：一个终态 engagement 在 146 次 poll 后仍带着开放任务）。
    现在收尾走**专用直发**（report-writer:enqueue），池子策略原样保留。
    """
    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane"))
    finished = _PausedPoolClient(
        paused=True,
        tasks=(
            {"task_id": "task.report.writer.eng-finished-pool", "status": "ready", "worker_kind": "report_writer", "metadata": {}},
            {"task_id": "derived.supervisor.root.eng-finished-pool", "status": "ready", "worker_kind": "supervisor", "metadata": {}},
        ),
    )

    daemon._run_engagement_workers(
        finished,
        engagement_id="eng-finished-pool",
        structurally_finished=True,
    )

    # The operator's pause stays exactly where they put it ...
    assert finished.puts == [], "a finished engagement must not clear its pause"
    # ... and the report is still dispatched, through its dedicated route.
    assert any(path.endswith("/report-writer:enqueue") for path, _payload in finished.posts)
    # Nothing is *claimed*: the board's leftovers are only retired, and the sweep
    # names the supervisor projection as a leftover rather than handing it work.
    assert all(":claim-next" not in path for path, _payload in finished.posts)
    supervisor_updates = [
        payload
        for path, payload in finished.posts
        if "derived.supervisor.root.eng-finished-pool" in path
    ]
    assert supervisor_updates and all(
        payload.get("status") == "cancelled" for payload in supervisor_updates
    )


def test_report_writer_queued_is_not_treated_as_completion():
    """``queued`` means the background writer launched, not that a report exists."""

    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane"))
    client = _PausedPoolClient(paused=False)

    daemon._dispatch_report_writer_task(
        client,
        engagement_id="eng-report-queued",
        task={"task_id": "task.report.writer.eng-report-queued"},
    )

    enqueue_posts = [
        (path, payload)
        for path, payload in client.posts
        if path.endswith("/report-writer:enqueue")
    ]
    assert len(enqueue_posts) == 1
    assert not any(":update" in path for path, _payload in client.posts)


def test_active_engagement_keeps_its_worker_pool_pause():
    """运行中的暂停必须被尊重，不能被终态逻辑误清除。"""
    from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
        AgentWorkerDaemon,
        AgentWorkerDaemonConfig,
    )

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://control-plane"))
    active = _PausedPoolClient(paused=True)

    completed, tasks = daemon._run_engagement_workers(
        active,
        engagement_id="eng-active-pool",
        structurally_finished=False,
    )

    assert active.puts == []
    assert completed == [] and tasks == ()
