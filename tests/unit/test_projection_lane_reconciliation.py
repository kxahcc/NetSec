"""Supervisor-plan projection rows must never advertise work nobody can claim.

r9 acceptance run: ``task.evidence.judge`` / ``task.knowledge.retriever`` /
``task.skill.loader`` sat at ``status="ready"`` with zero leases for 15 minutes
while the worker daemon skipped them (they are ``execution_owner ==
projection_only`` read models).  The board read as a stalled run.  These tests
pin the two truthful outcomes: mirror the real lane that ran, or report the
lane as not used on this route once the engagement is terminal.
"""

from __future__ import annotations

from types import SimpleNamespace

from netsec_control_plane.agent_runtime import (
    _host_runs_all_terminal,
    _reconcile_projection_lanes,
    _task_is_projection_only,
    _task_or_retry_successor_completed,
)
from netsec_control_plane.agent_framework_bridge import (
    _graph_worker_generation_wait_reason,
)
from netsec_control_plane.app_models import AgentRuntimeTask


def _task(
    task_id: str,
    *,
    status: str = "completed",
    worker_kind: str = "",
    agent_role: str = "",
    projection: bool = False,
    source: str = "",
) -> AgentRuntimeTask:
    metadata: dict[str, object] = {}
    if projection:
        metadata = {"source": "derived_projection", "execution_owner": "projection_only"}
    elif source:
        # Host stage node rows are ``projection_only`` while still mirroring a
        # node the LangGraph executed: they must count as real work.
        metadata = {"source": source, "execution_owner": "projection_only"}
    return AgentRuntimeTask(
        task_id=task_id,
        engagement_id="eng-1",
        title=task_id,
        objective=task_id,
        status=status,
        phase="host_run_review",
        worker_kind=worker_kind or None,
        agent_role=agent_role or "supervisor",
        metadata=metadata,
    )


def test_projection_lane_mirrors_the_real_lane_that_ran() -> None:
    tasks = (
        _task("task.knowledge.retriever.eng-1", status="ready", worker_kind="knowledge_retriever", agent_role="knowledge", projection=True),
        _task("task.skill.loader.eng-1", status="ready", worker_kind="skill_loader", agent_role="skill_distiller", projection=True),
        _task("task.evidence.judge.eng-1", status="ready", worker_kind="evidence_judge", agent_role="evidence_judge", projection=True),
        _task("operator.knowledge...", worker_kind="knowledge_retriever", agent_role="knowledge"),
        _task("operator.skills...", worker_kind="skill_loader"),
        # The evidence judge lane runs as a Host stage node: same role, different
        # kind, and the node row itself is ``projection_only`` (it mirrors a
        # LangGraph execution) while still being real completed work.
        _task(
            "host_stage...host_evidence_judge",
            worker_kind="host_pentest",
            agent_role="evidence_judge",
            source="host_stage_langgraph_materializer",
        ),
        _task("task.web.safe_validation.eng-1", status="ready", worker_kind="safe_validation", agent_role="web_asset_intelligence", projection=True),
    )

    by_id = {task.task_id: task for task in _reconcile_projection_lanes(tasks, engagement_terminal=True)}

    for task_id in ("task.knowledge.retriever.eng-1", "task.skill.loader.eng-1", "task.evidence.judge.eng-1"):
        row = by_id[task_id]
        assert row.status == "completed"
        assert row.metadata["satisfaction"] == "real_lane"
        assert row.metadata["satisfied_by"]
    # A projection with no counterpart on the finished route is explicitly
    # cancelled; it must not remain a "ready" row that nobody can execute.
    unused = by_id["task.web.safe_validation.eng-1"]
    assert unused.status == "cancelled"
    assert unused.metadata["route_excluded"] is True
    assert unused.metadata["projection_superseded"] == "engagement_completed"


def test_unused_projection_lane_stops_looking_pending_after_the_run_ends() -> None:
    tasks = (
        _task("task.knowledge.retriever.eng-1", status="ready", worker_kind="knowledge_retriever", agent_role="knowledge", projection=True),
    )
    (row,) = _reconcile_projection_lanes(tasks, engagement_terminal=True)
    assert row.status == "cancelled"
    assert row.metadata["route_excluded"] is True
    assert row.metadata["projection_superseded"] == "engagement_completed"

    # While the engagement is still running the lane is a live plan item.
    (pending,) = _reconcile_projection_lanes(tasks, engagement_terminal=False)
    assert pending.status == "ready"


def test_failed_projection_is_repaired_from_completed_real_lane() -> None:
    tasks = (
        _task(
            "operator.web_surface.failed",
            status="failed",
            worker_kind="web_surface",
            agent_role="web_asset_intelligence",
        ),
        _task(
            "task.web.safe_validation.eng-1",
            status="failed",
            worker_kind="safe_validation",
            agent_role="web_asset_intelligence",
            projection=True,
        ),
        _task(
            "resume.web_surface",
            status="completed",
            worker_kind="web_surface",
            agent_role="web_asset_intelligence",
        ),
    )

    by_id = {
        task.task_id: task
        for task in _reconcile_projection_lanes(tasks, engagement_terminal=False)
    }
    projection = by_id["task.web.safe_validation.eng-1"]

    assert projection.status == "completed"
    assert projection.metadata["satisfaction"] == "real_lane"
    assert projection.metadata["satisfied_by"] == "resume.web_surface"


def test_completed_resume_branch_satisfies_its_failed_source() -> None:
    failed = _task("operator.web_surface", status="failed", worker_kind="web_surface")
    resumed = _task(
        "resume.web_surface",
        status="completed",
        worker_kind="web_surface",
    ).model_copy(
        update={
            "source_task_id": failed.task_id,
            "metadata": {"branch_mode": "resume"},
        }
    )

    assert _task_or_retry_successor_completed(
        failed.task_id,
        {failed.task_id: failed, resumed.task_id: resumed},
        visited=set(),
    )


def test_completed_resume_closes_the_graph_worker_generation() -> None:
    events = (
        SimpleNamespace(
            event_type="agent_runtime.task_created",
            payload={
                "task": {
                    "task_id": "source",
                    "status": "ready",
                    "metadata": {"source": "agent_framework_service_handler"},
                }
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.task_created",
            payload={
                "task": {
                    "task_id": "resume",
                    "status": "ready",
                    "source_task_id": "source",
                    "metadata": {
                        "source": "agent_framework_service_handler",
                        "branch_mode": "resume",
                    },
                }
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.task_updated",
            payload={
                "task_id": "resume",
                "update": {"status": "completed"},
            },
        ),
    )
    store = SimpleNamespace(list_events=lambda _engagement_id: events)

    assert _graph_worker_generation_wait_reason(store, "eng-1") == ""


def test_completed_resume_closes_the_entire_graph_generation_chain() -> None:
    """A resumed retry must supersede every stale ancestor in its branch."""

    events = (
        SimpleNamespace(
            event_type="agent_runtime.task_created",
            payload={
                "task": {
                    "task_id": "source",
                    "status": "ready",
                    "metadata": {"source": "agent_framework_service_handler"},
                }
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.task_created",
            payload={
                "task": {
                    "task_id": "resume-1",
                    "status": "ready",
                    "source_task_id": "source",
                    "metadata": {
                        "source": "agent_framework_service_handler",
                        "branch_mode": "resume",
                    },
                }
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.task_created",
            payload={
                "task": {
                    "task_id": "resume-2",
                    "status": "ready",
                    "source_task_id": "resume-1",
                    "metadata": {
                        "source": "agent_framework_service_handler",
                        "branch_mode": "resume",
                    },
                }
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.task_updated",
            payload={
                "task_id": "resume-2",
                "update": {"status": "completed"},
            },
        ),
    )
    store = SimpleNamespace(list_events=lambda _engagement_id: events)

    assert _graph_worker_generation_wait_reason(store, "eng-1") == ""


def test_failed_graph_worker_pauses_until_retry_successor_completes() -> None:
    failed = SimpleNamespace(
        event_type="agent_runtime.task_created",
        payload={
            "task": {
                "task_id": "stage1",
                "status": "failed",
                "metadata": {"source": "agent_framework_service_handler"},
            }
        },
    )
    paused_store = SimpleNamespace(list_events=lambda _engagement_id: (failed,))
    assert _graph_worker_generation_wait_reason(paused_store, "eng-1") == (
        "runtime_worker_generation_active"
    )

    retry_success = (
        failed,
        SimpleNamespace(
            event_type="agent_runtime.task_created",
            payload={
                "task": {
                    "task_id": "stage1-retry",
                    "status": "ready",
                    "source_task_id": "stage1",
                    "metadata": {
                        "source": "agent_framework_service_handler",
                        "branch_mode": "retry",
                    },
                }
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.task_updated",
            payload={
                "task_id": "stage1-retry",
                "update": {"status": "completed"},
            },
        ),
    )
    recovered_store = SimpleNamespace(list_events=lambda _engagement_id: retry_success)
    assert _graph_worker_generation_wait_reason(recovered_store, "eng-1") == ""


def test_real_lanes_are_never_rewritten() -> None:
    tasks = (_task("task.knowledge.retriever.eng-1", status="ready", worker_kind="knowledge_retriever", agent_role="knowledge"),)
    (row,) = _reconcile_projection_lanes(tasks, engagement_terminal=True)
    assert row.status == "ready"
    assert not _task_is_projection_only(row)


def test_host_runs_all_terminal_requires_every_run_terminal() -> None:
    def run(status: str) -> SimpleNamespace:
        return SimpleNamespace(status=status)

    assert _host_runs_all_terminal(()) is False
    assert _host_runs_all_terminal((run("succeeded"), run("cancelled"))) is True
    assert _host_runs_all_terminal((run("succeeded"), run("running"))) is False
