"""An archived session's work is not claimable while it is archived.

Measured 2026-09-19: archiving a forked branch left its task ``ready`` with no lease, and the
claim path only skipped ``paused`` sessions -- nothing consulted ``archived_session_ids``.  The
gap had not shown because the branch happened to be paused as well, so the pause check covered
it.  Archiving a *running* session would have left its turn claimable: the pool would start work
for a conversation the console no longer shows.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeSession,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskClaimRequest,
    claimable_task_from_snapshot,
)


def _task(task_id: str, session_id: str, *, status: str = "ready") -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id=task_id,
        engagement_id="eng-claim",
        mission_id="",
        conversation_id=session_id,
        graph_run_id="",
        agent_role="host_pentest",
        title=task_id,
        objective="test objective",
        status=status,
        phase="host",
        worker_kind="host_pentest",
        session_id=session_id,
        metadata={"source": "host_stage_langgraph_materializer", "execution_owner": "agent_worker"},
    )


def _session(session_id: str, status: str) -> AgentRuntimeSession:
    return AgentRuntimeSession(
        session_id=session_id,
        engagement_id="eng-claim",
        agent_role="host_pentest",
        status=status,
        root_task_id="task-root",
        context_window=AgentRuntimeContextWindow(strategy="test"),
    )


def _snapshot(
    tasks: tuple[AgentRuntimeTask, ...],
    sessions: tuple[AgentRuntimeSession, ...],
    archived: tuple[str, ...],
) -> AgentRuntimeSnapshot:
    return AgentRuntimeSnapshot(
        engagement_id="eng-claim",
        current_phase="host",
        current_task_id=tasks[0].task_id if tasks else "",
        sessions=sessions,
        archived_session_ids=archived,
        tasks=tasks,
        workers=(),
        context_window=AgentRuntimeContextWindow(strategy="test"),
        metrics={},
        warnings=(),
        recommended_actions=(),
    )


def test_an_archived_sessions_task_is_not_claimed() -> None:
    snapshot = _snapshot(
        (_task("task-archived", "conv-archived"),),
        (_session("conv-archived", "active"),),
        ("conv-archived",),
    )

    task, skipped, _reason = claimable_task_from_snapshot(
        snapshot, AgentRuntimeTaskClaimRequest(actor_id="worker")
    )

    assert task is None, task
    assert skipped == ("task-archived",), skipped


def test_a_live_sessions_task_is_still_claimed() -> None:
    """Non-vacuity: the archived check must not stop ordinary work."""

    snapshot = _snapshot(
        (_task("task-live", "conv-live"),),
        (_session("conv-live", "active"),),
        (),
    )

    task, _skipped, _reason = claimable_task_from_snapshot(
        snapshot, AgentRuntimeTaskClaimRequest(actor_id="worker")
    )

    assert task is not None and task.task_id == "task-live"


def test_unarchiving_makes_the_task_claimable_again() -> None:
    """Archiving puts work aside; it does not destroy it."""

    tasks = (_task("task-parked", "conv-parked"),)
    sessions = (_session("conv-parked", "active"),)

    assert claimable_task_from_snapshot(
        _snapshot(tasks, sessions, ("conv-parked",)),
        AgentRuntimeTaskClaimRequest(actor_id="worker"),
    )[0] is None
    restored = claimable_task_from_snapshot(
        _snapshot(tasks, sessions, ()), AgentRuntimeTaskClaimRequest(actor_id="worker")
    )[0]
    assert restored is not None and restored.task_id == "task-parked"
