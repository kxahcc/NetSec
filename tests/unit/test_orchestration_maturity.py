from datetime import datetime, timedelta, timezone

from netsec_control_plane.agent_runtime import (
    AgentRuntimeTask,
    AgentRuntimeTaskLease,
    _expire_stale_task_leases,
)
from netsec_control_plane.missions import (
    MissionStatus,
    _mission_status_from_runtime_tasks,
    _product_mission_status,
)


def _task(status: str, worker_kind: str = "host_pentest", *, updated: datetime | None = None) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id=f"task-{status}-{worker_kind}",
        engagement_id="eng-test",
        mission_id="mission-test",
        agent_role="host_pentest" if worker_kind == "host_pentest" else "supervisor",
        title="t",
        objective="o",
        status=status,
        phase="host_pentest",
        worker_kind=worker_kind,
        updated_at=updated or datetime.now(timezone.utc),
    )


def test_mission_status_planned_leftover_does_not_resurrect_completed_host_run() -> None:
    tasks = (_task("planned"), _task("completed"))
    status = _mission_status_from_runtime_tasks(tasks, fallback=MissionStatus.COMPLETED)
    assert status is MissionStatus.COMPLETED


def test_mission_status_real_running_task_keeps_host_run_running() -> None:
    tasks = (_task("running"), _task("completed"))
    status = _mission_status_from_runtime_tasks(tasks, fallback=MissionStatus.COMPLETED)
    assert status is MissionStatus.RUNNING


def test_product_mission_status_planned_current_with_terminal_host() -> None:
    status = _product_mission_status(
        MissionStatus.PLANNED,
        mission_id="m",
        tasks=(_task("planned"),),
        host_terminal=MissionStatus.COMPLETED,
    )
    assert status is MissionStatus.COMPLETED


def test_product_mission_status_running_without_terminal_authority_stays_running() -> None:
    status = _product_mission_status(
        MissionStatus.RUNNING,
        mission_id="m",
        tasks=(_task("planned"),),
        host_terminal=None,
    )
    assert status is MissionStatus.RUNNING


def test_expire_stale_task_leases_keeps_a_valid_lease_during_a_long_run() -> None:
    now = datetime.now(timezone.utc)
    lease = AgentRuntimeTaskLease(
        lease_id="lease-1",
        task_id="task-1",
        worker_id="w0",
        holder_id="h0",
        expires_at=now + timedelta(seconds=1800),
        heartbeat_at=now - timedelta(seconds=600),
    )
    task = _task("running", updated=now - timedelta(seconds=600))
    task = task.model_copy(update={"lease": lease})
    expired = _expire_stale_task_leases((task,), now=now)
    assert len(expired) == 1
    assert expired[0].status == "running"
    assert expired[0].lease is not None
    assert expired[0].lease.status == "active"


def test_expire_stale_task_leases_marks_an_actually_expired_lease() -> None:
    now = datetime.now(timezone.utc)
    lease = AgentRuntimeTaskLease(
        lease_id="lease-expired",
        task_id="task-expired",
        worker_id="w0",
        holder_id="h0",
        expires_at=now - timedelta(seconds=1),
        heartbeat_at=now - timedelta(seconds=600),
    )
    task = _task("running", updated=now - timedelta(seconds=600))
    task = task.model_copy(update={"lease": lease})

    expired = _expire_stale_task_leases((task,), now=now)

    assert len(expired) == 1
    assert expired[0].status == "ready"
    assert expired[0].lease is not None
    assert expired[0].lease.status == "expired"


def test_expire_stale_task_leases_keeps_fresh_lease_active() -> None:
    now = datetime.now(timezone.utc)
    lease = AgentRuntimeTaskLease(
        lease_id="lease-2",
        task_id="task-2",
        worker_id="w0",
        holder_id="h0",
        expires_at=now + timedelta(seconds=1800),
        heartbeat_at=now,
    )
    task = _task("running", updated=now)
    task = task.model_copy(update={"lease": lease})
    result = _expire_stale_task_leases((task,), now=now)
    assert len(result) == 1
    assert result[0].status == "running"
    assert result[0].lease is not None
    assert result[0].lease.status == "active"


def test_expire_stale_task_leases_normalizes_sqlite_naive_timestamps() -> None:
    now = datetime.now(timezone.utc)
    lease = AgentRuntimeTaskLease(
        lease_id="lease-naive",
        task_id="task-naive",
        worker_id="w0",
        holder_id="h0",
        expires_at=(now + timedelta(seconds=1800)).replace(tzinfo=None),
        heartbeat_at=(now - timedelta(seconds=60)).replace(tzinfo=None),
    )
    task = _task("running", updated=now).model_copy(update={"lease": lease})

    result = _expire_stale_task_leases((task,), now=now)

    assert result[0].status == "running"
    assert result[0].lease is not None
    assert result[0].lease.status == "active"


def test_expire_stale_task_leases_tolerates_backward_clock_step() -> None:
    now = datetime.now(timezone.utc)
    lease = AgentRuntimeTaskLease(
        lease_id="lease-clock-step",
        task_id="task-clock-step",
        worker_id="w0",
        holder_id="h0",
        expires_at=now - timedelta(seconds=10),
        heartbeat_at=now + timedelta(seconds=3600),
    )
    task = _task("running", updated=now)
    task = task.model_copy(update={"lease": lease})

    result = _expire_stale_task_leases((task,), now=now)

    assert result[0].status == "running"
    assert result[0].lease is not None
    assert result[0].lease.status == "active"
