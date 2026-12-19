"""A restarted control plane must not leave the run parked on a dead lease.

Every embedded Agent Worker is re-created with the process, so a lease last
heartbeated before this process started cannot belong to a worker that is still
alive.  Measured live on the fifth acceptance run: the control plane restarted
mid-node, the run agent's lease stayed ``active`` with the previous process's
heartbeat, and the run sat parked for the full heartbeat-stale window before the
sweep would look at it.
"""

from __future__ import annotations

import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane import agent_runtime as runtime_module  # noqa: E402
from netsec_legacy_v2_runtime import agent_worker_daemon as daemon_module  # noqa: E402
from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeTaskLeaseRequest,
    AgentRuntimeTaskHeartbeatRequest,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskLease,
    AgentRuntimeTaskReleaseRequest,
    sweep_expired_task_leases,
)
from netsec_legacy_v2_runtime.agent_worker_daemon import (  # noqa: E402
    AgentWorkerDaemon,
    AgentWorkerDaemonConfig,
)


def _window() -> AgentRuntimeContextWindow:
    return AgentRuntimeContextWindow(
        schema_version="netsec.agent_context_window/1",
        strategy="lightweight",
        max_context_tokens=1,
        estimated_input_tokens=0,
        retained_tokens=0,
        compressed_tokens=0,
        raw_item_count=0,
        retained_item_count=0,
        compressed_item_count=0,
        overflow_state="ok",
        pinned_refs=(),
        sections=(),
    )


def _lease(heartbeat_at: datetime) -> AgentRuntimeTaskLease:
    return AgentRuntimeTaskLease(
        lease_id="lease-1",
        task_id="task-1",
        worker_id="agent-worker-embedded-agent-worker:kali:w0-1",
        holder_id="agent-worker-embedded-agent-worker:kali:w0-1",
        status="active",
        acquired_at=heartbeat_at,
        heartbeat_at=heartbeat_at,
        expires_at=heartbeat_at + timedelta(seconds=1800),
        heartbeat_count=5,
    )


def _snapshot(heartbeat_at: datetime, status: str = "running") -> AgentRuntimeSnapshot:
    return AgentRuntimeSnapshot(
        engagement_id="eng-1",
        current_phase="host_pentest",
        current_task_id="task-1",
        tasks=(
            AgentRuntimeTask(
                task_id="task-1",
                engagement_id="eng-1",
                agent_role="host_pentest",
                title="run agent",
                objective="keep going",
                status=status,
                phase="host_pentest",
                worker_kind="host_pentest",
                lease=_lease(heartbeat_at),
            ),
        ),
        context_window=_window(),
        metrics={},
    )


def _now_after_boot_grace() -> datetime:
    return runtime_module._PROCESS_STARTED_AT + timedelta(
        seconds=runtime_module._WORKER_BOOT_GRACE_SECONDS + 1
    )


def test_a_lease_older_than_this_process_is_released_on_the_next_sweep() -> None:
    heartbeat = runtime_module._PROCESS_STARTED_AT - timedelta(seconds=90)

    task_ids, events = sweep_expired_task_leases(
        engagement_id="eng-1",
        snapshot=_snapshot(heartbeat),
        actor_id="daemon",
        now=_now_after_boot_grace(),
    )

    assert task_ids == ("task-1",)
    assert events and events[0].payload["status"] == "ready"
    assert "predates the control-plane process" in events[0].payload["reason"]


def test_a_sqlite_naive_heartbeat_does_not_break_the_expired_lease_sweep() -> None:
    """SQLite may round-trip UTC timestamps without tzinfo.

    The sweep must normalize those values before comparing them with the
    process clock.  A TypeError here turns recovery into a control-plane
    failure and strands terminal work behind a dead lease.
    """

    heartbeat = runtime_module._PROCESS_STARTED_AT.replace(tzinfo=None) - timedelta(
        seconds=90
    )

    task_ids, events = sweep_expired_task_leases(
        engagement_id="eng-1",
        snapshot=_snapshot(heartbeat),
        actor_id="daemon",
        now=_now_after_boot_grace(),
    )

    assert task_ids == ("task-1",)
    assert events and events[0].payload["status"] == "ready"


def test_a_lease_this_process_is_still_holding_is_left_alone() -> None:
    """The grace exists for a worker that survives a restart and keeps beating."""

    heartbeat = runtime_module._PROCESS_STARTED_AT + timedelta(seconds=5)

    task_ids, _events = sweep_expired_task_leases(
        engagement_id="eng-1",
        snapshot=_snapshot(heartbeat),
        actor_id="daemon",
        now=_now_after_boot_grace(),
    )

    assert task_ids == ()


def test_a_long_model_call_is_not_reaped_before_the_lease_expires() -> None:
    heartbeat = runtime_module._PROCESS_STARTED_AT + timedelta(seconds=5)
    now = heartbeat + timedelta(seconds=600)

    task_ids, _events = sweep_expired_task_leases(
        engagement_id="eng-1",
        snapshot=_snapshot(heartbeat),
        actor_id="daemon",
        now=now,
    )

    assert task_ids == ()


def test_a_future_heartbeat_is_not_reaped_after_a_clock_step() -> None:
    """A backward wall-clock step must not turn a live lease into a dead one."""

    now = _now_after_boot_grace()
    heartbeat = now + timedelta(seconds=3600)

    task_ids, _events = sweep_expired_task_leases(
        engagement_id="eng-1",
        snapshot=_snapshot(heartbeat),
        actor_id="daemon",
        now=now,
    )

    assert task_ids == ()


def test_a_projection_expired_lease_with_live_facts_is_not_reaped() -> None:
    now = _now_after_boot_grace()
    snapshot = _snapshot(now)
    lease = snapshot.tasks[0].lease
    assert lease is not None
    snapshot = snapshot.model_copy(
        update={
            "tasks": (
                snapshot.tasks[0].model_copy(
                    update={"lease": lease.model_copy(update={"status": "expired"})},
                ),
            )
        }
    )

    task_ids, _events = sweep_expired_task_leases(
        engagement_id="eng-1",
        snapshot=snapshot,
        actor_id="daemon",
        now=now,
    )

    assert task_ids == ()


def test_current_utc_time_is_bounded_by_monotonic_elapsed(monkeypatch) -> None:
    """A six-hour wall-clock jump cannot make every lease look expired."""

    started_at = datetime.now(timezone.utc) - timedelta(hours=6)
    monkeypatch.setattr(runtime_module, "_PROCESS_STARTED_AT", started_at)
    monkeypatch.setattr(
        runtime_module,
        "_PROCESS_STARTED_MONOTONIC",
        time.monotonic() - 60,
    )

    now = runtime_module._current_utc_time()

    assert started_at <= now < started_at + timedelta(seconds=120)


def test_heartbeat_and_release_use_the_runtime_clock(monkeypatch) -> None:
    """Lease writes must not fall back to a jumped host wall clock."""

    bounded_now = datetime(2026, 10, 28, 12, 29, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(runtime_module, "_current_utc_time", lambda: bounded_now)
    task = _snapshot(
        heartbeat_at=bounded_now - timedelta(seconds=90),
    ).tasks[0]

    heartbeat = runtime_module.task_with_heartbeat(
        task,
        AgentRuntimeTaskHeartbeatRequest(
            lease_id=task.lease.lease_id,
            holder_id=task.lease.holder_id,
            actor_id="worker",
        ),
    )
    released = runtime_module.task_with_release(
        heartbeat,
        AgentRuntimeTaskReleaseRequest(
            lease_id=heartbeat.lease.lease_id,
            actor_id="daemon",
            reason="test",
        ),
    )

    assert heartbeat.updated_at == bounded_now
    assert heartbeat.lease.heartbeat_at == bounded_now
    assert released.updated_at == bounded_now
    assert released.lease.heartbeat_at == bounded_now


def test_terminal_tasks_are_not_revived_by_lease_or_heartbeat() -> None:
    task = _snapshot(
        heartbeat_at=datetime(2026, 10, 28, 12, 0, tzinfo=timezone.utc),
        status="cancelled",
    ).tasks[0]

    leased = runtime_module.task_with_lease(
        task,
        AgentRuntimeTaskLeaseRequest(holder_id="worker", actor_id="worker"),
    )
    heartbeat = runtime_module.task_with_heartbeat(
        task,
        AgentRuntimeTaskHeartbeatRequest(
            lease_id=task.lease.lease_id,
            holder_id=task.lease.holder_id,
            actor_id="worker",
        ),
    )

    assert leased.status == "cancelled"
    assert leased.lease == task.lease
    assert heartbeat.status == "cancelled"
    assert heartbeat.lease.status == "active"
    assert heartbeat.lease.heartbeat_count == task.lease.heartbeat_count + 1


def test_progress_watchdog_uses_the_runtime_clock(monkeypatch) -> None:
    """A host clock jump must not turn a live model call into a six-hour stall."""

    class Client:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict[str, object]]] = []

        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/agent-runtime?lightweight=1")
            return {
                "tasks": [
                    {
                        "task_id": "task-1",
                        "status": "running",
                        "updated_at": "2026-10-28T12:27:48Z",
                        "lease": {"status": "active"},
                    }
                ]
            }

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            self.posts.append((path, payload))
            return {}

    bounded_now = datetime(2026, 10, 28, 12, 29, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(daemon_module, "_current_utc_time", lambda: bounded_now)
    daemon = AgentWorkerDaemon(
        AgentWorkerDaemonConfig(control_plane_url="http://control-plane.test")
    )
    client = Client()
    try:
        daemon._release_progress_stalled_tasks(
            client,
            engagement_id="eng-1",
            stale_seconds=900.0,
        )
    finally:
        daemon._graph_kickoff_pool.shutdown(wait=True)

    assert client.posts == []


def test_the_boot_rule_waits_for_its_grace() -> None:
    """A lease is not judged against the boot instant before the grace elapses."""

    heartbeat = runtime_module._PROCESS_STARTED_AT - timedelta(seconds=1)

    task_ids, _events = sweep_expired_task_leases(
        engagement_id="eng-1",
        snapshot=_snapshot(heartbeat),
        actor_id="daemon",
        now=runtime_module._PROCESS_STARTED_AT,
    )

    assert task_ids == ()
