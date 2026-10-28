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
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import agent_runtime as runtime_module  # noqa: E402
from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskLease,
    sweep_expired_task_leases,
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
