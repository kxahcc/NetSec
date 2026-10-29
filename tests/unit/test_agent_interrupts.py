from __future__ import annotations

from netsec_control_plane.agent_interrupts import (
    agent_task_interrupt_pending,
    agent_task_interrupt_requested,
    clear_agent_task_interrupt,
    signal_agent_task_interrupt,
)


def test_interrupt_flag_is_single_shot_and_scoped_to_task() -> None:
    signal_agent_task_interrupt("eng-a", "task-1")
    assert agent_task_interrupt_requested("eng-a", "task-1") == (True, "agent_message")
    # Consumed by the first poller; a second check must not fire again.
    assert agent_task_interrupt_requested("eng-a", "task-1") == (False, "")

    signal_agent_task_interrupt("eng-a", "task-1")
    signal_agent_task_interrupt("eng-a", "task-2")
    assert agent_task_interrupt_requested("eng-a", "task-1") == (True, "agent_message")
    assert agent_task_interrupt_requested("eng-a", "task-2") == (True, "agent_message")
    assert agent_task_interrupt_requested("eng-a", "task-2") == (False, "")


def test_interrupt_carries_stop_reason() -> None:
    signal_agent_task_interrupt("eng-a", "task-1", reason="agent_stop")
    assert agent_task_interrupt_requested("eng-a", "task-1") == (True, "agent_stop")
    assert agent_task_interrupt_requested("eng-a", "task-1") == (False, "")


def test_pending_interrupt_does_not_consume_the_signal() -> None:
    signal_agent_task_interrupt("eng-a", "task-1", reason="host_run_cancelled")

    assert agent_task_interrupt_pending("eng-a", "task-1") == (
        True,
        "host_run_cancelled",
    )
    assert agent_task_interrupt_pending("eng-a", "task-1") == (
        True,
        "host_run_cancelled",
    )
    assert agent_task_interrupt_requested("eng-a", "task-1") == (
        True,
        "host_run_cancelled",
    )
    assert agent_task_interrupt_pending("eng-a", "task-1") == (False, "")


def test_clear_interrupt_prevents_stale_signal() -> None:
    signal_agent_task_interrupt("eng-a", "task-1")
    clear_agent_task_interrupt("eng-a", "task-1")
    assert agent_task_interrupt_requested("eng-a", "task-1") == (False, "")
    # Clearing an unknown task is a no-op.
    clear_agent_task_interrupt("eng-a", "task-unknown")
