from __future__ import annotations

from netsec_control_plane.agent_interrupts import (
    agent_task_interrupt_requested,
    clear_agent_task_interrupt,
    signal_agent_task_interrupt,
)


def test_interrupt_flag_is_single_shot_and_scoped_to_task() -> None:
    signal_agent_task_interrupt("eng-a", "task-1")
    assert agent_task_interrupt_requested("eng-a", "task-1") is True
    # Consumed by the first poller; a second check must not fire again.
    assert agent_task_interrupt_requested("eng-a", "task-1") is False

    signal_agent_task_interrupt("eng-a", "task-1")
    signal_agent_task_interrupt("eng-a", "task-2")
    assert agent_task_interrupt_requested("eng-a", "task-1") is True
    assert agent_task_interrupt_requested("eng-a", "task-2") is True
    assert agent_task_interrupt_requested("eng-a", "task-2") is False


def test_clear_interrupt_prevents_stale_signal() -> None:
    signal_agent_task_interrupt("eng-a", "task-1")
    clear_agent_task_interrupt("eng-a", "task-1")
    assert agent_task_interrupt_requested("eng-a", "task-1") is False
    # Clearing an unknown task is a no-op.
    clear_agent_task_interrupt("eng-a", "task-unknown")
