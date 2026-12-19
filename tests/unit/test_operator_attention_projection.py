"""`needs_operator` is the platform's answer, not the console's guess (U7).

Review 08 §4.1: the console renders the platform's state.  It used to infer
"this card is waiting for me" from the event timeline and the raw task status, so
a run whose work was all retryable could still show approval cards, and a card
could appear for a gate nobody was waiting on.

Only two shapes are operator work: a task parked in ``waiting_user``, and a task
blocked on a declared human gate.  A blocked task the platform can retry is not.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeTask,
    _annotate_operator_attention,
)


def _task(task_id: str, *, status: str, blockers=(), metadata=None, next_action="") -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id=task_id,
        engagement_id="eng-1",
        agent_role="host_pentest",
        title="t",
        objective="o",
        status=status,
        phase="l3_safe_validation",
        worker_kind="host_pentest",
        blockers=tuple(blockers),
        metadata=dict(metadata or {}),
        next_action=next_action,
    )


def test_only_waiting_user_and_declared_gates_need_an_operator() -> None:
    tasks = _annotate_operator_attention(
        (
            _task("waiting", status="waiting_user", next_action="Approve the L4 gate"),
            _task("gate-blocked", status="blocked", metadata={"langgraph_gate_required": True}),
            _task("retryable", status="blocked", blockers=("probe_failed",)),
            _task("running", status="running"),
            _task("done", status="completed"),
        )
    )
    by_id = {task.task_id: task for task in tasks}

    assert by_id["waiting"].needs_operator is True
    assert by_id["waiting"].operator_action == "Approve the L4 gate"
    assert by_id["gate-blocked"].needs_operator is True
    assert by_id["gate-blocked"].operator_action, "a gate card must say what to do"

    # A blocked-but-retryable task is the daemon's work, not the operator's.
    assert by_id["retryable"].needs_operator is False
    assert by_id["retryable"].operator_action == ""
    assert by_id["running"].needs_operator is False
    assert by_id["done"].needs_operator is False


def test_a_blocker_that_names_an_approval_is_operator_work() -> None:
    tasks = _annotate_operator_attention(
        (_task("approval", status="blocked", blockers=("waiting_for_approval:l5_impact",)),)
    )
    assert tasks[0].needs_operator is True
