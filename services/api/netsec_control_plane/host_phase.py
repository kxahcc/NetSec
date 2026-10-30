"""Single source of truth for "where is this Host run now?".

The system used to answer that question differently in different places: the
graph layer only reported the stage-level phase (``host_pentest``), the worker
read the node off a single task's metadata, and each UI surface fell back to
``host_context_bootstrap`` on its own.  A Host run that had already executed its
validation nodes could therefore show "completed" in one place and "bootstrap"
in another, and the phase that decides which tools are recommended was read from
whichever task happened to be inspected.

Every consumer must go through :func:`project_host_run_phase`.
"""

from __future__ import annotations

from typing import Any, Sequence

BOOTSTRAP_PHASE = "host_context_bootstrap"

# A run in one of these states is finished: its phase must never be reported as
# an in-flight node, no matter what the runtime projections still claim.
TERMINAL_RUN_STATUSES = frozenset(
    {"succeeded", "budget_exhausted", "failed", "cancelled", "completed"}
)

# Task statuses that mean "this node is being worked on right now".
LIVE_TASK_STATUSES = frozenset({"running", "in_progress", "claimed", "leased", "started"})


def _field(task: Any, name: str) -> str:
    if isinstance(task, dict):
        return str(task.get(name) or "")
    return str(getattr(task, name, "") or "")


def live_host_node(node_tasks: Sequence[Any]) -> str:
    """Return the node of the task currently being worked, if any."""

    for task in node_tasks:
        if _field(task, "status").strip().lower() in LIVE_TASK_STATUSES:
            node_id = _field(task, "node_id").strip()
            if node_id:
                return node_id
    return ""


def last_completed_host_node(node_tasks: Sequence[Any]) -> str:
    """Return the node of the most recently completed task.

    ``node_tasks`` is expected in execution order; the last completed entry wins.
    """

    latest = ""
    for task in node_tasks:
        status = _field(task, "status").strip().lower()
        if status in {
            "completed",
            "succeeded",
            "budget_exhausted",
            "failed",
            "cancelled",
        }:
            node_id = _field(task, "node_id").strip()
            if node_id:
                latest = node_id
    return latest


def project_host_run_phase(
    *,
    run_status: str = "",
    node_tasks: Sequence[Any] = (),
    recorded_phase: str = "",
) -> tuple[str, str]:
    """Return ``(phase, source)`` for a Host run using a fixed precedence.

    Precedence:

    1. a terminal run reports its recorded/final phase -- never a stale in-flight
       node, because terminal state outranks runtime projection;
    2. otherwise the node of the task being worked on right now;
    3. otherwise the most recently completed node;
    4. otherwise the phase recorded on the run;
    5. only then the bootstrap default.
    """

    terminal = str(run_status or "").strip().lower() in TERMINAL_RUN_STATUSES
    if terminal:
        settled = str(recorded_phase or "").strip() or last_completed_host_node(node_tasks)
        return (settled or BOOTSTRAP_PHASE, "terminal_run")

    active = live_host_node(node_tasks)
    if active:
        return active, "live_task"

    completed = last_completed_host_node(node_tasks)
    if completed:
        return completed, "last_completed"

    recorded = str(recorded_phase or "").strip()
    if recorded:
        return recorded, "recorded"

    return BOOTSTRAP_PHASE, "default"


def settle_host_phase(
    *,
    run_status: str = "",
    latest_node_id: str = "",
    fallback_phase: str = "",
) -> str:
    """Return the phase a run has actually reached.

    This is the wiring entry point for a consumer that only knows the latest node
    execution.  The bug it fixes: the framework state advanced ``phase`` only for
    *non-terminal* node statuses, so the moment a node reported ``completed`` the
    projection reverted to the evidence-derived fallback -- which is why a run
    that had already executed its validation nodes still rendered
    ``host_context_bootstrap``.  A finished node is progress, not a reason to
    rewind.
    """

    if str(run_status or "").strip().lower() in TERMINAL_RUN_STATUSES:
        # Terminal state outranks runtime projection: keep whatever the run
        # settled on rather than jumping back to an in-flight node.
        return str(fallback_phase or "").strip() or str(latest_node_id or "").strip() or BOOTSTRAP_PHASE
    node_id = str(latest_node_id or "").strip()
    if node_id:
        return node_id
    return str(fallback_phase or "").strip() or BOOTSTRAP_PHASE
