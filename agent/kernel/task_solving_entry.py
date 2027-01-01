from __future__ import annotations

from dataclasses import replace
from typing import Any

from netsec_runtime_v3_contracts import RunEventType, RunStatus, TaskSpec

from agent.kernel.kernel_support import KernelResult, RunRestore


def run_task_solving(
    kernel: Any,
    task: TaskSpec,
    *,
    run_id: str,
    restore: RunRestore,
) -> KernelResult:
    """Run the opt-in Task Solving Harness and project its terminal outcome."""

    from agent.harness.task_solving_harness import TaskSolvingHarness
    from agent.harness.task_solving_runtime import RunLeaseGuard

    with RunLeaseGuard(kernel, run_id=run_id):
        outcome = TaskSolvingHarness(kernel).run(
            task,
            run_id=run_id,
            restore_observations=restore.observations,
            latest_evaluator=restore.latest_evaluator,
            start_step=restore.start_step,
        )
        if outcome.status is RunStatus.PAUSED:
            paused = kernel._pause(
                task=task,
                run_id=run_id,
                step=outcome.step,
                reason=outcome.reason,
                # Worker observations remain owned by their AgentInstance and
                # TaskBoard records. A parent checkpoint must not claim those
                # child-scoped objects as its own recovery pointers.
                observations=[],
                latest_evaluator=outcome.latest_evaluator,
            )
            return replace(
                paused,
                observations=tuple(outcome.observations),
            )
        return kernel._terminal(
            task=task,
            run_id=run_id,
            status=outcome.status,
            reason=outcome.reason,
            step=outcome.step,
            observations=list(outcome.observations),
            answer=outcome.answer,
            latest_evaluator=outcome.latest_evaluator,
            event_type=(
                RunEventType.RUN_CANCELLED
                if outcome.status is RunStatus.CANCELLED
                else RunEventType.RUN_FINISHED
            ),
        )


__all__ = ["run_task_solving"]
