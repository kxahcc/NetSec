"""Small, pure guidance helpers for the dynamic context tail."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from netsec_runtime_v3_contracts import ActionKind, Observation, TaskSpec

from agent.runtime.task_context_projection import task_scope_values


def append_operational_guidance(
    guidance: Sequence[str],
    *,
    task: TaskSpec,
    recent: Sequence[Observation],
) -> tuple[str, ...]:
    """Add generic, contract-derived reminders without prescribing a workflow."""

    values = list(guidance)
    has_network_scope = bool(str(task.target or "").strip()) or bool(
        task_scope_values(task, "scope_targets", fallback="")
    )
    if not has_network_scope:
        values.append(
            "No network target is declared for this task. Work only with the "
            "supplied workspace materials and local capabilities; do not probe, "
            "guess or invent a network target."
        )
    recent_non_progress = [
        item
        for item in recent
        if item.status in {"blocked", "error", "unknown"}
        or bool(
            isinstance(item.payload, Mapping)
            and item.payload.get("cache_reused")
        )
    ]
    if len(recent_non_progress) >= 2:
        message = (
            "The recent actions did not advance the objective. Reassess the "
            "evidence and remaining budget, then change the capability or "
            "approach instead of repeating an identical call."
        )
        allowed = {str(item.value) for item in task.allowed_actions}
        if ActionKind.REFLECT.value in allowed:
            message += (
                " Use reflect to state a concise revised plan before the next "
                "action when the current hypothesis is unclear."
            )
        if ActionKind.DELEGATE.value in allowed:
            message += (
                " Use delegate for a bounded specialist subtask when additional "
                "domain depth or an independent check would close the gap."
            )
        values.append(message)
    return tuple(values)
