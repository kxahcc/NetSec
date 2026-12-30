"""Focused helpers that turn durable runtime state into model guidance."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import Observation, TaskSpec

from agent.harness.target_recovery import assess_target_recovery


def pending_mutation_guidance(
    observations: Sequence[Observation],
    pending_mutation_ids: Sequence[str],
) -> tuple[str, ...]:
    if not pending_mutation_ids:
        return ()
    pending_ids = {str(item) for item in pending_mutation_ids}
    pending_targets: list[str] = []
    for observation in observations:
        payload = (
            observation.payload
            if isinstance(observation.payload, Mapping)
            else {}
        )
        markers = {
            str(payload.get("mutation_id") or ""),
            str(payload.get("cleanup_for") or ""),
        }
        if (
            markers & pending_ids
            and observation.target
            and str(observation.target) not in pending_targets
        ):
            pending_targets.append(str(observation.target)[:320])
    return (
        "A previous action may have changed target state. Assess the current "
        "state, perform an ordinary compensating action on the same target to "
        "restore the target if needed, then perform a fresh read-only readback "
        "to confirm the result.",
        *(
            "Pending mutation readback must be a fresh read-only observation of "
            f"exactly this target: {target}. A different path, query or URL does "
            "not close the mutation."
            for target in pending_targets[:4]
        ),
    )


def target_recovery_guidance(
    *,
    task: TaskSpec,
    observations: Sequence[Observation],
    capabilities: Sequence[Any],
    pending_mutation_ids: Sequence[str] = (),
) -> tuple[str, ...]:
    if not any(
        str(getattr(item, "capability_id", "") or "") == "target.lifecycle.reset"
        for item in capabilities
    ):
        return ()
    raw_handle = task.metadata.get("target_lifecycle_handle")
    try:
        target_generation = (
            max(1, int(raw_handle.get("generation") or 1))
            if isinstance(raw_handle, Mapping)
            else 0
        )
    except (TypeError, ValueError):
        target_generation = 0
    observed_generation = 0
    for observation in observations:
        payload = (
            observation.payload
            if isinstance(observation.payload, Mapping)
            else {}
        )
        try:
            observed_generation = max(
                observed_generation,
                int(payload.get("target_generation") or 0),
            )
        except (TypeError, ValueError):
            continue
    recovery = assess_target_recovery(
        observations,
        pending_mutation_ids=pending_mutation_ids,
        reset_available=True,
        current_generation=max(target_generation, observed_generation),
    )
    if recovery.recommendation == "reset":
        return (
            "Recovery assessment: the current target generation is likely "
            "unhealthy after repeated transport or tool failures. Call "
            "target.lifecycle.reset before further target mutations; old "
            "endpoints become invalid after reset. "
            f"Reason: {recovery.reason}",
        )
    if recovery.recommendation == "probe":
        return (
            "Recovery assessment: target confidence is reduced. Perform a fresh "
            "read-only status/readback before another mutating action, and reset "
            "only if the target remains inconsistent.",
        )
    return ()


__all__ = [
    "pending_mutation_guidance",
    "target_recovery_guidance",
]
