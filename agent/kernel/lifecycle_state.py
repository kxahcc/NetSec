"""Pure helpers for deriving unresolved side-effect state from observations."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from netsec_runtime_v3_contracts import Observation


def mutation_state(observations: Sequence[Observation]) -> dict[str, Any]:
    pending: dict[str, dict[str, str]] = {}
    for observation in observations:
        payload = observation.payload
        mutation_id = str(payload.get("mutation_id") or "")
        cleanup_for = str(
            payload.get("cleanup_for") or payload.get("mutation_id") or ""
        )
        cleanup_proof = (
            str(payload.get("baseline_observation_id") or ""),
            str(payload.get("rollback_observation_id") or ""),
            str(payload.get("readback_observation_id") or ""),
        )
        if (
            payload.get("cleanup_verified") is True
            and cleanup_for
            and all(cleanup_proof)
        ):
            pending.pop(cleanup_for, None)
            continue
        if not observation.cleanup_required:
            continue
        mutation_id = mutation_id or observation.observation_id
        pending[mutation_id] = {
            "observation_id": observation.observation_id,
            "target": observation.target,
            "capability_id": observation.source_capability,
        }
    return {"pending": pending}


def effective_mutation_state(
    tools: Any,
    observations: Sequence[Observation],
) -> dict[str, Any]:
    pending = dict(mutation_state(observations).get("pending", {}))
    provider = getattr(tools, "pending_mutations", None)
    if callable(provider):
        try:
            shared = tuple(provider())
        except Exception:  # noqa: BLE001 - tool port may not expose live state
            shared = ()
        for mutation in shared:
            if str(getattr(mutation, "state", "")) != "cleanup_pending":
                continue
            mutation_id = str(getattr(mutation, "mutation_id", "") or "")
            if not mutation_id:
                continue
            pending.setdefault(
                mutation_id,
                {
                    "observation_id": str(
                        getattr(mutation, "mutation_observation_id", "") or ""
                    ),
                    "target": str(getattr(mutation, "target", "") or ""),
                    "capability_id": str(
                        getattr(mutation, "capability_id", "") or ""
                    ),
                },
            )
    return {"pending": pending}
