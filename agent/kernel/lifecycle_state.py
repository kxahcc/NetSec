"""Pure helpers for deriving unresolved side-effect state from observations."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import Observation


def _endpoint_key(value: str) -> tuple[str, int | None]:
    text = str(value or "").strip()
    if not text:
        return ("", None)
    parsed = urlsplit(text if "://" in text else "//" + text)
    try:
        port = parsed.port
    except ValueError:
        port = None
    return ((parsed.hostname or "").casefold(), port)


def mutation_state(observations: Sequence[Observation]) -> dict[str, Any]:
    pending: dict[str, dict[str, str]] = {}
    for observation in observations:
        payload = observation.payload
        if (
            observation.kind == "target_reset"
            and observation.status == "ok"
            and payload.get("cleanup_verified") is True
        ):
            retired_raw: list[str] = []
            previous = payload.get("previous_endpoints")
            if isinstance(previous, (list, tuple)):
                retired_raw.extend(str(item) for item in previous)
            previous_target = str(payload.get("previous_target") or "")
            if previous_target:
                retired_raw.append(previous_target)
            retired = {
                key
                for item in retired_raw
                if (key := _endpoint_key(item))[0]
            }
            if retired:
                pending = {
                    mutation_id: value
                    for mutation_id, value in pending.items()
                    if _endpoint_key(str(value.get("target") or "")) not in retired
                }
            continue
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
