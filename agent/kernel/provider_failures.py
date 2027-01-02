"""Structured provider-failure projections shared by Kernel paths."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import ActionErrorCode, Observation

from agent.kernel.errors import ProviderUnavailableError


def provider_failure_payload(
    observations: Sequence[Observation],
) -> dict[str, Any]:
    for observation in reversed(observations):
        if observation.kind != "provider_error":
            continue
        raw = observation.payload.get("provider_failure")
        details = dict(raw) if isinstance(raw, Mapping) else {}
        details["retryable"] = bool(observation.retryable)
        details["summary"] = observation.summary[:500]
        return details
    return {}


def provider_unavailable_observation(
    *,
    run_id: str,
    step: int,
    exc: ProviderUnavailableError,
    source_capability: str,
    suffix: str,
    model_invocation_attempted: bool = False,
) -> Observation:
    retryable = bool(getattr(exc, "retryable", True))
    failure = (
        exc.failure_details()
        if callable(getattr(exc, "failure_details", None))
        else {
            "retryable": retryable,
            "failure_kind": "transient" if retryable else "provider",
            "status_code": None,
            "retry_after_seconds": None,
            "provider_identity": "",
            "model_identity": "",
        }
    )
    return Observation(
        observation_id=f"obs-{run_id}-{step}-{suffix}",
        run_id=run_id,
        step=step,
        kind="provider_error",
        status="error",
        error_code=ActionErrorCode.PROVIDER_ERROR,
        retryable=retryable,
        budget_consumed=False,
        source_capability=source_capability,
        trust_level="platform",
        summary=f"{type(exc).__name__}: {exc}"[:4000],
        payload={
            "provider_failure": failure,
            **(
                {"model_invocation_attempted": True}
                if model_invocation_attempted
                else {}
            ),
        },
    )


def positive_retry_after_pending(observation: Observation) -> bool:
    if observation.error_code != ActionErrorCode.PROVIDER_ERROR:
        return False
    raw = observation.payload.get("provider_failure")
    if not isinstance(raw, Mapping):
        return False
    value = raw.get("retry_after_seconds")
    return bool(
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and float(value) > 0
    )


__all__ = [
    "positive_retry_after_pending",
    "provider_failure_payload",
    "provider_unavailable_observation",
]
