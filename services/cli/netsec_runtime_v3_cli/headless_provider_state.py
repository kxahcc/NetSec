"""Small headless projection helpers for normalized provider failures."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def provider_failure_from_observations(observations: Any) -> dict[str, Any]:
    for observation in reversed(tuple(observations or ())):
        if str(getattr(observation, "kind", "")) != "provider_error":
            continue
        raw_payload = getattr(observation, "payload", {})
        raw = (
            raw_payload.get("provider_failure")
            if isinstance(raw_payload, Mapping)
            else None
        )
        details = dict(raw) if isinstance(raw, Mapping) else {}
        details["retryable"] = bool(getattr(observation, "retryable", False))
        details["summary"] = str(getattr(observation, "summary", ""))[:500]
        return details
    return {}


__all__ = ["provider_failure_from_observations"]
