"""Bounded provider-failure projection shared by competition result artifacts."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def provider_failure_bundle_projection(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    details: dict[str, Any] = {}
    for key in (
        "retryable",
        "status_code",
        "retry_after_seconds",
        "failure_kind",
        "provider_identity",
        "model_identity",
        "summary",
    ):
        raw = value.get(key)
        if isinstance(raw, (bool, int, float)) or raw is None:
            details[key] = raw
        elif isinstance(raw, str):
            details[key] = raw[:500]
    return details


__all__ = ["provider_failure_bundle_projection"]
