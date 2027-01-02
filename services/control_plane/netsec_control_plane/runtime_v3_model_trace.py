"""Model-adapter construction and trace-store wiring for control-plane Runs."""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from agent.runtime import (
    ArtifactStore,
    ModelExchangeTraceStore,
    ModelProviderAdapter,
)

from .runtime_v3_model_runtime import OpenAICompatibleModelCall


def _positive_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed > 0 else None


def _finite_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if math.isfinite(parsed) else None


def _spec_safe(value: str) -> str:
    return (
        re.sub(r"[^A-Za-z0-9_.-]+", "-", value)[:120].strip("-")
        or "run"
    )


def model_exchange_trace_store(
    database_path: str | Path,
    artifact_directory: str | Path,
    task_id: str,
    *,
    read_only: bool = False,
) -> ModelExchangeTraceStore:
    return ModelExchangeTraceStore(
        database_path,
        artifacts=ArtifactStore(
            Path(artifact_directory) / "_trace" / _spec_safe(task_id),
            read_only=read_only,
        ),
        read_only=read_only,
    )


def model_adapter_from_binding(
    provider_from_binding: Callable[..., tuple[Any, str, str]],
    binding: Mapping[str, Any],
    *,
    reasoning_effort: str = "",
    trace_recorder: Any | None = None,
) -> ModelProviderAdapter:
    effective = dict(binding)
    if str(reasoning_effort or "").strip():
        effective["reasoning_effort"] = str(reasoning_effort).strip()
    provider, provider_identity, model_identity = provider_from_binding(
        effective,
        reasoning_effort=str(effective.get("reasoning_effort") or "").strip(),
    )
    return ModelProviderAdapter(
        call=OpenAICompatibleModelCall(
            provider,
            provider_identity=provider_identity,
            model_identity=model_identity,
            temperature=_finite_float(effective.get("temperature")),
            max_output_tokens=_positive_int(
                effective.get("max_output_tokens")
            ),
            trace_recorder=trace_recorder,
        ),
        max_attempts=2,
    )


__all__ = [
    "model_adapter_from_binding",
    "model_exchange_trace_store",
]
