"""Deadline guard and trace wiring for portable headless model providers."""

from __future__ import annotations

import re
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agent.runtime import (
    ArtifactStore,
    ModelExchangeTraceStore,
)
from agent.kernel.errors import DeadlineExceededError
from netsec_runtime_v3_contracts import (
    AgentAction,
    CapabilityDescriptor,
    ModelVisibleContext,
    TaskSpec,
    TraceInvocationContext,
)


def _spec_safe(value: str) -> str:
    return (
        re.sub(r"[^A-Za-z0-9_.-]+", "-", value)[:120].strip("-")
        or "run"
    )


def portable_model_trace_store(
    config: Mapping[str, Any],
    *,
    task: TaskSpec,
    artifact_directory: Path,
) -> ModelExchangeTraceStore | None:
    database_path = str(config.get("_database_path") or "").strip()
    if not database_path:
        return None
    return ModelExchangeTraceStore(
        Path(database_path),
        artifacts=ArtifactStore(
            artifact_directory / "_trace" / _spec_safe(task.task_id)
        ),
    )


class DeadlineModel:
    def __init__(self, model: Any, *, deadline: float) -> None:
        self.model = model
        self.deadline = deadline
        self.last_usage: dict[str, int] = {}
        self.last_model_invocation = True

    def _check_deadline(self) -> None:
        if time.monotonic() >= self.deadline:
            raise DeadlineExceededError("headless wall-time limit exceeded")

    def _capture_result(self, action: AgentAction) -> AgentAction:
        self._check_deadline()
        self.last_usage = dict(
            getattr(self.model, "last_usage", {}) or {}
        )
        self.last_model_invocation = bool(
            getattr(self.model, "last_model_invocation", True)
        )
        return action

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        self._check_deadline()
        return self._capture_result(
            self.model.decide(context, capabilities)
        )

    def decide_traced(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
        *,
        trace_context: TraceInvocationContext,
    ) -> AgentAction:
        self._check_deadline()
        traced = getattr(self.model, "decide_traced", None)
        action = (
            traced(
                context,
                capabilities,
                trace_context=trace_context,
            )
            if callable(traced)
            else self.model.decide(context, capabilities)
        )
        return self._capture_result(action)


__all__ = ["DeadlineModel", "portable_model_trace_store"]
