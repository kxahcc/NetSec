from __future__ import annotations

from collections.abc import Callable
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    AgentAction,
    CapabilityDescriptor,
    ModelVisibleContext,
)
from pydantic import ValidationError

from agent.kernel.errors import ModelProtocolError, ProviderUnavailableError


ModelCall = Callable[
    [ModelVisibleContext, tuple[CapabilityDescriptor, ...]],
    AgentAction | dict[str, Any],
]


class ModelProviderAdapter:
    """Validate model output and retry only transient provider failures."""

    def __init__(self, *, call: ModelCall, max_attempts: int = 2) -> None:
        self.call = call
        self.max_attempts = max(1, int(max_attempts))
        self.last_usage: dict[str, Any] = {}
        self.last_model_invocation = True

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        self.last_usage = {}
        self.last_model_invocation = True
        last_error: Exception | None = None
        for _attempt in range(self.max_attempts):
            try:
                raw = self.call(context, capabilities)
                self.last_usage = dict(getattr(self.call, "last_usage", {}) or {})
                self.last_model_invocation = bool(
                    getattr(self.call, "last_model_invocation", True)
                )
            except (ProviderUnavailableError, ConnectionError) as exc:
                self.last_usage = dict(getattr(self.call, "last_usage", {}) or {})
                self.last_model_invocation = bool(
                    getattr(self.call, "last_model_invocation", True)
                )
                last_error = exc
                continue
            except Exception:
                self.last_usage = dict(getattr(self.call, "last_usage", {}) or {})
                self.last_model_invocation = bool(
                    getattr(self.call, "last_model_invocation", True)
                )
                raise
            if isinstance(raw, AgentAction):
                return raw
            try:
                return AgentAction.model_validate(raw)
            except ValidationError as exc:
                raise ModelProtocolError(str(exc)) from exc
        raise ProviderUnavailableError(str(last_error or "provider unavailable"))


def decode_model_action(raw: object) -> AgentAction:
    if isinstance(raw, AgentAction):
        return raw
    if not isinstance(raw, Mapping):
        raise ModelProtocolError("model action must be an object")
    try:
        return AgentAction.model_validate(raw)
    except ValidationError as exc:
        raise ModelProtocolError(str(exc)) from exc
