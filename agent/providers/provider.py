from __future__ import annotations

from collections.abc import Callable
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    AgentAction,
    CapabilityDescriptor,
    ModelVisibleContext,
    TraceInvocationContext,
)
from pydantic import ValidationError

from agent.kernel.errors import ModelProtocolError, ProviderUnavailableError


ModelCall = Callable[
    [ModelVisibleContext, tuple[CapabilityDescriptor, ...]],
    AgentAction | dict[str, Any],
]


class ModelProviderAdapter:
    """Validate model output and retry transient provider/protocol failures."""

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
        return self._decide(
            context,
            capabilities,
            trace_context=None,
        )

    def decide_traced(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
        *,
        trace_context: TraceInvocationContext,
    ) -> AgentAction:
        return self._decide(
            context,
            capabilities,
            trace_context=trace_context,
        )

    def _decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
        *,
        trace_context: TraceInvocationContext | None,
    ) -> AgentAction:
        self.last_usage = {}
        self.last_model_invocation = True
        accumulated_usage: dict[str, Any] = {}
        last_error: Exception | None = None
        for attempt in range(self.max_attempts):
            current_usage = getattr(self.call, "last_usage", None)
            if isinstance(current_usage, dict):
                current_usage.clear()
            try:
                traced = getattr(self.call, "decide_traced", None)
                if trace_context is not None and callable(traced):
                    raw = traced(
                        context,
                        capabilities,
                        trace_context=trace_context.model_copy(
                            update={
                                "attempt": trace_context.attempt + attempt,
                            }
                        ),
                    )
                else:
                    raw = self.call(context, capabilities)
                accumulated_usage = _merge_usage(
                    accumulated_usage,
                    dict(getattr(self.call, "last_usage", {}) or {}),
                )
                self.last_usage = accumulated_usage
                self.last_model_invocation = bool(
                    getattr(self.call, "last_model_invocation", True)
                )
            except (ProviderUnavailableError, ConnectionError) as exc:
                accumulated_usage = _merge_usage(
                    accumulated_usage,
                    dict(getattr(self.call, "last_usage", {}) or {}),
                )
                self.last_usage = accumulated_usage
                self.last_model_invocation = bool(
                    getattr(self.call, "last_model_invocation", True)
                )
                last_error = exc
                if isinstance(exc, ProviderUnavailableError):
                    if not bool(getattr(exc, "retryable", True)):
                        raise
                    retry_after = getattr(exc, "retry_after_seconds", None)
                    if (
                        isinstance(retry_after, (int, float))
                        and float(retry_after) > 0
                    ):
                        # The Campaign circuit owns Retry-After waits. Returning
                        # immediately would violate the provider's requested
                        # pause and stack retries across layers.
                        raise
                if attempt + 1 >= self.max_attempts:
                    break
                continue
            except ModelProtocolError as exc:
                accumulated_usage = _merge_usage(
                    accumulated_usage,
                    dict(getattr(self.call, "last_usage", {}) or {}),
                )
                self.last_usage = accumulated_usage
                self.last_model_invocation = bool(
                    getattr(self.call, "last_model_invocation", True)
                )
                if attempt + 1 >= self.max_attempts:
                    raise
                last_error = exc
                continue
            except Exception:
                accumulated_usage = _merge_usage(
                    accumulated_usage,
                    dict(getattr(self.call, "last_usage", {}) or {}),
                )
                self.last_usage = accumulated_usage
                self.last_model_invocation = bool(
                    getattr(self.call, "last_model_invocation", True)
                )
                raise
            if isinstance(raw, AgentAction):
                return raw
            try:
                return AgentAction.model_validate(raw)
            except ValidationError as exc:
                last_error = ModelProtocolError(str(exc))
                if attempt + 1 >= self.max_attempts:
                    raise last_error from exc
        if isinstance(last_error, ProviderUnavailableError):
            raise last_error
        if last_error is not None:
            from agent.providers.provider_errors import classify_provider_exception

            raise classify_provider_exception(last_error)
        raise ProviderUnavailableError("provider unavailable")

    def plan_invocation(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
        *,
        remaining_budget: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        planner = getattr(self.call, "plan_invocation", None)
        if not callable(planner):
            return {}
        budget = dict(remaining_budget or {})
        if self.max_attempts > 1:
            for key, value in list(budget.items()):
                if value is None:
                    continue
                if key == "cost_usd":
                    budget[key] = float(value) / self.max_attempts
                else:
                    budget[key] = max(0, int(value) // self.max_attempts)
        raw = planner(
            context,
            capabilities,
            remaining_budget=budget,
        )
        return dict(raw) if isinstance(raw, Mapping) else {}


def _merge_usage(first: Mapping[str, Any], second: Mapping[str, Any]) -> dict[str, Any]:
    if not first:
        return dict(second)
    if not second:
        return dict(first)
    merged = dict(first)
    for key, value in second.items():
        if key == "estimated_cost_usd" and isinstance(value, (int, float)):
            merged[key] = float(first.get(key) or 0.0) + float(value)
        elif (
            key.endswith("_tokens")
            and isinstance(value, (int, float))
            and not isinstance(value, bool)
        ):
            merged[key] = int(first.get(key) or 0) + int(value)
        elif key == "cache_telemetry_reported":
            merged[key] = bool(first.get(key)) and bool(value)
        elif key == "usage_estimated":
            merged[key] = bool(first.get(key)) or bool(value)
        else:
            merged[key] = value
    return merged


def decode_model_action(raw: object) -> AgentAction:
    if isinstance(raw, AgentAction):
        return raw
    if not isinstance(raw, Mapping):
        raise ModelProtocolError("model action must be an object")
    try:
        return AgentAction.model_validate(raw)
    except ValidationError as exc:
        raise ModelProtocolError(str(exc)) from exc
