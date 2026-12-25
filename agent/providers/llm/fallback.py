from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import time

from agent.providers.llm.base import LLMProvider, LLMResult, LLMStreamChunk


@dataclass(frozen=True)
class LLMRoute:
    label: str
    provider_name: str
    model: str
    source: str
    provider: LLMProvider
    configured: bool = True


class LLMFallbackExhaustedError(RuntimeError):
    def __init__(self, failures: list[dict[str, Any]], last_error: Exception | None = None) -> None:
        self.failures = tuple(failures)
        self.last_error = last_error
        summary = "; ".join(
            f"{item.get('label') or 'route'}:{item.get('error_type') or item.get('status')}"
            for item in failures[-4:]
        )
        super().__init__(f"All LLM provider routes failed or were unavailable: {summary}")


class FallbackLLMProvider:
    """Route LLM calls through a primary provider and configured fallbacks.

    The wrapper is intentionally provider-protocol compatible, so existing
    planner, judge and analyst code can keep calling ``provider.chat(...)``.
    Route metadata is attached to the returned ``LLMResult.raw`` under the
    private ``_netsec_llm_route`` key for audit/event recording by the runtime.
    """

    def __init__(self, routes: list[LLMRoute], *, health_registry: Any | None = None) -> None:
        if not routes:
            raise ValueError("FallbackLLMProvider requires at least one route")
        self.routes = tuple(routes)
        self.health_registry = health_registry
        self.config = getattr(routes[0].provider, "config", None)
        self.supports_json_object = all(
            bool(getattr(route.provider, "supports_json_object", False))
            for route in routes
        )
        self.last_route_metadata: dict[str, Any] = {}

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
        response_format: dict[str, Any] | None = None,
        max_tokens: int | None = None,
    ) -> LLMResult:
        failures: list[dict[str, Any]] = []
        last_error: Exception | None = None
        ordered_routes = (
            self.health_registry.healthy_order(self.routes)
            if self.health_registry is not None
            else list(self.routes)
        )
        for index, route in enumerate(ordered_routes):
            if not route.configured:
                failures.append(
                    {
                        "label": route.label,
                        "provider": route.provider_name,
                        "model": route.model,
                        "source": route.source,
                        "status": "skipped_unconfigured",
                    }
                )
                continue
            try:
                started = time.monotonic()
                chat_arguments: dict[str, Any] = {
                    "messages": messages,
                    "tools": tools,
                    "temperature": temperature,
                    "tool_choice": tool_choice,
                }
                if response_format is not None:
                    chat_arguments["response_format"] = response_format
                if max_tokens is not None:
                    chat_arguments["max_tokens"] = int(max_tokens)
                result = route.provider.chat(**chat_arguments)
                if self.health_registry is not None:
                    self.health_registry.record_result(
                        route.label,
                        ok=True,
                        latency_ms=(time.monotonic() - started) * 1000,
                    )
            except Exception as exc:  # noqa: BLE001 - provider fallback must capture arbitrary provider errors.
                last_error = exc
                if self.health_registry is not None:
                    self.health_registry.record_result(route.label, ok=False)
                failures.append(
                    {
                        "label": route.label,
                        "provider": route.provider_name,
                        "model": route.model,
                        "source": route.source,
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                    }
                )
                continue
            metadata = {
                "label": route.label,
                "provider": route.provider_name,
                "model": route.model,
                "source": route.source,
                "route_index": index,
                "route_count": len(ordered_routes),
                "fallback_used": index > 0 or bool(failures),
                "failures": failures,
            }
            self.last_route_metadata = metadata
            return _attach_route_metadata(result, metadata)
        raise LLMFallbackExhaustedError(failures, last_error=last_error)

    def chat_stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ):
        failures: list[dict[str, Any]] = []
        last_error: Exception | None = None
        for index, route in enumerate(self.routes):
            if not route.configured:
                failures.append(
                    {
                        "label": route.label,
                        "provider": route.provider_name,
                        "model": route.model,
                        "source": route.source,
                        "status": "skipped_unconfigured",
                    }
                )
                continue
            stream_fn = getattr(route.provider, "chat_stream", None)
            try:
                if callable(stream_fn):
                    for chunk in stream_fn(
                        messages=messages,
                        tools=tools,
                        temperature=temperature,
                        tool_choice=tool_choice,
                    ):
                        yield chunk
                    return
                yield LLMStreamChunk(
                    done=True,
                    result=route.provider.chat(
                        messages=messages,
                        tools=tools,
                        temperature=temperature,
                        tool_choice=tool_choice,
                    ),
                )
                return
            except Exception as exc:  # noqa: BLE001 - provider fallback must capture arbitrary provider errors.
                last_error = exc
                failures.append(
                    {
                        "label": route.label,
                        "provider": route.provider_name,
                        "model": route.model,
                        "source": route.source,
                        "route_index": index,
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                    }
                )
                continue
        raise LLMFallbackExhaustedError(failures, last_error=last_error)


def llm_route_metadata(result: Any) -> dict[str, Any]:
    raw = getattr(result, "raw", None)
    if not isinstance(raw, dict):
        return {}
    metadata = raw.get("_netsec_llm_route")
    return dict(metadata) if isinstance(metadata, dict) else {}


def _attach_route_metadata(result: Any, metadata: dict[str, Any]) -> LLMResult:
    raw_value = getattr(result, "raw", {})
    raw = dict(raw_value) if isinstance(raw_value, dict) else {"raw": raw_value}
    raw["_netsec_llm_route"] = metadata
    return LLMResult(
        raw=raw,
        message=dict(getattr(result, "message", {}) or {}),
        tool_calls=tuple(getattr(result, "tool_calls", ()) or ()),
        usage=dict(getattr(result, "usage", {}) or {}),
    )
