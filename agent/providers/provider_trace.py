"""Fail-closed Provider calls with optional durable exchange capture."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import TraceInvocationContext

from agent.kernel.errors import TraceCaptureError
from agent.providers.llm.fallback import llm_route_metadata
from agent.providers.model_runtime import (
    _trace_provider_request_id,
    _trace_provider_response_payload,
)
from agent.providers.provider_errors import classify_provider_exception


UsageMeter = Callable[[Any, str, str], dict[str, Any]]


@dataclass(frozen=True)
class TracedProviderResult:
    result: Any
    usage: dict[str, Any]
    provider_identity: str
    model_identity: str
    exchange_id: str = ""


def provider_chat_with_trace(
    *,
    provider: Any,
    trace_recorder: Any | None,
    trace_context: TraceInvocationContext | None,
    messages: Sequence[Mapping[str, Any]],
    request_kwargs: Mapping[str, Any],
    provider_identity: str,
    model_identity: str,
    meter_usage: UsageMeter,
    metadata: Mapping[str, Any] | None = None,
) -> TracedProviderResult:
    """Call a Provider once while keeping paid calls traceable.

    Trace-start failure happens before the provider call.  After a Provider
    response, a trace-completion failure raises ``TraceCaptureError`` rather
    than allowing callers to act on an unrecorded response.
    """

    exchange_id = ""
    if trace_recorder is not None and trace_context is not None:
        try:
            exchange = trace_recorder.start_exchange(
                trace_context,
                messages=messages,
                request_options=request_kwargs,
                provider_identity=provider_identity,
                model_identity=model_identity,
                metadata={
                    **dict(trace_context.metadata),
                    **dict(metadata or {}),
                },
            )
            exchange_id = exchange.exchange_id
        except Exception as exc:  # noqa: BLE001 - fail before paid call
            raise TraceCaptureError(
                "model request trace could not be persisted before provider call"
            ) from exc

    try:
        result = provider.chat(list(messages), **dict(request_kwargs))
    except Exception as exc:
        classified = classify_provider_exception(
            exc,
            provider_identity=provider_identity,
            model_identity=model_identity,
        )
        if exchange_id and trace_recorder is not None:
            try:
                trace_recorder.fail_exchange(
                    exchange_id,
                    error_code=classified.failure_kind,
                    error_summary=str(classified),
                    retryable=classified.retryable,
                    provider_request_id=_trace_provider_request_id(exc),
                )
            except Exception as trace_exc:  # noqa: BLE001
                raise TraceCaptureError(
                    "model provider failure trace could not be persisted"
                ) from trace_exc
        raise classified from exc

    route = llm_route_metadata(result)
    actual_provider = str(route.get("provider") or provider_identity)
    actual_model = str(route.get("model") or model_identity)
    usage = dict(meter_usage(result, actual_provider, actual_model))
    if exchange_id and trace_recorder is not None:
        try:
            trace_recorder.complete_exchange(
                exchange_id,
                response=_trace_provider_response_payload(result),
                usage=usage,
                provider_request_id=_trace_provider_request_id(result),
                metadata={
                    "actual_provider_identity": actual_provider,
                    "actual_model_identity": actual_model,
                },
            )
        except Exception as exc:  # noqa: BLE001 - never act on untraced output
            raise TraceCaptureError(
                "model response trace could not be persisted"
            ) from exc
    return TracedProviderResult(
        result=result,
        usage=usage,
        provider_identity=actual_provider,
        model_identity=actual_model,
        exchange_id=exchange_id,
    )


__all__ = ["TracedProviderResult", "provider_chat_with_trace"]
