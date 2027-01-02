from __future__ import annotations

import json
import re
from typing import Any

from agent.runtime import ProviderNativeModelCall
from agent.kernel.errors import ModelProtocolError
from agent.providers.model_runtime import (
    CostEstimator,
    metered_usage,
    plan_chat_invocation,
)

from .costing import estimate_llm_cost


def _loads_json_with_safe_repair(candidate: str) -> Any:
    try:
        return json.loads(candidate, strict=False)
    except json.JSONDecodeError as original:
        repaired = re.sub(r",(\s*[}\]])", r"\1", candidate)
        if repaired == candidate:
            raise original
        try:
            return json.loads(repaired, strict=False)
        except json.JSONDecodeError:
            raise original from None


def parse_json_object(text: str) -> dict[str, Any]:
    stripped = text.lstrip("\ufeff").strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```(?:json)?\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped)
    try:
        value = _loads_json_with_safe_repair(stripped)
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start < 0 or end <= start:
            raise ModelProtocolError("model response did not contain a JSON object")
        try:
            value = _loads_json_with_safe_repair(stripped[start : end + 1])
        except json.JSONDecodeError as exc:
            raise ModelProtocolError(f"invalid model JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ModelProtocolError(
            f"model response must be a JSON object, got {type(value).__name__}"
        )
    return value


class OpenAICompatibleModelCall(ProviderNativeModelCall):
    def __init__(
        self,
        provider: Any,
        *,
        provider_identity: str,
        model_identity: str,
        cost_estimator: CostEstimator = estimate_llm_cost,
        temperature: float | None = None,
        max_output_tokens: int | None = None,
        trace_recorder: Any | None = None,
    ) -> None:
        super().__init__(
            provider,
            provider_identity=provider_identity,
            model_identity=model_identity,
            cost_estimator=cost_estimator,
            temperature=temperature,
            max_output_tokens=max_output_tokens,
            trace_recorder=trace_recorder,
        )


__all__ = [
    "CostEstimator",
    "OpenAICompatibleModelCall",
    "metered_usage",
    "parse_json_object",
    "plan_chat_invocation",
]
