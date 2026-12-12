from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

from netsec_agent_framework.runtime_v3 import (
    model_action_protocols,
    validate_action_registry,
)
from netsec_agent_framework.runtime_v3.errors import ModelProtocolError
from netsec_runtime_v3_contracts import CapabilityDescriptor, ModelVisibleContext

from .costing import estimate_llm_cost


CostEstimator = Callable[[str, str, int, int, int], float]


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
            raise ModelProtocolError(
                "model response did not contain a JSON object"
            )
        try:
            value = _loads_json_with_safe_repair(stripped[start : end + 1])
        except json.JSONDecodeError as exc:
            raise ModelProtocolError(f"invalid model JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ModelProtocolError(
            f"model response must be a JSON object, got {type(value).__name__}"
        )
    return value


class OpenAICompatibleModelCall:
    def __init__(
        self,
        provider: Any,
        *,
        provider_identity: str,
        model_identity: str,
        cost_estimator: CostEstimator = estimate_llm_cost,
    ) -> None:
        self.provider = provider
        self.provider_identity = provider_identity
        self.model_identity = model_identity
        self.cost_estimator = cost_estimator
        self.last_usage: dict[str, Any] = {}

    def __call__(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> dict[str, Any]:
        validate_action_registry()
        protocols = model_action_protocols(context.allowed_actions)
        evaluator_instruction = ""
        if any(item.get("kind") == "submit_solution" for item in protocols):
            evaluator_instruction = (
                "submit_solution invokes the official evaluator. Use the exact "
                "submission schema in the objective; a finding or finish proposal "
                "is not evaluator success."
            )
        capability_rows = [
            {
                "id": item.capability_id,
                "description": item.description,
                "input_schema": item.input_schema,
                "effect_class": item.effect_class.value,
                "effect_policy": dict(item.metadata.get("effect_policy") or {}),
                "scope_type": item.scope_type,
                "risk": item.risk,
            }
            for item in capabilities
        ]
        context_payload = context.model_dump(mode="json")
        history_payload = context_payload.pop("history", [])
        context_payload.pop("latest_observations", None)
        context_payload.pop("evidence_pointers", None)
        stable_context = {
            key: context_payload.pop(key)
            for key in (
                "run_id",
                "objective",
                "task_type",
                "allowed_actions",
                "stable_prefix_sha256",
                "available_capability_groups",
                "active_capabilities",
            )
            if key in context_payload
        }
        stable_context["guidance"] = context_payload.get("guidance", [])
        workboard = context_payload.get("workboard")
        cleanup_pending = []
        capability_health = []
        if isinstance(workboard, dict):
            cleanup_pending = list(workboard.get("cleanup_pending") or [])
            capability_health = list(workboard.get("capability_health") or [])
        stable_payload = {
            "task": stable_context,
            "capabilities": capability_rows,
            "action_protocols": protocols,
            "evaluator_instruction": evaluator_instruction,
        }
        system = (
            "You are the security action planner. Explore the authorized target and "
            "use only the listed capabilities. Every finding claim must cite evidence "
            "ids that already appear in the supplied context. Do not invent evidence. "
            "Return exactly one JSON action object and no markdown. Stable task and "
            "capability contract:\n"
            + json.dumps(stable_payload, ensure_ascii=False, sort_keys=True)
        )
        user = json.dumps(
            {
                "history": history_payload,
                "current_state": {
                    "step": context_payload.get("step", 0),
                    "latest_evaluator_feedback": context_payload.get(
                        "latest_evaluator_feedback"
                    ),
                    "cleanup_pending": cleanup_pending,
                    "capability_health": capability_health,
                },
            },
            ensure_ascii=False,
            sort_keys=False,
        )
        result = self.provider.chat(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=0.1,
            response_format={"type": "json_object"},
        )
        self.last_usage = metered_usage(
            getattr(result, "usage", {}),
            provider_identity=self.provider_identity,
            model_identity=self.model_identity,
            cost_estimator=self.cost_estimator,
        )
        content = (result.message or {}).get("content") or ""
        return parse_json_object(str(content))


def metered_usage(
    raw_usage: object,
    *,
    provider_identity: str,
    model_identity: str,
    cost_estimator: CostEstimator,
) -> dict[str, Any]:
    usage = dict(raw_usage) if isinstance(raw_usage, Mapping) else {}
    prompt = _non_negative_int(usage.get("prompt_tokens"))
    cached = min(_non_negative_int(usage.get("cached_prompt_tokens")), prompt)
    reported_uncached = _non_negative_int(usage.get("uncached_prompt_tokens"))
    uncached = (
        min(reported_uncached, max(0, prompt - cached))
        if prompt
        else 0
    )
    completion = _non_negative_int(usage.get("completion_tokens"))
    normalized: dict[str, Any] = {
        **usage,
        "provider": provider_identity,
        "model": model_identity,
        "prompt_tokens": prompt,
        "cached_prompt_tokens": cached,
        "uncached_prompt_tokens": uncached,
        "completion_tokens": completion,
    }
    try:
        normalized["estimated_cost_usd"] = round(
            float(
                cost_estimator(
                    provider_identity,
                    model_identity,
                    prompt,
                    completion,
                    cached,
                )
            ),
            6,
        )
    except Exception:  # noqa: BLE001 - telemetry cannot break an active run
        normalized["estimated_cost_usd"] = None
    normalized["usage_recorded_at"] = datetime.now(timezone.utc).isoformat()
    return normalized


def _non_negative_int(value: object) -> int:
    if value is None or isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0

