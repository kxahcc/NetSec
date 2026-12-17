from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

from netsec_agent_framework.runtime_v3 import (
    model_visible_capabilities,
    model_action_protocols,
    validate_action_registry,
)
from netsec_agent_framework.runtime_v3.errors import ModelProtocolError
from netsec_runtime_v3_contracts import (
    PLATFORM_ONLY_MODEL_FIELDS,
    CapabilityDescriptor,
    ModelVisibleContext,
    platform_only_fields,
)

from .costing import estimate_llm_cost


CostEstimator = Callable[[str, str, int, int, int], float]
RECENT_EVIDENCE_POINTER_LIMIT = 2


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


def _model_history_projection(history: object) -> list[dict[str, Any]]:
    if not isinstance(history, (list, tuple)):
        return []
    projected: list[dict[str, Any]] = []
    for index, raw in enumerate(history, start=1):
        if not isinstance(raw, Mapping):
            continue
        entry_type = str(raw.get("entry_type") or "observation")
        if entry_type == "action":
            action_payload: Mapping[str, Any] = {}
            direct_action = raw.get("action")
            if isinstance(direct_action, Mapping):
                action_payload = direct_action
            else:
                content_payload = raw.get("content")
                if isinstance(content_payload, str) and content_payload.strip():
                    try:
                        parsed_content = json.loads(content_payload)
                    except (TypeError, ValueError):
                        parsed_content = None
                    if isinstance(parsed_content, Mapping):
                        action_payload = parsed_content
            if not action_payload:
                continue
            visible_action = {
                str(key): value
                for key, value in action_payload.items()
                if str(key)
                in {
                    "kind",
                    "tool",
                    "tool_id",
                    "arguments",
                    "observation",
                    "reflection",
                    "role",
                    "objective",
                    "context",
                    "solution",
                    "finish_reason",
                    "message",
                    "question",
                }
            }
            if not visible_action:
                continue
            projected.append(
                {
                    "entry_type": "action",
                    "turn": raw.get("step", index),
                    "action": visible_action,
                }
            )
            continue
        projected.append(
            {
                "entry_type": "observation",
                "turn": raw.get("step", index),
                "kind": str(raw.get("kind") or ""),
                "status": str(raw.get("status") or ""),
                "error": str(raw.get("error_code") or ""),
                "summary": str(raw.get("summary") or "")[:800],
                "output": str(raw.get("output_excerpt") or "")[:800],
                "target": str(raw.get("target") or ""),
            }
        )
    return projected


def _normalize_model_action(value: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(value)
    if not normalized.get("kind"):
        action_kind = normalized.pop("type", None) or normalized.pop(
            "action_type", None
        )
        if action_kind is not None:
            normalized["kind"] = str(action_kind)
    if "tool_id" not in normalized:
        tool = normalized.pop("tool", None) or normalized.pop("name", None)
        if tool is not None:
            normalized["tool_id"] = str(tool)
    if "finish_reason" not in normalized:
        message = normalized.pop("message", None)
        if message is not None:
            normalized["finish_reason"] = str(message)
    if "observation" not in normalized:
        claim = normalized.pop("claim", None)
        if claim is not None:
            normalized["observation"] = str(claim)
    return normalized


def _validate_model_action_surface(value: Mapping[str, Any]) -> None:
    present = list(platform_only_fields(value))
    arguments = value.get("arguments")
    if isinstance(arguments, Mapping):
        present.extend(platform_only_fields(arguments))
    if present:
        raise ModelProtocolError(
            "model action contains platform-only fields: "
            + ",".join(sorted(set(present)))
        )


def _professional_tool_catalog(
    capabilities: tuple[CapabilityDescriptor, ...],
) -> list[dict[str, str]]:
    catalog: dict[str, dict[str, str]] = {}
    for capability in capabilities:
        raw = capability.metadata.get("tool_catalog")
        if not isinstance(raw, (list, tuple)):
            continue
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            catalog[name] = {
                "name": name,
                "domain": str(item.get("domain") or ""),
                "usage": str(item.get("usage") or ""),
            }
    return [catalog[name] for name in sorted(catalog)]


def _model_input_schema(input_schema: Mapping[str, Any]) -> dict[str, Any]:
    if "properties" in input_schema or input_schema.get("type") == "object":
        properties = input_schema.get("properties")
        if not isinstance(properties, Mapping):
            return {}
        visible_properties = {
            str(name): dict(field)
            for name, field in properties.items()
            if str(name).casefold() not in PLATFORM_ONLY_MODEL_FIELDS
            and isinstance(field, Mapping)
        }
        visible_required = [
            str(name)
            for name in input_schema.get("required") or ()
            if str(name).casefold() not in PLATFORM_ONLY_MODEL_FIELDS
            and str(name) in visible_properties
        ]
        projected = dict(input_schema)
        projected["properties"] = visible_properties
        projected["required"] = visible_required
        return projected
    return {
        str(name): dict(field)
        for name, field in input_schema.items()
        if str(name).casefold() not in PLATFORM_ONLY_MODEL_FIELDS
        and isinstance(field, Mapping)
    }


def _evaluator_feedback_projection(feedback: Any) -> dict[str, Any] | None:
    if feedback is None:
        return None
    raw = feedback.model_dump(mode="json")
    return {
        key: raw[key]
        for key in ("status", "message", "submission_id", "score")
        if key in raw
    }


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
        capabilities = model_visible_capabilities(capabilities)
        protocols = model_action_protocols(context.allowed_actions)
        evaluator_instruction = (
            context.completion_instruction
            if any(item.get("kind") == "submit_solution" for item in protocols)
            else ""
        )
        capability_rows = sorted(
            (
                {
                    "name": item.capability_id,
                    "description": item.description,
                    "arguments": _model_input_schema(item.input_schema),
                }
                for item in capabilities
            ),
            key=lambda item: item["name"],
        )
        professional_commands = _professional_tool_catalog(capabilities)
        context_payload = context.model_dump(mode="json")
        history_payload = _model_history_projection(context_payload.pop("history", []))
        context_payload.pop("latest_observations", None)
        evidence_pointers = list(context_payload.pop("evidence_pointers", []) or ())
        evidence_pointer_count = len(evidence_pointers)
        memory_records = list(context_payload.pop("memory_records", []) or ())
        guidance = list(context_payload.get("guidance") or [])
        workboard = context_payload.get("workboard")
        capability_health: list[dict[str, Any]] = []
        restoration_required = False
        reflection_count = 0
        recent_reflections: list[str] = []
        if isinstance(workboard, dict):
            restoration_required = bool(workboard.get("restoration_required"))
            reflection_count = int(workboard.get("reflection_count") or 0)
            recent_reflections = [
                str(item) for item in workboard.get("recent_reflections") or ()
            ]
            capability_health = [
                {
                    "name": str(item.get("capability_id") or ""),
                    "status": str(item.get("status") or ""),
                    "reason": str(item.get("reason") or ""),
                }
                for item in workboard.get("capability_health") or ()
                if isinstance(item, Mapping)
                and item.get("capability_id") != "mutation.verify_cleanup"
                and str(item.get("status") or "") != "available"
            ]
        stable_payload = {
            "objective": context.objective,
            "target": context.target,
            "task_type": context.task_type,
            "outcome_kind": context.outcome_kind,
            "success_conditions": context.success_conditions,
            "requires_official_submission": context.requires_official_submission,
            "agent_profile": (
                context.agent_profile.model_dump(mode="json")
                if context.agent_profile is not None
                else None
            ),
            "skills": [item.model_dump(mode="json") for item in context.skills],
            "available_roles": [
                item.model_dump(mode="json") for item in context.available_roles
            ],
            "action_shapes": protocols,
            "evaluator_instruction": evaluator_instruction,
        }
        stable_contract_json = json.dumps(
            stable_payload,
            ensure_ascii=False,
            sort_keys=True,
        )
        capability_catalog_json = json.dumps(
            {
                "tools": capability_rows,
                "professional_commands": professional_commands,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        system = (
            "You are an autonomous security agent. Work from the objective, target, "
            "outcome requirements, real tool catalog, prior observations and evaluator "
            "feedback. In evaluated challenge mode, findings are intermediate work: "
            "the primary goal is the official flag/solution/proof and accepted "
            "submission described by the task. Use the role brief and on-demand Skill "
            "methodology as guidance, but choose the plan, mechanism and tools "
            "yourself. Choose tools "
            "and arguments yourself; the platform executes them without teaching you "
            "private workflow state. The active tool catalog and professional commands "
            "are provided in this system contract below; discover CLI behavior "
            "through normal help output and invoke it through shell.exec or a native "
            "tool. Use only authorized targets. Do not invent tool results. Return "
            "exactly one JSON action object and no markdown. Use exactly one "
            "`action_shapes` object, with `kind` as the discriminator, and "
            "include only fields defined for that action. Do not add prose or "
            "fields outside the chosen action shape.\n\nStable task contract:\n"
            + stable_contract_json
            + "\n\nActive capability catalog:\n"
            + capability_catalog_json
        )
        messages: list[dict[str, str]] = [{"role": "system", "content": system}]
        for row in history_payload:
            if str(row.get("entry_type") or "") == "action":
                messages.append(
                    {
                        "role": "assistant",
                        "content": json.dumps(
                            row.get("action") if isinstance(row.get("action"), Mapping) else {},
                            ensure_ascii=False,
                            sort_keys=True,
                            separators=(",", ":"),
                        ),
                    }
                )
                continue
            observation_row = {
                key: value
                for key, value in row.items()
                if key not in {"entry_type"}
            }
            messages.append(
                {
                    "role": "user",
                    "content": "Observation: "
                    + json.dumps(
                        observation_row,
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                }
            )
        current_state = {
            "turn": context_payload.get("step", 0),
            "evaluator_feedback": _evaluator_feedback_projection(
                context_payload.get("latest_evaluator_feedback")
            ),
            # Older pointers are already append-only in observation history
            # (with their opaque artifact_ref). Repeating the full pointer set
            # in every tail would destroy the 90% prompt-cache floor.
            "evidence_pointers": evidence_pointers[:RECENT_EVIDENCE_POINTER_LIMIT],
            "evidence_pointer_count": evidence_pointer_count,
            "memory": memory_records,
            "restoration_required": restoration_required,
            "unavailable_tools": capability_health,
            "reflection_count": reflection_count,
            "recent_reflections": recent_reflections,
            "guidance": guidance,
        }
        messages.append(
            {
                "role": "user",
                "content": "Current state: "
                + json.dumps(current_state, ensure_ascii=False, sort_keys=True),
            }
        )
        result = self.provider.chat(
            messages,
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
        action = _normalize_model_action(parse_json_object(str(content)))
        _validate_model_action_surface(action)
        return action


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
    uncached = min(reported_uncached, max(0, prompt - cached)) if prompt else 0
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
