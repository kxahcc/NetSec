"""Provider-native model tool catalog and action-call coercion."""

from __future__ import annotations

import hashlib
import copy
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from netsec_runtime_v3_contracts import (
    PLATFORM_ONLY_MODEL_FIELDS,
    ActionKind,
    CapabilityDescriptor,
    EffectClass,
    ProofPlan,
    is_resident_base_capability,
    platform_only_fields,
)

from agent.kernel.errors import ModelProtocolError
from agent.kernel.control_tool_registry import (
    _CONTROL_TOOL_SPECS,
    model_visible_capabilities as model_visible_capabilities,
    validate_action_registry as validate_action_registry,
)
from agent.providers.llm.reasoning import normalize_reasoning_effort


def _delegate_request_payload(raw: Mapping[str, Any]) -> dict[str, Any]:
    allowed = {
        "role",
        "objective",
        "context",
        "preset",
        "reasoning_effort",
        "model_route_id",
        "max_steps",
        "max_tokens",
        "max_cost_usd",
    }
    unexpected = sorted(str(key) for key in raw if str(key) not in allowed)
    if unexpected:
        raise ModelProtocolError(
            "unknown delegate task arguments: " + ",".join(unexpected)
        )
    raw_effort = str(raw.get("reasoning_effort") or "")
    try:
        normalized_effort = normalize_reasoning_effort(raw_effort)
    except ValueError as exc:
        raise ModelProtocolError(str(exc)) from exc
    return {
        "role": str(raw.get("role") or ""),
        "objective": str(raw.get("objective") or ""),
        "context": str(raw.get("context") or ""),
        "preset_id": str(raw.get("preset") or ""),
        "reasoning_effort": normalized_effort,
        "model_route_id": str(raw.get("model_route_id") or ""),
        "max_steps": int(raw.get("max_steps") or 0) if raw.get("max_steps") else None,
        "max_tokens": (
            int(raw["max_tokens"]) if raw.get("max_tokens") is not None else None
        ),
        "max_cost_usd": (
            float(raw["max_cost_usd"])
            if raw.get("max_cost_usd") is not None
            else None
        ),
    }


@dataclass(frozen=True)
class ProviderToolInvocation:
    name: str
    arguments: dict[str, Any]
    call_id: str = ""


@dataclass(frozen=True)
class NativeToolCatalog:
    tools: tuple[dict[str, Any], ...]
    capability_names: Mapping[str, str]
    control_names: Mapping[str, ActionKind]
    proof_plan_enabled: bool = False

    def action_from_call(self, invocation: ProviderToolInvocation) -> dict[str, Any]:
        name = invocation.name
        arguments = dict(invocation.arguments)
        if name in self.capability_names:
            action: dict[str, Any] = {
                "kind": ActionKind.TOOL.value,
                "tool_id": self.capability_names[name],
                "arguments": arguments,
            }
            _validate_model_argument_surface(action)
            return action
        kind = self.control_names.get(name)
        if kind is None:
            raise ModelProtocolError(f"unknown model tool: {name}")
        _validate_control_arguments(name, kind, arguments)
        if kind == ActionKind.OBSERVATION:
            action = {
                "kind": kind.value,
                "observation": str(arguments.get("observation") or ""),
            }
        elif kind == ActionKind.REFLECT:
            action = {
                "kind": kind.value,
                "reflection": str(arguments.get("reflection") or ""),
            }
            if "proof_plan" in arguments:
                if not self.proof_plan_enabled:
                    raise ModelProtocolError(
                        "proof_plan is only enabled in proof_graph context mode"
                    )
                try:
                    proof_plan = ProofPlan.model_validate(arguments["proof_plan"])
                except ValueError as exc:
                    raise ModelProtocolError(f"invalid proof_plan: {exc}") from exc
                action["arguments"] = {
                    "proof_plan": proof_plan.model_dump(mode="json")
                }
        elif kind == ActionKind.DELEGATE:
            raw_tasks = arguments.get("tasks")
            if raw_tasks is not None:
                if not isinstance(raw_tasks, Sequence) or isinstance(
                    raw_tasks, (str, bytes)
                ) or not raw_tasks:
                    raise ModelProtocolError(
                        "delegate tasks must be a non-empty array"
                    )
                if len(raw_tasks) > 8:
                    raise ModelProtocolError(
                        "delegate tasks may contain at most 8 requests"
                    )
                requests: list[dict[str, Any]] = []
                for raw in raw_tasks:
                    if not isinstance(raw, Mapping):
                        raise ModelProtocolError(
                            "each delegate task must be an object"
                        )
                    requests.append(_delegate_request_payload(raw))
                action = {
                    "kind": kind.value,
                    "delegations": requests,
                }
            else:
                request_payload = _delegate_request_payload(arguments)
                if request_payload.get("max_steps") is None:
                    request_payload["max_steps"] = 0
                action = {
                    "kind": kind.value,
                    **request_payload,
                }
        elif kind == ActionKind.SUBMIT_SOLUTION:
            action = {
                "kind": kind.value,
                "solution": str(arguments.get("solution") or ""),
            }
        elif kind == ActionKind.ASK:
            action = {
                "kind": kind.value,
                "question": str(arguments.get("question") or ""),
            }
        else:
            action = {
                "kind": ActionKind.FINISH.value,
                "finish_reason": str(arguments.get("message") or ""),
            }
        _validate_model_argument_surface(action)
        return action

    def history_invocation(
        self,
        action: Mapping[str, Any],
    ) -> tuple[str, dict[str, Any]] | None:
        kind = str(action.get("kind") or "")
        if kind == ActionKind.TOOL.value:
            capability_id = str(
                action.get("tool_id") or action.get("tool") or action.get("name") or ""
            )
            if not capability_id:
                return None
            raw_arguments = action.get("arguments")
            arguments = (
                {
                    str(key): value
                    for key, value in raw_arguments.items()
                    if str(key).casefold() not in PLATFORM_ONLY_MODEL_FIELDS
                }
                if isinstance(raw_arguments, Mapping)
                else {}
            )
            return capability_tool_name(capability_id), arguments
        for candidate_kind, spec in _CONTROL_TOOL_SPECS.items():
            if candidate_kind.value != kind:
                continue
            if kind == ActionKind.OBSERVATION.value:
                return str(spec["name"]), {
                    "observation": str(action.get("observation") or "")
                }
            if kind == ActionKind.REFLECT.value:
                arguments = {
                    "reflection": str(action.get("reflection") or "")
                }
                raw_arguments = action.get("arguments")
                if isinstance(raw_arguments, Mapping) and isinstance(
                    raw_arguments.get("proof_plan"), Mapping
                ):
                    arguments["proof_plan"] = dict(raw_arguments["proof_plan"])
                return str(spec["name"]), arguments
            if kind == ActionKind.DELEGATE.value:
                raw_delegations = action.get("delegations")
                if isinstance(raw_delegations, Sequence) and not isinstance(
                    raw_delegations, (str, bytes)
                ) and raw_delegations:
                    tasks: list[dict[str, Any]] = []
                    for item in raw_delegations:
                        if not isinstance(item, Mapping):
                            continue
                        task_arguments = {
                            "role": str(item.get("role") or ""),
                            "objective": str(item.get("objective") or ""),
                            "context": str(item.get("context") or ""),
                        }
                        if str(item.get("preset_id") or "").strip():
                            task_arguments["preset"] = str(item.get("preset_id") or "")
                        if str(item.get("reasoning_effort") or "").strip():
                            task_arguments["reasoning_effort"] = str(
                                item.get("reasoning_effort") or ""
                            )
                        if str(item.get("model_route_id") or "").strip():
                            task_arguments["model_route_id"] = str(
                                item.get("model_route_id") or ""
                            )
                        if int(item.get("max_steps") or 0) > 0:
                            task_arguments["max_steps"] = int(item.get("max_steps") or 0)
                        if item.get("max_tokens") is not None:
                            task_arguments["max_tokens"] = int(item["max_tokens"])
                        if item.get("max_cost_usd") is not None:
                            task_arguments["max_cost_usd"] = float(
                                item["max_cost_usd"]
                            )
                        tasks.append(task_arguments)
                    return str(spec["name"]), {"tasks": tasks}
                arguments = {
                    "role": str(action.get("role") or ""),
                    "objective": str(action.get("objective") or ""),
                    "context": str(action.get("context") or ""),
                }
                if str(action.get("preset_id") or "").strip():
                    arguments["preset"] = str(action.get("preset_id") or "")
                if str(action.get("reasoning_effort") or "").strip():
                    arguments["reasoning_effort"] = str(
                        action.get("reasoning_effort") or ""
                    )
                if str(action.get("model_route_id") or "").strip():
                    arguments["model_route_id"] = str(
                        action.get("model_route_id") or ""
                    )
                if int(action.get("max_steps") or 0) > 0:
                    arguments["max_steps"] = int(action.get("max_steps") or 0)
                if action.get("max_tokens") is not None:
                    arguments["max_tokens"] = int(action.get("max_tokens") or 0)
                if action.get("max_cost_usd") is not None:
                    arguments["max_cost_usd"] = float(
                        action.get("max_cost_usd") or 0.0
                    )
                return str(spec["name"]), arguments
            if kind == ActionKind.SUBMIT_SOLUTION.value:
                return str(spec["name"]), {
                    "solution": str(action.get("solution") or "")
                }
            if kind == ActionKind.ASK.value:
                return str(spec["name"]), {
                    "question": str(action.get("question") or "")
                }
            if kind == ActionKind.FINISH.value:
                return str(spec["name"]), {
                    "message": str(
                        action.get("message") or action.get("finish_reason") or ""
                    )
                }
        return None

    def call_id(self, turn: int, action: Mapping[str, Any]) -> str:
        encoded = json.dumps(
            {"turn": turn, "action": dict(action)},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:12]
        return f"call_{turn}_{digest}"


def capability_tool_name(capability_id: str) -> str:
    base = re.sub(r"[^A-Za-z0-9_-]", "_", capability_id).strip("_") or "tool"
    digest = hashlib.sha256(capability_id.encode("utf-8")).hexdigest()[:8]
    return f"cap__{base[:48]}_{digest}"


def provider_tool_parameters(input_schema: Mapping[str, Any]) -> dict[str, Any]:
    schema = dict(input_schema or {})
    json_schema_style = "properties" in schema or schema.get("type") == "object"
    if json_schema_style:
        raw_properties = schema.get("properties")
        properties_source = (
            dict(raw_properties) if isinstance(raw_properties, Mapping) else {}
        )
        raw_required = schema.get("required") or ()
        if isinstance(raw_required, str):
            raw_required = (raw_required,)
        required_names = {str(name) for name in raw_required if str(name)}
        additional_properties = schema.get("additionalProperties", True)
    else:
        properties_source = {
            str(name): dict(field)
            for name, field in schema.items()
            if isinstance(field, Mapping)
        }
        required_names = {
            str(name)
            for name, field in properties_source.items()
            if bool(field.get("required", True))
        }
        additional_properties = schema.get("additionalProperties", False)

    properties: dict[str, dict[str, Any]] = {}
    required: list[str] = []
    for raw_name in sorted(properties_source, key=str):
        raw_field = properties_source[raw_name]
        name = str(raw_name)
        if name.casefold() in PLATFORM_ONLY_MODEL_FIELDS or not isinstance(
            raw_field, Mapping
        ):
            continue
        field = dict(raw_field)
        field.pop("required", None)
        properties[name] = field
        if name in required_names:
            required.append(name)
    parameters: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "required": required,
    }
    if isinstance(additional_properties, Mapping):
        parameters["additionalProperties"] = dict(additional_properties)
    elif isinstance(additional_properties, bool):
        parameters["additionalProperties"] = additional_properties
    return parameters


def native_action_tools(
    allowed_actions: Sequence[ActionKind],
    capabilities: Sequence[CapabilityDescriptor],
    *,
    proof_plan_enabled: bool = False,
) -> NativeToolCatalog:
    allowed = set(allowed_actions)
    tools: list[dict[str, Any]] = []
    capability_names: dict[str, str] = {}
    control_names: dict[str, ActionKind] = {}
    if ActionKind.TOOL in allowed:
        for capability in sorted(
            capabilities,
            key=lambda item: (
                0 if is_resident_base_capability(item) else 1,
                item.capability_id,
            ),
        ):
            name = capability_tool_name(capability.capability_id)
            capability_names[name] = capability.capability_id
            tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": _capability_tool_description(capability),
                        "parameters": provider_tool_parameters(
                            capability.input_schema
                        ),
                    },
                }
            )
    for kind, spec in _CONTROL_TOOL_SPECS.items():
        if kind not in allowed:
            continue
        name = str(spec["name"])
        control_names[name] = kind
        visible_spec = copy.deepcopy(spec)
        if kind == ActionKind.REFLECT and not proof_plan_enabled:
            visible_spec["parameters"]["properties"].pop("proof_plan", None)
        tools.append({"type": "function", "function": visible_spec})
    return NativeToolCatalog(
        tools=tuple(tools),
        capability_names=MappingProxyType(capability_names),
        control_names=MappingProxyType(control_names),
        proof_plan_enabled=proof_plan_enabled,
    )


def _capability_tool_description(capability: CapabilityDescriptor) -> str:
    effect = capability.effect_class.value
    suffix = f" [effect_class={effect}; risk={capability.risk}"
    if capability.effect_class is not EffectClass.READ_ONLY:
        suffix += "; requires baseline, compensating cleanup and same-target readback"
    return (
        f"{capability.capability_id}: {capability.description}{suffix}]"
    )


def coerce_provider_tool_call(call: object) -> ProviderToolInvocation:
    raw = _mapping_value(call)
    function = _mapping_value(raw.get("function"))
    if not function:
        raise ModelProtocolError("provider tool call is missing a function object")
    call_type = str(raw.get("type") or "function")
    if call_type != "function":
        raise ModelProtocolError(f"unsupported provider tool call type: {call_type}")
    name = str(function.get("name") or "").strip()
    if not name:
        raise ModelProtocolError("provider tool call is missing a function name")
    arguments = _tool_arguments(function.get("arguments"))
    return ProviderToolInvocation(
        name=name,
        arguments=arguments,
        call_id=str(raw.get("id") or ""),
    )


def _mapping_value(value: object) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump()
        return dict(dumped) if isinstance(dumped, Mapping) else {}
    return {}


def _tool_arguments(raw: object) -> dict[str, Any]:
    if raw is None or raw == "":
        return {}
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise ModelProtocolError(f"invalid native tool arguments JSON: {exc}") from exc
        if not isinstance(value, Mapping):
            raise ModelProtocolError("native tool arguments must be a JSON object")
        return dict(value)
    raise ModelProtocolError(
        f"native tool arguments must be a JSON object, got {type(raw).__name__}"
    )


def _validate_model_argument_surface(action: Mapping[str, Any]) -> None:
    present = list(platform_only_fields(action))
    arguments = action.get("arguments")
    if isinstance(arguments, Mapping):
        present.extend(platform_only_fields(arguments))
    if present:
        raise ModelProtocolError(
            "model action contains platform-only fields: "
            + ",".join(sorted(set(present)))
        )


def _validate_control_arguments(
    name: str,
    kind: ActionKind,
    arguments: Mapping[str, Any],
) -> None:
    platform_fields = platform_only_fields(arguments)
    if platform_fields:
        raise ModelProtocolError(
            "model action contains platform-only fields: "
            + ",".join(sorted(set(platform_fields)))
        )
    allowed = set(
        _CONTROL_TOOL_SPECS[kind]["parameters"]["properties"]
    )
    unexpected = sorted(str(key) for key in arguments if str(key) not in allowed)
    if unexpected:
        raise ModelProtocolError(
            f"unknown arguments for control tool {name}: "
            + ",".join(unexpected)
        )
