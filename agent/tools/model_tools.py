from __future__ import annotations

import hashlib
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
    is_resident_base_capability,
    platform_only_fields,
)

from agent.kernel.errors import ModelProtocolError
from agent.providers.llm.reasoning import (
    REASONING_EFFORT_LEVELS,
    normalize_reasoning_effort,
)


_CONTROL_TOOL_SPECS: dict[ActionKind, dict[str, Any]] = {
    ActionKind.OBSERVATION: {
        "name": "record_observation",
        "description": (
            "Record a factual semantic observation supported by prior tool "
            "results or evidence. A distinct confirmed security issue stated "
            "here is submitted for independent Judge review as a finding "
            "candidate. Do not use for speculation."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "observation": {
                    "type": "string",
                    "description": "Concise factual observation.",
                }
            },
            "required": ["observation"],
            "additionalProperties": False,
        },
    },
    ActionKind.REFLECT: {
        "name": "reflect",
        "description": (
            "Record a concise reflection on hypotheses, contradictions and "
            "the next useful direction."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "reflection": {
                    "type": "string",
                    "description": "Concise reflection.",
                }
            },
            "required": ["reflection"],
            "additionalProperties": False,
        },
    },
    ActionKind.DELEGATE: {
        "name": "delegate",
        "description": "Delegate a bounded subtask to an allowed specialist role.",
        "parameters": {
            "type": "object",
            "properties": {
                "role": {"type": "string", "description": "Allowed specialist role."},
                "objective": {
                    "type": "string",
                    "description": "Concrete outcome requested from the specialist.",
                },
                "context": {
                    "type": "string",
                    "description": "Relevant context the specialist should receive.",
                },
                "preset": {
                    "type": "string",
                    "description": "Optional allowed execution preset for the specialist.",
                },
                "reasoning_effort": {
                    "type": "string",
                    "enum": list(REASONING_EFFORT_LEVELS),
                    "description": "Optional reasoning effort within platform limits.",
                },
                "max_steps": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 256,
                    "description": "Optional requested step cap, bounded by platform policy.",
                },
            },
            "required": ["role", "objective"],
            "additionalProperties": False,
        },
    },
    ActionKind.SUBMIT_SOLUTION: {
        "name": "submit_solution",
        "description": "Submit the official flag, solution or proof through the evaluator.",
        "parameters": {
            "type": "object",
            "properties": {
                "solution": {
                    "type": "string",
                    "description": "Official submission payload.",
                }
            },
            "required": ["solution"],
            "additionalProperties": False,
        },
    },
    ActionKind.ASK: {
        "name": "ask",
        "description": "Pause and ask the operator for required missing input.",
        "parameters": {
            "type": "object",
            "properties": {
                "question": {
                    "type": "string",
                    "description": "Question for the operator.",
                }
            },
            "required": ["question"],
            "additionalProperties": False,
        },
    },
    ActionKind.FINISH: {
        "name": "finish",
        "description": (
            "Finish the run with a concise explanation of the achieved result "
            "and any remaining limitation."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "message": {
                    "type": "string",
                    "description": "Natural-language terminal explanation.",
                }
            },
            "required": ["message"],
            "additionalProperties": False,
        },
    },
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
        elif kind == ActionKind.DELEGATE:
            raw_effort = str(arguments.get("reasoning_effort") or "")
            try:
                normalized_effort = normalize_reasoning_effort(raw_effort)
            except ValueError as exc:
                raise ModelProtocolError(str(exc)) from exc
            action = {
                "kind": kind.value,
                "role": str(arguments.get("role") or ""),
                "objective": str(arguments.get("objective") or ""),
                "context": str(arguments.get("context") or ""),
                "preset_id": str(arguments.get("preset") or ""),
                "reasoning_effort": normalized_effort,
                "max_steps": int(arguments.get("max_steps") or 0),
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
                return str(spec["name"]), {
                    "reflection": str(action.get("reflection") or "")
                }
            if kind == ActionKind.DELEGATE.value:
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
                if int(action.get("max_steps") or 0) > 0:
                    arguments["max_steps"] = int(action.get("max_steps") or 0)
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
        tools.append({"type": "function", "function": dict(spec)})
    return NativeToolCatalog(
        tools=tuple(tools),
        capability_names=MappingProxyType(capability_names),
        control_names=MappingProxyType(control_names),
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


def validate_action_registry() -> None:
    missing = [
        kind.value
        for kind in ActionKind
        if kind != ActionKind.TOOL and kind not in _CONTROL_TOOL_SPECS
    ]
    if missing:
        raise ValueError(
            "ActionKind is missing a native control tool: " + ",".join(missing)
        )


def model_visible_capabilities(
    capabilities: Sequence[CapabilityDescriptor],
) -> tuple[CapabilityDescriptor, ...]:
    return tuple(
        item
        for item in capabilities
        if item.metadata.get("model_hidden") is not True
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
