from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import CapabilityDescriptor


TARGET_ARGUMENT_NAMES = (
    "target",
    "url",
    "uri",
    "path",
    "host",
    "resource",
)


class CapabilityArgumentError(ValueError):
    """The model action does not satisfy the capability's declared input."""


def schema_properties(
    capability: CapabilityDescriptor,
) -> tuple[Mapping[str, Any], frozenset[str], bool]:
    """Return properties, required names and whether undeclared keys are allowed."""

    schema = capability.input_schema
    if not isinstance(schema, Mapping) or not schema:
        return {}, frozenset(), True
    if "properties" in schema or schema.get("type") == "object":
        properties = schema.get("properties") or {}
        if not isinstance(properties, Mapping):
            raise CapabilityArgumentError("capability input schema properties must be an object")
        required_raw = schema.get("required") or ()
        if isinstance(required_raw, str) or not isinstance(
            required_raw,
            (list, tuple, set, frozenset),
        ):
            raise CapabilityArgumentError("capability input schema required must be a list")
        required = frozenset(str(item) for item in required_raw if str(item))
        additional = schema.get("additionalProperties", True)
        return properties, required, additional is not False

    properties = {
        str(name): value
        for name, value in schema.items()
        if isinstance(value, Mapping)
    }
    required = frozenset(
        name
        for name, value in properties.items()
        if bool(value.get("required", True))
    )
    return properties, required, False


def declared_argument_names(capability: CapabilityDescriptor) -> frozenset[str]:
    properties, _required, _additional = schema_properties(capability)
    return frozenset(properties)


def validate_capability_arguments(
    capability: CapabilityDescriptor,
    arguments: Mapping[str, Any],
) -> None:
    if not isinstance(arguments, Mapping):
        raise CapabilityArgumentError("capability arguments must be an object")
    properties, required, allow_additional = schema_properties(capability)
    if not properties and not capability.input_schema:
        return
    missing = sorted(name for name in required if name not in arguments)
    if missing:
        raise CapabilityArgumentError(
            "missing required arguments: " + ",".join(missing)
        )
    additional_schema = capability.input_schema.get("additionalProperties")
    for name, value in arguments.items():
        key = str(name)
        if key in properties:
            _validate_value(value, properties[key], key)
            continue
        if isinstance(additional_schema, Mapping):
            _validate_value(value, additional_schema, key)
            continue
        if not allow_additional:
            raise CapabilityArgumentError(f"undeclared argument: {key}")


def resolve_declared_target_argument(
    capability: CapabilityDescriptor,
    arguments: Mapping[str, Any],
) -> str:
    """Resolve the one target value the capability actually declared.

    The provider consumes the same declared field. Extra target-like aliases
    are rejected even for open JSON-Schema capabilities, preventing policy
    from authorizing one field while the provider consumes another.
    """

    properties, _required, _additional = schema_properties(capability)
    declared = set(properties)
    present = [name for name in TARGET_ARGUMENT_NAMES if name in arguments]
    explicit = str(capability.metadata.get("target_argument") or "").strip()
    if explicit:
        if declared and explicit not in declared:
            raise CapabilityArgumentError(
                f"target_argument is not declared by capability schema: {explicit}"
            )
        competing = [name for name in present if name != explicit]
        if competing:
            raise CapabilityArgumentError(
                "competing target arguments are not allowed: " + ",".join(competing)
            )
        return str(arguments.get(explicit) or "")

    declared_targets = [
        name for name in TARGET_ARGUMENT_NAMES if name in declared
    ]
    if len(declared_targets) > 1:
        raise CapabilityArgumentError(
            "capability declares ambiguous target arguments: "
            + ",".join(declared_targets)
        )
    undeclared = [name for name in present if declared and name not in declared]
    if undeclared:
        raise CapabilityArgumentError(
            "undeclared target arguments are not allowed: " + ",".join(undeclared)
        )
    if len(present) > 1:
        raise CapabilityArgumentError(
            "multiple target arguments are not allowed: " + ",".join(present)
        )
    if not present:
        return ""
    key = present[0]
    return str(arguments.get(key) or "")


def _validate_value(value: Any, spec: Any, path: str) -> None:
    if not isinstance(spec, Mapping):
        return
    if "const" in spec and value != spec["const"]:
        raise CapabilityArgumentError(f"{path} must equal the declared constant")
    if isinstance(spec.get("enum"), Sequence) and not isinstance(spec.get("enum"), str):
        if value not in spec["enum"]:
            allowed = ", ".join(str(item) for item in spec["enum"])
            raise CapabilityArgumentError(
                f"{path} must be one of: {allowed}"
            )
    if isinstance(spec.get("anyOf"), Sequence):
        if not any(_matches_schema(value, option, path) for option in spec["anyOf"]):
            raise CapabilityArgumentError(f"{path} does not match any allowed schema")
    if isinstance(spec.get("oneOf"), Sequence):
        matches = sum(
            1 for option in spec["oneOf"] if _matches_schema(value, option, path)
        )
        if matches != 1:
            raise CapabilityArgumentError(f"{path} must match exactly one allowed schema")
    if isinstance(spec.get("allOf"), Sequence):
        for option in spec["allOf"]:
            _validate_value(value, option, path)

    declared_type = spec.get("type")
    if declared_type is not None:
        types = (
            [str(item) for item in declared_type]
            if isinstance(declared_type, (list, tuple))
            else [str(declared_type)]
        )
        if not any(_matches_type(value, item) for item in types):
            raise CapabilityArgumentError(
                f"{path} must be {' or '.join(types)}"
            )

    if isinstance(value, str):
        min_length = spec.get("minLength")
        max_length = spec.get("maxLength")
        if isinstance(min_length, int) and len(value) < min_length:
            raise CapabilityArgumentError(f"{path} is shorter than {min_length}")
        if isinstance(max_length, int) and len(value) > max_length:
            raise CapabilityArgumentError(f"{path} is longer than {max_length}")
        pattern = spec.get("pattern")
        if isinstance(pattern, str) and pattern:
            try:
                if re.search(pattern, value) is None:
                    raise CapabilityArgumentError(f"{path} does not match its pattern")
            except re.error as exc:
                raise CapabilityArgumentError(f"{path} has an invalid schema pattern") from exc

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = spec.get("minimum")
        maximum = spec.get("maximum")
        if isinstance(minimum, (int, float)) and value < minimum:
            raise CapabilityArgumentError(f"{path} is below its minimum ({minimum})")
        if isinstance(maximum, (int, float)) and value > maximum:
            raise CapabilityArgumentError(f"{path} exceeds its maximum ({maximum})")

    if isinstance(value, (list, tuple)):
        min_items = spec.get("minItems")
        max_items = spec.get("maxItems")
        if isinstance(min_items, int) and len(value) < min_items:
            raise CapabilityArgumentError(f"{path} has too few items")
        if isinstance(max_items, int) and len(value) > max_items:
            raise CapabilityArgumentError(f"{path} has too many items")
        items = spec.get("items")
        if isinstance(items, Mapping):
            for index, item in enumerate(value):
                _validate_value(item, items, f"{path}[{index}]")

    if isinstance(value, Mapping) and (
        spec.get("type") == "object" or "properties" in spec
    ):
        nested_properties = spec.get("properties") or {}
        if isinstance(nested_properties, Mapping):
            nested_required = spec.get("required") or ()
            if isinstance(nested_required, Sequence) and not isinstance(
                nested_required, str
            ):
                for name in nested_required:
                    if str(name) not in value:
                        raise CapabilityArgumentError(
                            f"{path} is missing required property: {name}"
                        )
            # JSON Schema leaves additionalProperties open unless the schema
            # explicitly sets it to false. Free-form protocol maps such as HTTP
            # headers depend on this default.
            additional = spec.get("additionalProperties", True)
            for name, item in value.items():
                key = str(name)
                if key in nested_properties:
                    _validate_value(
                        item,
                        nested_properties[key],
                        f"{path}.{key}",
                    )
                elif additional is False:
                    raise CapabilityArgumentError(
                        f"{path} contains undeclared property: {key}"
                    )
                elif isinstance(additional, Mapping):
                    _validate_value(item, additional, f"{path}.{key}")


def _matches_schema(value: Any, spec: Any, path: str) -> bool:
    try:
        _validate_value(value, spec, path)
    except CapabilityArgumentError:
        return False
    return True


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, (list, tuple))
    if expected == "object":
        return isinstance(value, Mapping)
    if expected == "null":
        return value is None
    return False
