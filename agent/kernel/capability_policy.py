"""Core capability policy helpers with no concrete tool or pack imports."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPreflightItem,
    EffectClass,
)


def resolve_effect_class(
    capability: CapabilityDescriptor,
    arguments: Mapping[str, Any],
) -> EffectClass:
    """Resolve the platform effect for this exact action.

    A capability may keep a conservative static default while declaring an
    argument-driven effect policy for operations such as HTTP methods. Invalid
    policy data fails closed as ``external_side_effect`` so a malformed rule can
    never downgrade a write to read-only.
    """

    raw = capability.metadata.get("effect_policy")
    if raw is None:
        return capability.effect_class
    if not isinstance(raw, Mapping):
        return EffectClass.EXTERNAL_SIDE_EFFECT
    argument_name = str(raw.get("argument") or "").strip()
    default_raw = str(raw.get("default_effect") or capability.effect_class.value)
    try:
        default = EffectClass(default_raw)
    except ValueError:
        return EffectClass.EXTERNAL_SIDE_EFFECT
    if not argument_name:
        return default
    value = arguments.get(argument_name)
    if (
        raw.get("argument_mode") == "first_token_basename"
        and isinstance(value, (list, tuple))
        and value
    ):
        normalized = str(value[0]).replace("\\", "/").rsplit("/", 1)[-1].upper()
    else:
        normalized = (
            str(value).strip().upper()
            if value is not None
            else str(raw.get("default_argument") or "").strip().upper()
        )
    rules = raw.get("rules")
    if not isinstance(rules, (list, tuple)):
        return default
    for rule in rules:
        if not isinstance(rule, Mapping):
            continue
        values = rule.get("values")
        if not isinstance(values, (list, tuple, set)):
            continue
        normalized_values = {
            str(item).strip().upper() for item in values if str(item).strip()
        }
        if normalized not in normalized_values:
            continue
        deny_tokens = rule.get("deny_tokens")
        if (
            isinstance(deny_tokens, (list, tuple, set))
            and isinstance(value, (list, tuple))
        ):
            denied = tuple(
                str(item).strip().upper()
                for item in deny_tokens
                if str(item).strip()
            )
            if any(
                str(token).strip().upper().startswith(denied)
                for token in value[1:]
                if denied
            ):
                continue
        try:
            return EffectClass(str(rule.get("effect_class") or ""))
        except ValueError:
            return EffectClass.EXTERNAL_SIDE_EFFECT
    return default


def capabilities_after_preflight(
    capabilities: Sequence[CapabilityDescriptor],
    preflight: Sequence[CapabilityPreflightItem],
) -> tuple[CapabilityDescriptor, ...]:
    """Return only capabilities the model may currently invoke.

    ``unverified`` remains visible because a remote/container provider, rather
    than the local Host, owns the final dependency check. ``unavailable`` stays
    in the health projection but never appears as a tool schema or active ID.
    """

    status_by_id = {
        item.capability_id: item.status for item in preflight
    }
    return tuple(
        item
        for item in capabilities
        if status_by_id.get(item.capability_id, "available") != "unavailable"
    )


__all__ = ["capabilities_after_preflight", "resolve_effect_class"]
