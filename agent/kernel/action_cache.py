"""Deterministic read-only tool result cache for one Kernel Run."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from netsec_runtime_v3_contracts import (
    PLATFORM_ONLY_MODEL_FIELDS,
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EffectClass,
    Observation,
    RunEvent,
    RunEventType,
)

from agent.kernel.capability_policy import resolve_effect_class


def tool_action_signature(action: AgentAction) -> str:
    visible_arguments = {
        str(key): value
        for key, value in action.arguments.items()
        if str(key).casefold() not in PLATFORM_ONLY_MODEL_FIELDS
    }
    encoded = json.dumps(
        {
            "capability_id": action.tool_id,
            "arguments": visible_arguments,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def action_effect_class(
    action: AgentAction,
    capabilities: Sequence[CapabilityDescriptor],
) -> EffectClass:
    capability = next(
        (item for item in capabilities if item.capability_id == action.tool_id),
        None,
    )
    if capability is None:
        return EffectClass.EXTERNAL_SIDE_EFFECT
    return resolve_effect_class(capability, action.arguments)


def tool_cache_key(
    run_id: str,
    action: AgentAction,
    capabilities: Sequence[CapabilityDescriptor],
    state_epochs: Mapping[str, int],
) -> tuple[str, EffectClass]:
    effect = action_effect_class(action, capabilities)
    signature = tool_action_signature(action)
    if effect == EffectClass.READ_ONLY:
        epoch = int(state_epochs.get(run_id, 0) or 0)
        return f"read:{epoch}:{signature}", effect
    return f"{effect.value}:{signature}", effect


def cached_tool_result(
    cache: Mapping[str, Mapping[str, Observation]],
    run_id: str,
    action: AgentAction,
    capabilities: Sequence[CapabilityDescriptor],
    state_epochs: Mapping[str, int],
) -> Observation | None:
    key, _effect = tool_cache_key(
        run_id,
        action,
        capabilities,
        state_epochs,
    )
    return cache.get(run_id, {}).get(key)


def remember_tool_result(
    cache: dict[str, dict[str, Observation]],
    state_epochs: dict[str, int],
    run_id: str,
    action: AgentAction,
    capabilities: Sequence[CapabilityDescriptor],
    observation: Observation,
) -> None:
    if observation.status == "pending":
        return
    if observation.retryable and observation.kind != "baseline_required":
        return
    key, effect = tool_cache_key(run_id, action, capabilities, state_epochs)
    run_cache = cache.setdefault(run_id, {})
    run_cache[key] = observation
    if effect == EffectClass.READ_ONLY:
        if observation.status == "ok" and observation.error_code is None:
            for cached_key, cached in list(run_cache.items()):
                if cached.kind == "baseline_required":
                    run_cache.pop(cached_key, None)
        if observation.payload.get("cleanup_verified") is True:
            for cached_key in list(run_cache):
                if not cached_key.startswith("read:"):
                    run_cache.pop(cached_key, None)
        return
    epoch = int(state_epochs.get(run_id, 0) or 0) + 1
    state_epochs[run_id] = epoch
    current_prefix = f"read:{epoch}:"
    for cached_key in list(run_cache):
        if cached_key.startswith("read:") and not cached_key.startswith(
            current_prefix
        ):
            run_cache.pop(cached_key, None)


def reused_observation(
    original: Observation,
    *,
    run_id: str,
    step: int,
) -> Observation:
    output_excerpt = str(original.payload.get("output_excerpt") or "")
    return original.model_copy(
        update={
            "observation_id": f"obs-{run_id}-{step}-reused",
            "run_id": run_id,
            "step": step,
            "summary": (
                "Previously obtained result reused without re-execution: "
                + original.summary[:3500]
            ),
            "artifact_refs": (),
            "budget_consumed": False,
            "retryable": False,
            "side_effect_possible": False,
            "cleanup_required": False,
            "payload": {
                "output_excerpt": output_excerpt,
                "cache_reused": True,
            },
        }
    )


def restore_tool_result_cache(
    cache: dict[str, dict[str, Observation]],
    state_epochs: dict[str, int],
    run_id: str,
    events: Sequence[RunEvent],
    capabilities: Sequence[CapabilityDescriptor],
) -> None:
    cache[run_id] = {}
    state_epochs[run_id] = 0
    actions_by_id: dict[str, AgentAction] = {}
    action_steps: dict[str, int] = {}
    accepted_by_step: dict[int, AgentAction] = {}
    for event in events:
        payload = event.payload
        if event.event_type == RunEventType.MODEL_DECISION:
            raw = payload.get("action")
            if isinstance(raw, Mapping):
                try:
                    action = AgentAction.model_validate(raw)
                except ValueError:
                    continue
                action_id = str(payload.get("action_id") or event.action_id)
                actions_by_id[action_id] = action
                action_steps[action_id] = int(payload.get("step") or 0)
        elif event.event_type == RunEventType.ACTION_ACCEPTED:
            action_id = str(payload.get("action_id") or event.action_id)
            action = actions_by_id.get(action_id)
            if action is not None and action.kind == ActionKind.TOOL:
                accepted_by_step[action_steps.get(action_id, 0)] = action
        elif event.event_type == RunEventType.OBSERVATION_RECORDED:
            raw = payload.get("observation")
            if not isinstance(raw, Mapping):
                continue
            try:
                observation = Observation.model_validate(raw)
            except ValueError:
                continue
            action = accepted_by_step.pop(observation.step, None)
            if action is not None:
                remember_tool_result(
                    cache,
                    state_epochs,
                    run_id,
                    action,
                    capabilities,
                    observation,
                )


__all__ = [
    "action_effect_class",
    "cached_tool_result",
    "remember_tool_result",
    "restore_tool_result_cache",
    "reused_observation",
    "tool_action_signature",
    "tool_cache_key",
]
