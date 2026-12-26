"""AgentInstance resolution and provenance for Runtime V3 delegation."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass

from netsec_runtime_v3_contracts import (
    ActionKind,
    AgentInstanceSpec,
    ContinuityMode,
    DelegationBudget,
    DelegationRequest,
    TaskSpec,
    TargetContext,
)

from agent.harness.harness_registry import RuntimeV3HarnessRegistry
from agent.providers.llm.reasoning import normalize_reasoning_effort


@dataclass(frozen=True)
class ResolvedChildAgentInstance:
    spec: AgentInstanceSpec
    task: TaskSpec
    budget: DelegationBudget


def _minimum_optional(left: int | float | None, right: int | float | None):
    values = [value for value in (left, right) if value is not None]
    return min(values) if values else None


def _optional_positive_int(value: Mapping[str, object], key: str) -> int:
    raw = value.get(key)
    if isinstance(raw, bool):
        return 0
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        return 0
    return parsed if parsed > 0 else 0


def _child_model_bindings(
    parent_bindings: object,
    *,
    role: str,
    requested_model_route_id: str = "",
    allowed_bindings: object = None,
) -> tuple[dict[str, object] | None, dict[str, object] | None]:
    if not isinstance(parent_bindings, Mapping):
        return None, None
    requested = str(requested_model_route_id or "").strip()
    if requested:
        if not isinstance(allowed_bindings, Mapping):
            raise ValueError(
                "delegation model assignment is unavailable for this Run"
            )
        template = allowed_bindings.get(requested)
        if not isinstance(template, Mapping):
            raise ValueError(
                "delegated model_route_id is outside the Run model boundary"
            )
        selected = dict(template)
    else:
        roles = parent_bindings.get("roles")
        selected = roles.get(role) if isinstance(roles, Mapping) else None
        if not isinstance(selected, Mapping):
            selected = parent_bindings.get(role)
        if not isinstance(selected, Mapping):
            selected = parent_bindings.get("planner")
    roles = parent_bindings.get("roles")
    if not isinstance(selected, Mapping):
        return None, None
    frozen_roles = (
        {
            str(key): dict(value) if isinstance(value, Mapping) else value
            for key, value in roles.items()
        }
        if isinstance(roles, Mapping)
        else {}
    )
    frozen_roles[role] = {**selected, "role": role}
    child_bindings = {
        **parent_bindings,
        "primary_role": role,
        "planner": {**selected, "role": "planner"},
        "roles": frozen_roles,
    }
    return child_bindings, dict(selected)


def _child_allowed_actions(*, delegation_enabled: bool) -> tuple[ActionKind, ...]:
    actions = [
        ActionKind.TOOL,
        ActionKind.OBSERVATION,
        ActionKind.REFLECT,
    ]
    if delegation_enabled:
        actions.append(ActionKind.DELEGATE)
    actions.append(ActionKind.FINISH)
    return tuple(actions)


class RuntimeV3AgentInstanceResolver:
    """Resolve a frozen root or child AgentInstance without executing it."""

    def __init__(self, registry: RuntimeV3HarnessRegistry) -> None:
        self.registry = registry

    def resolve_root(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        max_steps: int = 96,
    ) -> AgentInstanceSpec:
        profile = task.agent_profile
        if profile is None:
            raise ValueError("root AgentInstance requires a resolved AgentProfileSpec")
        instance_id = task.agent_instance_id or f"{run_id}-root"
        bindings = task.metadata.get("model_bindings")
        model_binding = bindings.get("planner") if isinstance(bindings, Mapping) else None
        model_identity = (
            str(model_binding.get("model") or "")
            if isinstance(model_binding, dict)
            else ""
        )
        model_route_id = (
            str(model_binding.get("route_id") or "")
            if isinstance(model_binding, Mapping)
            else ""
        )
        reasoning_effort = (
            str(model_binding.get("reasoning_effort") or "")
            if isinstance(model_binding, Mapping)
            else ""
        )
        execution_budget = task.metadata.get("execution_budget")
        role_limits = (
            execution_budget.get("agent_limits_by_role", {}).get(profile.role, {})
            if isinstance(execution_budget, Mapping)
            and isinstance(execution_budget.get("agent_limits_by_role"), Mapping)
            else {}
        )
        max_tokens = (
            int(role_limits.get("max_total_tokens") or 0)
            if isinstance(role_limits, Mapping)
            else 0
        )
        max_tool_calls = (
            int(role_limits.get("max_tool_calls") or 0)
            if isinstance(role_limits, Mapping)
            else 0
        )
        return AgentInstanceSpec(
            agent_instance_id=instance_id,
            run_id=run_id,
            parent_agent_instance_id="",
            depth=int(task.delegation_depth),
            preset_id=str(profile.preset_id or "general"),
            role=profile.role,
            target_context=profile.target_context or TargetContext.LAB,
            continuity_mode=profile.continuity_mode or ContinuityMode.SINGLE_RUN,
            effective_profile_hash=profile.profile_hash,
            registry_version=profile.registry_version or self.registry.registry_hash,
            objective=task.objective,
            task_type=task.task_type,
            max_steps=max(1, int(max_steps)),
            reasoning_effort=reasoning_effort,
            model_route_id=model_route_id,
            max_tokens=max_tokens if max_tokens > 0 else None,
            model_identity=model_identity,
            metadata={
                "root": True,
                "max_tool_calls": max_tool_calls if max_tool_calls > 0 else None,
            },
        )

    def resolve_child(
        self,
        *,
        parent_task: TaskSpec,
        request: DelegationRequest,
        run_id: str,
        step: int,
        depth: int,
        budget: DelegationBudget,
        parent_instance_id: str = "",
    ) -> ResolvedChildAgentInstance:
        parent_profile = parent_task.agent_profile
        if parent_profile is None:
            raise ValueError("parent AgentInstance has no resolved AgentProfileSpec")
        policy = parent_profile.delegation_policy
        if not policy.enabled:
            raise ValueError("delegation is not enabled by the parent profile")
        role = str(request.role or "").strip()
        if role not in policy.allowed_roles:
            raise ValueError(
                f"delegation role {role!r} is not allowed by the parent agent profile"
            )
        if depth < 1 or depth > policy.max_depth:
            raise ValueError(
                f"delegation depth {depth} exceeds profile max_depth {policy.max_depth}"
            )

        requested_preset = str(request.preset_id or "").strip()
        if requested_preset:
            if requested_preset not in policy.allowed_presets:
                raise ValueError(
                    f"delegation preset {requested_preset!r} is not allowed by the parent profile"
                )
            preset_id = requested_preset
        else:
            preset_id = (
                policy.default_child_preset
                or str(parent_profile.preset_id or "general")
            )

        parent_instance = (
            str(parent_instance_id or "").strip()
            or parent_task.agent_instance_id
            or f"{run_id}-root"
        )
        digest = hashlib.sha256(
            "|".join(
                (
                    run_id,
                    parent_instance,
                    str(step),
                    role,
                    request.objective,
                )
            ).encode("utf-8")
        ).hexdigest()[:12]
        child_instance_id = f"{run_id}-agent-{digest}"

        resolution = self.registry.resolve_effective_profile(
            role=role,
            profile_id="",
            task_type="",
            preset_id=preset_id,
            target_context=parent_profile.target_context or TargetContext.LAB,
            continuity_mode=parent_profile.continuity_mode or ContinuityMode.SINGLE_RUN,
            adapter_id=parent_task.adapter_id,
        )

        effective_steps = min(
            int(policy.max_steps_per_delegation),
            int(budget.max_steps),
            int(request.max_steps or budget.max_steps),
        )
        if int(budget.remaining_parent_steps) > 0:
            effective_steps = min(effective_steps, int(budget.remaining_parent_steps))
        if effective_steps < 1:
            raise ValueError("delegation step budget is exhausted")
        max_tokens = _minimum_optional(request.max_tokens, budget.max_tokens)
        max_cost = _minimum_optional(request.max_cost_usd, budget.max_cost_usd)
        reasoning_effort = normalize_reasoning_effort(
            request.reasoning_effort or budget.reasoning_effort
        )
        requested_model_route_id = str(
            request.model_route_id or budget.model_route_id or ""
        ).strip()

        child_objective = request.objective.strip()
        if request.context.strip():
            child_objective += "\n\nDelegation context:\n" + request.context.strip()
        inherited_scope_metadata = {
            key: parent_task.metadata[key]
            for key in (
                "project_id",
                "work_session_id",
                "work_session_version",
                "config_snapshot_id",
                "scope_snapshot_id",
                "policy_sha256",
                "project_resource_policy",
                "project_allowed_pack_ids",
                "project_allowed_skill_ids",
                "project_allowed_mcp_connector_ids",
                "project_allowed_knowledge_collection_ids",
                "capability_packs_explicit",
                "source_kind",
                "environment",
                "environment_profile",
                "control_plane_conversation_id",
                "conversation_id",
                "sustained_operation_id",
                "operation_id",
                "cross_run_memory",
                "context_compaction",
                "context_compaction_entries",
                "context_compaction_retain_entries",
            )
            if key in parent_task.metadata
        }
        child_bindings, child_role_binding = _child_model_bindings(
            parent_task.metadata.get("model_bindings"),
            role=resolution.profile.role,
            requested_model_route_id=requested_model_route_id,
            allowed_bindings=parent_task.metadata.get(
                "allowed_model_bindings"
            ),
        )
        if child_bindings is not None:
            inherited_scope_metadata["model_bindings"] = child_bindings
        parent_allowed_bindings = parent_task.metadata.get(
            "allowed_model_bindings"
        )
        if isinstance(parent_allowed_bindings, Mapping):
            selected_route_id = str(
                (child_role_binding or {}).get("route_id") or ""
            )
            if requested_model_route_id:
                inherited_scope_metadata["allowed_model_bindings"] = {
                    selected_route_id: parent_allowed_bindings[selected_route_id]
                }
            else:
                inherited_scope_metadata["allowed_model_bindings"] = dict(
                    parent_allowed_bindings
                )
        parent_available_models = parent_task.metadata.get(
            "available_model_routes"
        )
        if isinstance(parent_available_models, (list, tuple)):
            selected_route_id = str(
                (child_role_binding or {}).get("route_id") or ""
            )
            if requested_model_route_id:
                inherited_scope_metadata["available_model_routes"] = [
                    dict(item)
                    for item in parent_available_models
                    if isinstance(item, Mapping)
                    and str(item.get("route_id") or "") == selected_route_id
                ]
            else:
                inherited_scope_metadata["available_model_routes"] = [
                    dict(item)
                    for item in parent_available_models
                    if isinstance(item, Mapping)
                ]
        if child_role_binding is not None:
            max_context_tokens = _optional_positive_int(
                child_role_binding,
                "max_context_tokens",
            )
            provider_window_tokens = _optional_positive_int(
                child_role_binding,
                "context_window_tokens",
            )
            effective_window = (
                min(max_context_tokens, provider_window_tokens)
                if max_context_tokens and provider_window_tokens
                else max_context_tokens or provider_window_tokens
            )
            if max_context_tokens:
                inherited_scope_metadata["max_context_tokens"] = max_context_tokens
            if effective_window:
                inherited_scope_metadata["context_window_tokens"] = effective_window
        inherited_scope_metadata["session_scope_id"] = str(
            parent_task.metadata.get("session_scope_id") or parent_task.task_id
        )[:240]
        child_task = TaskSpec(
            task_id=f"{parent_task.task_id}-delegate-{depth}",
            objective=child_objective,
            response_language=parent_task.response_language,
            task_type=resolution.task_type,
            target=parent_task.target,
            target_lifecycle=parent_task.target_lifecycle,
            resource_scope_targets=parent_task.resource_scope_targets,
            capability_ids=parent_task.capability_ids,
            capability_packs=parent_task.capability_packs,
            agent_profile=resolution.profile,
            live_context_policy=parent_task.live_context_policy,
            agent_instance_id=child_instance_id,
            parent_agent_instance_id=parent_instance,
            skills=resolution.skills,
            adapter_id=parent_task.adapter_id,
            environment_id=parent_task.environment_id,
            allowed_actions=_child_allowed_actions(
                delegation_enabled=resolution.profile.delegation_policy.enabled
            ),
            delegation_depth=depth,
            metadata={
                **inherited_scope_metadata,
                "parent_task_id": parent_task.task_id,
                "delegation_step": int(step),
                "max_steps": int(effective_steps),
                "reasoning_effort": reasoning_effort,
            },
        )
        effective_budget = DelegationBudget(
            max_steps=effective_steps,
            remaining_parent_steps=max(0, int(budget.remaining_parent_steps)),
            reasoning_effort=reasoning_effort,
            model_route_id=str(
                (child_role_binding or {}).get("route_id") or ""
            ),
            max_tokens=int(max_tokens) if max_tokens is not None else None,
            max_cost_usd=float(max_cost) if max_cost is not None else None,
        )
        spec = AgentInstanceSpec(
            agent_instance_id=child_instance_id,
            run_id=run_id,
            parent_agent_instance_id=parent_instance,
            depth=depth,
            preset_id=resolution.profile.preset_id or preset_id,
            role=resolution.profile.role,
            target_context=resolution.profile.target_context or TargetContext.LAB,
            continuity_mode=(
                resolution.profile.continuity_mode or ContinuityMode.SINGLE_RUN
            ),
            effective_profile_hash=resolution.profile.profile_hash,
            registry_version=resolution.registry_hash,
            objective=request.objective.strip(),
            task_type=resolution.task_type,
            max_steps=effective_steps,
            reasoning_effort=reasoning_effort,
            model_route_id=str(
                (child_role_binding or {}).get("route_id") or ""
            ),
            max_tokens=effective_budget.max_tokens,
            max_cost_usd=effective_budget.max_cost_usd,
            model_identity=str(
                (child_role_binding or {}).get("model") or ""
            ),
            provider_identity=str(
                (child_role_binding or {}).get("provider") or ""
            ),
            metadata={
                "delegation_step": int(step),
                "parent_task_id": parent_task.task_id,
            },
        )
        return ResolvedChildAgentInstance(
            spec=spec,
            task=child_task,
            budget=effective_budget,
        )
