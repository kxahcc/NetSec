"""Narrow project policy and global inventory into one frozen Run selection."""

from __future__ import annotations

from dataclasses import dataclass

from .runtime_v3_product_models import (
    ProjectResourcePolicy,
    ResourceSelection,
    ResourceSelectionMode,
)
from .runtime_v3_resource_inventory import (
    PROJECT_CONTEXT_DEFAULT_CAPABILITY_PACKS,
    ResourceInventory,
    validate_project_resource_policy,
)


def _selected_set(
    selection: ResourceSelection,
    global_ids: tuple[str, ...],
) -> frozenset[str]:
    if selection.mode is ResourceSelectionMode.NONE:
        return frozenset()
    if selection.mode is ResourceSelectionMode.ALL_INSTALLED:
        return frozenset(global_ids)
    return frozenset(selection.ids) & frozenset(global_ids)


@dataclass(frozen=True)
class ResolvedRunResources:
    capability_packs: tuple[str, ...]
    environment_profile: str
    allowed_capability_packs: tuple[str, ...] = ()
    allowed_skill_ids: tuple[str, ...] = ()
    allowed_mcp_connector_ids: tuple[str, ...] = ()
    allowed_knowledge_collection_ids: tuple[str, ...] = ()


def resolve_run_resources(
    policy: ProjectResourcePolicy,
    inventory: ResourceInventory,
    *,
    requested_capability_packs: tuple[str, ...] = (),
    requested_environment_profile: str = "",
    direct_environment_id: str = "",
    project_default_environment_profile: str = "",
) -> ResolvedRunResources:
    """Resolve one Run selection strictly inside project policy and global inventory."""

    validate_project_resource_policy(policy, inventory)
    allowed_environments = _selected_set(
        policy.environment_profiles,
        inventory.environment_profiles,
    )
    if not allowed_environments:
        raise ValueError("project resource policy enables no execution environment")
    requested_environment = str(requested_environment_profile or "").strip()
    if requested_environment:
        if requested_environment not in allowed_environments:
            raise ValueError(
                "requested environment profile is not enabled by the project "
                "policy: "
                + requested_environment
            )
        selected_environment = requested_environment
    elif direct_environment_id:
        if direct_environment_id not in allowed_environments:
            raise ValueError(
                "direct execution environment is not enabled by the project policy"
            )
        selected_environment = direct_environment_id
    elif (
        project_default_environment_profile
    ):
        if project_default_environment_profile not in allowed_environments:
            raise ValueError(
                "project default environment profile is not enabled by the "
                "project policy: "
                + project_default_environment_profile
            )
        selected_environment = project_default_environment_profile
    elif inventory.default_environment_profile in allowed_environments:
        selected_environment = inventory.default_environment_profile
    else:
        selected_environment = sorted(allowed_environments)[0]

    policy_allowed_packs = _selected_set(
        policy.capability_packs,
        inventory.capability_packs,
    )
    environment_allowed = inventory.allowed_packs_for_environment(
        selected_environment
    )
    if environment_allowed is not None:
        effective_allowed_packs = policy_allowed_packs & frozenset(
            environment_allowed
        )
    else:
        effective_allowed_packs = policy_allowed_packs

    requested_packs = tuple(
        dict.fromkeys(
            str(item).strip()
            for item in requested_capability_packs
            if str(item).strip()
        )
    )
    if requested_packs:
        outside_policy = tuple(
            item
            for item in requested_packs
            if item not in policy_allowed_packs
        )
        if outside_policy:
            raise ValueError(
                "requested capability packs are not enabled by the project "
                "policy: "
                + ", ".join(outside_policy)
            )
        outside_environment = tuple(
            item
            for item in requested_packs
            if item not in effective_allowed_packs
        )
        if outside_environment:
            raise ValueError(
                "requested capability packs are not allowed by the execution "
                "environment: "
                + ", ".join(outside_environment)
            )
        selected_packs = tuple(
            dict.fromkeys(
                (
                    *requested_packs,
                    *(
                        item
                        for item in PROJECT_CONTEXT_DEFAULT_CAPABILITY_PACKS
                        if item in effective_allowed_packs
                    ),
                )
            )
        )
    else:
        selected_packs = tuple(
            dict.fromkeys(
                item
                for item in (
                    *inventory.default_capability_packs,
                    *PROJECT_CONTEXT_DEFAULT_CAPABILITY_PACKS,
                )
                if item in effective_allowed_packs
            )
        )

    return ResolvedRunResources(
        capability_packs=tuple(selected_packs),
        environment_profile=selected_environment,
        allowed_capability_packs=tuple(sorted(effective_allowed_packs)),
        allowed_skill_ids=tuple(
            sorted(_selected_set(policy.skills, inventory.skills))
        ),
        allowed_mcp_connector_ids=tuple(
            sorted(
                _selected_set(
                    policy.mcp_connectors,
                    inventory.mcp_connectors,
                )
            )
        ),
        allowed_knowledge_collection_ids=tuple(
            sorted(
                _selected_set(
                    policy.knowledge_collections,
                    inventory.knowledge_collections,
                )
            )
        ),
    )
