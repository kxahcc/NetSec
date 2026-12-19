"""Project resource policy defaults, validation and run-time narrowing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from .runtime_v3_product_models import (
    ProjectResourcePolicy,
    ResourceSelection,
    ResourceSelectionMode,
)


@dataclass(frozen=True)
class ResourceInventory:
    capability_packs: tuple[str, ...] = field(default_factory=tuple)
    environment_profiles: tuple[str, ...] = field(default_factory=tuple)
    skills: tuple[str, ...] = field(default_factory=tuple)
    mcp_connectors: tuple[str, ...] = field(default_factory=tuple)
    knowledge_collections: tuple[str, ...] = field(default_factory=tuple)
    default_capability_packs: tuple[str, ...] = field(default_factory=tuple)
    default_environment_profile: str = ""

    @classmethod
    def from_catalog(
        cls,
        catalog: Any,
        *,
        skills: tuple[str, ...] = (),
        mcp_connectors: tuple[str, ...] = (),
        knowledge_collections: tuple[str, ...] = (),
    ) -> "ResourceInventory":
        packs = _catalog_ids(catalog, "capability_packs", "pack_id")
        environments = _catalog_ids(catalog, "environments", "profile_id")
        defaults = tuple(
            str(item) for item in getattr(catalog, "default_capability_packs", ()) if str(item)
        )
        default_environment = str(
            getattr(catalog, "default_environment_profile", "") or ""
        )
        return cls(
            capability_packs=packs,
            environment_profiles=environments,
            skills=tuple(sorted(set(str(item) for item in skills if str(item)))),
            mcp_connectors=tuple(
                sorted(set(str(item) for item in mcp_connectors if str(item)))
            ),
            knowledge_collections=tuple(
                sorted(set(str(item) for item in knowledge_collections if str(item)))
            ),
            default_capability_packs=defaults,
            default_environment_profile=default_environment,
        )

    def ids_for(self, category: str) -> tuple[str, ...]:
        return {
            "capability_packs": self.capability_packs,
            "environment_profiles": self.environment_profiles,
            "skills": self.skills,
            "mcp_connectors": self.mcp_connectors,
            "knowledge_collections": self.knowledge_collections,
        }.get(category, ())


def _catalog_ids(catalog: Any, attribute: str, key: str) -> tuple[str, ...]:
    values = getattr(catalog, attribute, ()) or ()
    ids: list[str] = []
    for item in values:
        if isinstance(item, Mapping):
            value = item.get(key)
        else:
            value = getattr(item, key, "")
        text = str(value or "").strip()
        if text:
            ids.append(text)
    return tuple(sorted(set(ids)))


def _allowlist(ids: tuple[str, ...]) -> ResourceSelection:
    unique = tuple(sorted(set(ids)))
    if not unique:
        return ResourceSelection(mode=ResourceSelectionMode.NONE)
    return ResourceSelection(mode=ResourceSelectionMode.ALLOWLIST, ids=unique)


def default_project_resource_policy(
    inventory: ResourceInventory,
) -> ProjectResourcePolicy:
    """Create a safe baseline policy from globally installed resources.

    Core capability packs and environment profiles are snapshotted at project
    creation. External resources remain disabled until explicitly enabled.
    """

    core_packs = tuple(
        item
        for item in inventory.default_capability_packs
        if item in set(inventory.capability_packs)
    )
    return ProjectResourcePolicy(
        capability_packs=_allowlist(core_packs),
        environment_profiles=_allowlist(inventory.environment_profiles),
        skills=ResourceSelection(mode=ResourceSelectionMode.NONE),
        mcp_connectors=ResourceSelection(mode=ResourceSelectionMode.NONE),
        knowledge_collections=ResourceSelection(mode=ResourceSelectionMode.NONE),
    )


_EXTERNAL_CATEGORIES = frozenset(
    {"skills", "mcp_connectors", "knowledge_collections"}
)


def validate_project_resource_policy(
    policy: ProjectResourcePolicy,
    inventory: ResourceInventory,
) -> None:
    for category in (
        "capability_packs",
        "environment_profiles",
        "skills",
        "mcp_connectors",
        "knowledge_collections",
    ):
        selection = getattr(policy, category)
        if (
            selection.mode is ResourceSelectionMode.ALL_INSTALLED
            and category in _EXTERNAL_CATEGORIES
        ):
            raise ValueError(
                f"{category} cannot use all_installed; explicit project enablement is required"
            )
        if selection.mode is not ResourceSelectionMode.ALLOWLIST:
            continue
        unknown = tuple(
            item for item in selection.ids if item not in set(inventory.ids_for(category))
        )
        if unknown:
            raise ValueError(
                f"{category} references resources not installed or approved globally: "
                + ", ".join(unknown)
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


def resolve_run_resources(
    policy: ProjectResourcePolicy,
    inventory: ResourceInventory,
    *,
    requested_capability_packs: tuple[str, ...] = (),
    requested_environment_profile: str = "",
    direct_environment_id: str = "",
) -> ResolvedRunResources:
    """Resolve one Run selection strictly inside project policy and global inventory."""

    validate_project_resource_policy(policy, inventory)
    allowed_packs = _selected_set(policy.capability_packs, inventory.capability_packs)
    requested_packs = tuple(dict.fromkeys(str(item).strip() for item in requested_capability_packs if str(item).strip()))
    if requested_packs:
        outside = tuple(item for item in requested_packs if item not in allowed_packs)
        if outside:
            raise ValueError(
                "requested capability packs are not enabled by the project policy: "
                + ", ".join(outside)
            )
        selected_packs = requested_packs
    else:
        defaults = tuple(
            item
            for item in inventory.default_capability_packs
            if item in allowed_packs
        )
        selected_packs = defaults

    allowed_environments = _selected_set(
        policy.environment_profiles, inventory.environment_profiles
    )
    if not allowed_environments:
        raise ValueError("project resource policy enables no execution environment")
    requested_environment = str(requested_environment_profile or "").strip()
    if requested_environment:
        if requested_environment not in allowed_environments:
            raise ValueError(
                "requested environment profile is not enabled by the project policy: "
                + requested_environment
            )
        selected_environment = requested_environment
    elif direct_environment_id:
        if direct_environment_id not in allowed_environments:
            raise ValueError(
                "direct execution environment is not enabled by the project policy"
            )
        selected_environment = direct_environment_id
    elif inventory.default_environment_profile in allowed_environments:
        selected_environment = inventory.default_environment_profile
    else:
        selected_environment = sorted(allowed_environments)[0]

    return ResolvedRunResources(
        capability_packs=tuple(selected_packs),
        environment_profile=selected_environment,
    )
