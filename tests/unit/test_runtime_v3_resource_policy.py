from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectResourcePolicy,
    ResourceSelection,
    ResourceSelectionMode,
)
from netsec_control_plane.runtime_v3_resource_policy import (  # noqa: E402
    ResourceInventory,
    default_project_resource_policy,
    resolve_run_resources,
    validate_project_resource_policy,
)


def _inventory() -> ResourceInventory:
    return ResourceInventory(
        capability_packs=("crypto", "web-api", "recon"),
        environment_profiles=("kali-full", "competition-sandbox"),
        skills=("skill-a", "skill-b"),
        mcp_connectors=("mcp-a",),
        knowledge_collections=("kb-a",),
        default_capability_packs=("web-api", "recon"),
        default_environment_profile="kali-full",
    )


def _policy(
    *,
    packs: tuple[str, ...] = ("web-api",),
    environments: tuple[str, ...] = ("kali-full",),
    skills: tuple[str, ...] = (),
    mcp: tuple[str, ...] = (),
    knowledge: tuple[str, ...] = (),
) -> ProjectResourcePolicy:
    def select(ids: tuple[str, ...]) -> ResourceSelection:
        return (
            ResourceSelection(mode=ResourceSelectionMode.ALLOWLIST, ids=ids)
            if ids
            else ResourceSelection(mode=ResourceSelectionMode.NONE)
        )

    return ProjectResourcePolicy(
        capability_packs=select(packs),
        environment_profiles=select(environments),
        skills=select(skills),
        mcp_connectors=select(mcp),
        knowledge_collections=select(knowledge),
    )


def test_default_policy_enables_core_capabilities_and_requires_external_opt_in() -> None:
    policy = default_project_resource_policy(_inventory())
    validate_project_resource_policy(policy, _inventory())
    assert policy.capability_packs.mode is ResourceSelectionMode.ALLOWLIST
    assert policy.capability_packs.ids == ("recon", "web-api")
    assert policy.environment_profiles.ids == ("competition-sandbox", "kali-full")
    assert policy.skills.mode is ResourceSelectionMode.NONE
    assert policy.mcp_connectors.mode is ResourceSelectionMode.NONE
    assert policy.knowledge_collections.mode is ResourceSelectionMode.NONE


def test_policy_cannot_reference_global_unknown_resources() -> None:
    with pytest.raises(ValueError, match="not installed"):
        validate_project_resource_policy(_policy(packs=("does-not-exist",)), _inventory())
    with pytest.raises(ValueError, match="explicit project enablement"):
        validate_project_resource_policy(
            ProjectResourcePolicy(
                capability_packs=ResourceSelection(
                    mode=ResourceSelectionMode.ALL_INSTALLED
                ),
                environment_profiles=ResourceSelection(
                    mode=ResourceSelectionMode.ALLOWLIST, ids=("kali-full",)
                ),
                skills=ResourceSelection(
                    mode=ResourceSelectionMode.ALL_INSTALLED
                ),
                mcp_connectors=ResourceSelection(mode=ResourceSelectionMode.NONE),
                knowledge_collections=ResourceSelection(
                    mode=ResourceSelectionMode.NONE
                ),
            ),
            _inventory(),
        )


def test_run_selection_is_strictly_narrowed_inside_project_policy() -> None:
    policy = _policy(packs=("web-api",), environments=("kali-full",))
    resolved = resolve_run_resources(policy, _inventory())
    assert resolved.capability_packs == ("web-api",)
    assert resolved.environment_profile == "kali-full"

    with pytest.raises(ValueError, match="not enabled by the project policy"):
        resolve_run_resources(
            policy,
            _inventory(),
            requested_capability_packs=("crypto",),
        )
    with pytest.raises(ValueError, match="not enabled by the project policy"):
        resolve_run_resources(
            policy,
            _inventory(),
            requested_environment_profile="competition-sandbox",
        )


def test_policy_all_installed_core_selection_uses_only_global_catalog() -> None:
    policy = ProjectResourcePolicy(
        capability_packs=ResourceSelection(mode=ResourceSelectionMode.ALL_INSTALLED),
        environment_profiles=ResourceSelection(
            mode=ResourceSelectionMode.ALLOWLIST, ids=("kali-full",)
        ),
        skills=ResourceSelection(mode=ResourceSelectionMode.NONE),
        mcp_connectors=ResourceSelection(mode=ResourceSelectionMode.NONE),
        knowledge_collections=ResourceSelection(mode=ResourceSelectionMode.NONE),
    )
    resolved = resolve_run_resources(
        policy,
        _inventory(),
        requested_capability_packs=("crypto", "web-api"),
    )
    assert resolved.capability_packs == ("crypto", "web-api")
    with pytest.raises(ValueError, match="not enabled by the project policy"):
        resolve_run_resources(
            policy,
            _inventory(),
            requested_capability_packs=("not-installed",),
        )
