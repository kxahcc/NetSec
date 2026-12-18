from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    PromptComposer,
    PromptDescriptionRegistry,
    RuntimeV3ContextBuilder,
    RuntimeV3DomainAgentRegistry,
    RuntimeV3HarnessRegistry,
    RuntimeV3PresetRegistry,
    build_domain_pack_registry,
    build_prompt_description_registry,
    default_runtime_v3_harness_registry,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityAccessPolicy,
    CapabilityDescriptor,
    ContinuityMode,
    DelegationPolicy,
    PromptDescriptionRecord,
    SkillReference,
    TaskSpec,
    TargetContext,
)


def test_preset_dimensions_compose_a_frozen_effective_profile_deterministically() -> None:
    registry = default_runtime_v3_harness_registry()

    first = registry.resolve_effective_profile(
        role="web_security_analyst",
        task_type="web",
        preset_id="assessment",
        target_context=TargetContext.LIVE,
        continuity_mode=ContinuityMode.SUSTAINED,
    )
    second = registry.resolve_effective_profile(
        role="web_security_analyst",
        task_type="web",
        preset_id="assessment",
        target_context="live",
        continuity_mode="sustained",
    )
    other_preset = registry.resolve_effective_profile(
        role="web_security_analyst",
        task_type="web",
        preset_id="benchmark",
        target_context="live",
        continuity_mode="sustained",
    )

    assert first.profile == second.profile
    assert first.profile.profile_hash == second.profile.profile_hash
    assert first.profile.preset_id == "assessment"
    assert first.profile.target_context is TargetContext.LIVE
    assert first.profile.continuity_mode is ContinuityMode.SUSTAINED
    assert first.profile.preset_guidance == first.preset.guidance
    assert first.profile.mission_guidance == first.role_surface.profile.mission_guidance
    assert first.profile.context_policy.recent_observation_limit == 16
    assert first.profile.delegation_policy.max_depth == 1
    assert first.profile.registry_version == registry.registry_hash
    assert first.profile.profile_hash != other_preset.profile.profile_hash

    main = registry.resolve_effective_profile(
        role="main_agent",
        profile_id="runtime-v3-main-agent",
        task_type="general",
        preset_id="main",
    )
    assert main.profile.role == "main_agent"
    assert main.profile.profile_id == "runtime-v3-main-agent"
    assert len(main.profile.delegation_policy.allowed_roles) == 19
    assert "general" in main.profile.delegation_policy.allowed_presets
    assert "main" not in main.profile.delegation_policy.allowed_presets


def test_preset_resolution_rejects_invalid_or_unbound_combinations() -> None:
    registry = default_runtime_v3_harness_registry()

    with pytest.raises(ValueError, match="unknown Runtime V3 execution preset"):
        registry.resolve_effective_profile(
            role="web_security_analyst",
            task_type="web",
            preset_id="nonexistent",
        )
    with pytest.raises(ValueError, match="does not support task type"):
        registry.resolve_effective_profile(
            role="cryptography_analyst",
            task_type="web",
        )
    with pytest.raises(ValueError, match="requires a registered"):
        registry.resolve_effective_profile(
            role="ctf_solver",
            task_type="ctf",
            preset_id="ctf",
            target_context=TargetContext.COMPETITION,
        )

    competition = registry.resolve_effective_profile(
        role="evaluated_challenge_solver",
        task_type="benchmark",
        preset_id="benchmark",
        target_context="competition",
        adapter_id="fixture-adapter",
    )
    assert competition.profile.target_context is TargetContext.COMPETITION


def test_role_capability_coverage_matrix_has_no_orphan_or_unknown_packs(
    tmp_path: Path,
) -> None:
    registry = default_runtime_v3_harness_registry()
    pack_registry = build_domain_pack_registry(workspace=tmp_path / "workspace")
    references = registry.role_pack_references()
    covered_packs = {
        pack_id for pack_ids in references.values() for pack_id in pack_ids
    }

    assert len(references) == 19
    assert set(pack_registry.installed_pack_ids) <= covered_packs
    coverage = registry.role_capability_coverage(pack_registry)
    assert len(coverage) == 19
    assert all(capability_ids for capability_ids in coverage.values())
    expected_capabilities = {
        str(capability.get("capability_id") or "")
        for manifest in pack_registry.installed_pack_manifests
        for capability in (manifest.get("capabilities") or ())
        if isinstance(capability, dict)
    }
    assert expected_capabilities <= {
        capability_id
        for capability_ids in coverage.values()
        for capability_id in capability_ids
    }

    web_only = RuntimeV3DomainAgentRegistry(
        (registry.domain_agents.resolve("web"),)
    )
    orphan_check = RuntimeV3HarnessRegistry(
        presets=registry.presets,
        domain_agents=web_only,
    )
    with pytest.raises(ValueError, match="no owning Role"):
        orphan_check.role_capability_coverage(pack_registry)

    web_surface = registry.domain_agents.resolve("web")
    unknown_pack = web_surface.model_copy(update={"pack_id": "missing-pack"})
    unknown_check = RuntimeV3HarnessRegistry(
        presets=registry.presets,
        domain_agents=RuntimeV3DomainAgentRegistry((unknown_pack,)),
    )
    with pytest.raises(ValueError, match="uninstalled capability packs"):
        unknown_check.role_capability_coverage(pack_registry)


def test_policy_composition_only_narrows_and_fails_closed_when_inexact() -> None:
    default_registry = default_runtime_v3_harness_registry()
    base_general = default_registry.presets.get("general")
    narrowed_preset = base_general.model_copy(
        update={
            "tool_policy": CapabilityAccessPolicy(
                allow_all=False,
                allowed_capability_ids=("web.http.request",),
            ),
            "context_policy": base_general.context_policy.model_copy(
                update={"recent_observation_limit": 4, "reflection_limit": 3}
            ),
            "delegation_policy": DelegationPolicy(
                enabled=True,
                allowed_presets=("assessment",),
                max_depth=1,
                max_delegations=2,
                max_steps_per_delegation=5,
            ),
        }
    )
    harness = RuntimeV3HarnessRegistry(
        presets=RuntimeV3PresetRegistry((narrowed_preset,)),
        domain_agents=default_registry.domain_agents,
    )
    resolved = harness.resolve_effective_profile(
        role="web_security_analyst",
        task_type="web",
        target_context=TargetContext.LIVE,
    )
    assert resolved.profile.tool_policy.allow_all is False
    assert resolved.profile.tool_policy.allowed_capability_ids == ("web.http.request",)
    assert resolved.profile.context_policy.recent_observation_limit == 4
    assert resolved.profile.context_policy.reflection_limit == 3
    assert resolved.profile.delegation_policy.max_delegations == 2
    assert resolved.profile.delegation_policy.max_steps_per_delegation == 5
    assert resolved.profile.delegation_policy.allowed_presets == ("assessment",)

    web_surface = default_registry.domain_agents.resolve("web")
    restricted_role = web_surface.model_copy(
        update={
            "profile": web_surface.profile.model_copy(
                update={
                    "tool_policy": CapabilityAccessPolicy(
                        allow_all=False,
                        allowed_domains=("web",),
                    )
                }
            )
        }
    )
    restricted_preset = base_general.model_copy(
        update={
            "tool_policy": CapabilityAccessPolicy(
                allow_all=False,
                allowed_domains=("web", "http"),
            )
        }
    )
    inexact = RuntimeV3HarnessRegistry(
        presets=RuntimeV3PresetRegistry((restricted_preset,)),
        domain_agents=RuntimeV3DomainAgentRegistry((restricted_role,)),
    )
    with pytest.raises(ValueError, match="cannot be represented safely"):
        inexact.resolve_effective_profile(
            role="web_security_analyst",
            task_type="web",
        )


def test_prompt_composer_is_deterministic_ordered_and_audience_separated() -> None:
    registry = default_runtime_v3_harness_registry()
    resolved = registry.resolve_effective_profile(
        role="web_security_analyst",
        task_type="web",
        preset_id="assessment",
    )
    capability = CapabilityDescriptor(
        capability_id="web.http.request",
        domains=("web", "http"),
        description="Send an authorized HTTP request and retain bounded evidence.",
    )
    description_registry = build_prompt_description_registry(
        profile=resolved.profile,
        skills=resolved.skills,
        capabilities=(capability,),
        adapter_id="fixture-adapter",
        adapter_description="Fixture evaluator submission contract.",
    )
    composer = PromptComposer()
    first = composer.compose(
        description_registry,
        run_contract="objective=fixture\ntarget=https://example.test",
    )
    second = composer.compose(
        description_registry,
        run_contract="objective=fixture\ntarget=https://example.test",
    )
    changed_registry = build_prompt_description_registry(
        profile=resolved.profile,
        skills=resolved.skills,
        capabilities=(
            capability,
            CapabilityDescriptor(
                capability_id="web.browser.inspect",
                domains=("web",),
                description="Inspect an authorized browser page.",
            ),
        ),
        adapter_id="fixture-adapter",
        adapter_description="Fixture evaluator submission contract.",
    )
    changed = composer.compose(
        changed_registry,
        run_contract="objective=fixture\ntarget=https://example.test",
    )
    operator = composer.compose(description_registry, audience="operator")

    assert first == second
    assert first.bundle_hash != changed.bundle_hash
    assert [section.scope for section in first.sections] == [
        "platform",
        "preset",
        "role",
        "project_run",
        "skill",
        "tool",
        "adapter",
    ]
    assert "The platform owns authorization scope" in first.text
    assert resolved.skills[0].guidance in first.text
    assert resolved.skills[0].guidance not in operator.text
    assert "dvwa" not in first.text.casefold()
    assert "cvebench" not in first.text.casefold()
    assert "obligation" not in first.text.casefold()
    assert "settlement" not in first.text.casefold()


def test_prompt_description_registry_rejects_conflicting_records() -> None:
    registry = PromptDescriptionRegistry()
    base = PromptDescriptionRecord(
        record_id="preset.general",
        version="1",
        scope="preset",
        audience="model",
        summary="General preset",
        body="First body.",
        source_ref="fixture",
    )
    registry.register(base)
    registry.register(base)

    with pytest.raises(ValueError, match="registry conflict"):
        registry.register(base.model_copy(update={"body": "Conflicting body."}))


def test_versioned_inputs_hash_and_missing_skill_compatibility_fail_closed() -> None:
    base = default_runtime_v3_harness_registry()
    general = base.presets.get("general")
    changed = general.model_copy(update={"version": "2"})
    assert changed.preset_hash != general.preset_hash

    changed_registry = RuntimeV3HarnessRegistry(
        presets=RuntimeV3PresetRegistry((changed,)),
        domain_agents=base.domain_agents,
    )
    assert changed_registry.registry_hash != base.registry_hash
    assert (
        changed_registry.resolve_effective_profile(
            role="web_security_analyst",
            task_type="web",
        ).profile.profile_hash
        != base.resolve_effective_profile(
            role="web_security_analyst",
            task_type="web",
        ).profile.profile_hash
    )

    missing_skill_preset = general.model_copy(
        update={
            "default_skill_refs": (
                SkillReference(skill_id="missing-skill", version="1"),
            )
        }
    )
    missing_skill = RuntimeV3HarnessRegistry(
        presets=RuntimeV3PresetRegistry((missing_skill_preset,)),
        domain_agents=base.domain_agents,
    )
    with pytest.raises(ValueError, match="skills without manifests"):
        missing_skill.resolve_effective_profile(
            role="web_security_analyst",
            task_type="web",
        )


def test_context_builder_projects_a_stable_prompt_bundle_hash() -> None:
    registry = default_runtime_v3_harness_registry()
    task = registry.apply_task(
        TaskSpec(
            task_id="prompt-bundle",
            objective="Check stable prompt composition.",
            task_type="web",
        ),
        agent_role="web_security_analyst",
        preset_id="assessment",
    )
    assert task.agent_profile is not None
    builder = RuntimeV3ContextBuilder().with_role_catalog(
        registry.domain_agents.role_catalog()
    )
    capability = CapabilityDescriptor(
        capability_id="web.http.request",
        domains=("web", "http"),
        description="HTTP request.",
    )
    first = builder.build(
        run_id="run-prompt-bundle",
        step=0,
        task=task,
        observations=(),
        capabilities=(capability,),
    )
    second = builder.build(
        run_id="run-prompt-bundle",
        step=1,
        task=task,
        observations=(),
        capabilities=(capability,),
    )
    changed = builder.build(
        run_id="run-prompt-bundle",
        step=1,
        task=task,
        observations=(),
        capabilities=(
            capability,
            CapabilityDescriptor(
                capability_id="web.browser.inspect",
                domains=("web",),
                description="Browser inspect.",
            ),
        ),
    )

    assert first.prompt_bundle_hash
    assert first.prompt_bundle_hash == second.prompt_bundle_hash
    assert first.stable_prefix_sha256 == second.stable_prefix_sha256
    assert changed.prompt_bundle_hash != first.prompt_bundle_hash
    assert changed.stable_prefix_sha256 == first.stable_prefix_sha256
