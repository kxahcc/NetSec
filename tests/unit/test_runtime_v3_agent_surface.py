from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.runtime_v3 import AgentKernel, RuntimeV3ContextBuilder
from netsec_control_plane.runtime_v3_model_runtime import OpenAICompatibleModelCall
from netsec_runtime_v3_contracts import (
    ActionKind,
    AgentAction,
    AgentProfileSpec,
    CapabilityAccessPolicy,
    CapabilityDescriptor,
    CapabilityProviderKind,
    CapabilityPreflightItem,
    ContextProfilePolicy,
    DelegationPolicy,
    MemoryProfilePolicy,
    ModelVisibleContext,
    OutcomeContract,
    OutcomeKind,
    SkillManifest,
    SkillReference,
    TaskAdapterSpec,
    TaskSpec,
)


def _skill(
    *, version: str = "1", guidance: str = "Use generic web reasoning."
) -> SkillManifest:
    return SkillManifest(
        skill_id="web-reasoning",
        version=version,
        title="Web reasoning",
        summary="Reason about web targets from observed facts.",
        domains=("web",),
        triggers=("web target", "http behavior"),
        guidance=guidance,
    )


def _profile(*, skill: SkillManifest, allow_web: bool = True) -> AgentProfileSpec:
    return AgentProfileSpec(
        profile_id="web-analyst",
        version="1",
        role="web_security_analyst",
        domains=("web",),
        mission_guidance="Observe first, form hypotheses, test them, and report evidence.",
        skill_refs=(SkillReference(skill_id=skill.skill_id, version=skill.version),),
        tool_policy=CapabilityAccessPolicy(
            allow_all=False,
            discovery_enabled=True,
            allowed_domains=("web",) if allow_web else ("crypto",),
        ),
        context_policy=ContextProfilePolicy(
            recent_observation_limit=2,
            evidence_pointer_limit=1,
            max_skill_guidance_chars=40,
        ),
        memory_policy=MemoryProfilePolicy(mode="read", max_records=1),
        delegation_policy=DelegationPolicy(
            enabled=True,
            allowed_roles=("web_security_analyst",),
            max_depth=1,
        ),
    )


def test_profile_and_skill_manifest_are_versioned_and_hash_bound() -> None:
    skill = _skill()
    profile = _profile(skill=skill)
    changed_skill = _skill(version="2", guidance="Changed guidance.")
    changed_profile = profile.model_copy(update={"version": "2"})

    assert skill.manifest_hash == _skill().manifest_hash
    assert skill.manifest_hash != changed_skill.manifest_hash
    assert profile.profile_hash == _profile(skill=skill).profile_hash
    assert profile.profile_hash != changed_profile.profile_hash
    assert AgentProfileSpec.model_validate_json(profile.model_dump_json()) == profile
    assert SkillManifest.model_validate_json(skill.model_dump_json()) == skill


def test_agent_surface_rejects_missing_skills_and_fixed_workflows() -> None:
    skill = _skill()
    profile = _profile(skill=skill)

    with pytest.raises(ValueError, match="unavailable skills"):
        TaskSpec(
            task_id="missing-skill",
            objective="Inspect.",
            agent_profile=profile,
            skills=(),
        )
    with pytest.raises(ValueError, match="fixed workflow"):
        AgentProfileSpec(
            profile_id="workflow-profile",
            role="web_security_analyst",
            metadata={"workflow": ["run nmap", "run ffuf"]},
        )
    with pytest.raises(ValueError, match="fixed workflow"):
        SkillManifest(
            skill_id="workflow-skill",
            summary="Bad fixed workflow.",
            metadata={"nested": {"tool_sequence": ["curl", "sqlmap"]}},
        )


def test_context_projects_selected_role_skill_and_profile_limits() -> None:
    skill = _skill(guidance="x" * 80)
    profile = _profile(skill=skill)
    context = RuntimeV3ContextBuilder().build(
        run_id="run-profile",
        step=0,
        task=TaskSpec(
            task_id="task-profile",
            objective="Inspect the web target.",
            task_type="web",
            agent_profile=profile,
            skills=(skill,),
        ),
        observations=(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="web.http",
                domains=("web",),
                description="HTTP",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            ),
            CapabilityDescriptor(
                capability_id="crypto.transform",
                domains=("crypto",),
                description="Crypto",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            ),
            CapabilityDescriptor(
                capability_id="capability.search",
                domains=("core",),
                description="Search capabilities",
                provider_chain=(CapabilityProviderKind.INTERNAL_SERVICE,),
            ),
        ),
        capability_preflight=(
            CapabilityPreflightItem(
                capability_id="web.http",
                status="available",
                selected_provider=CapabilityProviderKind.PYTHON_RUNTIME,
            ),
            CapabilityPreflightItem(
                capability_id="crypto.transform",
                status="unavailable",
                reason="hidden by profile policy",
            ),
        ),
    )

    assert context.agent_profile == profile
    assert [item.skill_id for item in context.skills] == ["web-reasoning"]
    assert len(context.skills[0].guidance) <= 40
    assert context.active_capabilities == (
        "web.http",
        "capability.search",
    )
    assert "crypto" not in context.available_capability_groups
    assert [item.capability_id for item in context.workboard.capability_health] == [
        "web.http"
    ]


def test_profile_and_skill_versions_change_stable_prefix_identity() -> None:
    skill = _skill()
    profile = _profile(skill=skill)
    task = TaskSpec(
        task_id="task-prefix",
        objective="Inspect.",
        agent_profile=profile,
        skills=(skill,),
    )
    changed_profile = profile.model_copy(
        update={
            "version": "2",
            "skill_refs": (SkillReference(skill_id="web-reasoning", version="2"),),
        }
    )
    changed = task.model_copy(
        update={
            "agent_profile": changed_profile,
            "skills": (_skill(version="2"),),
        }
    )
    builder = RuntimeV3ContextBuilder()

    assert (
        builder.stable_prefix(task)["agent_profile_hash"]
        != builder.stable_prefix(changed)["agent_profile_hash"]
    )


def test_kernel_filters_capabilities_through_profile_policy() -> None:
    skill = _skill()
    profile = _profile(skill=skill)
    task = TaskSpec(
        task_id="task-kernel-profile",
        objective="Finish.",
        agent_profile=profile,
        skills=(skill,),
    )
    seen: list[tuple[str, ...]] = []

    class Model:
        def decide(self, context: ModelVisibleContext, capabilities):
            del capabilities
            seen.append(context.active_capabilities)
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    AgentKernel(
        model=Model(),
        tools=None,
        capabilities=(
            CapabilityDescriptor(
                capability_id="web.http",
                domains=("web",),
                description="HTTP",
            ),
            CapabilityDescriptor(
                capability_id="crypto.transform",
                domains=("crypto",),
                description="Crypto",
            ),
        ),
        max_steps=1,
    ).run(task, run_id="run-kernel-profile")

    assert seen == [("web.http",)]


def test_model_payload_contains_role_and_on_demand_skills() -> None:
    calls: list[list[dict[str, str]]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            del kwargs
            calls.append(messages)
            return SimpleNamespace(
                message={"content": '{"kind":"finish","finish_reason":"done"}'},
                usage={},
            )

    skill = _skill()
    profile = _profile(skill=skill)
    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture",
        model_identity="fixture",
    )
    call(
        ModelVisibleContext(
            run_id="run-model-profile",
            step=0,
            objective="Inspect.",
            task_type="web",
            agent_profile=profile,
            skills=(skill,),
        ),
        (),
    )

    system = calls[0][0]["content"]
    assert '"agent_profile"' in system
    assert '"skills"' in system
    assert "web_security_analyst" in system
    assert "Use the role brief and on-demand Skill methodology" in system


def test_adapter_compiles_profile_and_skills_as_data() -> None:
    skill = _skill()
    profile = _profile(skill=skill)
    adapter = TaskAdapterSpec(
        adapter_id="profile-fixture",
        task_type="web",
        objective="Inspect.",
        outcome_contract=OutcomeContract(
            outcome_id="web-outcome",
            kind=OutcomeKind.WEB,
        ),
        agent_profile=profile,
        skills=(skill,),
    )

    task = adapter.compile_task(task_id="task-adapter-profile")
    assert task.agent_profile == profile
    assert task.skills == (skill,)
