from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    InProcessDelegationPort,
    RuntimeV3ContextBuilder,
    load_runtime_v3_domain_agents,
    native_action_tools,
    validate_action_registry,
)
from netsec_control_plane.runtime_v3_model_runtime import (  # noqa: E402
    OpenAICompatibleModelCall,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    AgentProfileSpec,
    AgentRoleSummary,
    CapabilityAccessPolicy,
    CapabilityDescriptor,
    CapabilityProviderKind,
    CapabilityPreflightItem,
    ContextProfilePolicy,
    DelegationBudget,
    DelegationPolicy,
    DelegationRequest,
    DelegationResult,
    MemoryProfilePolicy,
    ModelVisibleContext,
    Observation,
    OutcomeContract,
    OutcomeKind,
    RunStatus,
    SkillManifest,
    SkillReference,
    TaskAdapterSpec,
    TaskSpec,
    VerificationResult,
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
    role = AgentRoleSummary(
        role="cryptography_analyst",
        profile_id="crypto-specialist",
        domains=("cryptography",),
        task_types=("cryptography",),
        summary="Analyze cryptographic structure.",
        skills=("crypto-method",),
    )
    context = RuntimeV3ContextBuilder().with_role_catalog((role,)).build(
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
                reason="binary dependency unavailable",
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
        "web.http",
        "crypto.transform",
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


def test_kernel_does_not_turn_profile_policy_into_a_catalog_ceiling() -> None:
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

    assert seen == [("web.http", "crypto.transform")]


def test_model_payload_contains_role_and_on_demand_skills() -> None:
    calls: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            calls.append({"messages": messages, **kwargs})
            return SimpleNamespace(
                message={
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_finish",
                            "type": "function",
                            "function": {
                                "name": "finish",
                                "arguments": '{"message":"done"}',
                            },
                        }
                    ],
                },
                tool_calls=(
                    {
                        "id": "call_finish",
                        "type": "function",
                        "function": {
                            "name": "finish",
                            "arguments": '{"message":"done"}',
                        },
                    },
                ),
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
            available_roles=(
                AgentRoleSummary(
                    role="cryptography_analyst",
                    profile_id="crypto-specialist",
                    domains=("cryptography",),
                    task_types=("cryptography",),
                    summary="Analyze cryptographic structure.",
                    skills=("crypto-method",),
                ),
            ),
        ),
        (),
    )

    messages = calls[0]["messages"]
    assert isinstance(messages, list)
    system = messages[0]["content"]
    assert '"agent_profile"' in system
    assert '"skills"' in system
    assert '"available_roles"' in system
    assert "cryptography_analyst" in system
    assert "web_security_analyst" in system
    assert "Use the role brief and on-demand Skill methodology" in system
    assert '"action_shapes"' not in system
    tool_names = {
        item["function"]["name"] for item in calls[0]["tools"]
    }
    assert {"reflect", "delegate", "finish"} <= tool_names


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


class _SequenceModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)
        self.contexts: list[ModelVisibleContext] = []

    def decide(self, context, capabilities):
        del capabilities
        self.contexts.append(context)
        return self.actions.pop(0)


class _AcceptedVerifier:
    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


class _EmptyTools:
    def execute(self, run_id, step, action, task):
        del action, task
        return Observation(
            observation_id=f"obs-{run_id}-{step}-empty",
            run_id=run_id,
            step=step,
            kind="tool",
            summary="no tool fixture was needed",
        )


class _RecordingDelegationPort:
    def __init__(self, result: DelegationResult) -> None:
        self.result = result
        self.calls: list[dict[str, object]] = []

    def delegate(self, **kwargs):
        self.calls.append(dict(kwargs))
        return self.result


def test_profile_data_controls_reflection_and_delegation_actions() -> None:
    enabled_profile = AgentProfileSpec(
        profile_id="lead-enabled",
        role="lead_security_agent",
        delegation_policy=DelegationPolicy(
            enabled=True,
            allowed_roles=("web_specialist",),
            max_depth=1,
            max_delegations=2,
            max_steps_per_delegation=8,
        ),
    )
    disabled_profile = enabled_profile.model_copy(
        update={"delegation_policy": DelegationPolicy(enabled=False)}
    )

    enabled = TaskSpec(
        task_id="actions-enabled",
        objective="Inspect.",
        agent_profile=enabled_profile,
    )
    disabled = TaskSpec(
        task_id="actions-disabled",
        objective="Inspect.",
        agent_profile=disabled_profile,
    )

    assert ActionKind.REFLECT in enabled.allowed_actions
    assert ActionKind.DELEGATE in enabled.allowed_actions
    assert ActionKind.REFLECT in disabled.allowed_actions
    assert ActionKind.DELEGATE not in disabled.allowed_actions

    validate_action_registry()
    catalog = native_action_tools(
        (ActionKind.REFLECT, ActionKind.DELEGATE),
        (),
    )
    names = {tool["function"]["name"] for tool in catalog.tools}
    assert names == {"reflect", "delegate"}
    delegate = next(
        tool for tool in catalog.tools if tool["function"]["name"] == "delegate"
    )
    assert {"role", "objective", "context"} <= set(
        delegate["function"]["parameters"]["properties"]
    )


def test_reflection_preserves_contradiction_and_revised_hypothesis() -> None:
    model = _SequenceModel(
        [
            AgentAction(
                kind=ActionKind.REFLECT,
                reflection=(
                    "Hypothesis: the login form is injectable. "
                    "Contradiction: the first response returned a validation error."
                ),
            ),
            AgentAction(kind=ActionKind.TOOL, tool_id="web.http"),
            AgentAction(
                kind=ActionKind.REFLECT,
                reflection=(
                    "Revised hypothesis: test the alternate parameter encoding "
                    "before rejecting the injection mechanism."
                ),
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="reflection complete"),
        ]
    )
    task = TaskSpec(
        task_id="reflection-task",
        objective="Reason about contradictory web observations.",
        task_type="web",
        allowed_actions=(
            ActionKind.TOOL,
            ActionKind.REFLECT,
            ActionKind.FINISH,
        ),
    )

    result = AgentKernel(
        model=model,
        tools=_EmptyTools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="web.http",
                domains=("web",),
                description="HTTP request",
            ),
        ),
        verifier=_AcceptedVerifier(),
        max_steps=5,
    ).run(task, run_id="run-reflection")

    assert result.status == RunStatus.SUCCEEDED
    assert model.contexts[1].workboard.reflection_count == 1
    assert "first response returned a validation error" in (
        model.contexts[1].workboard.latest_reflection
    )
    assert model.contexts[3].workboard.reflection_count == 2
    assert "alternate parameter encoding" in (
        model.contexts[3].workboard.latest_reflection
    )
    reflections = [
        item for item in result.observations if item.kind == "reflection"
    ]
    assert len(reflections) == 2
    assert all(item.trust_level == "model" for item in reflections)


def test_kernel_executes_generic_delegation_port_under_profile_policy() -> None:
    profile = AgentProfileSpec(
        profile_id="lead",
        role="lead_security_agent",
        delegation_policy=DelegationPolicy(
            enabled=True,
            allowed_roles=("web_specialist",),
            max_depth=1,
            max_delegations=2,
            max_steps_per_delegation=8,
        ),
    )
    task = TaskSpec(
        task_id="delegation-task",
        objective="Assess the authorized web target.",
        task_type="web",
        agent_profile=profile,
    )
    model = _SequenceModel(
        [
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="web_specialist",
                objective="Check the authorization boundary on the profile endpoint.",
                context="Use the existing target authorization and report exact evidence.",
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="delegation consumed"),
        ]
    )
    port = _RecordingDelegationPort(
        DelegationResult(
            status="completed",
            summary="The specialist confirmed the boundary and returned supporting facts.",
            key_findings=("authorization boundary is enforced",),
            steps_used=3,
        )
    )

    result = AgentKernel(
        model=model,
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        delegation_port=port,
        max_steps=4,
    ).run(task, run_id="run-delegation")

    assert result.status == RunStatus.SUCCEEDED
    assert len(port.calls) == 1
    call = port.calls[0]
    assert isinstance(call["request"], DelegationRequest)
    assert call["request"].role == "web_specialist"
    assert call["depth"] == 1
    assert call["budget"].max_steps == 8
    delegated = next(
        item for item in result.observations if item.kind == "delegation_result"
    )
    assert delegated.payload["delegation_status"] == "completed"
    assert delegated.payload["steps_used"] == 3


def test_delegation_policy_block_and_missing_port_are_typed_observations() -> None:
    profile = AgentProfileSpec(
        profile_id="lead",
        role="lead_security_agent",
        delegation_policy=DelegationPolicy(
            enabled=True,
            allowed_roles=("web_specialist",),
            max_depth=0,
            max_delegations=1,
            max_steps_per_delegation=4,
        ),
    )
    task = TaskSpec(
        task_id="blocked-delegation",
        objective="Do not escape delegation policy.",
        agent_profile=profile,
    )
    model = _SequenceModel(
        [
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="web_specialist",
                objective="Inspect.",
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="policy observed"),
        ]
    )
    port = _RecordingDelegationPort(
        DelegationResult(status="completed", summary="must not run")
    )

    result = AgentKernel(
        model=model,
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        delegation_port=port,
        max_steps=3,
    ).run(task, run_id="run-blocked-delegation")

    assert port.calls == []
    blocked = next(
        item
        for item in result.observations
        if item.kind == "delegation_policy_blocked"
    )
    assert blocked.status == "blocked"
    assert "max_depth" in blocked.summary

    available_task = TaskSpec(
        task_id="missing-port",
        objective="Observe unavailable delegation.",
        agent_profile=profile.model_copy(
            update={
                "delegation_policy": profile.delegation_policy.model_copy(
                    update={"max_depth": 1}
                )
            }
        ),
    ).model_copy(update={"delegation_depth": 0})
    unavailable_model = _SequenceModel(
        [
            AgentAction(
                kind=ActionKind.DELEGATE,
                role="web_specialist",
                objective="Inspect.",
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="unavailable observed"),
        ]
    )
    unavailable = AgentKernel(
        model=unavailable_model,
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        max_steps=3,
    ).run(available_task, run_id="run-unavailable-delegation")
    assert any(
        item.kind == "delegation_unavailable" and item.status == "blocked"
        for item in unavailable.observations
    )


def test_cross_profile_golden_replay_changes_agent_surface_as_data() -> None:
    web_skill = _skill(guidance="Validate web evidence before making a claim.")
    crypto_skill = SkillManifest(
        skill_id="crypto-analysis",
        version="1",
        title="Cryptographic analysis",
        summary="Analyze cryptographic challenge material.",
        domains=("crypto",),
        guidance="Check algebraic structure before choosing an attack.",
    )
    web_profile = AgentProfileSpec(
        profile_id="web-profile",
        role="web_security_analyst",
        domains=("web",),
        skill_refs=(SkillReference(skill_id=web_skill.skill_id, version="1"),),
        tool_policy=CapabilityAccessPolicy(
            allow_all=False,
            allowed_domains=("web",),
        ),
    )
    crypto_profile = AgentProfileSpec(
        profile_id="crypto-profile",
        role="cryptography_analyst",
        domains=("crypto",),
        skill_refs=(SkillReference(skill_id=crypto_skill.skill_id, version="1"),),
        tool_policy=CapabilityAccessPolicy(
            allow_all=False,
            allowed_domains=("crypto",),
        ),
    )
    model = _SequenceModel(
        [
            AgentAction(kind=ActionKind.FINISH, finish_reason="web replay complete"),
            AgentAction(kind=ActionKind.FINISH, finish_reason="crypto replay complete"),
        ]
    )
    kernel = AgentKernel(
        model=model,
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
                description="Cryptographic transform",
            ),
        ),
        verifier=_AcceptedVerifier(),
        max_steps=2,
    )

    kernel.run(
        TaskSpec(
            task_id="web-replay",
            objective="Replay web profile.",
            task_type="web",
            agent_profile=web_profile,
            skills=(web_skill,),
        ),
        run_id="run-web-profile",
    )
    kernel.run(
        TaskSpec(
            task_id="crypto-replay",
            objective="Replay crypto profile.",
            task_type="cryptography",
            agent_profile=crypto_profile,
            skills=(crypto_skill,),
        ),
        run_id="run-crypto-profile",
    )

    web_context, crypto_context = model.contexts
    assert web_context.agent_profile.role == "web_security_analyst"
    assert crypto_context.agent_profile.role == "cryptography_analyst"
    assert web_context.active_capabilities == ("web.http", "crypto.transform")
    assert crypto_context.active_capabilities == ("web.http", "crypto.transform")
    assert [item.skill_id for item in web_context.skills] == ["web-reasoning"]
    assert [item.skill_id for item in crypto_context.skills] == ["crypto-analysis"]
    assert web_context.stable_prefix_sha256 != crypto_context.stable_prefix_sha256


def test_kernel_does_not_offer_preflight_unavailable_tools_to_the_model() -> None:
    class PreflightTools:
        def preflight_for_task(self, task):
            del task
            return (
                CapabilityPreflightItem(
                    capability_id="fixture.present",
                    status="available",
                ),
                CapabilityPreflightItem(
                    capability_id="fixture.missing-binary",
                    status="unavailable",
                    reason="required binary is not installed: missing-tool",
                    binary="missing-tool",
                ),
            )

    class Model:
        def __init__(self) -> None:
            self.calls: list[tuple[tuple[str, ...], tuple[str, ...]]] = []

        def decide(self, context, capabilities):
            self.calls.append(
                (
                    context.active_capabilities,
                    tuple(item.capability_id for item in capabilities),
                )
            )
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    model = Model()
    AgentKernel(
        model=model,
        tools=PreflightTools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.present",
                domains=("fixture",),
                description="Present fixture.",
            ),
            CapabilityDescriptor(
                capability_id="fixture.missing-binary",
                domains=("fixture",),
                description="Unavailable fixture.",
                metadata={"binary": "missing-tool"},
            ),
        ),
        verifier=_AcceptedVerifier(),
        max_steps=1,
    ).run(
        TaskSpec(
            task_id="preflight-filter",
            objective="Observe the provider health surface.",
        ),
        run_id="run-preflight-filter",
    )

    assert model.calls == [(("fixture.present",), ("fixture.present",))]


def test_provider_health_is_recomputed_and_projected_after_resume() -> None:
    class PreflightTools:
        def preflight_for_task(self, task):
            del task
            return (
                CapabilityPreflightItem(
                    capability_id="fixture.unavailable",
                    status="unavailable",
                    reason="required binary is not installed: missing-tool",
                    binary="missing-tool",
                ),
            )

    class Model:
        def __init__(self) -> None:
            self.contexts: list[ModelVisibleContext] = []
            self.actions = [
                AgentAction(kind=ActionKind.ASK, question="Continue?"),
                AgentAction(kind=ActionKind.FINISH, finish_reason="resumed"),
            ]

        def decide(self, context, capabilities):
            del capabilities
            self.contexts.append(context)
            return self.actions.pop(0)

    model = Model()
    task = TaskSpec(
        task_id="provider-health-resume",
        objective="Verify provider health across resume.",
    )
    kernel = AgentKernel(
        model=model,
        tools=PreflightTools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.unavailable",
                domains=("fixture",),
                description="Unavailable fixture.",
            ),
        ),
        verifier=_AcceptedVerifier(),
        max_steps=2,
    )

    first = kernel.run(task, run_id="run-provider-health")
    second = kernel.run(task, run_id="run-provider-health")

    assert first.status == RunStatus.PAUSED
    assert second.status == RunStatus.SUCCEEDED
    assert len(model.contexts) == 2
    for context in model.contexts:
        assert context.active_capabilities == ()
        assert context.workboard.capability_health[0].status == "unavailable"


def test_in_process_delegation_uses_shared_domain_profile_and_kernel() -> None:
    domain_agents = load_runtime_v3_domain_agents()

    class ChildModel:
        def __init__(self) -> None:
            self.contexts = []
            self.actions = [
                AgentAction(
                    kind=ActionKind.REFLECT,
                    reflection="The delegated fixture requires a concise result.",
                ),
                AgentAction(
                    kind=ActionKind.FINISH,
                    finish_reason="delegated result ready",
                ),
            ]

        def decide(self, context, capabilities):
            del capabilities
            self.contexts.append(context)
            return self.actions.pop(0)

    model = ChildModel()
    port = InProcessDelegationPort(
        model=model,
        tools=None,
        capabilities=(),
        domain_agents=domain_agents,
    )
    parent = TaskSpec(
        task_id="parent-delegation",
        objective="Delegate a focused web review.",
        task_type="web",
    )
    result = port.delegate(
        request=DelegationRequest(
            role="web_security_analyst",
            objective="Review the authorized web fixture.",
            context="Return the strongest evidence-backed observation.",
        ),
        task=parent,
        run_id="parent-run",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=3, remaining_parent_steps=4),
        observations=(),
    )

    assert result.status == "completed"
    assert "delegated fixture" in result.summary
    assert model.contexts[0].agent_profile is not None
    assert model.contexts[0].agent_profile.role == "web_security_analyst"
    assert [item.skill_id for item in model.contexts[0].skills] == [
        "web-evidence-reasoning"
    ]
