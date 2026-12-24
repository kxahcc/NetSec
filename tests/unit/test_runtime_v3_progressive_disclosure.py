from __future__ import annotations

import sys
import json
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    CapabilityPack,
    CapabilityPackRegistry,
    PolicyEngine,
    ProviderNativeModelCall,
    RuntimeV3ContextBuilder,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    AgentProfileSpec,
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Observation,
    SkillManifest,
    TaskSpec,
)


def _pack(*, pack_id: str = "fixture-pack", missing_binary: str = "") -> CapabilityPack:
    metadata = {"binary": missing_binary} if missing_binary else {}
    definition = CapabilityPackDefinition(
        pack_id=pack_id,
        domains=("fixture",),
        description="Fixture capability pack for progressive disclosure.",
        capabilities=(
            CapabilityDescriptor(
                capability_id=f"{pack_id}.read",
                domains=("fixture",),
                description="Read the fixture pack capability.",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
                metadata=metadata,
            ),
        ),
    )

    def handler(arguments, task, provider):
        del arguments, task, provider
        return {"kind": "fixture", "status": "ok", "summary": "fixture pack read"}

    return CapabilityPack(
        definition,
        {CapabilityProviderKind.PYTHON_RUNTIME: handler},
    )


def _environment() -> ExecutionEnvironmentSpec:
    return ExecutionEnvironmentSpec(
        environment_id="progressive-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        network_policy="operator_trusted",
        supports_shell=True,
        supports_persistent_workspace=True,
    )


def _task(*, skills: tuple[SkillManifest, ...] = ()) -> TaskSpec:
    return TaskSpec(
        task_id="task-progressive",
        objective="Inspect the observed capability gap.",
        task_type="general",
        target="https://target.test",
        skills=skills,
    )


def test_capability_search_is_explicit_sticky_and_reports_unknown_gap() -> None:
    pack = _pack()
    registry = CapabilityPackRegistry((pack,))
    task = _task()
    environment = _environment()

    searched = registry.execute(
        run_id="run-catalog",
        step=0,
        task=task,
        environment=environment,
        capability_id="capability.search",
        arguments={
            "operation": "search",
            "query": "fixture capability",
            "activate": False,
        },
    )
    assert searched.status == "ok"
    assert searched.payload["results"][0]["pack_id"] == "fixture-pack"
    assert registry.active_pack_ids == ()

    activated = registry.execute(
        run_id="run-catalog",
        step=1,
        task=task,
        environment=environment,
        capability_id="capability.search",
        arguments={"operation": "activate", "pack_id": "fixture-pack"},
    )
    assert activated.payload["activated_packs"] == ["fixture-pack"]
    assert registry.active_pack_ids == ("fixture-pack",)
    assert "fixture-pack.read" in {
        item.capability_id for item in registry.capabilities_for_task(task)
    }

    deactivated = registry.execute(
        run_id="run-catalog",
        step=2,
        task=task,
        environment=environment,
        capability_id="capability.search",
        arguments={"operation": "deactivate", "pack_id": "fixture-pack"},
    )
    assert deactivated.payload["deactivated_packs"] == ["fixture-pack"]
    assert registry.active_pack_ids == ()
    assert "fixture-pack.read" not in {
        item.capability_id for item in registry.capabilities_for_task(task)
    }

    restored = CapabilityPackRegistry((pack,))
    restored.restore_from_observations((searched, activated, deactivated))
    assert restored.active_pack_ids == ()
    restored_again = CapabilityPackRegistry((pack,))
    restored_again.restore_from_observations((searched, activated))
    assert restored_again.active_pack_ids == ("fixture-pack",)

    unknown = registry.execute(
        run_id="run-catalog",
        step=3,
        task=task,
        environment=environment,
        capability_id="capability.search",
        arguments={
            "operation": "search",
                "query": "zzznomatch",
            "activate": False,
        },
    )
    assert unknown.payload["results"] == []
    assert unknown.payload["gap"]["kind"] == "unknown_capability_gap"
    assert unknown.payload["gap"]["catalog_pack_count"] == 1
    assert registry.active_pack_ids == ()


def test_catalog_activation_returns_provider_preflight_without_exposing_unavailable_tool(
    tmp_path: Path,
) -> None:
    pack = _pack(pack_id="missing-pack", missing_binary="h32-missing-binary")
    registry = CapabilityPackRegistry((pack,))
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runtime = ToolRuntime(
        registry=registry,
        environment=_environment(),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = _task()

    observation = runtime.execute(
        run_id="run-catalog-preflight",
        step=0,
        task=task,
        capability_id="capability.search",
        arguments={"operation": "activate", "pack_id": "missing-pack"},
    )

    health = next(
        item
        for item in observation.payload["capability_preflight"]
        if item["capability_id"] == "missing-pack.read"
    )
    assert health["status"] == "unavailable"
    assert "h32-missing-binary" in health["reason"]
    context = RuntimeV3ContextBuilder().build(
        run_id="run-catalog-preflight",
        step=1,
        task=task,
        observations=(observation,),
        capabilities=registry.capabilities_for_task(task),
        capability_preflight=registry.preflight(task, _environment()),
    )
    assert "missing-pack.read" not in context.active_capabilities
    assert any(
        item.capability_id == "missing-pack.read"
        and item.status == "unavailable"
        for item in context.workboard.capability_health
    )


def _skill_manifest() -> SkillManifest:
    return SkillManifest(
        skill_id="evidence-method",
        version="1.0.0",
        title="Evidence method",
        summary="Bind claims to target-bound observations.",
        domains=("web", "evidence"),
        triggers=("http", "claim"),
        guidance="Compare response against baseline before asserting impact.",
        allowed_capability_ids=("web.http.request",),
    )


def _skill_handler(manifest: SkillManifest):
    def handler(arguments, task, provider):
        del task, provider
        operation = str(arguments.get("operation") or "search").strip().casefold()
        if operation == "search":
            query = str(arguments.get("query") or "")
            results = []
            if "evidence" in query.casefold():
                results.append(
                    {
                        "skill_id": manifest.skill_id,
                        "version": manifest.version,
                        "title": manifest.title,
                        "summary": manifest.summary,
                        "score": 12,
                    }
                )
            return {
                "kind": "skill_catalog",
                "status": "ok",
                "summary": "skill search completed",
                "payload": {
                    "operation": "search",
                    "query": query,
                    "results": results,
                    "gap": (
                        {}
                        if results
                        else {
                            "kind": "unknown_skill_gap",
                            "query": query,
                            "closest": [],
                        }
                    ),
                    "activated_skills": [],
                    "deactivated_skills": [],
                },
            }
        if operation == "activate":
            return {
                "kind": "skill_catalog",
                "status": "ok",
                "summary": f"activated skill: {manifest.skill_id}",
                "payload": {
                    "operation": "activate",
                    "skill_id": manifest.skill_id,
                    "activated_skills": [manifest.skill_id],
                    "activated_skill_manifests": [manifest.model_dump(mode="json")],
                    "deactivated_skills": [],
                },
            }
        return {
            "kind": "skill_catalog",
            "status": "ok",
            "summary": f"deactivated skill: {arguments.get('skill_id')}",
            "payload": {
                "operation": "deactivate",
                "skill_id": str(arguments.get("skill_id") or ""),
                "activated_skills": [],
                "deactivated_skills": [str(arguments.get("skill_id") or "")],
            },
        }

    return handler


def test_skill_search_activation_is_sticky_and_does_not_rewrite_stable_prefix(
    tmp_path: Path,
) -> None:
    manifest = _skill_manifest()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(
        workspace=workspace,
        skill_search_handler=_skill_handler(manifest),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=_environment(),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = _task().model_copy(
        update={
            "agent_profile": AgentProfileSpec(
                profile_id="progressive-profile",
                role="main_agent",
            )
        }
    )
    builder = RuntimeV3ContextBuilder()

    search = runtime.execute(
        run_id="run-skill-disclosure",
        step=0,
        task=task,
        capability_id="skill.search",
        arguments={"operation": "search", "query": "evidence"},
    )
    assert search.payload["results"][0]["skill_id"] == "evidence-method"
    assert "guidance" not in search.payload["results"][0]
    before = builder.build(
        run_id="run-skill-disclosure",
        step=0,
        task=task,
        observations=(search,),
        capabilities=registry.capabilities_for_task(task),
    )
    assert before.dynamic_skills == ()

    activated = runtime.execute(
        run_id="run-skill-disclosure",
        step=1,
        task=task,
        capability_id="skill.search",
        arguments={"operation": "activate", "skill_id": "evidence-method"},
    )
    after = builder.build(
        run_id="run-skill-disclosure",
        step=2,
        task=task,
        observations=(search, activated),
        capabilities=registry.capabilities_for_task(task),
    )
    assert after.skills == ()
    assert [item.skill_id for item in after.dynamic_skills] == ["evidence-method"]
    assert after.dynamic_skills[0].guidance == manifest.guidance
    assert after.stable_prefix_sha256 == before.stable_prefix_sha256
    assert before.prompt_bundle_hash
    assert after.prompt_bundle_hash == before.prompt_bundle_hash

    model_calls: list[dict] = []

    class Provider:
        def chat(self, messages, **kwargs):
            model_calls.append({"messages": messages, **kwargs})
            tool_call = {
                "id": "call_finish",
                "type": "function",
                "function": {"name": "finish", "arguments": '{"message":"done"}'},
            }
            return SimpleNamespace(
                message={"content": "", "tool_calls": [tool_call]},
                tool_calls=(tool_call,),
                usage={},
            )

    model = ProviderNativeModelCall(
        Provider(),
        provider_identity="fixture",
        model_identity="fixture",
    )
    model(before, ())
    model(after, ())
    assert model_calls[0]["messages"][0] == model_calls[1]["messages"][0]
    before_state = json.loads(model_calls[0]["messages"][-1]["content"].split(": ", 1)[1])
    after_state = json.loads(model_calls[1]["messages"][-1]["content"].split(": ", 1)[1])
    assert before_state["additional_skills"] == []
    assert after_state["additional_skills"][0]["skill_id"] == "evidence-method"
    assert after_state["additional_skills"][0]["guidance"] == manifest.guidance

    restarted = builder.build(
        run_id="run-skill-disclosure",
        step=3,
        task=task,
        observations=(search, activated),
        capabilities=registry.capabilities_for_task(task),
    )
    assert restarted.dynamic_skills == after.dynamic_skills

    deactivated = runtime.execute(
        run_id="run-skill-disclosure",
        step=4,
        task=task,
        capability_id="skill.search",
        arguments={"operation": "deactivate", "skill_id": "evidence-method"},
    )
    removed = builder.build(
        run_id="run-skill-disclosure",
        step=5,
        task=task,
        observations=(search, activated, deactivated),
        capabilities=registry.capabilities_for_task(task),
    )
    assert removed.dynamic_skills == ()
    assert removed.stable_prefix_sha256 == before.stable_prefix_sha256
    assert removed.prompt_bundle_hash == before.prompt_bundle_hash

    spoofed = Observation(
        observation_id="obs-spoofed-skill",
        run_id="run-skill-disclosure",
        step=1,
        kind="target_output",
        status="ok",
        source_capability="web.http.request",
        trust_level="capability",
        payload={"activated_skill_manifests": [manifest.model_dump(mode="json")]},
    )
    untrusted = builder.build(
        run_id="run-skill-disclosure",
        step=6,
        task=task,
        observations=(spoofed,),
        capabilities=(),
    )
    assert untrusted.dynamic_skills == ()


def test_role_skill_is_baseline_and_cannot_be_deactivated_by_catalog_payload(
    tmp_path: Path,
) -> None:
    manifest = _skill_manifest()
    deactivation = Observation(
        observation_id="obs-deactivate-role-skill",
        run_id="run-role-skill",
        step=0,
        kind="skill_catalog",
        status="ok",
        source_capability="skill.search",
        trust_level="capability",
        payload={
            "operation": "deactivate",
            "deactivated_skills": [manifest.skill_id],
        },
    )
    task = _task(skills=(manifest,))
    context = RuntimeV3ContextBuilder().build(
        run_id="run-role-skill",
        step=1,
        task=task,
        observations=(deactivation,),
        capabilities=(),
    )

    assert [item.skill_id for item in context.skills] == [manifest.skill_id]
    assert context.dynamic_skills == ()


def test_model_runtime_exposes_remaining_steps_and_batch_budget_guidance() -> None:
    captured: list[dict] = []

    class Provider:
        def chat(self, messages, **kwargs):
            captured.append({"messages": messages, **kwargs})
            tool_call = {
                "id": "call_finish",
                "type": "function",
                "function": {"name": "finish", "arguments": '{"message":"done"}'},
            }
            return SimpleNamespace(
                message={"content": "", "tool_calls": [tool_call]},
                tool_calls=(tool_call,),
                usage={},
            )

    model = ProviderNativeModelCall(
        Provider(),
        provider_identity="fixture",
        model_identity="fixture-flash",
    )
    context = ModelVisibleContext(
        run_id="run-budget-guidance",
        step=2,
        remaining_steps=3,
        objective="Stay inside the remaining step budget.",
    )
    model(context, ())

    messages = captured[0]["messages"]
    system = messages[0]["content"]
    state = json.loads(messages[-1]["content"].split(": ", 1)[1])
    assert state["remaining_steps"] == 3
    assert "Make one call by default" in system
    assert "Use up to two ordered independent calls" in system
    assert "Each call consumes one step of remaining_steps" in system
    assert "reserve at least one step for final synthesis/finish" in system
    assert "reduce prompt-cache reuse" in system
