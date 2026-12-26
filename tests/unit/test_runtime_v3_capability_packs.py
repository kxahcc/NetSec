from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    CapabilityPackRegistry,
    RuntimeV3ContextBuilder,
)
from agent.tools.capability_packs import CapabilityPack  # noqa: E402
from netsec_control_plane.runtime_v3_bundle import default_capability_packs  # noqa: E402
from netsec_control_plane.runtime_v3_defaults import (  # noqa: E402
    load_runtime_capability_defaults,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    Observation,
    TaskSpec,
)


def _pack_definition() -> CapabilityPackDefinition:
    return CapabilityPackDefinition(
        pack_id="fixture-pack",
        domains=("fixture",),
        description="Fixture capability pack.",
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read fixture data.",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            ),
        ),
    )


def test_capability_pack_definition_roundtrips() -> None:
    definition = _pack_definition()
    assert (
        CapabilityPackDefinition.model_validate_json(definition.model_dump_json())
        == definition
    )
    assert len(definition.manifest_hash) == 64
    assert "manifest_hash" not in definition.model_dump(mode="json")


def test_capability_manifest_hash_binds_content_and_provenance() -> None:
    base = _pack_definition()
    changed_version = base.model_copy(update={"version": "2"})
    changed_source = base.model_copy(update={"source": "fixture://manifest"})

    assert base.manifest_hash == _pack_definition().manifest_hash
    assert base.manifest_hash != changed_version.manifest_hash
    assert base.manifest_hash != changed_source.manifest_hash


def test_capability_execution_records_selected_provider_and_pack_version() -> None:
    definition = CapabilityPackDefinition(
        pack_id="fixture-provenance",
        version="2.4.0",
        domains=("fixture",),
        description="Provenance fixture pack.",
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read fixture data.",
                requires_scope=False,
                scope_type="none",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            ),
        ),
    )

    def handler(arguments, task, provider):
        del arguments, task, provider
        return {"kind": "fixture", "status": "ok", "payload": {"value": 1}}

    registry = CapabilityPackRegistry(
        (
            CapabilityPack(
                definition,
                {CapabilityProviderKind.PYTHON_RUNTIME: handler},
            ),
        ),
        allowed_pack_ids=("fixture-provenance",),
    )
    observation = registry.execute(
        run_id="run-provenance",
        step=0,
        task=TaskSpec(
            task_id="task-provenance",
            objective="Run fixture.",
            capability_packs=("fixture-provenance",),
        ),
        environment=ExecutionEnvironmentSpec(
            environment_id="local-vm",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="fixture.read",
        arguments={},
    )
    assert observation.status == "ok"
    assert observation.payload["capability_provider"] == "python_runtime"
    assert observation.payload["capability_version"] == "2.4.0"
    assert observation.payload["duration_ms"] >= 0
    assert observation.payload["provider_attempts"][-1]["provider"] == "python_runtime"


def test_capability_packs_cannot_claim_reserved_core_domain() -> None:
    definition = CapabilityPackDefinition(
        pack_id="reserved-core-fixture",
        domains=("fixture",),
        description="fixture",
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.core.leak",
                domains=("core",),
                description="fixture",
                scope_type="none",
                requires_scope=False,
            ),
        ),
    )

    with pytest.raises(ValueError, match="reserved core domain"):
        CapabilityPackRegistry((CapabilityPack(definition, {}),))


def test_configured_default_packs_are_the_runtime_pack_source() -> None:
    assert default_capability_packs() == load_runtime_capability_defaults()
    assert default_capability_packs() == (
        "web-api",
        "exec-whitebox",
        "crypto",
        "binary-re",
        "forensics",
        "host-ad",
        "ctf",
        "recon",
        "osint",
        "cloud",
        "repair",
        "vulnerability-discovery",
        "binary-pwn",
        "api-schema",
        "adversarial",
        "forensics-timeline",
        "osint-corroboration",
        "pwn-interactive",
        "adversarial-telemetry",
        "host-ad-deep",
        "api-graphql",
        "whitebox-sourcegraph",
        "binary-formats",
        "forensics-sqlite",
        "crypto-rsa",
        "cloud-iac",
        "repair-projectgraph",
        "host-ad-ldif",
        "supply-chain",
        "container-config",
        "mobile-apk",
        "forensics-disk",
        "api-contract",
        "forensics-browser",
        "host-baseline",
        "pwn-core",
        "recon-results",
        "vuln-reports",
        "forensics-artifacts",
        "repair-evidence",
        "recon-intel",
        "recon-active",
        "osint-registry",
        "api-transports",
        "crypto-analysis",
        "crypto-solvers",
        "host-ad-protocols",
        "reverse-depth",
        "vulnerability-active",
        "adversarial-live",
        "network-pivot",
    )


def test_project_scoped_pack_is_hidden_without_project_context() -> None:
    from agent.tools.assessment_planning_pack import (
        ASSESSMENT_PLANNING_PACK_ID,
        build_assessment_planning_pack,
    )

    def handler(arguments, task, provider):
        del arguments, task, provider
        return {"kind": "assessment_plan_proposal", "status": "ok"}

    registry = CapabilityPackRegistry(
        (build_assessment_planning_pack(handler),),
        allowed_pack_ids=(ASSESSMENT_PLANNING_PACK_ID,),
    )
    unbound = TaskSpec(
        task_id="task-unbound",
        objective="Plan an assessment.",
        capability_packs=(ASSESSMENT_PLANNING_PACK_ID,),
    )
    assert "assessment.plan.propose" not in {
        item.capability_id for item in registry.capabilities_for_task(unbound)
    }
    searched = registry.execute(
        run_id="run-unbound",
        step=0,
        task=unbound,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="capability.search",
        arguments={"query": "assessment plan propose"},
    )
    assert searched.payload["results"] == []

    bound = unbound.model_copy(update={"metadata": {"project_id": "project-1"}})
    assert "assessment.plan.propose" in {
        item.capability_id for item in registry.capabilities_for_task(bound)
    }


def test_search_activates_a_pack_for_the_next_context() -> None:
    definition = _pack_definition()
    registry = CapabilityPackRegistry(
        (
            CapabilityPack(
                definition,
                {
                    CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments,
                    task,
                    provider: {
                        "kind": "fixture",
                        "status": "ok",
                        "summary": "fixture read",
                    }
                },
            ),
        )
    )
    task = TaskSpec(
        task_id="task-pack",
        objective="Read a fixture.",
        task_type="general",
    )

    assert [item.capability_id for item in registry.capabilities_for_task(task)] == [
        "capability.search",
        "artifact.read",
    ]
    assert [
        item.capability_id
        for item in registry.capabilities_for_task(task, include_hidden=True)
    ] == ["capability.search", "mutation.verify_cleanup", "artifact.read"]
    observation = registry.execute(
        run_id="run-1",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="capability.search",
        arguments={"query": "fixture read"},
    )

    assert observation.status == "ok"
    search_result = observation.payload["results"][0]
    assert search_result["manifest_hash"] == definition.manifest_hash
    assert search_result["owner"] == "netsec"
    assert search_result["source"] == "builtin"
    assert observation.payload["active_pack_manifests"][0]["pack_id"] == "fixture-pack"
    assert registry.active_pack_ids == ("fixture-pack",)
    assert "fixture.read" in {
        item.capability_id for item in registry.capabilities_for_task(task)
    }


def test_search_matches_complete_tokens_not_substrings() -> None:
    definition = CapabilityPackDefinition(
        pack_id="fixture-pack",
        domains=("fixture",),
        description="OpenAPI capability documentation",
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Inspect fixture data.",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            ),
        ),
    )
    registry = CapabilityPackRegistry((CapabilityPack(definition, {}),))

    assert registry.search("api") == ()
    assert registry.search("openapi")[0].pack_id == "fixture-pack"


def test_dynamic_pack_activation_is_restorable_from_observations() -> None:
    definition = _pack_definition()
    pack = CapabilityPack(
        definition,
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: {
                "kind": "fixture",
                "status": "ok",
                "summary": "fixture read",
            }
        },
    )
    first = CapabilityPackRegistry((pack,))
    first.execute(
        run_id="run-1",
        step=0,
        task=TaskSpec(task_id="task-1", objective="fixture", task_type="general"),
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="capability.search",
        arguments={"query": "fixture read"},
    )
    resumed = CapabilityPackRegistry((pack,))

    resumed.restore_from_observations(
        (
            Observation(
                observation_id="obs-search",
                run_id="run-1",
                step=0,
                kind="capability_catalog",
                payload={"activated_packs": ["fixture-pack"]},
            ),
        )
    )

    assert resumed.active_pack_ids == ("fixture-pack",)


def test_capability_search_declares_and_reports_supported_operations() -> None:
    registry = CapabilityPackRegistry(
        (CapabilityPack(_pack_definition(), {}),),
    )
    task = TaskSpec(
        task_id="task-catalog-operations",
        objective="Search the capability catalog.",
        task_type="general",
    )
    descriptor = next(
        item
        for item in registry.capabilities_for_task(task)
        if item.capability_id == "capability.search"
    )
    observation = registry.execute(
        run_id="run-catalog-operations",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="capability.search",
        arguments={"operation": "list"},
    )

    assert descriptor.input_schema["operation"]["enum"] == [
        "search",
        "activate",
        "deactivate",
    ]
    assert observation.status == "error"
    assert "search, activate, deactivate" in observation.summary


def test_environment_allow_list_separates_catalog_from_active_packs() -> None:
    fixture = _pack_definition()
    blocked = CapabilityPackDefinition(
        pack_id="blocked-pack",
        domains=("blocked",),
        description="Must remain outside an environment allow-list.",
        capabilities=(
            CapabilityDescriptor(
                capability_id="blocked.read",
                domains=("blocked",),
                description="Blocked fixture capability.",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            ),
        ),
    )

    def handler(arguments, task, provider):
        del arguments, task, provider
        return {
            "kind": "fixture",
            "status": "ok",
            "summary": "fixture",
        }

    registry = CapabilityPackRegistry(
        (
            CapabilityPack(fixture, {CapabilityProviderKind.PYTHON_RUNTIME: handler}),
            CapabilityPack(blocked, {CapabilityProviderKind.PYTHON_RUNTIME: handler}),
        ),
        allowed_pack_ids=("fixture-pack",),
    )
    task = TaskSpec(
        task_id="task-pack-allow-list",
        objective="Read only the allowed fixture.",
        task_type="general",
        capability_packs=("fixture-pack", "blocked-pack"),
    )

    assert registry.allowed_pack_ids == ("fixture-pack",)
    assert [item.pack_id for item in registry.search("blocked")] == []
    assert [item.capability_id for item in registry.capabilities_for_task(task)] == [
        "capability.search",
        "artifact.read",
        "fixture.read",
    ]
    try:
        registry.activate_pack("blocked-pack")
    except ValueError as exc:
        assert "not allowed" in str(exc)
    else:
        raise AssertionError("disallowed pack activation must fail closed")


def test_dependency_pack_is_activated_with_its_dependent() -> None:
    base = _pack_definition()
    dependent = CapabilityPackDefinition(
        pack_id="dependent-pack",
        domains=("fixture",),
        description="Depends on the fixture pack.",
        dependencies=("fixture-pack",),
        capabilities=(
            CapabilityDescriptor(
                capability_id="dependent.read",
                domains=("fixture",),
                description="Read dependent fixture data.",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            ),
        ),
    )

    def handler(arguments, task, provider):
        del arguments, task, provider
        return {"kind": "fixture", "status": "ok", "summary": "fixture"}

    registry = CapabilityPackRegistry(
        (
            CapabilityPack(base, {CapabilityProviderKind.PYTHON_RUNTIME: handler}),
            CapabilityPack(dependent, {CapabilityProviderKind.PYTHON_RUNTIME: handler}),
        ),
        initial_pack_ids=("dependent-pack",),
    )

    assert registry.active_pack_ids == ("dependent-pack", "fixture-pack")


def test_manifest_rejects_duplicate_ids_and_missing_dependencies() -> None:
    definition = _pack_definition()
    duplicate_capability = CapabilityPackDefinition(
        pack_id="other-pack",
        domains=("fixture",),
        description="Defines the same capability id.",
        capabilities=definition.capabilities,
    )
    missing_dependency = CapabilityPackDefinition(
        pack_id="needs-missing",
        domains=("fixture",),
        description="Needs an absent pack.",
        dependencies=("absent-pack",),
    )

    for packs, message in (
        ((definition, duplicate_capability), "multiple packs"),
        ((missing_dependency,), "not installed"),
    ):
        try:
            CapabilityPackRegistry(tuple(CapabilityPack(pack, {}) for pack in packs))
        except ValueError as exc:
            assert message in str(exc)
        else:
            raise AssertionError("invalid capability manifests must fail closed")


def test_catalog_deactivation_uses_dependency_closure_atomically() -> None:
    base = _pack_definition()
    dependent = CapabilityPackDefinition(
        pack_id="dependent-pack",
        domains=("fixture",),
        description="Depends on the fixture pack.",
        dependencies=("fixture-pack",),
        capabilities=(
            CapabilityDescriptor(
                capability_id="dependent.read",
                domains=("fixture",),
                description="Read dependent fixture data.",
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            ),
        ),
    )

    def handler(arguments, task, provider):
        del arguments, task, provider
        return {"kind": "fixture", "status": "ok", "summary": "fixture"}

    registry = CapabilityPackRegistry(
        (
            CapabilityPack(base, {CapabilityProviderKind.PYTHON_RUNTIME: handler}),
            CapabilityPack(dependent, {CapabilityProviderKind.PYTHON_RUNTIME: handler}),
        ),
        initial_pack_ids=("dependent-pack",),
    )

    assert registry.active_pack_ids == ("dependent-pack", "fixture-pack")
    try:
        registry.deactivate_pack("fixture-pack")
    except ValueError as exc:
        assert "still required" in str(exc)
    else:
        raise AssertionError("an active dependent must keep its dependency")
    assert registry.active_pack_ids == ("dependent-pack", "fixture-pack")

    removed = registry.deactivate_pack("dependent-pack")

    assert removed == ("dependent-pack", "fixture-pack")
    assert registry.active_pack_ids == ()


def test_catalog_restores_activation_and_deactivation_in_observation_order() -> None:
    definition = _pack_definition()
    registry = CapabilityPackRegistry(
        (
            CapabilityPack(
                definition,
                {CapabilityProviderKind.PYTHON_RUNTIME: lambda *_: {}},
            ),
        )
    )

    registry.restore_from_observations(
        (
            Observation(
                observation_id="obs-activate",
                run_id="run-catalog",
                step=0,
                kind="capability_catalog",
                payload={"activated_packs": ["fixture-pack"]},
            ),
            Observation(
                observation_id="obs-deactivate",
                run_id="run-catalog",
                step=1,
                kind="capability_catalog",
                payload={"deactivated_packs": ["fixture-pack"]},
            ),
        )
    )

    assert registry.active_pack_ids == ()


def test_catalog_activation_changes_the_visible_catalog_identity() -> None:
    definition = _pack_definition()

    def handler(arguments, task, provider):
        del arguments, task, provider
        return {"kind": "fixture", "status": "ok", "summary": "fixture"}

    registry = CapabilityPackRegistry(
        (
            CapabilityPack(
                definition,
                {CapabilityProviderKind.PYTHON_RUNTIME: handler},
            ),
        )
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="catalog-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
    )
    task = TaskSpec(
        task_id="catalog-tail",
        objective="Find the fixture read capability.",
        task_type="general",
    )
    builder = RuntimeV3ContextBuilder()

    def context():
        capabilities = registry.capabilities_for_task(task)
        return builder.build(
            run_id="run-catalog-tail",
            step=0,
            task=task,
            observations=(),
            capabilities=capabilities,
            capability_preflight=registry.preflight(task, environment),
        )

    before = context()
    registry.execute(
        run_id="run-catalog-tail",
        step=0,
        task=task,
        environment=environment,
        capability_id="capability.search",
        arguments={"query": "fixture read"},
    )
    after = context()

    # Dynamic pack activation is volatile active-capability state. It must not
    # rewrite the stable system prefix or invalidate prompt cache reuse.
    assert before.stable_prefix_sha256 == after.stable_prefix_sha256
    assert "fixture.read" not in before.active_capabilities
    assert "fixture.read" in after.active_capabilities


def test_catalog_initial_and_ceiling_invariants_fail_closed() -> None:
    installed = CapabilityPack(_pack_definition(), {})
    blocked = CapabilityPack(
        CapabilityPackDefinition(
            pack_id="blocked-pack",
            domains=("blocked",),
            description="Installed but outside the environment ceiling.",
        ),
        {},
    )

    try:
        CapabilityPackRegistry((installed,), allowed_pack_ids=("missing-pack",))
    except ValueError as exc:
        assert "not installed" in str(exc)
    else:
        raise AssertionError("an allowed pack must be installed")

    try:
        CapabilityPackRegistry((installed,), initial_pack_ids=("missing-pack",))
    except ValueError as exc:
        assert "not installed" in str(exc)
    else:
        raise AssertionError("an initial pack must be installed")

    try:
        CapabilityPackRegistry(
            (installed, blocked),
            allowed_pack_ids=("fixture-pack",),
            initial_pack_ids=("blocked-pack",),
        )
    except ValueError as exc:
        assert "not allowed" in str(exc)
    else:
        raise AssertionError("an initial pack must remain inside the ceiling")

    valid = CapabilityPackRegistry(
        (installed, blocked),
        allowed_pack_ids=("fixture-pack",),
        initial_pack_ids=("fixture-pack",),
    )
    assert set(valid.active_pack_ids) <= set(valid.allowed_pack_ids)
    assert set(valid.allowed_pack_ids) <= set(valid.installed_pack_ids)


def test_disallowed_dependency_activation_is_atomic() -> None:
    base = _pack_definition()
    dependent = CapabilityPackDefinition(
        pack_id="dependent-pack",
        domains=("fixture",),
        description="Depends on a base pack outside the ceiling.",
        dependencies=("fixture-pack",),
    )
    registry = CapabilityPackRegistry(
        (CapabilityPack(base, {}), CapabilityPack(dependent, {})),
        allowed_pack_ids=("dependent-pack",),
    )

    try:
        registry.activate_pack("dependent-pack")
    except ValueError as exc:
        assert "dependency is not allowed" in str(exc)
    else:
        raise AssertionError("a disallowed dependency must block activation")

    assert registry.active_pack_ids == ()


def test_deactivated_task_pack_does_not_reactivate_on_context_projection() -> None:
    registry = CapabilityPackRegistry(
        (CapabilityPack(_pack_definition(), {}),),
    )
    task = TaskSpec(
        task_id="task-deactivated-catalog",
        objective="Project the deactivated catalog.",
        capability_packs=("fixture-pack",),
    )

    assert "fixture.read" in {
        item.capability_id for item in registry.capabilities_for_task(task)
    }
    registry.deactivate_pack("fixture-pack")
    projected = registry.capabilities_for_task(task)

    assert "fixture.read" not in {item.capability_id for item in projected}
    assert registry.active_pack_ids == ()
