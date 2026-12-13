from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    CapabilityPackRegistry,
)
from netsec_agent_framework.runtime_v3.capability_packs import CapabilityPack  # noqa: E402
from netsec_control_plane.runtime_v3_bundle import default_capability_packs  # noqa: E402
from netsec_control_plane.runtime_v3_environment import (  # noqa: E402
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
    )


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
    ]
    assert [
        item.capability_id
        for item in registry.capabilities_for_task(task, include_hidden=True)
    ] == ["capability.search", "mutation.verify_cleanup"]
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
