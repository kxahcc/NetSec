from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    CapabilityPackRegistry,
)
from netsec_agent_framework.runtime_v3.capability_packs import CapabilityPack  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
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
    assert CapabilityPackDefinition.model_validate_json(
        definition.model_dump_json()
    ) == definition


def test_search_activates_a_pack_for_the_next_context() -> None:
    definition = _pack_definition()
    registry = CapabilityPackRegistry(
        (
            CapabilityPack(
                definition,
                {
                    CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: {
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
        "capability.search"
    ]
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
    assert registry.active_pack_ids == ("fixture-pack",)
    assert "fixture.read" in {
        item.capability_id for item in registry.capabilities_for_task(task)
    }
