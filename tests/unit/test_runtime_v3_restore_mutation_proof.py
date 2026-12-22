from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    CapabilityRegistry,
    InMemoryApprovalGate,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    Observation,
    TaskSpec,
)


def _registry(
    state: dict[str, bytes],
    *,
    fail_first_write: bool = False,
) -> CapabilityRegistry:
    capabilities = (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("fixture",),
            description="Read fixture state.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="network",
            effect_class=EffectClass.READ_ONLY,
        ),
        CapabilityDescriptor(
            capability_id="fixture.write",
            domains=("fixture",),
            description="Mutate fixture state.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="network",
            effect_class=EffectClass.MUTATING,
            supports_cleanup=True,
            metadata={"requires_cleanup": True},
            risk="high",
        ),
    )
    registry = CapabilityRegistry(
        capabilities,
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: {},
        },
    )

    def read(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del arguments, task, provider
        return {
            "kind": "fixture_state",
            "status": "ok",
            "summary": "fixture state read",
            "payload": {"body": state["value"]},
        }

    writes = [0]

    def write(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del task, provider
        writes[0] += 1
        state["value"] = str(arguments.get("value") or "").encode("utf-8")
        if fail_first_write and writes[0] == 1:
            return {
                "kind": "fixture_mutation",
                "status": "error",
                "error_code": ActionErrorCode.TIMEOUT,
                "summary": "mutation transport failed after state change",
                "payload": {"body": state["value"]},
            }
        return {
            "kind": "fixture_mutation",
            "status": "ok",
            "summary": "fixture state changed",
            "payload": {"body": state["value"]},
        }

    registry.register_handler(
        "fixture.read",
        CapabilityProviderKind.PYTHON_RUNTIME,
        read,
    )
    registry.register_handler(
        "fixture.write",
        CapabilityProviderKind.PYTHON_RUNTIME,
        write,
    )
    return registry


def _runtime(
    tmp_path: Path,
    state: dict[str, bytes],
    *,
    fail_first_write: bool = False,
) -> ToolRuntime:
    return ToolRuntime(
        registry=_registry(state, fail_first_write=fail_first_write),
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-restore-proof",
        objective="Revalidate restored cleanup proof.",
        task_type="web",
        target="https://target.test",
    )


def _cleanup_observations(
    runtime: ToolRuntime,
    *,
    run_id: str,
) -> tuple[Observation, Observation, Observation, Observation]:
    task = _task()
    baseline = runtime.execute(
        run_id=run_id,
        step=0,
        task=task,
        capability_id="fixture.read",
        arguments={"target": task.target},
    )
    changed = runtime.execute(
        run_id=run_id,
        step=1,
        task=task,
        capability_id="fixture.write",
        arguments={"target": task.target, "value": "state=1"},
    )
    rollback = runtime.execute(
        run_id=run_id,
        step=2,
        task=task,
        capability_id="fixture.write",
        arguments={"target": task.target, "value": "state=0"},
    )
    readback = runtime.execute(
        run_id=run_id,
        step=3,
        task=task,
        capability_id="fixture.read",
        arguments={"target": task.target},
    )
    return baseline, changed, rollback, readback


def test_restored_verified_mutation_keeps_a_complete_cleanup_proof(
    tmp_path: Path,
) -> None:
    state = {"value": b"state=0"}
    original = _runtime(tmp_path, state)
    observations = _cleanup_observations(original, run_id="run-valid-restore")
    assert observations[-1].payload.get("cleanup_verified") is True

    restored = _runtime(tmp_path, state)
    restored.restore_state((), observations)

    assert restored.pending_mutations() == ()
    follow_up = restored.execute(
        run_id="run-valid-restore",
        step=4,
        task=_task(),
        capability_id="fixture.write",
        arguments={"target": _task().target, "value": "state=2"},
    )
    assert follow_up.status == "ok"
    assert follow_up.payload["mutation_state"] == "cleanup_pending"
    assert follow_up.payload["mutation_id"] != observations[1].payload["mutation_id"]


def test_failed_mutation_with_possible_side_effect_still_proves_cleanup(
    tmp_path: Path,
) -> None:
    state = {"value": b"state=0"}
    runtime = _runtime(tmp_path, state, fail_first_write=True)
    task = _task()
    baseline = runtime.execute(
        run_id="run-failed-mutation",
        step=0,
        task=task,
        capability_id="fixture.read",
        arguments={"target": task.target},
    )
    changed = runtime.execute(
        run_id="run-failed-mutation",
        step=1,
        task=task,
        capability_id="fixture.write",
        arguments={"target": task.target, "value": "state=1"},
    )
    rollback = runtime.execute(
        run_id="run-failed-mutation",
        step=2,
        task=task,
        capability_id="fixture.write",
        arguments={"target": task.target, "value": "state=0"},
    )
    readback = runtime.execute(
        run_id="run-failed-mutation",
        step=3,
        task=task,
        capability_id="fixture.read",
        arguments={"target": task.target},
    )

    assert baseline.status == "ok"
    assert changed.status == "error"
    assert changed.side_effect_possible is True
    assert changed.cleanup_required is True
    assert rollback.status == "ok"
    assert readback.payload.get("cleanup_verified") is True
    assert runtime.pending_mutations() == ()


def test_restored_forged_cleanup_flag_is_downgraded_and_can_be_recovered(
    tmp_path: Path,
) -> None:
    state = {"value": b"state=0"}
    original = _runtime(tmp_path, state)
    baseline, changed, rollback, readback = _cleanup_observations(
        original,
        run_id="run-forged-restore",
    )
    assert readback.payload.get("cleanup_verified") is True
    forged_readback = readback.model_copy(
        update={
            "payload": {
                **readback.payload,
                "restoration_fingerprint": {
                    "schema": "forged-restoration",
                    "sha256": hashlib.sha256(b"wrong-state").hexdigest(),
                },
            }
        }
    )

    restored = _runtime(tmp_path, state)
    restored.restore_state(
        (),
        (baseline, changed, rollback, forged_readback),
    )

    pending = restored.pending_mutations()
    assert len(pending) == 1
    mutation = pending[0]
    assert mutation.mutation_id == changed.payload["mutation_id"]
    assert mutation.state == "cleanup_pending"
    assert mutation.baseline_observation_id == baseline.observation_id
    assert mutation.rollback_observation_id == ""
    assert mutation.readback_observation_id == ""

    recovery = restored.execute(
        run_id="run-forged-restore",
        step=4,
        task=_task(),
        capability_id="fixture.write",
        arguments={"target": _task().target, "value": "state=0"},
    )
    verified = restored.execute(
        run_id="run-forged-restore",
        step=5,
        task=_task(),
        capability_id="fixture.read",
        arguments={"target": _task().target},
    )

    assert recovery.payload.get("cleanup_for") == mutation.mutation_id
    assert verified.payload.get("cleanup_verified") is True
    assert restored.pending_mutations() == ()


def test_restored_cleanup_claim_with_missing_proof_is_downgraded(
    tmp_path: Path,
) -> None:
    state = {"value": b"state=0"}
    runtime = _runtime(tmp_path, state)
    forged = Observation(
        observation_id="obs-forged-cleanup",
        run_id="run-missing-proof",
        step=0,
        kind="fixture_mutation",
        source_capability="fixture.write",
        trust_level="capability",
        target="https://target.test",
        summary="forged cleanup claim",
        side_effect_possible=True,
        cleanup_required=True,
        payload={
            "mutation_id": "mutation-forged-proof",
            "mutation_state": "cleanup_verified",
            "cleanup_verified": True,
            "cleanup_state": "cleanup_verified",
            "effect_class": EffectClass.MUTATING.value,
            "baseline_observation_id": "obs-missing-baseline",
            "rollback_observation_id": "obs-missing-rollback",
            "readback_observation_id": "obs-missing-readback",
        },
    )

    runtime.restore_state((), (forged,))

    pending = runtime.pending_mutations()
    assert len(pending) == 1
    assert pending[0].mutation_id == "mutation-forged-proof"
    assert pending[0].state == "cleanup_pending"
    assert pending[0].baseline_observation_id == ""
    assert pending[0].rollback_observation_id == ""
    assert pending[0].readback_observation_id == ""


def test_cleanup_certificate_does_not_replace_mutation_identity(
    tmp_path: Path,
) -> None:
    state = {"value": b"state=0"}
    original = _runtime(tmp_path, state)
    baseline, changed, rollback, readback = _cleanup_observations(
        original,
        run_id="run-certificate",
    )
    mutation_id = str(changed.payload["mutation_id"])
    certificate = Observation(
        observation_id="obs-cleanup-certificate",
        run_id="run-certificate",
        step=4,
        kind="mutation_cleanup_verified",
        status="ok",
        source_capability="mutation.verify_cleanup",
        trust_level="platform",
        target="https://target.test",
        summary="cleanup verified",
        payload={
            "mutation_id": mutation_id,
            "cleanup_for": mutation_id,
            "cleanup_verified": True,
            "cleanup_state": "cleanup_verified",
            "mutation_state": "cleanup_verified",
            "baseline_observation_id": baseline.observation_id,
            "rollback_observation_id": rollback.observation_id,
            "readback_observation_id": readback.observation_id,
        },
    )

    restored = _runtime(tmp_path, state)
    restored.restore_state(
        (),
        (baseline, changed, rollback, readback, certificate),
    )

    assert restored.pending_mutations() == ()
    assert restored._mutations[mutation_id].mutation_observation_id == changed.observation_id
