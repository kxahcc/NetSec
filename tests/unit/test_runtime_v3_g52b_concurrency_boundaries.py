from __future__ import annotations

import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    CapabilityRegistry,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    TargetExecutionGate,
    ToolRuntime,
)
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


def _descriptors() -> tuple[CapabilityDescriptor, ...]:
    return (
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


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-target-lock",
        objective="Serialize target state transitions.",
        task_type="web",
        target="https://target.test",
    )


def _runtime(
    tmp_path: Path,
    read_handler: Any,
    write_handler: Any,
    *,
    target_gate: TargetExecutionGate | None = None,
) -> ToolRuntime:
    registry = CapabilityRegistry(
        _descriptors(),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: {},
        },
    )
    registry.register_handler(
        "fixture.read",
        CapabilityProviderKind.PYTHON_RUNTIME,
        read_handler,
    )
    registry.register_handler(
        "fixture.write",
        CapabilityProviderKind.PYTHON_RUNTIME,
        write_handler,
    )
    return ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
        target_gate=target_gate,
    )


def test_readback_waits_for_same_target_rollback_before_verification(
    tmp_path: Path,
) -> None:
    state = {"value": b"state=0"}
    rollback_entered = threading.Event()
    release_rollback = threading.Event()
    read_entered = threading.Event()
    read_lock_requested = threading.Event()

    def read_handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del arguments, task, provider
        read_entered.set()
        return {
            "kind": "fixture_state",
            "status": "ok",
            "summary": "fixture read",
            "payload": {"body": state["value"]},
        }

    def write_handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del task, provider
        requested = str(arguments.get("value") or "")
        if requested == "blocked-restore":
            rollback_entered.set()
            assert release_rollback.wait(timeout=10)
            state["value"] = b"state=0"
        else:
            state["value"] = requested.encode("utf-8")
        return {
            "kind": "fixture_mutation",
            "status": "ok",
            "summary": "fixture write",
            "payload": {"body": state["value"]},
        }

    runtime = _runtime(tmp_path, read_handler, write_handler)
    task = _task()
    baseline = runtime.execute(
        run_id="run-lock",
        step=0,
        task=task,
        capability_id="fixture.read",
        arguments={"target": task.target},
    )
    changed = runtime.execute(
        run_id="run-lock",
        step=1,
        task=task,
        capability_id="fixture.write",
        arguments={"target": task.target, "value": "state=1"},
    )
    assert baseline.status == changed.status == "ok"
    read_entered.clear()

    original_shared = runtime.target_gate.shared

    def tracked_shared(target: str):
        read_lock_requested.set()
        return original_shared(target)

    runtime.target_gate.shared = tracked_shared

    rollback_results = []
    readback_results = []

    def rollback_call() -> None:
        rollback_results.append(
            runtime.execute(
                run_id="run-lock",
                step=2,
                task=task,
                capability_id="fixture.write",
                arguments={"target": task.target, "value": "blocked-restore"},
            )
        )

    def readback_call() -> None:
        readback_results.append(
            runtime.execute(
                run_id="run-lock",
                step=3,
                task=task,
                capability_id="fixture.read",
                arguments={"target": task.target},
            )
        )

    rollback_thread = threading.Thread(target=rollback_call)
    readback_thread = threading.Thread(target=readback_call)
    rollback_thread.start()
    try:
        assert rollback_entered.wait(timeout=5)
        readback_thread.start()
        assert read_lock_requested.wait(timeout=5)
        assert read_entered.is_set() is False
    finally:
        release_rollback.set()
        rollback_thread.join(timeout=5)
        readback_thread.join(timeout=5)

    assert len(rollback_results) == 1
    assert len(readback_results) == 1
    assert rollback_results[0].payload["cleanup_for"] == changed.payload["mutation_id"]
    assert readback_results[0].payload.get("cleanup_verified") is True
    assert runtime.pending_mutations() == ()


def test_shared_target_gate_serializes_separate_runtime_instances(
    tmp_path: Path,
) -> None:
    gate = TargetExecutionGate()
    first_entered = threading.Event()
    second_entered = threading.Event()
    second_lock_requested = threading.Event()
    release_first = threading.Event()

    def read_handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del arguments, task, provider
        return {
            "kind": "fixture_state",
            "status": "ok",
            "summary": "fixture read",
            "payload": {"body": b"state=0"},
        }

    def first_write(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del arguments, task, provider
        first_entered.set()
        assert release_first.wait(timeout=10)
        return {
            "kind": "fixture_mutation",
            "status": "ok",
            "summary": "first write",
            "payload": {"body": b"state=1"},
        }

    def second_write(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del arguments, task, provider
        second_entered.set()
        return {
            "kind": "fixture_mutation",
            "status": "ok",
            "summary": "second write",
            "payload": {"body": b"state=2"},
        }

    first = _runtime(
        tmp_path / "first",
        read_handler,
        first_write,
        target_gate=gate,
    )
    second = _runtime(
        tmp_path / "second",
        read_handler,
        second_write,
        target_gate=gate,
    )
    task = _task()
    for runtime, run_id in ((first, "run-a"), (second, "run-b")):
        baseline = runtime.execute(
            run_id=run_id,
            step=0,
            task=task,
            capability_id="fixture.read",
            arguments={"target": task.target},
        )
        assert baseline.status == "ok"

    first_results = []
    second_results = []
    first_thread = threading.Thread(
        target=lambda: first_results.append(
            first.execute(
                run_id="run-a",
                step=1,
                task=task,
                capability_id="fixture.write",
                arguments={"target": task.target},
            )
        )
    )
    second_thread = threading.Thread(
        target=lambda: second_results.append(
            second.execute(
                run_id="run-b",
                step=1,
                task=task,
                capability_id="fixture.write",
                arguments={"target": task.target},
            )
        )
    )
    first_thread.start()
    try:
        assert first_entered.wait(timeout=5)
        original_exclusive = gate.exclusive

        def tracked_exclusive(target: str):
            second_lock_requested.set()
            return original_exclusive(target)

        gate.exclusive = tracked_exclusive
        second_thread.start()
        assert second_lock_requested.wait(timeout=5)
        assert second_entered.is_set() is False
    finally:
        release_first.set()
        first_thread.join(timeout=5)
        second_thread.join(timeout=5)

    assert len(first_results) == 1
    assert len(second_results) == 1
    assert second_entered.is_set() is True


def test_runtime_manager_shares_one_target_gate_across_production_runs(
    tmp_path: Path,
) -> None:
    status = SimpleNamespace(
        configured=True,
        provider="provider-a",
        model="model-a",
        base_url="https://provider-a.test/v1",
        api_path="/chat/completions",
        auth_env="PROVIDER_A_KEY",
        backend="openai",
    )
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: status,
        secret_provider=lambda: {},
        provider_factory=lambda _status: SimpleNamespace(),
    )
    request = RuntimeV3RunRequest(
        objective="Share target arbitration across runs.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
    )
    first_task = manager._task_for("run-shared-gate-a", request)
    second_task = manager._task_for("run-shared-gate-b", request)

    first_bundle = manager._production_bundle(first_task, request)
    second_bundle = manager._production_bundle(second_task, request)

    assert first_bundle.tools.runtime.target_gate is manager.target_execution_gate
    assert second_bundle.tools.runtime.target_gate is manager.target_execution_gate
    manager.store.close()
