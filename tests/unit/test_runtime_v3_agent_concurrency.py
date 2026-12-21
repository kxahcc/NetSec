from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentInstanceEventStore,
    AgentKernel,
    ArtifactStore,
    CapabilityRegistry,
    EvidenceLedger,
    InMemoryApprovalGate,
    InProcessDelegationPort,
    LeaseConflict,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    ToolRuntime,
    default_runtime_v3_domain_agents,
    default_runtime_v3_harness_registry,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    DelegationBudget,
    DelegationRequest,
    EffectClass,
    EvidenceRef,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    MutationRecord,
    Observation,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class _AcceptedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


def _parent_task(*, target: str = "https://target.test") -> TaskSpec:
    registry = default_runtime_v3_harness_registry()
    return registry.apply_task(
        TaskSpec(
            task_id="parent-task",
            objective="Coordinate an authorized assessment.",
            task_type="web",
            target=target,
        ),
        agent_role="web_security_analyst",
        preset_id="assessment",
        target_context="live",
        continuity_mode="sustained",
    ).model_copy(update={"agent_instance_id": "run-1-root"})


def _finish_model():
    class ChildModel:
        def __init__(self) -> None:
            self.actions = [
                AgentAction(kind=ActionKind.REFLECT, reflection="bounded child reasoning"),
                AgentAction(kind=ActionKind.FINISH, finish_reason="child complete"),
            ]

        def decide(self, context, capabilities):
            del context, capabilities
            return self.actions.pop(0)

    return ChildModel()


def test_child_agent_events_are_written_to_parent_run_without_ending_it(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "events.sqlite3")
    parent = _parent_task()
    store.create_run("run-1", parent)
    lease = store.acquire_lease("run-1", "worker-a", ttl_seconds=300)
    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"task_id": parent.task_id},
        idempotency_key="run-started",
        lease=lease,
    )
    port = InProcessDelegationPort(
        model=_finish_model(),
        tools=None,
        capabilities=(),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=default_runtime_v3_harness_registry(),
        evidence_ledger=EvidenceLedger(),
    )

    result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Analyze the authorized fixture.",
        ),
        task=parent,
        run_id="run-1",
        step=2,
        depth=1,
        budget=DelegationBudget(max_steps=4, remaining_parent_steps=4),
        observations=(),
        event_store=store,
        lease=lease,
    )

    events = store.events("run-1")
    child_events = [
        event for event in events if event.correlation_id == result.agent_instance_id
    ]
    child_types = [event.event_type for event in child_events]
    assert result.status == "completed"
    assert RunEventType.AGENT_INSTANCE_STARTED in child_types
    assert RunEventType.AGENT_INSTANCE_COMPLETED in child_types
    assert RunEventType.RUN_FINISHED not in child_types
    assert all(
        event.payload.get("agent_instance_id") == result.agent_instance_id
        for event in child_events
    )
    assert store.run_row("run-1")["status"] == RunStatus.RUNNING.value
    store.release_lease(lease)
    store.close()


def test_parent_run_restore_filters_child_agent_observations(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "restore-isolation.sqlite3")
    parent = _parent_task()
    store.create_run("run-1", parent)
    lease = store.acquire_lease("run-1", "worker-a", ttl_seconds=300)
    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"task_id": parent.task_id},
        idempotency_key="run-started",
        lease=lease,
    )
    port = InProcessDelegationPort(
        model=_finish_model(),
        tools=None,
        capabilities=(),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=default_runtime_v3_harness_registry(),
    )
    port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Produce child observations.",
        ),
        task=parent,
        run_id="run-1",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=3, remaining_parent_steps=3),
        observations=(),
        event_store=store,
        lease=lease,
    )
    captured: list[ModelVisibleContext] = []

    class ParentModel:
        def decide(self, context, capabilities):
            del capabilities
            captured.append(context)
            return AgentAction(kind=ActionKind.FINISH, finish_reason="parent done")

    parent_result = AgentKernel(
        model=ParentModel(),
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        evidence_ledger=EvidenceLedger(),
        event_store=store,
        lease=lease,
        max_steps=2,
    ).run(parent, run_id="run-1")

    assert parent_result.status == RunStatus.SUCCEEDED
    assert captured[0].history == ()
    assert captured[0].latest_observations == ()
    store.release_lease(lease)
    store.close()


def test_child_event_writes_are_fenced_by_parent_run_lease(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "lease-fence.sqlite3")
    parent = _parent_task()
    store.create_run("run-1", parent)
    original = store.acquire_lease("run-1", "worker-a", ttl_seconds=300)
    store.release_lease(original)
    takeover = store.acquire_lease("run-1", "worker-b", ttl_seconds=300)
    child_id = "run-1-agent-fenced"
    scoped = AgentInstanceEventStore(
        parent_store=store,
        parent_run_id="run-1",
        agent_instance_id=child_id,
        parent_agent_instance_id="run-1-root",
        lease=original,
    )
    scoped.create_run(child_id, parent)

    with pytest.raises(LeaseConflict):
        scoped.append_event(
            child_id,
            RunEventType.RUN_STARTED,
            {"task_id": parent.task_id},
            idempotency_key="started",
        )
    assert store.run_row("run-1")["status"] == RunStatus.PLANNED.value
    store.release_lease(takeover)
    store.close()


def test_parent_cancellation_is_propagated_to_child_agent_loop() -> None:
    class NeverCalledModel:
        def __init__(self) -> None:
            self.called = False

        def decide(self, context, capabilities):
            del context, capabilities
            self.called = True
            return AgentAction(kind=ActionKind.FINISH, finish_reason="should not run")

    model = NeverCalledModel()
    checks: list[tuple[str, int]] = []
    port = InProcessDelegationPort(
        model=model,
        tools=None,
        capabilities=(),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=default_runtime_v3_harness_registry(),
    )

    def control_check(run_id: str, step: int) -> str | None:
        checks.append((run_id, step))
        return "cancel"

    result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Analyze the authorized fixture.",
        ),
        task=_parent_task(),
        run_id="run-1",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=3, remaining_parent_steps=3),
        observations=(),
        control_check=control_check,
    )

    assert result.status == "cancelled"
    assert result.blocking_reason == "cancelled"
    assert model.called is False
    assert checks == [("run-1", 0)]


def test_child_evidence_is_bound_into_shared_ledger_and_parent_receipt() -> None:
    ledger = EvidenceLedger()

    class EvidenceTools:
        def execute(self, run_id, step, action, task):
            del action, task
            observation_id = f"obs-{run_id}-{step}-fixture-read"
            return Observation(
                observation_id=observation_id,
                run_id=run_id,
                step=step,
                kind="fixture_read",
                status="ok",
                source_capability="fixture.read",
                target="https://target.test",
                summary="fixture evidence",
                evidence_refs=(
                    EvidenceRef(
                        evidence_id="evidence-child",
                        observation_id=observation_id,
                        target="https://target.test",
                        kind="fixture_read",
                        summary="fixture evidence",
                    ),
                ),
            )

    class ToolModel:
        def __init__(self) -> None:
            self.actions = [
                AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="fixture.read",
                    arguments={},
                ),
                AgentAction(kind=ActionKind.FINISH, finish_reason="evidence ready"),
            ]

        def decide(self, context, capabilities):
            del context, capabilities
            return self.actions.pop(0)

    capability = CapabilityDescriptor(
        capability_id="fixture.read",
        domains=("fixture",),
        description="Read fixture evidence.",
        provider_chain=(CapabilityProviderKind.INTERNAL_SERVICE,),
    )
    port = InProcessDelegationPort(
        model=ToolModel(),
        tools=EvidenceTools(),
        capabilities=(capability,),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=default_runtime_v3_harness_registry(),
        evidence_ledger=ledger,
    )
    child_result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Produce one evidence-bound child result.",
        ),
        task=_parent_task(),
        run_id="run-1",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=4, remaining_parent_steps=4),
        observations=(),
    )
    assert child_result.evidence_refs == ("evidence-child",)
    assert ledger.evidence("evidence-child").target == "https://target.test"

    class ReturningPort:
        def delegate(self, **kwargs):
            del kwargs
            return child_result

    parent_model = _finish_model()
    parent_model.actions = [
        AgentAction(
            kind=ActionKind.DELEGATE,
            role="cryptography_analyst",
            objective="Return the child evidence receipt.",
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="receipt consumed"),
    ]
    parent_result = AgentKernel(
        model=parent_model,
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        evidence_ledger=ledger,
        delegation_port=ReturningPort(),
        max_steps=3,
    ).run(_parent_task(), run_id="run-parent-evidence")
    receipt = next(
        item for item in parent_result.observations if item.kind == "delegation_result"
    )
    assert [item.evidence_id for item in receipt.evidence_refs] == ["evidence-child"]


def test_same_target_mutations_are_serialized_across_agent_instances(
    tmp_path: Path,
) -> None:
    entered = threading.Event()
    release = threading.Event()
    calls: list[str] = []
    state = ["baseline"]

    def handler(arguments, task, provider):
        del arguments, task, provider
        calls.append("write")
        entered.set()
        assert release.wait(timeout=5)
        state[0] = "changed" if state[0] == "baseline" else "baseline"
        return {
            "kind": "fixture",
            "status": "ok",
            "target": "https://target.test",
            "summary": "mutation applied",
            "payload": {"state": state[0]},
        }

    def read_handler(arguments, task, provider):
        del arguments, task, provider
        return {
            "kind": "fixture",
            "status": "ok",
            "target": "https://target.test",
            "summary": "baseline state",
            "payload": {"state": state[0]},
        }

    capabilities = (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("fixture",),
            description="Read fixture state.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            effect_class=EffectClass.READ_ONLY,
            metadata={"concurrency_safe": True},
        ),
        CapabilityDescriptor(
            capability_id="fixture.write",
            domains=("fixture",),
            description="Mutate fixture state.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            effect_class=EffectClass.MUTATING,
            scope_type="network",
            supports_cleanup=True,
            metadata={"requires_cleanup": True, "concurrency_safe": True},
        ),
    )
    registry = CapabilityRegistry(
        capabilities,
        {CapabilityProviderKind.PYTHON_RUNTIME: handler},
    )
    registry.register_handler(
        "fixture.read",
        CapabilityProviderKind.PYTHON_RUNTIME,
        read_handler,
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(("https://target.test",))),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    task = TaskSpec(
        task_id="mutation-lock",
        objective="Serialize same-target mutations.",
        task_type="web",
        target="https://target.test",
    )
    baseline = runtime.execute(
        run_id="agent-a",
        step=0,
        task=task,
        capability_id="fixture.read",
        arguments={"target": task.target},
    )
    assert baseline.status == "ok"

    first: list[Observation] = []
    second: list[Observation] = []
    second_started = threading.Event()

    def first_write() -> None:
        first.append(
            runtime.execute(
                run_id="agent-a",
                step=1,
                task=task,
                capability_id="fixture.write",
                arguments={"target": task.target},
            )
        )

    def second_write() -> None:
        second_started.set()
        second.append(
            runtime.execute(
                run_id="agent-b",
                step=1,
                task=task,
                capability_id="fixture.write",
                arguments={"target": task.target},
            )
        )

    first_thread = threading.Thread(target=first_write)
    second_thread = threading.Thread(target=second_write)
    first_thread.start()
    assert entered.wait(timeout=5)
    second_thread.start()
    assert second_started.wait(timeout=5)
    time.sleep(0.05)
    assert calls == ["write"]
    assert not second
    release.set()
    first_thread.join(timeout=5)
    second_thread.join(timeout=5)

    assert calls == ["write", "write"]
    assert first[0].payload["mutation_state"] == "cleanup_pending"
    assert second[0].status == "ok"
    assert second[0].payload["cleanup_for"] == first[0].payload["mutation_id"]

    third = runtime.execute(
        run_id="agent-c",
        step=2,
        task=task,
        capability_id="fixture.write",
        arguments={"target": task.target},
    )
    assert third.status == "blocked"
    assert "read-only readback" in third.summary

    readback = runtime.execute(
        run_id="agent-c",
        step=3,
        task=task,
        capability_id="fixture.read",
        arguments={"target": task.target},
    )
    assert readback.payload.get("cleanup_verified") is True

    after_readback = runtime.execute(
        run_id="agent-d",
        step=4,
        task=task,
        capability_id="fixture.write",
        arguments={"target": task.target},
    )
    assert after_readback.status == "ok"
    assert calls == ["write", "write", "write"]


def test_delegate_many_runs_independent_children_concurrently_in_one_run(
    tmp_path: Path,
) -> None:
    barrier = threading.Barrier(2, timeout=5)

    class BarrierModel:
        def decide(self, context, capabilities):
            del context, capabilities
            barrier.wait()
            return AgentAction(kind=ActionKind.FINISH, finish_reason="parallel done")

    store = RuntimeV3SQLiteStore(tmp_path / "parallel.sqlite3")
    parent = _parent_task()
    store.create_run("run-1", parent)
    lease = store.acquire_lease("run-1", "parallel-worker", ttl_seconds=300)
    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"task_id": parent.task_id},
        idempotency_key="run-started",
        lease=lease,
    )
    port = InProcessDelegationPort(
        model=_finish_model(),
        tools=None,
        capabilities=(),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=default_runtime_v3_harness_registry(),
        model_for_instance=lambda spec: BarrierModel(),
    )
    results = port.delegate_many(
        requests=(
            DelegationRequest(
                role="cryptography_analyst",
                objective="Analyze one independent read-only subtask.",
            ),
            DelegationRequest(
                role="reconnaissance_analyst",
                objective="Analyze another independent read-only subtask.",
            ),
        ),
        task=parent,
        run_id="run-1",
        step=4,
        depth=1,
        budget=DelegationBudget(max_steps=3, remaining_parent_steps=3),
        observations=(),
        event_store=store,
        lease=lease,
        max_workers=2,
    )

    assert len(results) == 2
    assert all(item.status == "completed" for item in results)
    assert len({item.agent_instance_id for item in results}) == 2
    events = store.events("run-1")
    assert sum(
        event.event_type is RunEventType.AGENT_INSTANCE_STARTED for event in events
    ) == 2
    assert sum(
        event.event_type is RunEventType.AGENT_INSTANCE_COMPLETED for event in events
    ) == 2
    assert store.run_row("run-1")["status"] == RunStatus.RUNNING.value
    store.release_lease(lease)
    store.close()


def test_parent_kernel_blocks_success_for_child_pending_mutation() -> None:
    class PendingMutationTools:
        def pending_mutations(self) -> tuple[MutationRecord, ...]:
            return (
                MutationRecord(
                    mutation_id="mutation-child-pending",
                    capability_id="fixture.write",
                    target="https://target.test",
                    state="cleanup_pending",
                    mutation_observation_id="obs-child-write",
                ),
            )

    class FinishModel:
        def decide(self, context, capabilities):
            del context, capabilities
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    result = AgentKernel(
        model=FinishModel(),
        tools=PendingMutationTools(),
        capabilities=(),
        verifier=_AcceptedVerifier(),
        max_steps=2,
    ).run(
        TaskSpec(
            task_id="parent-pending-mutation",
            objective="Do not succeed while child cleanup is pending.",
            task_type="web",
            target="https://target.test",
        ),
        run_id="run-parent-pending",
    )

    assert result.status == RunStatus.PARTIAL
    assert result.reason == TerminationReason.BUDGET_EXHAUSTED
