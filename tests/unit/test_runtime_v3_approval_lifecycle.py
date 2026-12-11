from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    CapabilityRegistry,
    InMemoryApprovalGate,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Observation,
    RunEventType,
    RunStatus,
    TaskSpec,
)


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        return self.actions.pop(0)


class MutationTools:
    def __init__(self) -> None:
        self.calls = 0

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        self.calls += 1
        return Observation(
            observation_id=f"obs-mutate-{self.calls - 1}",
            run_id=run_id,
            step=step,
            kind="mutation",
            summary="mutation applied",
        )


def _capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="fixture.write",
            domains=("fixture",),
            description="Apply a mutation.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="none",
            effect_class=EffectClass.MUTATING,
            risk="high",
        ),
    )


def _runtime(
    tmp_path: Path,
    tools: MutationTools,
    *,
    auto_approve: bool = False,
) -> ToolRuntime:
    registry = CapabilityRegistry(
        _capabilities(),
        {
            CapabilityProviderKind.PYTHON_RUNTIME: lambda arguments, task, provider: tools.execute(
                "unused", 0, AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"), task
            )
        },
    )
    return ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(())),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=auto_approve),
    )


def _kernel(runtime: ToolRuntime, model: QueueModel, store: RuntimeV3SQLiteStore) -> AgentKernel:
    return AgentKernel(
        model=model,
        tools=ToolRuntimeAdapter(runtime),
        capabilities=runtime.registry.capabilities_for_task(_task()),
        event_store=store,
        max_steps=4,
    )


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-approval",
        objective="Apply an approved mutation.",
        task_type="general",
    )


def test_approval_request_decision_and_resume_are_durable(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "approval.sqlite3")
    first_tools = MutationTools()
    first_kernel = _kernel(
        _runtime(tmp_path, first_tools),
        QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.ASK, question="Wait for approval?"),
            ]
        ),
        store,
    )
    paused = first_kernel.run(_task(), run_id="run-approval")
    assert paused.status == RunStatus.PAUSED
    assert first_tools.calls == 0
    approval_id = str(paused.observations[0].payload["approval_id"])
    assert paused.observations[0].payload["approval_scope_hash"]
    assert paused.observations[0].payload["approval_expires_at"]
    assert RunEventType.APPROVAL_REQUESTED in {
        event.event_type for event in store.events("run-approval")
    }

    decision = first_kernel.decide_approval(
        "run-approval", approval_id, approved=True
    )
    assert decision.status == "approved"
    assert RunEventType.APPROVAL_DECIDED in {
        event.event_type for event in store.events("run-approval")
    }

    resumed_tools = MutationTools()
    resumed = _kernel(
        _runtime(tmp_path, resumed_tools),
        QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.ASK, question="Pause after apply."),
            ]
        ),
        store,
    ).run(_task(), run_id="run-approval")

    assert resumed.status == RunStatus.PAUSED
    assert resumed_tools.calls == 1


def test_preauthorized_environment_auto_approves_with_durable_audit(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "auto-approval.sqlite3")
    tools = MutationTools()
    result = _kernel(
        _runtime(tmp_path, tools, auto_approve=True),
        QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.ASK, question="Pause after execution."),
            ]
        ),
        store,
    ).run(_task(), run_id="run-auto-approval")

    assert result.status == RunStatus.PAUSED
    assert tools.calls == 1
    approval = result.observations[0]
    assert approval.status == "ok"
    assert approval.payload["approval_status"] == "approved"
    assert approval.payload["approval_source"] == "platform_policy"
    events = store.events("run-auto-approval")
    assert RunEventType.APPROVAL_REQUESTED in {event.event_type for event in events}
    decided = next(
        event for event in events
        if event.event_type == RunEventType.APPROVAL_DECIDED
    )
    assert decided.payload["decision"] == "approved"
    assert decided.payload["source"] == "platform_policy"


def test_repeated_mutation_action_uses_step_scoped_ids_without_event_conflict(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "repeated-mutation.sqlite3")
    result = _kernel(
        _runtime(tmp_path, MutationTools(), auto_approve=True),
        QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.ASK, question="Stop after mutations."),
            ]
        ),
        store,
    ).run(_task(), run_id="run-repeated-mutation")

    assert result.status == RunStatus.PAUSED
    mutation_ids = [
        event.payload["mutation_id"]
        for event in store.events("run-repeated-mutation")
        if event.event_type == RunEventType.MUTATION_STARTED
    ]
    assert len(mutation_ids) == 2
    assert len(set(mutation_ids)) == 2
