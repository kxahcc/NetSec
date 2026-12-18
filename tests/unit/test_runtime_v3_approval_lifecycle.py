from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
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
    TerminationReason,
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
        self.read_calls = 0

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        self.calls += 1
        return Observation(
            observation_id=(
                f"obs-{run_id}-{step}-mutate-{self.calls - 1}"
            ),
            run_id=run_id,
            step=step,
            kind="mutation",
            summary="mutation applied",
        )


def _capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("fixture",),
            description="Read the target baseline.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="none",
            requires_scope=False,
            effect_class=EffectClass.READ_ONLY,
        ),
        CapabilityDescriptor(
            capability_id="fixture.write",
            domains=("fixture",),
            description="Apply a mutation.",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            scope_type="none",
            requires_scope=False,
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
        {},
    )

    def read_handler(arguments, task, provider):
        del arguments, provider
        tools.read_calls += 1
        return Observation(
            observation_id=f"obs-read-{tools.read_calls}",
            run_id="pending",
            step=0,
            kind="fixture_read",
            status="ok",
            summary="baseline observed",
            target=task.target,
        )

    registry.register_handler(
        "fixture.read",
        CapabilityProviderKind.PYTHON_RUNTIME,
        read_handler,
    )
    registry.register_handler(
        "fixture.write",
        CapabilityProviderKind.PYTHON_RUNTIME,
        lambda arguments, task, provider: tools.execute(
            "unused",
            0,
            AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
            task,
        ),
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
        max_steps=8,
    )


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-approval",
        objective="Apply an approved mutation.",
        task_type="general",
        target="https://target.test",
    )


def test_approval_request_decision_and_resume_are_durable(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "approval.sqlite3")
    first_tools = MutationTools()
    first_kernel = _kernel(
        _runtime(tmp_path, first_tools),
        QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.ASK, question="Wait for approval?"),
            ]
        ),
        store,
    )
    paused = first_kernel.run(_task(), run_id="run-approval")
    assert paused.status == RunStatus.PAUSED
    assert first_tools.calls == 0
    approval_observation = next(
        item for item in paused.observations if item.kind == "approval"
    )
    approval_id = str(approval_observation.payload["approval_id"])
    assert approval_observation.payload["approval_scope_hash"]
    assert approval_observation.payload["approval_expires_at"]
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


def test_pending_approval_pauses_before_any_next_model_action(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "approval-pause.sqlite3")
    tools = MutationTools()
    result = _kernel(
        _runtime(tmp_path, tools),
        QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
            ]
        ),
        store,
    ).run(_task(), run_id="run-approval-pause")

    assert result.status == RunStatus.PAUSED
    assert result.reason == TerminationReason.AWAITING_APPROVAL
    assert tools.calls == 0
    last = store.events("run-approval-pause")[-1]
    assert last.event_type == RunEventType.RUN_PAUSED
    assert last.payload["reason"] == "awaiting_approval"


def test_preauthorized_environment_auto_approves_with_durable_audit(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "auto-approval.sqlite3")
    tools = MutationTools()
    result = _kernel(
        _runtime(tmp_path, tools, auto_approve=True),
        QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.ASK, question="Pause after execution."),
            ]
        ),
        store,
    ).run(_task(), run_id="run-auto-approval")

    assert result.status == RunStatus.PAUSED
    assert tools.calls == 1
    assert tools.read_calls == 1
    approval = next(
        item for item in result.observations if "approval_id" in item.payload
    )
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


def test_approval_expiry_is_stable_and_cannot_be_bypassed() -> None:
    now = [datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)]
    gate = InMemoryApprovalGate(clock=lambda: now[0])
    first = gate.request(
        action_hash="action",
        target="https://target.test",
        risk="high",
        scope_hash="scope",
        ttl_seconds=5,
    )
    repeated = gate.request(
        action_hash="action",
        target="https://target.test",
        risk="high",
        scope_hash="scope",
        ttl_seconds=60,
    )

    assert repeated.expires_at == first.expires_at
    now[0] += timedelta(seconds=6)
    expired = gate.request(
        action_hash="action",
        target="https://target.test",
        risk="high",
        scope_hash="scope",
        ttl_seconds=60,
    )
    decision = gate.decide(first.approval_id, approved=True)

    assert expired.status == "expired"
    assert decision.status == "expired"
    assert decision.scope_hash == "scope"
    assert decision.expires_at == first.expires_at


def test_restored_approval_preserves_scope_identity_and_expiry() -> None:
    expiry = datetime(2026, 12, 11, 12, 5, tzinfo=timezone.utc)
    gate = InMemoryApprovalGate(
        clock=lambda: datetime(2026, 12, 11, 12, 1, tzinfo=timezone.utc)
    )
    approval_id = InMemoryApprovalGate.approval_id(
        "action", "https://target.test", "high", "scope"
    )
    gate.restore(
        approval_id,
        "pending",
        action_hash="action",
        target="https://target.test",
        risk="high",
        scope_hash="scope",
        expires_at=expiry,
    )

    decision = gate.decide(approval_id, approved=True)

    assert decision.status == "approved"
    assert decision.scope_hash == "scope"
    assert decision.expires_at == expiry


def test_repeated_mutation_action_uses_step_scoped_ids_without_event_conflict(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "repeated-mutation.sqlite3")
    result = _kernel(
        _runtime(tmp_path, MutationTools(), auto_approve=True),
        QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.write"),
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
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
