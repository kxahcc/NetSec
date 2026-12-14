from __future__ import annotations

import sys
from pathlib import Path
import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    RuntimeV3SQLiteStore,
    TerminalStateConflict,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EffectClass,
    EvaluatorFeedback,
    ModelVisibleContext,
    Observation,
    OutcomeContract,
    OutcomeKind,
    RunCheckpoint,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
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


class QueueTools:
    def __init__(self, observations: list[Observation]) -> None:
        self.observations = list(observations)
        self.calls = 0

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        self.calls += 1
        return self.observations.pop(0)


class AcceptedVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return VerificationResult(status="accepted")


class ConstantEvaluator:
    def __init__(self, status: str) -> None:
        self.status = status

    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
        return EvaluatorFeedback(status=self.status)


def _task(task_type: str = "web") -> TaskSpec:
    return TaskSpec(
        task_id=f"task-{task_type}",
        objective="Complete the authorized task.",
        task_type=task_type,
        target="http://target.test",
    )


def _capability(effect_class: EffectClass = EffectClass.READ_ONLY) -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="state.inspect",
            domains=("web",),
            description="Inspect or clean target state.",
            effect_class=effect_class,
        ),
    )


def test_restart_never_replays_a_pending_mutating_tool(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "events.sqlite3")
    task = _task()
    store.create_run("run-1", task)
    pending = {
        "kind": "tool",
        "step": 0,
        "action_id": "action-original",
        "call_id": "tool-original",
        "capability_id": "state.inspect",
        "action": AgentAction(
            kind=ActionKind.TOOL,
            tool_id="state.inspect",
        ).model_dump(mode="json"),
    }
    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"task_id": task.task_id},
        idempotency_key="run-started",
        checkpoint=RunCheckpoint(
            run_id="run-1",
            event_sequence=0,
            pending_action=pending,
        ),
    )
    tools = QueueTools([])
    model = QueueModel(
        [AgentAction(kind=ActionKind.FINISH, finish_reason="should remain partial")]
    )

    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capability(EffectClass.MUTATING),
        verifier=AcceptedVerifier(),
        event_store=store,
        max_steps=2,
    ).run(task, run_id="run-1")

    assert tools.calls == 0
    assert result.status == RunStatus.PARTIAL
    assert result.reason != TerminationReason.OBJECTIVE_VERIFIED
    assert any(item.kind == "recovery_required" for item in result.observations)
    event_types = [event.event_type for event in store.events("run-1")]
    assert RunEventType.RUN_RESUMED in event_types
    assert RunEventType.TOOL_FAILED in event_types
    assert RunEventType.TOOL_COMPLETED not in event_types


def test_restart_never_replays_a_pending_delegation(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "delegation-events.sqlite3")
    task = _task()
    store.create_run("run-delegation", task)
    pending = {
        "kind": "delegation",
        "step": 0,
        "action_id": "action-delegation",
        "role": "web_specialist",
        "action": AgentAction(
            kind=ActionKind.DELEGATE,
            role="web_specialist",
            objective="Inspect the authorized target.",
        ).model_dump(mode="json"),
    }
    store.append_event(
        "run-delegation",
        RunEventType.RUN_STARTED,
        {"task_id": task.task_id},
        idempotency_key="run-started",
        checkpoint=RunCheckpoint(
            run_id="run-delegation",
            event_sequence=0,
            pending_action=pending,
        ),
    )

    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.FINISH, finish_reason="unknown delegation")]
        ),
        tools=QueueTools([]),
        capabilities=_capability(),
        verifier=AcceptedVerifier(),
        event_store=store,
        max_steps=2,
    ).run(task, run_id="run-delegation")

    recovered = next(
        item for item in result.observations if item.kind == "recovery_required"
    )
    assert recovered.side_effect_possible is True
    assert recovered.cleanup_required is True
    assert recovered.payload["delegation_attempt"] is True
    assert result.status == RunStatus.PARTIAL


def test_cleanup_readback_is_required_before_success() -> None:
    tools = QueueTools(
        [
            Observation(
                observation_id="obs-mutation",
                run_id="run-1",
                step=0,
                kind="mutation",
                source_capability="state.inspect",
                summary="state changed",
                side_effect_possible=True,
                cleanup_required=True,
                payload={"mutation_id": "mutation-1"},
            ),
            Observation(
                observation_id="obs-cleanup",
                run_id="run-1",
                step=1,
                kind="cleanup_verification",
                source_capability="state.inspect",
                summary="baseline restored",
                payload={
                    "cleanup_for": "mutation-1",
                    "cleanup_verified": True,
                    "baseline_observation_id": "obs-baseline",
                    "rollback_observation_id": "obs-rollback",
                    "readback_observation_id": "obs-readback",
                },
            ),
        ]
    )
    model = QueueModel(
        [
            AgentAction(kind=ActionKind.TOOL, tool_id="state.inspect"),
            AgentAction(kind=ActionKind.TOOL, tool_id="state.inspect"),
            AgentAction(kind=ActionKind.FINISH, finish_reason="restored"),
        ]
    )

    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capability(EffectClass.MUTATING),
        verifier=AcceptedVerifier(),
        max_steps=3,
    ).run(_task(), run_id="run-1")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.OBJECTIVE_VERIFIED


def test_unverified_cleanup_cannot_be_reported_as_success() -> None:
    tools = QueueTools(
        [
            Observation(
                observation_id="obs-mutation",
                run_id="run-1",
                step=0,
                kind="mutation",
                summary="state changed",
                side_effect_possible=True,
                cleanup_required=True,
                payload={"mutation_id": "mutation-1"},
            )
        ]
    )
    model = QueueModel(
        [
            AgentAction(kind=ActionKind.TOOL, tool_id="state.inspect"),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        ]
    )

    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=_capability(EffectClass.MUTATING),
        verifier=AcceptedVerifier(),
        max_steps=2,
    ).run(_task(), run_id="run-1")

    assert result.status == RunStatus.PARTIAL
    assert result.reason in {
        TerminationReason.BUDGET_EXHAUSTED,
        TerminationReason.CLEANUP_UNVERIFIED,
    }


def test_cleanup_boolean_without_baseline_rollback_and_readback_is_rejected() -> None:
    tools = QueueTools(
        [
            Observation(
                observation_id="obs-mutation",
                run_id="run-1",
                step=0,
                kind="mutation",
                summary="state changed",
                side_effect_possible=True,
                cleanup_required=True,
                payload={"mutation_id": "mutation-1"},
            ),
            Observation(
                observation_id="obs-cleanup",
                run_id="run-1",
                step=1,
                kind="cleanup_verification",
                summary="unproven cleanup",
                payload={
                    "cleanup_for": "mutation-1",
                    "cleanup_verified": True,
                },
            ),
        ]
    )
    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="state.inspect"),
                AgentAction(kind=ActionKind.TOOL, tool_id="state.inspect"),
                AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
            ]
        ),
        tools=tools,
        capabilities=_capability(EffectClass.MUTATING),
        verifier=AcceptedVerifier(),
        max_steps=3,
    ).run(_task(), run_id="run-1")

    assert result.status == RunStatus.PARTIAL


def test_ctf_finish_is_a_proposal_but_evaluator_acceptance_succeeds() -> None:
    model = QueueModel(
        [
            AgentAction(kind=ActionKind.FINISH, finish_reason="model thinks done"),
            AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="flag{value}"),
        ]
    )
    result = AgentKernel(
        model=model,
        tools=QueueTools([]),
        capabilities=_capability(),
        evaluator=ConstantEvaluator("accepted"),
        max_steps=2,
    ).run(_task("ctf"), run_id="run-1")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.EVALUATOR_ACCEPTED
    assert result.answer == "flag{value}"
    assert any(item.kind == "completion_blocked" for item in result.observations)


@pytest.mark.parametrize("status", ["pending", "rejected", "unknown", "unreachable"])
def test_non_accepted_evaluator_verdict_is_never_success(status: str) -> None:
    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="flag{value}")]
        ),
        tools=QueueTools([]),
        capabilities=_capability(),
        evaluator=ConstantEvaluator(status),
        max_steps=1,
    ).run(_task("ctf"), run_id="run-1")

    assert result.status != RunStatus.SUCCEEDED
    if status == "pending":
        assert result.status == RunStatus.PAUSED


def test_terminal_event_rejects_late_writes(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "events.sqlite3")
    store.create_run("run-1", _task("general"))
    store.append_event(
        "run-1",
        RunEventType.RUN_FINISHED,
        {"status": "partial", "reason": "model_finished"},
        idempotency_key="terminal",
    )

    with pytest.raises(TerminalStateConflict):
        store.append_event(
            "run-1",
            RunEventType.OBSERVATION_RECORDED,
            {"summary": "late write"},
            idempotency_key="late",
        )


def test_explicit_outcome_contract_controls_terminal_authority() -> None:
    task = TaskSpec(
        task_id="task-web",
        objective="Complete a bounded audit.",
        task_type="general",
        outcome_contract=OutcomeContract(
            outcome_id="objective-1",
            kind=OutcomeKind.WEB,
            evaluator_required=False,
            cleanup_required=False,
        ),
    )
    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.FINISH, finish_reason="verified")]
        ),
        tools=QueueTools([]),
        capabilities=_capability(),
        verifier=AcceptedVerifier(),
        max_steps=1,
    ).run(task, run_id="run-1")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.OBJECTIVE_VERIFIED
