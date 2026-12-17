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
)
from netsec_agent_framework.runtime_v3.errors import RecoveryConflict  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EffectClass,
    EvidenceRef,
    ModelVisibleContext,
    Observation,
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


class ResumeModel:
    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        assert context.latest_observations[0]["kind"] == "fixture_result"
        assert context.latest_observations[0]["has_evidence"] is True
        assert context.evidence_pointers[0]["kind"] == "fixture"
        assert context.workboard.evidence_pointer_count == 1
        return AgentAction(kind=ActionKind.FINISH, finish_reason="resumed with context")


class EvidenceTools:
    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        return Observation(
            observation_id="obs-life",
            run_id=run_id,
            step=step,
            kind="fixture_result",
            summary="evidence retained across pause",
            evidence_refs=(
                EvidenceRef(
                    evidence_id="evidence-life",
                    observation_id="obs-life",
                    kind="fixture",
                    summary="durable evidence",
                ),
            ),
        )


class AcceptedVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return VerificationResult(status="accepted")


def _kernel(store: RuntimeV3SQLiteStore, model) -> AgentKernel:  # noqa: ANN001
    return AgentKernel(
        model=model,
        tools=EvidenceTools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read fixture.",
            ),
        ),
        verifier=AcceptedVerifier(),
        event_store=store,
        max_steps=3,
    )


def test_pause_and_resume_restore_observations_and_evidence(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "lifecycle.sqlite3")
    task = TaskSpec(
        task_id="task-lifecycle",
        objective="Observe the fixture, pause, then finish.",
        task_type="general",
        capability_ids=("fixture.read",),
    )
    first = _kernel(
        store,
        QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(kind=ActionKind.ASK, question="Continue?"),
            ]
        ),
    ).run(task, run_id="run-lifecycle")

    assert first.status == RunStatus.PAUSED
    resumed = _kernel(store, ResumeModel()).run(task, run_id="run-lifecycle")

    assert resumed.status == RunStatus.SUCCEEDED
    event_types = [event.event_type for event in store.events("run-lifecycle")]
    assert RunEventType.RUN_PAUSED in event_types
    assert RunEventType.RUN_RESUMED in event_types


def test_cancel_is_idempotent_terminal_and_not_resumable(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "cancel.sqlite3")
    task = TaskSpec(
        task_id="task-cancel",
        objective="Pause and cancel.",
        task_type="general",
        capability_ids=("fixture.read",),
    )
    kernel = _kernel(
        store,
        QueueModel([AgentAction(kind=ActionKind.ASK, question="Wait?")]),
    )
    paused = kernel.run(task, run_id="run-cancel")
    assert paused.status == RunStatus.PAUSED

    first = kernel.cancel("run-cancel", reason="operator_request")
    second = kernel.cancel("run-cancel", reason="operator_request")
    resumed = kernel.run(task, run_id="run-cancel")

    assert first.status == RunStatus.CANCELLED
    assert second.status == RunStatus.CANCELLED
    assert resumed.status == RunStatus.CANCELLED
    assert resumed.reason == TerminationReason.CANCELLED
    assert store.run_row("run-cancel")["status"] == RunStatus.CANCELLED


def test_cancel_uses_latest_state_after_prior_terminal_and_resume(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "cancel-resumed.sqlite3")
    task = TaskSpec(
        task_id="task-cancel-resumed",
        objective="Cancel after a prior failed terminal and resume.",
        task_type="general",
    )
    run_id = "run-cancel-resumed"
    store.create_run(run_id, task)
    store.append_event(
        run_id,
        RunEventType.RUN_STARTED,
        {"task_id": task.task_id},
        idempotency_key="run-started",
    )
    store.append_event(
        run_id,
        RunEventType.RUN_FINISHED,
        {"status": "failed", "reason": "provider_failed"},
        actor="platform",
        idempotency_key="run-failed",
    )
    store.append_event(
        run_id,
        RunEventType.RUN_RESUMED,
        {
            "event_cursor": 2,
            "previous_terminal_reason": "provider_failed",
            "resume_reason": "retry after provider repair",
        },
        actor="operator",
        idempotency_key="run-resumed",
    )
    store.append_event(
        run_id,
        RunEventType.RUN_PAUSED,
        {"status": "paused", "reason": "awaiting_user"},
        actor="platform",
        idempotency_key="run-paused",
    )
    lease = store.acquire_lease(run_id, "cancel-resumed-test")

    result = AgentKernel.cancel_stored(
        event_store=store,
        run_id=run_id,
        reason="retired",
        lease=lease,
    )
    store.release_lease(lease)

    assert result.status == RunStatus.CANCELLED
    assert store.run_row(run_id)["status"] == RunStatus.CANCELLED
    assert store.events(run_id)[-1].event_type == RunEventType.RUN_CANCELLED
    store.close()


def test_checkpoint_missing_observation_fails_closed(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "corrupt.sqlite3")
    task = TaskSpec(
        task_id="task-corrupt",
        objective="Detect corrupt recovery pointers.",
        task_type="general",
    )
    store.create_run("run-corrupt", task)
    store.append_event(
        "run-corrupt",
        RunEventType.RUN_STARTED,
        {"task_id": task.task_id},
        idempotency_key="run-started",
        checkpoint=RunCheckpoint(
            run_id="run-corrupt",
            event_sequence=0,
            observation_pointers=("obs-missing",),
            state={"next_step": 1},
        ),
    )

    kernel = AgentKernel(
        model=QueueModel([]),
        tools=EvidenceTools(),
        capabilities=(),
        event_store=store,
        max_steps=1,
    )
    with pytest.raises(RecoveryConflict, match="obs-missing"):
        kernel.run(task, run_id="run-corrupt")


def test_cancel_preserves_unknown_side_effect_as_recovery_evidence(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "cancel-pending.sqlite3")
    task = TaskSpec(
        task_id="task-cancel-pending",
        objective="Cancel while a mutation outcome is unknown.",
        task_type="web",
        capability_ids=("fixture.write",),
    )
    store.create_run("run-cancel-pending", task)
    pending = {
        "kind": "tool",
        "step": 0,
        "action_id": "action-write",
        "call_id": "tool-write",
        "capability_id": "fixture.write",
        "action": AgentAction(
            kind=ActionKind.TOOL,
            tool_id="fixture.write",
        ).model_dump(mode="json"),
    }
    store.append_event(
        "run-cancel-pending",
        RunEventType.RUN_STARTED,
        {"task_id": task.task_id},
        idempotency_key="run-started",
        checkpoint=RunCheckpoint(
            run_id="run-cancel-pending",
            event_sequence=0,
            pending_action=pending,
        ),
    )
    kernel = AgentKernel(
        model=QueueModel([]),
        tools=EvidenceTools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.write",
                domains=("web",),
                description="Mutate fixture.",
                effect_class=EffectClass.MUTATING,
            ),
        ),
        event_store=store,
        max_steps=1,
    )

    result = kernel.cancel("run-cancel-pending", reason="stop")

    assert result.status == RunStatus.CANCELLED
    assert any(item.kind == "recovery_required" for item in result.observations)
