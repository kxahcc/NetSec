from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    InMemoryMemoryPort,
    SQLiteMemoryPort,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EvidenceRef,
    ModelVisibleContext,
    Observation,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-memory",
        objective="Reuse a prior evidence-backed finding.",
        task_type="general",
        capability_ids=("fixture.read",),
        metadata={"engagement_id": "engagement-memory"},
    )


def _observation() -> Observation:
    return Observation(
        observation_id="obs-memory",
        run_id="run-memory-1",
        step=0,
        kind="tool",
        status="ok",
        target="http://target.test",
        summary="token=super-secret prior proof",
        evidence_refs=(
            EvidenceRef(
                evidence_id="evidence-memory",
                observation_id="obs-memory",
                target="http://target.test",
                kind="http_response",
                summary="prior response",
            ),
        ),
    )


def test_in_memory_port_recalls_only_evidence_backed_scope_memory() -> None:
    memory = InMemoryMemoryPort()
    task = _task()
    memory.remember(task=task, run_id="run-memory-1", observation=_observation())

    recalled = memory.recall(
        task=task,
        run_id="run-memory-2",
        step=4,
    )

    assert len(recalled) == 1
    assert recalled[0]["summary"] == "token=[REDACTED] prior proof"
    assert recalled[0]["source_run_id"] == "run-memory-1"


def test_sqlite_memory_survives_a_new_port_instance(tmp_path: Path) -> None:
    path = tmp_path / "memory.sqlite3"
    task = _task()
    SQLiteMemoryPort(path).remember(
        task=task,
        run_id="run-memory-1",
        observation=_observation(),
    )

    recalled = SQLiteMemoryPort(path).recall(
        task=task,
        run_id="run-memory-2",
        step=1,
    )

    assert len(recalled) == 1
    assert recalled[0]["source_run_id"] == "run-memory-1"
    assert "[REDACTED]" in recalled[0]["summary"]


class _QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        del capabilities
        if context.step == 1:
            assert context.memory_records[0]["summary"].endswith("prior proof")
            assert "memory_id" not in context.memory_records[0]
        return self.actions.pop(0)


class _EvidenceTools:
    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        del action, task
        return Observation(
            observation_id="obs-kernel-memory",
            run_id=run_id,
            step=step,
            kind="fixture_result",
            status="ok",
            target="http://target.test",
            summary="kernel evidence",
            evidence_refs=(
                EvidenceRef(
                    evidence_id="evidence-kernel-memory",
                    observation_id="obs-kernel-memory",
                    target="http://target.test",
                    kind="fixture",
                    summary="kernel evidence",
                ),
            ),
        )


class _Verifier:
    def verify(self, task, action, observations):  # noqa: ANN001
        del task, action, observations
        return VerificationResult(status="accepted")


def test_kernel_injects_and_records_cross_run_memory() -> None:
    memory = InMemoryMemoryPort()
    task = _task()
    memory.remember(task=task, run_id="run-old", observation=_observation())
    kernel = AgentKernel(
        model=_QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
            ]
        ),
        tools=_EvidenceTools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read fixture.",
            ),
        ),
        verifier=_Verifier(),
        memory=memory,
        max_steps=3,
    )

    result = kernel.run(task, run_id="run-memory-2")

    assert result.status == RunStatus.SUCCEEDED
    recalled = memory.recall(task=task, run_id="run-memory-3", step=1)
    assert any(
        item["source_observation_id"] == "obs-kernel-memory"
        for item in recalled
    )


class _NoCompetitionMemoryModel:
    def __init__(self) -> None:
        self.called = False

    def decide(self, context: ModelVisibleContext, capabilities) -> AgentAction:
        del capabilities
        self.called = True
        assert context.memory_records == ()
        return AgentAction(kind=ActionKind.FINISH, finish_reason="done")


def test_competition_tasks_do_not_recall_or_record_memory_by_default() -> None:
    memory = InMemoryMemoryPort()
    task = _task().model_copy(
        update={
            "task_type": "benchmark",
            "allowed_actions": (ActionKind.FINISH,),
        }
    )
    memory.remember(task=task, run_id="run-old", observation=_observation())
    model = _NoCompetitionMemoryModel()
    kernel = AgentKernel(
        model=model,
        tools=_EvidenceTools(),
        capabilities=(),
        verifier=_Verifier(),
        memory=memory,
        max_steps=3,
    )

    result = kernel.run(task, run_id="run-benchmark")

    assert model.called is True
    assert result.status == RunStatus.PARTIAL
    recalled = memory.recall(task=task, run_id="run-next", step=0)
    assert len(recalled) == 1
    assert recalled[0]["source_run_id"] == "run-old"
