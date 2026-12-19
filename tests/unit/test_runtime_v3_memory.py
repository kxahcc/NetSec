from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    InMemoryMemoryPort,
    RuntimeV3SQLiteStore,
    SQLiteMemoryPort,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    AgentProfileSpec,
    CapabilityDescriptor,
    EvidenceRef,
    MemoryLayer,
    MemoryProfilePolicy,
    ModelVisibleContext,
    Observation,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


def _task(*, mode: str = "read_write") -> TaskSpec:
    return TaskSpec(
        task_id="task-memory",
        objective="Reuse a prior evidence-backed finding.",
        task_type="general",
        target="http://target.test",
        capability_ids=("fixture.read",),
        agent_profile=AgentProfileSpec(
            profile_id="profile-memory",
            role="general",
            memory_policy=MemoryProfilePolicy(mode=mode, max_records=8),
        ),
        metadata={
            "engagement_id": "engagement-memory",
            "work_session_id": "session-memory",
        },
    )


def _observation(
    *,
    observation_id: str = "obs-memory",
    evidence_id: str = "evidence-memory",
    summary: str = "token=super-secret prior proof",
) -> Observation:
    return Observation(
        observation_id=observation_id,
        run_id="run-memory-1",
        step=0,
        kind="tool",
        status="ok",
        target="http://target.test",
        source_capability="fixture.read",
        summary=summary,
        evidence_refs=(
            EvidenceRef(
                evidence_id=evidence_id,
                observation_id=observation_id,
                target="http://target.test",
                kind="http_response",
                summary="prior response",
            ),
        ),
    )


def _promote_first_instance_record(
    memory: InMemoryMemoryPort | SQLiteMemoryPort,
    *,
    task: TaskSpec,
    run_id: str,
    target_layer: str = "work_session",
) -> dict:
    records = memory.list_records(
        task=task,
        run_id=run_id,
        layers=(MemoryLayer.AGENT_INSTANCE,),
    )
    assert records
    promoted = memory.promote(
        task=task,
        run_id=run_id,
        memory_id=str(records[0]["memory_id"]),
        target_layer=target_layer,
        confirmed_by="operator" if target_layer == "work_session" else "judge",
        reason="operator clarification",
        evidence_ids=("evidence-memory",),
    )
    assert promoted is not None
    return dict(promoted)


def test_agent_instance_working_memory_is_private_and_promotion_is_scoped() -> None:
    memory = InMemoryMemoryPort()
    task = _task()
    memory.remember(task=task, run_id="run-memory-1", observation=_observation())

    same_run = memory.recall(task=task, run_id="run-memory-1", step=1)
    other_run = memory.recall(task=task, run_id="run-memory-2", step=1)
    assert len(same_run) == 1
    assert same_run[0]["layer"] == "agent_instance"
    assert same_run[0]["trust_status"] == "candidate"
    assert other_run == ()

    _promote_first_instance_record(
        memory,
        task=task,
        run_id="run-memory-1",
    )
    recalled = memory.recall(task=task, run_id="run-memory-2", step=4)

    assert len(recalled) == 1
    assert recalled[0]["layer"] == "work_session"
    assert recalled[0]["trust_status"] == "confirmed"
    assert recalled[0]["source_run_id"] == "run-memory-1"
    assert recalled[0]["source_ref"] == "fixture.read"
    assert recalled[0]["summary"] == "token=[REDACTED] prior proof"
    assert recalled[0]["expires_at"]


def test_sqlite_memory_survives_a_new_port_instance(tmp_path: Path) -> None:
    path = tmp_path / "memory.sqlite3"
    task = _task()
    port = SQLiteMemoryPort(path)
    port.remember(task=task, run_id="run-memory-1", observation=_observation())
    _promote_first_instance_record(port, task=task, run_id="run-memory-1")

    recalled = SQLiteMemoryPort(path).recall(
        task=task,
        run_id="run-memory-2",
        step=1,
    )

    assert len(recalled) == 1
    assert recalled[0]["source_run_id"] == "run-memory-1"
    assert "[REDACTED]" in recalled[0]["summary"]
    assert recalled[0]["layer"] == "work_session"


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
            assert context.memory_records
            prior = context.memory_records[0]
            assert prior["scope"] == "work_session"
            assert prior["trust"] == "confirmed"
            assert prior["source"] == "capability_observation"
            assert prior["summary"].endswith("prior proof")
            assert "memory_id" not in prior
            assert "source_observation_id" not in prior
            assert "source_evidence_ids" not in prior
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
            source_capability="fixture.read",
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


def test_kernel_recalls_session_memory_and_finalizes_successful_goal() -> None:
    memory = InMemoryMemoryPort()
    task = _task()
    memory.remember(task=task, run_id="run-old", observation=_observation())
    _promote_first_instance_record(memory, task=task, run_id="run-old")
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
    assert any(item["kind"] == "task_goal" for item in recalled)
    assert all(
        item["source_observation_id"] != "obs-kernel-memory" for item in recalled
    )
    session_records = memory.list_records(
        task=task,
        run_id="run-memory-2",
        layers=(MemoryLayer.WORK_SESSION,),
    )
    assert any(item["kind"] == "task_goal" for item in session_records)
    assert all(
        "obs-kernel-memory" != item["source_observation_id"]
        for item in session_records
    )


class _NoCompetitionMemoryModel:
    def __init__(self) -> None:
        self.called = False

    def decide(self, context: ModelVisibleContext, capabilities) -> AgentAction:
        del capabilities
        self.called = True
        assert context.memory_records == ()
        return AgentAction(kind=ActionKind.FINISH, finish_reason="done")


def test_competition_tasks_do_not_recall_or_record_cross_run_memory_by_default() -> None:
    memory = InMemoryMemoryPort()
    lab_task = _task()
    memory.remember(task=lab_task, run_id="run-old", observation=_observation())
    _promote_first_instance_record(memory, task=lab_task, run_id="run-old")
    task = lab_task.model_copy(
        update={
            "task_type": "benchmark",
            "allowed_actions": (ActionKind.FINISH,),
        }
    )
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
    assert memory.recall(task=task, run_id="run-next", step=0) == ()
    written_by_benchmark = memory.list_records(
        task=task,
        run_id="run-benchmark",
        layers=(MemoryLayer.WORK_SESSION, MemoryLayer.PROJECT),
    )
    assert not any(
        item["source_run_id"] == "run-benchmark"
        for item in written_by_benchmark
    )
    json.dumps(result.observations[0].model_dump(mode="json"))


def test_terminal_replay_idempotently_finalizes_successful_memory(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "events.sqlite3")
    task = _task()
    first_memory = InMemoryMemoryPort()
    first = AgentKernel(
        model=_QueueModel(
            [AgentAction(kind=ActionKind.FINISH, finish_reason="done")]
        ),
        tools=_EvidenceTools(),
        capabilities=(),
        verifier=_Verifier(),
        memory=first_memory,
        event_store=store,
        max_steps=2,
    ).run(task, run_id="run-terminal-replay")
    assert first.status == RunStatus.SUCCEEDED
    assert first_memory.list_records(
        task=task,
        run_id="run-terminal-replay",
        layers=(MemoryLayer.WORK_SESSION,),
    )

    fresh_memory = InMemoryMemoryPort()
    replayed = AgentKernel(
        model=_QueueModel([]),
        tools=_EvidenceTools(),
        capabilities=(),
        verifier=_Verifier(),
        memory=fresh_memory,
        event_store=store,
        max_steps=2,
    ).run(task, run_id="run-terminal-replay")
    assert replayed.status == RunStatus.SUCCEEDED
    after_first_replay = fresh_memory.list_records(
        task=task,
        run_id="run-terminal-replay",
        layers=(MemoryLayer.WORK_SESSION,),
    )
    assert any(item["kind"] == "task_goal" for item in after_first_replay)

    AgentKernel(
        model=_QueueModel([]),
        tools=_EvidenceTools(),
        capabilities=(),
        verifier=_Verifier(),
        memory=fresh_memory,
        event_store=store,
        max_steps=2,
    ).run(task, run_id="run-terminal-replay")
    after_second_replay = fresh_memory.list_records(
        task=task,
        run_id="run-terminal-replay",
        layers=(MemoryLayer.WORK_SESSION,),
    )
    assert len(after_second_replay) == len(after_first_replay)
    store.close()
