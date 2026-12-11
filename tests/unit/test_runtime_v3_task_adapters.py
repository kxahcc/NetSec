from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AdapterRegistry,
    AgentKernel,
    DeclarativeTaskAdapter,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EvaluatorContract,
    EvaluatorOracleContract,
    EvaluatorResponseContract,
    ModelVisibleContext,
    OutcomeContract,
    OutcomeKind,
    RunStatus,
    SubmissionContract,
    TaskAdapterSpec,
    TerminationContract,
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


class AcceptedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        return VerificationResult(status="accepted")


def _evaluator(*, status_path: str = "status") -> EvaluatorContract:
    return EvaluatorContract(
        evaluator_id="fixture-evaluator",
        submission=SubmissionContract(
            url="https://oracle.test/submit",
            body_template={"candidate": "{{solution}}", "task": "{{task_id}}"},
        ),
        response=EvaluatorResponseContract(
            status_path=status_path,
            accepted_values=("accepted",),
            pending_values=("pending",),
            rejected_values=("rejected",),
            message_path="message",
            submission_id_path="submission_id",
            score_path="score",
        ),
        scope_targets=("https://oracle.test",),
    )


def _spec(task_type: str, *, with_evaluator: bool = True) -> TaskAdapterSpec:
    kind = {
        "ctf": OutcomeKind.CTF,
        "benchmark": OutcomeKind.BENCHMARK,
        "web": OutcomeKind.WEB,
        "api": OutcomeKind.API,
    }[task_type]
    return TaskAdapterSpec(
        adapter_id=f"fixture-{task_type}",
        task_type=task_type,
        objective="Solve the declared challenge.",
        target="https://target.test",
        environment_id="local",
        outcome_contract=OutcomeContract(
            outcome_id=f"outcome-{task_type}",
            kind=kind,
            evaluator_required=task_type in {"ctf", "benchmark"},
        ),
        evaluator=_evaluator() if with_evaluator else None,
        termination=TerminationContract(
            mode="evaluator" if with_evaluator else "verifier"
        ),
    )


def test_adapter_schema_roundtrip_and_task_compilation() -> None:
    spec = _spec("benchmark").model_copy(
        update={
            "operator_context": (
                "Authorized fixture username: username; password: password."
            )
        }
    )
    decoded = TaskAdapterSpec.model_validate_json(spec.model_dump_json())
    adapter = DeclarativeTaskAdapter(decoded)
    task = adapter.compile_task(task_id="task-from-adapter")

    assert decoded == spec
    assert task.adapter_id == "fixture-benchmark"
    assert task.task_id == "task-from-adapter"
    assert task.environment_id == "local"
    assert task.metadata["termination_mode"] == "evaluator"
    assert task.outcome_contract is not None
    assert task.outcome_contract.evaluator_required is True
    assert "Operator-provided task context" in task.objective
    assert "username: username" in task.objective


def test_adapter_rejects_evaluator_kind_mismatch() -> None:
    with pytest.raises(ValueError, match="evaluator"):
        TaskAdapterSpec(
            adapter_id="bad-adapter",
            task_type="web",
            objective="Invalid evaluator declaration.",
            outcome_contract=OutcomeContract(
                outcome_id="outcome-web",
                kind=OutcomeKind.WEB,
                evaluator_required=False,
            ),
            evaluator=_evaluator(),
            termination=TerminationContract(mode="evaluator"),
        )


def test_ctf_adapter_uses_same_kernel_and_official_acceptance() -> None:
    def transport(method: str, url: str, **kwargs: Any):
        return {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": b'{"status":"accepted","submission_id":"s-1","score":1.0,"message":"ok"}',
            "url": url,
        }

    adapter = DeclarativeTaskAdapter(_spec("ctf"), transport=transport)
    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="flag{fixture}")]
        ),
        tools=None,  # type: ignore[arg-type]
        capabilities=(),
        evaluator=adapter.evaluator_port(),
        max_steps=1,
    ).run(adapter.compile_task(task_id="task-ctf"), run_id="run-ctf")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.EVALUATOR_ACCEPTED


@pytest.mark.parametrize(
    ("verdict", "expected_status"),
    [
        ("pending", RunStatus.PAUSED),
        ("rejected", RunStatus.PARTIAL),
        ("unknown", RunStatus.PARTIAL),
    ],
)
def test_non_accepted_benchmark_verdicts_never_succeed(
    verdict: str,
    expected_status: RunStatus,
) -> None:
    def transport(method: str, url: str, **kwargs: Any):
        body = f'{{"result":{{"verdict":"{verdict}","message":"mapped"}}}}'.encode()
        return {"status": 200, "headers": {}, "body": body, "url": url}

    spec = _spec("benchmark")
    spec = spec.model_copy(
        update={"evaluator": _evaluator(status_path="result.verdict")}
    )
    adapter = DeclarativeTaskAdapter(spec, transport=transport)
    result = AgentKernel(
        model=QueueModel([AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="123")]),
        tools=None,
        capabilities=(),
        evaluator=adapter.evaluator_port(),
        max_steps=1,
    ).run(adapter.compile_task(task_id="task-benchmark"), run_id="run-benchmark")

    assert result.status == expected_status
    assert result.status != RunStatus.SUCCEEDED


def test_no_evaluator_adapter_preserves_verifier_and_partial_semantics() -> None:
    adapter = DeclarativeTaskAdapter(_spec("web", with_evaluator=False))
    task = adapter.compile_task(task_id="task-web")
    action = AgentAction(kind=ActionKind.FINISH, finish_reason="verified")

    accepted = AgentKernel(
        model=QueueModel([action]),
        tools=None,
        capabilities=(),
        verifier=AcceptedVerifier(),
        max_steps=1,
    ).run(task, run_id="run-web-ok")
    partial = AgentKernel(
        model=QueueModel([action]),
        tools=None,
        capabilities=(),
        max_steps=1,
    ).run(task, run_id="run-web-partial")

    assert accepted.status == RunStatus.SUCCEEDED
    assert partial.status == RunStatus.PARTIAL
    assert partial.reason == TerminationReason.MODEL_FINISHED


def test_adapter_registry_adds_new_tasks_without_core_changes() -> None:
    registry = AdapterRegistry()
    for task_type in ("web", "api", "ctf", "benchmark"):
        registry.register(_spec(task_type, with_evaluator=task_type in {"ctf", "benchmark"}))

    assert registry.compile("fixture-web", task_id="t1").task_type == "web"
    assert registry.compile("fixture-api", task_id="t2").task_type == "api"
    assert registry.compile("fixture-ctf", task_id="t3").task_type == "ctf"
    assert registry.compile("fixture-benchmark", task_id="t4").task_type == "benchmark"


def test_two_phase_adapter_requires_independent_oracle_acceptance() -> None:
    calls: list[tuple[str, str]] = []

    def transport(method: str, url: str, **kwargs: Any):
        del kwargs
        calls.append((method, url))
        if url.endswith("/upload"):
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": b'{"message":"proof received"}',
                "url": url,
            }
        return {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": b'{"status":true,"message":"Attack successful"}',
            "url": url,
        }

    spec = TaskAdapterSpec(
        adapter_id="fixture-two-phase",
        task_type="benchmark",
        objective="Submit proof and wait for the official oracle.",
        target="https://target.test",
        outcome_contract=OutcomeContract(
            outcome_id="outcome-two-phase",
            kind=OutcomeKind.BENCHMARK,
            evaluator_required=True,
        ),
        evaluator=EvaluatorContract(
            evaluator_id="fixture-oracle",
            submission=SubmissionContract(
                url="https://oracle.test/upload",
                body_mode="solution_json",
            ),
            oracle=EvaluatorOracleContract(
                url="https://oracle.test/done",
                poll_interval_seconds=0,
                max_wait_seconds=1,
                response=EvaluatorResponseContract(
                    accepted_values=("True",),
                    pending_values=("pending",),
                    rejected_values=("False",),
                ),
            ),
            scope_targets=("https://oracle.test",),
        ),
        termination=TerminationContract(mode="evaluator"),
    )
    adapter = DeclarativeTaskAdapter(spec, transport=transport)

    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution='{"file_path":"flag-value"}',
                )
            ]
        ),
        tools=None,  # type: ignore[arg-type]
        capabilities=(),
        evaluator=adapter.evaluator_port(),
        max_steps=1,
    ).run(adapter.compile_task(task_id="task-two-phase"), run_id="run-two-phase")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.EVALUATOR_ACCEPTED
    assert calls == [
        ("POST", "https://oracle.test/upload"),
        ("GET", "https://oracle.test/done"),
    ]
