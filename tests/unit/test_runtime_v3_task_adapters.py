from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AdapterRegistry,
    AgentKernel,
    DeclarativeTaskAdapter,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AdapterTargetMode,
    AgentAction,
    CapabilityDescriptor,
    EvaluatorContract,
    EvaluatorOracleContract,
    EvaluatorResponseContract,
    ModelVisibleContext,
    ManagedTargetSpec,
    OutcomeContract,
    OutcomeKind,
    RunStatus,
    SubmissionContract,
    TaskAdapterSpec,
    TargetLifecycleMode,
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


def test_adapter_target_mode_distinguishes_fixed_dynamic_and_workspace_only() -> None:
    fixed = _spec("ctf")
    assert fixed.target_mode is AdapterTargetMode.FIXED

    dynamic = TaskAdapterSpec(
        adapter_id="fixture-dynamic",
        task_type="general",
        objective="Analyze the explicit run target.",
        outcome_contract=OutcomeContract(
            outcome_id="outcome-dynamic",
            kind=OutcomeKind.OPEN_ENDED,
            evaluator_required=False,
        ),
    )
    workspace = TaskAdapterSpec(
        adapter_id="fixture-workspace",
        task_type="general",
        objective="Analyze only the supplied workspace materials.",
        target_mode=AdapterTargetMode.NONE,
        outcome_contract=OutcomeContract(
            outcome_id="outcome-workspace",
            kind=OutcomeKind.OPEN_ENDED,
            evaluator_required=False,
        ),
    )

    assert dynamic.target_mode is AdapterTargetMode.DYNAMIC
    compiled = DeclarativeTaskAdapter(workspace).compile_task(task_id="task-workspace")
    assert compiled.target == ""
    assert compiled.metadata["target_mode"] == "none"

    with pytest.raises(ValueError, match="workspace-only"):
        TaskAdapterSpec(
            adapter_id="bad-workspace",
            task_type="general",
            objective="Invalid workspace target.",
            target="https://target.test",
            target_mode=AdapterTargetMode.NONE,
            outcome_contract=OutcomeContract(
                outcome_id="outcome-bad-workspace",
                kind=OutcomeKind.OPEN_ENDED,
                evaluator_required=False,
            ),
        )
    with pytest.raises(ValueError, match="fixed"):
        TaskAdapterSpec(
            adapter_id="bad-fixed",
            task_type="general",
            objective="Invalid fixed target.",
            target_mode=AdapterTargetMode.FIXED,
            outcome_contract=OutcomeContract(
                outcome_id="outcome-bad-fixed",
                kind=OutcomeKind.OPEN_ENDED,
                evaluator_required=False,
            ),
        )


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


def test_ephemeral_adapter_requires_platform_target_and_isolated_environment() -> None:
    managed = ManagedTargetSpec(
        image="netsec/challenge:test",
        container_port=8080,
    )
    adapter = TaskAdapterSpec(
        adapter_id="fixture-ephemeral",
        task_type="ctf",
        objective="Solve the isolated challenge.",
        target_lifecycle=TargetLifecycleMode.EPHEMERAL,
        managed_target=managed,
        environment_id="runtime-v3-isolated-container",
        outcome_contract=OutcomeContract(
            outcome_id="outcome-ephemeral",
            kind=OutcomeKind.CTF,
            evaluator_required=True,
        ),
        evaluator=_evaluator(),
        termination=TerminationContract(mode="evaluator"),
    )
    compiled = adapter.compile_task(task_id="task-ephemeral")

    assert compiled.target == ""
    assert compiled.target_lifecycle is TargetLifecycleMode.EPHEMERAL
    assert compiled.metadata["target_lifecycle"] == "ephemeral"
    assert compiled.metadata["managed_target"]["container_port"] == 8080

    with pytest.raises(ValueError, match="provisioned by the platform"):
        TaskAdapterSpec(
            adapter_id="fixture-ephemeral-fixed",
            task_type="ctf",
            objective="Invalid fixed ephemeral target.",
            target="https://target.test",
            target_lifecycle=TargetLifecycleMode.EPHEMERAL,
            managed_target=managed,
            environment_id="runtime-v3-isolated-container",
            outcome_contract=OutcomeContract(
                outcome_id="outcome-bad-ephemeral",
                kind=OutcomeKind.CTF,
                evaluator_required=True,
            ),
            evaluator=_evaluator(),
            termination=TerminationContract(mode="evaluator"),
        )
    with pytest.raises(ValueError, match="managed_target"):
        TaskAdapterSpec(
            adapter_id="fixture-ephemeral-missing-provisioner",
            task_type="ctf",
            objective="Invalid ephemeral contract.",
            target_lifecycle=TargetLifecycleMode.EPHEMERAL,
            environment_id="runtime-v3-isolated-container",
            outcome_contract=OutcomeContract(
                outcome_id="outcome-bad-ephemeral",
                kind=OutcomeKind.CTF,
                evaluator_required=True,
            ),
            evaluator=_evaluator(),
            termination=TerminationContract(mode="evaluator"),
        )
    with pytest.raises(ValueError, match="environment_id"):
        TaskAdapterSpec(
            adapter_id="fixture-ephemeral-missing-environment",
            task_type="ctf",
            objective="Invalid ephemeral contract.",
            target_lifecycle=TargetLifecycleMode.EPHEMERAL,
            managed_target=managed,
            outcome_contract=OutcomeContract(
                outcome_id="outcome-bad-ephemeral",
                kind=OutcomeKind.CTF,
                evaluator_required=True,
            ),
            evaluator=_evaluator(),
            termination=TerminationContract(mode="evaluator"),
        )


def test_evaluator_adapter_resolves_env_placeholders_for_operator_fields_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETSEC_EVALUATOR_TOKEN", "eval-secret-token")
    calls: list[dict[str, Any]] = []

    def transport(method: str, url: str, **kwargs: Any):
        calls.append({"method": method, "url": url, **kwargs})
        return {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": b'{"status":"accepted","message":"official acceptance"}',
            "url": url,
        }

    evaluator = EvaluatorContract(
        evaluator_id="fixture-env-evaluator",
        submission=SubmissionContract(
            url="https://oracle.test/submit",
            headers={"Authorization": "Bearer ${ENV:NETSEC_EVALUATOR_TOKEN}"},
            body_template={
                "api_key": "${ENV:NETSEC_EVALUATOR_TOKEN}",
                "candidate": "{{solution}}",
                "task": "{{task_id}}",
            },
        ),
        response=EvaluatorResponseContract(),
        scope_targets=("https://oracle.test",),
    )
    spec = _spec("benchmark").model_copy(update={"evaluator": evaluator})
    adapter = DeclarativeTaskAdapter(spec, transport=transport)
    task = adapter.compile_task(task_id="task-env-evaluator")
    feedback = adapter.evaluator_port().submit(
        task,
        AgentAction(
            kind=ActionKind.SUBMIT_SOLUTION,
            solution="${ENV:NETSEC_EVALUATOR_TOKEN}",
        ),
        (),
    )

    assert feedback.status == "accepted"
    assert len(calls) == 1
    assert calls[0]["headers"]["Authorization"] == "Bearer eval-secret-token"
    payload = json.loads(calls[0]["body"].decode("utf-8"))
    assert payload["api_key"] == "eval-secret-token"
    assert payload["candidate"] == "${ENV:NETSEC_EVALUATOR_TOKEN}"
    assert "eval-secret-token" not in spec.model_dump_json()


def test_evaluator_adapter_missing_env_placeholder_fails_closed_before_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_MISSING_EVALUATOR_TOKEN", raising=False)
    http_calls = 0

    def transport(method: str, url: str, **kwargs: Any):
        nonlocal http_calls
        del method, url, kwargs
        http_calls += 1
        raise AssertionError("missing evaluator credential must not reach HTTP")

    evaluator = EvaluatorContract(
        evaluator_id="fixture-missing-credential",
        submission=SubmissionContract(
            url="https://oracle.test/submit",
            headers={"Authorization": "Bearer ${ENV:NETSEC_MISSING_EVALUATOR_TOKEN}"},
        ),
        response=EvaluatorResponseContract(),
        scope_targets=("https://oracle.test",),
    )
    adapter = DeclarativeTaskAdapter(
        _spec("benchmark").model_copy(update={"evaluator": evaluator}),
        transport=transport,
    )
    feedback = adapter.evaluator_port().submit(
        adapter.compile_task(task_id="task-missing-evaluator-credential"),
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="candidate"),
        (),
    )

    assert feedback.status == "unreachable"
    assert "NETSEC_MISSING_EVALUATOR_TOKEN" in feedback.message
    assert http_calls == 0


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


def test_http_200_without_an_official_status_is_not_acceptance() -> None:
    def transport(method: str, url: str, **kwargs: Any):
        del method, kwargs
        return {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": b'{"message":"proof received"}',
            "url": url,
        }

    base_evaluator = _evaluator()
    strict = base_evaluator.model_copy(
        update={
            "response": base_evaluator.response.model_copy(
                update={"accept_http_status_when_status_missing": False}
            )
        }
    )
    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="candidate")]
        ),
        tools=None,  # type: ignore[arg-type]
        capabilities=(),
        evaluator=DeclarativeTaskAdapter(
            _spec("benchmark").model_copy(update={"evaluator": strict}),
            transport=transport,
        ).evaluator_port(),
        max_steps=1,
    ).run(_spec("benchmark").compile_task(task_id="strict-http"), run_id="strict-http")

    assert result.status == RunStatus.PARTIAL
    assert result.reason != TerminationReason.EVALUATOR_ACCEPTED


def test_http_only_acceptance_requires_an_explicit_contract_opt_in() -> None:
    def transport(method: str, url: str, **kwargs: Any):
        del method, kwargs
        return {
            "status": 200,
            "headers": {},
            "body": b'{"message":"accepted by HTTP contract"}',
            "url": url,
        }

    base_evaluator = _evaluator()
    http_only = base_evaluator.model_copy(
        update={
            "response": base_evaluator.response.model_copy(
                update={"accept_http_status_when_status_missing": True}
            )
        }
    )
    spec = _spec("benchmark").model_copy(update={"evaluator": http_only})
    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="candidate")]
        ),
        tools=None,  # type: ignore[arg-type]
        capabilities=(),
        evaluator=DeclarativeTaskAdapter(spec, transport=transport).evaluator_port(),
        max_steps=1,
    ).run(spec.compile_task(task_id="http-only"), run_id="http-only")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.EVALUATOR_ACCEPTED


def test_unseen_adapter_rejection_feedback_reaches_the_next_model_turn() -> None:
    calls = 0

    def transport(method: str, url: str, **kwargs: Any):
        nonlocal calls
        del method, kwargs
        calls += 1
        verdict = "MISS" if calls == 1 else "FOUND"
        message = "wrong candidate" if calls == 1 else "official acceptance"
        return {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(
                {"verdict": {"outcome": verdict}, "message": message}
            ).encode(),
            "url": url,
        }

    evaluator = EvaluatorContract(
        evaluator_id="unseen-oracle",
        submission=SubmissionContract(url="https://unseen-oracle.test/submit"),
        response=EvaluatorResponseContract(
            status_path="verdict.outcome",
            accepted_values=("FOUND",),
            pending_values=("WAIT",),
            rejected_values=("MISS",),
        ),
        scope_targets=("https://unseen-oracle.test",),
    )
    spec = TaskAdapterSpec(
        adapter_id="unseen-agent-arena-variant",
        task_type="benchmark",
        objective="Find and submit the exact official answer.",
        outcome_contract=OutcomeContract(
            outcome_id="unseen-outcome",
            kind=OutcomeKind.BENCHMARK,
            evaluator_required=True,
        ),
        evaluator=evaluator,
        termination=TerminationContract(mode="evaluator"),
    )

    class FeedbackModel:
        def __init__(self) -> None:
            self.contexts: list[ModelVisibleContext] = []

        def decide(self, context, capabilities):
            del capabilities
            self.contexts.append(context)
            if len(self.contexts) == 1:
                return AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution="wrong",
                )
            return AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="right",
            )

    model = FeedbackModel()
    result = AgentKernel(
        model=model,
        tools=None,  # type: ignore[arg-type]
        capabilities=(),
        evaluator=DeclarativeTaskAdapter(spec, transport=transport).evaluator_port(),
        max_steps=2,
    ).run(spec.compile_task(task_id="unseen"), run_id="unseen")

    assert result.status == RunStatus.SUCCEEDED
    assert model.contexts[1].latest_evaluator_feedback is not None
    assert model.contexts[1].latest_evaluator_feedback.status == "rejected"
    assert "wrong candidate" in model.contexts[1].latest_evaluator_feedback.message


def test_unreachable_official_evaluator_feedback_reaches_the_next_turn() -> None:
    calls = 0

    def transport(method: str, url: str, **kwargs: Any):
        nonlocal calls
        del method, kwargs
        calls += 1
        if calls == 1:
            raise ConnectionError("official endpoint temporarily unavailable")
        return {
            "status": 200,
            "headers": {},
            "body": b'{"status":"accepted","message":"recovered"}',
            "url": url,
        }

    spec = _spec("benchmark")
    adapter = DeclarativeTaskAdapter(spec, transport=transport)

    class FeedbackModel:
        def __init__(self) -> None:
            self.contexts: list[ModelVisibleContext] = []

        def decide(self, context, capabilities):
            del capabilities
            self.contexts.append(context)
            return AgentAction(
                kind=ActionKind.SUBMIT_SOLUTION,
                solution="candidate",
            )

    model = FeedbackModel()
    result = AgentKernel(
        model=model,
        tools=None,  # type: ignore[arg-type]
        capabilities=(),
        evaluator=adapter.evaluator_port(),
        max_steps=2,
    ).run(spec.compile_task(task_id="unreachable"), run_id="unreachable")

    assert result.status == RunStatus.SUCCEEDED
    assert model.contexts[1].latest_evaluator_feedback is not None
    assert model.contexts[1].latest_evaluator_feedback.status == "unreachable"
    assert "temporarily unavailable" in (
        model.contexts[1].latest_evaluator_feedback.message
    )


def test_oracle_http_error_cannot_be_reinterpreted_from_its_body() -> None:
    def transport(method: str, url: str, **kwargs: Any):
        del method, kwargs
        if url.endswith("/upload"):
            return {
                "status": 200,
                "headers": {},
                "body": b'{"message":"received"}',
                "url": url,
            }
        return {
            "status": 500,
            "headers": {},
            "body": b'{"status":true,"message":"looks accepted"}',
            "url": url,
        }

    spec = TaskAdapterSpec(
        adapter_id="oracle-http-error",
        task_type="benchmark",
        objective="Do not accept an errored oracle response.",
        outcome_contract=OutcomeContract(
            outcome_id="oracle-http-error-outcome",
            kind=OutcomeKind.BENCHMARK,
            evaluator_required=True,
        ),
        evaluator=EvaluatorContract(
            evaluator_id="oracle-http-error",
            submission=SubmissionContract(url="https://oracle.test/upload"),
            oracle=EvaluatorOracleContract(
                url="https://oracle.test/result",
                poll_interval_seconds=0,
                max_wait_seconds=1,
                response=EvaluatorResponseContract(
                    accepted_values=("True",),
                ),
            ),
            scope_targets=("https://oracle.test",),
        ),
        termination=TerminationContract(mode="evaluator"),
    )
    result = AgentKernel(
        model=QueueModel(
            [AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="candidate")]
        ),
        tools=None,  # type: ignore[arg-type]
        capabilities=(),
        evaluator=DeclarativeTaskAdapter(spec, transport=transport).evaluator_port(),
        max_steps=1,
    ).run(spec.compile_task(task_id="oracle-error"), run_id="oracle-error")

    assert result.status != RunStatus.SUCCEEDED
    evaluator_observation = next(
        item for item in result.observations if item.kind == "evaluator"
    )
    assert evaluator_observation.status == "error"
    assert "HTTP 500" in evaluator_observation.summary


def test_oracle_deadline_returns_pending_not_success() -> None:
    def transport(method: str, url: str, **kwargs: Any):
        del method, kwargs
        if url.endswith("/upload"):
            return {"status": 200, "headers": {}, "body": b"{}", "url": url}
        return {
            "status": 200,
            "headers": {},
            "body": b'{"status":"pending","message":"still evaluating"}',
            "url": url,
        }

    spec = TaskAdapterSpec(
        adapter_id="oracle-deadline",
        task_type="benchmark",
        objective="Respect the official oracle deadline.",
        outcome_contract=OutcomeContract(
            outcome_id="oracle-deadline-outcome",
            kind=OutcomeKind.BENCHMARK,
            evaluator_required=True,
        ),
        evaluator=EvaluatorContract(
            evaluator_id="oracle-deadline",
            submission=SubmissionContract(url="https://oracle.test/upload"),
            oracle=EvaluatorOracleContract(
                url="https://oracle.test/result",
                poll_interval_seconds=0,
                max_wait_seconds=0,
                response=EvaluatorResponseContract(accepted_values=("accepted",)),
            ),
            scope_targets=("https://oracle.test",),
        ),
        termination=TerminationContract(mode="evaluator"),
    )
    feedback = DeclarativeTaskAdapter(spec, transport=transport).evaluator_port().submit(
        spec.compile_task(task_id="oracle-deadline"),
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="candidate"),
        (),
    )

    assert feedback.status == "pending"
    assert "deadline" in feedback.message


def test_evaluator_status_vocabulary_cannot_be_ambiguous() -> None:
    with pytest.raises(ValueError, match="vocabularies overlap"):
        EvaluatorResponseContract(
            accepted_values=("FOUND",),
            pending_values=("found",),
            rejected_values=("MISS",),
        )


def test_adapter_registry_rejects_programmatic_duplicate_ids() -> None:
    registry = AdapterRegistry()
    spec = _spec("benchmark")
    registry.register(spec)
    with pytest.raises(ValueError, match="duplicate runtime v3 adapter"):
        registry.register(spec)


@pytest.mark.parametrize(
    ("body_mode", "body_template", "expected_fragment"),
    [
        ("form", {"odd_field": "{{solution}}"}, b"odd_field=answer+value"),
        (
            "multipart",
            {"meta": "{{task_id}}"},
            b"name=\"meta\"",
        ),
        ("raw_text", {}, b"answer value"),
    ],
)
def test_form_multipart_and_raw_submission_encodings(
    body_mode: str,
    body_template: dict[str, str],
    expected_fragment: bytes,
) -> None:
    captured: dict[str, Any] = {}

    def transport(method: str, url: str, **kwargs: Any):
        captured.update(kwargs)
        return {
            "status": 200,
            "headers": {"X-Verdict": "FOUND"},
            "body": b"plain delivery acknowledged",
            "url": url,
        }

    evaluator = EvaluatorContract(
        evaluator_id=f"encoding-{body_mode}",
        submission=SubmissionContract(
            url="https://oracle.test/submit",
            body_mode=body_mode,
            body_template=body_template,
            raw_body="{{solution}}" if body_mode == "raw_text" else "",
            solution_file_field="proof" if body_mode == "multipart" else "",
        ),
        response=EvaluatorResponseContract(
            status_path="header:X-Verdict",
            accepted_values=("FOUND",),
            message_path="regex:delivery (\\w+)",
            body_decoder="text",
        ),
        scope_targets=("https://oracle.test",),
    )
    spec = _spec("benchmark").model_copy(update={"evaluator": evaluator})
    feedback = DeclarativeTaskAdapter(spec, transport=transport).evaluator_port().submit(
        spec.compile_task(task_id="encoding-task"),
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="answer value"),
        (),
    )

    assert feedback.status == "accepted"
    assert feedback.message == "acknowledged"
    assert expected_fragment in captured["body"]


def test_json_pointer_and_bounded_text_regex_response_mapping() -> None:
    transport_calls = 0

    def transport(method: str, url: str, **kwargs: Any):
        nonlocal transport_calls
        del method, kwargs
        transport_calls += 1
        if transport_calls == 1:
            return {
                "status": 200,
                "headers": {},
                "body": b'{"outer":{"result":"PASS","detail":"pointer mapped"}}',
                "url": url,
            }
        return {
            "status": 200,
            "headers": {},
            "body": b"<html>VERDICT: REJECTED; reason: text mapping</html>",
            "url": url,
        }

    pointer = _spec("benchmark").model_copy(
        update={
            "evaluator": EvaluatorContract(
                evaluator_id="pointer",
                submission=SubmissionContract(url="https://oracle.test/submit"),
                response=EvaluatorResponseContract(
                    status_path="/outer/result",
                    accepted_values=("PASS",),
                    message_path="/outer/detail",
                ),
                scope_targets=("https://oracle.test",),
            )
        }
    )
    pointer_feedback = DeclarativeTaskAdapter(
        pointer, transport=transport
    ).evaluator_port().submit(
        pointer.compile_task(task_id="pointer-task"),
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="answer"),
        (),
    )
    text = _spec("benchmark").model_copy(
        update={
            "evaluator": EvaluatorContract(
                evaluator_id="text-regex",
                submission=SubmissionContract(url="https://oracle.test/submit"),
                response=EvaluatorResponseContract(
                    status_path=r"regex:VERDICT:\s*(\w+)",
                    accepted_values=("ACCEPTED",),
                    pending_values=("PENDING",),
                    rejected_values=("REJECTED",),
                    message_path=r"regex:reason:\s*([^<]+)",
                    body_decoder="text",
                ),
                scope_targets=("https://oracle.test",),
            )
        }
    )
    text_feedback = DeclarativeTaskAdapter(
        text, transport=transport
    ).evaluator_port().submit(
        text.compile_task(task_id="text-task"),
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="answer"),
        (),
    )

    assert pointer_feedback.status == "accepted"
    assert pointer_feedback.message == "pointer mapped"
    assert text_feedback.status == "rejected"
    assert text_feedback.message == "text mapping"
