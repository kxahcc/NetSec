from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    DeclarativeTaskAdapter,
    EvidenceLedger,
    RuntimeV3SQLiteStore,
)
from agent.runtime.adapters import AdapterEvaluator  # noqa: E402
from agent.verification.viewmodel import RuntimeV3ViewModelProjector  # noqa: E402
from netsec_runtime_v3_cli.benchmark_catalog import BenchmarkCatalogItem  # noqa: E402
from netsec_runtime_v3_cli.benchmark_campaign import (  # noqa: E402
    _deterministic_decision,
    _write_generated_task,
    load_benchmark_suite,
)
from netsec_runtime_v3_cli.headless import load_challenge  # noqa: E402
from netsec_runtime_v3_cli.competition_bundle import (  # noqa: E402
    CompetitionEvaluatorAttempt,
    _official_verdict,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AdapterTargetMode,
    AgentAction,
    EvaluatorContract,
    EvaluatorProgressContract,
    EvaluatorReconciliationContract,
    EvaluatorReceipt,
    EvaluatorResponseContract,
    OutcomeContract,
    OutcomeKind,
    RunEventType,
    RunStatus,
    SubmissionContract,
    TaskAdapterSpec,
    TerminationContract,
    TerminationReason,
)


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(self, context, capabilities):
        del context, capabilities
        return self.actions.pop(0)


def _tsec_evaluator() -> EvaluatorContract:
    return EvaluatorContract(
        evaluator_id="tsecbench-official",
        submission=SubmissionContract(
            url="${ENV:BENCHMARK_BASE_URL}/openapi/v1/challenges/submit",
            headers={"BENCHMARK_TOKEN": "${ENV:BENCHMARK_TOKEN}"},
            body_mode="template",
            body_template={
                "flag": "{{solution}}",
                "unique_code": "{{challenge_id}}",
            },
        ),
        response=EvaluatorResponseContract(
            status_path="correct",
            accepted_values=("true",),
            rejected_values=("false",),
            pending_values=(),
            message_path="message",
            score_path="cumulative_score",
            submission_id_path="",
            error_code_path="code",
            duplicate_values=("duplicate",),
            duplicate_http_statuses=(409,),
            receipt_fields={
                "correct": "correct",
                "awarded": "awarded",
                "cumulative_score": "cumulative_score",
                "correct_flag_count": "correct_flag_count",
                "total_flag_count": "total_flag_count",
                "matched_flag_index": "matched_flag_index",
            },
            progress=EvaluatorProgressContract(
                completed_path="correct_flag_count",
                total_path="total_flag_count",
            ),
        ),
        scope_targets=("${ENV:BENCHMARK_BASE_URL}",),
    )


def _spec() -> TaskAdapterSpec:
    return TaskAdapterSpec(
        adapter_id="tsecbench-official",
        task_type="web",
        objective="Solve only g-06 and submit flags through the platform evaluator.",
        target_mode=AdapterTargetMode.NONE,
        outcome_contract=OutcomeContract(
            outcome_id="challenge-g-06",
            kind=OutcomeKind.BENCHMARK,
            evaluator_required=True,
            partial_allowed=True,
        ),
        evaluator=_tsec_evaluator(),
        termination=TerminationContract(mode="evaluator", partial_allowed=True),
        metadata={"benchmark_challenge_id": "g-06"},
    )


def test_specialist_task_type_can_use_official_benchmark_evaluator() -> None:
    spec = _spec()
    task = spec.compile_task(task_id="task-g-06")

    assert task.task_type == "web"
    assert task.outcome_contract is not None
    assert task.outcome_contract.kind is OutcomeKind.BENCHMARK
    assert ActionKind.SUBMIT_SOLUTION in task.allowed_actions

    with pytest.raises(ValueError, match="reserved for ctf/benchmark outcomes"):
        TaskAdapterSpec(
            adapter_id="invalid-web-evaluator",
            task_type="web",
            objective="Invalid evaluator binding.",
            target_mode=AdapterTargetMode.NONE,
            outcome_contract=OutcomeContract(
                outcome_id="invalid-web",
                kind=OutcomeKind.WEB,
                evaluator_required=False,
            ),
            evaluator=_tsec_evaluator(),
            termination=TerminationContract(mode="evaluator"),
        )

    with pytest.raises(ValueError, match="requires evaluator authority"):
        TaskAdapterSpec(
            adapter_id="invalid-benchmark-without-evaluator",
            task_type="benchmark",
            objective="Invalid evaluator omission.",
            target_mode=AdapterTargetMode.NONE,
            outcome_contract=OutcomeContract(
                outcome_id="invalid-benchmark",
                kind=OutcomeKind.BENCHMARK,
                evaluator_required=True,
            ),
            termination=TerminationContract(mode="evaluator"),
        )


def test_evaluator_receipt_maps_progress_duplicate_and_single_pass_templates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BENCHMARK_BASE_URL", "https://bench.example.test")
    monkeypatch.setenv("BENCHMARK_TOKEN", "benchmark-secret-token")
    responses = iter(
        [
            {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(
                    {
                        "correct": True,
                        "awarded": 50,
                        "cumulative_score": 50,
                        "correct_flag_count": 1,
                        "total_flag_count": 2,
                        "matched_flag_index": 0,
                    }
                ).encode("utf-8"),
            },
            {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(
                    {
                        "correct": False,
                        "awarded": 0,
                        "cumulative_score": 50,
                        "correct_flag_count": 1,
                        "total_flag_count": 2,
                        "matched_flag_index": None,
                    }
                ).encode("utf-8"),
            },
            {
                "status": 409,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(
                    {
                        "code": "duplicate",
                        "message": "flag was already accepted",
                        "detail": {},
                    }
                ).encode("utf-8"),
            },
            {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(
                    {
                        "correct": False,
                        "awarded": 0,
                        "cumulative_score": 50,
                        "correct_flag_count": 1,
                        "total_flag_count": 2,
                        "matched_flag_index": None,
                    }
                ).encode("utf-8"),
            },
        ]
    )
    calls: list[dict[str, Any]] = []

    def transport(method: str, url: str, **kwargs: Any):
        calls.append({"method": method, "url": url, **kwargs})
        response = next(responses)
        return {**response, "url": url}

    spec = _spec()
    adapter = DeclarativeTaskAdapter(spec, transport=transport)
    task = spec.compile_task(task_id="task-g-06")
    evaluator = adapter.evaluator_port()
    assert evaluator is not None

    first = evaluator.submit(
        task,
        AgentAction(
            kind=ActionKind.SUBMIT_SOLUTION,
            solution="flag{first_flag}",
        ),
        (),
    )
    assert first.status == "accepted"
    assert first.score == 50.0
    assert first.receipt is not None
    assert first.receipt.disposition == "accepted"
    assert first.receipt.completion == "partial"
    assert first.receipt.completed_count == 1
    assert first.receipt.total_count == 2
    assert first.receipt.accepted_answer == "flag{first_flag}"
    assert first.receipt.fields["awarded"] == 50
    assert first.receipt.fields["matched_flag_index"] == 0
    request = json.loads(calls[0]["body"].decode("utf-8"))
    assert request == {
        "flag": "flag{first_flag}",
        "unique_code": "g-06",
    }
    assert calls[0]["headers"]["BENCHMARK_TOKEN"] == "benchmark-secret-token"

    rejected = evaluator.submit(
        task,
        AgentAction(
            kind=ActionKind.SUBMIT_SOLUTION,
            solution="flag{rejected_candidate}",
        ),
        (),
    )
    assert rejected.status == "rejected"
    assert rejected.receipt is not None
    assert rejected.receipt.completion == "partial"
    assert rejected.receipt.accepted_answer == ""
    assert rejected.receipt.completed_count == 1
    assert rejected.receipt.total_count == 2

    duplicate = evaluator.submit(
        task,
        AgentAction(
            kind=ActionKind.SUBMIT_SOLUTION,
            solution="flag{first_flag}",
        ),
        (),
    )
    assert duplicate.status == "accepted"
    assert duplicate.receipt is not None
    assert duplicate.receipt.disposition == "duplicate"
    assert duplicate.receipt.completion == "unknown"
    assert duplicate.receipt.accepted_answer == "flag{first_flag}"

    literal = evaluator.submit(
        task,
        AgentAction(
            kind=ActionKind.SUBMIT_SOLUTION,
            solution="flag{literal_{{challenge_id}}}",
        ),
        (),
    )
    assert literal.status == "rejected"
    literal_request = json.loads(calls[-1]["body"].decode("utf-8"))
    assert literal_request["flag"] == "flag{literal_{{challenge_id}}}"
    assert literal_request["unique_code"] == "g-06"
    assert calls[-1]["url"].endswith("/openapi/v1/challenges/submit")


def test_evaluator_uses_explicit_secrets_and_reconciles_ambiguous_submission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BENCHMARK_BASE_URL", raising=False)
    monkeypatch.delenv("BENCHMARK_TOKEN", raising=False)
    calls: list[dict[str, Any]] = []
    reconciled_progress = {"completed": 1, "complete": False}

    def transport(method: str, url: str, **kwargs: Any):
        calls.append({"method": method, "url": url, "headers": kwargs.get("headers")})
        if method == "GET" and url.endswith("/openapi/v1/challenges"):
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(
                    [
                        {
                            "unique_code": "g-06",
                            "correct_flag_count": reconciled_progress["completed"],
                            "total_flag_count": 2,
                            "is_completed": reconciled_progress["complete"],
                        }
                    ]
                ).encode("utf-8"),
            }
        if url.endswith("/challenges/submit"):
            body = json.loads(kwargs["body"].decode("utf-8"))
            if body["flag"] == "flag{duplicate}":
                return {
                    "status": 409,
                    "headers": {},
                    "body": json.dumps({"code": "duplicate", "message": "already solved"}).encode("utf-8"),
                }
            return {
                "status": 503,
                "headers": {},
                "body": json.dumps({"code": "resource_unavailable", "message": "retry"}).encode("utf-8"),
            }
        raise AssertionError(f"unexpected evaluator request: {method} {url}")

    reconcile = EvaluatorReconciliationContract(
        url="${ENV:BENCHMARK_BASE_URL}/openapi/v1/challenges",
        headers={"BENCHMARK_TOKEN": "${ENV:BENCHMARK_TOKEN}"},
        key_path="unique_code",
        key_template="{{challenge_id}}",
        completion_path="is_completed",
        progress=EvaluatorProgressContract(
            completed_path="correct_flag_count",
            total_path="total_flag_count",
        ),
        max_attempts=1,
    )
    evaluator_contract = _tsec_evaluator().model_copy(
        update={"reconcile": reconcile}
    )
    spec = _spec().model_copy(update={"evaluator": evaluator_contract})
    task = spec.compile_task(task_id="task-g-06-reconcile")
    evaluator = AdapterEvaluator(
        spec,
        transport=transport,
        environment={
            "BENCHMARK_BASE_URL": "https://benchmark.file.test",
            "BENCHMARK_TOKEN": "file-secret-token",
        },
    )

    first = evaluator.submit(
        task,
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="flag{first}"),
        (),
    )
    assert first.status == "accepted"
    assert first.receipt is not None
    assert first.receipt.disposition == "accepted"
    assert first.receipt.completion == "partial"
    assert first.receipt.accepted_answer == "flag{first}"
    assert first.receipt.completed_count == 1
    assert first.receipt.total_count == 2
    assert "BENCHMARK_TOKEN" not in os.environ
    assert all(
        call["headers"].get("BENCHMARK_TOKEN") == "file-secret-token"
        for call in calls
    )

    reconciled_progress.update({"completed": 2, "complete": True})
    second = evaluator.submit(
        task,
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="flag{duplicate}"),
        (),
    )
    assert second.status == "accepted"
    assert second.receipt is not None
    assert second.receipt.disposition == "accepted"
    assert second.receipt.completion == "complete"
    assert second.receipt.fields.get("was_duplicate") is True
    assert second.receipt.accepted_answer == "flag{duplicate}"


def test_evaluator_non_verdict_http_error_is_not_reported_as_rejected() -> None:
    def transport(method: str, url: str, **kwargs: Any):
        del kwargs
        assert method == "POST"
        assert url.endswith("/challenges/submit")
        return {
            "status": 503,
            "headers": {},
            "body": json.dumps(
                {"code": "resource_unavailable", "message": "retry later"}
            ).encode("utf-8"),
        }

    spec = _spec()
    task = spec.compile_task(task_id="task-g-06-http-error")
    evaluator = AdapterEvaluator(
        spec,
        transport=transport,
        environment={
            "BENCHMARK_BASE_URL": "https://benchmark.file.test",
            "BENCHMARK_TOKEN": "file-secret-token",
        },
    )
    feedback = evaluator.submit(
        task,
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="flag{retry}"),
        (),
    )
    assert feedback.status == "unreachable"
    assert feedback.receipt is not None
    assert feedback.receipt.disposition == "unreachable"
    assert feedback.receipt.completion == "unknown"


def test_kernel_records_partial_official_findings_and_redacts_rejected_candidate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BENCHMARK_BASE_URL", "https://bench.example.test")
    monkeypatch.setenv("BENCHMARK_TOKEN", "benchmark-secret-token")

    def transport(method: str, url: str, **kwargs: Any):
        del method, url
        payload = json.loads(kwargs["body"].decode("utf-8"))
        flag = str(payload["flag"])
        if flag == "flag{rejected_candidate}":
            body = {
                "correct": False,
                "awarded": 0,
                "cumulative_score": 0,
                "correct_flag_count": 0,
                "total_flag_count": 2,
                "matched_flag_index": None,
            }
            status = 200
        elif flag == "flag{first_flag}":
            body = {
                "correct": True,
                "awarded": 40,
                "cumulative_score": 40,
                "correct_flag_count": 1,
                "total_flag_count": 2,
                "matched_flag_index": 0,
            }
            status = 200
        else:
            body = {
                "correct": True,
                "awarded": 60,
                "cumulative_score": 100,
                "correct_flag_count": 2,
                "total_flag_count": 2,
                "matched_flag_index": 1,
            }
            status = 200
        return {
            "status": status,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(body).encode("utf-8"),
        }

    spec = _spec()
    adapter = DeclarativeTaskAdapter(spec, transport=transport)
    task = spec.compile_task(task_id="task-g-06")
    store = RuntimeV3SQLiteStore(tmp_path / "official-results.sqlite3")
    ledger = EvidenceLedger()
    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution="flag{rejected_candidate}",
                ),
                AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution="flag{first_flag}",
                ),
                AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution="flag{second_flag}",
                ),
            ]
        ),
        tools=None,  # type: ignore[arg-type]
        capabilities=(),
        evaluator=adapter.evaluator_port(),
        evidence_ledger=ledger,
        event_store=store,
        max_steps=4,
    ).run(task, run_id="run-official-multi-flag")

    assert result.status is RunStatus.SUCCEEDED
    assert result.reason is TerminationReason.EVALUATOR_ACCEPTED
    assert {item.verified_result for item in ledger.findings()} == {
        "flag{first_flag}",
        "flag{second_flag}",
    }

    events = store.events("run-official-multi-flag")
    feedback_events = [
        event for event in events if event.event_type is RunEventType.EVALUATOR_FEEDBACK
    ]
    assert len(feedback_events) == 3
    receipts = [event.payload["feedback"]["receipt"] for event in feedback_events]
    assert [item["completion"] for item in receipts] == [
        "none",
        "partial",
        "complete",
    ]
    assert receipts[0]["accepted_answer"] == ""
    assert receipts[1]["accepted_answer"] == "flag{first_flag}"
    assert receipts[2]["accepted_answer"] == "flag{second_flag}"

    serialized = "\n".join(event.model_dump_json() for event in events)
    assert "flag{rejected_candidate}" not in serialized
    assert "benchmark-secret-token" not in serialized
    official_events = [
        event
        for event in events
        if event.event_type is RunEventType.OFFICIAL_RESULT_RECORDED
    ]
    assert len(official_events) == 2
    assert {
        event.payload["finding"]["verified_result"] for event in official_events
    } == {"flag{first_flag}", "flag{second_flag}"}

    restored = EvidenceLedger()
    restored.restore_from_events(events)
    assert {item.verified_result for item in restored.findings()} == {
        "flag{first_flag}",
        "flag{second_flag}",
    }

    view = RuntimeV3ViewModelProjector().project(
        "run-official-multi-flag",
        store,
        language="zh-CN",
    )
    assert {item.verified_result for item in view.findings} == {
        "flag{first_flag}",
        "flag{second_flag}",
    }
    assert [item.receipt.completion for item in view.evaluator_feedback if item.receipt] == [
        "none",
        "partial",
        "complete",
    ]


def test_tsecbench_template_uses_platform_evaluator_with_specialist_routes(
    tmp_path: Path,
) -> None:
    target = tmp_path / "tsecbench-template-contract"
    target.mkdir(parents=True)
    source = ROOT / "examples" / "headless" / "tsecbench"
    for name in ("suite.template.yaml", "task.template.yaml", "challenge.template.yaml"):
        shutil.copy2(source / name, target / name)
    (target / "sp.md").write_text("# Brief\n", encoding="utf-8")

    loaded = load_benchmark_suite(target / "suite.template.yaml")
    base_task = loaded.base_challenge_payload["task"]

    assert base_task["outcome_contract"]["kind"] == "benchmark"
    assert base_task["outcome_contract"]["evaluator_required"] is True
    assert base_task["evaluator"]["response"]["progress"] == {
        "completed_path": "correct_flag_count",
        "total_path": "total_flag_count",
    }
    assert base_task["evaluator"]["response"]["duplicate_values"] == ["duplicate"]
    assert (
        base_task["evaluator"]["reconcile"]["completion_path"]
        == "is_completed"
    )
    assert base_task["evaluator"]["scope_targets"] == ["${ENV:BENCHMARK_BASE_URL}"]
    assert any(route.role == "web_security_analyst" for route in loaded.spec.role_routing.routes)
    assert loaded.task_template.spec.extraction.mode == "official_evaluator"
    assert loaded.base_challenge_payload["scope_targets"] == ["10.0.0.0/8"]
    assert loaded.base_challenge_payload["tool_env_allowlist"] == []
    base_lifecycle = loaded.base_challenge_payload["external_target_lifecycle"]
    assert base_lifecycle["start"]["idempotent"] is True
    assert base_lifecycle["stop"]["idempotent"] is True
    assert loaded.base_challenge_payload["task"]["metadata"][
        "context_selection_policy"
    ] == {
        "mode": "proof_graph",
        "max_evidence": 24,
        "max_observations": 12,
        "recent_tail": 6,
        "max_facts": 8,
        "max_checks": 5,
    }

    item = BenchmarkCatalogItem(
        challenge_id="g-06",
        title="Web challenge",
        description="Web SQL injection challenge.",
        fields={"difficulty": "easy"},
    )
    decision = _deterministic_decision(loaded, item)
    assert decision.role == "web_security_analyst"
    assert decision.task_type == "web"
    task_path, challenge_path = _write_generated_task(
        suite=loaded,
        item=item,
        entry_id="g-06",
        title="Web challenge",
        decision=decision,
        prompt="Solve g-06 through the platform evaluator.",
        entry_dir=target / "generated",
    )
    generated = load_challenge(challenge_path)
    assert task_path.is_file()
    assert generated.config.task.task_type == "web"
    assert generated.config.task.outcome_contract is not None
    assert generated.config.task.outcome_contract.kind is OutcomeKind.BENCHMARK
    assert generated.config.task.evaluator is not None
    assert generated.config.external_target_lifecycle is not None
    assert generated.config.external_target_lifecycle.target_key_field == (
        "benchmark_challenge_id"
    )
    assert generated.config.external_target_lifecycle.start.idempotent is True
    assert generated.config.external_target_lifecycle.stop.idempotent is True
    assert generated.config.tool_env_allowlist == ()


def test_competition_verdict_only_accepts_complete_official_progress() -> None:
    partial = CompetitionEvaluatorAttempt(
        sequence=1,
        status="accepted",
        message="one flag confirmed",
        receipt=EvaluatorReceipt(
            evaluator_id="tsecbench-official",
            disposition="accepted",
            completion="partial",
            accepted_answer="flag{one}",
            completed_count=1,
            total_count=2,
        ),
    )
    partial_verdict = _official_verdict(
        (partial,),
        extraction_mode="official_evaluator",
        run_reason="budget_exhausted",
        confirmed_results=("flag{one}",),
    )
    assert partial_verdict is not None
    assert partial_verdict.status == "accepted"
    assert partial_verdict.accepted is False
    assert partial_verdict.completion == "partial"
    assert partial_verdict.confirmed_results == ("flag{one}",)

    complete = CompetitionEvaluatorAttempt(
        sequence=2,
        status="accepted",
        message="all flags confirmed",
        receipt=EvaluatorReceipt(
            evaluator_id="tsecbench-official",
            disposition="accepted",
            completion="complete",
            accepted_answer="flag{two}",
            completed_count=2,
            total_count=2,
        ),
    )
    complete_verdict = _official_verdict(
        (partial, complete),
        extraction_mode="official_evaluator",
        run_reason="evaluator_accepted",
        confirmed_results=("flag{one}", "flag{two}"),
    )
    assert complete_verdict is not None
    assert complete_verdict.accepted is True
    assert complete_verdict.completion == "complete"
    assert complete_verdict.confirmed_results == ("flag{one}", "flag{two}")
