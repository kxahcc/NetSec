from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    EvidenceLedger,
    InMemoryApprovalGate,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from netsec_agent_framework.runtime_v3.errors import ModelProtocolError  # noqa: E402
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    EvidenceBackedVerifier,
    ModelBackedJudge,
    RuntimeV3ExecutionBundle,
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
    _parse_json_object,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    Claim,
    EvidenceRef,
    JudgeDecision,
    ModelVisibleContext,
    Observation,
    OutcomeKind,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class QueueModel:
    def __init__(self) -> None:
        self.actions = [
            AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
            AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="fixture returned a stable marker",
                evidence_refs=("evidence-fixture",),
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="evidence captured"),
        ]

    def decide(self, context: ModelVisibleContext, capabilities) -> AgentAction:
        del context, capabilities
        return self.actions.pop(0)


class FixtureTools:
    def capabilities_for_task(self, task):
        del task
        return (
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read fixture evidence.",
                scope_type="none",
                requires_scope=False,
            ),
        )

    def execute(self, run_id, step, action, task) -> Observation:
        del action
        evidence = EvidenceRef(
            evidence_id="evidence-fixture",
            observation_id=f"obs-{run_id}-fixture",
            target=task.target,
            kind="fixture",
            summary="stable marker",
        )
        return Observation(
            observation_id=evidence.observation_id,
            run_id=run_id,
            step=step,
            kind="fixture",
            summary="stable marker",
            target=task.target,
            evidence_refs=(evidence,),
            payload={"marker": "stable"},
        )


class FixtureVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(
            status="accepted",
            evidence_refs=("evidence-fixture",),
        )


class FixtureJudge:
    def judge(self, claim, evidence):
        del evidence
        return JudgeDecision(
            status="accepted",
            reason="fixture evidence supports the exact claim",
            evidence_refs=claim.evidence_refs,
            judge_id="fixture-judge",
        )


def _bundle() -> RuntimeV3ExecutionBundle:
    return RuntimeV3ExecutionBundle(
        model=QueueModel(),
        tools=FixtureTools(),
        capabilities=FixtureTools().capabilities_for_task(None),
        verifier=FixtureVerifier(),
        judge=FixtureJudge(),
        evidence_ledger=EvidenceLedger(),
        approval_gate=InMemoryApprovalGate(),
    )


def test_default_v3_manager_runs_same_kernel_bundle_to_terminal_report(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        engagement_id="eng-1",
        objective="Read the fixture and report only what the evidence proves.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
    )

    outcome = manager.run_sync(
        request,
        run_id="v3-default",
        bundle_factory=lambda task, run: _bundle(),
    )

    assert outcome.status == RunStatus.SUCCEEDED
    assert outcome.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert outcome.evidence_count == 1
    assert outcome.report_status == "final"
    view = RuntimeV3ViewModelProjector().project("v3-default", manager.store)
    assert view.summary.status == RunStatus.SUCCEEDED
    assert view.report.status == "final"
    manager.store.close()


def test_model_json_parser_accepts_fenced_action_and_rejects_plain_text() -> None:
    assert _parse_json_object(
        '```json\n{"kind":"finish","finish_reason":"ok"}\n```'
    ) == {"kind": "finish", "finish_reason": "ok"}

    with pytest.raises(ModelProtocolError, match="JSON"):
        _parse_json_object("not json")


def test_background_start_creates_the_run_before_returning_and_reports_completion(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    completed = threading.Event()
    outcomes = []
    request = RuntimeV3RunRequest(
        objective="Read the fixture.",
        target="https://target.test",
    )

    run_id = manager.start(
        request,
        run_id="v3-background",
        bundle_factory=lambda task, run: _bundle(),
        on_finished=lambda outcome: (outcomes.append(outcome), completed.set()),
    )

    assert run_id == "v3-background"
    assert RunEventType.RUN_CREATED in {
        event.event_type for event in manager.store.events("v3-background")
    }
    assert completed.wait(timeout=5)
    assert outcomes[0].status == RunStatus.SUCCEEDED
    manager.store.close()


def test_manager_compiles_non_evaluator_outcome_contract(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    task = manager._task_for(
        "v3-web",
        RuntimeV3RunRequest(
            objective="Assess the target.",
            target="https://target.test",
            task_type="web",
        ),
    )

    assert task.outcome_contract is not None
    assert task.outcome_contract.kind == OutcomeKind.WEB
    assert task.outcome_contract.cleanup_required is True
    manager.store.close()


def test_manager_rejects_benchmark_without_adapter_before_creating_a_run(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    with pytest.raises(ValueError, match="adapter and evaluator"):
        manager.start(
            RuntimeV3RunRequest(
                objective="Submit the benchmark proof.",
                task_type="benchmark",
            ),
            run_id="v3-benchmark",
        )

    assert not store.list_runs()
    store.close()


def test_finish_requires_an_accepted_semantic_claim() -> None:
    ledger = EvidenceLedger()
    evidence = EvidenceRef(
        evidence_id="evidence-verifier",
        observation_id="obs-verifier",
        target="https://target.test",
        kind="http_response",
        summary="response observed",
    )
    ledger.record_observation(
        Observation(
            observation_id="obs-verifier",
            run_id="run-verifier",
            step=0,
            kind="http_response",
            status="ok",
            target="https://target.test",
            evidence_refs=(evidence,),
        )
    )
    verifier = EvidenceBackedVerifier(ledger)
    task = TaskSpec(task_id="task-verifier", objective="Verify evidence.")
    action = AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    assert verifier.verify(task, action, ()).status == "pending"

    claim = ledger.submit_claim(
        run_id="run-verifier",
        step=1,
        summary="The response contains the expected marker.",
        evidence_refs=(evidence.evidence_id,),
    )
    ledger.ingest_judge_decision(
        claim,
        JudgeDecision(
            status="accepted",
            reason="exact evidence supports the claim",
            evidence_refs=(evidence.evidence_id,),
            judge_id="judge-verifier",
        ),
    )

    verification = verifier.verify(task, action, ())
    assert verification.status == "accepted"
    assert verification.evidence_refs == (evidence.evidence_id,)


def test_model_judge_records_prompt_hash_and_identity() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs

            class Result:
                message = {
                    "content": '{"status":"accepted","reason":"evidence matches"}'
                }

            return Result()

    judge = ModelBackedJudge(Provider(), model_identity="judge-model")
    decision = judge.judge(
        Claim(
            claim_id="claim-judge",
            run_id="run-judge",
            step=1,
            summary="Exact claim",
            evidence_refs=("evidence-judge",),
        ),
        ({"evidence_id": "evidence-judge"},),
    )

    assert decision.status == "accepted"
    assert decision.judge_id == "model:judge-model"
    assert len(decision.prompt_sha256) == 64
