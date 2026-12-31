from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    EvidenceLedger,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from agent.kernel.errors import ProviderUnavailableError  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ArtifactRef,
    CapabilityDescriptor,
    EvaluatorFeedback,
    EvidenceRef,
    JudgeDecision,
    ModelVisibleContext,
    Observation,
    RunEventType,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)
        self.last_usage = {
            "provider": "fixture-provider",
            "model": "fixture-planner",
            "prompt_tokens": 10,
            "cached_prompt_tokens": 4,
            "uncached_prompt_tokens": 6,
            "completion_tokens": 2,
            "estimated_cost_usd": 0.001,
        }

    def decide(self, context: ModelVisibleContext, capabilities: tuple[CapabilityDescriptor, ...]) -> AgentAction:
        return self.actions.pop(0)


class EvidenceTools:
    def execute(self, run_id: str, step: int, action: AgentAction, task: TaskSpec) -> Observation:
        artifact = ArtifactRef(
            artifact_id="artifact-1",
            uri="artifact://evidence-content",
            media_type="text/plain",
            summary="marker observed",
        )
        evidence = EvidenceRef(
            evidence_id="evidence-1",
            observation_id="obs-1",
            artifact=artifact,
            target="https://target.test/item",
            kind="http_response",
            summary="marker observed",
        )
        return Observation(
            observation_id="obs-1",
            run_id=run_id,
            step=step,
            kind="tool",
            target="https://target.test/item",
            summary="marker observed",
            artifact_refs=(artifact,),
            evidence_refs=(evidence,),
            payload={
                "status": 200,
                "headers": {
                    "Server": "fixture-server",
                    "Set-Cookie": "secret-session",
                },
                "output_excerpt": "marker observed in response body",
                "mutation_id": "platform-only-mutation",
            },
        )


class ConstantJudge:
    def __init__(self, status: str) -> None:
        self.status = status
        self.claims: list[str] = []
        self.evidence: list[tuple] = []
        self.last_usage = {
            "provider": "fixture-provider",
            "model": "fixture-judge",
            "prompt_tokens": 5,
            "cached_prompt_tokens": 1,
            "uncached_prompt_tokens": 4,
            "completion_tokens": 1,
            "estimated_cost_usd": 0.0005,
        }

    def judge(self, claim, evidence) -> JudgeDecision:
        self.claims.append(claim.summary)
        self.evidence.append(tuple(evidence))
        return JudgeDecision(
            status=self.status,
            evidence_refs=claim.evidence_refs,
            judge_id="judge-1",
            model_identity="test-judge",
            prompt_sha256="a" * 64,
            finding_signature="marker-exposed",
            reason="test decision",
        )


class AcceptedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        return VerificationResult(status="accepted")


class RejectedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        return VerificationResult(status="rejected", message="no accepted finding")


def _actions() -> list[AgentAction]:
    return [
        AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
        AgentAction(
            kind=ActionKind.OBSERVATION,
            observation="The marker is exposed on the authorized endpoint.",
            evidence_refs=("evidence-1",),
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="finding judged"),
    ]


def _task(task_type: str = "general") -> TaskSpec:
    return TaskSpec(
        task_id="task-judge",
        objective="Produce a supported finding.",
        task_type=task_type,
        target="https://target.test/item",
    )


def _capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("fixture",),
            description="Read fixture.",
        ),
    )


def test_kernel_judges_natural_claim_and_reports_canonical_finding(tmp_path: Path) -> None:
    ledger = EvidenceLedger()
    judge = ConstantJudge("accepted")
    store = RuntimeV3SQLiteStore(tmp_path / "events.sqlite3")
    result = AgentKernel(
        model=QueueModel(_actions()),
        tools=EvidenceTools(),
        capabilities=_capabilities(),
        verifier=AcceptedVerifier(),
        judge=judge,
        evidence_ledger=ledger,
        event_store=store,
        max_steps=3,
    ).run(_task(), run_id="run-judge")
    view = RuntimeV3ViewModelProjector().project("run-judge", store)
    view_again = RuntimeV3ViewModelProjector().project("run-judge", store)

    assert result.status == RunStatus.SUCCEEDED
    assert judge.claims == ["The marker is exposed on the authorized endpoint."]
    observed = judge.evidence[0][0]["observed"]
    assert observed["status"] == "ok"
    assert observed["payload"]["status"] == 200
    assert observed["payload"]["headers"]["Server"] == "fixture-server"
    assert observed["payload"]["headers"]["Set-Cookie"] == "[REDACTED]"
    assert observed["payload"]["output_excerpt"] == "marker observed in response body"
    assert "mutation_id" not in observed["payload"]
    assert len(ledger.findings()) == 1
    finding_id = ledger.findings()[0].finding_id
    claim_id = ledger.claims()[0].claim_id
    assert claim_id in ledger.evidence("evidence-1").claim_refs
    assert "## Findings" in view.report.markdown
    assert "The marker is exposed" in view.report.markdown
    assert finding_id in view.report.provenance_ids
    assert view.claims[0].claim_id == claim_id
    assert view.verdicts[0].canonical_finding_id == finding_id
    assert view.findings[0].finding_id == finding_id
    assert view.findings[0].evidence_ids == ("evidence-1",)
    assert view.findings[0].verdict_ids == (view.verdicts[0].verdict_id,)
    assert view_again.findings[0].created_at == view.findings[0].created_at
    terminal = store.events("run-judge")[-1]
    assert terminal.payload["source_sha256"] == view.report.source_sha256
    assert terminal.payload["report_sha256"] == view.report.content_sha256
    assert view.report.content_sha256
    assert view.report.source_revision < terminal.sequence
    assert terminal.payload["source_event_ids"]
    assert tuple(terminal.payload["source_event_ids"]) == view.report.source_event_ids
    event_types = [event.event_type for event in store.events("run-judge")]
    assert RunEventType.CLAIM_SUBMITTED in event_types
    assert RunEventType.VERDICT_RECORDED in event_types
    assert view.summary.model_calls == 4
    assert view.summary.prompt_tokens == 35
    assert view.summary.cached_prompt_tokens == 13
    assert view.summary.estimated_cost_usd == 0.0035


def test_judge_provider_failure_uses_provider_failed_terminal() -> None:
    class ProviderFailureJudge:
        last_usage = {}

        def judge(self, claim, evidence):
            del claim, evidence
            raise ProviderUnavailableError(
                "judge provider unavailable",
                retryable=True,
                status_code=503,
                failure_kind="server",
                provider_identity="fixture-provider",
                model_identity="fixture-judge",
            )

    result = AgentKernel(
        model=QueueModel(_actions()),
        tools=EvidenceTools(),
        capabilities=_capabilities(),
        verifier=AcceptedVerifier(),
        judge=ProviderFailureJudge(),
        evidence_ledger=EvidenceLedger(),
        max_steps=4,
    ).run(_task(), run_id="run-judge-provider-failure")

    assert result.status == RunStatus.FAILED
    assert result.reason.value == "provider_failed"
    assert result.observations[-1].kind == "provider_error"
    assert result.observations[-1].payload["provider_failure"]["status_code"] == 503


def test_rejected_judge_decision_creates_no_finding() -> None:
    ledger = EvidenceLedger()
    result = AgentKernel(
        model=QueueModel(_actions()),
        tools=EvidenceTools(),
        capabilities=_capabilities(),
        verifier=RejectedVerifier(),
        judge=ConstantJudge("rejected"),
        evidence_ledger=ledger,
        max_steps=3,
    ).run(_task(), run_id="run-rejected")

    assert result.status == RunStatus.PARTIAL
    assert ledger.findings() == ()


def test_evaluator_rejection_stays_separate_from_judge_finding() -> None:
    ledger = EvidenceLedger()

    def evaluator(task, action, observations) -> EvaluatorFeedback:
        return EvaluatorFeedback(status="rejected")

    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(
                    kind=ActionKind.OBSERVATION,
                    observation="A supported local finding exists.",
                    evidence_refs=("evidence-1",),
                ),
                AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="wrong"),
            ]
        ),
        tools=EvidenceTools(),
        capabilities=_capabilities(),
        evaluator=evaluator,
        judge=ConstantJudge("accepted"),
        evidence_ledger=ledger,
        max_steps=3,
    ).run(_task("ctf"), run_id="run-evaluator-rejected")

    assert result.status != RunStatus.SUCCEEDED
    assert ledger.findings()


def test_resume_rebuilds_canonical_findings_from_run_events(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "resume.sqlite3")
    first_ledger = EvidenceLedger()
    first_kernel = AgentKernel(
        model=QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(
                    kind=ActionKind.OBSERVATION,
                    observation="The marker is exposed after restart.",
                    evidence_refs=("evidence-1",),
                ),
                AgentAction(kind=ActionKind.ASK, question="Continue?"),
            ]
        ),
        tools=EvidenceTools(),
        capabilities=_capabilities(),
        judge=ConstantJudge("accepted"),
        evidence_ledger=first_ledger,
        event_store=store,
        max_steps=4,
    )
    paused = first_kernel.run(_task(), run_id="run-resume-finding")
    assert paused.status == RunStatus.PAUSED
    assert len(first_ledger.findings()) == 1

    resumed_ledger = EvidenceLedger()
    resumed_kernel = AgentKernel(
        model=QueueModel([AgentAction(kind=ActionKind.FINISH, finish_reason="resume")]),
        tools=EvidenceTools(),
        capabilities=_capabilities(),
        verifier=AcceptedVerifier(),
        judge=ConstantJudge("accepted"),
        evidence_ledger=resumed_ledger,
        event_store=store,
        max_steps=4,
    )
    result = resumed_kernel.run(_task(), run_id="run-resume-finding")
    view = RuntimeV3ViewModelProjector().project("run-resume-finding", store)

    assert result.status == RunStatus.SUCCEEDED
    assert len(resumed_ledger.findings()) == 1
    assert "No accepted findings" not in view.report.markdown
    assert len(view.findings) == 1
    assert view.findings[0].finding_id == resumed_ledger.findings()[0].finding_id
