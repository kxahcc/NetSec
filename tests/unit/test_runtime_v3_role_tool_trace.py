from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
    str(ROOT / "services" / "cli"),
]

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    EvidenceLedger,
    ModelExchangeTraceStore,
    RuntimeV3SQLiteStore,
)
from agent.runtime.trace_store import TraceStoreError  # noqa: E402
from agent.verification.persisted_redaction import (  # noqa: E402
    redact_persisted_value,
)
from netsec_control_plane.runtime_v3_verification import (  # noqa: E402
    ModelBackedJudge,
    ModelBackedOutcomeVerifier,
)
from netsec_runtime_v3_cli.portable_model import (  # noqa: E402
    PortableObjectiveVerifier,
)
from netsec_runtime_v3_cli.competition_scheduler import (  # noqa: E402
    CampaignTaskSummary,
    ModelCampaignScheduler,
    SchedulerBudgetPlan,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    ArtifactRef,
    CapabilityDescriptor,
    EvidenceRef,
    JudgeDecision,
    ModelVisibleContext,
    Observation,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
    ToolInvocationTrace,
    TraceExchangeStatus,
    TraceInvocationContext,
    VerificationResult,
)


class _QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)
        self.last_usage: dict[str, object] = {}

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        del context, capabilities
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
        )


class _CrashTools:
    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        del run_id, step, action, task
        raise RuntimeError("fixture tool crashed without secret data")


class _AcceptedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


class _AcceptedJudge:
    last_usage: dict[str, object] = {}

    def judge(self, claim, evidence) -> JudgeDecision:
        del evidence
        return JudgeDecision(
            status="accepted",
            evidence_refs=claim.evidence_refs,
            judge_id="fixture-judge",
            finding_signature="fixture-finding",
            reason="evidence supports the claim",
        )


class _JsonProvider:
    def __init__(self, content: str) -> None:
        self.content = content
        self.calls: list[tuple[list[dict[str, object]], dict[str, object]]] = []

    def chat(self, messages, **kwargs):
        self.calls.append((list(messages), dict(kwargs)))
        return SimpleNamespace(
            id=f"provider-request-{len(self.calls)}",
            message={"role": "assistant", "content": self.content},
            usage={
                "prompt_tokens": 90,
                "cached_prompt_tokens": 70,
                "completion_tokens": 8,
            },
        )


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="role-tool-trace",
        objective="Produce a supported finding.",
        task_type="general",
        target="https://target.test/item",
        agent_instance_id="root-role-trace",
        metadata={
            "project_id": "project-role-trace",
            "work_session_id": "session-role-trace",
        },
    )


def _capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        CapabilityDescriptor(
            capability_id="fixture.read",
            domains=("fixture",),
            description="Read fixture.",
        ),
    )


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


def _database(tmp_path: Path) -> tuple[Path, str, RuntimeV3SQLiteStore]:
    database = tmp_path / "runtime-v3.sqlite3"
    run_id = "run-role-trace"
    store = RuntimeV3SQLiteStore(database)
    store.create_run(run_id, _task())
    return database, run_id, store


def test_kernel_captures_judge_provider_exchange(
    tmp_path: Path,
) -> None:
    database, run_id, store = _database(tmp_path)
    recorder = ModelExchangeTraceStore(
        database,
        artifacts=ArtifactStore(tmp_path / "trace-artifacts"),
    )
    provider = _JsonProvider(
        '{"status":"accepted","reason":"evidence supports the claim"}'
    )
    judge = ModelBackedJudge(
        provider,
        provider_identity="fixture-provider",
        model_identity="fixture-judge",
        max_output_tokens=256,
        trace_recorder=recorder,
    )

    result = AgentKernel(
        model=_QueueModel(_actions()),
        tools=_EvidenceTools(),
        capabilities=_capabilities(),
        verifier=_AcceptedVerifier(),
        judge=judge,
        evidence_ledger=EvidenceLedger(),
        event_store=store,
        max_steps=4,
    ).run(_task(), run_id=run_id)

    assert result.status is RunStatus.SUCCEEDED
    exchanges = recorder.list_exchanges(run_id=run_id, role="judge")
    assert len(exchanges) == 1
    exchange = exchanges[0]
    assert exchange.status is TraceExchangeStatus.COMPLETED
    assert exchange.agent_instance_id == "root-role-trace"
    assert exchange.project_id == "project-role-trace"
    assert provider.calls[0][1]["response_format"] == {"type": "json_object"}
    request = recorder.load_request(exchange.exchange_id)
    assert request.complete is True
    assert "security-evidence judge" in request.messages[0]["content"]
    assert recorder.load_response(exchange.exchange_id).payload["message"][
        "content"
    ] == provider.content
    store.close()


def test_kernel_captures_objective_verifier_exchange(
    tmp_path: Path,
) -> None:
    database, run_id, store = _database(tmp_path)
    recorder = ModelExchangeTraceStore(
        database,
        artifacts=ArtifactStore(tmp_path / "trace-artifacts"),
    )
    provider = _JsonProvider(
        '{"status":"accepted","reason":"objective conditions are met"}'
    )
    verifier = ModelBackedOutcomeVerifier(
        EvidenceLedger(),
        provider,
        provider_identity="fixture-provider",
        model_identity="fixture-verifier",
        max_output_tokens=256,
        trace_recorder=recorder,
    )

    result = AgentKernel(
        model=_QueueModel(_actions()),
        tools=_EvidenceTools(),
        capabilities=_capabilities(),
        verifier=verifier,
        judge=_AcceptedJudge(),
        evidence_ledger=verifier.ledger,
        event_store=store,
        max_steps=4,
    ).run(_task(), run_id=run_id)

    assert result.status is RunStatus.SUCCEEDED
    exchanges = recorder.list_exchanges(run_id=run_id, role="verifier")
    assert len(exchanges) == 1
    exchange = exchanges[0]
    assert exchange.status is TraceExchangeStatus.COMPLETED
    assert exchange.model_identity == "fixture-verifier"
    request = recorder.load_request(exchange.exchange_id)
    assert request.complete is True
    assert "objective completion verifier" in request.messages[0]["content"]
    store.close()


def test_auxiliary_trace_capture_failure_fails_closed_before_call(
    tmp_path: Path,
    monkeypatch,
) -> None:
    database, run_id, store = _database(tmp_path)
    recorder = ModelExchangeTraceStore(
        database,
        artifacts=ArtifactStore(tmp_path / "trace-artifacts"),
    )
    monkeypatch.setattr(
        recorder,
        "start_exchange",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            TraceStoreError("trace disk unavailable")
        ),
    )
    provider = _JsonProvider('{"status":"accepted","reason":"must not run"}')
    verifier = ModelBackedOutcomeVerifier(
        EvidenceLedger(),
        provider,
        model_identity="fixture-verifier",
        trace_recorder=recorder,
    )

    result = AgentKernel(
        model=_QueueModel(_actions()),
        tools=_EvidenceTools(),
        capabilities=_capabilities(),
        verifier=verifier,
        judge=_AcceptedJudge(),
        evidence_ledger=verifier.ledger,
        event_store=store,
        max_steps=4,
    ).run(_task(), run_id=run_id)

    assert result.status is RunStatus.FAILED
    assert result.reason is TerminationReason.PLATFORM_FAILED
    assert result.observations[-1].error_code is ActionErrorCode.TRACE_CAPTURE_FAILED
    assert provider.calls == []
    store.close()


def test_tool_events_embed_structured_completed_cache_and_crash_trace(
    tmp_path: Path,
) -> None:
    database, run_id, store = _database(tmp_path)
    cached_actions = [
        AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
        AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
        AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
    ]
    result = AgentKernel(
        model=_QueueModel(cached_actions),
        tools=_EvidenceTools(),
        capabilities=_capabilities(),
        verifier=_AcceptedVerifier(),
        event_store=store,
        max_steps=4,
    ).run(_task(), run_id=run_id)
    assert result.status is RunStatus.SUCCEEDED

    completed = next(
        event
        for event in store.events(run_id)
        if event.event_type is RunEventType.TOOL_COMPLETED
    )
    completed_trace = ToolInvocationTrace.model_validate(
        json.loads(completed.payload["trace_json"])
    )
    assert completed_trace.capability_id == "fixture.read"
    assert completed_trace.outcome == "ok"
    assert completed_trace.effect_class == "read_only"
    assert completed_trace.observation_id == "obs-1"
    assert completed_trace.evidence_ids == ("evidence-1",)
    assert completed_trace.artifact_ids == ("artifact-1",)
    assert completed_trace.cleanup_required is False
    assert completed_trace.duration_ms >= 0

    cache_rejection = next(
        event
        for event in store.events(run_id)
        if event.event_type is RunEventType.ACTION_REJECTED
        and json.loads(event.payload["trace_json"])["reused_cache"] is True
    )
    cache_trace = ToolInvocationTrace.model_validate(
        json.loads(cache_rejection.payload["trace_json"])
    )
    assert cache_trace.reused_cache is True
    assert cache_trace.policy_decision == "cache_suppressed"

    crash_run_id = "run-tool-trace-crash"
    store.create_run(crash_run_id, _task())
    crash_result = AgentKernel(
        model=_QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
                AgentAction(kind=ActionKind.FINISH, finish_reason="stop"),
            ]
        ),
        tools=_CrashTools(),
        capabilities=_capabilities(),
        verifier=_AcceptedVerifier(),
        event_store=store,
        max_steps=3,
    ).run(_task(), run_id=crash_run_id)
    del crash_result
    failed = next(
        event
        for event in store.events(crash_run_id)
        if event.event_type is RunEventType.TOOL_FAILED
    )
    crash_trace = ToolInvocationTrace.model_validate(
        json.loads(failed.payload["trace_json"])
    )
    assert crash_trace.outcome == "crashed"
    assert crash_trace.error_code is ActionErrorCode.TOOL_CRASHED
    assert crash_trace.timeout is False
    store.close()


def test_fencing_sequence_remains_correlated_while_credentials_stay_redacted(
) -> None:
    redacted = redact_persisted_value(
        {
            "fencing_token": 7,
            "access_token": "must-not-persist",
        }
    )

    assert redacted["fencing_token"] == 7
    assert redacted["access_token"] == "[REDACTED]"


def test_portable_verifier_reuses_model_exchange_trace(
    tmp_path: Path,
) -> None:
    database, run_id, store = _database(tmp_path)
    recorder = ModelExchangeTraceStore(
        database,
        artifacts=ArtifactStore(tmp_path / "trace-artifacts"),
    )
    provider = _JsonProvider(
        '{"status":"accepted","reason":"portable objective verified"}'
    )
    provider.provider_identity = "portable-provider"
    provider.model = "portable-model"
    verifier = PortableObjectiveVerifier(
        provider,
        max_output_tokens=256,
        trace_recorder=recorder,
    )
    observation = _EvidenceTools().execute(
        run_id,
        0,
        AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
        _task(),
    )

    result = verifier.verify_traced(
        _task(),
        AgentAction(kind=ActionKind.FINISH, finish_reason="verified"),
        (observation,),
        trace_context=TraceInvocationContext(
            trace_id=f"run:{run_id}",
            run_id=run_id,
            project_id="project-role-trace",
            work_session_id="session-role-trace",
            agent_instance_id="portable-worker",
            operation_id="verifier.verify",
            role="verifier",
        ),
    )

    assert result.status == "accepted"
    exchanges = recorder.list_exchanges(run_id=run_id, role="verifier")
    assert len(exchanges) == 1
    assert exchanges[0].provider_identity == "portable-provider"
    assert exchanges[0].model_identity == "portable-model"
    assert exchanges[0].status is TraceExchangeStatus.COMPLETED
    store.close()


def test_campaign_director_capture_uses_standalone_exchange_store(
    tmp_path: Path,
) -> None:
    recorder = ModelExchangeTraceStore(
        tmp_path / "campaign.trace.sqlite3",
        artifacts=ArtifactStore(tmp_path / "campaign-trace-artifacts"),
        reference_runs=False,
    )
    provider = _JsonProvider(
        '{"order":["task-1"],"slice_seconds":20,'
        '"reason":"verified progress"}'
    )
    provider.provider_identity = "fixture-provider"
    provider.model = "fixture-director"
    scheduler = ModelCampaignScheduler(
        provider=provider,
        cost_estimator=lambda *_args: 0.001,
        budget=SchedulerBudgetPlan(
            max_decisions=1,
            max_output_tokens=256,
            max_total_tokens=50_000,
            max_uncached_tokens=50_000,
            max_cost_usd=1.0,
        ),
        campaign_id="campaign-fixture",
        provider_identity="fixture-provider",
        model_identity="fixture-director",
        max_parallel=1,
        trace_recorder=recorder,
        trace_context=TraceInvocationContext(
            trace_id="campaign:campaign-fixture",
            run_id="campaign:campaign-fixture",
            work_session_id="campaign-fixture",
            agent_instance_id="campaign-director",
            operation_id="campaign.director.decide",
            role="campaign_director",
            metadata={"campaign_id": "campaign-fixture"},
        ),
    )

    decision = scheduler.decide(
        [CampaignTaskSummary(entry_id="task-1")],
        default_slice_seconds=30,
        min_slice_seconds=5,
        remaining_wall_seconds=60,
    )

    assert decision.source == "model", (
        decision.warning,
        scheduler.usage(),
    )
    assert decision.trace_exchange_id
    exchanges = recorder.list_exchanges(
        run_id="campaign:campaign-fixture",
        role="campaign_director",
    )
    assert [item.exchange_id for item in exchanges] == [
        decision.trace_exchange_id
    ]
    assert exchanges[0].status is TraceExchangeStatus.COMPLETED
    assert exchanges[0].metadata["campaign_id"] == "campaign-fixture"
    request = recorder.load_request(exchanges[0].exchange_id)
    assert request.complete is True
    assert "bounded scheduling director" in request.messages[0]["content"]
    recorder.close()
